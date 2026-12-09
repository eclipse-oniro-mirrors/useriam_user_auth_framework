/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef IAM_FAKE_RUNTIME_RESETTER_H
#define IAM_FAKE_RUNTIME_RESETTER_H

// Deterministic-runtime helpers over the shared fakes in this directory

#include <functional>

#include "fake_parameter.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "service_singleton_reset.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Drain queued tasks and fire due timers in alternation until neither fake
inline void DrainTasksAndExpiredTimers()
{
    constexpr int maxRounds = 10000;
    for (int round = 0; round < maxRounds; ++round) {
        DrainPendingTasks();
        bool timersFired = DrainExpiredTimers();
        if (!HasPendingTasks() && !timersFired) {
            return;
        }
    }
    ClearPendingTasks();
    ClearAllTimers();
}

// One RAII scope per test case / fuzz dispatch that owns BOTH the deterministic
class FakeRuntimeResetter {
public:
    // resetSingletons=false keeps whatever singleton state exists (legacy UT
    // cases that intentionally share state across cases).
    explicit FakeRuntimeResetter(bool resetSingletons = true);

    // Same safe sequence as the constructor, discard/reset only - never drain
    // (see the class comment).
    ~FakeRuntimeResetter();

    FakeRuntimeResetter(const FakeRuntimeResetter &) = delete;
    FakeRuntimeResetter &operator=(const FakeRuntimeResetter &) = delete;

    // Static one-shot form for harnesses without a scope (fuzz post-dispatch
    // reset): runtime → beforeSingletonReset hook → singletons → runtime again.
    using BeforeSingletonReset = std::function<void()>;
    static void ResetState(bool resetSingletons = true,
        BeforeSingletonReset beforeSingletonReset = nullptr);

private:
    // Clear the fake parameter table first (every registered watcher is gone
    static void ClearRuntimeState();
    // Destroy the stateful service singletons, then discard what their
    // destructors queued while they went down.
    static void ResetSingletonsAndRuntime();

    bool resetSingletons_;
};

inline FakeRuntimeResetter::FakeRuntimeResetter(bool resetSingletons) : resetSingletons_(resetSingletons)
{
    ResetState(resetSingletons);
}

inline FakeRuntimeResetter::~FakeRuntimeResetter()
{
    ResetState(resetSingletons_);
}

inline void FakeRuntimeResetter::ClearRuntimeState()
{
    FakeParameterReset();
    ClearPendingTasks();
    ResetFakeThreadHandlers();
    ClearAllTimers();
    ResetFakeRelativeTimer();
}

inline void FakeRuntimeResetter::ResetSingletonsAndRuntime()
{
    ResetServiceSingletonsForTest();
    ClearRuntimeState();
}

inline void FakeRuntimeResetter::ResetState(bool resetSingletons, BeforeSingletonReset beforeSingletonReset)
{
    // 1. runtime first: discard what the previous case queued and stored and
    // restore the fake clock, so nothing below observes (or runs) it.
    ClearRuntimeState();
    // 2. peripheral callback registries BEFORE the singletons: teardown below
    // may re-enter Subscribe/Unregister paths and must not observe (nor grow)
    // the previous case's stored listeners.
    if (beforeSingletonReset != nullptr) {
        beforeSingletonReset();
    }
    // 3. destroy the service singletons, then discard the tasks and timers
    // their destructors queued while they went down.
    if (resetSingletons) {
        ResetSingletonsAndRuntime();
    }
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_FAKE_RUNTIME_RESETTER_H
