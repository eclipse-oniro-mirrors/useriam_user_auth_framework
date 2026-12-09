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

#include "fake_relative_timer.h"

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <utility>
#include <vector>

#include "common_timer_errors.h"

#include "iam_logger.h"
#include "immortal_storage.h"
#include "relative_timer.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_RELATIVE_TIMER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
struct TimerEntry {
    RelativeTimer::TimerCallback callback;
    uint64_t deadlineMs { 0 }; // absolute deadline on the fake clock
    uint32_t periodMs { 0 };   // 0 = one-shot, >0 = reschedule this far after each fire
};

// All mutable timer state in one place so the file needs a single immortal
// instance (see Immortal): every accessor below reads from it.
struct TimerState {
    std::mutex mutex;
    std::map<uint32_t, TimerEntry> timers;
    uint32_t nextTimerId { 1 };
    uint64_t fakeClockMs { 0 };
};

// Exit-time safety: business statics (e.g. contexts surviving in ContextPool)
TimerState &TimerStateHolder()
{
    return Immortal<TimerState>();
}

// Max drain passes so a callback that keeps re-registering itself cannot hang
// the test binary.
constexpr int MAX_DRAIN_PASSES = 10000;
} // namespace

// The Utils::Timer member is constructed but never Set up: its constructor
// starts no thread, so the test binary stays single-threaded.
RelativeTimer::RelativeTimer() : timer_("iam_relative_timer")
{
    IAM_LOGI("fake relative timer, no thread will be started");
}

RelativeTimer::~RelativeTimer()
{
    IAM_LOGI("start.");
}

uint32_t RelativeTimer::Register(const TimerCallback &callback, uint32_t ms, bool once)
{
    auto &state = TimerStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    uint32_t timerId = state.nextTimerId++;
    TimerEntry entry;
    entry.callback = callback;
    entry.deadlineMs = state.fakeClockMs + ms;
    entry.periodMs = once ? 0 : ms;
    state.timers.emplace(timerId, std::move(entry));
    return timerId;
}

void RelativeTimer::Unregister(uint32_t timerId)
{
    auto &state = TimerStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.timers.erase(timerId);
}

void ClearAllTimers()
{
    auto &state = TimerStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.timers.clear();
}

void ResetRelativeTimerForFuzz()
{
    auto &state = TimerStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.timers.clear();
    state.fakeClockMs = 0;
    state.nextTimerId = 1;
}

void ResetFakeRelativeTimer()
{
    ResetRelativeTimerForFuzz();
}

bool HasPendingTimers()
{
    auto &state = TimerStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    return !state.timers.empty();
}

void SetFakeClockMs(uint64_t nowMs)
{
    auto &state = TimerStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.fakeClockMs = nowMs;
}

void AdvanceFakeClockMs(uint64_t deltaMs)
{
    auto &state = TimerStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.fakeClockMs += deltaMs;
}

uint64_t GetFakeClockMs()
{
    auto &state = TimerStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    return state.fakeClockMs;
}

namespace {
// Fire one pass over the timer ids snapshotted at pass start. Every entry is
bool DrainSinglePass(const std::function<bool(uint64_t, const TimerEntry &)> &due)
{
    auto &state = TimerStateHolder();
    std::vector<uint32_t> ids;
    uint64_t now = 0;
    {
        std::lock_guard<std::mutex> lock(state.mutex);
        now = state.fakeClockMs;
        ids.reserve(state.timers.size());
        for (const auto &item : state.timers) {
            ids.push_back(item.first);
        }
    }
    bool passExecuted = false;
    for (uint32_t timerId : ids) {
        RelativeTimer::TimerCallback cb;
        {
            std::lock_guard<std::mutex> lock(state.mutex);
            auto it = state.timers.find(timerId);
            if (it == state.timers.end()) {
                continue; // unregistered or cleared by an earlier callback
            }
            if (!it->second.callback || !due(now, it->second)) {
                continue; // not due: the entry stays untouched in timers
            }
            if (it->second.periodMs > 0) {
                // re-anchor on the timer's own schedule so one drain catches
                // up every period that has already elapsed; done in place
                // before firing so self-unregister beats rescheduling
                it->second.deadlineMs += it->second.periodMs;
                cb = it->second.callback;
            } else {
                cb = std::move(it->second.callback);
                state.timers.erase(it);
            }
        }
        cb();
        passExecuted = true;
    }
    return passExecuted;
}

// Shared drain driver. Multi-pass mode (DrainExpiredTimers) keeps firing
bool DrainTimersIf(const std::function<bool(uint64_t, const TimerEntry &)> &due, bool singlePass)
{
    if (singlePass) {
        return DrainSinglePass(due);
    }
    bool anyExecuted = false;
    for (int pass = 0; pass < MAX_DRAIN_PASSES; ++pass) {
        bool passExecuted = DrainSinglePass(due);
        anyExecuted = anyExecuted || passExecuted;
        bool drained = false;
        {
            std::lock_guard<std::mutex> lock(TimerStateHolder().mutex);
            drained = TimerStateHolder().timers.empty();
        }
        if (!passExecuted || drained) {
            return anyExecuted;
        }
    }
    std::lock_guard<std::mutex> lock(TimerStateHolder().mutex);
    IAM_LOGW("drain reached cap, drop %{public}zu remaining timers", TimerStateHolder().timers.size());
    TimerStateHolder().timers.clear();
    return true;
}

} // namespace

bool DrainExpiredTimers()
{
    return DrainTimersIf([](uint64_t now, const TimerEntry &entry) { return now >= entry.deadlineMs; }, false);
}

bool FireAllTimers()
{
    auto alwaysDue = [](uint64_t now, const TimerEntry &entry) {
        (void)now;
        (void)entry;
        return true;
    };
    return DrainTimersIf(alwaysDue, true);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
