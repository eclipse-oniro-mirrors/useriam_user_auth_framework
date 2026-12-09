/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Branch-driven cases for services/base/src/finite_state_machine_impl.cpp.

#define LOG_FILE_ID LOG_FILE_FINITE_STATE_MACHINE_IMPL

#include "finite_state_machine.h"

#include <cstdint>
#include <memory>

#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "parcel.h"
#include "thread_handler.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t STATE_A = 1;
constexpr uint32_t STATE_B = 2;
constexpr uint32_t STATE_C = 3;
constexpr uint32_t EVENT_GO = 4;

// Build a machine over A -event-> B -event-> C with one actionless transition,
// one action transition, a null enter action, a set enter action, a set leave
// action and a leave for a state never entered.
std::shared_ptr<FiniteStateMachine> BuildThreeStateMachine(const std::string &name)
{
    auto builder = FiniteStateMachine::Builder::New(name, STATE_A);
    IF_FALSE_LOGE_AND_RETURN_VAL(builder != nullptr, nullptr);
    (void)builder->MakeTransition(STATE_A, EVENT_GO, STATE_B); // no transition action
    (void)builder->MakeTransition(STATE_B, EVENT_GO, STATE_C,
        [](FiniteStateMachine &machine, uint32_t event) {
            static_cast<void>(machine);
            static_cast<void>(event);
        });
    (void)builder->MakeOnStateEnter(STATE_B, nullptr); // null enter action
    (void)builder->MakeOnStateEnter(STATE_C, [](FiniteStateMachine &machine, uint32_t state) {
        static_cast<void>(machine);
        static_cast<void>(state);
    });
    (void)builder->MakeOnStateLeave(STATE_A, [](FiniteStateMachine &machine, uint32_t state) {
        static_cast<void>(machine);
        static_cast<void>(state);
    });
    (void)builder->MakeOnStateLeave(STATE_C, nullptr); // null leave action
    return builder->Build();
}

void FuzzFsmSchedule(Parcel &parcel)
{
    IAM_LOGI("start");
    auto machine = BuildThreeStateMachine("fuzz-schedule");
    IF_FALSE_LOGE_AND_RETURN(machine != nullptr);
    (void)machine->GetCurrentState();
    machine->Schedule(EVENT_GO);
    DrainPendingTasks(); // A -> B via no-action transition, enter runs
    (void)machine->EnsureCurrentState();
    machine->Schedule(EVENT_GO);
    DrainPendingTasks(); // B -> C via action transition, leave/enter run
    machine->Schedule(EVENT_GO);
    DrainPendingTasks(); // C has no transition: same-state arm of DealWithStateLeaveAndEnter
    machine->SetThreadHandler(nullptr);
    machine->Schedule(EVENT_GO);
    DrainPendingTasks(); // no handler arm: schedule rejected
    (void)machine->EnsureCurrentState(); // null-handler arm of EnsureCurrentState
    machine->SetThreadHandler(ThreadHandler::GetSingleThreadInstance());
    (void)machine->EnsureCurrentState();
    machine->Schedule(EVENT_GO);
    DrainPendingTasks();
    IAM_LOGI("end");
}

void FuzzFsmOwnerLifetime(Parcel &parcel)
{
    IAM_LOGI("start");
    auto owner = std::make_shared<int>(1);
    auto liveMachine = BuildThreeStateMachine("fuzz-owner-live");
    IF_FALSE_LOGE_AND_RETURN(liveMachine != nullptr);
    liveMachine->AttachOwnerLifetime(owner);
    liveMachine->Schedule(EVENT_GO);
    DrainPendingTasks(); // owner alive: event processed

    auto deadMachine = BuildThreeStateMachine("fuzz-owner-dead");
    IF_FALSE_LOGE_AND_RETURN(deadMachine != nullptr);
    std::weak_ptr<int> expiredOwner = owner;
    owner.reset(); // lifetime expired before the event is processed
    deadMachine->AttachOwnerLifetime(expiredOwner);
    deadMachine->Schedule(EVENT_GO);
    DrainPendingTasks(); // owner released: stale event dropped

    auto goneMachine = BuildThreeStateMachine("fuzz-owner-gone");
    IF_FALSE_LOGE_AND_RETURN(goneMachine != nullptr);
    goneMachine->Schedule(EVENT_GO);
    goneMachine.reset(); // machine destroyed before the queued task runs
    DrainPendingTasks(); // self.lock() null: task observes the machine is gone
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzFsmSchedule);
IAM_FUZZ_REGISTER(FuzzFsmOwnerLifetime);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
