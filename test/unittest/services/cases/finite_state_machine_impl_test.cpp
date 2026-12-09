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

#include "finite_state_machine.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "thread_handler.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t STATE_A = 1;
constexpr uint32_t STATE_B = 2;
constexpr uint32_t STATE_C = 3;
constexpr uint32_t EVENT_GO = 10;
constexpr uint32_t EVENT_NEXT = 11;

// barrier on the machine's resident thread: everything posted before it has run
void DrainResidentThread()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    handler->EnsureTask([]() {});
}
} // namespace

class FiniteStateMachineImplTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
    }

    void TearDown() override
    {
        DrainResidentThread();
    }
};

HWTEST_F(FiniteStateMachineImplTest, BuilderRejectsDuplicateEnterAndLeaveActions, TestSize.Level0)
{
    auto builder = FiniteStateMachine::Builder::New("FsmDupEnter", STATE_A);
    ASSERT_NE(builder, nullptr);
    FiniteStateMachine::Action action = [](FiniteStateMachine &, uint32_t) {};
    // second enter action for the same state is rejected and poisons the builder
    builder->MakeOnStateEnter(STATE_A, action);
    builder->MakeOnStateEnter(STATE_A, action);
    EXPECT_EQ(builder->Build(), nullptr);

    auto leaveBuilder = FiniteStateMachine::Builder::New("FsmDupLeave", STATE_A);
    ASSERT_NE(leaveBuilder, nullptr);
    leaveBuilder->MakeOnStateLeave(STATE_A, action);
    leaveBuilder->MakeOnStateLeave(STATE_A, action);
    EXPECT_EQ(leaveBuilder->Build(), nullptr);
}

HWTEST_F(FiniteStateMachineImplTest, TransitionRunsLeaveAndEnterActions, TestSize.Level0)
{
    int32_t leaveCount = 0;
    int32_t enterCount = 0;
    auto builder = FiniteStateMachine::Builder::New("FsmTransitions", STATE_A);
    ASSERT_NE(builder, nullptr);
    builder->MakeOnStateLeave(STATE_A, [&leaveCount](FiniteStateMachine &, uint32_t) { leaveCount++; });
    builder->MakeOnStateEnter(STATE_B, [&enterCount](FiniteStateMachine &, uint32_t) { enterCount++; });
    // states without a registered action stay silent
    builder->MakeOnStateLeave(STATE_C, nullptr);
    builder->MakeOnStateEnter(STATE_C, nullptr);
    builder->MakeTransition(STATE_A, EVENT_GO, STATE_B);
    builder->MakeTransition(STATE_B, EVENT_NEXT, STATE_C);
    std::shared_ptr<FiniteStateMachine> machine = builder->Build();
    ASSERT_NE(machine, nullptr);
    EXPECT_EQ(machine->GetCurrentState(), STATE_A);

    machine->Schedule(EVENT_GO);
    DrainResidentThread();
    EXPECT_EQ(machine->GetCurrentState(), STATE_B);
    EXPECT_EQ(leaveCount, 1);
    EXPECT_EQ(enterCount, 1);

    machine->Schedule(EVENT_NEXT);
    DrainResidentThread();
    EXPECT_EQ(machine->GetCurrentState(), STATE_C);
    // STATE_B never registered a leave action, so the count stays at the STATE_A leave
    EXPECT_EQ(leaveCount, 1);
    // STATE_C has a null enter action: found in the map but not invoked
    EXPECT_EQ(enterCount, 1);
    EXPECT_EQ(machine->EnsureCurrentState(), STATE_C);
}

HWTEST_F(FiniteStateMachineImplTest, ScheduleWithoutThreadHandlerIsRefused, TestSize.Level0)
{
    auto builder = FiniteStateMachine::Builder::New("FsmNoHandler", STATE_A);
    ASSERT_NE(builder, nullptr);
    builder->MakeTransition(STATE_A, EVENT_GO, STATE_B);
    std::shared_ptr<FiniteStateMachine> machine = builder->Build();
    ASSERT_NE(machine, nullptr);
    machine->SetThreadHandler(nullptr);
    machine->Schedule(EVENT_GO);
    DrainResidentThread();
    // no handler: the event is dropped and the state stays
    EXPECT_EQ(machine->GetCurrentState(), STATE_A);
}

HWTEST_F(FiniteStateMachineImplTest, ScheduleDrainsBatchedEventsAndHonoursOwnerLifetime, TestSize.Level0)
{
    auto owner = std::make_shared<int32_t>(1);
    auto builder = FiniteStateMachine::Builder::New("FsmBatch", STATE_A);
    ASSERT_NE(builder, nullptr);
    builder->MakeTransition(STATE_A, EVENT_GO, STATE_B);
    builder->MakeTransition(STATE_B, EVENT_GO, STATE_A);
    builder->SetOwnerLifetime(owner);
    std::shared_ptr<FiniteStateMachine> machine = builder->Build();
    ASSERT_NE(machine, nullptr);

    // an odd batch larger than the per-run drain limit is still fully processed:
    // the machine toggles between STATE_A and STATE_B and lands on STATE_B
    constexpr int32_t batchEventCount = 121;
    for (int32_t i = 0; i < batchEventCount; i++) {
        machine->Schedule(EVENT_GO);
    }
    DrainResidentThread();
    EXPECT_EQ(machine->GetCurrentState(), STATE_B);

    // events posted after the owner is released are dropped, so the machine
    // does not toggle back to STATE_A
    owner.reset();
    machine->Schedule(EVENT_GO);
    DrainResidentThread();
    EXPECT_EQ(machine->GetCurrentState(), STATE_B);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
