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

#include <cstdint>
#include <memory>
#include <set>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "context_pool.h"
#include "iam_common_defines.h"
#include "mock_context.h"
#include "mock_schedule_node.h"
#include "thread_handler.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// barrier: everything the pool posted to the resident thread has finished
void DrainPoolThread()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    handler->EnsureTask([]() {});
}

std::shared_ptr<Context> MakePoolContext(uint64_t contextId, bool canStart)
{
    auto context = MockContext::CreateWithContextId(contextId);
    if (context != nullptr) {
        auto mock = std::static_pointer_cast<MockContext>(context);
        ON_CALL(*mock, CanStart(_)).WillByDefault(Return(canStart));
    }
    return context;
}
} // namespace

class ContextPoolImplTest : public testing::Test {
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
        for (uint64_t id : usedIds_) {
            ContextPool::Instance().Delete(id);
        }
        DrainPoolThread();
    }

    void Track(uint64_t id)
    {
        usedIds_.push_back(id);
    }

    std::vector<uint64_t> usedIds_;
};

HWTEST_F(ContextPoolImplTest, ScheduleRunningAndWaitingContexts, TestSize.Level0)
{
    const uint64_t runningId = 9101;
    const uint64_t waitingId = 9102;
    constexpr size_t expectedPooledContextCount = 2U;
    Track(runningId);
    Track(waitingId);
    auto running = MakePoolContext(runningId, true);
    auto waiting = MakePoolContext(waitingId, false);
    ASSERT_NE(running, nullptr);
    ASSERT_NE(waiting, nullptr);
    ON_CALL(*std::static_pointer_cast<MockContext>(running), GetContextType())
        .WillByDefault(Return(ContextType::CONTEXT_SIMPLE_AUTH));
    ON_CALL(*std::static_pointer_cast<MockContext>(waiting), GetContextType())
        .WillByDefault(Return(ContextType::CONTEXT_SIMPLE_AUTH));

    EXPECT_TRUE(ContextPool::Instance().Schedule(running));
    DrainPoolThread();
    // the admitted context is running and visible through every selector
    EXPECT_FALSE(ContextPool::Instance().Select(runningId).expired());
    EXPECT_EQ(ContextPool::Instance().SelectAll().size(), 1U);

    // the second request cannot start beside the running one and stays queued
    EXPECT_TRUE(ContextPool::Instance().Schedule(waiting));
    auto all = ContextPool::Instance().SelectAll();
    EXPECT_EQ(all.size(), expectedPooledContextCount);
    EXPECT_EQ(ContextPool::Instance().Select(ContextType::CONTEXT_SIMPLE_AUTH).size(), expectedPooledContextCount);
    // a type nobody scheduled for yields nothing
    EXPECT_TRUE(ContextPool::Instance().Select(ContextType::CONTEXT_ENROLL).empty());
    // the waiting context is still discoverable by id
    EXPECT_FALSE(ContextPool::Instance().Select(waitingId).expired());

    // deleting the waiting context removes it straight from the queue
    EXPECT_TRUE(ContextPool::Instance().Delete(waitingId));
    EXPECT_EQ(ContextPool::Instance().SelectAll().size(), 1U);
    EXPECT_TRUE(ContextPool::Instance().Select(waitingId).expired());
}

HWTEST_F(ContextPoolImplTest, CancelAllCancelsRunningAndWaitingContexts, TestSize.Level0)
{
    const uint64_t runningId = 9103;
    const uint64_t waitingId = 9104;
    Track(runningId);
    Track(waitingId);
    auto running = MakePoolContext(runningId, true);
    auto waiting = MakePoolContext(waitingId, false);
    ASSERT_NE(running, nullptr);
    ASSERT_NE(waiting, nullptr);
    EXPECT_TRUE(ContextPool::Instance().Schedule(running));
    DrainPoolThread();
    EXPECT_TRUE(ContextPool::Instance().Schedule(waiting));

    // one running and one waiting context: both ids are collected and cancelled
    EXPECT_NO_THROW(ContextPool::Instance().CancelAll());
    DrainPoolThread();
    // cancel only requests a stop; the contexts stay pooled until deleted
    EXPECT_FALSE(ContextPool::Instance().Select(runningId).expired());
    EXPECT_FALSE(ContextPool::Instance().Select(waitingId).expired());
}

HWTEST_F(ContextPoolImplTest, RegisterScheduleAndLookupByScheduleId, TestSize.Level0)
{
    const uint64_t contextId = 9105;
    const uint64_t scheduleId = 4105;
    constexpr uint64_t unregisteredScheduleOffset = 2;
    Track(contextId);
    auto context = MockContext::CreateContextWithScheduleNode(contextId,
        std::set<uint64_t>({scheduleId}));
    ASSERT_NE(context, nullptr);
    EXPECT_TRUE(ContextPool::Instance().Schedule(context));
    DrainPoolThread();

    // registered schedule resolves to the node held by the context
    ContextPool::Instance().RegisterSchedule(scheduleId, contextId);
    auto node = ContextPool::Instance().SelectScheduleNodeByScheduleId(scheduleId);
    EXPECT_NE(node, nullptr);
    EXPECT_EQ(node->GetScheduleId(), scheduleId);

    // an unregistered schedule id is answered with null
    EXPECT_EQ(ContextPool::Instance().SelectScheduleNodeByScheduleId(scheduleId + 1), nullptr);
    // register against a pooled id, then delete the context: the lookup expires to null
    ContextPool::Instance().RegisterSchedule(scheduleId + unregisteredScheduleOffset, contextId);
    EXPECT_TRUE(ContextPool::Instance().Delete(contextId));
    usedIds_.clear(); // already removed
    EXPECT_EQ(ContextPool::Instance().SelectScheduleNodeByScheduleId(scheduleId + unregisteredScheduleOffset),
        nullptr);
}

HWTEST_F(ContextPoolImplTest, GetNewContextIdIsUsableAndFresh, TestSize.Level0)
{
    auto id = ContextPool::GetNewContextId();
    EXPECT_NE(id, static_cast<uint64_t>(BAD_CONTEXT_ID));
    // a fresh id must not collide with anything already pooled
    EXPECT_TRUE(ContextPool::Instance().Select(id).expired());

    // schedule a context and ask again: the new id still differs from the pooled one
    const uint64_t runningId = 9106;
    Track(runningId);
    auto running = MakePoolContext(runningId, true);
    ASSERT_NE(running, nullptr);
    EXPECT_TRUE(ContextPool::Instance().Schedule(running));
    auto another = ContextPool::GetNewContextId();
    EXPECT_NE(another, runningId);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
