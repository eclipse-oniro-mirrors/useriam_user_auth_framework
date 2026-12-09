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

#include "schedule_resource_node_listener.h"

#include <memory>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "mock_resource_node.h"
#include "mock_schedule_node.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {
class ScheduleResourceNodeListenerTest : public testing::Test {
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
    }
};

// Schedule whose collector and verifier are the given nodes; either may be null.
std::shared_ptr<MockScheduleNode> MakeSchedule(const std::shared_ptr<ResourceNode> &collector,
    const std::shared_ptr<ResourceNode> &verifier)
{
    auto node = MockScheduleNode::CreateWithScheduleId(1);
    if (node != nullptr) {
        // lambdas with an explicit return type: the proven way existing tests hand back a
        // weak_ptr from a mock (see context_pool_test.cpp), instead of Return(weak_ptr).
        ON_CALL(*node, GetCollectorExecutor()).WillByDefault(
            [collector]() -> std::weak_ptr<ResourceNode> { return collector; });
        ON_CALL(*node, GetVerifyExecutor()).WillByDefault(
            [verifier]() -> std::weak_ptr<ResourceNode> { return verifier; });
    }
    return node;
}

HWTEST_F(ScheduleResourceNodeListenerTest, OnResourceNodePoolDeleteWithNullResourceReturns, TestSize.Level0)
{
    auto schedule = MakeSchedule(nullptr, nullptr);
    ASSERT_NE(schedule, nullptr);
    ScheduleResourceNodeListener listener(schedule);
    // null resource: first guard, StopSchedule must not be reached
    EXPECT_CALL(*schedule, StopSchedule(ResultCode::GENERAL_ERROR)).Times(0);
    EXPECT_NO_THROW(listener.OnResourceNodePoolDelete(nullptr));
}

HWTEST_F(ScheduleResourceNodeListenerTest, OnResourceNodePoolDeleteWithExpiredScheduleReturns, TestSize.Level0)
{
    // Build the weak reference, then let the only owner die so weakNode_ cannot lock.
    std::weak_ptr<ScheduleNode> expired;
    {
        auto owner = MakeSchedule(nullptr, nullptr);
        ASSERT_NE(owner, nullptr);
        expired = owner;
        ASSERT_NE(expired.lock(), nullptr);
    }
    ASSERT_EQ(expired.lock(), nullptr);

    ScheduleResourceNodeListener listener(expired);
    constexpr uint64_t testExecuteIndex = 10;
    auto resource = MockResourceNode::CreateWithExecuteIndex(testExecuteIndex);
    ASSERT_NE(resource, nullptr);
    EXPECT_NO_THROW(listener.OnResourceNodePoolDelete(resource));
}

HWTEST_F(ScheduleResourceNodeListenerTest, OnResourceNodePoolDeleteStopsWhenCollectorIsDeleted, TestSize.Level0)
{
    constexpr uint64_t collectorExecuteIndex = 20;
    auto collector = MockResourceNode::CreateWithExecuteIndex(collectorExecuteIndex);
    ASSERT_NE(collector, nullptr);
    auto schedule = MakeSchedule(collector, nullptr);
    ASSERT_NE(schedule, nullptr);
    EXPECT_CALL(*schedule, StopSchedule(ResultCode::GENERAL_ERROR)).Times(Exactly(1)).WillOnce(Return(true));

    ScheduleResourceNodeListener listener(schedule);
    listener.OnResourceNodePoolDelete(collector);
}

HWTEST_F(ScheduleResourceNodeListenerTest, OnResourceNodePoolDeleteStopsWhenVerifierIsDeleted, TestSize.Level0)
{
    constexpr uint64_t verifierExecuteIndex = 30;
    auto verifier = MockResourceNode::CreateWithExecuteIndex(verifierExecuteIndex);
    ASSERT_NE(verifier, nullptr);
    auto schedule = MakeSchedule(nullptr, verifier);
    ASSERT_NE(schedule, nullptr);
    EXPECT_CALL(*schedule, StopSchedule(ResultCode::GENERAL_ERROR)).Times(Exactly(1)).WillOnce(Return(true));

    ScheduleResourceNodeListener listener(schedule);
    listener.OnResourceNodePoolDelete(verifier);
}

HWTEST_F(ScheduleResourceNodeListenerTest, OnResourceNodePoolDeleteIgnoresUnrelatedResource, TestSize.Level0)
{
    constexpr uint64_t collectorExecuteIndex = 40;
    constexpr uint64_t verifierExecuteIndex = 41;
    auto collector = MockResourceNode::CreateWithExecuteIndex(collectorExecuteIndex);
    auto verifier = MockResourceNode::CreateWithExecuteIndex(verifierExecuteIndex);
    ASSERT_NE(collector, nullptr);
    ASSERT_NE(verifier, nullptr);
    auto schedule = MakeSchedule(collector, verifier);
    ASSERT_NE(schedule, nullptr);
    // neither collector nor verifier: the schedule keeps running
    EXPECT_CALL(*schedule, StopSchedule(ResultCode::GENERAL_ERROR)).Times(0);

    ScheduleResourceNodeListener listener(schedule);
    constexpr uint64_t unrelatedExecuteIndex = 42;
    auto unrelated = MockResourceNode::CreateWithExecuteIndex(unrelatedExecuteIndex);
    ASSERT_NE(unrelated, nullptr);
    EXPECT_NO_THROW(listener.OnResourceNodePoolDelete(unrelated));
}

HWTEST_F(ScheduleResourceNodeListenerTest, InsertAndUpdateAreNoOps, TestSize.Level0)
{
    auto schedule = MakeSchedule(nullptr, nullptr);
    ASSERT_NE(schedule, nullptr);
    ScheduleResourceNodeListener listener(schedule);
    constexpr uint64_t testExecuteIndex = 50;
    auto resource = MockResourceNode::CreateWithExecuteIndex(testExecuteIndex);
    ASSERT_NE(resource, nullptr);
    // insert/update never stop the schedule
    EXPECT_CALL(*schedule, StopSchedule(ResultCode::GENERAL_ERROR)).Times(0);
    EXPECT_NO_THROW(listener.OnResourceNodePoolInsert(resource));
    EXPECT_NO_THROW(listener.OnResourceNodePoolUpdate(resource));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
