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

#include "local_remote_auth_context.h"

#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "mock_authentication.h"
#include "mock_context.h"
#include "mock_schedule_node.h"
#include "mock_schedule_node_callback.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class LocalRemoteAuthContextTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void LocalRemoteAuthContextTest::SetUpTestCase()
{
}

void LocalRemoteAuthContextTest::TearDownTestCase()
{
}

void LocalRemoteAuthContextTest::SetUp()
{
}

void LocalRemoteAuthContextTest::TearDown()
{
}

namespace {
constexpr uint64_t TEST_CONTEXT_ID = 100;
// A LocalRemoteAuthContext backed by a mock auth, with one mock schedule attached.
std::shared_ptr<LocalRemoteAuthContext> CreateContextWithSchedule(
    const std::shared_ptr<MockAuthentication> &mockAuth,
    const std::shared_ptr<MockContextCallback> &contextCallback,
    const std::shared_ptr<MockScheduleNode> &scheduleNode)
{
    LocalRemoteAuthContextParam param;
    param.collectorNetworkId = "1";
    auto context = Common::MakeShared<LocalRemoteAuthContext>(
        TEST_CONTEXT_ID, mockAuth, param, false, contextCallback);
    std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {scheduleNode};
    context->SetScheduleList(scheduleList);
    return context;
}
} // namespace

// Timeout while the schedule is still running: the caller gets TIMEOUT exactly once, and the pending
// schedule is stopped and the auth cancelled.
HWTEST_F(LocalRemoteAuthContextTest, OnTimeOutStopsPendingSchedule, TestSize.Level0)
{
    auto mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Cancel()).Times(Exactly(1)).WillOnce([]() {
        return true;
    });
    auto contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(ResultCode::TIMEOUT, _)).Times(Exactly(1));
    auto scheduleNode = MockScheduleNode::CreateWithScheduleId(1);
    ASSERT_NE(scheduleNode, nullptr);
    EXPECT_CALL(*scheduleNode, GetCurrentScheduleState())
        .WillRepeatedly(Return(ScheduleNode::S_AUTH_PROCESSING));
    auto scheduleCallback = std::shared_ptr<ScheduleNodeCallback>(MockScheduleNodeCallback::Create());
    EXPECT_CALL(*scheduleNode, GetScheduleCallback()).WillRepeatedly(Return(scheduleCallback));
    EXPECT_CALL(*scheduleNode, StopSchedule()).Times(Exactly(1));

    auto context = CreateContextWithSchedule(mockAuth, contextCallback, scheduleNode);
    ASSERT_NE(context, nullptr);
    context->OnTimeOut();
}

// Timeout that lost the race against the schedule's own completion: the result was delivered already
// and nothing is left to stop, so no second result goes out; the cancel lands as an atomic no-op.
HWTEST_F(LocalRemoteAuthContextTest, OnTimeOutAfterScheduleFinished, TestSize.Level0)
{
    auto mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Cancel()).Times(Exactly(1)).WillOnce([]() {
        return true;
    });
    auto contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(Exactly(1));
    auto scheduleNode = MockScheduleNode::CreateWithScheduleId(1);
    ASSERT_NE(scheduleNode, nullptr);
    EXPECT_CALL(*scheduleNode, GetCurrentScheduleState()).WillRepeatedly(Return(ScheduleNode::S_END));
    auto scheduleCallback = std::shared_ptr<ScheduleNodeCallback>(MockScheduleNodeCallback::Create());
    EXPECT_CALL(*scheduleNode, GetScheduleCallback()).WillRepeatedly(Return(scheduleCallback));
    EXPECT_CALL(*scheduleNode, StopSchedule()).Times(1);

    auto context = CreateContextWithSchedule(mockAuth, contextCallback, scheduleNode);
    ASSERT_NE(context, nullptr);
    context->NotifyResult(ResultCode::SUCCESS, "test schedule finished");
    context->OnTimeOut();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
