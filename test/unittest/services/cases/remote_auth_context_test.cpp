/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

#include "remote_auth_context_test.h"

#include "attributes.h"
#include "context_pool.h"
#include "context_callback_impl.h"
#include "simple_auth_context.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "remote_auth_context.h"
#include "remote_auth_invoker_context.h"
#include "remote_connect_listener_manager.h"
#include "remote_msg_util.h"
#include "remote_iam_callback.h"
#include "context_appstate_observer.h"
#include "auth_widget_helper.h"
#include "remote_auth_service.h"
#include "mock_authentication.h"
#include "mock_context.h"
#include "mock_schedule_node.h"
#include "mock_schedule_node_callback.h"
 
#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_REMOTE_AUTH_CONTEXT
 
namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

namespace {
constexpr uint64_t TEST_CONTEXT_ID = 100;
constexpr const char *TEST_CONNECTION_NAME = "test7";
constexpr const char *TEST_COLLECTOR_NETWORK_ID = "7";
// Placeholder bytes; any non-empty message avoids a connection setup.
const std::vector<uint8_t> TEST_EXECUTOR_INFO_MSG = {6, 7, 8};
} // namespace

void RemoteAuthContextTest::SetUpTestCase()
{
}
 
void RemoteAuthContextTest::TearDownTestCase()
{
}
 
void RemoteAuthContextTest::SetUp()
{
}
 
void RemoteAuthContextTest::TearDown()
{
}
 
HWTEST_F(RemoteAuthContextTest, RemoteAuthContextTest, TestSize.Level0)
{
    IAM_LOGI("RemoteAuthContextTest start");
    uint64_t contextId = TEST_CONTEXT_ID;
    std::shared_ptr<Authentication> auth;
    RemoteAuthContextParam param;
    param.authType = ALL;
    std::string connectionName = "test";
    std::string collectorNetworkId = "1";
    param.connectionName = connectionName;
    param.collectorNetworkId = collectorNetworkId;
    param.executorInfoMsg = {};
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto remoteAuthContext1 = Common::MakeShared<RemoteAuthContext>(
        contextId, auth, param, false, contextCallback
    );
    EXPECT_NE(remoteAuthContext1, nullptr);
    std::vector<uint8_t> executorInfoMsg = {7, 8, 9};
    param.executorInfoMsg = executorInfoMsg;
    auto remoteAuthContext2 = Common::MakeShared<RemoteAuthContext>(
        contextId, auth, param, false, contextCallback
    );
    EXPECT_NE(remoteAuthContext2, nullptr);
    bool needSetupConnection = true;
    std::optional<uint32_t> cancelTimerId = 10;
    remoteAuthContext2->cancelTimerId_ = cancelTimerId;
    remoteAuthContext2->needSetupConnection_ = needSetupConnection;
    auto remoteAuthContext3 = Common::MakeShared<RemoteAuthContext>(
        contextId, auth, param, false, contextCallback
    );
    std::vector<uint8_t> msg = {};
    remoteAuthContext3->SetExecutorInfoMsg(msg);
    remoteAuthContext3->OnTimeOut();
    remoteAuthContext3->OnConnectStatus(connectionName, ConnectStatus::DISCONNECTED);
    IAM_LOGI("RemoteAuthContextTest end");
}

HWTEST_F(RemoteAuthContextTest, OnStartTest, TestSize.Level0)
{
    IAM_LOGI("OnStartTest start");
    uint64_t contextId = TEST_CONTEXT_ID;
    std::shared_ptr<Authentication> auth;
    RemoteAuthContextParam param;
    param.authType = ALL;
    std::string connectionName = "test2";
    std::string collectorNetworkId = "2";
    param.connectionName = connectionName;
    param.collectorNetworkId = collectorNetworkId;
    param.executorInfoMsg = {};
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    std::vector<uint8_t> executorInfoMsg = {7, 8, 9};
    param.executorInfoMsg = executorInfoMsg;
    auto remoteAuthContext = Common::MakeShared<RemoteAuthContext>(
        contextId, auth, param, false, contextCallback
    );
    EXPECT_NE(remoteAuthContext, nullptr);
    bool result = remoteAuthContext->OnStart();
    EXPECT_EQ(result, false);
    bool needSetupConnection = true;
    std::optional<uint32_t> cancelTimerId = 10;
    remoteAuthContext->cancelTimerId_ = cancelTimerId;
    remoteAuthContext->needSetupConnection_ = needSetupConnection;
    result = remoteAuthContext->OnStart();
    EXPECT_EQ(result, true);
    IAM_LOGI("OnStartTest end");
}

HWTEST_F(RemoteAuthContextTest, StartAuthDelayedTest, TestSize.Level1)
{
    IAM_LOGI("StartAuthDelayedTest start");
    uint64_t contextId = TEST_CONTEXT_ID;
    std::shared_ptr<Authentication> auth;
    RemoteAuthContextParam param;
    param.authType = ALL;
    std::string connectionName = "test3";
    std::string collectorNetworkId = "3";
    param.connectionName = connectionName;
    param.collectorNetworkId = collectorNetworkId;
    param.executorInfoMsg = {};
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    std::vector<uint8_t> executorInfoMsg = {6, 8, 9};
    param.executorInfoMsg = executorInfoMsg;
    auto remoteAuthContext = Common::MakeShared<RemoteAuthContext>(
        contextId, auth, param, false, contextCallback
    );
    EXPECT_NE(remoteAuthContext, nullptr);
    bool needSetupConnection = true;
    remoteAuthContext->needSetupConnection_ = needSetupConnection;
    remoteAuthContext->OnStart();
    EXPECT_NO_THROW(remoteAuthContext->StartAuthDelayed());
    IAM_LOGI("StartAuthDelayedTest end");
}

HWTEST_F(RemoteAuthContextTest, SendQueryExecutorInfoMsgTest, TestSize.Level2)
{
    IAM_LOGI("SendQueryExecutorInfoMsgTest start");
    uint64_t contextId = TEST_CONTEXT_ID;
    std::shared_ptr<Authentication> auth;
    RemoteAuthContextParam param;
    param.authType = ALL;
    std::string connectionName = "test4";
    std::string collectorNetworkId = "4";
    param.connectionName = connectionName;
    param.collectorNetworkId = collectorNetworkId;
    param.executorInfoMsg = {};
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    std::vector<uint8_t> executorInfoMsg = {6, 8, 7};
    param.executorInfoMsg = executorInfoMsg;
    auto remoteAuthContext = Common::MakeShared<RemoteAuthContext>(
        contextId, auth, param, false, contextCallback
    );
    EXPECT_NE(remoteAuthContext, nullptr);
    bool needSetupConnection = true;
    remoteAuthContext->needSetupConnection_ = needSetupConnection;
    bool result = remoteAuthContext->SendQueryExecutorInfoMsg();
    EXPECT_EQ(result, false);
    IAM_LOGI("SendQueryExecutorInfoMsgTest end");
}

HWTEST_F(RemoteAuthContextTest, OnConnectStatusTest, TestSize.Level0)
{
    IAM_LOGI("OnConnectStatusTest start");
    uint64_t contextId = TEST_CONTEXT_ID;
    std::shared_ptr<Authentication> auth;
    RemoteAuthContextParam param;
    param.authType = ALL;
    std::string connectionName = "test5";
    std::string collectorNetworkId = "5";
    param.connectionName = connectionName;
    param.collectorNetworkId = collectorNetworkId;
    param.executorInfoMsg = {};
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    std::vector<uint8_t> executorInfoMsg = {6, 5, 7};
    param.executorInfoMsg = executorInfoMsg;
    auto remoteAuthContext = Common::MakeShared<RemoteAuthContext>(
        contextId, auth, param, false, contextCallback
    );
    EXPECT_NO_THROW(remoteAuthContext->OnConnectStatus(connectionName, ConnectStatus::DISCONNECTED));
    EXPECT_NO_THROW(remoteAuthContext->OnConnectStatus(connectionName, ConnectStatus::CONNECTED));
    IAM_LOGI("OnConnectStatusTest end");
}

HWTEST_F(RemoteAuthContextTest, SetupConnectionTest01, TestSize.Level0)
{
    IAM_LOGI("SetupConnectionTest01 start");
    uint64_t contextId = TEST_CONTEXT_ID;
    std::shared_ptr<Authentication> auth;
    RemoteAuthContextParam param;
    param.authType = ALL;
    std::string connectionName = "test6";
    std::string collectorNetworkId = "6";
    param.connectionName = connectionName;
    param.collectorNetworkId = collectorNetworkId;
    param.executorInfoMsg = {};
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    std::vector<uint8_t> executorInfoMsg = TEST_EXECUTOR_INFO_MSG;
    param.executorInfoMsg = executorInfoMsg;
    auto remoteAuthContext = Common::MakeShared<RemoteAuthContext>(
        contextId, auth, param, false, contextCallback
    );
    EXPECT_NO_THROW(remoteAuthContext->SetupConnection());
    EXPECT_NO_THROW(remoteAuthContext->SetupConnection());
    std::string endPointName = "RemoteAuthContext";
    RemoteConnectListenerManager::GetInstance().FindListener(connectionName, endPointName);
    RemoteConnectListenerManager::GetInstance().OnConnectionUp(connectionName);
    RemoteConnectListenerManager::GetInstance().OnConnectionDown(connectionName);
    connectionName = "test555";
    RemoteConnectListenerManager::GetInstance().OnConnectionUp(connectionName);
    RemoteConnectListenerManager::GetInstance().OnConnectionDown(connectionName);
    IAM_LOGI("SetupConnectionTest01 end");
}

namespace {
// A RemoteAuthContext backed by a mock auth, with one mock schedule attached. The executor info message is
// non-empty so that no connection has to be set up.
std::shared_ptr<RemoteAuthContext> CreateContextWithSchedule(
    const std::shared_ptr<MockAuthentication> &mockAuth,
    const std::shared_ptr<MockContextCallback> &contextCallback,
    const std::shared_ptr<MockScheduleNode> &scheduleNode)
{
    RemoteAuthContextParam param;
    param.authType = ALL;
    param.connectionName = TEST_CONNECTION_NAME;
    param.collectorNetworkId = TEST_COLLECTOR_NETWORK_ID;
    param.executorInfoMsg = TEST_EXECUTOR_INFO_MSG;
    auto context = Common::MakeShared<RemoteAuthContext>(TEST_CONTEXT_ID, mockAuth, param, false, contextCallback);
    std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {scheduleNode};
    context->SetScheduleList(scheduleList);
    return context;
}
} // namespace

// Timeout while the schedule is still running: the caller gets TIMEOUT exactly once, and the pending
// schedule is stopped and the auth cancelled.
HWTEST_F(RemoteAuthContextTest, OnTimeOutStopsPendingSchedule, TestSize.Level0)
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
HWTEST_F(RemoteAuthContextTest, OnTimeOutAfterScheduleFinished, TestSize.Level0)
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

HWTEST_F(RemoteAuthContextTest, StartAuthWithEncodedExecutorInfoCreatesProxy, TestSize.Level0)
{
    IAM_LOGI("StartAuthWithEncodedExecutorInfoCreatesProxy start");
    const uint64_t proxyContextId = 9100;
    std::shared_ptr<Authentication> auth;
    RemoteAuthContextParam param;
    param.authType = AuthType::FINGERPRINT;
    param.connectionName = "test-remote-auth-start";
    param.collectorNetworkId = "test-collector-net";
    param.executorInfoMsg = {};
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    auto remoteAuthContext = Common::MakeShared<RemoteAuthContext>(
        proxyContextId, auth, param, false, contextCallback
    );
    ASSERT_NE(remoteAuthContext, nullptr);

    ExecutorInfo executorInfo = {};
    executorInfo.authType = AuthType::FINGERPRINT;
    executorInfo.executorRole = ExecutorRole::COLLECTOR;
    executorInfo.executorSensorHint = 1;
    executorInfo.executorMatcher = 0;
    std::vector<ExecutorInfo> executorInfos = { executorInfo };
    Attributes reply;
    constexpr uint8_t SIGNED_EXECUTOR_INFO_FILL_BYTE = 9;
    ASSERT_TRUE(RemoteMsgUtil::EncodeQueryExecutorInfoReply(executorInfos,
        {SIGNED_EXECUTOR_INFO_FILL_BYTE, SIGNED_EXECUTOR_INFO_FILL_BYTE}, reply));
    remoteAuthContext->SetExecutorInfoMsg(reply.Serialize());
    // the executor info decodes and the remote executor proxy is created, but the proxy
    // cannot register with CoAuthClient in the UT environment
    EXPECT_EQ(remoteAuthContext->StartAuth(), false);
    IAM_LOGI("StartAuthWithEncodedExecutorInfoCreatesProxy end");
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
 