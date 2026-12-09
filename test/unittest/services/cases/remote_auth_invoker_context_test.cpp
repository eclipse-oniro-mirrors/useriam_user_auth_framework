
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

#include "remote_auth_invoker_context_test.h"

#include "attributes.h"
#include "context_pool.h"
#include "context_callback_impl.h"
#include "simple_auth_context.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "remote_auth_context.h"
#include "remote_auth_invoker_context.h"
#include "remote_iam_callback.h"
#include "context_appstate_observer.h"
#include "auth_widget_helper.h"
#include "remote_auth_service.h"
#include "local_udid_guard.h"
#include "mock_context.h"
#include "mock_user_auth_engine.h"
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include "device_manager_util.h"
#include "mock_resource_node.h"
#include "remote_message.h"
#include "resource_node_pool.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_REMOTE_AUTH_INVOKER_CONTEXT

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

void RemoteAuthInvokerContextTest::SetUpTestCase()
{
}

void RemoteAuthInvokerContextTest::TearDownTestCase()
{
}

void RemoteAuthInvokerContextTest::SetUp()
{
}

void RemoteAuthInvokerContextTest::TearDown()
{
    MockUserAuthEngine::Holder::GetInstance().Reset();
}

HWTEST_F(RemoteAuthInvokerContextTest, OnStartTest, TestSize.Level1)
{
    IAM_LOGI("OnStartTest start");
    uint64_t contextId = 100;
    AuthParamInner authParam = {};
    RemoteAuthInvokerContextParam param = {};
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto remoteAuthInvokerContext = Common::MakeShared<RemoteAuthInvokerContext>(
        contextId, authParam, param, contextCallback
    );
    EXPECT_NO_THROW(remoteAuthInvokerContext->OnStart());
    IAM_LOGI("OnStartTest end");
}

HWTEST_F(RemoteAuthInvokerContextTest, OnMessageTest, TestSize.Level1)
{
    IAM_LOGI("OnMessageTest start");
    uint64_t contextId = 100;
    AuthParamInner authParam = {};
    RemoteAuthInvokerContextParam param = {};
    std::string connectionName = "test5";
    std::string collectorNetworkId = "5";
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto remoteAuthInvokerContext = Common::MakeShared<RemoteAuthInvokerContext>(
        contextId, authParam, param, contextCallback
    );
    std::string srcEndPoint = "start";
    auto request = Common::MakeShared<Attributes>();
    auto reply = Common::MakeShared<Attributes>();
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_REMOTE_AUTH_TIP);
    EXPECT_NO_THROW(remoteAuthInvokerContext->OnMessage(connectionName, srcEndPoint, request, reply));
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_REMOTE_AUTH_RESULT);
    EXPECT_NO_THROW(remoteAuthInvokerContext->OnMessage(connectionName, srcEndPoint, request, reply));
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, START_REMOTE_AUTH);
    std::optional<uint32_t> cancelTimerId = 10;
    remoteAuthInvokerContext->cancelTimerId_ = cancelTimerId;
    EXPECT_NO_THROW(remoteAuthInvokerContext->OnMessage(connectionName, srcEndPoint, request, reply));
    IAM_LOGI("OnMessageTest end");
}

HWTEST_F(RemoteAuthInvokerContextTest, OnConnectStatusTest, TestSize.Level1)
{
    IAM_LOGI("OnConnectStatusTest start");
    uint64_t contextId = 100;
    AuthParamInner authParam = {};
    RemoteAuthInvokerContextParam param = {};
    std::string connectionName = "test6";
    std::string collectorNetworkId = "6";
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto remoteAuthInvokerContext = Common::MakeShared<RemoteAuthInvokerContext>(
        contextId, authParam, param, contextCallback
    );
    EXPECT_NO_THROW(remoteAuthInvokerContext->OnConnectStatus(connectionName, ConnectStatus::DISCONNECTED));
    EXPECT_NO_THROW(remoteAuthInvokerContext->OnConnectStatus(connectionName, ConnectStatus::CONNECTED));
    IAM_LOGI("OnConnectStatusTest end");
}

HWTEST_F(RemoteAuthInvokerContextTest, ProcAuthResultMsgInnerTest, TestSize.Level1)
{
    IAM_LOGI("ProcAuthResultMsgInner start");
    uint64_t contextId = 100;
    AuthParamInner authParam = {};
    RemoteAuthInvokerContextParam param = {};
    std::string connectionName = "test7";
    std::string collectorNetworkId = "7";
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto remoteAuthInvokerContext = Common::MakeShared<RemoteAuthInvokerContext>(
        contextId, authParam, param, contextCallback
    );
    auto message = Common::MakeShared<Attributes>();
    message->SetInt32Value(Attributes::ATTR_RESULT, ResultCode::GENERAL_ERROR);
    message->SetInt32Value(Attributes::ATTR_SIGNED_AUTH_RESULT, true);
    int32_t resultCode;
    Attributes attr;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAuthResultFromMessage(_, _, _))
        .WillOnce([](const std::string &remoteUdid, const std::vector<uint8_t> &message,
            HdiAuthResultInfo &authResultInfo) {
                authResultInfo.result = ResultCode::FAIL;
                return 0;
            })
        .WillOnce([](const std::string &remoteUdid, const std::vector<uint8_t> &message,
            HdiAuthResultInfo &authResultInfo) {
                authResultInfo.result = ResultCode::LOCKED;
                return 0;
            })
        .WillRepeatedly([](const std::string &remoteUdid, const std::vector<uint8_t> &message,
            HdiAuthResultInfo &authResultInfo) {
                authResultInfo.result = ResultCode::SUCCESS;
                return 0;
            });
    EXPECT_NO_THROW(remoteAuthInvokerContext->ProcAuthResultMsgInner(*message, resultCode, attr));
    EXPECT_NO_THROW(remoteAuthInvokerContext->ProcAuthResultMsgInner(*message, resultCode, attr));
    EXPECT_NO_THROW(remoteAuthInvokerContext->ProcAuthResultMsgInner(*message, resultCode, attr));
    IAM_LOGI("ProcAuthResultMsgInner end");
}

namespace {
constexpr uint32_t TEST_VERIFIER_TOKEN_ID = 111;
constexpr uint32_t TEST_COLLECTOR_TOKEN_ID = 222;
constexpr uint64_t TEST_REMOTE_CONTEXT_ID = 9527;
constexpr uint64_t TEST_MATCHING_NODE_INDEX = 8200;
constexpr int32_t TEST_LOCAL_USER_ID = 100;
constexpr uint64_t TEST_CONTEXT_ID = 300;

RemoteAuthInvokerContextParam MakeParam(const std::string &tag)
{
    RemoteAuthInvokerContextParam param;
    param.connectionName = "test-invoker-conn-" + tag;
    param.verifierNetworkId = "verifier-net";
    param.collectorNetworkId = "collector-net";
    param.tokenId = TEST_VERIFIER_TOKEN_ID;
    param.collectorTokenId = TEST_COLLECTOR_TOKEN_ID;
    param.callerName = "test-caller";
    param.callerType = 1;
    return param;
}

std::shared_ptr<RemoteAuthInvokerContext> MakeContext(const std::string &tag,
    const std::shared_ptr<ContextCallback> &callback)
{
    AuthParamInner authParam = {};
    authParam.userId = TEST_LOCAL_USER_ID;
    authParam.authType = AuthType::FINGERPRINT;
    authParam.authTrustLevel = ATL1;
    return Common::MakeShared<RemoteAuthInvokerContext>(TEST_CONTEXT_ID, authParam, MakeParam(tag), callback);
}
} // namespace

class RemoteAuthInvokerContextScenariosTest : public RemoteAuthInvokerContextTest {
public:
    void SetUp() override
    {
        RemoteAuthInvokerContextTest::SetUp();
        engine_ = MockUserAuthEngine::Holder::GetInstance().Get();
        ASSERT_NE(engine_, nullptr);
        callback_ = Common::MakeShared<MockContextCallback>();
        ASSERT_NE(callback_, nullptr);
    }

    void TearDown() override
    {
        RemoteAuthInvokerContextTest::TearDown();
        if (nodeInserted_) {
            ResourceNodePool::Instance().Delete(nodeIndex_);
        }
    }

    std::shared_ptr<MockUserAuthEngine> engine_ = nullptr;
    std::shared_ptr<MockContextCallback> callback_ = nullptr;
    uint64_t nodeIndex_ = 0;
    bool nodeInserted_ = false;
};

HWTEST_F(RemoteAuthInvokerContextScenariosTest, OnMessageDispatchesTipAndResultMessages, TestSize.Level0)
{
    auto context = MakeContext("msg", callback_);
    ASSERT_NE(context, nullptr);
    auto reply = Common::MakeShared<Attributes>();
    ASSERT_NE(reply, nullptr);
    int32_t replyCode = ResultCode::GENERAL_ERROR;

    // message without a type is refused
    auto noType = Common::MakeShared<Attributes>();
    ASSERT_NE(noType, nullptr);
    EXPECT_NO_THROW(context->OnMessage("any-conn", "test-endpoint", noType, reply));
    EXPECT_FALSE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));

    // unknown type is refused
    noType->SetInt32Value(Attributes::ATTR_MSG_TYPE, -1);
    EXPECT_NO_THROW(context->OnMessage("any-conn", "test-endpoint", noType, reply));
    EXPECT_FALSE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));

    // tip message without dest role fails, and the reply stays empty
    auto tip = Common::MakeShared<Attributes>();
    ASSERT_NE(tip, nullptr);
    tip->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::SEND_REMOTE_AUTH_TIP);
    context->OnMessage("any-conn", "test-endpoint", tip, reply);
    EXPECT_FALSE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));

    // tip message without tip info fails
    tip->SetInt32Value(Attributes::ATTR_DEST_ROLE, ExecutorRole::COLLECTOR);
    context->OnMessage("any-conn", "test-endpoint", tip, reply);
    EXPECT_FALSE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));

    // full tip message is forwarded to the callback and acknowledged
    tip->SetInt32Value(Attributes::ATTR_TIP_INFO, 7);
    EXPECT_CALL(*callback_, OnAcquireInfo(ExecutorRole::COLLECTOR, 7, _)).Times(Exactly(1));
    context->OnMessage("any-conn", "test-endpoint", tip, reply);
    EXPECT_TRUE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));
    EXPECT_EQ(replyCode, ResultCode::SUCCESS);
}

HWTEST_F(RemoteAuthInvokerContextScenariosTest, ProcAuthTipMsgRefusesNullCallback, TestSize.Level0)
{
    // context created without a callback: the tip cannot be forwarded
    auto context = MakeContext("nullcb", nullptr);
    ASSERT_NE(context, nullptr);
    auto message = Common::MakeShared<Attributes>();
    ASSERT_NE(message, nullptr);
    message->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::SEND_REMOTE_AUTH_TIP);
    message->SetInt32Value(Attributes::ATTR_DEST_ROLE, ExecutorRole::COLLECTOR);
    message->SetInt32Value(Attributes::ATTR_TIP_INFO, 7);
    auto reply = Common::MakeShared<Attributes>();
    ASSERT_NE(reply, nullptr);
    context->OnMessage("any-conn", "test-endpoint", message, reply);
    int32_t replyCode = ResultCode::SUCCESS;
    EXPECT_FALSE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));
}

namespace {
// A result message that carries a signed payload; the engine decides what it means.
std::shared_ptr<Attributes> MakeResultMessage()
{
    auto message = Common::MakeShared<Attributes>();
    if (message != nullptr) {
        message->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::SEND_REMOTE_AUTH_RESULT);
        message->SetInt32Value(Attributes::ATTR_RESULT, ResultCode::SUCCESS);
        message->SetUint8ArrayValue(Attributes::ATTR_SIGNED_AUTH_RESULT, {9, 9});
    }
    return message;
}

std::shared_ptr<Attributes> DeliverResultMessage(const std::shared_ptr<RemoteAuthInvokerContext> &context)
{
    auto message = MakeResultMessage();
    auto reply = Common::MakeShared<Attributes>();
    if (message != nullptr && reply != nullptr) {
        context->OnMessage("any-conn", "test-endpoint", message, reply);
    }
    return reply;
}
} // namespace

// Every scenario uses its own context: delivering a result finishes the context.
HWTEST_F(RemoteAuthInvokerContextScenariosTest, ProcAuthResultMsgWithoutResultCodeIsRejected, TestSize.Level0)
{
    auto context = MakeContext("result-empty", callback_);
    ASSERT_NE(context, nullptr);
    auto reply = Common::MakeShared<Attributes>();
    ASSERT_NE(reply, nullptr);
    auto message = Common::MakeShared<Attributes>();
    ASSERT_NE(message, nullptr);
    message->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::SEND_REMOTE_AUTH_RESULT);
    context->OnMessage("any-conn", "test-endpoint", message, reply);
    int32_t replyCode = ResultCode::SUCCESS;
    EXPECT_FALSE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));
}

HWTEST_F(RemoteAuthInvokerContextScenariosTest, ProcAuthResultMsgEngineFailureLeavesReplyEmpty, TestSize.Level0)
{
    auto context = MakeContext("engine-fail", callback_);
    ASSERT_NE(context, nullptr);
    ON_CALL(*engine_, GetAuthResultFromMessage(_, _, _)).WillByDefault(Return(ResultCode::GENERAL_ERROR));
    auto reply = DeliverResultMessage(context);
    ASSERT_NE(reply, nullptr);
    int32_t replyCode = ResultCode::SUCCESS;
    EXPECT_FALSE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));
}

HWTEST_F(RemoteAuthInvokerContextScenariosTest, ProcAuthResultMsgParsesEngineReply, TestSize.Level0)
{
    auto context = MakeContext("engine-ok", callback_);
    ASSERT_NE(context, nullptr);
    ON_CALL(*engine_, GetAuthResultFromMessage(_, _, _))
        .WillByDefault([](const std::string &, const std::vector<uint8_t> &, EngAuthResultInfo &info) {
            info.result = ResultCode::SUCCESS;
            info.lockoutDuration = 10;
            info.remainAttempts = 4;
            info.token = {7, 8};
            info.userId = TEST_LOCAL_USER_ID;
            return ResultCode::SUCCESS;
        });
    // Attributes has no copy assignment, so SaveArg cannot be used: keep a re-parsed copy.
    std::shared_ptr<Attributes> notified;
    EXPECT_CALL(*callback_, OnResult(ResultCode::SUCCESS, _)).Times(Exactly(1))
        .WillOnce([&notified](int32_t, const Attributes &attr) {
            notified = Common::MakeShared<Attributes>(attr.Serialize());
        });
    auto reply = DeliverResultMessage(context);
    ASSERT_NE(reply, nullptr);
    int32_t replyCode = ResultCode::GENERAL_ERROR;
    EXPECT_TRUE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));
    EXPECT_EQ(replyCode, ResultCode::SUCCESS);
    ASSERT_NE(notified, nullptr);
    bool tokenFromRemote = false;
    EXPECT_TRUE(notified->GetBoolValue(Attributes::ATTR_TOKEN_FROM_REMOTE_DEVICE, tokenFromRemote));
    EXPECT_TRUE(tokenFromRemote);
}

HWTEST_F(RemoteAuthInvokerContextScenariosTest, ProcAuthResultMsgParsesEngineFailReply, TestSize.Level0)
{
    auto context = MakeContext("engine-fail-result", callback_);
    ASSERT_NE(context, nullptr);
    // a parsed fail result only carries lockout duration and remain attempts
    ON_CALL(*engine_, GetAuthResultFromMessage(_, _, _))
        .WillByDefault([](const std::string &, const std::vector<uint8_t> &, EngAuthResultInfo &info) {
            info.result = ResultCode::FAIL;
            info.lockoutDuration = 20;
            info.remainAttempts = 2;
            return ResultCode::SUCCESS;
        });
    EXPECT_CALL(*callback_, OnResult(ResultCode::FAIL, _)).Times(Exactly(1));
    auto reply = DeliverResultMessage(context);
    ASSERT_NE(reply, nullptr);
    int32_t replyCode = ResultCode::GENERAL_ERROR;
    EXPECT_TRUE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));
}

HWTEST_F(RemoteAuthInvokerContextScenariosTest, OnConnectStatusHandlesDisconnectAndSendFailure, TestSize.Level0)
{
    auto context = MakeContext("conn", callback_);
    ASSERT_NE(context, nullptr);
    // wrong connection name is ignored
    EXPECT_NO_THROW(context->OnConnectStatus("other-conn", ConnectStatus::DISCONNECTED));
    // disconnect notifies the caller with the dedicated error
    EXPECT_CALL(*callback_, OnResult(REMOTE_DEVICE_CONNECTION_FAIL, _)).Times(Exactly(1));
    EXPECT_CALL(*callback_, SetTraceAuthFinishReason(_)).Times(Exactly(1));
    context->OnConnectStatus("test-invoker-conn-conn", ConnectStatus::DISCONNECTED);

    // connect triggers a start request whose send fails without a socket; the result was
    // already delivered above, so this notification is dropped by the exactly-once guard
    LocalUdidGuard udidGuard;
    nodeIndex_ = TEST_MATCHING_NODE_INDEX;
    auto node = std::make_shared<MockResourceNode>();
    ASSERT_NE(node, nullptr);
    ON_CALL(*node, GetExecutorIndex()).WillByDefault(Return(nodeIndex_));
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::FINGERPRINT));
    ON_CALL(*node, GetExecutorRole()).WillByDefault(Return(ExecutorRole::COLLECTOR));
    ON_CALL(*node, GetExecutorMatcher()).WillByDefault(Return(0));
    ON_CALL(*node, GetExecutorSensorHint()).WillByDefault(Return(0));
    ON_CALL(*node, GetExecutorEsl()).WillByDefault(Return(ESL1));
    ON_CALL(*node, GetExecutorPublicKey()).WillByDefault(Return(std::vector<uint8_t>({3, 4})));
    ON_CALL(*node, GetExecutorDeviceUdid()).WillByDefault(Return(std::string("test-local-udid")));
    EXPECT_TRUE(ResourceNodePool::Instance().Insert(node));
    nodeInserted_ = true;
    ON_CALL(*engine_, GetSignedExecutorInfo(_, _, _, _)).WillByDefault(Return(ResultCode::SUCCESS));
    context->OnConnectStatus("test-invoker-conn-conn", ConnectStatus::CONNECTED);
}

HWTEST_F(RemoteAuthInvokerContextScenariosTest, OnStopAndTimeoutNotifyTheCaller, TestSize.Level0)
{
    auto context = MakeContext("stop", callback_);
    ASSERT_NE(context, nullptr);
    EXPECT_CALL(*callback_, SetTraceAuthFinishReason(_)).Times(Exactly(1));
    EXPECT_CALL(*callback_, OnResult(ResultCode::CANCELED, _)).Times(Exactly(1));
    EXPECT_TRUE(context->OnStop());
    // the timeout notification arrives after completion and is swallowed
    EXPECT_NO_THROW(context->OnTimeOut());
}

HWTEST_F(RemoteAuthInvokerContextScenariosTest, SetVerifierContextIdAndGetterAreSafe, TestSize.Level0)
{
    auto context = MakeContext("misc", callback_);
    ASSERT_NE(context, nullptr);
    EXPECT_EQ(context->GetContextType(), ContextType::REMOTE_AUTH_INVOKER_CONTEXT);
    EXPECT_EQ(context->GetTokenId(), 111U);
    EXPECT_NO_THROW(context->SetVerifierContextId(TEST_REMOTE_CONTEXT_ID));
    EXPECT_NO_THROW(context->OnResult(ResultCode::SUCCESS, nullptr));
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

