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

#include "remote_auth_service_test.h"

#include <string>

#include "attributes.h"
#include "context_pool.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "mock_ipc_common.h"
#include "remote_auth_service.h"
#include "local_udid_guard.h"
#include "remote_msg_util.h"
#include "thread_handler.h"
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include "device_manager_util.h"
#include "mock_resource_node.h"
#include "mock_user_auth_engine.h"
#include "remote_message.h"
#include "resource_node_pool.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_REMOTE_AUTH_SERVICE

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

namespace {
constexpr int32_t TEST_COLLECTOR_TOKEN_SENTINEL = 4321;
constexpr uint32_t TEST_COLLECTOR_TOKEN_ID = 12345;
constexpr uint64_t TEST_MATCHING_NODE_INDEX = 8100;
// drain passes: EnsureTask only waits out tasks posted before it, not their nested posts
constexpr int32_t DRAIN_PASSES = 3;

void DrainSerialThread()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    for (int pass = 0; pass < DRAIN_PASSES; ++pass) {
        handler->EnsureTask([]() {});
    }
}
} // namespace

void RemoteAuthServiceTest::SetUpTestCase()
{
}

void RemoteAuthServiceTest::TearDownTestCase()
{
}

void RemoteAuthServiceTest::SetUp()
{
    IpcCommon::SetSkipActiveUserIdCallerFlag(false);
}

void RemoteAuthServiceTest::TearDown()
{
    IpcCommon::SetSkipActiveUserIdCallerFlag(false);
    MockUserAuthEngine::Holder::GetInstance().Reset();
}

HWTEST_F(RemoteAuthServiceTest, ProcStartRemoteAuthRequest_InvalidUserIdFallsBackToActiveUser, TestSize.Level0)
{
    IAM_LOGI("ProcStartRemoteAuthRequest_InvalidUserIdFallsBackToActiveUser start");

    std::shared_ptr<Attributes> request = Common::MakeShared<Attributes>();
    std::shared_ptr<Attributes> reply = Common::MakeShared<Attributes>();

    AuthParamInner authParam = {};
    authParam.userId = INVALID_USER_ID;
    authParam.authType = PIN;
    authParam.authTrustLevel = ATL1;
    authParam.challenge = {1, 2, 3};

    bool encodeRet = RemoteMsgUtil::EncodeAuthParam(authParam, *request);
    EXPECT_TRUE(encodeRet);

    bool setCollectorRet = request->SetStringValue(Attributes::ATTR_COLLECTOR_NETWORK_ID, "collector_network_id");
    EXPECT_TRUE(setCollectorRet);

    bool setTokenIdRet = request->SetUint32Value(Attributes::ATTR_COLLECTOR_TOKEN_ID, TEST_COLLECTOR_TOKEN_ID);
    EXPECT_TRUE(setTokenIdRet);

    bool setCallerNameRet = request->SetStringValue(Attributes::ATTR_CALLER_NAME, "test_caller");
    EXPECT_TRUE(setCallerNameRet);

    bool setCallerTypeRet = request->SetInt32Value(Attributes::ATTR_CALLER_TYPE, 0);
    EXPECT_TRUE(setCallerTypeRet);

    auto &service = RemoteAuthService::GetInstance();
    int32_t result = service.ProcStartRemoteAuthRequest("connection_name", request, reply);

    // Schedule posts the start: acceptance is synchronous, the invalid-user terminal
    // lands via the callback
    EXPECT_EQ(result, SUCCESS);
    uint64_t contextId = 0;
    EXPECT_TRUE(reply->GetUint64Value(Attributes::ATTR_CONTEXT_ID, contextId));
    DrainSerialThread();
    EXPECT_EQ(ContextPool::Instance().Select(contextId).lock(), nullptr);
    // the terminal result already cleaned the pool; delete once more in case it did not
    ContextPool::Instance().Delete(contextId);
    DrainSerialThread();

    IAM_LOGI("ProcStartRemoteAuthRequest_InvalidUserIdFallsBackToActiveUser end");
}

HWTEST_F(RemoteAuthServiceTest, ProcStartRemoteAuthRequest_ValidUserId, TestSize.Level0)
{
    IAM_LOGI("ProcStartRemoteAuthRequest_ValidUserId start");

    std::shared_ptr<Attributes> request = Common::MakeShared<Attributes>();
    std::shared_ptr<Attributes> reply = Common::MakeShared<Attributes>();

    AuthParamInner authParam = {};
    authParam.userId = 100;
    authParam.authType = PIN;
    authParam.authTrustLevel = ATL1;
    authParam.challenge = {1, 2, 3};

    bool encodeRet = RemoteMsgUtil::EncodeAuthParam(authParam, *request);
    EXPECT_TRUE(encodeRet);

    bool setCollectorRet = request->SetStringValue(Attributes::ATTR_COLLECTOR_NETWORK_ID, "collector_network_id");
    EXPECT_TRUE(setCollectorRet);

    bool setTokenIdRet = request->SetUint32Value(Attributes::ATTR_COLLECTOR_TOKEN_ID, TEST_COLLECTOR_TOKEN_ID);
    EXPECT_TRUE(setTokenIdRet);

    bool setCallerNameRet = request->SetStringValue(Attributes::ATTR_CALLER_NAME, "test_caller");
    EXPECT_TRUE(setCallerNameRet);

    bool setCallerTypeRet = request->SetInt32Value(Attributes::ATTR_CALLER_TYPE, 0);
    EXPECT_TRUE(setCallerTypeRet);

    auto &service = RemoteAuthService::GetInstance();
    int32_t result = service.ProcStartRemoteAuthRequest("connection_name", request, reply);

    // asynchronous start contract: accepted now, the connection-setup terminal via the callback
    EXPECT_EQ(result, SUCCESS);
    uint64_t contextId = 0;
    EXPECT_TRUE(reply->GetUint64Value(Attributes::ATTR_CONTEXT_ID, contextId));
    DrainSerialThread();
    ContextPool::Instance().Delete(contextId);
    DrainSerialThread();

    IAM_LOGI("ProcStartRemoteAuthRequest_ValidUserId end");
}

HWTEST_F(RemoteAuthServiceTest, ProcStartRemoteAuthRequest_DecodeAuthParamFails, TestSize.Level0)
{
    IAM_LOGI("ProcStartRemoteAuthRequest_DecodeAuthParamFails start");

    std::shared_ptr<Attributes> request = Common::MakeShared<Attributes>();
    std::shared_ptr<Attributes> reply = Common::MakeShared<Attributes>();

    auto &service = RemoteAuthService::GetInstance();
    int32_t result = service.ProcStartRemoteAuthRequest("connection_name", request, reply);

    EXPECT_EQ(result, GENERAL_ERROR);

    IAM_LOGI("ProcStartRemoteAuthRequest_DecodeAuthParamFails end");
}
namespace {
int32_t g_connSeq = 0;

std::shared_ptr<Attributes> MakeReply()
{
    return Common::MakeShared<Attributes>();
}

int32_t ReplyCode(const std::shared_ptr<Attributes> &reply)
{
    int32_t code = ResultCode::SUCCESS;
    if (!reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, code)) {
        return ResultCode::GENERAL_ERROR;
    }
    return code;
}

std::shared_ptr<MockResourceNode> MakeMatchingNode(AuthType authType, ExecutorRole role, const std::string &udid)
{
    auto node = std::make_shared<MockResourceNode>();
    ON_CALL(*node, GetExecutorIndex()).WillByDefault(Return(static_cast<uint64_t>(TEST_MATCHING_NODE_INDEX)));
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(authType));
    ON_CALL(*node, GetExecutorRole()).WillByDefault(Return(role));
    ON_CALL(*node, GetExecutorMatcher()).WillByDefault(Return(0));
    ON_CALL(*node, GetExecutorSensorHint()).WillByDefault(Return(0));
    ON_CALL(*node, GetExecutorEsl()).WillByDefault(Return(ESL1));
    constexpr uint8_t publicKeySecondByte = 2;
    ON_CALL(*node, GetExecutorPublicKey()).WillByDefault(Return(std::vector<uint8_t>({1, publicKeySecondByte})));
    ON_CALL(*node, GetExecutorDeviceUdid()).WillByDefault(Return(udid));
    return node;
}
} // namespace

class RemoteAuthServiceScenariosTest : public RemoteAuthServiceTest {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
        RemoteAuthServiceTest::SetUp();
        engine_ = MockUserAuthEngine::Holder::GetInstance().Get();
        ASSERT_NE(engine_, nullptr);
    }

    void TearDown() override
    {
        RemoteAuthServiceTest::TearDown();
        if (nodeInserted_) {
            ResourceNodePool::Instance().Delete(nodeIndex_);
            ResourceNodePool::Instance().Delete(TEST_MATCHING_NODE_INDEX);
        }
    }

    std::shared_ptr<MockUserAuthEngine> engine_ = nullptr;
    uint64_t nodeIndex_ = 0;
    bool nodeInserted_ = false;
};

HWTEST_F(RemoteAuthServiceScenariosTest, OnMessageRefusesBadInputAndUnknownTypes, TestSize.Level0)
{
    auto &service = RemoteAuthService::GetInstance();
    std::shared_ptr<Attributes> nullRequest = nullptr;
    // null request and null reply are refused without touching the reply
    EXPECT_NO_THROW(service.OnMessage("test-conn", "test-endpoint", nullRequest, nullRequest));
    auto request = Common::MakeShared<Attributes>();
    ASSERT_NE(request, nullptr);
    auto reply = MakeReply();
    ASSERT_NE(reply, nullptr);
    EXPECT_NO_THROW(service.OnMessage("test-conn", "test-endpoint", request, reply));
    int32_t replyCode = ResultCode::SUCCESS;
    EXPECT_FALSE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));

    // unknown message type is rejected with a general error in the reply
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, -1);
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);

    // keep alive answers success
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::KEEP_ALIVE);
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::SUCCESS);
}

HWTEST_F(RemoteAuthServiceScenariosTest, ProcQueryExecutorInfoRequestValidatesFields, TestSize.Level0)
{
    auto &service = RemoteAuthService::GetInstance();
    auto request = Common::MakeShared<Attributes>();
    ASSERT_NE(request, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::QUERY_EXECUTOR_INFO);
    auto reply = MakeReply();
    ASSERT_NE(reply, nullptr);
    // missing auth types
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);

    // auth types without executor role
    request->SetInt32ArrayValue(Attributes::ATTR_AUTH_TYPES, {AuthType::FINGERPRINT});
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);

    // role without source udid
    request->SetInt32Value(Attributes::ATTR_EXECUTOR_ROLE, ExecutorRole::COLLECTOR);
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);

    // engine reports the capability as not supported: the exact code is forwarded
    request->SetStringValue(Attributes::ATTR_MSG_SRC_UDID, "test-src-udid");
    ON_CALL(*engine_, GetSignedExecutorInfo(_, _, _, _))
        .WillByDefault(Return(DEVICE_CAPABILITY_NOT_SUPPORT));
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), DEVICE_CAPABILITY_NOT_SUPPORT);

    // engine fails outright
    ON_CALL(*engine_, GetSignedExecutorInfo(_, _, _, _)).WillByDefault(Return(ResultCode::GENERAL_ERROR));
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);
}

HWTEST_F(RemoteAuthServiceScenariosTest, ProcQueryExecutorInfoRequestEncodesLocalExecutor, TestSize.Level0)
{
    LocalUdidGuard udidGuard;
    nodeIndex_ = TEST_MATCHING_NODE_INDEX;
    auto node = MakeMatchingNode(AuthType::FINGERPRINT, ExecutorRole::COLLECTOR, "test-local-udid");
    ASSERT_NE(node, nullptr);
    EXPECT_TRUE(ResourceNodePool::Instance().Insert(node));
    nodeInserted_ = true;
    // the engine signs the local executor info: the reply carries what it writes here
    ON_CALL(*engine_, GetSignedExecutorInfo(_, _, _, _))
        .WillByDefault([](const std::vector<int32_t> &, int32_t, const std::string &,
                       std::vector<uint8_t> &executorInfo) {
            executorInfo = {0x11, 0x22, 0x33};
            return ResultCode::SUCCESS;
        });

    auto &service = RemoteAuthService::GetInstance();
    auto request = Common::MakeShared<Attributes>();
    ASSERT_NE(request, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::QUERY_EXECUTOR_INFO);
    request->SetInt32ArrayValue(Attributes::ATTR_AUTH_TYPES, {AuthType::FINGERPRINT});
    request->SetInt32Value(Attributes::ATTR_EXECUTOR_ROLE, ExecutorRole::COLLECTOR);
    request->SetStringValue(Attributes::ATTR_MSG_SRC_UDID, "test-src-udid");
    auto reply = MakeReply();
    ASSERT_NE(reply, nullptr);
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::SUCCESS);
    std::vector<uint8_t> executorInfo;
    EXPECT_TRUE(reply->GetUint8ArrayValue(Attributes::ATTR_REMOTE_EXECUTOR_INFO, executorInfo));
    EXPECT_FALSE(executorInfo.empty());

    // a fingerprint request against an empty auth type list is invalid
    request->SetInt32ArrayValue(Attributes::ATTR_AUTH_TYPES, {});
    auto emptyReply = MakeReply();
    ASSERT_NE(emptyReply, nullptr);
    service.OnMessage("test-conn", "test-endpoint", request, emptyReply);
    EXPECT_EQ(ReplyCode(emptyReply), INVALID_PARAMETERS);
}

HWTEST_F(RemoteAuthServiceScenariosTest, ProcStartRemoteAuthRequestValidatesFields, TestSize.Level0)
{
    auto &service = RemoteAuthService::GetInstance();
    auto request = Common::MakeShared<Attributes>();
    ASSERT_NE(request, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::START_REMOTE_AUTH);
    auto reply = MakeReply();
    ASSERT_NE(reply, nullptr);
    // empty request: auth param decode fails
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);

    // auth param without collector network id
    request->SetInt32Value(Attributes::ATTR_USER_ID, 100);
    request->SetUint8ArrayValue(Attributes::ATTR_CHALLENGE, {1, 2, 3});
    request->SetInt32Value(Attributes::ATTR_AUTH_TYPE, AuthType::PIN);
    request->SetInt32Value(Attributes::ATTR_AUTH_TRUST_LEVEL, ATL1);
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);

    // network id without token id
    request->SetStringValue(Attributes::ATTR_COLLECTOR_NETWORK_ID, "test-collector-net");
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);

    // token id without caller name
    request->SetUint32Value(Attributes::ATTR_COLLECTOR_TOKEN_ID, TEST_COLLECTOR_TOKEN_SENTINEL);
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);

    // caller name without caller type
    request->SetStringValue(Attributes::ATTR_CALLER_NAME, "test-caller");
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);
}

namespace {
constexpr uint64_t ROUNDTRIP_SCHEDULE_ID = 8800;

std::shared_ptr<Attributes> MakeStartRemoteAuthRequest()
{
    auto request = Common::MakeShared<Attributes>();
    if (request != nullptr) {
        request->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::START_REMOTE_AUTH);
    constexpr int32_t testUserId = 100;
        request->SetInt32Value(Attributes::ATTR_USER_ID, testUserId);
        request->SetUint8ArrayValue(Attributes::ATTR_CHALLENGE, {1, 2, 3});
        request->SetInt32Value(Attributes::ATTR_AUTH_TYPE, AuthType::PIN);
        request->SetInt32Value(Attributes::ATTR_AUTH_TRUST_LEVEL, ATL1);
        request->SetStringValue(Attributes::ATTR_COLLECTOR_NETWORK_ID, "test-collector-net");
        request->SetUint32Value(Attributes::ATTR_COLLECTOR_TOKEN_ID, TEST_COLLECTOR_TOKEN_SENTINEL);
        request->SetStringValue(Attributes::ATTR_CALLER_NAME, "test-caller");
        request->SetInt32Value(Attributes::ATTR_CALLER_TYPE, 1);
    }
    return request;
}

std::shared_ptr<Attributes> MakeExecuteRequest(MessageType type, uint64_t scheduleId, const std::string &connName)
{
    auto request = Common::MakeShared<Attributes>();
    if (request != nullptr) {
        request->SetInt32Value(Attributes::ATTR_MSG_TYPE, type);
        request->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId);
        if (type == MessageType::BEGIN_EXECUTE) {
            request->SetStringValue(Attributes::ATTR_CONNECTION_NAME, connName);
            request->SetStringValue(Attributes::ATTR_MSG_SRC_UDID, "test-src-udid");
            request->SetUint8ArrayValue(Attributes::ATTR_SCHEDULE_DATA, {1, 2, 3});
        }
    }
    return request;
}

// a PIN collector in the pool and an engine that maps every message to its schedule
void InstallRoundtripSchedule(RemoteAuthServiceScenariosTest &test)
{
    constexpr uint64_t roundtripNodeIndex = 8110;
    test.nodeIndex_ = roundtripNodeIndex;
    auto node = std::make_shared<MockResourceNode>();
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    ON_CALL(*node, GetExecutorIndex()).WillByDefault(Return(test.nodeIndex_));
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::PIN));
    ON_CALL(*node, GetExecutorRole()).WillByDefault(Return(ExecutorRole::COLLECTOR));
    ON_CALL(*node, BeginExecute(_, _, _)).WillByDefault(Return(ResultCode::SUCCESS));
    EXPECT_TRUE(ResourceNodePool::Instance().Insert(node));
    test.nodeInserted_ = true;
    ON_CALL(*test.engine_, GetLocalScheduleFromMessage(_, _, _))
        .WillByDefault([index = test.nodeIndex_](const std::string &, const std::vector<uint8_t> &,
                       EngScheduleInfo &info) {
            info.scheduleId = ROUNDTRIP_SCHEDULE_ID;
            info.executorIndexes = {index};
            info.executorMessages = {{5, 6}};
            return ResultCode::SUCCESS;
        });
}

// Start a remote auth context. The request doubles as executor info, the decode fails and
// the context finishes with an error, but the schedule itself succeeds.
bool StartRemoteAuth(const std::string &connName)
{
    auto request = MakeStartRemoteAuthRequest();
    auto reply = MakeReply();
    if (request == nullptr || reply == nullptr) {
        return false;
    }
    RemoteAuthService::GetInstance().OnMessage(connName, "test-endpoint", request, reply);
    uint64_t contextId = 0;
    return ReplyCode(reply) == ResultCode::SUCCESS &&
           reply->GetUint64Value(Attributes::ATTR_CONTEXT_ID, contextId) &&
           contextId != static_cast<uint64_t>(BAD_CONTEXT_ID);
}
} // namespace

HWTEST_F(RemoteAuthServiceScenariosTest, ProcStartRemoteAuthRequestStartsContext, TestSize.Level0)
{
    InstallRoundtripSchedule(*this);
    EXPECT_TRUE(StartRemoteAuth("test-ras-conn-" + std::to_string(++g_connSeq)));
}

HWTEST_F(RemoteAuthServiceScenariosTest, ProcBeginExecuteRequestRegistersStub, TestSize.Level0)
{
    InstallRoundtripSchedule(*this);
    const std::string connName = "test-ras-conn-" + std::to_string(++g_connSeq);
    ASSERT_TRUE(StartRemoteAuth(connName));
    // begin execute registers a stub for the schedule
    auto request = MakeExecuteRequest(MessageType::BEGIN_EXECUTE, ROUNDTRIP_SCHEDULE_ID, connName);
    auto reply = MakeReply();
    ASSERT_NE(request, nullptr);
    ASSERT_NE(reply, nullptr);
    RemoteAuthService::GetInstance().OnMessage(connName, "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::SUCCESS);
}

HWTEST_F(RemoteAuthServiceScenariosTest, ProcEndExecuteRequestLifecycle, TestSize.Level0)
{
    InstallRoundtripSchedule(*this);
    const std::string connName = "test-ras-conn-" + std::to_string(++g_connSeq);
    ASSERT_TRUE(StartRemoteAuth(connName));
    auto &service = RemoteAuthService::GetInstance();
    auto reply = MakeReply();
    ASSERT_NE(reply, nullptr);
    service.OnMessage(connName, "test-endpoint",
        MakeExecuteRequest(MessageType::BEGIN_EXECUTE, ROUNDTRIP_SCHEDULE_ID, connName), reply);
    ASSERT_EQ(ReplyCode(reply), ResultCode::SUCCESS);

    // end execute with an unknown schedule id is refused
    service.OnMessage(connName, "test-endpoint",
        MakeExecuteRequest(MessageType::END_EXECUTE, ROUNDTRIP_SCHEDULE_ID + 1, connName), reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);
    // end execute for the registered schedule succeeds, a repeat is refused again
    service.OnMessage(connName, "test-endpoint",
        MakeExecuteRequest(MessageType::END_EXECUTE, ROUNDTRIP_SCHEDULE_ID, connName), reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::SUCCESS);
    service.OnMessage(connName, "test-endpoint",
        MakeExecuteRequest(MessageType::END_EXECUTE, ROUNDTRIP_SCHEDULE_ID, connName), reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);
}

HWTEST_F(RemoteAuthServiceScenariosTest, ProcEndExecuteRequestWithoutScheduleIdFails, TestSize.Level0)
{
    auto &service = RemoteAuthService::GetInstance();
    auto request = Common::MakeShared<Attributes>();
    ASSERT_NE(request, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::END_EXECUTE);
    auto reply = MakeReply();
    ASSERT_NE(reply, nullptr);
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);
}

HWTEST_F(RemoteAuthServiceScenariosTest, ProcBeginExecuteRequestRejectsIncompleteData, TestSize.Level0)
{
    auto &service = RemoteAuthService::GetInstance();
    auto request = Common::MakeShared<Attributes>();
    ASSERT_NE(request, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::BEGIN_EXECUTE);
    auto reply = MakeReply();
    ASSERT_NE(reply, nullptr);
    service.OnMessage("test-conn", "test-endpoint", request, reply);
    EXPECT_EQ(ReplyCode(reply), ResultCode::GENERAL_ERROR);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
