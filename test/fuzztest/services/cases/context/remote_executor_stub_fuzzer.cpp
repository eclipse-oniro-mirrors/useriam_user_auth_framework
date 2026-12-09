/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

// Operation-sequence cases for the remote executor stack on the verifier

#define LOG_FILE_ID LOG_FILE_REMOTE_EXECUTOR_STUB

#include "remote_executor_stub.h"

#include "../common/remote_connect_fuzz_helper.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "attributes.h"
#include "co_auth_client_defines.h"
#include "co_auth_service.h"
#include "device_manager_util.h"
#include "fake_auth_proxy_object.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_executor/iam_executor_framework_types.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "mock_executor_callback_fuzz.h"
#include "mock_ipc_common.h"
#include "mock_executor_messenger.h"
#include "mock_system_ability_listener.h"
#include "mock_system_ability_manager_client.h"
#include "parcel.h"
#include "remote_executor_proxy.h"
#include "remote_message.h"
#include "remote_msg_util.h"
#include "resource_node_pool.h"
#include "system_ability_definition.h"
#include "user_auth_common_defines.h"

#define LOG_TAG "USER_AUTH_SA"

#include "mock_socket.h"
#include "remote_connect_listener_manager.h"
#include "soft_bus_manager.h"
#include "soft_bus_message.h"

using namespace std;
using namespace OHOS::UserIam::Common;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

constexpr size_t GETTER_PUBLIC_KEY_LEN = 4;
constexpr size_t BAD_ITEM_SIGNED_LEN = 4;
// GetExecutorInfoFromAttributes getter arms: one field missing per attempt
constexpr uint32_t GETTER_FIELD_COUNT = 7;
constexpr uint32_t GETTER_FIELD_EXECUTOR_ROLE = 2;
constexpr uint32_t GETTER_FIELD_SENSOR_HINT = 3;
constexpr uint32_t GETTER_FIELD_EXECUTOR_MATCHER = 4;
constexpr uint32_t GETTER_FIELD_ESL = 5;
constexpr uint32_t GETTER_FIELD_PUBLIC_KEY = 6;
constexpr uint32_t GETTER_FIELD_DEVICE_UDID = 7;

// ---- softbus-dependent stub/proxy flows; default remote-connect stack only ----

// fuzz network-id variants for the client connection and its bound socket
constexpr uint32_t CLIENT_NET_ID_VARIANT = 2;
constexpr uint32_t CLIENT_BIND_NET_ID_VARIANT = 3;
// schedule id poked into every resource node of the pool
constexpr uint32_t NODE_SCHEDULE_ID = 9;
constexpr uint32_t REPLY_ARM_COUNT = 4;
constexpr uint32_t ACK_WINDOW_SPAN = 8;
constexpr size_t EXECUTOR_MSG_LEN = 8;
constexpr size_t AUTH_RESULT_LEN = 8;
constexpr size_t NODE_PUBLIC_KEY_LEN = 8;
constexpr size_t SCHEDULE_DATA_MIN_LEN = 8;
// stub BeginExecute request shapes: one required key dropped per shape
constexpr uint32_t STUB_SHAPE_NO_CONNECTION_NAME = 2;
constexpr uint32_t STUB_SHAPE_NO_MSG_SRC_UDID = 3;
constexpr uint32_t STUB_SHAPE_NO_SCHEDULE_DATA = 4;

// ALL_IN_ONE executor for every remote-capable type (the mock engine picks one
// of the three when it decodes a schedule message), registered on the local
// udid so ResourceNodePool::Select finds the node BeginExecute needs.
void RegisterStubExecutors(Parcel &parcel)
{
    sptr<CoAuthService> service = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    // ExecutorRegister is permission gated; without ACCESS_AUTH_RESPOOL no
    // node is inserted into ResourceNodePool and ProcBeginExecuteRequest's
    // schedule can never select one
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    std::string localUdid = LocalFuzzUdid();
    for (int32_t authType : REMOTE_AUTH_TYPES) {
        IpcExecutorRegisterInfo info = {};
        info.authType = authType;
        info.executorRole = ALL_IN_ONE;
        info.executorSensorHint = 1;
        info.executorMatcher = parcel.ReadUint32() % 2U;
        info.esl = static_cast<int32_t>(ESL1);
        info.deviceUdid = localUdid;
        uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
        sptr<IExecutorCallback> callback =
            sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
        (void)service->ExecutorRegister(info, callback, executorIndex);
        DrainPendingTasks();
    }
}


// Softbus service socket up, client connection open + bound, and a primed
// server-side peer entry so SendMessage(connectionName) succeeds afterwards.
void StartStubStack(Parcel &parcel, const std::string &connectionName)
{
    RegisterStubExecutors(parcel);
    SoftBusManager::GetInstance().Start();
    FireSystemAbilityAdd(SOFTBUS_SERVER_SA_ID);
    DrainPendingTasks();
    FireMockSocketBind(0, MakeFuzzNetworkId(1));
    (void)SoftBusManager::GetInstance().OpenConnection(connectionName, parcel.ReadUint32(),
        MakeFuzzNetworkId(CLIENT_NET_ID_VARIANT));
    DrainPendingTasks();
    auto clientSocket = SoftBusManager::GetInstance().FindClientSocket(connectionName);
    if (clientSocket != nullptr) {
        FireMockSocketBind(clientSocket->GetSocketId(), MakeFuzzNetworkId(CLIENT_BIND_NET_ID_VARIANT));
    }
    PrimeConnectionKeepAlive(connectionName);
}

// The proxy's executor-command reply lambdas, one send per arm: OnBeginExecute
// reply success, OnBeginExecute reply failure (OnErrorFinish arm), OnSendData
// reply success and OnSendData reply failure.
void PlayProxyReplyArms(Parcel &parcel, RemoteExecutorProxy &proxy, const std::string &connectionName)
{
    std::vector<uint8_t> publicKey(parcel.ReadUint32() % 16U, parcel.ReadUint8());
    Attributes command;
    command.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO,
        std::vector<uint8_t>(EXTRA_INFO_LEN, parcel.ReadUint8()));
    const uint64_t scheduleId = 1 + parcel.ReadUint32() % 3U;
    for (uint32_t arm = 0; arm < REPLY_ARM_COUNT; ++arm) {
        if (arm % 2U == 0U) {
            (void)proxy.OnBeginExecute(scheduleId, publicKey, command);
        } else {
            (void)proxy.OnSendData(scheduleId, command);
        }
        DrainPendingTasks();
        Attributes reply;
        if (arm % 2U == 1U) {
            reply.SetInt32Value(Attributes::ATTR_RESULT_CODE, GENERAL_ERROR); // fail arm
        } else {
            reply.SetInt32Value(Attributes::ATTR_RESULT_CODE, SUCCESS);
        }
        uint32_t base = ProbeMessageSeq(connectionName);
        FireAckWindow(connectionName, reply, base, ACK_WINDOW_SPAN);
        DrainPendingTasks();
    }
}

// The stub endpoint listener registered by ProcBeginExecuteRequest, fetched
void PlayStubEndpointWrapper(const std::string &connectionName, const std::shared_ptr<Attributes> &sendData)
{
    auto stubListener = RemoteConnectListenerManager::GetInstance().FindListener(connectionName,
        EXECUTOR_STUB_ENDPOINT_NAME);
    IF_FALSE_LOGE_AND_RETURN(stubListener != nullptr);
    auto reply = MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr);
    std::shared_ptr<Attributes> nullMsg;
    stubListener->OnMessage(connectionName, "fuzzsrc", nullMsg, reply);
    stubListener->OnMessage(connectionName, "fuzzsrc", sendData, nullMsg);
    stubListener->OnMessage(connectionName, "fuzzsrc", sendData, reply);
    DrainPendingTasks();
}

// The proxy endpoint listener registered by Start (it stays registered even
void PlayProxyEndpointWrapper(Parcel &parcel, const std::string &connectionName)
{
    auto proxyListener = RemoteConnectListenerManager::GetInstance().FindListener(connectionName,
        EXECUTOR_PROXY_ENDPOINT_NAME);
    IF_FALSE_LOGE_AND_RETURN(proxyListener != nullptr);
    auto reply = MakeShared<Attributes>();
    auto request = MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr && request != nullptr);
    std::shared_ptr<Attributes> nullMsg;
    proxyListener->OnMessage(connectionName, "fuzzsrc", nullMsg, reply);
    proxyListener->OnMessage(connectionName, "fuzzsrc", request, nullMsg);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, EXECUTOR_SEND_DATA);
    proxyListener->OnMessage(connectionName, "fuzzsrc", request, reply); // no schedule id arm
    request->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, 1 + parcel.ReadUint32() % 3U);
    request->SetInt32Value(Attributes::ATTR_DEST_ROLE, COLLECTOR);
    proxyListener->OnMessage(connectionName, "fuzzsrc", request, reply); // messenger forward arm
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, EXECUTOR_FINISH);
    request->SetInt32Value(Attributes::ATTR_RESULT_CODE, parcel.ReadBool() ? SUCCESS : FAIL);
    proxyListener->OnMessage(connectionName, "fuzzsrc", request, reply); // messenger Finish arm
    DrainPendingTasks();
}

// BEGIN_EXECUTE request; shapes 1..4 drop one required key for each getter
// failure arm of ProcBeginExecuteRequest.
std::shared_ptr<Attributes> MakeStubBeginAttrs(Parcel &parcel, const std::string &connectionName, uint32_t shape)
{
    auto request = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN_VAL(request != nullptr, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, BEGIN_EXECUTE);
    if (shape != 1) {
        request->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, 1 + parcel.ReadUint32() % 3U);
    }
    if (shape != STUB_SHAPE_NO_CONNECTION_NAME) {
        request->SetStringValue(Attributes::ATTR_CONNECTION_NAME, connectionName);
    }
    if (shape != STUB_SHAPE_NO_MSG_SRC_UDID) {
        request->SetStringValue(Attributes::ATTR_MSG_SRC_UDID, LocalFuzzUdid());
    }
    if (shape != STUB_SHAPE_NO_SCHEDULE_DATA) {
        std::vector<uint8_t> scheduleData(SCHEDULE_DATA_MIN_LEN + parcel.ReadUint32() % 24U, parcel.ReadUint8());
        request->SetUint8ArrayValue(Attributes::ATTR_SCHEDULE_DATA, scheduleData);
    }
    return request;
}

void FuzzRemoteExecutorStubFlow(Parcel &parcel)
{
    IAM_LOGI("begin");
    const std::string connectionName = "stubconn";
    StartStubStack(parcel, connectionName);
    auto stub = MakeShared<RemoteExecutorStub>();
    IF_FALSE_LOGE_AND_RETURN(stub != nullptr);
    RemoteExecuteTrace trace = {};
    // partial shapes hit the getter failure arms; the complete request lets
    // the mock engine decode a schedule for the registered executor
    auto partial = MakeStubBeginAttrs(parcel, connectionName, 1 + parcel.ReadUint32() % 4U);
    IF_FALSE_LOGE_AND_RETURN(partial != nullptr);
    (void)stub->ProcBeginExecuteRequest(*partial, trace);
    auto full = MakeStubBeginAttrs(parcel, connectionName, 0);
    IF_FALSE_LOGE_AND_RETURN(full != nullptr);
    (void)stub->ProcBeginExecuteRequest(*full, trace);
    (void)stub->ProcBeginExecuteRequest(*full, trace); // same connection: listener-already-registered arm
    DrainPendingTasks();

    auto reply = MakeShared<Attributes>();
    auto sendData = MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr && sendData != nullptr);
    sendData->SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_DATA_TO_EXECUTOR);
    stub->OnMessage(connectionName, "fuzzsrc", sendData, reply); // missing schedule id arm
    sendData->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, 1 + parcel.ReadUint32() % 2U);
    stub->OnMessage(connectionName, "fuzzsrc", sendData, reply); // executor SendData path
    PlayStubEndpointWrapper(connectionName, sendData); // endpoint wrapper + null arms
    sendData->SetInt32Value(Attributes::ATTR_MSG_TYPE, QUERY_EXECUTOR_INFO); // default arm
    stub->OnMessage(connectionName, "fuzzsrc", sendData, reply);
    std::shared_ptr<Attributes> nullRequest;
    stub->OnMessage(connectionName, "fuzzsrc", nullRequest, reply); // null request arm
    stub->OnMessage(connectionName, "fuzzsrc", sendData, nullRequest); // null reply arm

    // executor-side message forwarded to the peer over the primed connection
    std::vector<uint8_t> msg(EXECUTOR_MSG_LEN, parcel.ReadUint8());
    (void)stub->OnMessage(COLLECTOR, msg);
    (void)stub->OnMessage(VERIFIER, msg);
    // schedule result pushed back to the proxy
    auto finalResult = MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(finalResult != nullptr);
    finalResult->SetInt32Value(Attributes::ATTR_RESULT_CODE, SUCCESS);
    finalResult->SetUint8ArrayValue(Attributes::ATTR_RESULT, std::vector<uint8_t>(AUTH_RESULT_LEN, 1));
    (void)stub->ContinueSchedule(parcel.ReadBool() ? SUCCESS : FAIL, finalResult);
    (void)stub->ContinueSchedule(SUCCESS, nullptr); // null finalResult arm
    (void)stub->ProcSendDataMsg(*sendData);
    // connection drop: the stub's message callback posts ProcEndExecuteRequest
    // for its schedule onto the fake queue
    FireMockSocketShutdown(0);
    DrainPendingTasks();
    IAM_LOGI("end");
}


void RemoteExecutorProxyFuzzTest(Parcel &parcel)
{
    IAM_LOGI("begin");
    const std::string connectionName = "proxyconn";
    StartStubStack(parcel, connectionName);
    ExecutorInfo registerInfo = {};
    registerInfo.authType = static_cast<AuthType>(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    registerInfo.executorRole = ALL_IN_ONE;
    registerInfo.executorSensorHint = 1;
    registerInfo.executorMatcher = parcel.ReadUint32() % 2U;
    registerInfo.esl = ESL1;
    registerInfo.deviceUdid = LocalFuzzUdid();
    auto proxy = MakeShared<RemoteExecutorProxy>(connectionName, registerInfo);
    IF_FALSE_LOGE_AND_RETURN(proxy != nullptr);
    (void)proxy->Start(); // CoAuthClient::Register decides in-process; both arms valid
    RunProxyMessages(parcel, *proxy, connectionName); // no messenger yet: null-messenger arms
    auto messenger = make_shared<MockExecutorMessenger>();
    std::vector<uint8_t> publicKey(parcel.ReadUint32() % 16U, parcel.ReadUint8());
    std::vector<uint64_t> templateIds = {parcel.ReadUint64()};
    proxy->OnMessengerReady(messenger, publicKey, templateIds);
    RunProxyMessages(parcel, *proxy, connectionName); // messenger set: forward-to-messenger arms
    PlayProxyReplyArms(parcel, *proxy, connectionName); // reply lambdas via inbound acks
    PlayProxyEndpointWrapper(parcel, connectionName); // endpoint wrapper + null arms
    ForwardProxyExecutorCommands(parcel, *proxy, publicKey);
    DrainPendingTasks();
    IAM_LOGI("end");
}

void RemoteMsgUtilFuzzTest(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::string connectionName;
    (void)RemoteMsgUtil::GetConnectionName(parcel.ReadUint64(), connectionName);
    RunRemoteMsgUtilAuthParam(parcel);
    IAM_LOGI("end");
}

// GetExecutorInfoFromAttributes getter arms: drop exactly one key per
// attempt so every getter's failure path runs with the other six present.
void RunExecutorInfoGetterArms()
{
    for (uint32_t missing = 1; missing <= GETTER_FIELD_COUNT; ++missing) {
        Attributes partial;
        if (missing != 1) {
            (void)partial.SetInt32Value(Attributes::ATTR_AUTH_TYPE, PIN);
        }
        if (missing != GETTER_FIELD_EXECUTOR_ROLE) {
            (void)partial.SetInt32Value(Attributes::ATTR_EXECUTOR_ROLE, COLLECTOR);
        }
        if (missing != GETTER_FIELD_SENSOR_HINT) {
            (void)partial.SetUint32Value(Attributes::ATTR_EXECUTOR_SENSOR_HINT, 1);
        }
        if (missing != GETTER_FIELD_EXECUTOR_MATCHER) {
            (void)partial.SetUint32Value(Attributes::ATTR_EXECUTOR_MATCHER, 1);
        }
        if (missing != GETTER_FIELD_ESL) {
            (void)partial.SetInt32Value(Attributes::ATTR_ESL, static_cast<int32_t>(ESL1));
        }
        if (missing != GETTER_FIELD_PUBLIC_KEY) {
            (void)partial.SetUint8ArrayValue(Attributes::ATTR_PUBLIC_KEY,
                std::vector<uint8_t>(GETTER_PUBLIC_KEY_LEN, 1));
        }
        if (missing != GETTER_FIELD_DEVICE_UDID) {
            (void)partial.SetStringValue(Attributes::ATTR_DEVICE_UDID, LocalFuzzUdid());
        }
        std::vector<uint8_t> outSigned;
        ExecutorInfo outInfo = {};
        (void)RemoteMsgUtil::GetExecutorInfoFromAttributes(partial, outSigned, outInfo);
    }
}

void RemoteMsgUtilExecutorInfoFuzzTest(Parcel &parcel)
{
    IAM_LOGI("begin");
    RunRemoteMsgUtilExecutorInfo(parcel);
    RunExecutorInfoGetterArms();
    // GetQueryExecutorInfoReply: a single type with a registered local
    // executor encodes; empty and two-type lists fail the shape check
    std::vector<int32_t> authTypes;
    if (parcel.ReadBool()) {
        authTypes.push_back(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    }
    if (parcel.ReadBool()) {
        authTypes.push_back(FACE);
    }
    Attributes attr;
    (void)RemoteMsgUtil::GetQueryExecutorInfoReply(authTypes, COLLECTOR, LocalFuzzUdid(), attr);
    IAM_LOGI("end");
}

// A query reply whose executor list carries an undecodable item:
// GetExecutorInfoArrayFromAttributes fails on the item's getters and
// DecodeQueryExecutorInfoReply takes its failure arm.
void FuzzRemoteMsgDecodeBadItem(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<Attributes> items;
    items.push_back(Attributes());
    items.push_back(Attributes());
    Attributes reply;
    IF_FALSE_LOGE_AND_RETURN(reply.SetAttributesArrayValue(Attributes::ATTR_EXECUTOR_REGISTER_INFO_LIST, items));
    std::vector<uint8_t> signedInfo(BAD_ITEM_SIGNED_LEN, 1);
    IF_FALSE_LOGE_AND_RETURN(reply.SetUint8ArrayValue(Attributes::ATTR_REMOTE_EXECUTOR_INFO, signedInfo));
    std::vector<ExecutorInfo> decoded;
    (void)RemoteMsgUtil::DecodeQueryExecutorInfoReply(reply, decoded);
    (void)parcel;
    IAM_LOGI("end");
}

// Begin/End/SendData forwarded through every resource node in the pool: the
// node the in-process register created reaches the proxy's wrapper callbacks
// (the others reach their mock executor callbacks, which is harmless).
void PlayProxyNodeArms()
{
    Attributes command;
    command.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, std::vector<uint8_t>(EXTRA_INFO_LEN, 1));
    ResourceNodePool::Instance().Enumerate([&command](const std::weak_ptr<ResourceNode> &node) {
        auto shared = node.lock();
        IF_FALSE_LOGE_AND_RETURN(shared != nullptr);
        std::vector<uint8_t> publicKey(NODE_PUBLIC_KEY_LEN, 1);
        (void)shared->BeginExecute(NODE_SCHEDULE_ID, publicKey, command);
        (void)shared->EndExecute(NODE_SCHEDULE_ID, command);
        (void)shared->SendData(NODE_SCHEDULE_ID, command);
    });
    DrainPendingTasks();
}

// The CoAuthClient::Register loop closed in-process: with the samgr stand-in
void FuzzProxyRegisterLoop(Parcel &parcel)
{
    IAM_LOGI("begin");
    sptr<CoAuthService> service = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    // both sides of the loop are permission gated
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    ArmMockSystemAbility(SUBSYS_USERIAM_SYS_ABILITY_AUTHEXECUTORMGR, service->AsObject());
    const std::string connectionName = "loopconn";
    StartStubStack(parcel, connectionName);
    ExecutorInfo registerInfo = {};
    registerInfo.authType = PIN;
    registerInfo.executorRole = ALL_IN_ONE;
    registerInfo.executorSensorHint = 1;
    registerInfo.executorMatcher = 1;
    registerInfo.esl = ESL1;
    registerInfo.deviceUdid = LocalFuzzUdid();
    auto proxy = MakeShared<RemoteExecutorProxy>(connectionName, registerInfo);
    IF_FALSE_LOGE_AND_RETURN(proxy != nullptr);
    (void)proxy->Start(); // register loop closes in-process: success tail
    DrainPendingTasks(); // ProcExecutorRegisterSuccess posts OnMessengerReady
    auto second = MakeShared<RemoteExecutorProxy>(connectionName, registerInfo);
    IF_FALSE_LOGE_AND_RETURN(second != nullptr);
    (void)second->Start(); // listener already registered: register fail arm
    DrainPendingTasks();
    PlayProxyNodeArms(); // Begin/End/SendData via the registered nodes
    PlayProxyEndpointWrapper(parcel, connectionName); // messenger-forward arms
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzRemoteMsgDecodeBadItem);
IAM_FUZZ_REGISTER(FuzzRemoteExecutorStubFlow);
IAM_FUZZ_REGISTER(RemoteExecutorProxyFuzzTest);
IAM_FUZZ_REGISTER(FuzzProxyRegisterLoop);
IAM_FUZZ_REGISTER(RemoteMsgUtilFuzzTest);
IAM_FUZZ_REGISTER(RemoteMsgUtilExecutorInfoFuzzTest);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
