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

// Operation-sequence case for the remote-auth / softbus stack: drives

#define LOG_FILE_ID LOG_FILE_SOFT_BUS_MANAGER

#include "soft_bus_manager.h"

#include "../common/remote_connect_fuzz_helper.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "attributes.h"
#include "co_auth_client_defines.h"
#include "co_auth_service.h"
#include "context_callback_impl.h"
#include "device_manager_util.h"
#include "dummy_iam_callback_interface.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "hisysevent_adapter.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_executor/iam_executor_framework_types.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "mock_device_manager.h"
#include "mock_executor_callback_fuzz.h"
#include "mock_executor_messenger.h"
#include "mock_ipc_common.h"
#include "mock_socket.h"
#include "mock_system_ability_listener.h"
#include "parcel.h"
#include "remote_auth_service.h"
#include "remote_executor_proxy.h"
#include "remote_message.h"
#include "remote_msg_util.h"
#include "soft_bus_base_socket.h"
#include "soft_bus_client_socket.h"
#include "soft_bus_message.h"
#include "soft_bus_server_socket.h"
#include "system_ability_definition.h"
#include "user_auth_common_defines.h"
#include "user_auth_service.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

constexpr size_t REMOTE_MSG_TYPE_COUNT = 10;
const int32_t REMOTE_MSG_TYPES[] = {START_REMOTE_AUTH, SEND_REMOTE_AUTH_TIP, SEND_REMOTE_AUTH_RESULT,
    QUERY_EXECUTOR_INFO, BEGIN_EXECUTE, END_EXECUTE, SEND_DATA_TO_EXECUTOR, EXECUTOR_FINISH, EXECUTOR_SEND_DATA,
    KEEP_ALIVE};
constexpr uint32_t RESULT_CODE_MODULO = 30;
constexpr uint32_t ERROR_CODE_MODULO = 20;
constexpr size_t SIGNED_INFO_LEN = 8;
constexpr size_t SCHEDULE_DATA_MIN_LEN = 8;
constexpr int32_t START_AUTH_SDK_VERSION = 12;
// RunRemoteAuthService dispatch codes
constexpr uint32_t SVC_OP_BEGIN_EXECUTE = 2;
constexpr uint32_t SVC_OP_END_EXECUTE = 3;
constexpr uint32_t SVC_OP_KEEP_ALIVE = 4;
constexpr uint32_t SVC_OP_EMPTY = 5;
// AuthUser remote shapes: 0 none, 1 invoker, 2 verifier + collector
constexpr uint32_t AUTH_USER_SHAPE_VERIFIER = 2;
// mixed op-sequence dispatch codes
constexpr uint32_t SEQ_OP_SOFTBUS_EVENTS = 2;
constexpr uint32_t SEQ_OP_SOFTBUS_SEND = 3;
constexpr uint32_t SEQ_OP_REMOTE_SERVICE = 4;
constexpr uint32_t SEQ_OP_START_CONTEXT = 5;
constexpr uint32_t SEQ_OP_MSG_UTIL = 6;
constexpr uint32_t SEQ_OP_EXECUTOR_PROXY = 7;
// QUERY_EXECUTOR_INFO request shapes: one broken field per shape
constexpr uint32_t QUERY_SHAPE_TWO_TYPES = 2;
constexpr uint32_t QUERY_SHAPE_NO_ROLE = 3;
constexpr uint32_t QUERY_SHAPE_NO_TYPES = 4;
constexpr uint32_t QUERY_SHAPE_NO_SRC_UDID = 5;
// RemoteMsgUtil reply shapes: 0 no type, 2 two types, 3 all-in-one role
constexpr uint32_t MSG_UTIL_SHAPE_TWO_TYPES = 2;

void GrantRemotePermissions(Parcel &parcel)
{
    IpcCommon::DeleteAllPermission();
    // executor registration (CoAuthService::ExecutorRegister) is permission
    // gated; without it no node ever reaches ResourceNodePool and every
    // remote-auth flow dies at its first pool lookup
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    if (parcel.ReadBool()) {
        IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    }
    if (parcel.ReadBool()) {
        IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    }
    if (parcel.ReadBool()) {
        IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    }
}


// ALL_IN_ONE for every remote-capable type (the mock engine picks one of the
// three when it decodes a schedule message) plus one COLLECTOR/VERIFIER pair,
// all bound to the local udid so QUERY_EXECUTOR_INFO enumeration matches them.
void RegisterRemoteExecutors(Parcel &parcel)
{
    sptr<CoAuthService> service = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    const int32_t roles[] = {ALL_IN_ONE, ALL_IN_ONE, ALL_IN_ONE, COLLECTOR, VERIFIER};
    for (size_t i = 0; i < sizeof(roles) / sizeof(roles[0]); ++i) {
        IpcExecutorRegisterInfo info = {};
        info.authType = REMOTE_AUTH_TYPES[i % 3U];
        info.executorRole = roles[i];
        info.executorSensorHint = 1;
        info.executorMatcher = parcel.ReadUint32() % 2U;
        info.esl = static_cast<int32_t>(ESL1);
        info.deviceUdid = LocalFuzzUdid();
        uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
        sptr<IExecutorCallback> callback =
            sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
        (void)service->ExecutorRegister(info, callback, executorIndex);
        DrainPendingTasks();
    }
}


// Bring the softbus service socket up: the SA-add event runs the real addFunc
// (ServiceSocketInit), which creates Socket + Listen through mock_socket.
void StartSoftBus(Parcel &parcel)
{
    SoftBusManager::GetInstance().Start();
    if (parcel.ReadBool()) {
        FireSystemAbilityAdd(SOFTBUS_SERVER_SA_ID);
        DrainPendingTasks();
    }
    if (parcel.ReadBool()) {
        FireMockSocketBind(0, MakeFuzzNetworkId(parcel.ReadUint32() % 10U));
    }
}


void RunSoftBusConnection(Parcel &parcel, const std::string &connectionName)
{
    const uint32_t tokenId = parcel.ReadUint32();
    const std::string networkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    (void)SoftBusManager::GetInstance().OpenConnection(connectionName, tokenId, networkId);
    DrainPendingTasks();
    auto clientSocket = SoftBusManager::GetInstance().FindClientSocket(connectionName);
    if (clientSocket != nullptr) {
        FireMockSocketBind(clientSocket->GetSocketId(), MakeFuzzNetworkId(1));
    }
    if (parcel.ReadBool()) {
        (void)SoftBusManager::GetInstance().CloseConnection(connectionName);
        DrainPendingTasks();
    }
}

// Both a valid serialized SoftBusMessage (parse succeeds, request reaches the
// endpoint listeners) and raw fuzz bytes (parse fails) are delivered.
void RunSoftBusBytes(Parcel &parcel)
{
    std::string connectionName = "fuzzconn";
    std::string srcEndPoint = "fuzzsrc";
    std::string destEndPoint = REMOTE_SERVICE_ENDPOINT_NAME;
    Attributes attrs;
    attrs.SetInt32Value(Attributes::ATTR_MSG_TYPE,
        REMOTE_MSG_TYPES[parcel.ReadUint32() % REMOTE_MSG_TYPE_COUNT]);
    attrs.SetInt32Value(Attributes::ATTR_RESULT_CODE, parcel.ReadUint32() % RESULT_CODE_MODULO);
    auto msg = Common::MakeShared<SoftBusMessage>(0, connectionName, srcEndPoint, destEndPoint,
        Common::MakeShared<Attributes>(attrs.Serialize()));
    IF_FALSE_LOGE_AND_RETURN(msg != nullptr);
    auto serialized = msg->CreateMessage(false);
    IF_FALSE_LOGE_AND_RETURN(serialized != nullptr);
    std::vector<uint8_t> payload = serialized->Serialize();
    if (!payload.empty()) {
        FireMockSocketBytes(0, payload);
    }
    std::vector<uint8_t> raw(parcel.ReadUint32() % 16U, parcel.ReadUint8());
    FireMockSocketBytes(0, raw);
    DrainPendingTasks();
}

void RunSoftBusEvents(Parcel &parcel)
{
    if (parcel.ReadBool()) {
        FireMockSocketShutdown(parcel.ReadUint32() % 4U);
    }
    if (parcel.ReadBool()) {
        FireMockSocketError(parcel.ReadUint32() % 4U, parcel.ReadUint32() % ERROR_CODE_MODULO);
    }
    if (parcel.ReadBool()) {
        FireDeviceManagerRemoteDied();
    }
    DrainPendingTasks();
}

void RunSoftBusSend(Parcel &parcel)
{
    MsgCallback callback = [](const std::shared_ptr<Attributes> &reply) {
        (void)reply;
    };
    auto attributes = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(attributes != nullptr);
    attributes->SetInt32Value(Attributes::ATTR_MSG_TYPE,
        REMOTE_MSG_TYPES[parcel.ReadUint32() % REMOTE_MSG_TYPE_COUNT]);
    (void)SoftBusManager::GetInstance().SendMessage("fuzzconn", "fuzzsrc", REMOTE_SERVICE_ENDPOINT_NAME,
        attributes, callback);
    DrainPendingTasks();
    (void)SoftBusManager::GetInstance().Stop();
    FireAllSystemAbilityListeners(false);
    DrainPendingTasks();
}

// START_REMOTE_AUTH request: auth param + collector identity + caller trace;
// shape 1..4 drop one required piece for each decode / getter failure arm.
std::string NextRemoteConnName(const std::string &prefix)
{
    static uint32_t seq = 0;
    return prefix + std::to_string(++seq);
}

std::shared_ptr<Attributes> MakeStartRemoteAuthAttrs(Parcel &parcel, uint32_t shape)
{
    auto request = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN_VAL(request != nullptr, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, START_REMOTE_AUTH);
    AuthParamInner authParam = {};
    authParam.userId = MAIN_USER_ID;
    authParam.authType = static_cast<AuthType>(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    authParam.authTrustLevel = static_cast<AuthTrustLevel>(ATL1);
    authParam.challenge.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    if (shape != 1) { // 1: no auth param -> DecodeAuthParam failure arm
        (void)RemoteMsgUtil::EncodeAuthParam(authParam, *request);
    }
    if (shape != 2) { // 2: no collector network id
        request->SetStringValue(Attributes::ATTR_COLLECTOR_NETWORK_ID,
            MakeFuzzNetworkId(parcel.ReadUint32() % 10U));
    }
    if (shape != 3) { // 3: no collector token id
        request->SetUint32Value(Attributes::ATTR_COLLECTOR_TOKEN_ID, parcel.ReadUint32());
    }
    if (shape != 4) { // 4: no caller trace
        request->SetStringValue(Attributes::ATTR_CALLER_NAME, "com.test.sample");
        request->SetInt32Value(Attributes::ATTR_CALLER_TYPE, static_cast<int32_t>(TRACE_AUTH_USER_BEHAVIOR));
    }
    if (shape == 0) { // attach a decodable executor reply so the verifier-side
                      // StartAuth gets past DecodeQueryExecutorInfoReply
        ExecutorInfo info = {};
        info.authType = authParam.authType;
        info.executorRole = COLLECTOR;
        info.executorSensorHint = 1;
        info.esl = ESL1;
        info.deviceUdid = LocalFuzzUdid();
        std::vector<uint8_t> signedInfo(SIGNED_INFO_LEN, 1);
        (void)RemoteMsgUtil::EncodeQueryExecutorInfoReply({info}, signedInfo, *request);
    }
    return request;
}

// QUERY_EXECUTOR_INFO request; shapes 1..4 hit the empty / two-types / missing
// role / missing src udid arms of ProcQueryExecutorInfoRequest.
std::shared_ptr<Attributes> MakeQueryExecutorInfoAttrs(Parcel &parcel, uint32_t shape)
{
    auto request = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN_VAL(request != nullptr, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, QUERY_EXECUTOR_INFO);
    std::vector<int32_t> authTypes;
    if (shape != 1 && shape != QUERY_SHAPE_NO_TYPES) {
        authTypes.push_back(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    }
    if (shape == QUERY_SHAPE_TWO_TYPES) {
        authTypes.push_back(FACE);
    }
    if (!authTypes.empty()) {
        request->SetInt32ArrayValue(Attributes::ATTR_AUTH_TYPES, authTypes);
    }
    if (shape != QUERY_SHAPE_NO_ROLE) {
        request->SetInt32Value(Attributes::ATTR_EXECUTOR_ROLE,
            parcel.ReadBool() ? static_cast<int32_t>(COLLECTOR) : static_cast<int32_t>(VERIFIER));
    }
    if (shape != QUERY_SHAPE_NO_SRC_UDID) {
        request->SetStringValue(Attributes::ATTR_MSG_SRC_UDID, LocalFuzzUdid());
    }
    return request;
}

std::shared_ptr<Attributes> MakeBeginExecuteAttrs(Parcel &parcel, const std::string &connectionName)
{
    auto request = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN_VAL(request != nullptr, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, BEGIN_EXECUTE);
    request->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, 1 + parcel.ReadUint32() % 3U);
    request->SetStringValue(Attributes::ATTR_CONNECTION_NAME, connectionName);
    request->SetStringValue(Attributes::ATTR_MSG_SRC_UDID, LocalFuzzUdid());
    std::vector<uint8_t> scheduleData(SCHEDULE_DATA_MIN_LEN + parcel.ReadUint32() % 24U, parcel.ReadUint8());
    request->SetUint8ArrayValue(Attributes::ATTR_SCHEDULE_DATA, scheduleData);
    return request;
}

// Drive the remote-auth service protocol: Start registers the RemoteService
// endpoint listener; OnMessage dispatches on ATTR_MSG_TYPE.
void RunRemoteAuthService(Parcel &parcel)
{
    RemoteAuthService &service = RemoteAuthService::GetInstance();
    (void)service.Start();
    auto reply = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr);
    // every Proc* that schedules a context registers endpoint listeners keyed
    // by the connection name: a fresh name per call keeps each handler's own
    // registration path reachable
    const std::string connectionName = NextRemoteConnName("svcconn");
    uint32_t op = parcel.ReadUint32() % 7U;
    std::shared_ptr<Attributes> request;
    switch (op) {
        case 0:
            request = MakeStartRemoteAuthAttrs(parcel, parcel.ReadUint32() % 5U);
            break;
        case 1:
            request = MakeQueryExecutorInfoAttrs(parcel, parcel.ReadUint32() % 6U);
            break;
        case SVC_OP_BEGIN_EXECUTE:
            request = MakeBeginExecuteAttrs(parcel, connectionName);
            break;
        case SVC_OP_END_EXECUTE: // schedule ids 1..3 reach the stub-erase arm after a successful
                                 // BEGIN_EXECUTE; others the unknown-id arm
            request = Common::MakeShared<Attributes>();
            IF_FALSE_LOGE_AND_RETURN(request != nullptr);
            request->SetInt32Value(Attributes::ATTR_MSG_TYPE, END_EXECUTE);
            request->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, 1 + parcel.ReadUint32() % 3U);
            break;
        case SVC_OP_KEEP_ALIVE: // KEEP_ALIVE: instant success
            request = Common::MakeShared<Attributes>();
            IF_FALSE_LOGE_AND_RETURN(request != nullptr);
            request->SetInt32Value(Attributes::ATTR_MSG_TYPE, KEEP_ALIVE);
            break;
        case SVC_OP_EMPTY: // empty request: the ATTR_MSG_TYPE getter failure arm
            request = Common::MakeShared<Attributes>();
            break;
        default: // arbitrary supported / unsupported message types
            request = Common::MakeShared<Attributes>();
            IF_FALSE_LOGE_AND_RETURN(request != nullptr);
            request->SetInt32Value(Attributes::ATTR_MSG_TYPE,
                REMOTE_MSG_TYPES[parcel.ReadUint32() % REMOTE_MSG_TYPE_COUNT]);
            break;
    }
    IF_FALSE_LOGE_AND_RETURN(request != nullptr);
    service.OnMessage(connectionName, "fuzzsrc", request, reply);
    DrainPendingTasks();
    if (op == 1) { // direct Proc* calls keep every handler reachable
        (void)service.ProcQueryExecutorInfoRequest(request, reply);
    }
    if (op == SVC_OP_END_EXECUTE) {
        (void)service.ProcEndExecuteRequest(request, reply);
    }
    DrainPendingTasks();
}

void RunRemoteMsgUtil(Parcel &parcel)
{
    std::string connectionName;
    (void)RemoteMsgUtil::GetConnectionName(parcel.ReadUint64(), connectionName);
    RunRemoteMsgUtilAuthParam(parcel);
    RunRemoteMsgUtilExecutorInfo(parcel);
    // GetQueryExecutorInfoReply: a single type with a registered local
    // executor encodes; empty and two-type lists fail the shape check
    const uint32_t shape = parcel.ReadUint32() % 4U;
    std::vector<int32_t> authTypes;
    if (shape != 0) {
        authTypes.push_back(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    }
    if (shape == MSG_UTIL_SHAPE_TWO_TYPES) {
        authTypes.push_back(FACE);
    }
    int32_t role = (shape == 3) ? static_cast<int32_t>(ALL_IN_ONE) : static_cast<int32_t>(COLLECTOR);
    Attributes attr;
    (void)RemoteMsgUtil::GetQueryExecutorInfoReply(authTypes, role, LocalFuzzUdid(), attr);
}


void RunRemoteExecutorProxy(Parcel &parcel, const std::string &connectionName)
{
    ExecutorInfo info = {};
    info.authType = static_cast<AuthType>(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    info.executorRole = ALL_IN_ONE;
    info.executorSensorHint = 1;
    info.executorMatcher = parcel.ReadUint32() % 2U;
    info.esl = ESL1;
    info.deviceUdid = LocalFuzzUdid();
    auto proxy = Common::MakeShared<RemoteExecutorProxy>(connectionName, info);
    IF_FALSE_LOGE_AND_RETURN(proxy != nullptr);
    (void)proxy->Start(); // CoAuthClient::Register decides in-process; both arms valid
    RunProxyMessages(parcel, *proxy, connectionName);
    auto messenger = std::make_shared<MockExecutorMessenger>();
    std::vector<uint8_t> publicKey(parcel.ReadUint32() % 16U, parcel.ReadUint8());
    std::vector<uint64_t> templateIds = {parcel.ReadUint64()};
    proxy->OnMessengerReady(messenger, publicKey, templateIds);
    ForwardProxyExecutorCommands(parcel, *proxy, publicKey);
    DrainPendingTasks();
}

// Direct StartRemoteAuthContext: builds an AuthenticationPara plus a
// RemoteAuthContextParam against the fuzz networkId and lets the service
// create the remote auth context (or fail on its guards).
void RunStartRemoteAuthContext(Parcel &parcel)
{
    RemoteAuthService &service = RemoteAuthService::GetInstance();
    Authentication::AuthenticationPara para = {};
    para.userId = MAIN_USER_ID;
    para.authType = static_cast<AuthType>(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    para.atl = ATL1;
    para.tokenId = parcel.ReadUint32();
    para.challenge.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    para.callerName = "com.test.sample";
    para.sdkVersion = START_AUTH_SDK_VERSION;
    RemoteAuthContextParam remoteParam = {};
    remoteParam.authType = para.authType;
    remoteParam.connectionName = NextRemoteConnName("sacconn");
    remoteParam.collectorNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    remoteParam.executorInfoMsg.assign(parcel.ReadUint32() % 16U, parcel.ReadUint8());
    auto contextCallback = Common::MakeShared<ContextCallbackImpl>(
        new (std::nothrow) DummyIamCallbackInterface(), static_cast<OperationType>(TRACE_AUTH_USER_BEHAVIOR));
    IF_FALSE_LOGE_AND_RETURN(contextCallback != nullptr);
    int lastError = 0;
    (void)service.StartRemoteAuthContext(para, remoteParam, contextCallback, lastError);
    DrainPendingTasks();
}

// The three AuthUser remote shapes: no remote param, invoker with verifier
// networkId, verifier with collector networkId (plus collector tokenId).
void RunRemoteAuthUser(Parcel &parcel, UserAuthService &service)
{
    const uint32_t shape = parcel.ReadUint32() % 3U;
    IpcAuthParamInner param = {};
    param.userId = MAIN_USER_ID;
    param.isUserIdSpecified = true;
    param.authType = parcel.ReadBool() ? FACE : FINGERPRINT;
    param.authTrustLevel = static_cast<int32_t>(ATL1);
    IpcRemoteAuthParam remoteParam = {};
    remoteParam.isHasRemoteAuthParam = shape != 0;
    if (shape == 1) {
        remoteParam.isHasVerifierNetworkId = true;
        remoteParam.verifierNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    }
    if (shape == AUTH_USER_SHAPE_VERIFIER) {
        remoteParam.isHasCollectorNetworkId = true;
        remoteParam.collectorNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
        remoteParam.isHasCollectorTokenId = parcel.ReadBool();
        remoteParam.collectorTokenId = parcel.ReadUint32();
    }
    uint64_t contextId = 0;
    (void)service.AuthUser(param, remoteParam,
        sptr<IIamCallback>(new (std::nothrow) DummyIamCallbackInterface()), contextId);
    DrainPendingTasks();
    if (contextId != 0) {
        uint64_t cancelled = contextId;
        (void)service.CancelAuthOrIdentify(cancelled, ORIGINAL_CANCEL);
        DrainPendingTasks();
    }
}

void FuzzSoftBusRemoteSequence(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &authService = *UserAuthService::GetInstance();
    GrantRemotePermissions(parcel);
    RegisterRemoteExecutors(parcel);
    StartSoftBus(parcel);
    std::string connectionName = parcel.ReadBool() ? "fuzzconn" : "fuzzconn2";
    RunSoftBusConnection(parcel, connectionName);
    PrimeConnectionKeepAlive(connectionName);
    uint32_t steps = 4 + parcel.ReadUint32() % 5U; // 4..8 bounded ops per dispatch
    for (uint32_t step = 0; step < steps; ++step) {
        switch (parcel.ReadUint32() % 9U) {
            case 0:
                RunSoftBusConnection(parcel, connectionName);
                break;
            case 1:
                RunSoftBusBytes(parcel);
                break;
            case SEQ_OP_SOFTBUS_EVENTS:
                RunSoftBusEvents(parcel);
                break;
            case SEQ_OP_SOFTBUS_SEND:
                RunSoftBusSend(parcel);
                break;
            case SEQ_OP_REMOTE_SERVICE:
                RunRemoteAuthService(parcel);
                break;
            case SEQ_OP_START_CONTEXT:
                RunStartRemoteAuthContext(parcel);
                break;
            case SEQ_OP_MSG_UTIL:
                RunRemoteMsgUtil(parcel);
                break;
            case SEQ_OP_EXECUTOR_PROXY:
                RunRemoteExecutorProxy(parcel, connectionName);
                break;
            default:
                RunRemoteAuthUser(parcel, authService);
                break;
        }
    }
    FireMockSocketShutdown(0);
    ClearMockSockets();
    ClearMockDeviceManager();
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Branch-driven SoftBusManager lifecycle arms carried over from the former
// soft_bus_fuzzer.cpp: socket / device init-uninit, and the server / client
// bind-shutdown-bytes callbacks driven through direct calls.
void FuzzSoftBusManagerSecond(Parcel &parcel)
{
    IAM_LOGI("start");
    SoftBusManager::GetInstance().GetServerSocket();
    SoftBusManager::GetInstance().Stop();
    SoftBusManager::GetInstance().DeviceInit();
    SoftBusManager::GetInstance().DeviceUnInit();
    SoftBusManager::GetInstance().ServiceSocketInit();
    SoftBusManager::GetInstance().ServiceSocketUnInit();
    SoftBusManager::GetInstance().ClearServerSocket();
    IAM_LOGI("end");
}

void FuzzSoftBusManagerServer(Parcel &parcel)
{
    IAM_LOGI("start");
    SoftBusManager::GetInstance().ServiceSocketInit();
    auto serverSocket = SoftBusManager::GetInstance().GetServerSocket();
    if (serverSocket != nullptr) {
        ShutdownReason reason = SHUTDOWN_REASON_UNKNOWN;
        SoftBusManager::GetInstance().OnShutdown(serverSocket->GetSocketId(), reason);

        PeerSocketInfo info;
        SoftBusManager::GetInstance().OnBind(serverSocket->GetSocketId(), info);

        std::string data = parcel.ReadString();
        SoftBusManager::GetInstance().OnServerBytes(serverSocket->GetSocketId(), &data, data.size());
    }
    SoftBusManager::GetInstance().ServiceSocketUnInit();
}

void FuzzSoftBusManagerClient(Parcel &parcel)
{
    std::string connectionName = parcel.ReadString();
    uint32_t tokenId = parcel.ReadUint32();
    std::string networkId = parcel.ReadString();
    SoftBusManager::GetInstance().DoOpenConnection(connectionName, tokenId, networkId);
    auto clientSocket = SoftBusManager::GetInstance().FindClientSocket(connectionName);
    if (clientSocket != nullptr) {
        PeerSocketInfo info;
        SoftBusManager::GetInstance().OnBind(clientSocket->GetSocketId(), info);
        ShutdownReason reason = SHUTDOWN_REASON_LOCAL;
        SoftBusManager::GetInstance().OnShutdown(clientSocket->GetSocketId(), reason);
        std::string data = parcel.ReadString();
        SoftBusManager::GetInstance().OnClientBytes(clientSocket->GetSocketId(), &data, data.size());
    }
    SoftBusManager::GetInstance().DoCloseConnection(connectionName);
}

void FuzzSoftBusManagerInit(Parcel &parcel)
{
    IAM_LOGI("start");
    SoftBusManager::GetInstance().Stop();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzSoftBusRemoteSequence);
IAM_FUZZ_REGISTER(FuzzSoftBusManagerInit);
IAM_FUZZ_REGISTER(FuzzSoftBusManagerSecond);
IAM_FUZZ_REGISTER(FuzzSoftBusManagerServer);
IAM_FUZZ_REGISTER(FuzzSoftBusManagerClient);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
