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


#include "parcel.h"

#include <cstdint>
#include <string>
#include <vector>

#include "dummy_authentication.h"
#include "dummy_context_pool.h"
#include "dummy_iam_callback_interface.h"
#include "dummy_executor_callback_interface.h"
#include "dummy_schedule_node_callback.h"

#include "attributes.h"
#include "co_auth_client_defines.h"
#include "co_auth_service.h"
#include "context_pool.h"
#include "context_callback_impl.h"
#include "context_factory.h"
#include "device_manager_util.h"
#include "fake_relative_timer.h"
#include "fake_runtime_resetter.h"
#include "fake_thread_handler.h"
#include "iam_event_dispatcher.h"
#include "iam_check.h"
#include "simple_auth_context.h"
#include "system_ability_definition.h"
#include "iam_common_defines.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "local_remote_auth_context.h"
#include "../common/remote_connect_fuzz_helper.h"
#include "mock_executor_callback_fuzz.h"
#include "mock_iuser_auth_engine.h"
#include "mock_ipc_common.h"
#include "mock_system_ability_listener.h"
#include "mock_system_ability_manager_client.h"
#include "remote_auth_context.h"
#include "remote_auth_invoker_context.h"
#include "remote_iam_callback.h"

#include "mock_socket.h"
#include "remote_connect_listener_manager.h"
#include "soft_bus_manager.h"
#include "soft_bus_message.h"
#include "remote_message.h"
#include "remote_msg_util.h"
#include "context_appstate_observer.h"
#include "auth_widget_helper.h"
#include "remote_auth_service.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_REMOTE_AUTH_CONTEXT

#undef private

using namespace std;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr int32_t RAC_SDK_VERSION = 12;
constexpr int32_t RAC_FAKE_USER_ID = 0x11;
constexpr uint64_t RAC_FAKE_CONTEXT_ID = 0x51;
constexpr uint32_t OPERATION_TYPE = 1;

void FillIAttributes(Parcel &parcel, Attributes &attributes)
{
    bool fillNull = parcel.ReadBool();
    if (fillNull) {
        return;
    }

    attributes.SetUint64Value(Attributes::ATTR_TEMPLATE_ID, parcel.ReadUint64());
    attributes.SetUint64Value(Attributes::ATTR_CALLER_UID, parcel.ReadUint64());
    attributes.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, parcel.ReadUint32());
    attributes.SetUint32Value(Attributes::ATTR_MSG_TYPE, parcel.ReadUint32());
    attributes.SetUint32Value(Attributes::ATTR_REMAIN_TIMES, parcel.ReadUint32());
    attributes.SetUint32Value(Attributes::ATTR_FREEZING_TIME, parcel.ReadUint32());
    attributes.SetInt32Value(Attributes::ATTR_RESULT, parcel.ReadInt32());
    std::vector<uint64_t> templateIdList;
    FillFuzzUint64Vector(parcel, templateIdList);
    attributes.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, templateIdList);
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(parcel, extraInfo);
    attributes.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo);
    attributes.SetUint64Value(Attributes::ATTR_CALLER_UID, parcel.ReadUint64());
    attributes.SetUint32Value(Attributes::ATTR_SCHEDULE_MODE, parcel.ReadUint32());
}

void ContextAppStateObserverFuzzTest(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto &contextAppStateObserver = ContextAppStateObserverManager::GetInstance();
    auto contextCallback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));
    uint64_t contextId = parcel.ReadUint64();

    contextAppStateObserver.SubscribeAppState(contextId, contextCallback);
    std::string callerName = parcel.ReadString();
    if (callerName.empty()) {
        return;
    }
    contextCallback->SetTraceCallerName(callerName);
    contextAppStateObserver.SubscribeAppState(contextId, contextCallback);

    contextAppStateObserver.UnSubscribeAppState(contextId);

    std::string bundleName = parcel.ReadString();
    if (bundleName.empty()) {
        return;
    }
    auto contextApp = MakeShared<ContextAppStateObserver>(contextId, bundleName);
    AppStateData appStateData;
    appStateData.state = static_cast<int32_t>(ApplicationState::APP_STATE_BACKGROUND);
    appStateData.bundleName = "com.homs.settings";

    contextApp->OnAppStateChanged(appStateData);

    contextApp->OnForegroundApplicationChanged(appStateData);

    int32_t userId = parcel.ReadInt32();
    contextApp->ProcAppStateChanged(userId);
    IAM_LOGI("end");
}

void RemoteAuthContextFuzzTest(Parcel &parcel)
{
    IAM_LOGI("begin");
    const int32_t racSdkVersionLegacy = 11;
    uint64_t newContextId = parcel.ReadUint64();
    Authentication::AuthenticationPara para = {};
    para.userId = RAC_FAKE_USER_ID;
    para.callerName = "com.ohos.test";
    para.sdkVersion = racSdkVersionLegacy;
    para.authType = FACE;
    para.atl = ATL3;
    auto auth = MakeShared<AuthenticationImpl>(newContextId, para);
    auto contextCallback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));
    RemoteAuthContextParam param;
    param.authType = ALL;
    param.connectionName = parcel.ReadString();
    param.collectorNetworkId = parcel.ReadString();
    param.executorInfoMsg = {};
    auto remoteAuthContext = MakeShared<RemoteAuthContext>(
        newContextId, auth, param, false, contextCallback
    );

    remoteAuthContext->GetContextType();

    std::vector<uint8_t> msg;
    FillFuzzUint8Vector(parcel, msg);
    remoteAuthContext->SetExecutorInfoMsg(msg);
    remoteAuthContext->OnStart();
    remoteAuthContext->StartAuth();
    remoteAuthContext->StartAuthDelayed();
    remoteAuthContext->OnTimeOut();
    std::string connectionName = parcel.ReadString();
    remoteAuthContext->OnConnectStatus(connectionName, ConnectStatus::DISCONNECTED);
    remoteAuthContext->OnConnectStatus(connectionName, ConnectStatus::CONNECTED);

    IAM_LOGI("end");
}

void RemoteAuthInvokerContextFuzzTest(Parcel &parcel)
{
    IAM_LOGI("begin");

    uint64_t contextId = parcel.ReadUint64();
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    AuthParamInner authParam = {
        .userId = parcel.ReadInt32(),
        .challenge = challenge,
        .authType = static_cast<AuthType>(parcel.ReadInt32()),
        .authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadInt32()),
    };
    auto contextCallback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));

    RemoteAuthInvokerContextParam param;
    param.connectionName = parcel.ReadString();
    param.verifierNetworkId = parcel.ReadString();
    param.collectorNetworkId = parcel.ReadString();
    param.tokenId = parcel.ReadUint32();
    param.collectorTokenId = parcel.ReadUint32();
    param.callerName = parcel.ReadString();
    param.callerType = parcel.ReadInt32();

    auto remoteAuthInvokerContext = MakeShared<RemoteAuthInvokerContext>(
        contextId, authParam, param, contextCallback
    );
    remoteAuthInvokerContext->GetContextType();
    remoteAuthInvokerContext->GetTokenId();

    std::string connectionName = parcel.ReadString();
    remoteAuthInvokerContext->OnConnectStatus(connectionName, ConnectStatus::DISCONNECTED);
    remoteAuthInvokerContext->OnConnectStatus(connectionName, ConnectStatus::CONNECTED);
    remoteAuthInvokerContext->SetVerifierContextId(contextId);
    remoteAuthInvokerContext->OnTimeOut();

    std::string srcEndPoint = parcel.ReadString();
    auto request = MakeShared<Attributes>();
    auto reply = MakeShared<Attributes>();
    request->SetUint32Value(Attributes::ATTR_MSG_TYPE, parcel.ReadUint32());
    remoteAuthInvokerContext->OnMessage(connectionName, srcEndPoint, request, reply);

    int32_t resultCode = parcel.ReadInt32();
    auto scheduleResultAttr = MakeShared<Attributes>();

    remoteAuthInvokerContext->OnResult(resultCode, scheduleResultAttr);

    remoteAuthInvokerContext->OnStart();
    remoteAuthInvokerContext->OnStop();
    Attributes extraInfo;
    FillIAttributes(parcel, extraInfo);
    remoteAuthInvokerContext->ProcAuthTipMsg(extraInfo);
    extraInfo.SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_REMOTE_AUTH_RESULT);
    auto requestMsg = MakeShared<Attributes>(extraInfo.Serialize());
    remoteAuthInvokerContext->OnMessage(connectionName, srcEndPoint, requestMsg, reply);
    IAM_LOGI("end");
}

// brings up executor + softbus + a primed connection so the callback messages
// actually leave the process; defined with the deep-flow cases below
void StartRemoteStack(Parcel &parcel, const std::string &connectionName);

void RemoteIamCallbackFuzzTest(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::string connectionName = "iamconn";
    StartRemoteStack(parcel, connectionName);
    auto remoteCallback = MakeShared<RemoteIamCallback>(connectionName);
    IF_FALSE_LOGE_AND_RETURN(remoteCallback != nullptr);
    int32_t result = parcel.ReadBool() ? SUCCESS : FAIL;
    Attributes extraInfo;
    extraInfo.SetInt32Value(Attributes::ATTR_RESULT, result);
    (void)remoteCallback->OnResult(result, extraInfo.Serialize());
    (void)remoteCallback->OnAcquireInfo(COLLECTOR, parcel.ReadInt32(), extraInfo.Serialize());

    // unreachable connection: the SendMessage failure arm of both messages
    std::string deadConnection = "deadconn";
    auto deadCallback = MakeShared<RemoteIamCallback>(deadConnection);
    IF_FALSE_LOGE_AND_RETURN(deadCallback != nullptr);
    (void)deadCallback->OnResult(result, extraInfo.Serialize());
    (void)deadCallback->OnAcquireInfo(VERIFIER, parcel.ReadInt32(), std::vector<uint8_t>());

    (void)remoteCallback->AsObject();
    DrainPendingTasks();
    IAM_LOGI("end");
}

void FuzzGetUserAuthProfile(Parcel &parcel)
{
    int32_t userId = parcel.ReadInt32();
    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    ContextFactory::AuthProfile profile = {};
    std::vector<uint64_t> credIds;
    FillFuzzUint64Vector(parcel, credIds);
    AuthWidgetHelper::GetUserAuthProfile(userId, authType, profile, credIds);
}

void FuzzParseAttributes(Parcel &parcel)
{
    Attributes extraInfo;
    FillIAttributes(parcel, extraInfo);
    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    ContextFactory::AuthProfile profile = {};
    AuthWidgetHelper::ParseAttributes(extraInfo, authType, profile);
}

void FuzzCheckValidSolution(Parcel &parcel)
{
    int32_t userId = MAIN_USER_ID;
    std::vector<AuthType> authTypeList = {PIN, FACE, FINGERPRINT};
    AuthTrustLevel atl = ATL2;
    std::vector<AuthType> validTypeList = {PIN, FACE, FINGERPRINT};
    AuthWidgetHelper::CheckValidSolution(userId, authTypeList, atl, validTypeList);
}

void FuzzSetReuseUnlockResult(Parcel &parcel)
{
    int32_t apiVersion = parcel.ReadInt32();
    Attributes extraInfo;
    FillIAttributes(parcel, extraInfo);
    EngReuseUnlockInfo info;
    AuthWidgetHelper::SetReuseUnlockResult(apiVersion, info, extraInfo);
}

void FuzzCheckReuseUnlockResult(Parcel &parcel)
{
    ContextFactory::AuthWidgetContextPara para;
    para.userId = MAIN_USER_ID;
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    para.challenge = challenge;
    ReuseUnlockResult reuseUnlockResult = {};
    reuseUnlockResult.isReuse = parcel.ReadBool();
    reuseUnlockResult.reuseDuration = parcel.ReadUint64();
    para.userId = parcel.ReadInt32();
    para.atl = static_cast<AuthTrustLevel>(parcel.ReadInt32());
    Attributes extraInfo;
    FillIAttributes(parcel, extraInfo);
    AuthWidgetHelper::CheckReuseUnlockResult(para, reuseUnlockResult, extraInfo);
}

// Per-case pre-hook: the case family runs against a fresh event dispatcher.
void SetupIamEventDispatcherForFuzz()
{
    SetIamEventDispatcher(CreateIamEventDispatcher());
}

// ---- deep remote-context flows: real executor, real softbus, real protocol ----

// fuzz network-id variants for the client connection, its bound socket and
// the device udid of the primed executor reply
constexpr uint32_t CLIENT_NET_ID_VARIANT = 2;
constexpr uint32_t CLIENT_BIND_NET_ID_VARIANT = 3;
constexpr uint32_t UDID_NET_ID_VARIANT = 4;
constexpr uint32_t ACK_WINDOW_SPAN = 8;
constexpr size_t EXECUTOR_REPLY_SIGNED_LEN = 8;
constexpr size_t FIXED_CHALLENGE_LEN = 8;
constexpr uint32_t DECODE_ROUNDS = 3;
constexpr uint32_t INVOKER_REPLY_ARM_COUNT = 4;
constexpr uint32_t INVOKER_REPLY_NO_CONTEXT_ID = 3;
constexpr uint32_t VERIFIER_REPLY_ARM_COUNT = 3;

// Bring up the remote stack: ALL_IN_ONE executors for every remote-capable
void StartRemoteStack(Parcel &parcel, const std::string &connectionName)
{
    sptr<CoAuthService> service = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    // ExecutorRegister is permission gated; without ACCESS_AUTH_RESPOOL no
    // node ever reaches ResourceNodePool and every remote query misses
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    std::string localUdid;
    (void)DeviceManagerUtil::GetInstance().GetLocalDeviceUdid(localUdid);
    for (int32_t authType : REMOTE_AUTH_TYPES) {
        IpcExecutorRegisterInfo info = {};
        info.authType = authType;
        info.executorRole = ALL_IN_ONE;
        info.executorSensorHint = 1;
        info.executorMatcher = 1;
        info.esl = static_cast<int32_t>(ESL1);
        info.deviceUdid = localUdid;
        uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
        sptr<IExecutorCallback> callback =
            sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
        (void)service->ExecutorRegister(info, callback, executorIndex);
    }
    IpcExecutorRegisterInfo collectorInfo = {};
    collectorInfo.authType = FACE;
    collectorInfo.executorRole = COLLECTOR;
    collectorInfo.executorSensorHint = 1;
    collectorInfo.executorMatcher = 1;
    collectorInfo.esl = static_cast<int32_t>(ESL1);
    collectorInfo.deviceUdid = localUdid;
    uint64_t collectorIndex = INVALID_EXECUTOR_INDEX;
    sptr<IExecutorCallback> collectorCallback =
        sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
    (void)service->ExecutorRegister(collectorInfo, collectorCallback, collectorIndex);
    DrainPendingTasks();
    SoftBusManager::GetInstance().Start();
    FireSystemAbilityAdd(SOFTBUS_SERVER_SA_ID);
    (void)RemoteAuthService::GetInstance().Start(); // "RemoteService" endpoint listener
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

// One CONNECTED event per START_REMOTE_AUTH reply arm: each SendRequest
void PlayInvokerReplyArms(RemoteAuthInvokerContext &context, const std::string &connectionName)
{
    for (uint32_t arm = 0; arm < INVOKER_REPLY_ARM_COUNT; ++arm) {
        context.OnConnectStatus(connectionName, CONNECTED);
        DrainPendingTasks();
        Attributes reply;
        if (arm == 0) {
            reply.SetInt32Value(Attributes::ATTR_RESULT_CODE, SUCCESS);
            reply.SetUint64Value(Attributes::ATTR_CONTEXT_ID, RAC_FAKE_CONTEXT_ID);
        } else if (arm == 1) {
            reply.SetInt32Value(Attributes::ATTR_RESULT_CODE, GENERAL_ERROR);
        } else if (arm == INVOKER_REPLY_NO_CONTEXT_ID) {
            reply.SetInt32Value(Attributes::ATTR_RESULT_CODE, SUCCESS); // no context id arm
        }
        uint32_t base = ProbeMessageSeq(connectionName);
        FireAckWindow(connectionName, reply, base, ACK_WINDOW_SPAN);
        DrainPendingTasks();
    }
}

// Same play for the setup context's QUERY_EXECUTOR_INFO reply: success (with
// a decodable executor reply, which drives SetExecutorInfoMsg + StartAuth),
// failure code and missing result code.
void PlayVerifierReplyArms(RemoteAuthContext &context, const std::string &connectionName, AuthType authType)
{
    for (uint32_t arm = 0; arm < VERIFIER_REPLY_ARM_COUNT; ++arm) {
        context.OnConnectStatus(connectionName, CONNECTED);
        DrainPendingTasks();
        Attributes reply;
        if (arm == 0) {
            reply.SetInt32Value(Attributes::ATTR_RESULT_CODE, SUCCESS);
            ExecutorInfo info = {};
            info.authType = authType;
            info.executorRole = COLLECTOR;
            info.executorSensorHint = 1;
            info.esl = ESL1;
            info.deviceUdid = "fuzzcollectorudid";
            (void)RemoteMsgUtil::EncodeQueryExecutorInfoReply({info}, std::vector<uint8_t>(
                EXECUTOR_REPLY_SIGNED_LEN, 1), reply);
        } else if (arm == 1) {
            reply.SetInt32Value(Attributes::ATTR_RESULT_CODE, GENERAL_ERROR);
        }
        uint32_t base = ProbeMessageSeq(connectionName);
        FireAckWindow(connectionName, reply, base, ACK_WINDOW_SPAN);
        DrainPendingTasks();
    }
}

// The invoker's inbound message ladder: tip with and without the required
void PlayInvokerMsgLadder(Parcel &parcel, RemoteAuthInvokerContext &context, const std::string &connectionName)
{
    auto reply = MakeShared<Attributes>();
    auto tip = MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr && tip != nullptr);
    tip->SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_REMOTE_AUTH_TIP);
    tip->SetInt32Value(Attributes::ATTR_DEST_ROLE, COLLECTOR);
    tip->SetInt32Value(Attributes::ATTR_TIP_INFO, parcel.ReadInt32());
    context.OnMessage(connectionName, "fuzzsrc", tip, reply);
    auto bareTip = MakeShared<Attributes>(); // missing keys: getter failure arms
    IF_FALSE_LOGE_AND_RETURN(bareTip != nullptr);
    bareTip->SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_REMOTE_AUTH_TIP);
    context.OnMessage(connectionName, "fuzzsrc", bareTip, reply);
    auto result = MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(result != nullptr);
    result->SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_REMOTE_AUTH_RESULT);
    result->SetInt32Value(Attributes::ATTR_RESULT, SUCCESS);
    context.OnMessage(connectionName, "fuzzsrc", result, reply); // no signed blob arm
    result->SetUint8ArrayValue(Attributes::ATTR_SIGNED_AUTH_RESULT,
        std::vector<uint8_t>(parcel.ReadUint32() % 16U, parcel.ReadUint8()));
    MockIUserAuthEngine::Instance().SetFixedAuthResultFromMessage(true); // deterministic SUCCESS decode
    for (uint32_t i = 0; i < DECODE_ROUNDS; ++i) {
        context.OnMessage(connectionName, "fuzzsrc", result, reply); // SUCCESS decode arms + token set
    }
    MockIUserAuthEngine::Instance().SetFixedAuthResultFromMessage(false);
    for (uint32_t i = 0; i < DECODE_ROUNDS; ++i) {
        context.OnMessage(connectionName, "fuzzsrc", result, reply); // signed decode arms (env dice)
    }
    result->SetInt32Value(Attributes::ATTR_MSG_TYPE, QUERY_EXECUTOR_INFO); // default arm
    context.OnMessage(connectionName, "fuzzsrc", result, reply);
    auto missing = MakeShared<Attributes>(); // missing ATTR_RESULT arm
    missing->SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_REMOTE_AUTH_RESULT);
    context.OnMessage(connectionName, "fuzzsrc", missing, reply);
    DrainPendingTasks();
}

// RemoteAuthInvokerContext (the invoker side): OnStart registers the listener
void FuzzRemoteInvokerContextFlow(Parcel &parcel)
{
    IAM_LOGI("begin");
    const std::string connectionName = "invokerconn";
    StartRemoteStack(parcel, connectionName);
    AuthParamInner authParam = {};
    authParam.userId = MAIN_USER_ID;
    authParam.authType = FACE;
    authParam.authTrustLevel = ATL1;
    authParam.challenge.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    RemoteAuthInvokerContextParam param = {};
    param.connectionName = connectionName;
    param.verifierNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    param.collectorNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    param.tokenId = parcel.ReadUint32();
    param.collectorTokenId = parcel.ReadUint32();
    param.callerName = "com.test.sample";
    param.callerType = parcel.ReadInt32();
    auto callback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    // factory path derives the connection name from the local network id
    (void)ContextFactory::CreateRemoteAuthInvokerContext(authParam, param, callback);
    auto context = MakeShared<RemoteAuthInvokerContext>(1, authParam, param, callback);
    IF_FALSE_LOGE_AND_RETURN(context != nullptr);
    (void)context->GetContextType();
    (void)context->GetTokenId();
    (void)context->OnStart(); // udid lookup + listener + OpenConnection
    DrainPendingTasks();
    PlayInvokerReplyArms(*context, connectionName); // SendRequest + all reply arms
    PlayInvokerMsgLadder(parcel, *context, connectionName);

    context->SetVerifierContextId(parcel.ReadUint64());
    context->OnTimeOut(); // TIMEOUT result; later notifications latch on completed_
    AdvanceFakeClockMs(4U * 60U * 1000U); // the OnStart cancel timer: fires the timeout lambda
    DrainTasksAndExpiredTimers();
    context->OnConnectStatus(connectionName, DISCONNECTED);
    context->OnConnectStatus("other", CONNECTED); // name mismatch arm
    context->OnResult(SUCCESS, MakeShared<Attributes>()); // unsupported arm
    (void)context->OnStop();
    DrainPendingTasks();
    IAM_LOGI("end");
}

// The SetupConnection arm of the verifier flow: an empty executor message so
// OnStart registers the endpoint listener, then the wrapper null-arms and the
// QUERY_EXECUTOR_INFO reply arms run over the primed connection.
void RunVerifierSetupConnectionArms(const RemoteAuthContextParam &param, const Authentication::AuthenticationPara &para,
    const std::string &connectionName, const std::shared_ptr<ContextCallback> &callback)
{
    // empty executor message: OnStart runs SetupConnection, the connection-up
    // event fires OnConnectStatus(CONNECTED) -> SendQueryExecutorInfoMsg
    RemoteAuthContextParam setupParam = param;
    setupParam.executorInfoMsg = {};
    auto setupContext = MakeShared<RemoteAuthContext>(3, MakeShared<AuthenticationImpl>(3, para), setupParam,
        false, callback);
    IF_FALSE_LOGE_AND_RETURN(setupContext != nullptr);
    (void)setupContext->OnStart();
    DrainPendingTasks(); // OnConnectionUp posts CONNECTED into the context
    // the verifier endpoint wrapper the SetupConnection registered, driven
    // through its null request / null reply arms
    auto setupListener = RemoteConnectListenerManager::GetInstance().FindListener(connectionName,
        REMOTE_AUTH_CONTEXT_ENDPOINT_NAME);
    if (setupListener != nullptr) {
        std::shared_ptr<Attributes> nullMsg;
        auto setupReply = MakeShared<Attributes>();
        setupListener->OnMessage(connectionName, "fuzzsrc", nullMsg, setupReply);
        setupListener->OnMessage(connectionName, "fuzzsrc", MakeShared<Attributes>(), nullMsg);
    }
    PlayVerifierReplyArms(*setupContext, connectionName, setupParam.authType);
    AdvanceFakeClockMs(4U * 60U * 1000U); // the OnStart cancel timer: fires the timeout lambda
    DrainTasksAndExpiredTimers();
    setupContext->OnConnectStatus(connectionName, DISCONNECTED);
    setupContext->StartAuthDelayed(); // empty message -> NotifyResult(fail) arm
    DrainPendingTasks();
}

// RemoteAuthContext (the verifier side): one instance with a prefilled
void FuzzRemoteAuthContextFlow(Parcel &parcel)
{
    IAM_LOGI("begin");
    const std::string connectionName = "verifierconn";
    StartRemoteStack(parcel, connectionName);
    Authentication::AuthenticationPara para = {};
    para.userId = MAIN_USER_ID;
    para.authType = PIN;
    para.atl = ATL1;
    para.tokenId = parcel.ReadUint32();
    para.challenge.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    para.callerName = "com.test.sample";
    para.sdkVersion = RAC_SDK_VERSION;
    auto callback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    RemoteAuthContextParam param = {};
    param.authType = PIN;
    param.connectionName = connectionName;
    param.collectorNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    Attributes executorReply;
    ExecutorInfo info = {};
    info.authType = PIN;
    info.executorRole = COLLECTOR;
    info.executorSensorHint = 1;
    info.executorMatcher = 1;
    info.esl = ESL1;
    info.deviceUdid = MakeFuzzNetworkId(UDID_NET_ID_VARIANT);
    (void)RemoteMsgUtil::EncodeQueryExecutorInfoReply({info}, std::vector<uint8_t>(EXECUTOR_REPLY_SIGNED_LEN, 1),
        executorReply);
    param.executorInfoMsg = executorReply.Serialize();
    auto context = MakeShared<RemoteAuthContext>(2, MakeShared<AuthenticationImpl>(2, para), param, false, callback);
    IF_FALSE_LOGE_AND_RETURN(context != nullptr);
    (void)context->GetContextType();
    context->SetExecutorInfoMsg(param.executorInfoMsg);
    WidgetParamInner widgetParam = {};
    context->SetRemoteAuthParam(widgetParam, sptr<IModalCallback>(nullptr)); // base: not implemented
    (void)context->OnStart(); // direct StartAuth: decode + proxy + schedule
    DrainPendingTasks();
    context->StartAuthDelayed();
    context->OnTimeOut();
    AdvanceFakeClockMs(4U * 60U * 1000U); // the OnStart cancel timer: fires the timeout lambda
    DrainTasksAndExpiredTimers();
    context->OnConnectStatus(connectionName, DISCONNECTED);
    context->OnConnectStatus("other", CONNECTED); // name mismatch arm
    DrainPendingTasks();
    RunVerifierSetupConnectionArms(param, para, connectionName, callback);
    IAM_LOGI("end");
}

// LocalRemoteAuthContext: local authentication with a remote collector udid.
void FuzzLocalRemoteAuthContextFlow(Parcel &parcel)
{
    IAM_LOGI("begin");
    StartRemoteStack(parcel, "localconn");
    Authentication::AuthenticationPara para = {};
    para.userId = MAIN_USER_ID;
    para.authType = PIN;
    para.atl = ATL1;
    para.tokenId = parcel.ReadUint32();
    para.challenge.assign(FIXED_CHALLENGE_LEN, 1);
    para.callerName = "com.test.sample";
    para.sdkVersion = RAC_SDK_VERSION;
    auto callback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    LocalRemoteAuthContextParam localParam = {};
    localParam.collectorNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    LocalRemoteAuthContextParam factoryParam = localParam;
    (void)ContextFactory::CreateLocalRemoteAuthContext(para, factoryParam, false, callback);
    auto context = MakeShared<LocalRemoteAuthContext>(4, MakeShared<AuthenticationImpl>(4, para), localParam,
        false, callback);
    IF_FALSE_LOGE_AND_RETURN(context != nullptr);
    (void)context->GetContextType();
    (void)context->OnStart(); // collector udid lookup + local schedule start
    DrainPendingTasks();
    context->OnTimeOut();
    AdvanceFakeClockMs(4U * 60U * 1000U); // the OnStart cancel timer: fires the timeout lambda
    DrainTasksAndExpiredTimers();
    DrainPendingTasks();
    IAM_LOGI("end");
}

// The ConnectionListener objects that the remote contexts registered are
void FuzzRemoteListenerReplay(Parcel &parcel)
{
    IAM_LOGI("begin");
    const std::string connectionName = "replayconn";
    StartRemoteStack(parcel, connectionName);
    AuthParamInner authParam = {};
    authParam.userId = MAIN_USER_ID;
    authParam.authType = FACE;
    authParam.authTrustLevel = ATL1;
    RemoteAuthInvokerContextParam param = {};
    param.connectionName = connectionName;
    param.verifierNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    param.collectorNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    param.collectorTokenId = parcel.ReadUint32();
    param.callerName = "com.test.sample";
    param.callerType = parcel.ReadInt32();
    auto callback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    auto context = MakeShared<RemoteAuthInvokerContext>(5, authParam, param, callback);
    IF_FALSE_LOGE_AND_RETURN(context != nullptr);
    (void)context->OnStart(); // registers the invoker endpoint listener
    DrainPendingTasks();
    auto listener = RemoteConnectListenerManager::GetInstance().FindListener(connectionName,
        REMOTE_AUTH_INVOKER_CONTEXT_ENDPOINT_NAME);
    IF_FALSE_LOGE_AND_RETURN(listener != nullptr);
    auto reply = MakeShared<Attributes>();
    auto request = MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr && request != nullptr);
    std::shared_ptr<Attributes> nullMsg;
    listener->OnMessage(connectionName, "fuzzsrc", nullMsg, reply); // null request arm
    listener->OnMessage(connectionName, "fuzzsrc", request, nullMsg); // null reply arm
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_REMOTE_AUTH_TIP);
    request->SetInt32Value(Attributes::ATTR_DEST_ROLE, COLLECTOR);
    request->SetInt32Value(Attributes::ATTR_TIP_INFO, parcel.ReadInt32());
    listener->OnMessage(connectionName, "fuzzsrc", request, reply); // tip forward to the context
    listener->OnConnectStatus(connectionName, CONNECTED); // SendRequest over the primed stack
    listener->OnConnectStatus(connectionName, DISCONNECTED); // NotifyResult(REMOTE_DEVICE_CONNECTION_FAIL)
    DrainPendingTasks();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER_WITH_SETUP(ContextAppStateObserverFuzzTest, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(RemoteAuthContextFuzzTest, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(RemoteAuthInvokerContextFuzzTest, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(RemoteIamCallbackFuzzTest, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRemoteInvokerContextFlow, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRemoteAuthContextFlow, SetupIamEventDispatcherForFuzz);
// An invoker whose auth type has no local COLLECTOR on this stack: OnStart
void FuzzInvokerQueryMiss(Parcel &parcel)
{
    IAM_LOGI("begin");
    const std::string connectionName = "missconn";
    StartRemoteStack(parcel, connectionName);
    AuthParamInner authParam = {};
    authParam.userId = MAIN_USER_ID;
    authParam.authType = FINGERPRINT; // no FINGERPRINT COLLECTOR on this stack
    authParam.authTrustLevel = ATL1;
    RemoteAuthInvokerContextParam param = {};
    param.connectionName = connectionName;
    param.verifierNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    param.collectorNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    auto callback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    auto context = MakeShared<RemoteAuthInvokerContext>(6, authParam, param, callback);
    IF_FALSE_LOGE_AND_RETURN(context != nullptr);
    (void)context->OnStart();
    DrainPendingTasks();
    context->OnConnectStatus(connectionName, CONNECTED); // SendRequest -> query miss -> NotifyResult
    DrainPendingTasks();
    auto second = MakeShared<RemoteAuthInvokerContext>(7, authParam, param, callback);
    IF_FALSE_LOGE_AND_RETURN(second != nullptr);
    (void)second->OnStart(); // listener already registered arm
    DrainPendingTasks();
    IAM_LOGI("end");
}

// A RemoteAuthContext whose executor reply decodes, built on the primed
// stack; the caller decides whether the co-auth SA is armed.
std::shared_ptr<RemoteAuthContext> MakeArmedAuthContext(uint64_t contextId, const std::string &connectionName,
    const Authentication::AuthenticationPara &authPara, Parcel &parcel,
    const std::shared_ptr<ContextCallback> &callback)
{
    RemoteAuthContextParam param = {};
    param.authType = PIN;
    param.connectionName = connectionName;
    param.collectorNetworkId = MakeFuzzNetworkId(parcel.ReadUint32() % 10U);
    Attributes executorReply;
    ExecutorInfo info = {};
    info.authType = PIN;
    info.executorRole = COLLECTOR;
    info.executorSensorHint = 1;
    info.executorMatcher = 1;
    info.esl = ESL1;
    info.deviceUdid = MakeFuzzNetworkId(UDID_NET_ID_VARIANT);
    IF_FALSE_LOGE_AND_RETURN_VAL(RemoteMsgUtil::EncodeQueryExecutorInfoReply({info},
        std::vector<uint8_t>(EXECUTOR_REPLY_SIGNED_LEN, 1), executorReply), nullptr);
    param.executorInfoMsg = executorReply.Serialize();
    return MakeShared<RemoteAuthContext>(contextId, MakeShared<AuthenticationImpl>(contextId, authPara), param,
        false, callback);
}

// RemoteAuthContext::StartAuth with the CoAuthClient::Register loop closed
void FuzzRemoteAuthContextArmed(Parcel &parcel)
{
    IAM_LOGI("begin");
    sptr<CoAuthService> service = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    ArmMockSystemAbility(SUBSYS_USERIAM_SYS_ABILITY_AUTHEXECUTORMGR, service->AsObject());
    const std::string connectionName = "armedconn";
    StartRemoteStack(parcel, connectionName);
    Authentication::AuthenticationPara para = {};
    para.userId = MAIN_USER_ID;
    para.authType = PIN;
    para.atl = ATL1;
    para.tokenId = parcel.ReadUint32();
    para.challenge.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    para.callerName = "com.test.sample";
    para.sdkVersion = RAC_SDK_VERSION;
    auto callback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    auto context = MakeArmedAuthContext(8, connectionName, para, parcel, callback);
    IF_FALSE_LOGE_AND_RETURN(context != nullptr);
    (void)context->OnStart(); // StartAuth: decode + armed register + schedule start
    DrainPendingTasks(); // the register posts OnMessengerReady onto the proxy
    context->StartAuthDelayed(); // second run on the same auth: shape arms
    DrainPendingTasks();
    context->OnConnectStatus("other", CONNECTED); // name mismatch arm
    context.reset();
    // fail arm: same flow without the armed SA and without the permission
    ClearMockSystemAbility();
    IpcCommon::DeleteAllPermission();
    auto failContext = MakeArmedAuthContext(9, "armedfail", para, parcel, callback);
    IF_FALSE_LOGE_AND_RETURN(failContext != nullptr);
    (void)failContext->OnStart(); // register fails: StartAuth early-return arm
    DrainPendingTasks();
    failContext->StartAuthDelayed(); // same fail: NotifyResult arm
    DrainPendingTasks();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER_WITH_SETUP(FuzzLocalRemoteAuthContextFlow, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRemoteListenerReplay, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzInvokerQueryMiss, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRemoteAuthContextArmed, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetUserAuthProfile, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzParseAttributes, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCheckValidSolution, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzSetReuseUnlockResult, SetupIamEventDispatcherForFuzz);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCheckReuseUnlockResult, SetupIamEventDispatcherForFuzz);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
