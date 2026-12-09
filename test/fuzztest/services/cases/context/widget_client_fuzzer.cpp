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

// Operation-sequence case for services/context/src/widget_client.cpp (class
// WidgetClient): command send and lifecycle in one flow.

#define LOG_FILE_ID LOG_FILE_WIDGET_CLIENT

#include "widget_client.h"

#include <cstdint>
#include <string>
#include <vector>

#include "auth_common.h"
#include "co_auth_service.h"
#include "context_pool.h"
#include "dummy_iam_callback_interface.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "fuzz_env.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "mock_executor_callback_fuzz.h"
#include "mock_ipc_common.h"
#include "parcel.h"
#include "remote_auth_callback_manager.h"
#include "user_auth_client_defines.h"
#include "user_auth_common_defines.h"
#include "user_auth_service.h"
#include "widget_context.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// fixed handle under which the remote-auth recipe registers its callback
constexpr uint32_t REMOTE_TOKEN_ID = 0x52504735;

// deduplicated combos only: CheckAuthWidgetType rejects duplicate types,
// PIN+PRIVATE_PIN mixes and COMPANION_DEVICE combined with other types. The
// single COMPANION_DEVICE entry drives isDirectAuth_ -> StartDirectAuth.
const std::vector<std::vector<int32_t>> WIDGET_COMBOS = {
    {PIN},
    {FACE},
    {FINGERPRINT},
    {PIN, FACE},
    {PIN, FINGERPRINT},
    {PIN, FACE, FINGERPRINT},
    {PRIVATE_PIN},
    {COMPANION_DEVICE},
};
constexpr int32_t SFU_API_VERSION = 12;
constexpr uint32_t CLOCK_ADVANCE_MODULO = 3000U;
constexpr size_t TIP_INFO_BYTES = 4;
constexpr uint32_t FREEZING_MODULO = 60;
constexpr uint32_t REMAIN_TIMES_MODULO = 20;
constexpr uint32_t TIP_TYPE_MODULO = 10U;
constexpr uint32_t TEARDOWN_DRAIN_ADVANCE_MS = 30000;
constexpr size_t WIDGET_EXECUTOR_TYPE_COUNT = 4;
const int32_t WIDGET_EXECUTOR_TYPES[WIDGET_EXECUTOR_TYPE_COUNT] = {PIN, FACE, FINGERPRINT, PRIVATE_PIN};
const std::vector<std::string> ALL_TYPE_STRS = {"pin", "face", "fingerprint"};
const std::vector<std::string> ALL_TYPE_STR = {"all"};

// Full permission set, granted unconditionally: every guard on the widget
// start path must pass or no WidgetContext/WidgetClient state ever builds.
// SUPPORT_USER_AUTH additionally unlocks RegisterWidgetCallback.
void GrantWidgetPermissions(Parcel &parcel)
{
    static_cast<void>(parcel);
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    IpcCommon::AddPermission(SUPPORT_USER_AUTH);
}

// ALL_IN_ONE executor per type so WidgetContext can build schedules that start.
void RegisterWidgetExecutors(Parcel &parcel)
{
    sptr<CoAuthService> service = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    for (int32_t authType : WIDGET_EXECUTOR_TYPES) {
        IpcExecutorRegisterInfo info = {};
        info.authType = authType;
        info.executorRole = ALL_IN_ONE;
        info.executorSensorHint = 1;
        info.executorMatcher = parcel.ReadUint32() % 2U;
        info.esl = static_cast<int32_t>(ESL1);
        uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
        sptr<IExecutorCallback> callback =
            sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
        (void)service->ExecutorRegister(info, callback, executorIndex);
        DrainPendingTasks();
    }
}

class DummyWidgetCallback : public IWidgetCallback {
public:
    ~DummyWidgetCallback() override = default;

    int32_t SendCommand(const std::string &cmdData) override
    {
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

class DummyModalCallback : public IModalCallback {
public:
    ~DummyModalCallback() override = default;

    int32_t SendCommand(uint64_t contextId, const std::string &cmdData) override
    {
        static_cast<void>(contextId);
        static_cast<void>(cmdData);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

// Answers the widget-parameter query half of the time: the answer routes
class DummyRemoteAuthCallback : public IRemoteAuthCallback {
public:
    ~DummyRemoteAuthCallback() override = default;

    int32_t OnGetRemoteAuthWidgetParam(const std::vector<uint8_t> &challenge,
        const sptr<ISetWidgetParamCallback> &setWidgetParamCallback) override
    {
        static_cast<void>(challenge);
        IF_FALSE_LOGE_AND_RETURN_VAL(setWidgetParamCallback != nullptr, SUCCESS);
        constexpr int32_t widgetParamAnswerChance = 2;
        if (!Common::FuzzEnv::Current().ConsumeChance(1, widgetParamAnswerChance, true)) {
            return SUCCESS;
        }
        IpcWidgetParamInner widgetParam = {};
        widgetParam.title = "RemoteVerify";
        widgetParam.windowMode = static_cast<int32_t>(WindowModeType::DIALOG_BOX);
        widgetParam.hasContext = false;
        sptr<IModalCallback> modalCb(new (std::nothrow) DummyModalCallback());
        (void)setWidgetParamCallback->OnSetRemoteAuthWidgetParam(widgetParam, modalCb);
        return SUCCESS;
    }

    int32_t OnRemoteAuthResult(const std::vector<uint8_t> &challenge, int32_t resultCode,
        const std::vector<uint8_t> &extraInfo) override
    {
        static_cast<void>(challenge);
        static_cast<void>(resultCode);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

// Registers the real widget callback through the service: this is what makes
// WidgetClient::SendCommand (and BuildTask's GetAuthTokenId) run.
void RegisterWidgetCallbackForFuzz(UserAuthService &service, Parcel &parcel)
{
    static_cast<void>(parcel);
    sptr<IWidgetCallback> widgetCb(new (std::nothrow) DummyWidgetCallback());
    IF_FALSE_LOGE_AND_RETURN(widgetCb != nullptr);
    (void)service.RegisterWidgetCallback(std::stoi(NOTICE_VERSION_STR), widgetCb);
}

WindowModeType PickWindowMode(Parcel &parcel, bool isBiometricOnly)
{
    // FULLSCREEN is rejected for face/finger-only solutions (CheckValidSolution);
    // NONE_INTERRUPTION_DIALOG_BOX needs IS_SYSTEM_CALLER, which is granted;
    // UNKNOWN_WINDOW_MODE exercises the normalize-to-DIALOG_BOX arm
    if (isBiometricOnly) {
        return DIALOG_BOX;
    }
    const WindowModeType MODES[] = {DIALOG_BOX, FULLSCREEN, NONE_INTERRUPTION_DIALOG_BOX, UNKNOWN_WINDOW_MODE};
    return MODES[parcel.ReadUint32() % (sizeof(MODES) / sizeof(MODES[0]))];
}

// Start one real widget auth with valid, deduplicated shapes: the combos table
void StartWidgetAuth(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds, bool allowRemote)
{
    IpcAuthParamInner authParam = {};
    authParam.userId = MAIN_USER_ID;
    authParam.isUserIdSpecified = true;
    authParam.authTrustLevel = static_cast<int32_t>(ATL1);
    authParam.skipLockedBiometricAuth = parcel.ReadBool();
    authParam.authIntent = static_cast<int32_t>(AuthIntent::DEFAULT);
    authParam.authTypes = WIDGET_COMBOS[parcel.ReadUint32() % WIDGET_COMBOS.size()];
    bool isBiometricOnly = authParam.authTypes.size() == 1 &&
        (authParam.authTypes[0] == FACE || authParam.authTypes[0] == FINGERPRINT);
    if (parcel.ReadBool()) {
        authParam.credentialIdList.push_back(parcel.ReadUint64());
    }
    uint32_t challengeLen = parcel.ReadUint32() % (MAX_CHALLENG_LEN + 1);
    authParam.challenge.assign(challengeLen, parcel.ReadUint8());
    if (parcel.ReadBool()) {
        authParam.reuseUnlockResult.isReuse = true;
        authParam.reuseUnlockResult.reuseMode = AUTH_TYPE_IRRELEVANT;
        authParam.reuseUnlockResult.reuseDuration = parcel.ReadUint64();
    }
    if (allowRemote && parcel.ReadBool()) {
        authParam.isHasRemoteTokenId = true;
        authParam.remoteTokenId = REMOTE_TOKEN_ID;
    }
    IpcWidgetParamInner widgetParam = {};
    widgetParam.title = "Verify";
    widgetParam.navigationButtonText = (isBiometricOnly && parcel.ReadBool()) ? "Next" : "";
    widgetParam.windowMode = static_cast<int32_t>(PickWindowMode(parcel, isBiometricOnly));
    widgetParam.hasContext = parcel.ReadBool();
    sptr<IModalCallback> modalCb;
    if (parcel.ReadBool()) {
        modalCb = sptr<IModalCallback>(new (std::nothrow) DummyModalCallback());
    }
    uint64_t contextId = BAD_CONTEXT_ID;
    (void)service.AuthWidget(SFU_API_VERSION, authParam, widgetParam,
        sptr<IIamCallback>(new (std::nothrow) DummyIamCallbackInterface()), modalCb, contextId);
    // keep only ids the pool actually scheduled: the reuse arm returns a magic
    // id with no backing context, and failed starts return BAD_CONTEXT_ID
    if (contextId != BAD_CONTEXT_ID && ContextPool::Instance().Select(contextId).lock() != nullptr) {
        contextIds.push_back(contextId);
    }
    DrainPendingTasks();
}

// One widget notice with the full WidgetNotice JSON schema: every event of
std::string MakeWidgetNotice(uint64_t contextId, const char *event, const std::vector<std::string> &types,
    int32_t resultCode, int32_t tipCode, uint32_t orientation, uint32_t needRotate, uint32_t alreadyLoad,
    bool endAfterFirstFail, int32_t authIntent)
{
    std::string typeJson;
    for (size_t i = 0; i < types.size(); ++i) {
        typeJson += std::string(i == 0 ? "\"" : ",\"") + types[i] + "\"";
    }
    return "{\"widgetContextId\":" + std::to_string(contextId) +
        ",\"event\":\"" + event + "\",\"version\":\"1\"" +
        ",\"resultCode\":" + std::to_string(resultCode) +
        ",\"orientation\":" + std::to_string(orientation) +
        ",\"needRotate\":" + std::to_string(needRotate) +
        ",\"alreadyLoad\":" + std::to_string(alreadyLoad) +
        ",\"authToken\":{\"0\":7,\"1\":11,\"2\":13,\"3\":17}" +
        ",\"payload\":{\"type\":[" + typeJson + "]" +
        ",\"endAfterFirstFail\":" + std::string(endAfterFirstFail ? "true" : "false") +
        ",\"authIntent\":" + std::to_string(authIntent) +
        ",\"tipCode\":" + std::to_string(tipCode) + "}}";
}

void SendWidgetNotice(Parcel &parcel, uint64_t contextId, const char *event, const std::vector<std::string> &types,
    uint32_t needRotate = 0, uint32_t alreadyLoad = 0)
{
    std::string json = MakeWidgetNotice(contextId, event, types,
        static_cast<int32_t>(parcel.ReadUint32() % FREEZING_MODULO),
        static_cast<int32_t>(parcel.ReadUint32() % REMAIN_TIMES_MODULO),
        parcel.ReadUint32() % 4U, needRotate, alreadyLoad, parcel.ReadBool(),
        static_cast<int32_t>(parcel.ReadUint32() % TIP_TYPE_MODULO));
    (void)WidgetClient::GetInstance().OnNotice(WIDGET_NOTICE, json);
    AdvanceFakeClockMs(parcel.ReadUint32() % 200U);
    (void)DrainExpiredTimers();
    DrainPendingTasks();
}

// LOADED -> AUTH_READY -> SEND_TIP: the full child-auth chain (ExecuteAuthList,
// BuildTask, child SimpleAuthContext, OnChildAuthResult, ProcAuthResult) on a
// live S_WIDGET_WAITING schedule.
void RunRecipeAuthReady(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    StartWidgetAuth(parcel, service, contextIds, false);
    IF_FALSE_LOGE_AND_RETURN(!contextIds.empty());
    uint64_t contextId = contextIds.back();
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_AUTH_WIDGET_LOADED, ALL_TYPE_STRS);
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_AUTH_READY, ALL_TYPE_STRS);
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_AUTH_SEND_TIP, {"pin"});
    DrainPendingTasks();
}

// LOADED -> RELOAD (single type keeps the WidgetReload arm) -> CANCEL_AUTH(all)
// (reload-waiting only answers cancel: drives OnWidgetReload/AuthWidgetReload,
// which reconnects and lands back in waiting) -> USER_NAVIGATION.
void RunRecipeReload(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    StartWidgetAuth(parcel, service, contextIds, false);
    IF_FALSE_LOGE_AND_RETURN(!contextIds.empty());
    uint64_t contextId = contextIds.back();
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_AUTH_WIDGET_LOADED, {"pin"});
    uint32_t needRotate = parcel.ReadUint32() % 2U;
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_RELOAD, {"pin"}, needRotate, parcel.ReadUint32() % 2U);
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_CANCEL_AUTH, ALL_TYPE_STR);
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_USER_NAVIGATION, {"pin"});
    DrainPendingTasks();
}

// COMPLETE_AUTH (success and failure result codes through OnSendAuthResult and
// OnScheduleAuthResult) on one widget, then WIDGET_PARA_INVALID on a fresh one:
// complete-auth already finished the first schedule.
void RunRecipeCompleteAuth(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    StartWidgetAuth(parcel, service, contextIds, false);
    IF_FALSE_LOGE_AND_RETURN(!contextIds.empty());
    SendWidgetNotice(parcel, contextIds.back(), NOTICE_EVENT_AUTH_WIDGET_LOADED, {"pin"});
    SendWidgetNotice(parcel, contextIds.back(), NOTICE_EVENT_COMPLETE_AUTH, {"pin"});
    StartWidgetAuth(parcel, service, contextIds, false);
    IF_FALSE_LOGE_AND_RETURN(contextIds.size() >= 2U);
    SendWidgetNotice(parcel, contextIds.back(), NOTICE_EVENT_WIDGET_PARA_INVALID, {"pin"});
    DrainPendingTasks();
}

// Partial cancel (StopAuthList keeps the schedule alive), cancel-everything
// (routes to StopSchedule -> EndAuthAsCancel -> DisconnectExtension), then on a
// fresh widget: RELEASED, PROCESS_TERMINATE and a forced stop.
void RunRecipeCancelAndRelease(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    StartWidgetAuth(parcel, service, contextIds, false);
    IF_FALSE_LOGE_AND_RETURN(!contextIds.empty());
    uint64_t contextId = contextIds.back();
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_AUTH_WIDGET_LOADED, {"face", "fingerprint"});
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_AUTH_READY, {"face", "fingerprint"});
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_CANCEL_AUTH, {"face"});
    SendWidgetNotice(parcel, contextId, NOTICE_EVENT_CANCEL_AUTH, ALL_TYPE_STR);
    DrainPendingTasks();
    StartWidgetAuth(parcel, service, contextIds, false);
    IF_FALSE_LOGE_AND_RETURN(contextIds.size() >= 2U);
    uint64_t freshId = contextIds.back();
    SendWidgetNotice(parcel, freshId, NOTICE_EVENT_AUTH_WIDGET_RELEASED, {"pin"});
    SendWidgetNotice(parcel, freshId, NOTICE_EVENT_PROCESS_TERMINATE, ALL_TYPE_STR);
    WidgetClient::GetInstance().ForceStopAuth(freshId);
    DrainPendingTasks();
}

// Remote-token arm: with the callback registered under REMOTE_TOKEN_ID the
// widget context takes the GetRemoteAuthParam branch; the callback answer
// starts the schedule, after which the usual notice protocol runs.
void RunRecipeRemoteToken(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    RemoteAuthCallbackManager &manager = RemoteAuthCallbackManager::GetInstance();
    sptr<IRemoteAuthCallback> remoteCb(new (std::nothrow) DummyRemoteAuthCallback());
    IF_FALSE_LOGE_AND_RETURN(remoteCb != nullptr);
    (void)manager.AddRemoteAuthCallback(REMOTE_TOKEN_ID, remoteCb);
    StartWidgetAuth(parcel, service, contextIds, true);
    IF_FALSE_LOGE_AND_RETURN(!contextIds.empty());
    DrainPendingTasks();
    SendWidgetNotice(parcel, contextIds.back(), NOTICE_EVENT_AUTH_WIDGET_LOADED, {"pin"});
    SendWidgetNotice(parcel, contextIds.back(), NOTICE_EVENT_AUTH_READY, {"pin"});
    (void)manager.DelRemoteAuthCallback(REMOTE_TOKEN_ID);
}

// Direct helper pokes on a live WidgetContext: the public getters plus the
// -Dprivate=public helpers. Terminal pokes (OnAuthFail ends the context) come
// last so the earlier calls observe a RUNNING phase.
void RunRecipeContextPoke(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    StartWidgetAuth(parcel, service, contextIds, false);
    IF_FALSE_LOGE_AND_RETURN(!contextIds.empty());
    auto context = ContextPool::Instance().Select(contextIds.back()).lock();
    auto widgetContext = std::static_pointer_cast<WidgetContext>(context);
    IF_FALSE_LOGE_AND_RETURN(widgetContext != nullptr);
    (void)widgetContext->IsNavigationAuth();
    (void)widgetContext->IsSupportFollowCallerUi();
    (void)widgetContext->IsInFollowCallerList();
    (void)widgetContext->IsSingleFaceOrFingerPrintAuth();
    (void)widgetContext->GetTokenId();
    (void)widgetContext->GetAuthType();
    (void)widgetContext->GetAuthTypeList();
    (void)widgetContext->GetCallerName();
    (void)widgetContext->GetUserId();
    (void)widgetContext->GetLatestError();
    (void)widgetContext->GetScheduleNode(1);
    (void)widgetContext->OnResult(SUCCESS, nullptr);
    widgetContext->ReportChildError(nullptr, nullptr);
    widgetContext->OnAuthFail(PIN);
    DrainPendingTasks();
}

uint64_t PickWidgetContextId(Parcel &parcel, const std::vector<uint64_t> &contextIds)
{
    if (contextIds.empty()) {
        return 1;
    }
    return contextIds[parcel.ReadUint32() % contextIds.size()];
}

// Random-everything notice: hits the parse-failure and no-schedule arms the
// recipes avoid (unknown events, empty payloads, stale context ids).
void RunWidgetNotice(Parcel &parcel, const std::vector<uint64_t> &contextIds)
{
    const char *events[] = {NOTICE_EVENT_AUTH_READY, NOTICE_EVENT_CANCEL_AUTH, NOTICE_EVENT_USER_NAVIGATION,
        NOTICE_EVENT_WIDGET_PARA_INVALID, NOTICE_EVENT_END, NOTICE_EVENT_RELOAD, NOTICE_EVENT_AUTH_WIDGET_LOADED,
        NOTICE_EVENT_AUTH_WIDGET_RELEASED, NOTICE_EVENT_PROCESS_TERMINATE, NOTICE_EVENT_AUTH_SEND_TIP,
        NOTICE_EVENT_COMPLETE_AUTH};
    constexpr size_t typesCount = 5;
    // "types" is taken by the vector below, so the string table gets a near name
    const char *typeNames[typesCount] = {"pin", "face", "fingerprint", "privatePin", "all"};
    std::vector<std::string> types = {typeNames[parcel.ReadUint32() % typesCount],
        typeNames[parcel.ReadUint32() % typesCount]};
    uint64_t contextId = PickWidgetContextId(parcel, contextIds);
    std::string json = MakeWidgetNotice(contextId, events[parcel.ReadUint32() %
            (sizeof(events) / sizeof(events[0]))], types,
        static_cast<int32_t>(parcel.ReadUint32() % FREEZING_MODULO),
        static_cast<int32_t>(parcel.ReadUint32() % REMAIN_TIMES_MODULO),
        parcel.ReadUint32() % 4U, parcel.ReadUint32() % 2U, parcel.ReadUint32() % 2U, parcel.ReadBool(),
        static_cast<int32_t>(parcel.ReadUint32() % TIP_TYPE_MODULO));
    (void)WidgetClient::GetInstance().OnNotice(WIDGET_NOTICE, json);
    DrainPendingTasks();
}

// Direct result/tip reports through WidgetClient: both ride SendCommand into
// the registered DummyWidgetCallback.
void RunWidgetReport(Parcel &parcel, const std::vector<uint64_t> &contextIds)
{
    uint64_t contextId = PickWidgetContextId(parcel, contextIds);
    constexpr size_t resultsCount = 6;
    const int32_t results[resultsCount] = {SUCCESS, FAIL, CANCELED, TIMEOUT, LOCKED, NOT_ENROLLED};
    int32_t result = results[parcel.ReadUint32() % resultsCount];
    AuthType authType = static_cast<AuthType>(WIDGET_EXECUTOR_TYPES[parcel.ReadUint32() % WIDGET_EXECUTOR_TYPE_COUNT]);
    std::vector<uint8_t> challenge(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    WidgetClient::GetInstance().ReportWidgetResult(result, authType, parcel.ReadUint32() % FREEZING_MODULO,
        parcel.ReadUint32() % REMAIN_TIMES_MODULO, parcel.ReadBool(), contextId, challenge);
    std::vector<uint8_t> tipInfo(TIP_INFO_BYTES, parcel.ReadUint8());
    WidgetClient::GetInstance().ReportWidgetTip(parcel.ReadUint32() % TIP_TYPE_MODULO, authType, tipInfo,
        parcel.ReadBool(), contextId);
    DrainPendingTasks();
}

void RunWidgetStop(Parcel &parcel, const std::vector<uint64_t> &contextIds)
{
    WidgetClient &client = WidgetClient::GetInstance();
    if (parcel.ReadBool() && !contextIds.empty()) {
        client.ForceStopAuth(PickWidgetContextId(parcel, contextIds));
    } else {
        client.ForceStopAuth();
    }
    AdvanceFakeClockMs(parcel.ReadUint32() % CLOCK_ADVANCE_MODULO);
    (void)DrainExpiredTimers();
    DrainPendingTasks();
}

void RunWidgetOp(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    // dispatch codes of the mixed-op switch below
    constexpr uint32_t widgetOpReport = 2;
    constexpr uint32_t widgetOpStop = 3;
    switch (parcel.ReadUint32() % 5U) {
        case 0:
            StartWidgetAuth(parcel, service, contextIds, false);
            break;
        case 1:
            RunWidgetNotice(parcel, contextIds);
            break;
        case widgetOpReport:
            RunWidgetReport(parcel, contextIds);
            break;
        case widgetOpStop:
            RunWidgetStop(parcel, contextIds);
            break;
        default:
            WidgetClient::GetInstance().Reset();
            DrainPendingTasks();
            break;
    }
}

void FuzzWidgetClientFlow(Parcel &parcel)
{
    IAM_LOGI("start");
    // Fetch the service fresh per dispatch: the post-dispatch hook resets the
    // pointer-backed singleton, so a reference cached across dispatches would
    // dangle (a value-static instead crashes at exit teardown).
    UserAuthService &service = *UserAuthService::GetInstance();
    GrantWidgetPermissions(parcel);
    RegisterWidgetExecutors(parcel);
    RegisterWidgetCallbackForFuzz(service, parcel);
    std::vector<uint64_t> contextIds;
    RunRecipeAuthReady(parcel, service, contextIds);
    RunRecipeReload(parcel, service, contextIds);
    RunRecipeCompleteAuth(parcel, service, contextIds);
    RunRecipeCancelAndRelease(parcel, service, contextIds);
    RunRecipeRemoteToken(parcel, service, contextIds);
    RunRecipeContextPoke(parcel, service, contextIds);
    uint32_t steps = parcel.ReadUint32() % 4U; // bounded mixed-op tail
    for (uint32_t step = 0; step < steps; ++step) {
        RunWidgetOp(parcel, service, contextIds);
    }
    WidgetClient::GetInstance().Reset();
    AdvanceFakeClockMs(TEARDOWN_DRAIN_ADVANCE_MS); // drain any reply/keep-alive timers the flow armed
    (void)DrainExpiredTimers();
    DrainPendingTasks();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzWidgetClientFlow);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
