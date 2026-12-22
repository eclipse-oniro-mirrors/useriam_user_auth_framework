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


// Operation-sequence and branch-driven cases for
// services/ipc/src/user_auth_service.cpp on UserAuthService.

#define LOG_FILE_ID LOG_FILE_USER_AUTH_SERVICE

#include "user_auth_service.h"
#include "user_auth_service_inner.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "attributes.h"
#include "auth_common.h"
#include "co_auth_service.h"
#include "dummy_launch_service_callback.h"
#include "dummy_launch_service_list_callback.h"
#include "dummy_iam_callback_interface.h"
#include "dummy_verify_token_callback.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "user_auth_service_fuzzer.h"
#include "iexecutor_callback.h"
#include "iremote_auth_callback.h"
#include "mock_executor_callback_fuzz.h"
#include "mock_iuser_auth_engine.h"
#include "mock_ipc_common.h"
#include "parcel.h"
#include "service_fuzz_state.h"
#include "system_ability_definition.h"
#include "user_auth_common_defines.h"
#include "user_idm_service.h"
#include "user_launch_service_client_defines.h"
#include "widget_client.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// ---- auth main-line operation sequence --------------------------------------
// Drives the whole authentication front end in one case: registers real

class MainlineGetPropCallback : public IGetExecutorPropertyCallback {
public:
    ~MainlineGetPropCallback() override = default;

    int32_t OnGetExecutorPropertyResult(int32_t result, const std::vector<uint8_t> &attributes) override
    {
        static_cast<void>(result);
        static_cast<void>(attributes);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

class MainlineSetPropCallback : public ISetExecutorPropertyCallback {
public:
    ~MainlineSetPropCallback() override = default;

    int32_t OnSetExecutorPropertyResult(int32_t resultCode) override
    {
        static_cast<void>(resultCode);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

constexpr size_t MAINLINE_TYPE_COUNT = 5;
constexpr size_t MAINLINE_ATL_COUNT = 4;
constexpr size_t MAINLINE_API_VERSION_COUNT = 3;
constexpr uint32_t MAINLINE_NET_CHAR_BOUND = 8;
constexpr int64_t TEST_TOKEN_INTERVAL_MS = 7200000;
constexpr int64_t TEST_TOKEN_WINDOW_DUR = 60000;
constexpr int32_t TEST_UNKNOWN_USER_ID = 100;
constexpr int32_t TEST_UNLISTED_USER_ID = 200;
constexpr int32_t TEST_UNREGISTERED_USER_ID = 999999;
constexpr AuthTrustLevel TEST_INVALID_ATL = static_cast<AuthTrustLevel>(9);
constexpr int32_t TEST_INVALID_ATL_INT = 9;
constexpr AuthType TEST_INVALID_AUTH_TYPE = static_cast<AuthType>(99);
constexpr int32_t TEST_INVALID_CONFIG_TYPE = 99;
constexpr int32_t FUZZ_API_VERSION_9 = 9;
constexpr int32_t FUZZ_API_VERSION_12 = 12;
constexpr int32_t FUZZ_NORTH_SDK_VERSION = 9;
constexpr size_t FUZZ_NETWORK_ID_LEN = 64;
constexpr size_t FUZZ_SHORT_NET_ID_LEN = 32;
constexpr size_t FUZZ_PIN_TOKEN_LEN = 64;
constexpr size_t FUZZ_CHALLENGE_LEN = 32;
constexpr size_t FUZZ_ROOT_SECRET_LEN = 32;
constexpr size_t FUZZ_VALID_CHALLENGE_LEN = 16;
constexpr size_t FUZZ_NAV_OVER_LIMIT = 61;
constexpr uint32_t MAINLINE_MATCHER_BOUND = 2;
constexpr uint32_t AUTH_INTENT_COUNT = 5;
constexpr uint32_t REASON_COUNT = 3;
constexpr uint32_t NOTICE_EVENT_COUNT = 4;
constexpr uint32_t NOTICE_TYPE_STR_COUNT = 4;
constexpr uint32_t USER_AUTH_TYPE_COUNT = 4;
constexpr uint32_t MAINLINE_MSG_TYPE_BOUND = 2;
constexpr uint32_t FUZZ_CLOCK_ADVANCE_BOUND_MS = 3000;
// mainline op dispatch codes of RunMainlineOp (0/1 stay literal)
constexpr uint32_t MAINLINE_OP_AUTH_WIDGET = 2;
constexpr uint32_t MAINLINE_OP_IDENTIFY = 3;
constexpr uint32_t MAINLINE_OP_CANCEL = 4;
constexpr uint32_t MAINLINE_OP_PROPERTY = 5;
constexpr uint32_t MAINLINE_OP_ENGINE_FIRE = 6;
constexpr uint32_t MAINLINE_OP_TIMER = 7;
constexpr uint32_t MAINLINE_OP_NOTICE = 8;
constexpr uint32_t MAINLINE_OP_REMOTE_AUTH = 9;
constexpr uint32_t MAINLINE_OP_COUNT = 11;
const int32_t MAINLINE_TYPES[MAINLINE_TYPE_COUNT] = {PIN, FACE, FINGERPRINT, PRIVATE_PIN, COMPANION_DEVICE};
const uint32_t MAINLINE_ATLS[MAINLINE_ATL_COUNT] = {ATL1, ATL2, ATL3, ATL4};
const int32_t MAINLINE_API_VERSIONS[MAINLINE_API_VERSION_COUNT] = {9, 10, 12}; // API_VERSION_9 / _10 / _12

sptr<IIamCallback> MakeMainlineIamCallback()
{
    return sptr<IIamCallback>(new (std::nothrow) DummyIamCallbackInterface());
}

uint32_t MainlinePick(Parcel &parcel, uint32_t bound)
{
    IF_FALSE_LOGE_AND_RETURN_VAL(bound != 0, 0);
    return parcel.ReadUint32() % bound;
}

uint8_t MainlinePickByte(Parcel &parcel)
{
    return static_cast<uint8_t>(parcel.ReadUint8());
}

void FillMainlineChallenge(Parcel &parcel, std::vector<uint8_t> &challenge)
{
    uint32_t len = MainlinePick(parcel, MAX_CHALLENG_LEN + 1);
    challenge.assign(len, MainlinePickByte(parcel));
}

// Fuzz-toggled permission combination: each grant is one parcel bit, so the
// permission-guard arms of the mainline cases are all reachable.
void GrantMainlinePermissions(Parcel &parcel)
{
    IpcCommon::DeleteAllPermission();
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
    if (parcel.ReadBool()) {
        IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    }
}

void RegisterMainlineExecutor(const sptr<CoAuthService> &service, int32_t authType, int32_t role,
    uint32_t executorMatcher)
{
    IpcExecutorRegisterInfo info = {};
    info.authType = authType;
    info.executorRole = role;
    info.executorSensorHint = 1;
    info.executorMatcher = executorMatcher;
    info.esl = static_cast<int32_t>(ESL1);
    sptr<IExecutorCallback> callback =
        sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
    uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
    (void)service->ExecutorRegister(info, callback, executorIndex);
}

// Deterministic baseline: one ALL_IN_ONE node per main auth type plus a
// (COLLECTOR, VERIFIER) pair, so both schedule shapes (all-in-one and
// collector+verifier) can start before any fuzz knob is read.
void RegisterMainlineBaselineExecutors(const sptr<CoAuthService> &service)
{
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    for (int32_t authType : MAINLINE_TYPES) {
        RegisterMainlineExecutor(service, authType, ALL_IN_ONE, 0);
    }
    RegisterMainlineExecutor(service, PIN, COLLECTOR, 0);
    RegisterMainlineExecutor(service, PIN, VERIFIER, 0);
    DrainPendingTasks();
}

// Extra fuzz-driven rounds of ALL_IN_ONE or (COLLECTOR, VERIFIER) pairs over
// the five main auth types; the drain lets the service post OnMessengerReady
// (the mock keeps that messenger for its later SendData/Finish replies).
void RegisterMainlineExecutors(Parcel &parcel, const sptr<CoAuthService> &service)
{
    RegisterMainlineBaselineExecutors(service);
    if (service == nullptr) {
        return;
    }
    uint32_t rounds = MainlinePick(parcel, 4);
    for (uint32_t i = 0; i < rounds; ++i) {
        int32_t authType = MAINLINE_TYPES[MainlinePick(parcel, MAINLINE_TYPE_COUNT)];
        if (parcel.ReadBool()) {
            RegisterMainlineExecutor(service, authType, ALL_IN_ONE, MainlinePick(parcel, MAINLINE_MATCHER_BOUND));
        } else {
            RegisterMainlineExecutor(service, authType, COLLECTOR, MainlinePick(parcel, MAINLINE_MATCHER_BOUND));
            RegisterMainlineExecutor(service, authType, VERIFIER, MainlinePick(parcel, MAINLINE_MATCHER_BOUND));
        }
    }
    DrainPendingTasks();
}

void RunMainlineAuth(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    IpcAuthParamInner param = {};
    param.authType = MAINLINE_TYPES[MainlinePick(parcel, MAINLINE_TYPE_COUNT)];
    param.authTrustLevel = static_cast<int32_t>(MAINLINE_ATLS[MainlinePick(parcel, MAINLINE_ATL_COUNT)]);
    FillMainlineChallenge(parcel, param.challenge);
    int32_t apiVersion = MAINLINE_API_VERSIONS[MainlinePick(parcel, MAINLINE_API_VERSION_COUNT)];
    uint64_t contextId = 0;
    (void)service.Auth(apiVersion, param, MakeMainlineIamCallback(), contextId);
    if (contextId != 0) {
        contextIds.push_back(contextId);
    }
}

void RunMainlineAuthUser(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    IpcAuthParamInner param = {};
    const int32_t userAuthTypes[] = {PIN, FACE, FINGERPRINT, PRIVATE_PIN};
    param.userId = MAIN_USER_ID;
    param.isUserIdSpecified = true;
    param.authType = userAuthTypes[MainlinePick(parcel, USER_AUTH_TYPE_COUNT)];
    param.authTrustLevel = static_cast<int32_t>(MAINLINE_ATLS[MainlinePick(parcel, MAINLINE_ATL_COUNT)]);
    param.authIntent = static_cast<int32_t>(MainlinePick(parcel, AUTH_INTENT_COUNT)); // DEFAULT..ABANDONED_PIN_AUTH
    FillMainlineChallenge(parcel, param.challenge);
    if (parcel.ReadBool()) {
        param.hasAdditionalInfo = true;
        param.additionalInfo = "fuzz";
    }
    if (parcel.ReadBool()) {
        param.credentialIdList.push_back(parcel.ReadUint64());
    }
    if (parcel.ReadBool()) {
        IpcRedemptionSchedule schedule = {};
        schedule.hasStartTime = parcel.ReadBool();
        schedule.hasRecurrence = parcel.ReadBool();
        schedule.hasRecurrenceEndTime = parcel.ReadBool();
        schedule.recurrenceInterval = static_cast<int64_t>(parcel.ReadUint64() % 10000U);
        schedule.windowDuration = static_cast<int64_t>(parcel.ReadUint64() % 10000U);
        param.tokenRedemptionSchedules.push_back(schedule);
    }
    IpcRemoteAuthParam remoteParam = {};
    uint64_t contextId = 0;
    (void)service.AuthUser(param, remoteParam, MakeMainlineIamCallback(), contextId);
    if (contextId != 0) {
        contextIds.push_back(contextId);
    }
}

void RunMainlineAuthWidget(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    IpcAuthParamInner authParam = {};
    authParam.userId = MAIN_USER_ID;
    authParam.isUserIdSpecified = true;
    uint32_t typeCount = 1 + MainlinePick(parcel, 3);
    for (uint32_t i = 0; i < typeCount; ++i) {
        authParam.authTypes.push_back(MAINLINE_TYPES[MainlinePick(parcel, MAINLINE_TYPE_COUNT)]);
    }
    authParam.authTrustLevel = static_cast<int32_t>(ATL1);
    FillMainlineChallenge(parcel, authParam.challenge);
    IpcWidgetParamInner widgetParam = {};
    widgetParam.title = "Verify";
    widgetParam.navigationButtonText = "Next";
    widgetParam.windowMode = parcel.ReadBool() ? FULLSCREEN : DIALOG_BOX;
    sptr<IModalCallback> modalCallback(nullptr);
    uint64_t contextId = 0;
    (void)service.AuthWidget(FUZZ_API_VERSION_12, authParam, widgetParam, MakeMainlineIamCallback(), modalCallback,
        contextId);
    if (contextId != 0) {
        contextIds.push_back(contextId);
    }
}

void RunMainlineIdentify(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    std::vector<uint8_t> challenge;
    FillMainlineChallenge(parcel, challenge);
    int32_t authType = parcel.ReadBool() ? FACE : FINGERPRINT;
    uint64_t contextId = 0;
    (void)service.Identify(challenge, authType, MakeMainlineIamCallback(), contextId);
    if (contextId != 0) {
        contextIds.push_back(contextId);
    }
}

void RunMainlineCancel(Parcel &parcel, UserAuthService &service, const std::vector<uint64_t> &contextIds)
{
    uint64_t contextId = parcel.ReadUint64();
    if (!contextIds.empty() && parcel.ReadBool()) {
        contextId = contextIds[MainlinePick(parcel, static_cast<uint32_t>(contextIds.size()))];
    }
    const int32_t reasons[] = {ORIGINAL_CANCEL, MODAL_CREATE_ERROR, MODAL_RUN_ERROR};
    (void)service.CancelAuthOrIdentify(contextId, reasons[MainlinePick(parcel, REASON_COUNT)]);
}

void RunMainlineProperty(Parcel &parcel, UserAuthService &service)
{
    int32_t funcResult = GENERAL_ERROR;
    IpcEnrolledState enrolledState = {};
    int32_t authType = MAINLINE_TYPES[MainlinePick(parcel, MAINLINE_TYPE_COUNT)];
    (void)service.GetAvailableStatus(FUZZ_API_VERSION_12, MAIN_USER_ID, authType, ATL1, funcResult);
    sptr<IGetExecutorPropertyCallback> getCallback =
        sptr<IGetExecutorPropertyCallback>(new (std::nothrow) MainlineGetPropCallback());
    std::vector<uint32_t> keys = {Attributes::ATTR_REMAIN_TIMES, Attributes::ATTR_FREEZING_TIME,
        Attributes::ATTR_PIN_SUB_TYPE, Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION, Attributes::ATTR_SENSOR_INFO,
        Attributes::ATTR_CAMERA_STATUS};
    (void)service.GetProperty(MAIN_USER_ID, authType, keys, getCallback);
    sptr<ISetExecutorPropertyCallback> setCallback =
        sptr<ISetExecutorPropertyCallback>(new (std::nothrow) MainlineSetPropCallback());
    Attributes setAttrs;
    (void)service.SetProperty(MAIN_USER_ID, authType, setAttrs.Serialize(), setCallback);
    (void)service.GetEnrolledState(FUZZ_API_VERSION_12, authType, enrolledState, funcResult);
}

void RunMainlineEngineFire(Parcel &parcel)
{
    MockIUserAuthEngine &engine = MockIUserAuthEngine::Instance();
    engine.FireStatusCallback(parcel.ReadBool());
    uint32_t msgLen = MainlinePick(parcel, 16);
    std::vector<uint8_t> msg(msgLen, MainlinePickByte(parcel));
    int32_t destRole = parcel.ReadBool() ? static_cast<int32_t>(COLLECTOR) : static_cast<int32_t>(VERIFIER);
    engine.FireMessageCallback(MainlinePick(parcel, MAINLINE_MSG_TYPE_BOUND) + 1, destRole, msg);
}

void RunMainlineTimer(Parcel &parcel)
{
    AdvanceFakeClockMs(MainlinePick(parcel, FUZZ_CLOCK_ADVANCE_BOUND_MS));
    (void)DrainExpiredTimers();
}

// Widget notices drive the WidgetContext/WidgetScheduleNode state machine; the
// widgetContextId comes from the tracked AuthWidget result when there is one.
std::string MakeMainlineNoticePayload(Parcel &parcel, const std::vector<uint64_t> &contextIds,
    uint32_t eventIndex)
{
    const char *events[] = {NOTICE_EVENT_AUTH_READY, NOTICE_EVENT_CANCEL_AUTH, NOTICE_EVENT_USER_NAVIGATION,
        NOTICE_EVENT_AUTH_WIDGET_RELEASED};
    const char *types[] = {"pin", "face", "fingerprint", "all"};
    uint64_t contextId = contextIds.empty() ? 1 : contextIds[MainlinePick(parcel,
        static_cast<uint32_t>(contextIds.size()))];
    return std::string("{\"widgetContextId\":") + std::to_string(contextId) +
        ",\"event\":\"" + events[eventIndex % NOTICE_EVENT_COUNT] + "\",\"version\":\"1\",\"payload\":{\"type\":[\"" +
        types[MainlinePick(parcel, NOTICE_TYPE_STR_COUNT)] + "\",\"" + types[MainlinePick(parcel,
        NOTICE_TYPE_STR_COUNT)] + "\"]}}";
}

void SendMainlineNotice(Parcel &parcel, const std::vector<uint64_t> &contextIds, uint32_t eventIndex)
{
    (void)WidgetClient::GetInstance().OnNotice(WIDGET_NOTICE,
        MakeMainlineNoticePayload(parcel, contextIds, eventIndex));
}

void RunMainlineNotice(Parcel &parcel, const std::vector<uint64_t> &contextIds)
{
    SendMainlineNotice(parcel, contextIds, MainlinePick(parcel, NOTICE_EVENT_COUNT));
}

// MainlineRemoteAuthCallback: a stand-in-free local sptr target so
// RegisterRemoteAuthCallback passes its null guard and reaches
// RemoteAuthCallbackManager::AddRemoteAuthCallback.
class MainlineRemoteAuthCallback : public IRemoteAuthCallback {
public:
    ~MainlineRemoteAuthCallback() override = default;

    ErrCode OnGetRemoteAuthWidgetParam(const std::vector<uint8_t> &challenge,
        const sptr<ISetWidgetParamCallback> &setWidgetParamCallback) override
    {
        static_cast<void>(challenge);
        static_cast<void>(setWidgetParamCallback);
        return SUCCESS;
    }

    ErrCode OnRemoteAuthResult(const std::vector<uint8_t> &challenge, int32_t resultCode,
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

// Register/unregister the remote auth callback and prepare a remote auth
// session: the null-callback, permission-fail and granted arms in one op.
void RunMainlineRemoteAuth(Parcel &parcel, UserAuthService &service)
{
    sptr<IRemoteAuthCallback> remoteCallback =
        sptr<IRemoteAuthCallback>(new (std::nothrow) MainlineRemoteAuthCallback());
    (void)service.RegisterRemoteAuthCallback(nullptr);
    (void)service.RegisterRemoteAuthCallback(remoteCallback);
    (void)service.UnregisterRemoteAuthCallback();
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    (void)service.RegisterRemoteAuthCallback(remoteCallback);
    (void)service.UnregisterRemoteAuthCallback();
    std::string networkId(FUZZ_SHORT_NET_ID_LEN,
        static_cast<char>('a' + MainlinePick(parcel, MAINLINE_NET_CHAR_BOUND)));
    (void)service.PrepareRemoteAuth(networkId, nullptr);
    (void)service.PrepareRemoteAuth("", MakeMainlineIamCallback());
    (void)service.PrepareRemoteAuth(networkId, MakeMainlineIamCallback());
    DrainPendingTasks();
}

// Service lifecycle plus the SA-level helpers: OnStart/OnStop post the init
// manager tasks (drained below), Notice forwards into WidgetClient::OnNotice.
void RunMainlineServiceLifecycle(Parcel &parcel, UserAuthService &service,
    const std::vector<uint64_t> &contextIds)
{
    service.OnStart();
    service.OnStop();
    int32_t version = 0;
    (void)service.GetVersion(version);
    (void)service.CallbackEnter(0);
    (void)service.CallbackExit(0, SUCCESS);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    IpcCommon::AddPermission(SUPPORT_USER_AUTH);
    (void)service.Notice(WIDGET_NOTICE, MakeMainlineNoticePayload(parcel, contextIds, 0));
    (void)service.Notice(WIDGET_NOTICE + 1, "{}");
    DrainPendingTasks();
}

// Deterministic seed-friendly pass: full permissions, one of each op, drained
// after every step, so a run always reaches the whole front end before the
// fuzz-toggled loop diverges.
void RunMainlineDeterministicPass(Parcel &parcel, UserAuthService &service,
    std::vector<uint64_t> &contextIds)
{
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    RunMainlineAuth(parcel, service, contextIds);
    DrainPendingTasks();
    RunMainlineAuthUser(parcel, service, contextIds);
    DrainPendingTasks();
    RunMainlineAuthWidget(parcel, service, contextIds);
    DrainPendingTasks();
    SendMainlineNotice(parcel, contextIds, 0); // EVENT_AUTH_TYPE_READY starts the child auth list
    DrainPendingTasks();
    RunMainlineIdentify(parcel, service, contextIds);
    DrainPendingTasks();
    RunMainlineProperty(parcel, service);
    DrainPendingTasks();
    RunMainlineRemoteAuth(parcel, service);
    RunMainlineServiceLifecycle(parcel, service, contextIds);
    if (!contextIds.empty()) { // cancel while the newest context is still live
        (void)service.CancelAuthOrIdentify(contextIds.back(), ORIGINAL_CANCEL);
        DrainPendingTasks();
    }
}

void RunMainlineOp(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    switch (MainlinePick(parcel, MAINLINE_OP_COUNT)) {
        case 0:
            RunMainlineAuth(parcel, service, contextIds);
            break;
        case 1:
            RunMainlineAuthUser(parcel, service, contextIds);
            break;
        case MAINLINE_OP_AUTH_WIDGET:
            RunMainlineAuthWidget(parcel, service, contextIds);
            break;
        case MAINLINE_OP_IDENTIFY:
            RunMainlineIdentify(parcel, service, contextIds);
            break;
        case MAINLINE_OP_CANCEL:
            RunMainlineCancel(parcel, service, contextIds);
            break;
        case MAINLINE_OP_PROPERTY:
            RunMainlineProperty(parcel, service);
            break;
        case MAINLINE_OP_ENGINE_FIRE:
            RunMainlineEngineFire(parcel);
            break;
        case MAINLINE_OP_TIMER:
            RunMainlineTimer(parcel);
            break;
        case MAINLINE_OP_NOTICE:
            RunMainlineNotice(parcel, contextIds);
            break;
        case MAINLINE_OP_REMOTE_AUTH:
            RunMainlineRemoteAuth(parcel, service);
            break;
        default:
            RunMainlineServiceLifecycle(parcel, service, contextIds);
            break;
    }
}

void FuzzAuthMainlineSequence(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    RegisterMainlineExecutors(parcel, CoAuthService::GetInstance());
    std::vector<uint64_t> contextIds;
    RunMainlineDeterministicPass(parcel, service, contextIds);
    GrantMainlinePermissions(parcel);
    uint32_t steps = 6 + MainlinePick(parcel, 7); // 6..12 bounded ops per dispatch
    for (uint32_t step = 0; step < steps; ++step) {
        RunMainlineOp(parcel, service, contextIds);
        DrainPendingTasks();
    }
    IAM_LOGI("end");
}

// ---- sudo pin auth sequence --------------------------------------------------
// AuthUser with authIntent = SUDO_PIN_AUTH: the guard ladder (native-root vs

void FillSudoAuthParam(Parcel &parcel, IpcAuthParamInner &param)
{
    param.isUserIdSpecified = parcel.ReadBool();
    param.userId = (param.isUserIdSpecified && parcel.ReadBool()) ? INVALID_USER_ID : MAIN_USER_ID;
    param.authType = parcel.ReadBool() ? PIN : FACE; // non-PIN arms the CheckSudoAuthParam guard
    param.authIntent = SUDO_PIN_AUTH;
    param.authTrustLevel = static_cast<int32_t>(MAINLINE_ATLS[MainlinePick(parcel, MAINLINE_ATL_COUNT)]);
    FillMainlineChallenge(parcel, param.challenge);
    if (parcel.ReadBool()) { // valid json title vs garbage for ResolveWidgetTitle
        param.hasAdditionalInfo = true;
        param.additionalInfo = parcel.ReadBool() ? "{\"title\":\"sudoTitle\"}" : "not json";
    }
    if (parcel.ReadBool()) { // reuseUnlockResult arms the last CheckSudoAuthParam guard
        param.reuseUnlockResult.isReuse = true;
    }
    if (parcel.ReadBool()) { // schedules are rejected before the sudo ladder
        param.tokenRedemptionSchedules.push_back(IpcRedemptionSchedule {});
    }
}

void RunSudoAuthOnce(Parcel &parcel, UserAuthService &service)
{
    IpcAuthParamInner param = {};
    FillSudoAuthParam(parcel, param);
    IpcRemoteAuthParam remoteParam = {};
    if (parcel.ReadBool()) { // remote param arms the sudo-rejects-remote guard
        remoteParam.isHasRemoteAuthParam = true;
    }
    uint64_t contextId = 0;
    (void)service.AuthUser(param, remoteParam, MakeMainlineIamCallback(), contextId);
    DrainPendingTasks();
    if (contextId != 0) {
        (void)service.CancelAuthOrIdentify(contextId, ORIGINAL_CANCEL);
        DrainPendingTasks();
    }
}

// FillAuthenticationPara's CheckAuthPermissionAndParam rejects sudo callers
// without these permissions, so the ladder arms them before StartSudoAuthUser.
void GrantSudoAuthPermissions(bool systemApp, bool nativeRoot)
{
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    if (systemApp) {
        IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    }
    IpcCommon::SetNativeRootFlag(nativeRoot);
}

void FuzzSudoAuthSequence(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    static UserIdmService &idmService = *UserIdmService::GetInstance();
    GrantSudoAuthPermissions(true, false);
    RegisterMainlineBaselineExecutors(CoAuthService::GetInstance());
    // one PIN credential so the sudo profile query succeeds and the context
    // dispatches a widget/silent child instead of ending NOT_ENROLLED
    IpcCredentialPara para = {};
    para.authType = PIN;
    para.pinType = PIN_SIX;
    para.token.assign(FUZZ_PIN_TOKEN_LEN, 0x21);
    (void)idmService.AddCredential(MAIN_USER_ID, para, MakeMainlineIamCallback(), false);
    DrainPendingTasks();
    uint32_t rounds = 1 + MainlinePick(parcel, 4);
    for (uint32_t i = 0; i < rounds; ++i) {
        GrantSudoAuthPermissions(true, parcel.ReadBool()); // system app (+ optional native root)
        RunSudoAuthOnce(parcel, service);
        GrantSudoAuthPermissions(false, true); // native root only: the other caller arm
        RunSudoAuthOnce(parcel, service);
        IpcCommon::DeleteAllPermission(); // permission-fail arms of the sudo ladder
        RunSudoAuthOnce(parcel, service);
        GrantSudoAuthPermissions(false, false); // neither: StartSudoAuthUser caller-check arm
        RunSudoAuthOnce(parcel, service);
    }
    IpcCommon::SetNativeRootFlag(false);
    DrainSingletonThread();
    IAM_LOGI("end");
}

// ---- extras: the remaining user_auth_service.cpp guards and helpers ----------

class ExtrasWidgetCallback : public IWidgetCallback {
public:
    ~ExtrasWidgetCallback() override = default;

    int32_t SendCommand(const std::string &cmdData) override
    {
        static_cast<void>(cmdData);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

void ExtrasGrantPermissions()
{
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    IpcCommon::AddPermission(SUPPORT_USER_AUTH);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
}

// Deterministic walk of CheckAuthWidgetType's guard ladder, without going
// through AuthWidget plumbing for each arm.
void RunExtrasCheckAuthWidgetType(UserAuthService &service)
{
    std::vector<AuthType> empty;
    (void)service.CheckAuthWidgetType(empty);
    std::vector<AuthType> oversize(MAX_AUTH_TYPE_SIZE + 1, PIN);
    (void)service.CheckAuthWidgetType(oversize);
    std::vector<AuthType> invalidMember = {TEST_INVALID_AUTH_TYPE};
    (void)service.CheckAuthWidgetType(invalidMember);
    std::vector<AuthType> duplicate = {PIN, PIN};
    (void)service.CheckAuthWidgetType(duplicate);
    std::vector<AuthType> pinAndPrivatePin = {PIN, PRIVATE_PIN};
    (void)service.CheckAuthWidgetType(pinAndPrivatePin);
    std::vector<AuthType> companionPlusFace = {COMPANION_DEVICE, FACE};
    (void)service.CheckAuthWidgetType(companionPlusFace);
    std::vector<AuthType> companionOnly = {COMPANION_DEVICE};
    (void)service.CheckAuthWidgetType(companionOnly);
    std::vector<AuthType> faceAndFinger = {FACE, FINGERPRINT};
    (void)service.CheckAuthWidgetType(faceAndFinger);
}

// GetProperty / GetPropertyById / SetProperty posted inner helpers: the
// guard ladder runs against a posted callback on the fake serial thread.
void RunExtrasPropertyLadder(Parcel &parcel, UserAuthService &service)
{
    sptr<IGetExecutorPropertyCallback> getCallback =
        sptr<IGetExecutorPropertyCallback>(new (std::nothrow) MainlineGetPropCallback());
    IF_FALSE_LOGE_AND_RETURN(getCallback != nullptr);
    std::vector<uint32_t> sensorKeys = {Attributes::ATTR_SENSOR_INFO};
    (void)service.GetProperty(MAIN_USER_ID, PIN, sensorKeys, getCallback);
    DrainPendingTasks();
    std::vector<uint32_t> lockoutKeys = {Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION,
        Attributes::ATTR_CAMERA_STATUS};
    (void)service.GetProperty(MAIN_USER_ID, FACE, lockoutKeys, getCallback);
    DrainPendingTasks();
    (void)service.GetPropertyById(parcel.ReadUint64(), sensorKeys, getCallback);
    DrainPendingTasks();
    (void)service.GetPropertyById(parcel.ReadUint64() % 1000U + 1U, lockoutKeys, getCallback);
    DrainPendingTasks();
    sptr<ISetExecutorPropertyCallback> setCallback =
        sptr<ISetExecutorPropertyCallback>(new (std::nothrow) MainlineSetPropCallback());
    IF_FALSE_LOGE_AND_RETURN(setCallback != nullptr);
    Attributes setAttrs;
    setAttrs.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, PROPERTY_MODE_GET);
    (void)service.SetProperty(MAIN_USER_ID, PIN, setAttrs.Serialize(), setCallback);
    (void)service.SetProperty(MAIN_USER_ID, PIN, {}, nullptr);
    DrainPendingTasks();
}

// AuthUser with a non-empty redemption schedule over all eight
void RunExtrasScheduledAuth(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    IpcAuthParamInner param = {};
    param.userId = parcel.ReadBool() ? MAIN_USER_ID : INVALID_USER_ID;
    param.isUserIdSpecified = param.userId != INVALID_USER_ID;
    param.authType = parcel.ReadBool() ? PIN : FACE;
    param.authTrustLevel = static_cast<int32_t>(ATL1);
    FillMainlineChallenge(parcel, param.challenge);
    for (uint32_t shape = 0; shape < 8U; ++shape) {
        IpcRedemptionSchedule schedule = {};
        schedule.hasRecurrence = (shape & 1U) != 0U;
        schedule.hasStartTime = (shape & 2U) != 0U;
        schedule.hasRecurrenceEndTime = (shape & 4U) != 0U;
        schedule.startTime = parcel.ReadInt64();
        schedule.recurrenceEndTime = parcel.ReadInt64();
        schedule.recurrenceInterval = TEST_TOKEN_INTERVAL_MS;
        schedule.windowDuration = TEST_TOKEN_WINDOW_DUR;
        param.tokenRedemptionSchedules.assign(1, schedule);
        uint64_t contextId = 0;
        (void)service.AuthUser(param, IpcRemoteAuthParam {}, MakeMainlineIamCallback(), contextId);
        if (contextId != 0) {
            contextIds.push_back(contextId);
        }
        DrainPendingTasks();
    }
}

// AuthWidget over the type-combination and window-mode arms that drive
// CheckWindowMode, CheckAuthWidgetParam and the valid-solution filters.
void RunExtrasWidgetLadder(Parcel &parcel, UserAuthService &service, std::vector<uint64_t> &contextIds)
{
    static const std::vector<std::vector<int32_t>> TYPE_SETS = {
        {}, {PIN, PIN}, {PIN, PRIVATE_PIN}, {COMPANION_DEVICE, FACE}, {FACE, FINGERPRINT}, {PIN}};
    IpcAuthParamInner authParam = {};
    authParam.authTypes = TYPE_SETS[MainlinePick(parcel, static_cast<uint32_t>(TYPE_SETS.size()))];
    authParam.userId = MAIN_USER_ID;
    authParam.isUserIdSpecified = parcel.ReadBool();
    authParam.authTrustLevel = static_cast<int32_t>(ATL1);
    FillMainlineChallenge(parcel, authParam.challenge);
    if (parcel.ReadBool()) { // reuse arms the CheckReuseUnlockResult path
        authParam.reuseUnlockResult.isReuse = true;
    }
    if (parcel.ReadBool()) {
        IpcCommon::AddPermission(ENTERPRISE_MANAGE_SECURITY); // callerPermissions bit
    }
    IpcWidgetParamInner widgetParam = {};
    widgetParam.title = parcel.ReadBool() ? "" : "Verify"; // empty-title guard arm
    widgetParam.navigationButtonText = parcel.ReadBool() ? "Next" : "";
    widgetParam.windowMode = parcel.ReadBool() ? FULLSCREEN : DIALOG_BOX;
    uint64_t contextId = 0;
    (void)service.AuthWidget(MAINLINE_API_VERSIONS[MainlinePick(parcel, MAINLINE_API_VERSION_COUNT)], authParam,
        widgetParam, MakeMainlineIamCallback(), nullptr, contextId);
    if (contextId != 0) {
        contextIds.push_back(contextId);
    }
    DrainPendingTasks();
}

// RegisterWidgetCallback ladder plus the WidgetClient side effects,
// InitWidgetParam, SetWidgetParam, a well-formed PrepareRemoteAuth network id,
// and the launch-service token helpers that return before any wait.
void RunExtrasWidgetCallbackAndLaunch(Parcel &parcel, UserAuthService &service)
{
    int32_t version = std::stoi(NOTICE_VERSION_STR);
    sptr<IWidgetCallback> callback(new (std::nothrow) ExtrasWidgetCallback());
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    (void)service.RegisterWidgetCallback(version + 1, callback);
    (void)service.RegisterWidgetCallback(version, nullptr);
    (void)service.RegisterWidgetCallback(version, callback);
    WidgetParamInner widgetParam = {};
    widgetParam.title = "extras";
    widgetParam.navigationButtonText = "back";
    widgetParam.windowMode = DIALOG_BOX;
    widgetParam.hasContext = parcel.ReadBool();
    WidgetClient::GetInstance().SetWidgetParam(widgetParam);
    std::string networkId(FUZZ_NETWORK_ID_LEN, static_cast<char>('a' + MainlinePick(parcel, MAINLINE_NET_CHAR_BOUND)));
    (void)service.PrepareRemoteAuth(networkId, MakeMainlineIamCallback());
    (void)service.PrepareRemoteAuth(std::string(FUZZ_NETWORK_ID_LEN + 1, 'b'), MakeMainlineIamCallback());
    DrainPendingTasks();
    LaunchServiceActivator noopActivator = [](int32_t, std::vector<uint8_t>) {};
    // GetRunningAppPid fails: returns before any wait
    (void)service.AdminAuthForToken(TEST_UNKNOWN_USER_ID, noopActivator);
    DrainPendingTasks();
}

void FuzzUserAuthServiceExtras(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    ExtrasGrantPermissions();
    RegisterMainlineBaselineExecutors(CoAuthService::GetInstance());
    std::vector<uint64_t> contextIds;
    service.PublishSelf();
    RunExtrasCheckAuthWidgetType(service);
    RunExtrasPropertyLadder(parcel, service);
    RunExtrasScheduledAuth(parcel, service, contextIds);
    uint32_t rounds = 2 + MainlinePick(parcel, 3);
    for (uint32_t i = 0; i < rounds; ++i) {
        RunExtrasWidgetLadder(parcel, service, contextIds);
    }
    IpcCommon::SetSkipAccountVerifiedFlag(parcel.ReadBool());
    RunExtrasWidgetLadder(parcel, service, contextIds); // unverified account biometric filter
    IpcCommon::SetSkipAccountVerifiedFlag(false);
    RunExtrasWidgetCallbackAndLaunch(parcel, service);
    for (uint64_t contextId : contextIds) {
        (void)service.CancelAuthOrIdentify(contextId, ORIGINAL_CANCEL);
    }
    DrainPendingTasks();
    IAM_LOGI("end");
}

// ---- private guard helpers ----------------------------------------------------
// The target builds with -Dprivate=public, so the private guard helpers run as
// pure vector-and-parameter logic: CheckPrivatePinEnroll,
// FilterFaceNotAvailable, CheckSudoAuthParam, CheckAuthTrustLevel,
// CheckAuthTypeOnly and GetAuthTypesFromCredentialIds, no I/O.

// CheckSudoAuthParam field ladder: the reject shapes, the valid shape and the
// remote-param rejection.
void RunSudoAuthParamArms(UserAuthService &service)
{
    AuthParamInner sudoParam = {};
    std::optional<RemoteAuthParam> noRemote;
    (void)service.CheckSudoAuthParam(sudoParam, noRemote); // authType != PIN
    sudoParam.authType = PIN;
    (void)service.CheckSudoAuthParam(sudoParam, noRemote); // additionalInfo missing
    sudoParam.additionalInfo = "";
    sudoParam.reuseUnlockResult.isReuse = true;
    (void)service.CheckSudoAuthParam(sudoParam, noRemote); // reuse set
    sudoParam.reuseUnlockResult.isReuse = false;
    sudoParam.additionalInfo = "{\"title\":\"sudo\"}";
    (void)service.CheckSudoAuthParam(sudoParam, noRemote); // valid
    RemoteAuthParam remoteParam = {};
    std::optional<RemoteAuthParam> withRemote = remoteParam;
    (void)service.CheckSudoAuthParam(sudoParam, withRemote); // remote param rejected
}

void RunGuardLadderPureHelpers(Parcel &parcel, UserAuthService &service)
{
    std::vector<AuthType> noPrivatePin = {PIN, FACE};
    std::vector<AuthType> validTypes;
    (void)service.CheckPrivatePinEnroll(noPrivatePin, validTypes);
    std::vector<AuthType> withPrivatePin = {PRIVATE_PIN};
    std::vector<AuthType> faceAndFinger = {FACE, FINGERPRINT};
    (void)service.CheckPrivatePinEnroll(withPrivatePin, faceAndFinger); // false: both biometrics enrolled
    std::vector<AuthType> faceOnly = {FACE};
    (void)service.CheckPrivatePinEnroll(withPrivatePin, faceOnly); // true
    std::vector<AuthType> emptyValid;
    (void)service.CheckPrivatePinEnroll(withPrivatePin, emptyValid); // true

    ContextFactory::AuthWidgetContextPara facePara = {};
    std::vector<AuthType> singleType = {FACE};
    service.FilterFaceNotAvailable(facePara, singleType); // size 1: returned untouched
    std::vector<AuthType> twoTypes = {FACE, FINGERPRINT};
    service.FilterFaceNotAvailable(facePara, twoTypes); // no profile: nothing erased
    facePara.authProfileMap[AuthType::FACE] = {};
    facePara.authProfileMap[AuthType::FACE].cameraStatus = CameraStatus::CAMERA_NOT_AVAILABLE;
    service.FilterFaceNotAvailable(facePara, twoTypes); // camera gone: FACE erased from both
    facePara.authProfileMap[AuthType::FACE] = {};
    facePara.authProfileMap[AuthType::FACE].cameraStatus = CameraStatus::CAMERA_AVAILABLE;
    std::vector<AuthType> facePair = {FACE, FINGERPRINT};
    service.FilterFaceNotAvailable(facePara, facePair); // camera fine: nothing erased

    RunSudoAuthParamArms(service);

    (void)service.CheckAuthTrustLevel(ATL1, static_cast<int32_t>(COMPANION_DEVICE)); // companion skips atl
    (void)service.CheckAuthTrustLevel(TEST_INVALID_ATL, static_cast<int32_t>(PIN)); // invalid atl
    std::vector<AuthType> atlTypes = {PIN, TEST_INVALID_AUTH_TYPE};
    (void)service.CheckAuthTrustLevel(ATL2, atlTypes); // vector overload, second type fails
    std::set<AuthType> onlyFace = {FACE};
    (void)service.CheckAuthTypeOnly({FACE, FACE}, onlyFace); // true
    (void)service.CheckAuthTypeOnly({FACE, PIN}, onlyFace); // false

    ContextFactory::AuthWidgetContextPara credPara = {};
    (void)service.GetAuthTypesFromCredentialIds(credPara); // no credential ids: copies authTypeList
    credPara.authTypeList = {FACE};
    credPara.credentialIdList = {parcel.ReadUint64(), parcel.ReadUint64(), parcel.ReadUint64()};
    (void)service.GetAuthTypesFromCredentialIds(credPara); // engine answers per FuzzEnv
    IAM_LOGI("end");
}

// CompleteRemoteAuthParam: pure optional-string logic around a 64-character
// local network id (NETWORK_ID_LENGTH).
void RunGuardLadderCompleteRemote(Parcel &parcel, UserAuthService &service)
{
    std::string localNet(FUZZ_NETWORK_ID_LEN, static_cast<char>('a' + parcel.ReadUint8() % 8U));
    std::string remoteNet(FUZZ_NETWORK_ID_LEN, static_cast<char>('z' - parcel.ReadUint8() % 8U));
    RemoteAuthParam badVerifier = {};
    badVerifier.verifierNetworkId = "short";
    (void)service.CompleteRemoteAuthParam(badVerifier, localNet); // verifier size wrong
    RemoteAuthParam badCollector = {};
    badCollector.collectorNetworkId = "short";
    (void)service.CompleteRemoteAuthParam(badCollector, localNet); // collector size wrong
    RemoteAuthParam bothMissing = {};
    (void)service.CompleteRemoteAuthParam(bothMissing, localNet); // neither set
    RemoteAuthParam verifierMissing = {};
    verifierMissing.collectorNetworkId = localNet;
    (void)service.CompleteRemoteAuthParam(verifierMissing, localNet); // verifier defaults to local
    RemoteAuthParam collectorMissing = {};
    collectorMissing.verifierNetworkId = localNet;
    (void)service.CompleteRemoteAuthParam(collectorMissing, localNet); // collector defaults to local
    RemoteAuthParam bothRemote = {};
    bothRemote.verifierNetworkId = remoteNet;
    bothRemote.collectorNetworkId = remoteNet;
    bothRemote.collectorTokenId = parcel.ReadUint32();
    (void)service.CompleteRemoteAuthParam(bothRemote, localNet); // neither local
    RemoteAuthParam collectorRemoteNoToken = {};
    collectorRemoteNoToken.verifierNetworkId = localNet;
    collectorRemoteNoToken.collectorNetworkId = remoteNet;
    (void)service.CompleteRemoteAuthParam(collectorRemoteNoToken, localNet); // remote collector w/o token
    RemoteAuthParam collectorRemoteWithToken = collectorRemoteNoToken;
    collectorRemoteWithToken.collectorTokenId = parcel.ReadUint32();
    (void)service.CompleteRemoteAuthParam(collectorRemoteWithToken, localNet); // valid remote collector
    RemoteAuthParam collectorLocal = {};
    collectorLocal.verifierNetworkId = remoteNet;
    collectorLocal.collectorNetworkId = localNet;
    (void)service.CompleteRemoteAuthParam(collectorLocal, localNet); // local collector fills caller token
    IAM_LOGI("end");
}

// InitRemoteAuthParam: the flag combinations of IpcRemoteAuthParam.
void RunGuardLadderInitRemote(Parcel &parcel, UserAuthService &service)
{
    std::string localNet(FUZZ_NETWORK_ID_LEN, static_cast<char>('a' + parcel.ReadUint8() % 8U));
    std::string remoteNet(FUZZ_NETWORK_ID_LEN, static_cast<char>('z' - parcel.ReadUint8() % 8U));
    IpcRemoteAuthParam none = {};
    std::optional<RemoteAuthParam> out;
    service.InitRemoteAuthParam(none, out); // no remote param: stays nullopt
    IpcRemoteAuthParam full = {};
    full.isHasRemoteAuthParam = true;
    full.isHasVerifierNetworkId = true;
    full.verifierNetworkId = localNet;
    full.isHasCollectorNetworkId = true;
    full.collectorNetworkId = remoteNet;
    full.isHasCollectorTokenId = true;
    full.collectorTokenId = parcel.ReadUint32();
    service.InitRemoteAuthParam(full, out); // all three set
    for (uint32_t mask = 0; mask < 8U; ++mask) {
        IpcRemoteAuthParam partial = {};
        partial.isHasRemoteAuthParam = true;
        partial.isHasVerifierNetworkId = (mask & 1U) != 0U;
        partial.verifierNetworkId = localNet;
        partial.isHasCollectorNetworkId = (mask & 2U) != 0U;
        partial.collectorNetworkId = remoteNet;
        partial.isHasCollectorTokenId = (mask & 4U) != 0U;
        partial.collectorTokenId = 7U;
        service.InitRemoteAuthParam(partial, out);
    }
    IAM_LOGI("end");
}

// CheckAuthWidgetNorthPermission / CheckAuthWidgetInnerPermission: the
// permission ladders of the north (sdkVersion < 10000) widget entry.
void RunGuardLadderWidgetPerm(Parcel &parcel, UserAuthService &service)
{
    ContextFactory::AuthWidgetContextPara para = {};
    para.authTypeList = {FACE};
    para.callerType = Security::AccessToken::TOKEN_HAP;
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    (void)service.CheckAuthWidgetNorthPermission(para, false); // internal permission: north passes
    (void)service.CheckAuthWidgetInnerPermission(para); // true
    IpcCommon::DeleteAllPermission();
    (void)service.CheckAuthWidgetInnerPermission(para); // false: no internal permission
    (void)service.CheckAuthWidgetNorthPermission(para, false); // no biometric either
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    para.authTypeList = {PRIVATE_PIN};
    (void)service.CheckAuthWidgetNorthPermission(para, false); // private pin w/o system app
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    (void)service.CheckAuthWidgetNorthPermission(para, false); // private pin with system app
    para.authTypeList = {FACE};
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    (void)service.CheckAuthWidgetNorthPermission(para, true); // userId specified, not system app
    int32_t callerUserId = INVALID_USER_ID;
    static_cast<void>(IpcCommon::GetCallingUserId(service, callerUserId));
    para.userId = callerUserId;
    (void)service.CheckAuthWidgetNorthPermission(para, false); // same caller user, passes
    para.isBackgroundApplication = true;
    (void)service.CheckAuthWidgetNorthPermission(para, false); // background w/o permission
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    (void)service.CheckAuthWidgetNorthPermission(para, false); // background with permission
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

// CheckAuthWidgetParam / CheckWindowMode: the widget-shape guards.
void RunGuardLadderWidgetShape(Parcel &parcel, UserAuthService &service)
{
    ContextFactory::AuthWidgetContextPara para = {};
    para.authTypeList = {FACE, FINGERPRINT};
    para.widgetParam.navigationButtonText = "";
    (void)service.CheckAuthWidgetParam(para); // empty nav + face/finger only
    para.widgetParam.navigationButtonText = std::string(FUZZ_NAV_OVER_LIMIT, 'n');
    (void)service.CheckAuthWidgetParam(para); // nav text over 60 chars
    para.widgetParam.navigationButtonText = "next";
    para.widgetParam.title = "";
    (void)service.CheckAuthWidgetParam(para); // empty title
    para.widgetParam.title = std::string(TITLE_MAX + 1, 't');
    (void)service.CheckAuthWidgetParam(para); // title over TITLE_MAX
    para.widgetParam.title = "title";
    (void)service.CheckAuthWidgetParam(para); // valid

    WidgetParamInner widgetParam = {};
    widgetParam.windowMode = NONE_INTERRUPTION_DIALOG_BOX;
    IpcCommon::DeleteAllPermission();
    (void)service.CheckWindowMode(widgetParam); // dialog box w/o system app
    widgetParam.windowMode = FULLSCREEN;
    (void)service.CheckWindowMode(widgetParam); // normal app cannot set a window mode
    widgetParam.windowMode = UNKNOWN_WINDOW_MODE;
    (void)service.CheckWindowMode(widgetParam); // unknown passes for normal apps
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    widgetParam.windowMode = NONE_INTERRUPTION_DIALOG_BOX;
    (void)service.CheckWindowMode(widgetParam); // system app: all modes pass
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

// CheckValidSolution / CheckSkipLockedBiometricAuth / ProcessPinExpired: the
// valid-solution arm first, then the guard ladders around it.
void RunGuardLadderValidSolution(Parcel &parcel, UserAuthService &service)
{
    ContextFactory::AuthWidgetContextPara para = {};
    para.authTypeList = {PIN};
    para.widgetParam.windowMode = FULLSCREEN;
    std::vector<AuthType> validType;
    (void)service.CheckValidSolution(para, validType); // fullscreen + face/finger-only check on empty list
    para.widgetParam.windowMode = DIALOG_BOX;
    para.widgetParam.navigationButtonText = "next";
    (void)service.CheckValidSolution(para, validType); // nav set: the CheckSkipLockedBiometric ladder
    para.widgetParam.navigationButtonText = "";
    para.credentialIdList = {parcel.ReadUint64(), parcel.ReadUint64()};
    (void)service.CheckValidSolution(para, validType); // credential-id lookup arms
    IpcCommon::SetSkipAccountVerifiedFlag(true);
    (void)service.CheckValidSolution(para, validType); // unverified account: biometrics filtered
    IpcCommon::SetSkipAccountVerifiedFlag(false);

    ContextFactory::AuthWidgetContextPara skipPara = {};
    skipPara.widgetParam.navigationButtonText = "";
    std::vector<AuthType> emptyType;
    (void)service.CheckSkipLockedBiometricAuth(skipPara, emptyType); // empty input list
    std::vector<AuthType> faceType = {FACE};
    (void)service.CheckSkipLockedBiometricAuth(skipPara, faceType); // profile query NOT_ENROLLED, kept
    skipPara.skipLockedBiometricAuth = true;
    std::vector<AuthType> pinType = {PIN};
    (void)service.CheckSkipLockedBiometricAuth(skipPara, pinType); // PIN never skipped
    std::vector<AuthType> biometricType = {FACE};
    (void)service.CheckSkipLockedBiometricAuth(skipPara, biometricType); // remainTimes 0: erased -> LOCKED
    skipPara.widgetParam.navigationButtonText = "next";
    std::vector<AuthType> navType = {FACE};
    (void)service.CheckSkipLockedBiometricAuth(skipPara, navType); // erased with nav -> CANCELED_FROM_WIDGET

    ContextFactory::AuthWidgetContextPara pinPara = {};
    pinPara.authTypeList = {PIN};
    std::vector<AuthType> pinValid;
    (void)service.ProcessPinExpired(SUCCESS, pinValid, pinPara); // not expired: untouched
    (void)service.ProcessPinExpired(PIN_EXPIRED, pinValid, pinPara); // PIN appended
    pinPara.authTypeList = {PRIVATE_PIN};
    (void)service.ProcessPinExpired(PIN_EXPIRED, pinValid, pinPara); // PRIVATE_PIN replaces the list
    pinPara.authProfileMap[AuthType::PRIVATE_PIN] = {};
    (void)service.ProcessPinExpired(PIN_EXPIRED, pinValid, pinPara); // profile cached: early success
    IAM_LOGI("end");
}

// CheckSystemOnlyAuthParam: the system-only field arms against caller state.
void RunGuardLadderSystemOnly(Parcel &parcel, UserAuthService &service)
{
    IpcAuthParamInner normal = {};
    normal.authType = PIN;
    normal.authTrustLevel = static_cast<int32_t>(ATL1);
    (void)service.CheckSystemOnlyAuthParam(normal, false); // no system-only field
    normal.hasAdditionalInfo = true;
    (void)service.CheckSystemOnlyAuthParam(normal, false); // additional info w/o system caller
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    (void)service.CheckSystemOnlyAuthParam(normal, false); // system caller passes
    normal.hasAdditionalInfo = false;
    normal.tokenRedemptionSchedules.push_back(IpcRedemptionSchedule {});
    IpcCommon::DeleteAllPermission();
    (void)service.CheckSystemOnlyAuthParam(normal, false); // schedule w/o system caller
    normal.tokenRedemptionSchedules.clear();
    normal.authIntent = AuthIntent::QUESTION_AUTH;
    (void)service.CheckSystemOnlyAuthParam(normal, false); // auth intent w/o system caller
    normal.authIntent = AuthIntent::DEFAULT;
    normal.credentialIdList.push_back(1U);
    (void)service.CheckSystemOnlyAuthParam(normal, false); // credential ids w/o system caller
    normal.credentialIdList.clear();
    (void)service.CheckSystemOnlyAuthParam(normal, true); // remote param counts as system-only
    IpcCommon::SetNativeRootFlag(true);
    (void)service.CheckSystemOnlyAuthParam(normal, true); // native-root caller passes
    IpcCommon::SetNativeRootFlag(false);
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

// CheckAuthUserParam / FillAuthenticationPara / GetAuthContextCallback: the
// AuthUser guard ladder. Needs a live ContextCallback for the OnResult arms.
std::shared_ptr<ContextCallback> MakeLadderContextCallback()
{
    return ContextCallback::NewInstance(sptr<IIamCallback>(new (std::nothrow) DummyIamCallbackInterface()),
        TRACE_AUTH_USER_BEHAVIOR);
}

// FillAuthenticationPara guards: caller name, permission, trust level, user id.
void RunFillAuthParaLadder(UserAuthService &service, AuthParamInner &authParam,
    const std::shared_ptr<ContextCallback> &callback, Attributes &extraInfo)
{
    Authentication::AuthenticationPara fillPara = {};
    IpcCommon::SetSkipCallerFlag(true);
    (void)service.FillAuthenticationPara(authParam, fillPara, callback, extraInfo); // GetCallerName fail
    IpcCommon::SetSkipCallerFlag(false);
    IpcCommon::DeleteAllPermission();
    (void)service.FillAuthenticationPara(authParam, fillPara, callback, extraInfo); // no ACCESS_USER_AUTH_INTERNAL
    authParam.authTrustLevel = TEST_INVALID_ATL;
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    (void)service.FillAuthenticationPara(authParam, fillPara, callback, extraInfo); // trust level rejected
    authParam.authTrustLevel = ATL1;
    (void)service.FillAuthenticationPara(authParam, fillPara, callback, extraInfo); // valid fill
    authParam.userId = INVALID_USER_ID;
    IpcCommon::SetSkipUserFlag(true);
    (void)service.FillAuthenticationPara(authParam, fillPara, callback, extraInfo); // GetCallingUserId fail
    IpcCommon::SetSkipUserFlag(false);
    authParam.userId = MAIN_USER_ID;
}

void RunGuardLadderAuthUserParam(Parcel &parcel, UserAuthService &service)
{
    IpcAuthParamInner normal = {};
    normal.authType = PIN;
    normal.authTrustLevel = static_cast<int32_t>(ATL1);
    std::shared_ptr<ContextCallback> callback = MakeLadderContextCallback();
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    Attributes extraInfo;
    AuthParamInner authParam = {};
    std::optional<RemoteAuthParam> noRemote;
    (void)service.CheckAuthUserParam(normal, authParam, noRemote, callback, extraInfo); // clean pass
    authParam.additionalInfo = std::string(ADDITIONAL_INFO_MAX + 1, 'a');
    (void)service.CheckAuthUserParam(normal, authParam, noRemote, callback, extraInfo); // additionalInfo too long
    authParam.additionalInfo = std::nullopt;
    RedemptionSchedule badShape = {};
    badShape.hasStartTime = true;
    badShape.startTime = TEST_TOKEN_INTERVAL_MS;
    badShape.windowDuration = TEST_TOKEN_WINDOW_DUR;
    badShape.recurrence = RedemptionRecurrence {TEST_TOKEN_INTERVAL_MS, false, 0};
    authParam.tokenRedemptionSchedules.assign(MAX_REDEMPTION_SCHEDULE_COUNT + 1, badShape);
    (void)service.CheckAuthUserParam(normal, authParam, noRemote, callback, extraInfo); // schedule count over max
    authParam.tokenRedemptionSchedules.assign(1, badShape);
    RemoteAuthParam remoteValue = {};
    std::optional<RemoteAuthParam> hasRemote = remoteValue;
    (void)service.CheckAuthUserParam(normal, authParam, hasRemote, callback, extraInfo); // schedule + remote
    authParam.authIntent = AuthIntent::SUDO_PIN_AUTH;
    (void)service.CheckAuthUserParam(normal, authParam, noRemote, callback, extraInfo); // schedule + sudo
    authParam.authIntent = AuthIntent::DEFAULT;
    authParam.authType = PRIVATE_PIN;
    (void)service.CheckAuthUserParam(normal, authParam, noRemote, callback, extraInfo); // unsupported schedule authType
    authParam.authType = PIN;
    authParam.tokenRedemptionSchedules.clear();
    authParam.authTypes = {PIN};
    (void)service.CheckAuthUserParam(normal, authParam, noRemote, callback, extraInfo); // authTypes not empty

    RunFillAuthParaLadder(service, authParam, callback, extraInfo);
    IAM_LOGI("end");
}

// CheckAuthPermissionAndParam for the legacy Auth entry, and
// GetAuthContextCallback: classic guards needing caller-type and atl flips.
void RunGuardLadderLegacyAuth(Parcel &parcel, UserAuthService &service)
{
    (void)service.GetAuthContextCallback(FUZZ_API_VERSION_9, {}, PIN, ATL1, nullptr); // null callback
    (void)service.GetAuthContextCallback(FUZZ_API_VERSION_9, {}, PIN, ATL1,
        sptr<IIamCallback>(new (std::nothrow) DummyIamCallbackInterface())); // valid callback

    std::string callerName = "fuzz.caller";
    int32_t callerType = Security::AccessToken::TOKEN_HAP;
    IpcCommon::DeleteAllPermission();
    (void)service.CheckAuthPermissionAndParam(static_cast<int32_t>(FACE), callerType, callerName,
        ATL1); // no biometric permission
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::SetSkipUserFlag(true);
    (void)service.CheckAuthPermissionAndParam(static_cast<int32_t>(FACE), callerType, callerName,
        ATL1); // HAP caller not in foreground
    IpcCommon::SetSkipUserFlag(false);
    (void)service.CheckAuthPermissionAndParam(static_cast<int32_t>(PIN), callerType, callerName,
        ATL1); // PIN not supported on legacy Auth
    (void)service.CheckAuthPermissionAndParam(static_cast<int32_t>(FACE), callerType, callerName,
        TEST_INVALID_ATL); // trust level rejected
    (void)service.CheckAuthPermissionAndParam(static_cast<int32_t>(FACE), callerType, callerName,
        ATL1); // all guards pass

    AuthParamInner authParam = {};
    authParam.authType = FACE;
    authParam.authTrustLevel = ATL1;
    std::shared_ptr<ContextCallback> callback = MakeLadderContextCallback();
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    Attributes extraInfo;
    IpcCommon::DeleteAllPermission();
    (void)service.CheckAuthPermissionAndParam(authParam.authType, authParam.authTrustLevel,
        callback); // no internal permission
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    authParam.authTrustLevel = TEST_INVALID_ATL;
    (void)service.CheckAuthPermissionAndParam(authParam.authType, authParam.authTrustLevel,
        callback); // trust level rejected
    authParam.authTrustLevel = ATL1;
    (void)service.CheckAuthPermissionAndParam(authParam.authType, authParam.authTrustLevel,
        callback); // passes
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

// Start*Context helpers: they create real contexts and schedule them into the
// pool; each case tears its contexts down before returning.
class LadderRemoteAuthCallback : public IRemoteAuthCallback {
public:
    ~LadderRemoteAuthCallback() override = default;

    ErrCode OnGetRemoteAuthWidgetParam(const std::vector<uint8_t> &challenge,
        const sptr<ISetWidgetParamCallback> &setWidgetParamCallback) override
    {
        static_cast<void>(challenge);
        static_cast<void>(setWidgetParamCallback);
        return SUCCESS;
    }

    ErrCode OnRemoteAuthResult(const std::vector<uint8_t> &challenge, int32_t resultCode,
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

constexpr uint32_t LADDER_TOKEN_ID = 0x12340001U;

void RunStartContextHelpers(Parcel &parcel, UserAuthService &service)
{
    Authentication::AuthenticationPara authPara = {};
    authPara.userId = parcel.ReadInt32();
    authPara.authType = PIN;
    authPara.atl = ATL1;
    std::shared_ptr<ContextCallback> callback = MakeLadderContextCallback();
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    (void)service.StartAuthContext(INNER_API_VERSION_10000, authPara, callback, parcel.ReadBool());
    DrainPendingTasks();

    AuthParamInner sudoParam = {};
    sudoParam.authType = PIN;
    sudoParam.additionalInfo = "{\"title\":\"ladder\"}";
    (void)service.StartSudoAuthContext(sudoParam, authPara, callback);
    DrainPendingTasks();

    ContextFactory::AuthWidgetContextPara widgetPara = {};
    widgetPara.userId = parcel.ReadInt32();
    widgetPara.authTypeList = {PIN};
    widgetPara.widgetParam.windowMode = UNKNOWN_WINDOW_MODE;
    (void)service.StartWidgetContext(callback, widgetPara, nullptr); // unknown mode converts to dialog box
    widgetPara.widgetParam.windowMode = DIALOG_BOX;
    widgetPara.remoteTokenId = LADDER_TOKEN_ID + 1U;
    (void)service.StartWidgetContext(callback, widgetPara, nullptr); // no registered callback under that id

    IpcCommon::SetAccessTokenId(LADDER_TOKEN_ID, true);
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    sptr<IRemoteAuthCallback> remoteCallback =
        sptr<IRemoteAuthCallback>(new (std::nothrow) LadderRemoteAuthCallback());
    IF_FALSE_LOGE_AND_RETURN(remoteCallback != nullptr);
    (void)service.RegisterRemoteAuthCallback(remoteCallback);
    widgetPara.remoteTokenId = LADDER_TOKEN_ID;
    (void)service.StartWidgetContext(callback, widgetPara, nullptr); // callback found: widget context
    widgetPara.remoteTokenId = std::nullopt;
    (void)service.StartWidgetContext(callback, widgetPara, nullptr); // no remote token at all
    DrainPendingTasks();

    RemoteAuthInvokerContextParam invokerParam = {};
    invokerParam.verifierNetworkId = std::string(FUZZ_NETWORK_ID_LEN, 'v');
    invokerParam.collectorNetworkId = std::string(FUZZ_NETWORK_ID_LEN, 'c');
    AuthParamInner invokerAuth = {};
    invokerAuth.authType = PIN;
    invokerAuth.authTrustLevel = ATL1;
    (void)service.StartRemoteAuthInvokerContext(invokerAuth, invokerParam, callback);
    LocalRemoteAuthContextParam localParam = {};
    localParam.collectorNetworkId = std::string(FUZZ_NETWORK_ID_LEN, 'c');
    (void)service.StartLocalRemoteAuthContext(authPara, localParam, callback);
    IpcCommon::SetAccessTokenId(0U, false);
    DrainSingletonThread();
    IAM_LOGI("end");
}

// The cancel arms against one context id: token mismatch, widget modal fault
// and a real cancel. The context only survives these when fuzz bytes gave the
// Auth schedules; otherwise the unknown-context arm runs.
void RunLadderCancelSequence(UserAuthService &service, uint64_t contextId)
{
    if (contextId == 0) {
        return;
    }
    IpcCommon::SetAccessTokenId(LADDER_TOKEN_ID + 2U, true);
    (void)service.CancelAuthOrIdentify(contextId, ORIGINAL_CANCEL); // token id mismatch
    IpcCommon::SetAccessTokenId(0U, false);
    (void)service.CancelAuthOrIdentify(contextId, MODAL_CREATE_ERROR); // widget modal fault
    (void)service.CancelAuthOrIdentify(contextId, ORIGINAL_CANCEL); // real cancel
    DrainPendingTasks();
}

// Identify / CancelAuthOrIdentify / Auth entry flips. No executor is
// registered, so every scheduled context ends synchronously with an empty
// schedule list and nothing outlives the drain.
void RunAuthIdentifyCancelLadder(Parcel &parcel, UserAuthService &service)
{
    uint64_t contextId = 0;
    (void)service.Identify({}, PIN, MakeMainlineIamCallback(), contextId); // PIN rejected
    IpcCommon::DeleteAllPermission();
    (void)service.Identify({}, FACE, MakeMainlineIamCallback(), contextId); // no permission
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    (void)service.Identify({0x1, 0x2}, FACE, MakeMainlineIamCallback(), contextId); // context scheduled
    (void)service.Identify({}, FACE, nullptr, contextId); // null callback
    if (contextId != 0) {
        IpcCommon::DeleteAllPermission();
        (void)service.CancelAuthOrIdentify(contextId, ORIGINAL_CANCEL); // no permission at all
        IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
        (void)service.CancelAuthOrIdentify(contextId + 1U, ORIGINAL_CANCEL); // unknown context
        IpcCommon::SetAccessTokenId(LADDER_TOKEN_ID, true);
        (void)service.CancelAuthOrIdentify(contextId, ORIGINAL_CANCEL); // token id mismatch
        IpcCommon::SetAccessTokenId(0U, false);
        (void)service.CancelAuthOrIdentify(contextId, MODAL_CREATE_ERROR); // widget modal fault
        (void)service.CancelAuthOrIdentify(contextId, MODAL_RUN_ERROR);
        (void)service.CancelAuthOrIdentify(contextId, ORIGINAL_CANCEL); // real cancel
        DrainPendingTasks();
    }

    IpcAuthParamInner authParam = {};
    authParam.authType = FACE;
    authParam.authTrustLevel = static_cast<int32_t>(ATL1);
    FillMainlineChallenge(parcel, authParam.challenge);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    (void)service.Auth(FUZZ_API_VERSION_9, authParam, nullptr, contextId); // null callback
    authParam.tokenRedemptionSchedules.push_back(IpcRedemptionSchedule {});
    (void)service.Auth(FUZZ_API_VERSION_9, authParam, MakeMainlineIamCallback(), contextId); // schedules rejected
    authParam.tokenRedemptionSchedules.clear();
    IpcCommon::SetSkipCallerFlag(true);
    (void)service.Auth(FUZZ_API_VERSION_9, authParam, MakeMainlineIamCallback(), contextId); // GetCallerName fail
    IpcCommon::SetSkipCallerFlag(false);
    IpcCommon::DeleteAllPermission();
    (void)service.Auth(FUZZ_API_VERSION_9, authParam, MakeMainlineIamCallback(), contextId); // permission arms
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    authParam.authType = PIN;
    (void)service.Auth(FUZZ_API_VERSION_9, authParam, MakeMainlineIamCallback(), contextId); // PIN rejected
    authParam.authType = FACE;
    authParam.authTrustLevel = TEST_INVALID_ATL_INT;
    (void)service.Auth(FUZZ_API_VERSION_9, authParam, MakeMainlineIamCallback(), contextId); // trust level rejected
    authParam.authTrustLevel = static_cast<int32_t>(ATL1);
    (void)service.Auth(FUZZ_API_VERSION_9, authParam, MakeMainlineIamCallback(), contextId); // context scheduled
    RunLadderCancelSequence(service, contextId); // token-mismatch, modal-fault and real cancel arms
    IAM_LOGI("end");
}

// AuthUser flips: the schedule-count guard, the sudo ladder and the remote
void RunAuthUserLadder(Parcel &parcel, UserAuthService &service)
{
    IpcAuthParamInner param = {};
    param.userId = MAIN_USER_ID;
    param.isUserIdSpecified = true;
    param.authType = PIN;
    param.authTrustLevel = static_cast<int32_t>(ATL1);
    FillMainlineChallenge(parcel, param.challenge);
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    for (uint32_t i = 0; i <= MAX_REDEMPTION_SCHEDULE_COUNT; ++i) {
        param.tokenRedemptionSchedules.push_back(IpcRedemptionSchedule {});
    }
    uint64_t contextId = 0;
    (void)service.AuthUser(param, IpcRemoteAuthParam {}, MakeMainlineIamCallback(), contextId); // count guard
    param.tokenRedemptionSchedules.clear();
    param.hasAdditionalInfo = true;
    param.additionalInfo = "extra";
    (void)service.AuthUser(param, IpcRemoteAuthParam {}, MakeMainlineIamCallback(), contextId); // clean AuthUser
    param.authIntent = AuthIntent::SUDO_PIN_AUTH;
    (void)service.AuthUser(param, IpcRemoteAuthParam {}, MakeMainlineIamCallback(), contextId); // sudo caller ok
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    (void)service.AuthUser(param, IpcRemoteAuthParam {}, MakeMainlineIamCallback(), contextId); // sudo caller fail
    param.additionalInfo = "";
    (void)service.AuthUser(param, IpcRemoteAuthParam {}, MakeMainlineIamCallback(), contextId); // sudo info empty
    param.hasAdditionalInfo = true;
    param.additionalInfo = "{\"title\":\"ladder\"}";
    param.reuseUnlockResult.isReuse = true;
    (void)service.AuthUser(param, IpcRemoteAuthParam {}, MakeMainlineIamCallback(), contextId); // sudo reuse fail
    param.reuseUnlockResult.isReuse = false;
    IpcRemoteAuthParam remoteParam = {};
    remoteParam.isHasRemoteAuthParam = true;
    (void)service.AuthUser(param, remoteParam, MakeMainlineIamCallback(), contextId); // sudo rejects remote
    param.authIntent = AuthIntent::DEFAULT;
    (void)service.AuthUser(param, remoteParam, MakeMainlineIamCallback(), contextId); // remote fails w/o network
    DrainPendingTasks();
    IAM_LOGI("end");
}

// GetAuthTokenAttr over the token-shape arms, plus GetPropertyHelper's
// template-id / sensor-info key selection.
void RunTokenAttrHelper(Parcel &parcel, UserAuthService &service)
{
    EngUserAuthTokenPlain plain = {};
    plain.version = 1U;
    plain.userId = parcel.ReadInt32();
    plain.challenge.assign(FUZZ_CHALLENGE_LEN, 0x11);
    plain.authTrustLevel = ATL1;
    plain.authType = PIN;
    plain.tokenType = TOKEN_TYPE_LOCAL_AUTH;
    EngUserAuthTokenExtraInfo extraInfo = {};
    Attributes attr;
    (void)UserAuthServiceInner::GetAuthTokenAttr(plain, extraInfo, attr); // local token, no root secret
    extraInfo.rootSecret.assign(FUZZ_ROOT_SECRET_LEN, 0x5a);
    (void)UserAuthServiceInner::GetAuthTokenAttr(plain, extraInfo, attr); // root secret stored
    extraInfo.rootSecret.clear();
    plain.tokenType = TOKEN_TYPE_SCHEDULED_AUTH;
    (void)UserAuthServiceInner::GetAuthTokenAttr(plain, extraInfo, attr); // scheduled without schedules
    RedemptionSchedule schedule = {};
    schedule.hasStartTime = true;
    schedule.startTime = TEST_TOKEN_INTERVAL_MS;
    schedule.windowDuration = TEST_TOKEN_WINDOW_DUR;
    schedule.recurrence = RedemptionRecurrence {TEST_TOKEN_INTERVAL_MS, false, 0};
    plain.tokenRedemptionSchedules.push_back(schedule);
    (void)UserAuthServiceInner::GetAuthTokenAttr(plain, extraInfo, attr); // scheduled with one schedule
    plain.tokenRedemptionSchedules.assign(MAX_REDEMPTION_SCHEDULE_COUNT + 1, schedule);
    (void)UserAuthServiceInner::GetAuthTokenAttr(plain, extraInfo, attr); // over the schedule count

    sptr<IGetExecutorPropertyCallback> getCallback =
        sptr<IGetExecutorPropertyCallback>(new (std::nothrow) MainlineGetPropCallback());
    IF_FALSE_LOGE_AND_RETURN(getCallback != nullptr);
    std::vector<Attributes::AttributeKey> templateKeys = {Attributes::ATTR_REMAIN_TIMES,
        Attributes::ATTR_PIN_SUB_TYPE};
    (void)service.GetPropertyHelper(MAIN_USER_ID, PIN, templateKeys, getCallback); // template list required
    std::vector<Attributes::AttributeKey> sensorKeys = {Attributes::ATTR_SENSOR_INFO};
    (void)service.GetPropertyHelper(MAIN_USER_ID, FACE, sensorKeys, getCallback); // sensor info arm
    std::vector<Attributes::AttributeKey> otherKeys = {Attributes::ATTR_EXTRA_INFO};
    (void)service.GetPropertyHelper(MAIN_USER_ID, FACE, otherKeys, getCallback); // neither list
    DrainPendingTasks();
    IAM_LOGI("end");
}

void FuzzUserAuthServiceGuardHelpers(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunGuardLadderPureHelpers(parcel, service);
    RunGuardLadderCompleteRemote(parcel, service);
    RunGuardLadderInitRemote(parcel, service);
    IAM_LOGI("end");
}

void FuzzUserAuthServiceWidgetGuards(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunGuardLadderWidgetPerm(parcel, service);
    RunGuardLadderWidgetShape(parcel, service);
    RunGuardLadderValidSolution(parcel, service);
    IAM_LOGI("end");
}

void FuzzUserAuthServiceAuthUserGuards(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunGuardLadderSystemOnly(parcel, service);
    RunGuardLadderAuthUserParam(parcel, service);
    RunGuardLadderLegacyAuth(parcel, service);
    IAM_LOGI("end");
}

void FuzzUserAuthServiceStartContexts(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunStartContextHelpers(parcel, service);
    IAM_LOGI("end");
}

void FuzzUserAuthServiceEntryLadders(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunAuthIdentifyCancelLadder(parcel, service);
    RunAuthUserLadder(parcel, service);
    IAM_LOGI("end");
}

void FuzzUserAuthServiceTokenAttr(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunTokenAttrHelper(parcel, service);
    IAM_LOGI("end");
}

// ---- permission/version-gated misc ladders -----------------------------------
//
// GetEnrolledStateImpl, the no-userId GetAvailableStatus overload, the auth
// event listeners and RegisterRemoteAuthCallback: short guard ladders that the
// sequence cases only reach under specific permission combos.

class LadderEventListener : public IEventListenerCallback {
public:
    ~LadderEventListener() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }

    int32_t OnNotifyAuthSuccessEvent(int32_t userId, int32_t authType,
        const IpcAuthSuccessEventInfo &info) override
    {
        static_cast<void>(userId);
        static_cast<void>(authType);
        static_cast<void>(info);
        return SUCCESS;
    }

    int32_t OnNotifyCredChangeEvent(int32_t userId, int32_t authType, int32_t eventType,
        const IpcCredChangeEventInfo &changeInfo) override
    {
        static_cast<void>(userId);
        static_cast<void>(authType);
        static_cast<void>(eventType);
        static_cast<void>(changeInfo);
        return SUCCESS;
    }
};

void RunMiscPermLadders(Parcel &parcel, UserAuthService &service)
{
    IpcEnrolledState enrolledState = {};
    IpcCommon::DeleteAllPermission();
    (void)service.GetEnrolledStateImpl(FUZZ_API_VERSION_12, PIN, enrolledState); // no biometric permission
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    (void)service.GetEnrolledStateImpl(FUZZ_API_VERSION_9, PIN, enrolledState); // apiVersion under 12
    IpcCommon::SetSkipUserFlag(true);
    (void)service.GetEnrolledStateImpl(FUZZ_API_VERSION_12, PIN, enrolledState); // calling user id lookup fails
    IpcCommon::SetSkipUserFlag(false);
    (void)service.GetEnrolledStateImpl(FUZZ_API_VERSION_12, FACE, enrolledState); // engine answers per FuzzEnv

    int32_t funcResult = GENERAL_ERROR;
    IpcCommon::DeleteAllPermission();
    (void)service.GetAvailableStatus(FUZZ_API_VERSION_9, PIN, ATL1, funcResult); // both permissions missing
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    (void)service.GetAvailableStatus(FUZZ_API_VERSION_9, PIN, ATL1, funcResult); // biometric passes the gate
    (void)service.GetAvailableStatus(8, PIN, ATL1, funcResult); // API_VERSION_8 + PIN: not supported
    IpcCommon::SetSkipUserFlag(true);
    (void)service.GetAvailableStatus(FUZZ_API_VERSION_9, FACE, ATL1, funcResult); // calling user id lookup fails
    IpcCommon::SetSkipUserFlag(false);

    sptr<IEventListenerCallback> listener = sptr<IEventListenerCallback>(new (std::nothrow) LadderEventListener());
    IF_FALSE_LOGE_AND_RETURN(listener != nullptr);
    (void)service.RegistUserAuthSuccessEventListener(nullptr); // null listener
    IpcCommon::DeleteAllPermission();
    (void)service.RegistUserAuthSuccessEventListener(listener); // permission arm
    (void)service.UnRegistUserAuthSuccessEventListener(listener); // permission arm
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    (void)service.RegistUserAuthSuccessEventListener(listener); // registered
    (void)service.RegistUserAuthSuccessEventListener(listener); // duplicate: manager fails
    (void)service.UnRegistUserAuthSuccessEventListener(listener); // unregistered
    (void)service.UnRegistUserAuthSuccessEventListener(listener); // not registered: manager fails

    IpcCommon::SetSkipCallerFlag(true);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    sptr<IRemoteAuthCallback> remoteCallback = sptr<IRemoteAuthCallback>(new (std::nothrow) LadderRemoteAuthCallback());
    IF_FALSE_LOGE_AND_RETURN(remoteCallback != nullptr);
    (void)service.RegisterRemoteAuthCallback(remoteCallback); // GetCallerName fail
    IpcCommon::SetSkipCallerFlag(false);
    (void)service.RegisterRemoteAuthCallback(remoteCallback); // caller name ok: registered again
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

void FuzzUserAuthServiceMiscLadders(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunMiscPermLadders(parcel, service);
    DrainPendingTasks();
    IAM_LOGI("end");
}

// ---- global config, token and remaining guard arms ---------------------------

// SetGlobalConfigParam / SetUserConfigParam over the whole (type, authTypes,
// value, userIds) matrix: every CheckParam rejection, every value validator
// arm and both permission ladders, plus IsUserIdValid's user shapes.
void RunGlobalConfigParamRows(Parcel &parcel, UserAuthService &service)
{
    IpcCommon::DeleteAllPermission();
    (void)service.SetGlobalConfigParam(IpcGlobalConfigParam {}); // no permissions at all
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    (void)service.SetGlobalConfigParam(IpcGlobalConfigParam {}); // missing ENTERPRISE_DEVICE_MGR
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    // IsUserIdValid over injected created accounts: the loop-hit, loop-miss
    // and lookup-failure arms (the emulator account query returns nothing).
    (void)service.IsUserIdValid(0); // zero user: always valid
    IpcCommon::SetSkipCallerFlag(true);
    (void)service.IsUserIdValid(TEST_UNKNOWN_USER_ID); // GetAllUserId fails
    IpcCommon::SetSkipCallerFlag(false);
    IpcCommon::SetCreatedUserIds({MAIN_USER_ID, 100});
    (void)service.IsUserIdValid(TEST_UNKNOWN_USER_ID); // found in the list
    (void)service.IsUserIdValid(TEST_UNLISTED_USER_ID); // walked the list, not found
    IpcCommon::SetCreatedUserIds({});
    const uint32_t algoValues[] = {PinEncrypAlgoType::AES_GCM, PinEncrypAlgoType::SM4, 9U};
    for (const uint32_t algo : algoValues) {
        IpcGlobalConfigParam param = {};
        param.type = GlobalConfigType::PIN_ALGO_TYPE;
        param.authTypes = {PIN};
        param.value.pinAlgoType = algo;
        param.userIds = {MAIN_USER_ID};
        (void)service.SetGlobalConfigParam(param); // both validators / bad-algo arm
    }
    const uint32_t deletionValues[] = {PinDisableDeletion::UNSET, PinDisableDeletion::ENABLE,
        PinDisableDeletion::DISABLE, 7U};
    for (const uint32_t disable : deletionValues) {
        IpcGlobalConfigParam param = {};
        param.type = GlobalConfigType::DISABLE_PIN_DELETION;
        param.authTypes = {PIN};
        param.value.disablePinDeletion = disable;
        param.userIds = {MAIN_USER_ID};
        (void)service.SetGlobalConfigParam(param);
    }
    IpcGlobalConfigParam expired = {};
    expired.type = GlobalConfigType::PIN_EXPIRED_PERIOD;
    expired.authTypes = {PIN};
    expired.value.pinExpiredPeriod = parcel.ReadUint64();
    expired.userIds = {MAIN_USER_ID};
    (void)service.SetGlobalConfigParam(expired); // value arm
    IpcGlobalConfigParam enableStatus = {};
    enableStatus.type = GlobalConfigType::ENABLE_STATUS;
    enableStatus.authTypes = {PIN, FACE}; // ENABLE_STATUS tolerates several types
    enableStatus.value.enableStatus = parcel.ReadBool();
    enableStatus.userIds = {MAIN_USER_ID};
    (void)service.SetGlobalConfigParam(enableStatus);
    IAM_LOGI("end");
}

// CheckParam's rejection shapes and SetUserConfigParam's user ladders.
void RunGlobalConfigUserLadder(Parcel &parcel, UserAuthService &service)
{
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    IpcGlobalConfigParam tooManyUsers = {};
    tooManyUsers.type = GlobalConfigType::PIN_EXPIRED_PERIOD;
    tooManyUsers.authTypes = {PIN};
    tooManyUsers.userIds = {1, 2, 3, 4, 5, 6}; // over MAX_USER
    (void)service.SetGlobalConfigParam(tooManyUsers);
    IpcGlobalConfigParam tooManyTypes = {};
    tooManyTypes.type = GlobalConfigType::PIN_EXPIRED_PERIOD;
    tooManyTypes.authTypes.assign(MAX_AUTH_TYPE_SIZE + 1, PIN);
    tooManyTypes.userIds = {MAIN_USER_ID};
    (void)service.SetGlobalConfigParam(tooManyTypes); // over MAX_AUTH_TYPE_SIZE
    IpcGlobalConfigParam noTypes = {};
    noTypes.type = GlobalConfigType::PIN_EXPIRED_PERIOD;
    noTypes.userIds = {MAIN_USER_ID};
    (void)service.SetGlobalConfigParam(noTypes); // empty authTypes
    IpcGlobalConfigParam faceType = {};
    faceType.type = GlobalConfigType::PIN_EXPIRED_PERIOD;
    faceType.authTypes = {FACE};
    faceType.userIds = {MAIN_USER_ID};
    (void)service.SetGlobalConfigParam(faceType); // single non-PIN type
    IpcGlobalConfigParam badType = {};
    badType.type = TEST_INVALID_CONFIG_TYPE;
    badType.authTypes = {PIN};
    badType.userIds = {MAIN_USER_ID};
    (void)service.SetGlobalConfigParam(badType); // unknown config type

    for (const size_t count : {size_t {0}, size_t {2}}) {
        IpcGlobalConfigParam param = {};
        param.type = GlobalConfigType::PIN_EXPIRED_PERIOD;
        param.authTypes = {PIN};
        param.userIds.assign(count, MAIN_USER_ID);
        (void)service.SetUserConfigParam(param); // userIds size must be 1
    }
    IpcGlobalConfigParam zeroUser = {};
    zeroUser.type = GlobalConfigType::PIN_EXPIRED_PERIOD;
    zeroUser.authTypes = {PIN};
    zeroUser.userIds = {0}; // userId 0: always valid
    (void)service.SetUserConfigParam(zeroUser);
    IpcGlobalConfigParam unknownUser = zeroUser;
    unknownUser.userIds = {TEST_UNREGISTERED_USER_ID}; // not in created accounts
    (void)service.SetUserConfigParam(unknownUser);
    IpcGlobalConfigValue value = {};
    (void)service.GetUserConfigParamInner(0, PIN, TEST_INVALID_CONFIG_TYPE, value); // unknown type: default arm
    (void)service.GetUserConfigParamInner(TEST_UNREGISTERED_USER_ID, PIN, GlobalConfigType::PIN_EXPIRED_PERIOD, value);
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

// VerifyAuthToken / RedeemScheduledAuthToken with valid token material, so
// the ladder runs past CheckAuthTokenParam into the engine-answer arms.
void RunTokenVerifyRedeemLadder(Parcel &parcel, UserAuthService &service)
{
    sptr<IVerifyTokenCallback> callback = new DummyVerifyTokenCallback();
    std::vector<uint8_t> validToken(MAX_AUTH_TOKEN_LEN, 0x2a);
    std::vector<uint8_t> validChallenge(FUZZ_VALID_CHALLENGE_LEN, 0x11);
    IpcCommon::DeleteAllPermission();
    (void)service.VerifyAuthToken(validToken, parcel.ReadUint64(), callback); // permission arm
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    (void)service.VerifyAuthToken(validToken, parcel.ReadUint64(), nullptr); // null callback arm
    (void)service.VerifyAuthToken({}, parcel.ReadUint64(), callback); // bad token size
    (void)service.VerifyAuthToken(validToken, parcel.ReadUint64(), callback); // disarmed engine: SUCCESS arm

    GrantPermissionSet(FuzzPermissionSet::USER_ACCESS_MANAGER_AND_SYSTEM_APP);
    (void)service.RedeemScheduledAuthToken({}, validToken, callback); // empty challenge, valid token
    (void)service.RedeemScheduledAuthToken(std::vector<uint8_t>(MAX_CHALLENG_LEN + 1, 0x11), validToken,
        callback); // challenge over max
    (void)service.RedeemScheduledAuthToken(validChallenge, {}, callback); // empty token
    (void)service.RedeemScheduledAuthToken(validChallenge, validToken, callback); // full pass: SUCCESS arm
    IpcCommon::SetSkipCallerFlag(true);
    (void)service.RedeemScheduledAuthToken(validChallenge, validToken, callback); // GetCallerName fail
    IpcCommon::SetSkipCallerFlag(false);
    IAM_LOGI("end");
}

// QueryReusableAuthResult: caller-shape arms first, then parameter ladders
// that run into the helper over a disarmed engine.
void RunTokenQueryLadder(Parcel &parcel, UserAuthService &service)
{
    std::vector<uint8_t> token;
    IpcCommon::DeleteAllPermission();
    IpcAuthParamInner noPermQuery = {};
    noPermQuery.authTrustLevel = static_cast<int32_t>(ATL1);
    noPermQuery.authTypes = {PIN};
    noPermQuery.isUserIdSpecified = true;
    (void)service.QueryReusableAuthResult(noPermQuery, token); // no permission at all
    GrantPermissionSet(FuzzPermissionSet::USER_AUTH_INTERNAL_ONLY); // internal permission only: not a system app
    IpcAuthParamInner query = {};
    query.authTrustLevel = static_cast<int32_t>(ATL1);
    query.authTypes = {PIN};
    query.isUserIdSpecified = true;
    (void)service.QueryReusableAuthResult(query, token);
    GrantPermissionSet(FuzzPermissionSet::USER_AUTH_INTERNAL_AND_SYSTEM_APP); // internal + system app: full pass
    (void)service.QueryReusableAuthResult(query, token);
    query.authTrustLevel = TEST_INVALID_ATL_INT;
    (void)service.QueryReusableAuthResult(query, token); // trust level rejected
    query.authTrustLevel = static_cast<int32_t>(ATL1);
    query.authTypes = {PIN, static_cast<int32_t>(99)};
    (void)service.QueryReusableAuthResult(query, token); // bad auth type in list
    query.authTypes = {PIN};
    query.tokenRedemptionSchedules.push_back(IpcRedemptionSchedule {});
    (void)service.QueryReusableAuthResult(query, token); // schedules rejected
    query.tokenRedemptionSchedules.clear();
    query.isUserIdSpecified = false;
    IpcCommon::SetSkipUserFlag(true);
    (void)service.QueryReusableAuthResult(query, token); // calling user id lookup fails
    IpcCommon::SetSkipUserFlag(false);
    (void)service.QueryReusableAuthResult(query, token); // user id from caller
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

// ---- remaining user_auth_service guard arms ----------------------------------

// ProcessAuthParamForRemoteAuth: the auth-type arm, the CompleteRemoteAuthParam
// failure arm and both collector-token arms.
void RunRemoteParamLadder(Parcel &parcel, UserAuthService &service)
{
    std::string localNet(FUZZ_NETWORK_ID_LEN, static_cast<char>('a' + parcel.ReadUint8() % 8U));
    Authentication::AuthenticationPara para = {};
    para.tokenId = parcel.ReadUint32();
    AuthParamInner authParam = {};
    authParam.authType = FACE;
    authParam.authTrustLevel = ATL1;
    RemoteAuthParam remote = {};
    (void)service.ProcessAuthParamForRemoteAuth(authParam, para, remote, localNet); // FACE rejected
    authParam.authType = PIN;
    RemoteAuthParam badRemote = {};
    badRemote.verifierNetworkId = "short";
    (void)service.ProcessAuthParamForRemoteAuth(authParam, para, badRemote, localNet); // completion fails
    (void)service.ProcessAuthParamForRemoteAuth(authParam, para, remote, localNet); // token id defaults
    RemoteAuthParam withToken = {};
    withToken.verifierNetworkId = localNet;
    withToken.collectorTokenId = parcel.ReadUint32();
    (void)service.ProcessAuthParamForRemoteAuth(authParam, para, withToken, localNet); // token id taken
    IAM_LOGI("end");
}

// InitAuthWidgetContextPara directly: the north foreground/background arm,
// the enterprise permission bit, the calling-user-id failure and a full pass.
void RunWidgetParaLadder(Parcel &parcel, UserAuthService &service)
{
    IpcAuthParamInner ipc = {};
    ipc.authType = PIN;
    ipc.authTrustLevel = static_cast<int32_t>(ATL1);
    ipc.authTypes = {PIN};
    IpcWidgetParamInner ipcWidget = {};
    ipcWidget.title = "widget";
    ContextFactory::AuthWidgetContextPara para = {};
    para.sdkVersion = FUZZ_NORTH_SDK_VERSION; // north path: foreground check applies to HAP callers
    para.callerType = Security::AccessToken::TOKEN_HAP;
    ReuseUnlockResult reuse = {};
    IpcCommon::SetSkipUserFlag(true);
    (void)service.InitAuthWidgetContextPara(ipc, ipcWidget, para, reuse); // not foreground,
    // and the same flag fails the calling-user-id lookup at the tail
    IpcCommon::SetSkipUserFlag(false);
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ENTERPRISE_MANAGE_SECURITY);
    (void)service.InitAuthWidgetContextPara(ipc, ipcWidget, para, reuse); // permission bit
    ipc.isUserIdSpecified = true;
    ipc.userId = MAIN_USER_ID;
    (void)service.InitAuthWidgetContextPara(ipc, ipcWidget, para, reuse); // full pass
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

// Property entry guards and the UnregisterRemoteAuthCallback permission
// ladder, plus AuthWidget's system-only / schedule rejections.
void RunEntryGuardLadder(Parcel &parcel, UserAuthService &service)
{
    std::vector<uint32_t> keys = {Attributes::ATTR_REMAIN_TIMES};
    (void)service.GetProperty(MAIN_USER_ID, PIN, keys, nullptr); // null callback
    IpcCommon::DeleteAllPermission();
    sptr<IGetExecutorPropertyCallback> getCallback =
        sptr<IGetExecutorPropertyCallback>(new (std::nothrow) MainlineGetPropCallback());
    IF_FALSE_LOGE_AND_RETURN(getCallback != nullptr);
    (void)service.GetProperty(MAIN_USER_ID, PIN, keys, getCallback); // permission fail -> callback result
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);

    IpcCommon::DeleteAllPermission();
    (void)service.UnregisterRemoteAuthCallback(); // not a system app
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    (void)service.UnregisterRemoteAuthCallback(); // missing internal permission
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    (void)service.UnregisterRemoteAuthCallback(); // unregistered: SUCCESS

    IpcCommon::DeleteAllPermission();
    IpcAuthParamInner widgetParam = {};
    widgetParam.authType = PIN;
    widgetParam.authTrustLevel = static_cast<int32_t>(ATL1);
    widgetParam.authIntent = AuthIntent::QUESTION_AUTH;
    uint64_t contextId = 0;
    (void)service.AuthWidget(FUZZ_API_VERSION_12, widgetParam, IpcWidgetParamInner {}, MakeMainlineIamCallback(),
        nullptr, contextId); // system-only field without a system caller
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    widgetParam.authIntent = AuthIntent::DEFAULT;
    widgetParam.tokenRedemptionSchedules.push_back(IpcRedemptionSchedule {});
    (void)service.AuthWidget(FUZZ_API_VERSION_12, widgetParam, IpcWidgetParamInner {}, MakeMainlineIamCallback(),
        nullptr, contextId); // schedules rejected on widget auth
    DrainPendingTasks();
    IAM_LOGI("end");
}

void FuzzGlobalConfigValueLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunGlobalConfigParamRows(parcel, service);
    RunGlobalConfigUserLadder(parcel, service);
    IAM_LOGI("end");
}

void FuzzTokenDeepLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunTokenVerifyRedeemLadder(parcel, service);
    RunTokenQueryLadder(parcel, service);
    IAM_LOGI("end");
}

void FuzzUserAuthServiceGuardArmLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunRemoteParamLadder(parcel, service);
    RunWidgetParaLadder(parcel, service);
    RunEntryGuardLadder(parcel, service);
    DrainPendingTasks();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzAuthMainlineSequence);
IAM_FUZZ_REGISTER(FuzzSudoAuthSequence);
IAM_FUZZ_REGISTER(FuzzUserAuthServiceExtras);
IAM_FUZZ_REGISTER(FuzzUserAuthServiceGuardHelpers);
IAM_FUZZ_REGISTER(FuzzUserAuthServiceWidgetGuards);
IAM_FUZZ_REGISTER(FuzzUserAuthServiceAuthUserGuards);
IAM_FUZZ_REGISTER(FuzzUserAuthServiceStartContexts);
IAM_FUZZ_REGISTER(FuzzUserAuthServiceEntryLadders);
IAM_FUZZ_REGISTER(FuzzUserAuthServiceTokenAttr);
IAM_FUZZ_REGISTER(FuzzUserAuthServiceMiscLadders);
IAM_FUZZ_REGISTER(FuzzGlobalConfigValueLadder);
IAM_FUZZ_REGISTER(FuzzTokenDeepLadder);
IAM_FUZZ_REGISTER(FuzzUserAuthServiceGuardArmLadder);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
