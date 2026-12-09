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

#include "parcel.h"

#include <optional>
#include <string>
#include <vector>

#include "attributes.h"
#include "auth_common.h"
#include "accesstoken_kit.h"
#include "co_auth_service.h"
#include "authentication_impl.h"
#include "context_callback_impl.h"
#include "context_factory.h"
#include "context_pool.h"
#include "extension_manager_client.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "mock_executor_callback_fuzz.h"
#include "relative_timer.h"
#include "service_fuzz_state.h"
#include "sudo_auth_context.h"
#include "thread_handler.h"
#include "user_auth_common_defines.h"
#include "widget_client.h"
#include "widget_context.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_SUDO_AUTH_CONTEXT

#undef private

using namespace std;
using namespace OHOS::UserIam::Common;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t SUDO_TOKEN_ID = 0x71;
constexpr int32_t SUDO_SDK_VERSION = 12;
constexpr uint32_t SUDO_MSG_REMAIN_MODULO = 10U;
constexpr uint32_t SUDO_MSG_FREEZING_MODULO = 20U;
constexpr uint32_t SUDO_CLOCK_ADVANCE_MODULO = 500U;
constexpr int32_t SUDO_SILENT_REMAIN_TIMES = 5;
// DispatchByProfile takes the widget-dialog arm exactly at this remainTimes
constexpr int32_t SUDO_DIALOG_REMAIN_TIMES = 1;
constexpr int32_t SUDO_LOCKED_FREEZING_TIME = 10;

class DummyUserAuthCallback : public IIamCallback {
public:
    ~DummyUserAuthCallback() override = default;

    int32_t OnAcquireInfo(int32_t module, int32_t acquireInfo, const std::vector<uint8_t> &extraInfo) override
    {
        IAM_LOGI("start");
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    int32_t OnResult(int32_t result, const std::vector<uint8_t> &extraInfo) override
    {
        IAM_LOGI("start");
        static_cast<void>(result);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

std::shared_ptr<SudoAuthContext> CreateSudoContext(Parcel &parcel)
{
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    ContextFactory::SudoAuthContextPara para;
    para.userId = parcel.ReadInt32();
    para.sdkVersion = parcel.ReadInt32();
    para.tokenId = parcel.ReadUint32();
    para.callerType = parcel.ReadInt32();
    para.callerName = "sudo_fuzz_caller";
    para.atl = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    FillFuzzString(parcel, para.additionalInfo);
    para.isOsAccountVerified = parcel.ReadBool();
    auto contextCallback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyUserAuthCallback(),
        static_cast<OperationType>(TRACE_AUTH_USER_BEHAVIOR));
    IF_FALSE_LOGE_AND_RETURN_VAL(contextCallback != nullptr, nullptr);
    auto context = Common::MakeShared<SudoAuthContext>(contextId, para, contextCallback);
    IF_FALSE_LOGE_AND_RETURN_VAL(context != nullptr, nullptr);
    // mirror the service wiring: a terminal result must take the context out of the
    // pool, otherwise the pool saturates and later Schedules silently fail
    contextCallback->SetCleaner(ContextPool::Cleaner(context));
    return context;
}

ContextFactory::AuthProfile CreateProfile(Parcel &parcel)
{
    ContextFactory::AuthProfile profile;
    profile.pinSubType = parcel.ReadInt32();
    profile.remainTimes = parcel.ReadInt32();
    profile.freezingTime = parcel.ReadInt32();
    profile.cameraStatus = parcel.ReadUint32();
    return profile;
}

std::shared_ptr<ContextCallback> MakeContextCallbackSudo()
{
    return MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyUserAuthCallback(),
        static_cast<OperationType>(TRACE_AUTH_USER_BEHAVIOR));
}

// Simple-auth newcomer for the preempt matrix: a real AuthenticationImpl so
// GetAuthTypeList / GetUserId answer from the para, not from defaults.
std::shared_ptr<Context> MakeSimpleNewcomer(Parcel &parcel, int32_t userId, AuthType authType)
{
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    Authentication::AuthenticationPara para = {};
    para.tokenId = SUDO_TOKEN_ID;
    para.userId = userId;
    para.authType = authType;
    para.atl = ATL1;
    para.callerName = "com.test.sample";
    para.callerType = Security::AccessToken::TOKEN_HAP;
    para.sdkVersion = SUDO_SDK_VERSION;
    auto auth = MakeShared<AuthenticationImpl>(contextId, para);
    IF_FALSE_LOGE_AND_RETURN_VAL(auth != nullptr, nullptr);
    return MakeShared<SimpleAuthContext>(contextId, auth, false, true, MakeContextCallbackSudo());
}

// Schedule plain contexts until the pool refuses one, so a later silent-child
// launch fails inside LaunchChild; the caller deletes everything afterwards.
std::vector<std::shared_ptr<Context>> FillContextPoolForSudo(Parcel &parcel)
{
    static_cast<void>(parcel);
    std::vector<std::shared_ptr<Context>> fillers;
    constexpr size_t MAX_FILLERS = 150;
    for (size_t i = 0; i < MAX_FILLERS; ++i) {
        uint64_t contextId = ContextPool::Instance().GetNewContextId();
        Authentication::AuthenticationPara para = {};
        para.userId = MAIN_USER_ID;
        para.authType = PIN;
        para.atl = ATL1;
        auto auth = MakeShared<AuthenticationImpl>(contextId, para);
        IF_FALSE_LOGE_AND_RETURN_VAL(auth != nullptr, fillers);
        auto filler = MakeShared<SimpleAuthContext>(contextId, auth, false, false, nullptr);
        IF_FALSE_LOGE_AND_RETURN_VAL(filler != nullptr, fillers);
        if (!ContextPool::Instance().Schedule(filler)) {
            break;
        }
        fillers.push_back(filler);
    }
    return fillers;
}

// SyncSerialThread / DrainSingletonThread / InstallSingletonThreadStopHook moved to
// service_fuzz_state.cpp: the exit guard has to cover every case (installed once per
// fuzz process by the dispatcher), not only the cases registered with it as setup.

// schedule/start through the real profile query (no HDI mock, so it fail-closes),
// a direct fuzz-profile Route and a child terminal, then a pool cancel; the
// FAIL-to-LOCKED synthesis in OnChildResult is unreachable without a profile mock
void FuzzRouteAndTerminal(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto sudo = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(sudo != nullptr);
    ContextPool::Instance().Schedule(sudo);
    SyncSerialThread();

    sudo->DispatchByProfile(CreateProfile(parcel));

    Attributes finalResult;
    finalResult.SetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION,
        static_cast<int32_t>(parcel.ReadUint32()));
    sudo->OnChildResult(parcel.ReadInt32(), finalResult);

    ContextPool::Instance().Cancel(sudo->GetContextId());
    SyncSerialThread();
    // drop any still-pooled parent so the pool cannot saturate across iterations
    ContextPool::Instance().Delete(sudo->GetContextId());
    SyncSerialThread();
    IAM_LOGI("end");
}

// a second SUDO while the first holds the dialog exercises the takeover path
void FuzzSudoPreemptedByNewSudo(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto first = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(first != nullptr);
    ContextPool::Instance().Schedule(first);
    SyncSerialThread();

    ContextFactory::AuthProfile dialogProfile;
    dialogProfile.remainTimes = 1;
    first->DispatchByProfile(dialogProfile);
    first->GetPreemptDecision(*first);

    auto second = CreateSudoContext(parcel);
    if (second != nullptr) {
        ContextPool::Instance().Schedule(second);
    }
    SyncSerialThread();

    ContextPool::Instance().CancelAll();
    SyncSerialThread();
    // CancelAll stops what it can, but wedged holders survive it; clear the rest
    ContextPool::Instance().Delete(first->GetContextId());
    if (second != nullptr) {
        ContextPool::Instance().Delete(second->GetContextId());
    }
    SyncSerialThread();
    IAM_LOGI("end");
}

// schedule then stop from the pool door before any routing happens
void FuzzCancelBeforeRoute(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto sudo = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(sudo != nullptr);
    ContextPool::Instance().Schedule(sudo);
    ContextPool::Instance().Cancel(sudo->GetContextId());
    SyncSerialThread();
    sudo->DispatchByProfile(CreateProfile(parcel));
    SyncSerialThread();
    ContextPool::Instance().Delete(sudo->GetContextId());
    SyncSerialThread();
    IAM_LOGI("end");
}

// deterministic profile shaper for the direct DispatchByProfile arms: the
// OnStart path instead queries the real profile, so its arm (locked vs widget
// child vs silent child) stays fuzz-driven
ContextFactory::AuthProfile MakeSudoProfile(int32_t remainTimes, int32_t freezingTime)
{
    ContextFactory::AuthProfile profile = {};
    profile.pinSubType = static_cast<int32_t>(PinSubType::PIN_SIX);
    profile.remainTimes = remainTimes;
    profile.freezingTime = freezingTime;
    return profile;
}

// one PIN ALL_IN_ONE executor so GetUserAuthProfile can resolve the credential
// it gets from the mock engine to a resource node and query its properties
void RegisterSudoPinExecutor(Parcel &parcel)
{
    sptr<CoAuthService> service = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    IpcExecutorRegisterInfo info = {};
    info.authType = PIN;
    info.executorRole = ALL_IN_ONE;
    info.executorSensorHint = 1;
    info.executorMatcher = parcel.ReadUint32() % 2U;
    info.esl = static_cast<int32_t>(ESL1);
    uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
    sptr<IExecutorCallback> callback = sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
    (void)service->ExecutorRegister(info, callback, executorIndex);
    DrainPendingTasks();
}

std::string MakeSudoNotice(uint64_t contextId, const char *event, const std::vector<std::string> &types,
    int32_t tipCode, int32_t resultCode)
{
    std::string typeJson;
    for (size_t i = 0; i < types.size(); ++i) {
        typeJson += std::string(i == 0 ? "\"" : ",\"") + types[i] + "\"";
    }
    return "{\"widgetContextId\":" + std::to_string(contextId) +
        ",\"event\":\"" + event + "\",\"version\":\"1\"" +
        ",\"resultCode\":" + std::to_string(resultCode) +
        ",\"authToken\":{\"0\":7,\"1\":11}" +
        ",\"payload\":{\"type\":[" + typeJson + "]" +
        ",\"endAfterFirstFail\":true,\"authIntent\":0" +
        ",\"tipCode\":" + std::to_string(tipCode) + "}}";
}

void SendSudoNotice(Parcel &parcel, uint64_t contextId, const char *event, const std::vector<std::string> &types)
{
    std::string json = MakeSudoNotice(contextId, event, types,
        static_cast<int32_t>(parcel.ReadUint32() % SUDO_MSG_REMAIN_MODULO),
        static_cast<int32_t>(parcel.ReadUint32() % SUDO_MSG_FREEZING_MODULO));
    (void)WidgetClient::GetInstance().OnNotice(WIDGET_NOTICE, json);
    DrainPendingTasks();
}

// The dialog child registered itself in WidgetClient through its OnStart: run
void DriveSudoDialogWidget(Parcel &parcel, const std::shared_ptr<SudoAuthContext> &sudo)
{
    uint64_t childId = sudo->childContextId_.value_or(0);
    IF_FALSE_LOGE_AND_RETURN(childId != 0);
    IF_FALSE_LOGE_AND_RETURN(ContextPool::Instance().Select(childId).lock() != nullptr);
    SendSudoNotice(parcel, childId, NOTICE_EVENT_AUTH_WIDGET_LOADED, {"pin"});
    SendSudoNotice(parcel, childId, NOTICE_EVENT_AUTH_READY, {"pin"});
    SendSudoNotice(parcel, childId, NOTICE_EVENT_AUTH_SEND_TIP, {"pin"});
    AdvanceFakeClockMs(parcel.ReadUint32() % SUDO_CLOCK_ADVANCE_MODULO);
    (void)DrainExpiredTimers();
    DrainPendingTasks();
}

// widget-dialog path: the real profile query (OnStart) dispatches whatever the
// fake executor answers, and the child context runs to its result.
void FuzzSudoWidgetChild(Parcel &parcel)
{
    IAM_LOGI("begin");
    RegisterSudoPinExecutor(parcel);
    auto queried = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(queried != nullptr);
    ContextPool::Instance().Schedule(queried);
    SyncSerialThread();

    auto locked = CreateSudoContext(parcel);
    if (locked != nullptr) {
        locked->DispatchByProfile(MakeSudoProfile(0, SUDO_LOCKED_FREEZING_TIME)); // freezingTime > 0 -> EndWithLocked
        SyncSerialThread();
    }

    auto manual = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(manual != nullptr);
    manual->DispatchByProfile(MakeSudoProfile(SUDO_DIALOG_REMAIN_TIMES, 0));
    SyncSerialThread();
    DriveSudoDialogWidget(parcel, manual);

    std::vector<std::weak_ptr<Context>> predecessors;
    (void)manual->CanStart(predecessors);
    (void)manual->GetPreemptDecision(*manual);
    (void)manual->GetTokenId();
    (void)manual->GetAuthType();
    (void)manual->GetAuthIntent();
    (void)manual->GetCallerName();
    (void)manual->GetAuthTypeList();
    (void)manual->GetUserId();
    (void)manual->OnResult(SUCCESS, nullptr);

    Attributes finalResult;
    finalResult.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, parcel.ReadInt32());
    manual->OnChildResult(FAIL, finalResult); // widget child -> requery pin profile

    ContextPool::Instance().Cancel(manual->GetContextId());
    SyncSerialThread();
    ContextPool::Instance().Delete(manual->GetContextId());
    ContextPool::Instance().Delete(queried->GetContextId());
    if (locked != nullptr) {
        ContextPool::Instance().Delete(locked->GetContextId());
    }
    SyncSerialThread();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzRouteAndTerminal, InstallSingletonThreadStopHook, DrainSingletonThread);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzSudoPreemptedByNewSudo, InstallSingletonThreadStopHook, DrainSingletonThread);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzCancelBeforeRoute, InstallSingletonThreadStopHook, DrainSingletonThread);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzSudoWidgetChild, InstallSingletonThreadStopHook, DrainSingletonThread);

// ---------------------------------------------------------------------------
// Branch-targeted additions (wave 5): title parsing, the stop ladder with
// direct hasStarted wiring, the dialog preempt matrix and the child-result
// arms. The original four cases above stay untouched.

// ResolveWidgetTitle is a pure string->title parser: drive every json shape
// (not json, non-object, object without title, non-string title, empty title,
// real title) explicitly instead of hoping the fuzz bytes produce them.
void FuzzSudoTitleArms(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    (void)SudoAuthContext::ResolveWidgetTitle("");
    (void)SudoAuthContext::ResolveWidgetTitle("not-json");
    (void)SudoAuthContext::ResolveWidgetTitle("[1,2]");
    (void)SudoAuthContext::ResolveWidgetTitle("{}");
    (void)SudoAuthContext::ResolveWidgetTitle("{\"other\":\"x\"}");
    (void)SudoAuthContext::ResolveWidgetTitle("{\"title\":5}");
    (void)SudoAuthContext::ResolveWidgetTitle("{\"title\":\"\"}");
    std::string title = SudoAuthContext::ResolveWidgetTitle("{\"title\":\"sudo dialog title\"}");
    IAM_LOGI("title len %{public}zu", title.size());
    IAM_LOGI("end");
}

// OnStop ladder: End-phase stop returns early, a query-phase started context
void FuzzSudoStopArms(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto ended = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(ended != nullptr);
    (void)ended->Start(); // disarmed profile query -> NOT_ENROLLED -> phase END
    SyncSerialThread();
    (void)ended->Stop(); // phase END -> early return true

    auto dialog = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(dialog != nullptr);
    ContextFactory::AuthProfile dialogProfile;
    dialogProfile.remainTimes = SUDO_DIALOG_REMAIN_TIMES;
    dialog->DispatchByProfile(dialogProfile); // widget child -> PHASE_RUN + childContextId_
    SyncSerialThread();
    dialog->hasStarted_ = true;
    (void)dialog->Stop(); // PHASE_RUN -> stopping_ + Cancel(child) -> child teardown chain
    SyncSerialThread();
    (void)dialog->Stop(); // phase END now -> early return true

    auto query = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(query != nullptr);
    query->hasStarted_ = true;
    (void)query->Stop(); // PHASE_QUERY -> EndWithResult(CANCELED)
    SyncSerialThread();
    ContextPool::Instance().CancelAll();
    SyncSerialThread();
    IAM_LOGI("end");
}

// GetPreemptDecision matrix against a live dialog: sudo / primary widget /
// non-primary widget newcomers, a same-user PIN simple auth (slot conflict),
// a different-user biometric simple auth and an invalid-user newcomer.
void FuzzSudoPreemptMatrix(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto dialog = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(dialog != nullptr);
    ContextFactory::AuthProfile dialogProfile;
    dialogProfile.remainTimes = SUDO_DIALOG_REMAIN_TIMES;
    dialog->DispatchByProfile(dialogProfile); // widget child -> dialogActive_ true
    SyncSerialThread();

    auto rivalSudo = CreateSudoContext(parcel);
    if (rivalSudo != nullptr) {
        (void)dialog->GetPreemptDecision(*rivalSudo); // sudo newcomer takes over the window
    }
    uint64_t widgetId = ContextPool::Instance().GetNewContextId();
    ContextFactory::AuthWidgetContextPara widgetPara;
    widgetPara.userId = MAIN_USER_ID;
    widgetPara.authTypeList = {PIN};
    widgetPara.callerName = "com.test.sample";
    auto widgetPrimary = Common::MakeShared<WidgetContext>(widgetId, widgetPara, true, MakeContextCallbackSudo(),
        nullptr, nullptr);
    if (widgetPrimary != nullptr) {
        (void)dialog->GetPreemptDecision(*widgetPrimary); // primary widget newcomer
    }
    auto widgetPlain = Common::MakeShared<WidgetContext>(widgetId + 1, widgetPara, false, MakeContextCallbackSudo(),
        nullptr, nullptr);
    if (widgetPlain != nullptr) {
        (void)dialog->GetPreemptDecision(*widgetPlain); // non-primary widget: keep running
    }
    auto pinAuth = MakeSimpleNewcomer(parcel, MAIN_USER_ID, PIN);
    if (pinAuth != nullptr) {
        (void)dialog->GetPreemptDecision(*pinAuth); // same user PIN -> slot conflict
    }
    auto faceAuth = MakeSimpleNewcomer(parcel, MAIN_USER_ID + 1, FACE);
    if (faceAuth != nullptr) {
        (void)dialog->GetPreemptDecision(*faceAuth); // different user, no PIN -> keep running
    }
    ContextPool::Instance().CancelAll();
    SyncSerialThread();
    IAM_LOGI("end");
}

// Child-result arms: silent child routes FAIL straight to the result, success
// ends the dialog, late results after END are dropped, and a saturated pool
// makes StartSilentChild fail into the GENERAL_ERROR end.
void FuzzSudoChildResultArms(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    ContextFactory::AuthProfile silentProfile;
    silentProfile.remainTimes = SUDO_SILENT_REMAIN_TIMES;
    auto silent = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(silent != nullptr);
    silent->DispatchByProfile(silentProfile); // remainTimes != 1 -> StartSilentChild -> PHASE_RUN
    SyncSerialThread();
    Attributes finalResult;
    silent->OnChildResult(SUCCESS, finalResult); // success ends the dialog -> PHASE_END
    silent->OnChildResult(FAIL, finalResult); // phase END -> late result dropped

    auto biometric = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(biometric != nullptr);
    biometric->DispatchByProfile(silentProfile);
    SyncSerialThread();
    biometric->OnChildResult(FAIL, finalResult); // silent child -> EndWithResult(FAIL) without requery

    auto saturated = CreateSudoContext(parcel);
    IF_FALSE_LOGE_AND_RETURN(saturated != nullptr);
    std::vector<std::shared_ptr<Context>> fillers = FillContextPoolForSudo(parcel);
    saturated->DispatchByProfile(silentProfile); // pool full -> LaunchChild fails -> GENERAL_ERROR
    SyncSerialThread();
    ContextPool::Instance().CancelAll();
    SyncSerialThread();
    for (auto &filler : fillers) {
        ContextPool::Instance().Delete(filler->GetContextId());
    }
    SyncSerialThread();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzSudoTitleArms, InstallSingletonThreadStopHook, DrainSingletonThread);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzSudoStopArms, InstallSingletonThreadStopHook, DrainSingletonThread);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzSudoPreemptMatrix, InstallSingletonThreadStopHook, DrainSingletonThread);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzSudoChildResultArms, InstallSingletonThreadStopHook, DrainSingletonThread);

} // namespace

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
