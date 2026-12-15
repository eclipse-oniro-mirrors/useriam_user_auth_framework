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

#include "dummy_authentication.h"
#include "dummy_context_pool.h"
#include "dummy_iam_callback_interface.h"
#include "dummy_executor_callback_interface.h"
#include "dummy_schedule_node_callback.h"

#include <cstdint>
#include <string>
#include <vector>

#include <iremote_stub.h>

#include "attributes.h"
#include "context.h"
#include "context_pool.h"
#include "context_admission_policy.h"
#include "context_appstate_observer.h"
#include "context_callback_impl.h"
#include "context_death_recipient.h"
#include "context_factory.h"
#include "deletion.h"
#include "enrollment.h"
#include "fake_thread_handler.h"
#include "identification.h"
#include "iam_check.h"
#include "iam_defines.h"
#include "iam_event_dispatcher.h"
#include "mock_system_ability_listener.h"
#include "simple_auth_context.h"
#include "system_ability_definition.h"
#include "thread_handler.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_CONTEXT_POOL_IMPL

#undef private

using namespace std;
using namespace OHOS::UserIam::Common;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t SCHEDULE_ID_MODULO = 100U;
constexpr uint64_t REGISTRY_MISS_ID = 4242U;
constexpr int32_t SCHEDULE_REMAIN_TIMES = 3;
constexpr int32_t LOCKOUT_DURATION_S = 2;
constexpr int64_t SCHEDULE_START_TIME_MS = 1000;
constexpr uint32_t OPERATION_TYPE = 1;

void FillTest(Parcel &parcel)
{
    IAM_LOGI("begin");
    SetIamEventDispatcher(CreateIamEventDispatcher());
    ContextPool::Instance().GetNewContextId();
    
    auto dummyAuth = MakeShared<DummyAuthentication>();
    auto contextCallback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(OPERATION_TYPE));
    auto context = MakeShared<SimpleAuthContext>(parcel.ReadUint64(), dummyAuth, true, false, contextCallback);
    if (context != nullptr && contextCallback != nullptr) {
        // a terminal result must take the context out of the pool like the service does
        contextCallback->SetCleaner(ContextPool::Cleaner(context));
    }

    ContextPool::Instance().Schedule(context);

    ContextPool::Instance().Delete(parcel.ReadUint64());

    ContextPool::Instance().CancelAll();

    ContextPool::Instance().Select(parcel.ReadUint64());

    ContextPool::Instance().Select(static_cast<ContextType>(parcel.ReadUint32()));

    ContextPool::Instance().SelectScheduleNodeByScheduleId(parcel.ReadUint64());

    IAM_LOGI("end");
}

// a plain controllable context with fields straight from the fuzz input, so real
// arbitration sees varied types/users/callers and the FIFO, waiting and
// same-caller-supersede branches become reachable
class FuzzArbitrationContext : public Context {
public:
    FuzzArbitrationContext(uint64_t contextId, ContextType type, bool isPrimary, int32_t userId,
        const std::string &callerName, AuthType authType, bool forceWait)
        : contextId_(contextId), type_(type), isPrimary_(isPrimary), userId_(userId),
          callerName_(callerName), authType_(authType), forceWait_(forceWait)
    {
    }
    ~FuzzArbitrationContext() override = default;

    bool Start() override
    {
        return true;
    }
    void OnStartFailed(int32_t errorCode) override
    {
        static_cast<void>(errorCode);
    }
    uint64_t GetContextId() const override
    {
        return contextId_;
    }
    ContextType GetContextType() const override
    {
        return type_;
    }
    std::shared_ptr<ScheduleNode> GetScheduleNode(uint64_t scheduleId) const override
    {
        static_cast<void>(scheduleId);
        return nullptr;
    }
    uint32_t GetTokenId() const override
    {
        return 0;
    }
    int32_t GetLatestError() const override
    {
        return GENERAL_ERROR;
    }
    int32_t GetUserId() const override
    {
        return userId_;
    }
    std::string GetCallerName() const override
    {
        return callerName_;
    }
    int32_t GetAuthType() const override
    {
        return static_cast<int32_t>(authType_);
    }
    std::vector<int32_t> GetAuthTypeList() const override
    {
        return {static_cast<int32_t>(authType_)};
    }
    void SetRemoteAuthParam(const WidgetParamInner &widgetParam, const sptr<IModalCallback> &modalCallback) override
    {
        static_cast<void>(widgetParam);
        static_cast<void>(modalCallback);
    }
    bool IsPrimaryContext() const override
    {
        return isPrimary_;
    }
    bool CanStart(const std::vector<std::weak_ptr<Context>> &predecessors) const override
    {
        if (forceWait_) {
            return false;
        }
        return ContextAdmissionPolicy::CanStart(*this, predecessors);
    }
    bool Stop() override
    {
        // model the real terminal contract: stopping a context leaves the pool
        // (Delete also removes a waiting context), otherwise contexts accumulate
        // and Schedule fails for good
        ContextPool::Instance().Delete(contextId_);
        return true;
    }
    void SetLatestError(int32_t error) override
    {
        static_cast<void>(error);
    }

private:
    uint64_t contextId_;
    ContextType type_;
    bool isPrimary_;
    int32_t userId_;
    std::string callerName_;
    AuthType authType_;
    bool forceWait_;
};

void FillArbitration(Parcel &parcel)
{
    IAM_LOGI("begin");
    SetIamEventDispatcher(CreateIamEventDispatcher());
    static constexpr uint32_t maxFuzzContexts = 8;
    static const char *callerNames[] = {"fuzz_caller_a", "fuzz_caller_b", "fuzz_caller_c"};
    static constexpr uint32_t callerKinds = sizeof(callerNames) / sizeof(callerNames[0]);
    static constexpr uint32_t userKinds = 4;
    uint32_t count = parcel.ReadUint32() % maxFuzzContexts;
    std::vector<uint64_t> contextIds;
    for (uint32_t i = 0; i < count; i++) {
        static constexpr uint32_t typeKinds = 4;
        static constexpr ContextType typeTable[typeKinds] = {
            ContextType::CONTEXT_SIMPLE_AUTH, ContextType::WIDGET_AUTH_CONTEXT,
            ContextType::CONTEXT_IDENTIFY, ContextType::CONTEXT_ENROLL,
        };
        ContextType type = typeTable[parcel.ReadUint32() % typeKinds];
        bool isPrimary = parcel.ReadBool();
        int32_t userId = static_cast<int32_t>(parcel.ReadUint32() % userKinds); // 0..3, mix of users
        std::string callerName = callerNames[parcel.ReadUint32() % callerKinds]; // mix of same/diff callers
        AuthType authType = (parcel.ReadBool() ? AuthType::PIN : AuthType::FACE);
        bool forceWait = parcel.ReadBool();
        auto context = Common::MakeShared<FuzzArbitrationContext>(ContextPool::Instance().GetNewContextId(),
            type, isPrimary, userId, callerName, authType, forceWait);
        if (context == nullptr) {
            continue;
        }
        contextIds.push_back(context->GetContextId());
        ContextPool::Instance().Schedule(context);
    }
    auto handler = ThreadHandler::GetSingleThreadInstance();
    IF_FALSE_LOGE_AND_RETURN(handler != nullptr);
    handler->EnsureTask([]() {});
    if (!contextIds.empty() && parcel.ReadBool()) {
        ContextPool::Instance().Cancel(contextIds[parcel.ReadUint32() % contextIds.size()]);
    }
    ContextPool::Instance().Delete(parcel.ReadUint64());
    IF_FALSE_LOGE_AND_RETURN(handler != nullptr);
    handler->EnsureTask([]() {});
    // churn between inputs but keep the pool bounded for the next input
    ContextPool::Instance().CancelAll();
    IF_FALSE_LOGE_AND_RETURN(handler != nullptr);
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

// ---- real contexts through the pool: admission, waiting FIFO, callbacks ------

// Local IIamCallback stand-in on a real IPCObjectStub body: AsObject is
class DummyIamCallback : public IRemoteStub<IIamCallback> {
public:
    int32_t OnResult(int32_t resultCode, const std::vector<uint8_t> &extraInfo) override
    {
        static_cast<void>(resultCode);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    int32_t OnAcquireInfo(int32_t module, int32_t acquireInfo, const std::vector<uint8_t> &extraInfo) override
    {
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }
};

// A ContextCallbackImpl over a real stub: AsObject non-null so the death
// recipient manager can register on it, and SetTraceCallerName makes
// SubscribeAppState accept the callback.
std::shared_ptr<ContextCallbackImpl> MakeRealCallback(bool systemCaller, const std::string &callerName)
{
    sptr<IIamCallback> iamCallback(new (std::nothrow) DummyIamCallback());
    auto callback = Common::MakeShared<ContextCallbackImpl>(iamCallback,
        OperationType::TRACE_AUTH_USER_BEHAVIOR);
    IF_FALSE_LOGE_AND_RETURN_VAL(callback != nullptr, nullptr);
    callback->SetSystemApiCaller(systemCaller);
    callback->SetTraceCallerName(callerName);
    callback->SetTraceAuthType(PIN);
    callback->SetTraceAuthWidgetType(PIN);
    callback->SetTraceSdkVersion(INNER_API_VERSION_10000);
    return callback;
}

void ScheduleOne(std::vector<uint64_t> &contextIds, const std::shared_ptr<Context> &context)
{
    IF_FALSE_LOGE_AND_RETURN(context != nullptr);
    contextIds.push_back(context->GetContextId());
    (void)ContextPool::Instance().Schedule(context);
}

// Real contexts from ContextFactory (never constructed by hand): two same
void ScheduleRealContexts(Parcel &parcel, std::vector<uint64_t> &contextIds)
{
    auto callbackA = MakeRealCallback(parcel.ReadBool(), "fuzz.caller.a");
    auto callbackB = MakeRealCallback(parcel.ReadBool(), "fuzz.caller.b");
    IF_FALSE_LOGE_AND_RETURN(callbackA != nullptr && callbackB != nullptr);
    Authentication::AuthenticationPara para = {};
    para.userId = MAIN_USER_ID;
    para.authType = PIN;
    para.atl = ATL1;
    para.callerName = "fuzz.caller.a";
    for (uint32_t i = 0; i < 2U; ++i) { // second request supersedes the first
        auto context = ContextFactory::CreateSimpleAuthContext(para, false, true, callbackA);
        IF_FALSE_LOGE_AND_RETURN(context != nullptr);
        contextIds.push_back(context->GetContextId());
        (void)ContextPool::Instance().Schedule(context);
    }
    auto otherCaller = ContextFactory::CreateSimpleAuthContext(para, false, true, callbackB);
    ScheduleOne(contextIds, otherCaller);
    Identification::IdentificationPara identifyPara = {};
    identifyPara.authType = FACE;
    ScheduleOne(contextIds, ContextFactory::CreateIdentifyContext(identifyPara, callbackB));
    Enrollment::EnrollmentPara enrollPara = {};
    enrollPara.userId = MAIN_USER_ID;
    enrollPara.authType = PIN;
    ScheduleOne(contextIds, ContextFactory::CreateEnrollContext(enrollPara, false, callbackA));
    Deletion::DeleteParam deleteParam = {};
    deleteParam.userId = MAIN_USER_ID;
    ScheduleOne(contextIds, ContextFactory::CreateDeleteContext(deleteParam, callbackB));
    ContextFactory::AuthWidgetContextPara widgetPara = {};
    widgetPara.userId = MAIN_USER_ID;
    widgetPara.atl = ATL1;
    widgetPara.callerName = "fuzz.caller.a";
    widgetPara.authTypeList = {PIN};
    widgetPara.widgetParam.title = "t";
    ScheduleOne(contextIds, ContextFactory::CreateWidgetContext(widgetPara, true, callbackA, nullptr, nullptr));
    widgetPara.widgetParam.title = "t2";
    ScheduleOne(contextIds, ContextFactory::CreateWidgetContext(widgetPara, true, callbackB, nullptr, nullptr));
}

// Schedule-id registry: register on a real context and on a context that is
// not pooled, then resolve both schedule ids again (node found / not found).
void RunScheduleRegistry(Parcel &parcel, const std::vector<uint64_t> &contextIds)
{
    IF_FALSE_LOGE_AND_RETURN(!contextIds.empty());
    ContextPool::Instance().RegisterSchedule(parcel.ReadUint64() % SCHEDULE_ID_MODULO + 1U, contextIds.front());
    ContextPool::Instance().RegisterSchedule(99999U, 99999U); // unknown context arm
    auto node = ContextPool::Instance().SelectScheduleNodeByScheduleId(1U);
    if (node == nullptr) {
        IAM_LOGI("no schedule node for schedule 1");
    }
    (void)ContextPool::Instance().SelectScheduleNodeByScheduleId(REGISTRY_MISS_ID); // registry miss arm
}

// ContextCallbackImpl: non-system caller strips the system-only keys, system
// caller passes them through; acquire-info walks the tip json arms; the dummy
// instance exercises IamDummyCallback; the notify listener reset cleans up.
void RunContextCallbackMatrix(Parcel &parcel)
{
    auto caller = MakeRealCallback(false, "fuzz.caller.a");
    IF_FALSE_LOGE_AND_RETURN(caller != nullptr);
    Attributes full;
    full.SetUint64Value(Attributes::ATTR_CREDENTIAL_ID, parcel.ReadUint64());
    full.SetInt32Value(Attributes::ATTR_USER_ID, MAIN_USER_ID);
    full.SetInt64Value(Attributes::ATTR_PIN_EXPIRED_INFO, parcel.ReadInt64());
    full.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, SCHEDULE_REMAIN_TIMES);
    full.SetInt32Value(Attributes::ATTR_FREEZING_TIME, 1);
    full.SetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION, LOCKOUT_DURATION_S);
    caller->OnResult(SUCCESS, full); // non-system: keys stripped out-bound
    auto system = MakeRealCallback(true, "fuzz.caller.a");
    IF_FALSE_LOGE_AND_RETURN(system != nullptr);
    system->OnResult(FAIL, full); // system caller: pass-through arm
    auto acquire = MakeRealCallback(true, "fuzz.caller.b");
    IF_FALSE_LOGE_AND_RETURN(acquire != nullptr);
    // single-auth-result tips: failure with lockout, success, auth-succ mark,
    // untracked tip and a payload that is not json at all
    const std::vector<std::string> TIPS = {"{\"authResult\":10001,\"lockoutDuration\":5}",
        "{\"authResult\":0}", "not json"};
    for (const std::string &tipJson : TIPS) {
        std::vector<uint8_t> extra(tipJson.begin(), tipJson.end());
        Attributes tip;
        tip.SetInt32Value(Attributes::ATTR_TIP_INFO, USER_AUTH_TIP_SINGLE_AUTH_RESULT);
        tip.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extra);
        acquire->OnAcquireInfo(COLLECTOR, 0, tip.Serialize());
        Attributes noExtra;
        noExtra.SetInt32Value(Attributes::ATTR_TIP_INFO, USER_AUTH_TIP_AUTH_SUCC);
        acquire->OnAcquireInfo(VERIFIER, 0, noExtra.Serialize()); // mark arm, no extra info
    }
    auto dummy = ContextCallback::NewDummyInstance(TRACE_AUTH_USER_BEHAVIOR);
    IF_FALSE_LOGE_AND_RETURN(dummy != nullptr);
    RedemptionSchedule schedule;
    schedule.hasStartTime = true;
    schedule.startTime = SCHEDULE_START_TIME_MS;
    dummy->SetTraceRedemptionSchedules({schedule});
    dummy->OnAcquireInfo(SCHEDULER, 0, {}); // IamDummyCallback::OnAcquireInfo via the dummy instance
    ContextCallbackNotifyListener::GetInstance().AddNotifier(
        [](const ContextCallbackNotifyListener::MetaData &) {});
    DrainPendingTasks();
}

// ContextAppStateObserver state arms: matching bundle background cancels the
// context, foreign bundle and non-background states fall through, and the
// uid-derived user mismatch leaves the context running.
void RunAppStateObserver(Parcel &parcel, uint64_t contextId)
{
    sptr<ContextAppStateObserver> observer(new (std::nothrow) ContextAppStateObserver(contextId, "fuzz.bundle"));
    IF_FALSE_LOGE_AND_RETURN(observer != nullptr);
    AppExecFwk::AppStateData background = {};
    background.bundleName = "fuzz.bundle";
    background.state = static_cast<int32_t>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND);
    background.uid = MAIN_USER_ID * CONVERT_UID_TO_USERID;
    observer->OnAppStateChanged(background);
    observer->OnForegroundApplicationChanged(background);
    AppExecFwk::AppStateData terminated = background;
    terminated.state = static_cast<int32_t>(AppExecFwk::ApplicationState::APP_STATE_TERMINATED);
    observer->OnAppStateChanged(terminated);
    AppExecFwk::AppStateData foreground = background;
    foreground.state = static_cast<int32_t>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND);
    observer->OnForegroundApplicationChanged(foreground);
    AppExecFwk::AppStateData foreign = background;
    foreign.bundleName = "other.bundle";
    foreign.uid = (MAIN_USER_ID + 1) * CONVERT_UID_TO_USERID;
    observer->OnAppStateChanged(foreign);
    observer->OnForegroundApplicationChanged(foreign);
    // manager path: subscribe with a traced callback, then unsubscribe
    auto callback = MakeRealCallback(parcel.ReadBool(), "fuzz.bundle");
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    ContextAppStateObserverManager::GetInstance().SubscribeAppState(contextId, callback);
    ContextAppStateObserverManager::GetInstance().SubscribeAppState(contextId, callback); // replace arm
    ContextAppStateObserverManager::GetInstance().UnSubscribeAppState(contextId);
    ContextAppStateObserverManager::GetInstance().UnSubscribeAppState(contextId); // unknown id arm
    ContextAppStateObserverManager::ResetInstance();
}

// ContextDeathRecipient and its manager: register on the stub object, fire
// the null-remote and real-remote arms, then the double-remove arms.
void RunContextDeathRecipient(Parcel &parcel, uint64_t contextId)
{
    sptr<DummyIamCallback> stub(new (std::nothrow) DummyIamCallback());
    auto callback = MakeRealCallback(parcel.ReadBool(), "fuzz.caller.a");
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    std::shared_ptr<ContextCallback> baseCallback = callback;
    ContextDeathRecipientManager manager;
    manager.AddDeathRecipient(baseCallback, contextId);
    sptr<IRemoteObject::DeathRecipient> recipient(new (std::nothrow) ContextDeathRecipient(contextId));
    IF_FALSE_LOGE_AND_RETURN(recipient != nullptr);
    wptr<IRemoteObject> nullRemote;
    recipient->OnRemoteDied(nullRemote);
    wptr<IRemoteObject> stubRemote = stub;
    recipient->OnRemoteDied(stubRemote); // cancels contextId in the pool
    manager.RemoveDeathRecipient(baseCallback);
    manager.RemoveDeathRecipient(baseCallback); // second remove: null deathRecipient arm
    DrainPendingTasks();
}

void FuzzContextPoolRealContexts(Parcel &parcel)
{
    IAM_LOGI("begin");
    SetIamEventDispatcher(CreateIamEventDispatcher());
    // two waiters pin the FIFO branches: Select-by-id over the waiting queue
    // and Delete of a context that is still waiting
    std::vector<uint64_t> waiterIds;
    for (uint32_t i = 0; i < 2U; ++i) {
        auto waiter = Common::MakeShared<FuzzArbitrationContext>(ContextPool::Instance().GetNewContextId(),
            ContextType::CONTEXT_SIMPLE_AUTH, true, MAIN_USER_ID, "fuzz.caller.a", PIN, true);
        IF_FALSE_LOGE_AND_RETURN(waiter != nullptr);
        waiterIds.push_back(waiter->GetContextId());
        (void)ContextPool::Instance().Schedule(waiter);
    }
    IF_FALSE_LOGE_AND_RETURN(waiterIds.size() == 2U);
    (void)ContextPool::Instance().Select(waiterIds[0]).lock();
    (void)ContextPool::Instance().Select(1U).lock(); // no such id anywhere
    std::vector<uint64_t> contextIds;
    ScheduleRealContexts(parcel, contextIds);
    DrainPendingTasks();
    const ContextType TYPES[] = {ContextType::CONTEXT_DELETE, ContextType::CONTEXT_ENROLL,
        ContextType::CONTEXT_IDENTIFY, ContextType::WIDGET_AUTH_CONTEXT, ContextType::CONTEXT_SIMPLE_AUTH};
    for (ContextType type : TYPES) {
        (void)ContextPool::Instance().Select(type);
    }
    (void)ContextPool::Instance().Delete(waiterIds[1]); // still waiting: removed from the queue
    (void)ContextPool::Instance().Delete(waiterIds[1]); // not-found arm
    ContextPool::Instance().NotifyPreemptStateChanged();
    RunScheduleRegistry(parcel, contextIds);
    RunContextCallbackMatrix(parcel);
    RunAppStateObserver(parcel, contextIds.empty() ? 1U : contextIds.front());
    RunContextDeathRecipient(parcel, contextIds.empty() ? 1U : contextIds.front());
    ContextPool::Instance().StartSubscribeOsAccountSaStatus();
    FireSystemAbilityAdd(SUBSYS_ACCOUNT_SYS_ABILITY_ID_BEGIN);
    FireSystemAbilityRemove(SUBSYS_ACCOUNT_SYS_ABILITY_ID_BEGIN); // CancelAll from the SA callback
    DrainPendingTasks();
    ContextPool::Instance().CancelAll();
    DrainPendingTasks();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FillTest);
IAM_FUZZ_REGISTER(FillArbitration);
IAM_FUZZ_REGISTER(FuzzContextPoolRealContexts);

} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
