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

// Operation-sequence case for the core event / state managers:

#define LOG_FILE_ID LOG_FILE_EVENT_LISTENER_MANAGER

#include "event_listener_manager.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "attributes.h"
#include "common_event_support.h"
#include "credential_updated_manager.h"
#include "deletion.h"
#include "enrollment.h"
#include "engine_state_manager.h"
#include "fake_auth_proxy_object.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "fake_user_recognition_callback_stub.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_event_dispatcher.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "load_mode_handler.h"
#include "message_option.h"
#include "message_parcel.h"
#include "mock_common_event_manager.h"
#include "mock_iuser_auth_engine.h"
#include "mock_screenlock_manager.h"
#include "mock_system_ability_listener.h"
#include "os_accounts_manager.h"
#include "parcel.h"
#include "screenlock_status_listener.h"
#include "service_init_manager.h"
#include "strong_auth_status_manager.h"
#include "system_ability_definition.h"
#include "user_recognition_state_manager.h"

#include "screenlock_manager.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t CHECK_READY_TIMER_MS = 10000;

class FuzzEventListener : public IEventListenerCallback {
public:
    ~FuzzEventListener() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }

    int32_t OnNotifyAuthSuccessEvent(int32_t userId, int32_t authType,
        const IpcAuthSuccessEventInfo &info) override
    {
        (void)userId;
        (void)authType;
        (void)info;
        return SUCCESS;
    }

    int32_t OnNotifyCredChangeEvent(int32_t userId, int32_t authType, int32_t eventType,
        const IpcCredChangeEventInfo &changeInfo) override
    {
        (void)userId;
        (void)authType;
        (void)eventType;
        (void)changeInfo;
        return SUCCESS;
    }
};

const int32_t FUZZ_AUTH_TYPES[] = {PIN, FACE, FINGERPRINT};

// An in-process remote object (IsProxyObject false): registering a listener
class FuzzLocalRemoteObject : public IRemoteObject {
public:
    FuzzLocalRemoteObject() : IRemoteObject(u"fuzz.userauth.local") {}
    ~FuzzLocalRemoteObject() override = default;

    int32_t GetObjectRefCount() override
    {
        return 1;
    }

    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        static_cast<void>(code);
        static_cast<void>(data);
        static_cast<void>(reply);
        static_cast<void>(option);
        return 0;
    }

    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        static_cast<void>(recipient);
        return true;
    }

    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        static_cast<void>(recipient);
        return true;
    }

    int Dump(int fd, const std::vector<std::u16string> &args) override
    {
        static_cast<void>(fd);
        static_cast<void>(args);
        return 0;
    }
};

// Listener over the fake proxy object: registration takes the
// proxy's AsObject token for the manager's registration bookkeeping.
class FuzzProxyEventListener : public IEventListenerCallback {
public:
    ~FuzzProxyEventListener() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        return proxy_;
    }

    int32_t OnNotifyAuthSuccessEvent(int32_t userId, int32_t authType,
        const IpcAuthSuccessEventInfo &info) override
    {
        (void)userId;
        (void)authType;
        (void)info;
        return SUCCESS;
    }

    int32_t OnNotifyCredChangeEvent(int32_t userId, int32_t authType, int32_t eventType,
        const IpcCredChangeEventInfo &changeInfo) override
    {
        (void)userId;
        (void)authType;
        (void)eventType;
        (void)changeInfo;
        return SUCCESS;
    }

private:
    sptr<IRemoteObject> proxy_ {sptr<IRemoteObject>(new (std::nothrow) FakeAuthProxyObject())};
};

// A local-object listener: its registration runs the no-death-recipient arm.
class FuzzLocalEventListener : public IEventListenerCallback {
public:
    ~FuzzLocalEventListener() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        return local_;
    }

    int32_t OnNotifyAuthSuccessEvent(int32_t userId, int32_t authType,
        const IpcAuthSuccessEventInfo &info) override
    {
        (void)userId;
        (void)authType;
        (void)info;
        return SUCCESS;
    }

    int32_t OnNotifyCredChangeEvent(int32_t userId, int32_t authType, int32_t eventType,
        const IpcCredChangeEventInfo &changeInfo) override
    {
        (void)userId;
        (void)authType;
        (void)eventType;
        (void)changeInfo;
        return SUCCESS;
    }

private:
    sptr<IRemoteObject> local_ {sptr<IRemoteObject>(new (std::nothrow) FuzzLocalRemoteObject())};
};

void RunAuthEventListener(Parcel &parcel)
{
    AuthEventListenerManager &manager = AuthEventListenerManager::GetInstance();
    sptr<IEventListenerCallback> listener(new (std::nothrow) FuzzEventListener());
    IF_FALSE_LOGE_AND_RETURN(listener != nullptr);
    (void)manager.RegistEventListener(listener);
    AuthSuccessEventInfo eventInfo = {};
    eventInfo.callerName = "com.test.sample";
    eventInfo.callerType = parcel.ReadUint32() % 3U;
    eventInfo.isWidgetAuth = parcel.ReadBool();
    manager.OnNotifyAuthSuccessEvent(MAIN_USER_ID,
        static_cast<AuthType>(FUZZ_AUTH_TYPES[parcel.ReadUint32() % 3U]), eventInfo);
    (void)manager.UnRegistEventListener(listener);
    DrainPendingTasks();
}

void RunCredEventListener(Parcel &parcel)
{
    CredChangeEventListenerManager &manager = CredChangeEventListenerManager::GetInstance();
    sptr<IEventListenerCallback> listener(new (std::nothrow) FuzzEventListener());
    IF_FALSE_LOGE_AND_RETURN(listener != nullptr);
    (void)manager.RegistEventListener(listener);
    CredChangeEventInfo changeInfo = {};
    changeInfo.callerName = "com.test.sample";
    changeInfo.callerType = parcel.ReadUint32() % 3U;
    changeInfo.credentialId = parcel.ReadUint64();
    changeInfo.lastCredentialId = parcel.ReadUint64();
    changeInfo.isSilentCredChange = parcel.ReadBool();
    const int32_t events[] = {ADD_CRED, UPDATE_CRED, DEL_CRED, DEL_USER, ENFORCE_DEL_USER, INVALID_EVENT_TYPE};
    manager.OnNotifyCredChangeEvent(MAIN_USER_ID,
        static_cast<AuthType>(FUZZ_AUTH_TYPES[parcel.ReadUint32() % 3U]),
        static_cast<CredChangeEventType>(events[parcel.ReadUint32() % 6U]), changeInfo);
    (void)manager.UnRegistEventListener(listener);
    DrainPendingTasks();
}

// Death-recipient plumbing of both listener managers: null listeners, proxy
void RunEventListenerDeath(Parcel &parcel)
{
    AuthEventListenerManager &authManager = AuthEventListenerManager::GetInstance();
    CredChangeEventListenerManager &credManager = CredChangeEventListenerManager::GetInstance();
    sptr<IEventListenerCallback> nullListener(nullptr);
    (void)authManager.RegistEventListener(nullListener);
    (void)credManager.RegistEventListener(nullListener);
    sptr<IEventListenerCallback> proxyListener(new (std::nothrow) FuzzProxyEventListener());
    sptr<IEventListenerCallback> localListener(new (std::nothrow) FuzzLocalEventListener());
    IF_FALSE_LOGE_AND_RETURN(proxyListener != nullptr && localListener != nullptr);
    (void)authManager.RegistEventListener(proxyListener);
    (void)authManager.RegistEventListener(proxyListener); // duplicate: already registed arm
    (void)credManager.RegistEventListener(proxyListener);
    (void)credManager.RegistEventListener(localListener);
    (void)authManager.UnRegistEventListener(localListener); // never registed arm
    AuthSuccessEventInfo eventInfo = {"com.test.death", 1, parcel.ReadBool()};
    authManager.OnNotifyAuthSuccessEvent(MAIN_USER_ID, AuthType::PIN, eventInfo);
    CredChangeEventInfo changeInfo = {"com.test.death", 1, parcel.ReadUint64(), 0, false};
    credManager.OnNotifyCredChangeEvent(MAIN_USER_ID, AuthType::FACE, DEL_CRED, changeInfo);
    wptr<IRemoteObject> proxyRemote = proxyListener->AsObject();
    for (const auto &entry : authManager.GetListenerDeathRecipientMap()) {
        if (entry.second != nullptr) {
            entry.second->OnRemoteDied(proxyRemote); // OnRemoteDied -> unregister proxy listeners
        }
    }
    sptr<IRemoteObject::DeathRecipient> recipient(
        new (std::nothrow) AuthEventListenerManager::EventListenerDeathRecipient(&authManager));
    IF_FALSE_LOGE_AND_RETURN(recipient != nullptr);
    wptr<IRemoteObject> nullRemote;
    recipient->OnRemoteDied(nullRemote); // null-remote early-return arm
    (void)authManager.UnRegistEventListener(proxyListener);
    (void)credManager.UnRegistEventListener(proxyListener);
    (void)credManager.UnRegistEventListener(localListener);
    AuthEventListenerManager::ResetInstance();
    CredChangeEventListenerManager::ResetInstance();
    DrainPendingTasks();
}

// screenlock_status_listener.cpp: RegisterCommonEventListener only subscribes
// the COMMON_EVENT_SERVICE SA listener; the subscriber, the sync and the
// OnReceiveEvent arms all live behind the SA add/remove callbacks.
void RunScreenlockListener(Parcel &parcel)
{
    static_cast<void>(parcel);
    (void)ScreenlockStatusListenerManager::GetInstance().RegisterCommonEventListener();
    (void)ScreenlockStatusListenerManager::GetInstance().RegisterCommonEventListener(); // idempotent arm
    ScreenLock::ScreenLockManager::SetScreenLocked(true);
    FireSystemAbilityAdd(COMMON_EVENT_SERVICE_ID); // RegisterScreenLockedCallback + sync (locked)
    ScreenlockStatusListenerManager::ResetInstance();
    (void)ScreenlockStatusListenerManager::GetInstance().RegisterCommonEventListener();
    ScreenLock::ScreenLockManager::SetScreenLocked(false);
    FireSystemAbilityAdd(COMMON_EVENT_SERVICE_ID); // sync (unlocked) arm
    const int32_t users[] = {MAIN_USER_ID, INVALID_USER_ID};
    for (int32_t userId : users) {
        FireCommonEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_LOCKED, userId);
        FireCommonEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_UNLOCKED, userId);
    }
    FireSystemAbilityRemove(COMMON_EVENT_SERVICE_ID); // UnRegisterScreenLockedCallback
    ScreenlockStatusListenerManager::ResetInstance();
    DrainPendingTasks();
}

// iam_event_dispatcher.cpp: subscribe two events with several callbacks,
// post with and without subscribers and with a null payload, let one callback
// unsubscribe itself mid-dispatch, and drop a Subscription handle.
void RunDispatcherSequence(Parcel &parcel)
{
    SetIamEventDispatcher(CreateIamEventDispatcher());
    IamEventDispatcher &dispatcher = GetIamEventDispatcher();
    std::shared_ptr<Attributes> data = std::make_shared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(data != nullptr);
    dispatcher.Post(EVENT_AUTH_RESULT, data); // no subscriber yet
    std::shared_ptr<Subscription> selfSub;
    std::unique_ptr<Subscription> stable = dispatcher.Subscribe(EVENT_AUTH_INITIATED, [](
        const IamEventData &eventData) {
        static_cast<void>(eventData);
    });
    std::unique_ptr<Subscription> keepAlive = dispatcher.Subscribe(EVENT_AUTH_INITIATED, [](
        const IamEventData &eventData) {
        static_cast<void>(eventData);
    });
    selfSub = std::shared_ptr<Subscription>(dispatcher.Subscribe(EVENT_AUTH_INITIATED,
        [&selfSub](const IamEventData &eventData) {
            selfSub.reset(); // unsubscribe itself during dispatch
            static_cast<void>(eventData);
        }).release());
    std::unique_ptr<Subscription> resultSub = dispatcher.Subscribe(EVENT_AUTH_RESULT, [](
        const IamEventData &eventData) {
        static_cast<void>(eventData);
    });
    IF_FALSE_LOGE_AND_RETURN(stable != nullptr && keepAlive != nullptr && resultSub != nullptr);
    std::unique_ptr<Subscription> nullSub = dispatcher.Subscribe(EVENT_AUTH_RESULT, nullptr);
    if (nullSub == nullptr) { // null callback rejected
        IAM_LOGI("null subscribe rejected as expected");
    }
    dispatcher.Post(EVENT_AUTH_INITIATED, nullptr); // null payload to two subscribers
    IamEventData eventData(new (std::nothrow) Attributes());
    IF_FALSE_LOGE_AND_RETURN(eventData != nullptr);
    eventData->SetInt32Value(Attributes::ATTR_USER_ID, MAIN_USER_ID);
    dispatcher.Post(EVENT_AUTH_RESULT, eventData);
    keepAlive.reset(); // auto-unsubscribe via the dropped handle
    dispatcher.Post(EVENT_AUTH_INITIATED, eventData);
    DrainPendingTasks();
    stable.reset();
    resultSub.reset();
    DrainPendingTasks();
}

// service_init_manager.cpp: the real start/stop ordering, not the flag
void RunServiceInitLifecycle()
{
    ServiceInitManager &manager = ServiceInitManager::GetInstance();
    manager.OnCoAuthServiceStart();
    manager.OnUserAuthServiceStart();
    manager.OnIdmServiceStart();
    DrainPendingTasks();
    FireSystemAbilityAdd(ACCESS_TOKEN_MANAGER_SERVICE_ID); // registered listener's ready lambda
    manager.OnAccessTokenReady();
    DrainPendingTasks();
    manager.OnEngineReady(); // engine Init + MessageCallbackService::OnEngineConnect
    DrainPendingTasks();
    manager.OnEngineUnavailable(); // engineReady clear + resource cleanup arm
    DrainPendingTasks();
    FireSystemAbilityAdd(ACCESS_TOKEN_MANAGER_SERVICE_ID); // late event arm
    manager.OnCoAuthServiceStop();
    manager.OnUserAuthServiceStop();
    manager.OnIdmServiceStop();
    DrainPendingTasks();
    ServiceInitManager::ResetInstance();
    DrainPendingTasks();
}

// recognition state: register a fake stub listener, push events through the
// manager, read the cache back, unregister.
void RunRecognitionState(Parcel &parcel)
{
    auto &manager = GetUserRecognitionStateManager();
    sptr<IUserRecognitionCallback> listener(new (std::nothrow) FakeUserRecognitionCallbackStub());
    IF_FALSE_LOGE_AND_RETURN(listener != nullptr);
    (void)manager.RegisterListener(listener);
    IpcUserRecognitionResult result = {};
    result.status = parcel.ReadUint32() % 3U; // UNCERTAIN / MISMATCH / MATCH
    result.userId = MAIN_USER_ID;
    result.userInfo = "fuzz";
    result.hasAuthTrustLevel = parcel.ReadBool();
    result.authTrustLevel = ATL1;
    manager.SetUserRecognitionResult(result, "fuzz");
    manager.OnUserRecognitionEvent(result);
    (void)manager.GetCachedUserRecognitionResult();
    auto data = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(data != nullptr);
    data->SetInt32Value(Attributes::ATTR_USER_ID, MAIN_USER_ID);
    GetIamEventDispatcher().Post(parcel.ReadBool() ? EVENT_AUTH_INITIATED : EVENT_AUTH_RESULT, data);
    DrainPendingTasks();
    (void)manager.UnregisterListener(listener);
    DrainPendingTasks();
}

void RunEngineState(Parcel &parcel)
{
    EngineStateManager &manager = EngineStateManager::GetInstance();
    manager.RegisterEngineReadyCallback([]() {});
    manager.RegisterEngineUnavailableCallback([]() {});
    manager.StartSubscribe();
    if (parcel.ReadBool()) {
        FireSystemAbilityAdd(0);
    }
    manager.OnEngineReady();
    MockIUserAuthEngine::Instance().FireStatusCallback(parcel.ReadBool());
    if (parcel.ReadBool()) {
        FireSystemAbilityRemove(0);
    }
    manager.OnEngineUnavailable();
    DrainPendingTasks();
}

void RunStrongAuthState(Parcel &parcel)
{
    StrongAuthStatusManager &manager = StrongAuthStatusManager::Instance();
    manager.RegisterStrongAuthListener();
    manager.StartSubscribe();
    (void)manager.IsScreenLockStrongAuth(MAIN_USER_ID);
    manager.SyncStrongAuthStatusForAllAccounts();
    FireStrongAuthChanged(MAIN_USER_ID, parcel.ReadUint32() % 4U);
    if (parcel.ReadBool()) {
        FireCommonEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_LOCKED, MAIN_USER_ID);
    }
    if (parcel.ReadBool()) {
        ScreenlockStatusListenerManager::GetInstance().RegisterCommonEventListener();
        FireCommonEvent("usual.event.SCREEN_ON", MAIN_USER_ID);
    }
    manager.UnRegisterStrongAuthListener();
    DrainPendingTasks();
}

void RunAccountsAndCredEvents(Parcel &parcel)
{
    OsAccountsManager::Instance().StartSubscribe();
    if (parcel.ReadBool()) {
        FireSystemAbilityAdd(0);
        OsAccountsManager::Instance().OnOsAccountSaAdd();
    }
    CredentialUpdatedManager &manager = CredentialUpdatedManager::GetInstance();
    Deletion::DeleteParam deleteParam = {};
    deleteParam.userId = MAIN_USER_ID;
    deleteParam.credentialId = parcel.ReadUint64();
    deleteParam.tokenId = parcel.ReadUint32();
    manager.ProcessCredentialDeleted(deleteParam, parcel.ReadUint64(),
        static_cast<AuthType>(FUZZ_AUTH_TYPES[parcel.ReadUint32() % 3U]));
    Enrollment::EnrollmentPara enrollParam = {};
    enrollParam.userId = MAIN_USER_ID;
    enrollParam.authType = static_cast<AuthType>(FUZZ_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    EngEnrollResultInfo resultInfo = {};
    resultInfo.credentialId = parcel.ReadUint64();
    manager.ProcessCredentialEnrolled(enrollParam, resultInfo, parcel.ReadBool(), parcel.ReadUint64());
    manager.ProcessUserDeleted(MAIN_USER_ID);
    if (parcel.ReadBool()) {
        FireSystemAbilityRemove(0);
        OsAccountsManager::Instance().OnOsAccountSaRemove();
    }
    DrainPendingTasks();
}

void RunLoadModeHandler(Parcel &parcel)
{
    LoadModeHandler &handler = LoadModeHandler::GetInstance();
    const int32_t types[] = {FUZZ_AUTH_TYPES[parcel.ReadUint32() % 3U], COMPANION_DEVICE, CUSTOM_AUTH};
    const int32_t roles[] = {ALL_IN_ONE, COLLECTOR, VERIFIER};
    handler.StartSubscribe();
    handler.OnFwkReady(); // samgr answers: companion device SA already started arm
    handler.OnFwkReady(); // repeat arm: param already set + companion SA query again
    handler.OnCommonEventSaStart();
    handler.SubscribeCredentialUpdatedListener();
    for (int32_t authType : types) {
        handler.OnCredentialUpdated(static_cast<AuthType>(authType));
        for (int32_t role : roles) {
            handler.OnExecutorRegistered(static_cast<AuthType>(authType),
                static_cast<ExecutorRole>(role));
            handler.OnExecutorUnregistered(static_cast<AuthType>(authType),
                static_cast<ExecutorRole>(role));
        }
    }
    handler.OnPinAuthServiceReady();
    handler.OnPinAuthServiceStop();
    handler.OnEngineReady();
    handler.OnEngineUnavailable();
    handler.StartCheckServiceReadyTimer();
    handler.CancelCheckServiceReadyTimer();
    handler.TriggerAllServiceStart();
    // fire the check-service-ready timer the handler armed above
    AdvanceFakeClockMs(CHECK_READY_TIMER_MS);
    (void)DrainExpiredTimers();
    DrainPendingTasks();
}

void FuzzCoreEventStateSequence(Parcel &parcel)
{
    IAM_LOGI("start");
    // dispatch codes of the manager-group switch below
    constexpr uint32_t coreStateOpRecognition = 2;
    constexpr uint32_t coreStateOpEngine = 3;
    constexpr uint32_t coreStateOpStrongAuth = 4;
    constexpr uint32_t coreStateOpAccounts = 5;
    uint32_t steps = 3 + parcel.ReadUint32() % 5U; // 3..7 manager groups per dispatch
    for (uint32_t step = 0; step < steps; ++step) {
        switch (parcel.ReadUint32() % 7U) {
            case 0:
                RunAuthEventListener(parcel);
                break;
            case 1:
                RunCredEventListener(parcel);
                break;
            case coreStateOpRecognition:
                RunRecognitionState(parcel);
                break;
            case coreStateOpEngine:
                RunEngineState(parcel);
                break;
            case coreStateOpStrongAuth:
                RunStrongAuthState(parcel);
                break;
            case coreStateOpAccounts:
                RunAccountsAndCredEvents(parcel);
                break;
            default:
                RunLoadModeHandler(parcel);
                break;
        }
    }
    ClearMockScreenLock();
    ClearMockCommonEvents();
    ClearSystemAbilityListeners();
    DrainPendingTasks();
    IAM_LOGI("end");
}

void FuzzCoreEventExtraGroups(Parcel &parcel)
{
    IAM_LOGI("start");
    uint32_t steps = 1 + parcel.ReadUint32() % 4U; // 1..4 extra groups per dispatch
    for (uint32_t step = 0; step < steps; ++step) {
        switch (parcel.ReadUint32() % 3U) {
            case 0:
                RunEventListenerDeath(parcel);
                break;
            case 1:
                RunScreenlockListener(parcel);
                break;
            default:
                RunDispatcherSequence(parcel);
                break;
        }
    }
    ClearMockCommonEvents();
    ClearSystemAbilityListeners();
    DrainPendingTasks();
    IAM_LOGI("end");
}

void FuzzServiceInitLifecycle(Parcel &parcel)
{
    IAM_LOGI("start");
    RunServiceInitLifecycle();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzCoreEventStateSequence);
IAM_FUZZ_REGISTER(FuzzCoreEventExtraGroups);
IAM_FUZZ_REGISTER(FuzzServiceInitLifecycle);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
