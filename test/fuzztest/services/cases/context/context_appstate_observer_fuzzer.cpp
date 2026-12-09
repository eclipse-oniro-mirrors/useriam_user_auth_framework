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

// Branch-driven cases for services/context/src/context_appstate_observer.cpp.

#define LOG_FILE_ID LOG_FILE_CONTEXT_APPSTATE_OBSERVER

#include "context_appstate_observer.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "context.h"
#include "context_admission_policy.h"
#include "context_callback.h"
#include "context_pool.h"
#include "dummy_iam_callback_interface.h"
#include "fake_auth_proxy_object.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "iiam_callback.h"
#include "mock_system_ability_manager_client.h"
#include "new"
#include "parcel.h"
#include "system_ability_definition.h"
#include "screenlock_manager.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// Plain controllable context: the only fields the observer path reads are the
// context id and the user id.
class FuzzPoolContext : public Context {
public:
    FuzzPoolContext(uint64_t contextId, int32_t userId) : contextId_(contextId), userId_(userId) {}
    ~FuzzPoolContext() override = default;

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
        return CONTEXT_SIMPLE_AUTH;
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
    void SetLatestError(int32_t error) override
    {
        static_cast<void>(error);
    }
    int32_t GetUserId() const override
    {
        return userId_;
    }
    std::string GetCallerName() const override
    {
        return "com.test.appstate";
    }
    int32_t GetAuthType() const override
    {
        return static_cast<int32_t>(AuthType::PIN);
    }
    std::vector<int32_t> GetAuthTypeList() const override
    {
        return {static_cast<int32_t>(AuthType::PIN)};
    }
    void SetRemoteAuthParam(const WidgetParamInner &widgetParam, const sptr<IModalCallback> &modalCallback) override
    {
        static_cast<void>(widgetParam);
        static_cast<void>(modalCallback);
    }
    bool Stop() override
    {
        ContextPool::Instance().Delete(contextId_);
        return true;
    }

private:
    uint64_t contextId_;
    int32_t userId_;
};

// Manager arms: null callback, empty caller name, named caller (dead-ends at
// the null app manager), unknown unsubscribe id, both screenlock answers.
void FuzzAppStateManager(Parcel &parcel)
{
    IAM_LOGI("start");
    ContextAppStateObserverManager &manager = ContextAppStateObserverManager::GetInstance();
    manager.SubscribeAppState(parcel.ReadUint64(), nullptr); // null callback arm
    sptr<IIamCallback> nullObjCallback(new (std::nothrow) DummyIamCallbackInterface());
    IF_FALSE_LOGE_AND_RETURN(nullObjCallback != nullptr);
    std::shared_ptr<ContextCallback> emptyCaller(
        ContextCallback::NewInstance(nullObjCallback, static_cast<OperationType>(1)));
    IF_FALSE_LOGE_AND_RETURN(emptyCaller != nullptr);
    manager.SubscribeAppState(parcel.ReadUint64(), emptyCaller); // empty bundle name arm
    emptyCaller->SetTraceCallerName("com.test.appstate");
    manager.SubscribeAppState(parcel.ReadUint64(), emptyCaller); // named caller, app manager null arm
    manager.UnSubscribeAppState(parcel.ReadUint64()); // unknown id arm
    ScreenLock::ScreenLockManager::SetScreenLocked(true);
    (void)manager.IsScreenLocked(); // locked arm
    ScreenLock::ScreenLockManager::SetScreenLocked(false);
    (void)manager.IsScreenLocked(); // unlocked arm
    IAM_LOGI("end");
}

// Observer filter arms: both callbacks sweep bundle-name mismatch, foreground
// state, background with user mismatch and background with the matching user
// (cancel arm) against a pooled context.
void FuzzAppStateObserver(Parcel &parcel)
{
    IAM_LOGI("start");
    const std::string bundleName = "com.test.appstate";
    // the observer only matches contexts registered under its own id, so
    // create the pooled context first and build the observer on its id
    auto contextId = ContextPool::Instance().GetNewContextId();
    std::shared_ptr<FuzzPoolContext> context(std::make_shared<FuzzPoolContext>(contextId, MAIN_USER_ID));
    IF_FALSE_LOGE_AND_RETURN(context != nullptr);
    ContextPool::Instance().Schedule(context);
    ContextAppStateObserver observer(contextId, bundleName);
    AppExecFwk::AppStateData data = {};
    data.bundleName = "com.test.other";
    data.state = static_cast<int32_t>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND);
    observer.OnAppStateChanged(data); // bundle name mismatch arm
    observer.OnForegroundApplicationChanged(data);
    data.bundleName = bundleName;
    data.state = static_cast<int32_t>(AppExecFwk::ApplicationState::APP_STATE_FOREGROUND);
    observer.OnAppStateChanged(data); // state mismatch arm
    observer.OnForegroundApplicationChanged(data);
    data.state = static_cast<int32_t>(AppExecFwk::ApplicationState::APP_STATE_BACKGROUND);
    observer.OnAppStateChanged(data); // background, user mismatch arm
    data.uid = (MAIN_USER_ID + 1) * CONVERT_UID_TO_USERID;
    observer.OnForegroundApplicationChanged(data); // background, user mismatch arm
    data.uid = MAIN_USER_ID * CONVERT_UID_TO_USERID;
    observer.OnForegroundApplicationChanged(data); // matching user: cancel arm
    ContextPool::Instance().Delete(context->GetContextId());
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
// The app-manager chain with the samgr stand-in armed: with only an unrelated
void FuzzAppStateObserverArmed(Parcel &parcel)
{
    IAM_LOGI("start");
    sptr<IRemoteObject> fakeSaObj(new (std::nothrow) FakeAuthProxyObject());
    IF_FALSE_LOGE_AND_RETURN(fakeSaObj != nullptr);
    ContextAppStateObserverManager &manager = ContextAppStateObserverManager::GetInstance();
    sptr<IIamCallback> nullObjCallback(new (std::nothrow) DummyIamCallbackInterface());
    IF_FALSE_LOGE_AND_RETURN(nullObjCallback != nullptr);
    std::shared_ptr<ContextCallback> caller(ContextCallback::NewInstance(nullObjCallback,
        static_cast<OperationType>(1)));
    IF_FALSE_LOGE_AND_RETURN(caller != nullptr);
    caller->SetTraceCallerName("com.test.armed");
    ArmMockSystemAbility(SOFTBUS_SERVER_SA_ID, fakeSaObj);
    manager.SubscribeAppState(0xA1, caller); // app-mgr lookup null arm
    ArmMockSystemAbility(APP_MGR_SERVICE_ID, fakeSaObj);
    manager.SubscribeAppState(0xA2, caller); // register success: observer stored
    manager.SubscribeAppState(0xA2, caller); // replace arm: internal unsubscribe + re-store
    manager.UnSubscribeAppState(0xA2); // stored observer: unregister success arm
    ArmNextSendRequestErrCode();
    manager.SubscribeAppState(0xA3, caller); // register result != SUCCESS arm
    manager.SubscribeAppState(0xA4, caller); // stored again
    ArmNextSendRequestErrCode();
    manager.UnSubscribeAppState(0xA4); // unregister result != SUCCESS arm
    manager.UnSubscribeAppState(0xA4); // unknown id arm
    ClearMockSystemAbility();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzAppStateManager);
IAM_FUZZ_REGISTER(FuzzAppStateObserver);
IAM_FUZZ_REGISTER(FuzzAppStateObserverArmed);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
