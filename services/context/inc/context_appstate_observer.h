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

#ifndef IAM_CONTEXT_APPSTATE_OBSERVER_H
#define IAM_CONTEXT_APPSTATE_OBSERVER_H

#include <cstdint>
#include <map>
#include <mutex>
#include <string>

#include "application_state_observer_stub.h"
#include "app_mgr_interface.h"
#include "context_callback.h"
#include "iam_singleton.h"
#include "if_system_ability_manager.h"
#include "iservice_registry.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace OHOS::AppExecFwk;
class ContextAppStateObserverManager : public IamSingleton<ContextAppStateObserverManager> {
    DECLARE_IAM_SINGLETON(ContextAppStateObserverManager);
public:
    void SubscribeAppState(uint64_t contextId, const std::shared_ptr<ContextCallback> &callback);
    void UnSubscribeAppState(uint64_t contextId);
    bool IsScreenLocked();

private:
    sptr<IAppMgr> GetAppManagerInstance();
    std::map<uint64_t, sptr<ApplicationStateObserverStub>> appStateObservers_ {};
    std::recursive_mutex mutex_;

#ifdef ENABLE_TEST
    friend class ContextAppStateObserverTest;
#endif
};

class ContextAppStateObserver : public ApplicationStateObserverStub {
    public:
        ContextAppStateObserver(const uint64_t contextId, const std::string bundleName);
        ~ContextAppStateObserver() override = default;
        void OnAppStateChanged(const AppStateData &appStateData) override;
        void OnForegroundApplicationChanged(const AppStateData &appStateData) override;

    protected:
        void ProcAppStateChanged(int32_t userId);
        const uint64_t contextId_ = BAD_CONTEXT_ID;
        const std::string bundleName_;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_CONTEXT_APPSTATE_OBSERVER_H