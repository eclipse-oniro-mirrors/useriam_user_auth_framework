/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#ifndef LOAD_MODE_HANDLER_DEFAULT_H
#define LOAD_MODE_HANDLER_DEFAULT_H

#include "load_mode_handler.h"

#include <mutex>
#include <optional>

#include "iam_singleton.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class LoadModeHandlerDefault : public LoadModeHandler,
    public IamSingleton<LoadModeHandlerDefault, LoadModeHandler> {
    DECLARE_IAM_SINGLETON(LoadModeHandlerDefault, LoadModeHandler);
public:
    using IamSingleton<LoadModeHandlerDefault, LoadModeHandler>::GetInstance;
#ifdef ENABLE_TEST
    using IamSingleton<LoadModeHandlerDefault, LoadModeHandler>::ResetInstance;
#endif
    void OnFwkReady() override;
    void OnExecutorRegistered(AuthType authType, ExecutorRole executorRole) override;
    void OnExecutorUnregistered(AuthType authType, ExecutorRole executorRole) override;
    void OnCredentialUpdated(AuthType authType) override;
    void OnPinAuthServiceReady() override;
    void OnPinAuthServiceStop() override;
    void OnEngineReady() override;
    void OnEngineUnavailable() override;
    void SubscribeCredentialUpdatedListener() override;
    void OnCommonEventSaStart() override;
    void StartCheckServiceReadyTimer() override;
    void CancelCheckServiceReadyTimer() override;
    void TriggerAllServiceStart() override;
    void StartSubscribe() override;

private:
    std::optional<bool> AnyUserHasCompanionDeviceCredential();
    void CheckStartCompanionDeviceSa();

    bool isSubscribed_ = false;
    std::recursive_mutex mutex_;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // LOAD_MODE_HANDLER_DEFAULT_H