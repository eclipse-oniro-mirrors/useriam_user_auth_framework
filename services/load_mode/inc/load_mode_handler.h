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

#ifndef LOAD_MODE_HANDLER_H
#define LOAD_MODE_HANDLER_H

#include "iam_common_defines.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class LoadModeHandler {
public:
    static LoadModeHandler &GetInstance();
#ifdef ENABLE_TEST
    static void ResetInstance();
#endif

    virtual void OnFwkReady() = 0;
    virtual void OnExecutorRegistered(AuthType authType, ExecutorRole executorRole) = 0;
    virtual void OnExecutorUnregistered(AuthType authType, ExecutorRole executorRole) = 0;
    virtual void OnCredentialUpdated(AuthType authType) = 0;
    virtual void OnPinAuthServiceReady() = 0;
    virtual void OnPinAuthServiceStop() = 0;
    virtual void OnEngineReady() = 0;
    virtual void OnEngineUnavailable() = 0;
    virtual void SubscribeCredentialUpdatedListener() = 0;
    virtual void OnCommonEventSaStart() = 0;
    virtual void StartCheckServiceReadyTimer() = 0;
    virtual void CancelCheckServiceReadyTimer() = 0;
    virtual void TriggerAllServiceStart() = 0;
    virtual void StartSubscribe() = 0;

protected:
    LoadModeHandler() = default;
    virtual ~LoadModeHandler() = default;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // LOAD_MODE_HANDLER_H