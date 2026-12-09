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

// Fuzz-side replacement for client/src/ipc_client_utils.cpp: RunOnResidentSync
// runs the proxy call inline, so the fuzz binary starts no real thread.

#include "ipc_client_utils.h"

#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iservice_registry.h"

#define LOG_TAG "USER_AUTH_SDK"
#define LOG_FILE_ID LOG_FILE_IPC_CLIENT_UTILS

namespace OHOS {
namespace UserIam {
namespace UserAuth {
sptr<IRemoteObject> IpcClientUtils::GetRemoteObject(int32_t saId)
{
    sptr<IRemoteObject> obj(nullptr);
    auto sam = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (!sam) {
        IAM_LOGE("failed to get system ability manager");
        return obj;
    }

    obj = sam->CheckSystemAbility(saId);
    if (!obj) {
        IAM_LOGE("failed to get service");
        return obj;
    }
    return obj;
}

int32_t IpcClientUtils::RunOnResidentSync(std::function<int32_t()> func, uint32_t timeoutSec)
{
    static_cast<void>(timeoutSec);
    return func ? func() : GENERAL_ERROR;
}
} // namespace UserIam
} // namespace UserIam
} // namespace OHOS
