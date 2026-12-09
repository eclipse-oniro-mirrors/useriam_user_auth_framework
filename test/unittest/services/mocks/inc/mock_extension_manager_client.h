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

#ifndef IAM_MOCK_EXTENSION_MANAGER_CLIENT_H
#define IAM_MOCK_EXTENSION_MANAGER_CLIENT_H

#include <cstdint>

#include "errors.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Test knobs over the link-time ExtensionManagerClient stand-in implemented
class MockExtensionManagerClient {
public:
    // Result the ConnectServiceExtensionAbility override returns.
    static void SetConnectResult(ErrCode result);
    // Result the DisconnectAbility override returns.
    static void SetDisconnectResult(ErrCode result);
    // ConnectServiceExtensionAbility calls since the last Reset().
    static uint32_t GetConnectCallCount();
    // DisconnectAbility calls since the last Reset().
    static uint32_t GetDisconnectCallCount();
    // Restore ERR_OK results and zero both call counters.
    static void Reset();
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_MOCK_EXTENSION_MANAGER_CLIENT_H
