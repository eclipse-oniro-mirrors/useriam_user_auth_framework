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

#include "mock_extension_manager_client.h"

#include <atomic>
#include <cstdint>

#include "extension_manager_client.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Trivially destructible atomics: no static destruction order risk and safe
// from whichever thread WidgetContext runs the connect/disconnect on.
std::atomic<ErrCode> g_connectResult { ERR_OK };
std::atomic<ErrCode> g_disconnectResult { ERR_OK };
std::atomic<uint32_t> g_connectCallCount { 0 };
std::atomic<uint32_t> g_disconnectCallCount { 0 };
} // namespace

void MockExtensionManagerClient::SetConnectResult(ErrCode result)
{
    g_connectResult.store(result);
}

void MockExtensionManagerClient::SetDisconnectResult(ErrCode result)
{
    g_disconnectResult.store(result);
}

uint32_t MockExtensionManagerClient::GetConnectCallCount()
{
    return g_connectCallCount.load();
}

uint32_t MockExtensionManagerClient::GetDisconnectCallCount()
{
    return g_disconnectCallCount.load();
}

void MockExtensionManagerClient::Reset()
{
    g_connectResult.store(ERR_OK);
    g_disconnectResult.store(ERR_OK);
    g_connectCallCount.store(0);
    g_disconnectCallCount.store(0);
}
} // namespace UserAuth
} // namespace UserIam

namespace AAFwk {
// Link-time overrides for the ExtensionManagerClient entries WidgetContext
// hits; GetInstance stays local so the binary drops libextension_manager.
ExtensionManagerClient &ExtensionManagerClient::GetInstance()
{
    static ExtensionManagerClient instance;
    return instance;
}

ErrCode ExtensionManagerClient::ConnectServiceExtensionAbility(const Want &want,
    const sptr<IRemoteObject> &connect, const sptr<IRemoteObject> &callerToken, int32_t userId)
{
    static_cast<void>(want);
    static_cast<void>(connect);
    static_cast<void>(callerToken);
    static_cast<void>(userId);
    UserIam::UserAuth::g_connectCallCount.fetch_add(1);
    return UserIam::UserAuth::g_connectResult.load();
}

ErrCode ExtensionManagerClient::DisconnectAbility(const sptr<IRemoteObject> &connect)
{
    static_cast<void>(connect);
    UserIam::UserAuth::g_disconnectCallCount.fetch_add(1);
    return UserIam::UserAuth::g_disconnectResult.load();
}
} // namespace AAFwk
} // namespace OHOS
