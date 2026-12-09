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

#ifndef IAM_MOCK_SOCKET_H
#define IAM_MOCK_SOCKET_H

#include <cstdint>
#include <string>
#include <vector>

// Link-time replacement for the production dsoftbus socket layer.
namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Deliver OnBind(socketId, info) with info.pkgName = "ohos.useriam" and
// info.networkId = peerNetworkId. socketId <= 0 fires the first stored listener.
void FireMockSocketBind(int32_t socketId, const std::string &peerNetworkId);
// Deliver OnBytes(socketId, payload.data(), payload.size()).
void FireMockSocketBytes(int32_t socketId, const std::vector<uint8_t> &payload);
// Deliver OnShutdown(socketId, SHUTDOWN_REASON_PEER).
void FireMockSocketShutdown(int32_t socketId);
// Deliver OnError(socketId, errCode).
void FireMockSocketError(int32_t socketId, int32_t errCode);
// Drops every stored socket listener and restarts the socket id counter
// (per-dispatch teardown).
void ClearMockSockets();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_MOCK_SOCKET_H
