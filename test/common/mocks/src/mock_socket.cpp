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

#include "mock_socket.h"

#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "fuzz_env.h"
#include "iam_logger.h"
#include "immortal_storage.h"
#include "securec.h"
#include "socket.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_SOFT_BUS_MANAGER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
constexpr uint32_t SMALL_REPLY_CHANCE_NUM = 3;
constexpr uint32_t SMALL_REPLY_CHANCE_DEN = 20;
namespace {
using Common::FuzzEnv;

constexpr size_t MAX_STORED_SOCKETS = 32;
constexpr size_t MOCK_PKG_NAME_LEN = 16;
const char *MOCK_PKG_NAME = "ohos.useriam";

struct StoredListener {
    int32_t socketId {0};
    ISocketListener listener {};
};

struct SocketRegistry {
    std::mutex mutex;
    std::vector<StoredListener> listeners;
    int32_t nextSocketId = 0;
};

// Heap-resident and never freed: a socket can still be closed while business
// statics are destroyed at process exit (see test/common/fakes/immortal_storage.h).
SocketRegistry &Registry()
{
    return Immortal<SocketRegistry>();
}

std::mutex &GetRegistryMutex()
{
    return Registry().mutex;
}

std::vector<StoredListener> &GetRegistry()
{
    return Registry().listeners;
}

int32_t NextSocketId()
{
    return ++Registry().nextSocketId;
}

// ~15% failure when the input has env bytes; always success when disarmed.
int32_t MaybeSocketFail()
{
    FuzzEnv &env = FuzzEnv::Current();
    if (env.HasBytes() && env.ConsumeChance(SMALL_REPLY_CHANCE_NUM, SMALL_REPLY_CHANCE_DEN)) {
        return -1;
    }
    return 0;
}

void StoreListener(int32_t socketId, const ISocketListener *listener)
{
    if (listener == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(GetRegistryMutex());
    auto &registry = GetRegistry();
    if (registry.size() >= MAX_STORED_SOCKETS) {
        registry.erase(registry.begin());
    }
    StoredListener stored;
    stored.socketId = socketId;
    stored.listener = *listener;
    registry.push_back(stored);
}

// Copy of the listener stored for socketId; any stored listener when
// socketId <= 0. found=false when nothing is registered.
ISocketListener FindStoredListener(int32_t socketId, bool &found)
{
    std::lock_guard<std::mutex> lock(GetRegistryMutex());
    auto &registry = GetRegistry();
    for (const auto &stored : registry) {
        if (socketId > 0 && stored.socketId == socketId) {
            found = true;
            return stored.listener;
        }
    }
    if (socketId <= 0 && !registry.empty()) {
        found = true;
        return registry.front().listener;
    }
    found = false;
    return ISocketListener {};
}
} // namespace

extern "C" int32_t Socket(SocketInfo info)
{
    (void)info;
    if (MaybeSocketFail() != 0) {
        return -1;
    }
    return NextSocketId();
}

extern "C" int32_t Listen(int32_t socket, const QosTV qos[], uint32_t qosCount,
    const ISocketListener *listener)
{
    (void)qos;
    (void)qosCount;
    if (MaybeSocketFail() != 0) {
        return -1;
    }
    StoreListener(socket, listener);
    return 0;
}

extern "C" int32_t Bind(int32_t socket, const QosTV qos[], uint32_t qosCount,
    const ISocketListener *listener)
{
    (void)qos;
    (void)qosCount;
    if (MaybeSocketFail() != 0) {
        return -1;
    }
    StoreListener(socket, listener);
    return 0;
}

extern "C" void Shutdown(int32_t socket)
{
    (void)socket;
}

extern "C" int32_t SendBytes(int32_t socket, const void *data, uint32_t len)
{
    (void)socket;
    (void)data;
    (void)len;
    return MaybeSocketFail();
}

extern "C" int32_t SendMessage(int32_t socket, const void *data, uint32_t len)
{
    (void)socket;
    (void)data;
    (void)len;
    return MaybeSocketFail();
}

void FireMockSocketBind(int32_t socketId, const std::string &peerNetworkId)
{
    bool found = false;
    ISocketListener listener = FindStoredListener(socketId, found);
    if (!found || listener.OnBind == nullptr) {
        return;
    }
    PeerSocketInfo info = {};
    char pkgName[MOCK_PKG_NAME_LEN] = {0};
    std::vector<char> networkId(peerNetworkId.begin(), peerNetworkId.end());
    networkId.push_back('\0');
    if (strcpy_s(pkgName, sizeof(pkgName), MOCK_PKG_NAME) != EOK) {
        return;
    }
    info.pkgName = pkgName;
    info.networkId = networkId.data();
    info.dataType = DATA_TYPE_BYTES;
    listener.OnBind(socketId, info);
}

void FireMockSocketBytes(int32_t socketId, const std::vector<uint8_t> &payload)
{
    bool found = false;
    ISocketListener listener = FindStoredListener(socketId, found);
    if (!found || listener.OnBytes == nullptr || payload.empty()) {
        return;
    }
    listener.OnBytes(socketId, payload.data(), static_cast<uint32_t>(payload.size()));
}

void FireMockSocketShutdown(int32_t socketId)
{
    bool found = false;
    ISocketListener listener = FindStoredListener(socketId, found);
    if (!found || listener.OnShutdown == nullptr) {
        return;
    }
    listener.OnShutdown(socketId, SHUTDOWN_REASON_PEER);
}

void FireMockSocketError(int32_t socketId, int32_t errCode)
{
    bool found = false;
    ISocketListener listener = FindStoredListener(socketId, found);
    if (!found || listener.OnError == nullptr) {
        return;
    }
    listener.OnError(socketId, errCode);
}

void ClearMockSockets()
{
    std::lock_guard<std::mutex> lock(GetRegistryMutex());
    GetRegistry().clear();
    Registry().nextSocketId = 0;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
