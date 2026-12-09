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

// Branch-driven case for services/remote_connect/default/src/soft_bus_server_socket.cpp:
// socket / connection map bookkeeping and the OnBytes path. Only meaningful in
// the default (non-dynamic-load) remote-connect build.

#define LOG_FILE_ID LOG_FILE_SOFT_BUS_SERVER_SOCKET

#include "soft_bus_server_socket.h"

#include <cstdint>
#include <string>
#include <vector>

#include "attributes.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "parcel.h"
#include "soft_bus_base_socket.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

void FuzzSoftBusServerSocketFirst(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t socketId = parcel.ReadInt32();
    auto serverSocket = Common::MakeShared<ServerSocket>(socketId);
    IF_FALSE_LOGE_AND_RETURN(serverSocket != nullptr);
    std::string connectionName = parcel.ReadString();
    ShutdownReason reason = SHUTDOWN_REASON_LOCAL;
    serverSocket->OnShutdown(socketId, reason);
    serverSocket->GetConnectionName();
    std::string networkId = parcel.ReadString();
    serverSocket->GetNetworkId();
    serverSocket->AddServerSocket(socketId, networkId);
    serverSocket->DeleteServerSocket(socketId);
    serverSocket->AddClientConnection(socketId, connectionName);
    serverSocket->DeleteClientConnection(socketId);
    serverSocket->GetNetworkIdBySocketId(socketId);
    serverSocket->GetClientConnectionName(socketId);
    serverSocket->GetSocketIdByClientConnectionName(connectionName);
    std::vector<uint8_t> attr;
    Common::FillFuzzUint8Vector(parcel, attr);
    auto attributes = Common::MakeShared<Attributes>(attr);
    IF_FALSE_LOGE_AND_RETURN(attributes != nullptr);
    MsgCallback callback = nullptr;
    serverSocket->SendMessage(connectionName, connectionName, connectionName, attributes, callback);
    std::string data = parcel.ReadString();
    serverSocket->OnBytes(socketId, data.data(), data.size());
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzSoftBusServerSocketFirst);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
