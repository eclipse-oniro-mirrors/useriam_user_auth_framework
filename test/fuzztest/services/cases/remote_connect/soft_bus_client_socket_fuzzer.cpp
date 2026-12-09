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

// Branch-driven cases for services/remote_connect/default/src/soft_bus_client_socket.cpp:

#define LOG_FILE_ID LOG_FILE_SOFT_BUS_CLIENT_SOCKET

#include "soft_bus_client_socket.h"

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
#include "soft_bus_message.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

void FuzzSoftBusClientSocketFirst(Parcel &parcel)
{
    IAM_LOGI("start");
    std::string connectionName = parcel.ReadString();
    int32_t socketId = parcel.ReadInt32();
    auto clientSocket = Common::MakeShared<ClientSocket>(socketId);
    IF_FALSE_LOGE_AND_RETURN(clientSocket != nullptr);
    clientSocket->GetSocketId();
    std::string srcEndPoint = parcel.ReadString();
    std::string destEndPoint = parcel.ReadString();
    std::vector<uint8_t> attr;
    Common::FillFuzzUint8Vector(parcel, attr);
    auto attributes = Common::MakeShared<Attributes>(attr);
    IF_FALSE_LOGE_AND_RETURN(attributes != nullptr);
    MsgCallback callback = [](const std::shared_ptr<Attributes> &) { IAM_LOGI("message sent"); };
    clientSocket->SendMessage(connectionName, srcEndPoint, destEndPoint, attributes, callback);
    uint32_t messageSeq = parcel.ReadUint32();
    clientSocket->SendResponse(socketId, connectionName, srcEndPoint, destEndPoint, attributes, messageSeq);
    std::string networkId = parcel.ReadString();
    clientSocket->GetConnectionName();
    clientSocket->GetMsgCallback(messageSeq);
    uint32_t timerId = parcel.ReadUint32();
    clientSocket->InsertMsgCallback(messageSeq, connectionName, callback, timerId);
    clientSocket->RemoveMsgCallback(messageSeq);
    clientSocket->GetReplyTimer(messageSeq);
    clientSocket->StartReplyTimer(messageSeq);
    clientSocket->StopReplyTimer(messageSeq);
    clientSocket->ReplyTimerTimeOut(messageSeq);
    clientSocket->GetMessageSeq();
    clientSocket->SetDeviceNetworkId(networkId, attributes);
    clientSocket->PrintTransferDuration(messageSeq);
    clientSocket->SetConnectionName(connectionName);
    IAM_LOGI("end");
}

void FuzzSoftBusClientSocketSecond(Parcel &parcel)
{
    int32_t socketId = parcel.ReadInt32();
    auto clientSocket = Common::MakeShared<ClientSocket>(socketId);
    IF_FALSE_LOGE_AND_RETURN(clientSocket != nullptr);
    PeerSocketInfo info;
    clientSocket->OnBind(socketId, info);
    clientSocket->GetNetworkId();
    std::string networkId = parcel.ReadString();
    char message[] = "testMessage";
    uint32_t messageLen = sizeof(message) / sizeof(char);
    clientSocket->ParseMessage(networkId, message, messageLen);
    ShutdownReason reason = SHUTDOWN_REASON_LOCAL;
    clientSocket->OnShutdown(socketId, reason);
    clientSocket->OnBytes(socketId, message, messageLen);
    clientSocket->SetNetworkId(networkId);
    clientSocket->SendKeepAliveMessage();
    std::vector<uint8_t> attr;
    Common::FillFuzzUint8Vector(parcel, attr);
    auto attributes = Common::MakeShared<Attributes>(attr);
    IF_FALSE_LOGE_AND_RETURN(attributes != nullptr);
    std::shared_ptr<SoftBusMessage> softBusMessage1 =
        Common::MakeShared<SoftBusMessage>(0, networkId, networkId, networkId, attributes);
    IF_FALSE_LOGE_AND_RETURN(softBusMessage1 != nullptr);
    clientSocket->ProcDataReceive(socketId, softBusMessage1);
    softBusMessage1->isAck_ = true;
    clientSocket->ProcDataReceive(socketId, softBusMessage1);
    softBusMessage1 = Common::MakeShared<SoftBusMessage>(0, networkId, networkId, networkId, nullptr);
    IF_FALSE_LOGE_AND_RETURN(softBusMessage1 != nullptr);
    clientSocket->ProcDataReceive(socketId, softBusMessage1);
}
} // namespace

IAM_FUZZ_REGISTER(FuzzSoftBusClientSocketFirst);
IAM_FUZZ_REGISTER(FuzzSoftBusClientSocketSecond);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
