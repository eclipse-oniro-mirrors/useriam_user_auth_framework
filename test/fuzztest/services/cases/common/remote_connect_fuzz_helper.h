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

#ifndef REMOTE_CONNECT_FUZZ_HELPER_H
#define REMOTE_CONNECT_FUZZ_HELPER_H

#include <cstdint>
#include <string>
#include <vector>

#include "attributes.h"
#include "co_auth_client_defines.h"
#include "device_manager_util.h"
#include "fake_thread_handler.h"
#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "mock_socket.h"
#include "parcel.h"
#include "remote_executor_proxy.h"
#include "remote_message.h"
#include "remote_msg_util.h"
#include "soft_bus_manager.h"
#include "soft_bus_message.h"
#include "user_auth_common_defines.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
constexpr int32_t REMOTE_AUTH_TYPES[] = {PIN, FACE, FINGERPRINT};
constexpr size_t FUZZ_NETWORK_ID_LEN = 64;
constexpr size_t EXTRA_INFO_LEN = 8;
constexpr uint64_t PROXY_DONE_SCHEDULE_ID = 2;
constexpr uint64_t PROXY_BARE_SCHEDULE_ID = 3;
// AuthParam keys dropped one at a time in the partial-decode ladder
constexpr uint32_t AUTH_PARAM_FIELD_COUNT = 4;
constexpr uint32_t AUTH_PARAM_FIELD_CHALLENGE = 2;
constexpr uint32_t AUTH_PARAM_FIELD_AUTH_TYPE = 3;
constexpr uint32_t AUTH_PARAM_FIELD_ATL = 4;
constexpr size_t FUZZ_CHALLENGE_BYTES = 4;

inline std::string LocalFuzzUdid()
{
    std::string udid;
    if (!DeviceManagerUtil::GetInstance().GetLocalDeviceUdid(udid)) {
        udid = "fuzzlocaludid";
    }
    return udid;
}

inline std::string MakeFuzzNetworkId(uint32_t variant)
{
    std::string id(FUZZ_NETWORK_ID_LEN, '0');
    for (size_t i = 0; i < id.size(); ++i) {
        id[i] = static_cast<char>('0' + ((i + variant) % 10U));
    }
    id[variant % id.size()] = 'n';
    return id;
}

inline std::shared_ptr<SoftBusMessage> MakeKeepAliveMessage(const std::string &connectionName)
{
    Attributes attrs;
    attrs.SetInt32Value(Attributes::ATTR_MSG_TYPE, KEEP_ALIVE);
    return Common::MakeShared<SoftBusMessage>(0, connectionName, "fuzzsrc", REMOTE_SERVICE_ENDPOINT_NAME,
        Common::MakeShared<Attributes>(attrs.Serialize()));
}

// Inbound KEEP_ALIVE registers the peer connection on the server socket, so
// SendMessage(connectionName) succeeds afterwards.
inline void PrimeConnectionKeepAlive(const std::string &connectionName)
{
    auto msg = MakeKeepAliveMessage(connectionName);
    auto serialized = msg != nullptr ? msg->CreateMessage(false) : nullptr;
    if (serialized == nullptr) {
        return;
    }
    FireMockSocketBytes(0, serialized->Serialize());
    DrainPendingTasks();
}

// Next sequence number the client socket would hand out (private is relaxed
// via cflags): sending k requests pins their replies just below this value.
inline uint32_t ProbeMessageSeq(const std::string &connectionName)
{
    auto clientSocket = SoftBusManager::GetInstance().FindClientSocket(connectionName);
    if (clientSocket == nullptr) {
        return 0;
    }
    return static_cast<uint32_t>(clientSocket->GetMessageSeq());
}

inline std::shared_ptr<SoftBusMessage> MakeAckMessage(uint32_t seq, const std::string &connectionName,
    const Attributes &reply)
{
    return Common::MakeShared<SoftBusMessage>(seq, connectionName, "fuzzsrc",
        REMOTE_SERVICE_ENDPOINT_NAME, Common::MakeShared<Attributes>(reply.Serialize()));
}

// One inbound ack: it runs and removes the MsgCallback stored under its seq.
inline void FireOneAck(const std::shared_ptr<SoftBusMessage> &msg)
{
    auto serialized = msg != nullptr ? msg->CreateMessage(true) : nullptr;
    if (serialized == nullptr) {
        return;
    }
    FireMockSocketBytes(0, serialized->Serialize());
    DrainPendingTasks();
}

// Fire inbound acks covering [base+1-span, base].
inline void FireAckWindow(const std::string &connectionName, const Attributes &reply, uint32_t base, uint32_t span)
{
    const uint32_t lo = base > span ? base + 1U - span : 1U;
    for (uint32_t seq = lo; seq <= base; ++seq) {
        FireOneAck(MakeAckMessage(seq, connectionName, reply));
    }
}

// Name-mismatch, schedule-id/role and FINISH arms of the null-messenger path.
inline void RunProxyFieldLadder(Parcel &parcel, RemoteExecutorProxy &proxy, const std::string &connectionName,
    const std::shared_ptr<Attributes> &request, std::shared_ptr<Attributes> &reply)
{
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, EXECUTOR_SEND_DATA);
    proxy.OnMessage("otherconn", "fuzzsrc", request, reply);
    proxy.OnMessage(connectionName, "fuzzsrc", request, reply);
    request->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, 1 + parcel.ReadUint32() % 3U);
    request->SetInt32Value(Attributes::ATTR_DEST_ROLE, static_cast<int32_t>(COLLECTOR));
    proxy.OnMessage(connectionName, "fuzzsrc", request, reply);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, EXECUTOR_FINISH);
    proxy.OnMessage(connectionName, "fuzzsrc", request, reply);
}

// Result-code and KEEP_ALIVE arms, then the connected/disconnected
// notifications and the final drain.
inline void RunProxyResultAndStatusArms(Parcel &parcel, RemoteExecutorProxy &proxy,
    const std::string &connectionName, const std::shared_ptr<Attributes> &request,
    std::shared_ptr<Attributes> &reply)
{
    request->SetInt32Value(Attributes::ATTR_RESULT_CODE, parcel.ReadBool() ? SUCCESS : FAIL);
    proxy.OnMessage(connectionName, "fuzzsrc", request, reply);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, KEEP_ALIVE);
    proxy.OnMessage(connectionName, "fuzzsrc", request, reply);
    proxy.OnConnectStatus(connectionName, CONNECTED);
    proxy.OnConnectStatus(connectionName, DISCONNECTED);
    DrainPendingTasks();
}

// Null-messenger arms (name mismatch, field ladders, default msg type), then
// the connected/disconnected notifications.
inline void RunProxyMessages(Parcel &parcel, RemoteExecutorProxy &proxy, const std::string &connectionName)
{
    auto reply = Common::MakeShared<Attributes>();
    auto request = Common::MakeShared<Attributes>();
    if (request == nullptr || reply == nullptr) {
        return;
    }
    RunProxyFieldLadder(parcel, proxy, connectionName, request, reply);
    RunProxyResultAndStatusArms(parcel, proxy, connectionName, request, reply);
}

inline AuthParamInner MakeFuzzAuthParam(Parcel &parcel)
{
    AuthParamInner authParam = {};
    authParam.userId = MAIN_USER_ID;
    authParam.authType = static_cast<AuthType>(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    authParam.authTrustLevel = static_cast<AuthTrustLevel>(ATL1);
    authParam.challenge.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    return authParam;
}

// Fill a partial AuthParam carrier with every key except the "missing" one.
inline void FillAuthParamPartialHead(Attributes &partial, uint32_t missing)
{
    if (missing != 1) {
        (void)partial.SetInt32Value(Attributes::ATTR_USER_ID, MAIN_USER_ID);
    }
    if (missing != AUTH_PARAM_FIELD_CHALLENGE) {
        std::vector<uint8_t> challenge(FUZZ_CHALLENGE_BYTES, 1);
        (void)partial.SetUint8ArrayValue(Attributes::ATTR_CHALLENGE, challenge);
    }
}

inline void FillAuthParamPartialTail(Attributes &partial, uint32_t missing)
{
    if (missing != AUTH_PARAM_FIELD_AUTH_TYPE) {
        (void)partial.SetInt32Value(Attributes::ATTR_AUTH_TYPE, PIN);
    }
    if (missing != AUTH_PARAM_FIELD_ATL) {
        (void)partial.SetInt32Value(Attributes::ATTR_AUTH_TRUST_LEVEL, static_cast<int32_t>(ATL1));
    }
}

inline void RunAuthParamPartialLadder()
{
    for (uint32_t missing = 1; missing <= AUTH_PARAM_FIELD_COUNT; ++missing) {
        Attributes partial;
        FillAuthParamPartialHead(partial, missing);
        FillAuthParamPartialTail(partial, missing);
        AuthParamInner partialParam = {};
        (void)RemoteMsgUtil::DecodeAuthParam(partial, partialParam);
    }
}

// Encode/decode round-trip, then a partial attr missing exactly one key per
// attempt, so every getter's failure arm runs with the other three present.
inline void RunRemoteMsgUtilAuthParam(Parcel &parcel)
{
    AuthParamInner authParam = MakeFuzzAuthParam(parcel);
    Attributes attr;
    if (!RemoteMsgUtil::EncodeAuthParam(authParam, attr)) {
        return;
    }
    AuthParamInner decoded = {};
    if (!RemoteMsgUtil::DecodeAuthParam(attr, decoded)) {
        return;
    }
    RunAuthParamPartialLadder();
}

inline ExecutorInfo MakeFuzzExecutorInfo(Parcel &parcel)
{
    ExecutorInfo executorInfo = {};
    executorInfo.authType = static_cast<AuthType>(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    executorInfo.executorRole = parcel.ReadBool() ? COLLECTOR : VERIFIER;
    executorInfo.executorSensorHint = 1;
    executorInfo.executorMatcher = parcel.ReadUint32() % 2U;
    executorInfo.esl = ESL1;
    executorInfo.publicKey.assign(parcel.ReadUint32() % 16U, parcel.ReadUint8());
    executorInfo.deviceUdid = LocalFuzzUdid();
    return executorInfo;
}

inline bool EncodeAndDecodeExecutorReply(const std::vector<ExecutorInfo> &executorArray,
    const std::vector<uint8_t> &signedInfo, Attributes &reply)
{
    if (!RemoteMsgUtil::EncodeQueryExecutorInfoReply(executorArray, signedInfo, reply)) {
        return false;
    }
    std::vector<ExecutorInfo> decoded;
    return RemoteMsgUtil::DecodeQueryExecutorInfoReply(reply, decoded);
}

inline bool SetupExecutorInfoReply(Parcel &parcel, const ExecutorInfo &executorInfo, Attributes &item,
    std::vector<uint8_t> &signedInfo, std::vector<ExecutorInfo> &executorArray, Attributes &reply)
{
    if (!RemoteMsgUtil::SetExecutorInfoToAttributes(executorInfo, item)) {
        return false;
    }
    signedInfo.assign(parcel.ReadUint32() % 16U, parcel.ReadUint8());
    executorArray.push_back(executorInfo);
    return EncodeAndDecodeExecutorReply(executorArray, signedInfo, reply);
}

// Failure arms after a full round-trip: empty executor array, reply without
// the signature blob, item missing every field.
inline void RunExecutorInfoFailureArms(const std::vector<ExecutorInfo> &executorArray, const Attributes &item,
    const std::vector<uint8_t> &signedInfo, Attributes &reply, std::vector<ExecutorInfo> &decoded)
{
    std::vector<ExecutorInfo> none;
    (void)RemoteMsgUtil::EncodeQueryExecutorInfoReply(none, signedInfo, reply);
    Attributes noSignature;
    (void)RemoteMsgUtil::SetExecutorInfoArrayToAttributes(executorArray, noSignature);
    (void)RemoteMsgUtil::DecodeQueryExecutorInfoReply(noSignature, decoded);
    std::vector<uint8_t> outSigned;
    ExecutorInfo outInfo = {};
    (void)RemoteMsgUtil::GetExecutorInfoFromAttributes(Attributes(), outSigned, outInfo);
    (void)RemoteMsgUtil::GetExecutorInfoFromAttributes(item, outSigned, outInfo);
}

// Set/encode/decode round-trip plus the failure arms.
inline void RunRemoteMsgUtilExecutorInfo(Parcel &parcel)
{
    ExecutorInfo executorInfo = MakeFuzzExecutorInfo(parcel);
    Attributes item;
    std::vector<uint8_t> signedInfo;
    std::vector<ExecutorInfo> executorArray;
    Attributes reply;
    if (!SetupExecutorInfoReply(parcel, executorInfo, item, signedInfo, executorArray, reply)) {
        return;
    }
    std::vector<ExecutorInfo> decoded;
    RunExecutorInfoFailureArms(executorArray, item, signedInfo, reply, decoded);
}

// Executor-command forwarding: OnBeginExecute needs ATTR_EXTRA_INFO as the
// collector message; the rest forward the command as-is.
inline void ForwardProxyExecutorCommands(Parcel &parcel, RemoteExecutorProxy &proxy,
    const std::vector<uint8_t> &publicKey)
{
    Attributes command;
    command.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, std::vector<uint8_t>(EXTRA_INFO_LEN, parcel.ReadUint8()));
    (void)proxy.OnBeginExecute(1 + parcel.ReadUint32() % 3U, publicKey, command);
    (void)proxy.OnEndExecute(PROXY_DONE_SCHEDULE_ID, command);
    (void)proxy.OnSendData(PROXY_DONE_SCHEDULE_ID, command);
    proxy.OnErrorFinish(PROXY_DONE_SCHEDULE_ID);
    Attributes bare;
    (void)proxy.OnBeginExecute(PROXY_BARE_SCHEDULE_ID, publicKey, bare);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // REMOTE_CONNECT_FUZZ_HELPER_H
