/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#ifndef IPC_TEST_UTIL_H
#define IPC_TEST_UTIL_H

#include <cstdint>
#include <functional>
#include <memory>
#include <new>
#include <vector>

#include <gmock/gmock.h>

#include "ipc_types.h"
#include "mock_remote_object.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace IpcTest {
// Mirrors VECTOR_MAX_SIZE of the generated interfaces: the largest vector that
// is still written to the wire.
constexpr size_t VECTOR_MAX_SIZE = 102400;
// What SendRequest of the fake remote reports when the transaction itself fails.
constexpr int32_t SEND_ERROR = 12345;
// Counts the requests a fake remote received.
using RequestCounter = std::shared_ptr<int32_t>;

// A remote object stubbed so the generated proxies treat it as a proxy and
// register death recipients on it.
inline sptr<MockRemoteObject> MakeBaseRemoteObject()
{
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ON_CALL(*obj, IsProxyObject()).WillByDefault(testing::Return(true));
    return obj;
}

// Writes the reply ints in order, like the generated proxies read them.
inline void WriteReplyInts(const std::vector<int32_t> &replyInts, MessageParcel &reply)
{
    for (int32_t value : replyInts) {
        reply.WriteInt32(value);
    }
}

// Shared SendRequest body: count the request, then fail or fill the reply with replyInts.
inline int SendRequestStub(int32_t sendResult, const std::vector<int32_t> &replyInts,
    const RequestCounter &requestCount, uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    (void)code;
    (void)data;
    (void)option;
    ++(*requestCount);
    if (sendResult != ERR_NONE) {
        return sendResult;
    }
    WriteReplyInts(replyInts, reply);
    return ERR_NONE;
}

// Shared SendRequest body: count the request, then hand the reply to writeReply.
inline int SendReplyWritingStub(const std::function<void(MessageParcel &)> &writeReply,
    const RequestCounter &requestCount, uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    (void)code;
    (void)data;
    (void)option;
    ++(*requestCount);
    writeReply(reply);
    return ERR_NONE;
}

// A remote whose SendRequest always ends the same way: it reports sendResult and,
// when that is ERR_NONE, writes replyInts to the reply in order.
inline sptr<MockRemoteObject> MakeRemoteObject(int32_t sendResult, const std::vector<int32_t> &replyInts,
    const RequestCounter &requestCount)
{
    sptr<MockRemoteObject> obj = MakeBaseRemoteObject();
    auto onSend = [sendResult, replyInts, requestCount](uint32_t code, MessageParcel &data,
        MessageParcel &reply, MessageOption &option) {
        return SendRequestStub(sendResult, replyInts, requestCount, code, data, reply, option);
    };
    ON_CALL(*obj, SendRequest(testing::_, testing::_, testing::_, testing::_)).WillByDefault(onSend);
    return obj;
}

// Same, for a successful transaction: the reply holds exactly replyInts.
inline sptr<MockRemoteObject> MakeReplyingRemoteObject(const std::vector<int32_t> &replyInts,
    const RequestCounter &requestCount)
{
    return MakeRemoteObject(ERR_NONE, replyInts, requestCount);
}

// Same, for a successful transaction whose reply needs a layout the int list
// cannot express (e.g. 64-bit fields): writeReply fills the reply parcel.
inline sptr<MockRemoteObject> MakeReplyWritingRemoteObject(const std::function<void(MessageParcel &)> &writeReply,
    const RequestCounter &requestCount)
{
    sptr<MockRemoteObject> obj = MakeBaseRemoteObject();
    auto onSend = [writeReply, requestCount](uint32_t code, MessageParcel &data, MessageParcel &reply,
        MessageOption &option) {
        return SendReplyWritingStub(writeReply, requestCount, code, data, reply, option);
    };
    ON_CALL(*obj, SendRequest(testing::_, testing::_, testing::_, testing::_)).WillByDefault(onSend);
    return obj;
}

// One proxy method bound to ready-made valid arguments, plus its name so a
// failed expectation names the method.
struct ProxyCall {
    const char *name;
    std::function<int32_t()> invoke;
};
} // namespace IpcTest
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IPC_TEST_UTIL_H
