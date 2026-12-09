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

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <vector>

#include "executor_messenger_proxy.h"
#include "ipc_test_util.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
constexpr int32_t METHOD_COUNT = 2;
// A service error the service writes as the first int of the reply.
constexpr int32_t SERVICE_ERROR = 7;
constexpr uint64_t SCHEDULE_ID = 1;
constexpr int32_t DST_ROLE = 2;

sptr<ExecutorMessengerProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<ExecutorMessengerProxy>(new ExecutorMessengerProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}

// Every method of ExecutorMessengerProxy, called with small valid arguments.
std::vector<ProxyCall> AllCalls(ExecutorMessengerProxy &proxy)
{
    static const std::vector<uint8_t> msg = {0x01, 0x02};
    return {
        {"SendData", [&proxy]() { return proxy.SendData(SCHEDULE_ID, DST_ROLE, msg); }},
        {"Finish", [&proxy]() { return proxy.Finish(SCHEDULE_ID, 0, msg); }},
    };
}
} // namespace

HWTEST(ExecutorMessengerProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(ExecutorMessengerProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(ExecutorMessengerProxyTest, ServiceErrorIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({SERVICE_ERROR}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), SERVICE_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(ExecutorMessengerProxyTest, EmptyReplyIsTreatedAsSuccessByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(ExecutorMessengerProxyTest, OversizedMessageIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<uint8_t> oversized(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    EXPECT_EQ(proxy->SendData(SCHEDULE_ID, DST_ROLE, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(proxy->Finish(SCHEDULE_ID, 0, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(ExecutorMessengerProxyTest, EmptyMessageIsSent, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({ERR_NONE}, requestCount));
    EXPECT_EQ(proxy->SendData(SCHEDULE_ID, DST_ROLE, {}), ERR_OK);
    EXPECT_EQ(proxy->Finish(SCHEDULE_ID, 0, {}), ERR_OK);
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
