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

#include "dummy_executor_messenger.h"
#include "executor_callback_proxy.h"
#include "ipc_test_util.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
constexpr int32_t METHOD_COUNT = 6;
// A service error the service writes as the first int of the reply.
constexpr int32_t SERVICE_ERROR = 7;
constexpr uint64_t SCHEDULE_ID = 1;

sptr<ExecutorCallbackProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<ExecutorCallbackProxy>(new ExecutorCallbackProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}

sptr<IExecutorMessenger> MakeMessenger()
{
    sptr<DummyExecutorMessenger> messenger(new DummyExecutorMessenger());
    return messenger;
}

// Every method of ExecutorCallbackProxy, called with small valid arguments. The
// messenger is held by value: call sites pass temporaries that would otherwise
// die before the loop body runs.
std::vector<ProxyCall> AllCalls(ExecutorCallbackProxy &proxy, sptr<IExecutorMessenger> messenger)
{
    static const std::vector<uint8_t> bytes = {0x01, 0x02};
    static const std::vector<uint64_t> templateIdList = {1, 2};
    return {
        {"OnMessengerReady",
            [&proxy, messenger]() { return proxy.OnMessengerReady(messenger, bytes, templateIdList); }},
        {"OnBeginExecute", [&proxy]() { return proxy.OnBeginExecute(SCHEDULE_ID, bytes, bytes); }},
        {"OnEndExecute", [&proxy]() { return proxy.OnEndExecute(SCHEDULE_ID, bytes); }},
        {"OnSetProperty", [&proxy]() {
            std::vector<uint8_t> values;
            return proxy.OnSetProperty(bytes, values);
        }},
        {"OnGetProperty", [&proxy]() {
            std::vector<uint8_t> values;
            return proxy.OnGetProperty(bytes, values);
        }},
        {"OnSendData", [&proxy]() { return proxy.OnSendData(SCHEDULE_ID, bytes); }},
    };
}
} // namespace

HWTEST(ExecutorCallbackProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy, MakeMessenger())) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(ExecutorCallbackProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy, MakeMessenger())) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(ExecutorCallbackProxyTest, ServiceErrorIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({SERVICE_ERROR}, requestCount));
    for (const auto &call : AllCalls(*proxy, MakeMessenger())) {
        EXPECT_EQ(call.invoke(), SERVICE_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(ExecutorCallbackProxyTest, EmptyReplyIsTreatedAsSuccessByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy, MakeMessenger())) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(ExecutorCallbackProxyTest, NullMessengerIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    EXPECT_EQ(proxy->OnMessengerReady(nullptr, {}, {}), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(ExecutorCallbackProxyTest, OversizedPublicKeyIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<uint8_t> oversized(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    EXPECT_EQ(proxy->OnMessengerReady(MakeMessenger(), oversized, {}), ERR_INVALID_DATA);
    EXPECT_EQ(proxy->OnBeginExecute(SCHEDULE_ID, oversized, {}), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(ExecutorCallbackProxyTest, OversizedTemplateIdListIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<uint64_t> oversized(IpcTest::VECTOR_MAX_SIZE + 1, 1);
    EXPECT_EQ(proxy->OnMessengerReady(MakeMessenger(), {}, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(ExecutorCallbackProxyTest, OversizedCommandIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<uint8_t> oversized(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    EXPECT_EQ(proxy->OnBeginExecute(SCHEDULE_ID, {}, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(proxy->OnEndExecute(SCHEDULE_ID, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(ExecutorCallbackProxyTest, OversizedPropertiesAndConditionAreRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<uint8_t> oversized(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    std::vector<uint8_t> values;
    EXPECT_EQ(proxy->OnSetProperty(oversized, values), ERR_INVALID_DATA);
    EXPECT_EQ(proxy->OnGetProperty(oversized, values), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(ExecutorCallbackProxyTest, OversizedExtraInfoIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<uint8_t> oversized(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    EXPECT_EQ(proxy->OnSendData(SCHEDULE_ID, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(ExecutorCallbackProxyTest, OversizedReplyValuesAreRejected, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    const auto tooManyValues = static_cast<int32_t>(IpcTest::VECTOR_MAX_SIZE) + 1;
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({ERR_NONE, tooManyValues}, requestCount));
    std::vector<uint8_t> values;
    EXPECT_EQ(proxy->OnSetProperty({}, values), ERR_INVALID_DATA);
    EXPECT_EQ(proxy->OnGetProperty({}, values), ERR_INVALID_DATA);
    EXPECT_TRUE(values.empty());
}

HWTEST(ExecutorCallbackProxyTest, ReplyValuesAreReturned, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({ERR_NONE, 2, 0x41, 0x42}, requestCount));
    std::vector<uint8_t> setValues;
    EXPECT_EQ(proxy->OnSetProperty({}, setValues), ERR_OK);
    EXPECT_EQ(setValues, std::vector<uint8_t>({0x41, 0x42}));
    std::vector<uint8_t> getValues;
    EXPECT_EQ(proxy->OnGetProperty({}, getValues), ERR_OK);
    EXPECT_EQ(getValues, std::vector<uint8_t>({0x41, 0x42}));
}

HWTEST(ExecutorCallbackProxyTest, EmptyReplyGivesNoValues, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    std::vector<uint8_t> values;
    EXPECT_EQ(proxy->OnSetProperty({}, values), ERR_OK);
    EXPECT_TRUE(values.empty());
    EXPECT_EQ(proxy->OnGetProperty({}, values), ERR_OK);
    EXPECT_TRUE(values.empty());
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
