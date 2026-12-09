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
#include <string>
#include <vector>

#include "co_auth_proxy.h"
#include "dummy_executor_callback.h"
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
constexpr int64_t EXECUTOR_INDEX = 777;

sptr<CoAuthProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<CoAuthProxy>(new CoAuthProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}

sptr<IExecutorCallback> MakeExecutorCallback()
{
    sptr<DummyExecutorCallback> executorCallback(new DummyExecutorCallback());
    return executorCallback;
}

IpcExecutorRegisterInfo MakeRegisterInfo()
{
    IpcExecutorRegisterInfo registerInfo = {};
    registerInfo.authType = 1;
    registerInfo.executorRole = 1;
    registerInfo.executorSensorHint = 1;
    registerInfo.executorMatcher = 1;
    registerInfo.esl = 1;
    registerInfo.maxTemplateAcl = 1;
    registerInfo.publicKey = {0x01};
    registerInfo.deviceUdid = "udid";
    registerInfo.signedRemoteExecutorInfo = {0x02};
    return registerInfo;
}

// Every method of CoAuthProxy, called with small valid arguments. The callback
// is held by value: call sites pass temporaries that would otherwise die before
// the loop body runs.
std::vector<ProxyCall> AllCalls(CoAuthProxy &proxy, sptr<IExecutorCallback> executorCallback)
{
    static const IpcExecutorRegisterInfo registerInfo = MakeRegisterInfo();
    return {
        {"ExecutorRegister", [&proxy, executorCallback]() {
            uint64_t executorIndex = 0;
            return proxy.ExecutorRegister(registerInfo, executorCallback, executorIndex);
        }},
        {"ExecutorUnregister", [&proxy]() { return proxy.ExecutorUnregister(0); }},
    };
}
} // namespace

HWTEST(CoAuthProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy, MakeExecutorCallback())) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(CoAuthProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy, MakeExecutorCallback())) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(CoAuthProxyTest, ServiceErrorIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({SERVICE_ERROR}, requestCount));
    for (const auto &call : AllCalls(*proxy, MakeExecutorCallback())) {
        EXPECT_EQ(call.invoke(), SERVICE_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(CoAuthProxyTest, EmptyReplyIsTreatedAsSuccessByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy, MakeExecutorCallback())) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(CoAuthProxyTest, ExecutorIndexIsReadFromReply, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyWritingRemoteObject([](MessageParcel &reply) {
        reply.WriteInt32(ERR_NONE);
        reply.WriteUint64(EXECUTOR_INDEX);
    }, requestCount));
    uint64_t executorIndex = 0;
    EXPECT_EQ(proxy->ExecutorRegister(MakeRegisterInfo(), MakeExecutorCallback(), executorIndex), ERR_OK);
    EXPECT_EQ(executorIndex, static_cast<uint64_t>(EXECUTOR_INDEX));
}

HWTEST(CoAuthProxyTest, NullExecutorCallbackIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    uint64_t executorIndex = 0;
    EXPECT_EQ(proxy->ExecutorRegister(MakeRegisterInfo(), nullptr, executorIndex), ERR_INVALID_DATA);
    EXPECT_EQ(executorIndex, 0u);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(CoAuthProxyTest, OversizedPublicKeyIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    IpcExecutorRegisterInfo registerInfo = MakeRegisterInfo();
    registerInfo.publicKey.assign(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    uint64_t executorIndex = 0;
    EXPECT_EQ(proxy->ExecutorRegister(registerInfo, MakeExecutorCallback(), executorIndex), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(CoAuthProxyTest, OversizedSignedRemoteExecutorInfoIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    IpcExecutorRegisterInfo registerInfo = MakeRegisterInfo();
    registerInfo.signedRemoteExecutorInfo.assign(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    uint64_t executorIndex = 0;
    EXPECT_EQ(proxy->ExecutorRegister(registerInfo, MakeExecutorCallback(), executorIndex), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(CoAuthProxyTest, DefaultInitialisedRegisterInfoIsSent, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({ERR_NONE}, requestCount));
    IpcExecutorRegisterInfo registerInfo = {};
    uint64_t executorIndex = 0;
    EXPECT_EQ(proxy->ExecutorRegister(registerInfo, MakeExecutorCallback(), executorIndex), ERR_OK);
    EXPECT_EQ(executorIndex, 0u);
    EXPECT_EQ(proxy->ExecutorUnregister(0), ERR_OK);
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
