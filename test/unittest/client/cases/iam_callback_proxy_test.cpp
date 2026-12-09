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

#include "iam_callback_proxy.h"
#include "ipc_test_util.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
constexpr int32_t METHOD_COUNT = 2;

sptr<IamCallbackProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<IamCallbackProxy>(new IamCallbackProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}

// Every method of IamCallbackProxy, called with small valid arguments.
std::vector<ProxyCall> AllCalls(IamCallbackProxy &proxy)
{
    static const std::vector<uint8_t> extraInfo = {0x01, 0x02, 0x03};
    return {
        {"OnResult", [&proxy]() { return proxy.OnResult(0, extraInfo); }},
        {"OnAcquireInfo", [&proxy]() { return proxy.OnAcquireInfo(1, 2, extraInfo); }},
    };
}
} // namespace

HWTEST(IamCallbackProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(IamCallbackProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(IamCallbackProxyTest, EmptyReplyIsAcceptedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(IamCallbackProxyTest, OversizedExtraInfoIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<uint8_t> oversized(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    EXPECT_EQ(proxy->OnResult(0, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(proxy->OnAcquireInfo(1, 2, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
