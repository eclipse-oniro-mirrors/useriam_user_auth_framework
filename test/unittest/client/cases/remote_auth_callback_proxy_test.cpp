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

#include "dummy_set_widget_param_callback.h"
#include "ipc_test_util.h"
#include "remote_auth_callback_proxy.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
constexpr int32_t METHOD_COUNT = 2;

sptr<RemoteAuthCallbackProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<RemoteAuthCallbackProxy>(new RemoteAuthCallbackProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}

sptr<ISetWidgetParamCallback> MakeSetWidgetParamCallback()
{
    sptr<DummySetWidgetParamCallback> callback(new DummySetWidgetParamCallback());
    return callback;
}

// Every method of RemoteAuthCallbackProxy, called with small valid arguments.
// The callback is held by value: call sites pass temporaries that would
// otherwise die before the loop body runs.
std::vector<ProxyCall> AllCalls(RemoteAuthCallbackProxy &proxy, sptr<ISetWidgetParamCallback> callback)
{
    static const std::vector<uint8_t> challenge = {0x01, 0x02};
    static const std::vector<uint8_t> extraInfo = {0x03};
    return {
        {"OnGetRemoteAuthWidgetParam",
            [&proxy, callback]() { return proxy.OnGetRemoteAuthWidgetParam(challenge, callback); }},
        {"OnRemoteAuthResult", [&proxy]() { return proxy.OnRemoteAuthResult(challenge, 0, extraInfo); }},
    };
}
} // namespace

HWTEST(RemoteAuthCallbackProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy, MakeSetWidgetParamCallback())) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(RemoteAuthCallbackProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy, MakeSetWidgetParamCallback())) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(RemoteAuthCallbackProxyTest, EmptyReplyIsAcceptedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy, MakeSetWidgetParamCallback())) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(RemoteAuthCallbackProxyTest, OversizedChallengeIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<uint8_t> oversized(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    EXPECT_EQ(proxy->OnGetRemoteAuthWidgetParam(oversized, MakeSetWidgetParamCallback()), ERR_INVALID_DATA);
    EXPECT_EQ(proxy->OnRemoteAuthResult(oversized, 0, {}), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(RemoteAuthCallbackProxyTest, OversizedExtraInfoIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<uint8_t> oversized(IpcTest::VECTOR_MAX_SIZE + 1, 0x01);
    EXPECT_EQ(proxy->OnRemoteAuthResult({}, 0, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(RemoteAuthCallbackProxyTest, NullSetWidgetParamCallbackIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    EXPECT_EQ(proxy->OnGetRemoteAuthWidgetParam({}, nullptr), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(RemoteAuthCallbackProxyTest, EmptyChallengeIsSent, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    EXPECT_EQ(proxy->OnGetRemoteAuthWidgetParam({}, MakeSetWidgetParamCallback()), ERR_OK);
    EXPECT_EQ(proxy->OnRemoteAuthResult({}, 0, {}), ERR_OK);
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
