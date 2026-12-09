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

#include "ipc_test_util.h"
#include "launch_service_list_callback_proxy.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
sptr<LaunchServiceListCallbackProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<LaunchServiceListCallbackProxy>(new LaunchServiceListCallbackProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}
// Every method of LaunchServiceListCallbackProxy, called with small valid arguments.
std::vector<ProxyCall> AllCalls(LaunchServiceListCallbackProxy &proxy)
{
    static const std::vector<IpcLaunchServiceFlatInfo> serviceList = {};
    return {
        {"OnLaunchServiceListResult", [&proxy]() { return proxy.OnLaunchServiceListResult(0, serviceList); }},
    };
}
} // namespace

HWTEST(LaunchServiceListCallbackProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(LaunchServiceListCallbackProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(LaunchServiceListCallbackProxyTest, EmptyReplyIsAcceptedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(LaunchServiceListCallbackProxyTest, OversizedListIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<IpcLaunchServiceFlatInfo> oversized(IpcTest::VECTOR_MAX_SIZE + 1);
    EXPECT_EQ(proxy->OnLaunchServiceListResult(0, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
