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
#include "idm_get_cred_info_callback_proxy.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
sptr<IdmGetCredInfoCallbackProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<IdmGetCredInfoCallbackProxy>(new IdmGetCredInfoCallbackProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}
// Every method of IdmGetCredInfoCallbackProxy, called with small valid arguments.
std::vector<ProxyCall> AllCalls(IdmGetCredInfoCallbackProxy &proxy)
{
    static const std::vector<IpcCredentialInfo> credInfoList = {};
    return {
        {"OnCredentialInfos", [&proxy]() { return proxy.OnCredentialInfos(0, credInfoList); }},
    };
}
} // namespace

HWTEST(IdmGetCredInfoCallbackProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(IdmGetCredInfoCallbackProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(IdmGetCredInfoCallbackProxyTest, EmptyReplyIsAcceptedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(IdmGetCredInfoCallbackProxyTest, OversizedListIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    const std::vector<IpcCredentialInfo> oversized(IpcTest::VECTOR_MAX_SIZE + 1);
    EXPECT_EQ(proxy->OnCredentialInfos(0, oversized), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
