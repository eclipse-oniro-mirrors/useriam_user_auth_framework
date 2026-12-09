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

#include "idm_get_secure_user_info_callback_proxy.h"
#include "ipc_test_util.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
constexpr int32_t TEST_SECURE_UID_SENTINEL = 12345;
sptr<IdmGetSecureUserInfoCallbackProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<IdmGetSecureUserInfoCallbackProxy>(new IdmGetSecureUserInfoCallbackProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}
IpcSecUserInfo MakeSecUserInfo()
{
    IpcSecUserInfo secUserInfo = {};
    secUserInfo.secureUid = TEST_SECURE_UID_SENTINEL;
    secUserInfo.enrolledInfo = {{1, 10}, {2, 20}};
    return secUserInfo;
}

// The only method of IdmGetSecureUserInfoCallbackProxy.
std::vector<ProxyCall> AllCalls(IdmGetSecureUserInfoCallbackProxy &proxy)
{
    static const IpcSecUserInfo secUserInfo = MakeSecUserInfo();
    return {
        {"OnSecureUserInfo", [&proxy]() { return proxy.OnSecureUserInfo(0, secUserInfo); }},
    };
}
} // namespace

HWTEST(IdmGetSecureUserInfoCallbackProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(IdmGetSecureUserInfoCallbackProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(IdmGetSecureUserInfoCallbackProxyTest, EmptyReplyIsAcceptedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(IdmGetSecureUserInfoCallbackProxyTest, OversizedEnrolledInfoIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    IpcSecUserInfo secUserInfo = MakeSecUserInfo();
    secUserInfo.enrolledInfo.resize(IpcTest::VECTOR_MAX_SIZE + 1);
    EXPECT_EQ(proxy->OnSecureUserInfo(0, secUserInfo), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
