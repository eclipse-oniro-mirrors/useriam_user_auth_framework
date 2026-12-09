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

#include "ipc_test_util.h"
#include "user_recognition_callback_proxy.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
constexpr int32_t UNLOCKED = 0;
constexpr int32_t USER_ID = 100;

sptr<UserRecognitionCallbackProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<UserRecognitionCallbackProxy>(new UserRecognitionCallbackProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}

IpcUserRecognitionResult MakeResult()
{
    IpcUserRecognitionResult result = {};
    result.status = UNLOCKED;
    result.userId = USER_ID;
    result.userInfo = "userInfo";
    result.hasAuthTrustLevel = true;
    result.authTrustLevel = 1;
    return result;
}

// The only method of UserRecognitionCallbackProxy.
std::vector<ProxyCall> AllCalls(UserRecognitionCallbackProxy &proxy)
{
    static const IpcUserRecognitionResult result = MakeResult();
    return {
        {"OnUserRecognitionEvent", [&proxy]() { return proxy.OnUserRecognitionEvent(result); }},
    };
}
} // namespace

HWTEST(UserRecognitionCallbackProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(UserRecognitionCallbackProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(UserRecognitionCallbackProxyTest, EmptyReplyIsAcceptedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(UserRecognitionCallbackProxyTest, DefaultInitialisedResultIsSent, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    IpcUserRecognitionResult result = {};
    EXPECT_EQ(proxy->OnUserRecognitionEvent(result), ERR_OK);
    EXPECT_EQ(*requestCount, 1);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
