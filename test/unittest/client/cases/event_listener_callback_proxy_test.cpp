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

#include "event_listener_callback_proxy.h"
#include "ipc_test_util.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
constexpr int32_t TEST_AUTH_TYPE = 1;
constexpr int32_t TEST_EVENT_TYPE = 2;
constexpr int32_t METHOD_COUNT = 2;
constexpr int32_t USER_ID = 100;
constexpr int32_t CALLER_TYPE = 1;

sptr<EventListenerCallbackProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<EventListenerCallbackProxy>(new EventListenerCallbackProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}

IpcAuthSuccessEventInfo MakeAuthSuccessEventInfo()
{
    IpcAuthSuccessEventInfo eventInfo = {};
    eventInfo.callerName = "caller";
    eventInfo.callerType = CALLER_TYPE;
    eventInfo.isWidgetAuth = true;
    return eventInfo;
}

IpcCredChangeEventInfo MakeCredChangeEventInfo()
{
    constexpr auto testCredentialId = 10;
    constexpr auto testLastCredentialId = 20;
    IpcCredChangeEventInfo changeInfo = {};
    changeInfo.callerName = "caller";
    changeInfo.callerType = CALLER_TYPE;
    changeInfo.credentialId = testCredentialId;
    changeInfo.lastCredentialId = testLastCredentialId;
    changeInfo.isSilentCredChange = false;
    return changeInfo;
}

// Every method of EventListenerCallbackProxy, called with small valid arguments.
std::vector<ProxyCall> AllCalls(EventListenerCallbackProxy &proxy)
{
    static const IpcAuthSuccessEventInfo eventInfo = MakeAuthSuccessEventInfo();
    static const IpcCredChangeEventInfo changeInfo = MakeCredChangeEventInfo();
    return {
        {"OnNotifyAuthSuccessEvent",
            [&proxy]() { return proxy.OnNotifyAuthSuccessEvent(USER_ID, TEST_AUTH_TYPE, eventInfo); }},
        {"OnNotifyCredChangeEvent",
            [&proxy]() { return proxy.OnNotifyCredChangeEvent(USER_ID, TEST_AUTH_TYPE, TEST_EVENT_TYPE, changeInfo); }},
    };
}
} // namespace

HWTEST(EventListenerCallbackProxyTest, NullRemoteRejectsEveryMethod, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_INVALID_DATA) << call.name;
    }
}

HWTEST(EventListenerCallbackProxyTest, FailedTransactionIsReturnedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(EventListenerCallbackProxyTest, EmptyReplyIsAcceptedByEveryMethod, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    for (const auto &call : AllCalls(*proxy)) {
        EXPECT_EQ(call.invoke(), ERR_OK) << call.name;
    }
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}

HWTEST(EventListenerCallbackProxyTest, DefaultInitialisedInfosAreSent, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    IpcAuthSuccessEventInfo eventInfo = {};
    IpcCredChangeEventInfo changeInfo = {};
    EXPECT_EQ(proxy->OnNotifyAuthSuccessEvent(USER_ID, TEST_AUTH_TYPE, eventInfo), ERR_OK);
    EXPECT_EQ(proxy->OnNotifyCredChangeEvent(USER_ID, TEST_AUTH_TYPE, TEST_EVENT_TYPE, changeInfo), ERR_OK);
    EXPECT_EQ(*requestCount, METHOD_COUNT);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
