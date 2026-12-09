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

#include "dummy_modal_callback.h"
#include "ipc_test_util.h"
#include "set_widget_param_callback_proxy.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;
using IpcTest::ProxyCall;
using IpcTest::RequestCounter;

namespace {
// A service error the service writes as the first int of the reply.
constexpr int32_t SERVICE_ERROR = 7;

sptr<SetWidgetParamCallbackProxy> MakeProxy(const sptr<IRemoteObject> &remote)
{
    return sptr<SetWidgetParamCallbackProxy>(new SetWidgetParamCallbackProxy(remote));
}

RequestCounter NewRequestCounter()
{
    return std::make_shared<int32_t>(0);
}

sptr<IModalCallback> MakeModalCallback()
{
    sptr<DummyModalCallback> modalCallback(new DummyModalCallback());
    return modalCallback;
}

IpcWidgetParamInner MakeWidgetParam()
{
    IpcWidgetParamInner widgetParam = {};
    widgetParam.title = "title";
    widgetParam.navigationButtonText = "next";
    widgetParam.windowMode = 1;
    widgetParam.hasContext = true;
    return widgetParam;
}

// The only method of SetWidgetParamCallbackProxy. The callback is held by
// value: call sites pass temporaries that would otherwise die before invoke().
ProxyCall TheCall(SetWidgetParamCallbackProxy &proxy, sptr<IModalCallback> modalCallback)
{
    static const IpcWidgetParamInner widgetParam = MakeWidgetParam();
    return {"OnSetRemoteAuthWidgetParam",
        [&proxy, modalCallback]() { return proxy.OnSetRemoteAuthWidgetParam(widgetParam, modalCallback); }};
}
} // namespace

HWTEST(SetWidgetParamCallbackProxyTest, NullRemoteRejectsTheCall, TestSize.Level0)
{
    auto proxy = MakeProxy(nullptr);
    auto call = TheCall(*proxy, MakeModalCallback());
    EXPECT_EQ(call.invoke(), ERR_INVALID_DATA);
}

HWTEST(SetWidgetParamCallbackProxyTest, FailedTransactionIsReturned, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeRemoteObject(IpcTest::SEND_ERROR, {}, requestCount));
    auto call = TheCall(*proxy, MakeModalCallback());
    EXPECT_EQ(call.invoke(), IpcTest::SEND_ERROR);
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(SetWidgetParamCallbackProxyTest, ServiceErrorIsReturned, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({SERVICE_ERROR}, requestCount));
    auto call = TheCall(*proxy, MakeModalCallback());
    EXPECT_EQ(call.invoke(), SERVICE_ERROR);
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(SetWidgetParamCallbackProxyTest, EmptyReplyIsTreatedAsSuccess, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    auto call = TheCall(*proxy, MakeModalCallback());
    EXPECT_EQ(call.invoke(), ERR_OK);
    EXPECT_EQ(*requestCount, 1);
}

HWTEST(SetWidgetParamCallbackProxyTest, NullModalCallbackIsRejectedBeforeSending, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({}, requestCount));
    static const IpcWidgetParamInner widgetParam = MakeWidgetParam();
    EXPECT_EQ(proxy->OnSetRemoteAuthWidgetParam(widgetParam, nullptr), ERR_INVALID_DATA);
    EXPECT_EQ(*requestCount, 0);
}

HWTEST(SetWidgetParamCallbackProxyTest, DefaultInitialisedParamIsSent, TestSize.Level0)
{
    auto requestCount = NewRequestCounter();
    auto proxy = MakeProxy(IpcTest::MakeReplyingRemoteObject({ERR_NONE}, requestCount));
    IpcWidgetParamInner widgetParam = {};
    EXPECT_EQ(proxy->OnSetRemoteAuthWidgetParam(widgetParam, MakeModalCallback()), ERR_OK);
    EXPECT_EQ(*requestCount, 1);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
