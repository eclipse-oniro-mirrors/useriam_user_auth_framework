/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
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

#include "user_auth_napi_client_test.h"

#include "iam_ptr.h"
#include "modal_callback_service.h"
#include "user_auth_modal_inner_callback.h"
#include "user_auth_napi_client_impl.h"
#include <gtest/gtest.h>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include "iam_common_defines.h"
#include "mock_ipc_client_utils.h"
#include "mock_remote_object.h"
#include "mock_user_auth_client_callback.h"
#include "mock_user_auth_modal_callback.h"
#include "mock_user_auth_service.h"
#include "user_auth_client_defines.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

void UserAuthNapiClientTest::SetUpTestCase()
{
}

void UserAuthNapiClientTest::TearDownTestCase()
{
}

void UserAuthNapiClientTest::SetUp()
{
}

void UserAuthNapiClientTest::TearDown()
{
    UserAuthNapiClientImpl::GetInstance().proxy_ = nullptr;
    UserAuthNapiClientImpl::GetInstance().deathRecipient_ = nullptr;
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, UserAuthNapiClientBeginWidgetAuth001, TestSize.Level0)
{
    static const int32_t apiVersion = 0;
    AuthParamInner authParam;
    SetWidgetParamClientCallback::WidgetParamExt widgetParamExt;
    std::shared_ptr<MockAuthenticationCallback> testCallback = nullptr;
    testCallback = Common::MakeShared<MockAuthenticationCallback>();
    std::shared_ptr<UserAuthModalInnerCallback> testModalCallback = Common::MakeShared<UserAuthModalInnerCallback>();
    uint64_t widgetAuth = UserAuthNapiClientImpl::GetInstance().BeginWidgetAuth(apiVersion, authParam,
        widgetParamExt, testCallback, testModalCallback);
    EXPECT_EQ(widgetAuth, 0);
}

HWTEST_F(UserAuthNapiClientTest, UserAuthNapiClientBeginWidgetAuth002, TestSize.Level0)
{
    int32_t testVersion = 0;
    AuthParamInner testParam = {};
    testParam.challenge = {0};
    testParam.authTypes = {ALL};
    WidgetParamInner testWidgetParamInner = {};
    testWidgetParamInner.title = "title";
    auto testCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_NE(testCallback, nullptr);

    uint64_t testContextId = 1;
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, AuthWidget(_, _, _, _, _, _)).Times(1);
    ON_CALL(*service, AuthWidget)
        .WillByDefault(
            [&testVersion, &testParam, &testWidgetParamInner, &testContextId](int32_t apiVersion,
            const IpcAuthParamInner &authParam, const IpcWidgetParamInner &widgetParam,
            const sptr<IIamCallback> &callback, const sptr<IModalCallback> &modalCallback,
            uint64_t &contextId) {
                EXPECT_EQ(apiVersion, testVersion);
                EXPECT_EQ(authParam.authTypes[0], static_cast<int32_t>(testParam.authTypes[0]));
                EXPECT_EQ(widgetParam.title, testWidgetParamInner.title);
                if (callback != nullptr) {
                    Attributes extraInfo;
                    callback->OnResult(static_cast<int32_t>(ResultCode::GENERAL_ERROR), extraInfo.Serialize());
                }
                contextId = testContextId;
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj = new MockRemoteObject();
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    AuthParamInner testAuthParam = {};
    testAuthParam.challenge = {0};
    testAuthParam.authTypes = {ALL};
    SetWidgetParamClientCallback::WidgetParamExt widgetParamExt = {};
    widgetParamExt.title = "title";
    std::shared_ptr<UserAuthModalInnerCallback> testModalCallback = Common::MakeShared<UserAuthModalInnerCallback>();
    uint64_t widgetAuth = UserAuthNapiClientImpl::GetInstance().BeginWidgetAuth(testVersion, testAuthParam,
        widgetParamExt, testCallback, testModalCallback);
    EXPECT_EQ(widgetAuth, testContextId);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, UserAuthNapiClientBeginWidgetAuth003, TestSize.Level0)
{
    static const int32_t apiVersion = 0;
    AuthParamInner authParam;
    authParam.userId = 101;
    SetWidgetParamClientCallback::WidgetParamExt widgetParamExt;
    std::shared_ptr<MockAuthenticationCallback> testCallback = nullptr;
    testCallback = Common::MakeShared<MockAuthenticationCallback>();
    std::shared_ptr<UserAuthModalInnerCallback> testModalCallback = Common::MakeShared<UserAuthModalInnerCallback>();
    uint64_t widgetAuth = UserAuthNapiClientImpl::GetInstance().BeginWidgetAuth(apiVersion, authParam,
        widgetParamExt, testCallback, testModalCallback);
    EXPECT_EQ(widgetAuth, 0);
}

HWTEST_F(UserAuthNapiClientTest, UserAuthNapiClientBeginWidgetAuth004, TestSize.Level0)
{
    int32_t testVersion = 0;
    AuthParamInner testParam = {};
    testParam.userId = 101;
    testParam.challenge = {0};
    testParam.authTypes = {ALL};
    WidgetParamInner testWidgetParamInner = {};
    testWidgetParamInner.title = "title";
    auto testCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_NE(testCallback, nullptr);

    uint64_t testContextId = 1;
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, AuthWidget(_, _, _, _, _, _)).Times(1);
    ON_CALL(*service, AuthWidget)
        .WillByDefault(
            [&testVersion, &testParam, &testWidgetParamInner, &testContextId](int32_t apiVersion,
            const IpcAuthParamInner &authParam, const IpcWidgetParamInner &widgetParam,
            const sptr<IIamCallback> &callback, const sptr<IModalCallback> &modalCallback,
            uint64_t &contextId) {
                EXPECT_EQ(apiVersion, testVersion);
                EXPECT_EQ(authParam.authTypes[0], static_cast<int32_t>(testParam.authTypes[0]));
                EXPECT_EQ(widgetParam.title, testWidgetParamInner.title);
                if (callback != nullptr) {
                    Attributes extraInfo;
                    callback->OnResult(static_cast<int32_t>(ResultCode::GENERAL_ERROR), extraInfo.Serialize());
                }
                contextId = testContextId;
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj = new MockRemoteObject();
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    AuthParamInner testAuthParam = {};
    testAuthParam.challenge = {0};
    testAuthParam.authTypes = {ALL};
    SetWidgetParamClientCallback::WidgetParamExt widgetParamExt = {};
    widgetParamExt.title = "title";
    std::shared_ptr<UserAuthModalInnerCallback> testModalCallback = Common::MakeShared<UserAuthModalInnerCallback>();
    uint64_t widgetAuth = UserAuthNapiClientImpl::GetInstance().BeginWidgetAuth(testVersion, testAuthParam,
        widgetParamExt, testCallback, testModalCallback);
    EXPECT_EQ(widgetAuth, testContextId);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, UserAuthNapiClientBeginAuthentication001, TestSize.Level0)
{
    static const int32_t apiVersion = 10;
    uint64_t testContextId = 1;
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, AuthUser(_, _, _, _)).Times(1);
    ON_CALL(*service, AuthUser)
        .WillByDefault(
            [&testContextId](const IpcAuthParamInner &authParam, const IpcRemoteAuthParam &remoteAuthParam,
            const sptr<IIamCallback> &callback, uint64_t &contextId) {
                // the single-element JS array must reach the service folded into the scalar dialect
                EXPECT_EQ(authParam.authType, static_cast<int32_t>(AuthType::FACE));
                EXPECT_TRUE(authParam.authTypes.empty());
                EXPECT_FALSE(remoteAuthParam.isHasRemoteAuthParam);
                if (callback != nullptr) {
                    Attributes extraInfo;
                    callback->OnResult(static_cast<int32_t>(ResultCode::GENERAL_ERROR), extraInfo.Serialize());
                }
                contextId = testContextId;
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj = new MockRemoteObject();
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    AuthParamInner testAuthParam = {};
    testAuthParam.challenge = {0};
    testAuthParam.authTypes = {AuthType::FACE};
    auto testCallback = Common::MakeShared<MockAuthenticationCallback>();
    uint64_t contextId = UserAuthNapiClientImpl::GetInstance().BeginAuthentication(apiVersion,
        testAuthParam, testCallback);
    EXPECT_EQ(contextId, testContextId);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, UserAuthNapiClientBeginAuthentication002, TestSize.Level0)
{
    static const int32_t apiVersion = 10;
    uint64_t testContextId = 1;
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, AuthUser(_, _, _, _)).Times(1);
    ON_CALL(*service, AuthUser)
        .WillByDefault(
            [&testContextId](const IpcAuthParamInner &authParam, const IpcRemoteAuthParam &remoteAuthParam,
            const sptr<IIamCallback> &callback, uint64_t &contextId) {
                // multi-element arrays are not foldable and must stay intact for the service to reject
                EXPECT_EQ(authParam.authTypes.size(), 2UL);
                EXPECT_EQ(authParam.authTypes[0], static_cast<int32_t>(AuthType::FACE));
                EXPECT_EQ(authParam.authTypes[1], static_cast<int32_t>(AuthType::FINGERPRINT));
                if (callback != nullptr) {
                    Attributes extraInfo;
                    callback->OnResult(static_cast<int32_t>(ResultCode::GENERAL_ERROR), extraInfo.Serialize());
                }
                contextId = testContextId;
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj = new MockRemoteObject();
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    AuthParamInner testAuthParam = {};
    testAuthParam.challenge = {0};
    testAuthParam.authTypes = {AuthType::FACE, AuthType::FINGERPRINT};
    auto testCallback = Common::MakeShared<MockAuthenticationCallback>();
    uint64_t contextId = UserAuthNapiClientImpl::GetInstance().BeginAuthentication(apiVersion,
        testAuthParam, testCallback);
    EXPECT_EQ(contextId, testContextId);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, UserAuthNapiClientBeginAuthentication003, TestSize.Level0)
{
    static const int32_t apiVersion = 10;
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, AuthUser(_, _, _, _)).Times(0);

    sptr<MockRemoteObject> obj = new MockRemoteObject();
    // empty authTypes is rejected locally: no IPC is sent, no death recipient is registered
    EXPECT_CALL(*obj, SendRequest(_, _, _, _)).Times(0);
    IpcClientUtils::SetObj(obj);
    AuthParamInner testAuthParam = {};
    testAuthParam.challenge = {0};
    testAuthParam.authTypes = {};
    auto testCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce([](int32_t result, const Attributes &extraInfo) {
            EXPECT_EQ(result, static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
        });
    uint64_t contextId = UserAuthNapiClientImpl::GetInstance().BeginAuthentication(apiVersion,
        testAuthParam, testCallback);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    // empty authTypes rejects locally before GetProxy registers a death recipient, dr stays null here
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, UserAuthNapiClientBeginAuthentication004, TestSize.Level0)
{
    static const int32_t apiVersion = 10;
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, AuthUser(_, _, _, _)).Times(1);
    ON_CALL(*service, AuthUser)
        .WillByDefault(
            [](const IpcAuthParamInner &authParam, const IpcRemoteAuthParam &remoteAuthParam,
            const sptr<IIamCallback> &callback, uint64_t &contextId) {
                // transport-level failure: the service returns without invoking the callback
                (void)authParam;
                (void)remoteAuthParam;
                (void)callback;
                contextId = BAD_CONTEXT_ID;
                return GENERAL_ERROR;
            }
        );

    sptr<MockRemoteObject> obj = new MockRemoteObject();
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    AuthParamInner testAuthParam = {};
    testAuthParam.challenge = {0};
    testAuthParam.authTypes = {AuthType::FACE};
    auto testCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce([](int32_t result, const Attributes &extraInfo) {
            EXPECT_EQ(result, static_cast<int32_t>(ResultCode::GENERAL_ERROR));
        });
    uint64_t contextId = UserAuthNapiClientImpl::GetInstance().BeginAuthentication(apiVersion,
        testAuthParam, testCallback);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

void UserAuthNapiClientTest::CallRemoteObject(const std::shared_ptr<MockUserAuthService> service,
    const sptr<MockRemoteObject> &obj, sptr<IRemoteObject::DeathRecipient> &dr)
{
    EXPECT_NE(obj, nullptr);
    EXPECT_CALL(*obj, IsProxyObject()).WillRepeatedly(Return(true));
    EXPECT_CALL(*obj, RemoveDeathRecipient(_)).WillRepeatedly(Return(true));
    EXPECT_CALL(*obj, AddDeathRecipient(_))
        .WillRepeatedly([&dr](const sptr<IRemoteObject::DeathRecipient> &recipient) {
            dr = recipient;
            return true;
        });

    IpcClientUtils::SetObj(obj);
    EXPECT_CALL(*obj, SendRequest(_, _, _, _)).Times(1);
    ON_CALL(*obj, SendRequest)
        .WillByDefault([service](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            service->OnRemoteRequest(code, data, reply, option);
            return OHOS::NO_ERROR;
        });
}
using OHOS::UserIam::UserAuth::ResultCode::SUCCESS;
using OHOS::UserIam::UserAuth::ResultCode::GENERAL_ERROR;

namespace {
AuthParamInner MinimalAuthParam()
{
    AuthParamInner param = {};
    constexpr auto minimalAuthUserId = 100;
    param.userId = minimalAuthUserId;
    param.isUserIdSpecified = true;
    param.challenge = {1, 2, 3, 4};
    param.authTypes = {AuthType::PIN, AuthType::FACE};
    param.authTrustLevel = ATL1;
    return param;
}

void WireRemoteObject(const sptr<MockRemoteObject> &obj, const std::shared_ptr<MockUserAuthService> &service,
    sptr<IRemoteObject::DeathRecipient> &dr)
{
    ON_CALL(*obj, IsProxyObject()).WillByDefault(Return(true));
    ON_CALL(*obj, RemoveDeathRecipient(_)).WillByDefault(Return(true));
    ON_CALL(*obj, AddDeathRecipient(_))
        .WillByDefault([&dr](const sptr<IRemoteObject::DeathRecipient> &recipient) {
            dr = recipient;
            return true;
        });
    ON_CALL(*obj, SendRequest(_, _, _, _))
        .WillByDefault([service](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            service->OnRemoteRequest(code, data, reply, option);
            return OHOS::NO_ERROR;
        });
    IpcClientUtils::SetObj(obj);
}
} // namespace

HWTEST_F(UserAuthNapiClientTest, InitIpcRemoteAuthParamFlagMatrix, TestSize.Level0)
{
    IpcRemoteAuthParam ipc = {};
    UserAuthNapiClientImpl::GetInstance().InitIpcRemoteAuthParam(std::nullopt, ipc);
    EXPECT_FALSE(ipc.isHasRemoteAuthParam);

    RemoteAuthParam empty = {};
    UserAuthNapiClientImpl::GetInstance().InitIpcRemoteAuthParam(empty, ipc);
    EXPECT_TRUE(ipc.isHasRemoteAuthParam);
    EXPECT_FALSE(ipc.isHasVerifierNetworkId);
    EXPECT_FALSE(ipc.isHasCollectorNetworkId);
    EXPECT_FALSE(ipc.isHasCollectorTokenId);

    RemoteAuthParam full = {};
    full.verifierNetworkId = "verifier";
    full.collectorNetworkId = "collector";
    full.collectorTokenId = 42;
    UserAuthNapiClientImpl::GetInstance().InitIpcRemoteAuthParam(full, ipc);
    EXPECT_TRUE(ipc.isHasVerifierNetworkId);
    EXPECT_EQ(ipc.verifierNetworkId, "verifier");
    EXPECT_TRUE(ipc.isHasCollectorNetworkId);
    EXPECT_EQ(ipc.collectorNetworkId, "collector");
    EXPECT_TRUE(ipc.isHasCollectorTokenId);
    EXPECT_EQ(ipc.collectorTokenId, 42u);

    RemoteAuthParam partial = {};
    partial.collectorNetworkId = "collector2";
    UserAuthNapiClientImpl::GetInstance().InitIpcRemoteAuthParam(partial, ipc);
    EXPECT_FALSE(ipc.isHasVerifierNetworkId);
    EXPECT_TRUE(ipc.isHasCollectorNetworkId);
    EXPECT_EQ(ipc.collectorNetworkId, "collector2");
    EXPECT_FALSE(ipc.isHasCollectorTokenId);
}

HWTEST_F(UserAuthNapiClientTest, InitIpcAuthParamCarriesRedemptionSchedules, TestSize.Level0)
{
    AuthParamInner param = MinimalAuthParam();
    RedemptionSchedule recurring = {};
    recurring.hasStartTime = true;
    recurring.startTime = 100;
    recurring.windowDuration = 40;
    recurring.recurrence = RedemptionRecurrence {300, true, 900};
    RedemptionSchedule plain = {};
    plain.hasStartTime = false;
    plain.startTime = -1;
    plain.windowDuration = 40;
    param.tokenRedemptionSchedules = {recurring, plain};
    param.remoteTokenId = 7;
    param.additionalInfo = "extra";

    IpcAuthParamInner ipc = {};
    UserAuthNapiClientImpl::GetInstance().InitIpcAuthParam(param, ipc);
    ASSERT_EQ(ipc.tokenRedemptionSchedules.size(), 2u);
    EXPECT_TRUE(ipc.tokenRedemptionSchedules[0].hasStartTime);
    EXPECT_EQ(ipc.tokenRedemptionSchedules[0].startTime, 100);
    EXPECT_EQ(ipc.tokenRedemptionSchedules[0].windowDuration, 40);
    EXPECT_TRUE(ipc.tokenRedemptionSchedules[0].hasRecurrence);
    EXPECT_EQ(ipc.tokenRedemptionSchedules[0].recurrenceInterval, 300);
    EXPECT_TRUE(ipc.tokenRedemptionSchedules[0].hasRecurrenceEndTime);
    EXPECT_EQ(ipc.tokenRedemptionSchedules[0].recurrenceEndTime, 900);
    EXPECT_FALSE(ipc.tokenRedemptionSchedules[1].hasStartTime);
    EXPECT_EQ(ipc.tokenRedemptionSchedules[1].startTime, 0);
    EXPECT_FALSE(ipc.tokenRedemptionSchedules[1].hasRecurrence);
    EXPECT_EQ(ipc.tokenRedemptionSchedules[1].windowDuration, 40);
    EXPECT_TRUE(ipc.isHasRemoteTokenId);
    EXPECT_EQ(ipc.remoteTokenId, 7u);
    EXPECT_TRUE(ipc.hasAdditionalInfo);
    EXPECT_EQ(ipc.additionalInfo, "extra");
}

HWTEST_F(UserAuthNapiClientTest, CancelAuthenticationNeedsProxy, TestSize.Level0)
{
    EXPECT_EQ(UserAuthNapiClientImpl::GetInstance().CancelAuthentication(1, 0), GENERAL_ERROR);

    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, CancelAuthOrIdentify).WillByDefault([](uint64_t contextId, int32_t cancelReason) {
        EXPECT_EQ(contextId, 3u);
        EXPECT_EQ(cancelReason, 1);
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);
    EXPECT_EQ(UserAuthNapiClientImpl::GetInstance().CancelAuthentication(3, 1), SUCCESS);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, BeginAuthenticationFoldsSingleAuthType, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, AuthUser).WillByDefault([](const IpcAuthParamInner &authParam,
        const IpcRemoteAuthParam &remoteAuthParam, const sptr<IIamCallback> &callback, uint64_t &contextId) {
        EXPECT_EQ(authParam.authType, AuthType::FACE);
        EXPECT_TRUE(authParam.authTypes.empty());
        EXPECT_FALSE(remoteAuthParam.isHasRemoteAuthParam);
        (void)callback;
        contextId = 9;
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto inner = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnResult).Times(0);
    AuthParamInner param = MinimalAuthParam();
    param.authTypes = {AuthType::FACE};
    uint64_t contextId = UserAuthNapiClientImpl::GetInstance().BeginAuthentication(8, param, inner);
    EXPECT_EQ(contextId, 9u);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, BeginAuthenticationReportsProxyFailure, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, AuthUser).WillByDefault([](const IpcAuthParamInner &, const IpcRemoteAuthParam &,
        const sptr<IIamCallback> &, uint64_t &contextId) {
        contextId = 0;
        return GENERAL_ERROR;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto inner = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnResult(GENERAL_ERROR, _)).Times(1);
    uint64_t contextId = UserAuthNapiClientImpl::GetInstance().BeginAuthentication(8, MinimalAuthParam(), inner);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, BeginAuthenticationRejectsBadInput, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_EQ(UserAuthNapiClientImpl::GetInstance().BeginAuthentication(8, MinimalAuthParam(), nullptr),
        BAD_CONTEXT_ID);
    EXPECT_CALL(*inner, OnResult(INVALID_PARAMETERS, _)).Times(1);
    AuthParamInner param = MinimalAuthParam();
    param.authTypes.clear();
    EXPECT_EQ(UserAuthNapiClientImpl::GetInstance().BeginAuthentication(8, param, inner), BAD_CONTEXT_ID);
}

HWTEST_F(UserAuthNapiClientTest, BeginWidgetAuthRejectsMissingCallbacks, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(inner, nullptr);
    auto modal = Common::MakeShared<MockUserAuthModalCallback>();
    ASSERT_NE(modal, nullptr);
    SetWidgetParamClientCallback::WidgetParamExt widgetParamExt = {};
    EXPECT_EQ(UserAuthNapiClientImpl::GetInstance().BeginWidgetAuth(8, MinimalAuthParam(), widgetParamExt,
        nullptr, modal), BAD_CONTEXT_ID);
    EXPECT_EQ(UserAuthNapiClientImpl::GetInstance().BeginWidgetAuth(8, MinimalAuthParam(), widgetParamExt,
        inner, nullptr), BAD_CONTEXT_ID);
}

HWTEST_F(UserAuthNapiClientTest, BeginWidgetAuthReportsProxyFailure, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, AuthWidget).WillByDefault([](int32_t, const IpcAuthParamInner &, const IpcWidgetParamInner &,
        const sptr<IIamCallback> &, const sptr<IModalCallback> &, uint64_t &contextId) {
        contextId = 0;
        return GENERAL_ERROR;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto inner = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnResult(GENERAL_ERROR, _)).Times(1);
    auto modal = Common::MakeShared<MockUserAuthModalCallback>();
    ASSERT_NE(modal, nullptr);
    SetWidgetParamClientCallback::WidgetParamExt widgetParamExt = {};
    uint64_t contextId = UserAuthNapiClientImpl::GetInstance().BeginWidgetAuth(8, MinimalAuthParam(), widgetParamExt,
        inner, modal);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, BeginWidgetAuthSucceeds, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, AuthWidget).WillByDefault([](int32_t, const IpcAuthParamInner &authParam,
        const IpcWidgetParamInner &widgetParam, const sptr<IIamCallback> &, const sptr<IModalCallback> &,
        uint64_t &contextId) {
        EXPECT_EQ(authParam.authTypes.size(), 2u);
        EXPECT_EQ(widgetParam.title, "title");
        contextId = 11;
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto inner = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(inner, nullptr);
    auto modal = Common::MakeShared<MockUserAuthModalCallback>();
    ASSERT_NE(modal, nullptr);
    SetWidgetParamClientCallback::WidgetParamExt widgetParamExt = {};
    widgetParamExt.title = "title";
    uint64_t contextId = UserAuthNapiClientImpl::GetInstance().BeginWidgetAuth(8, MinimalAuthParam(), widgetParamExt,
        inner, modal);
    EXPECT_EQ(contextId, 11u);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthNapiClientTest, ResetProxyOnRemoteDied, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, CancelAuthOrIdentify).WillByDefault([](uint64_t, int32_t) {
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    EXPECT_EQ(UserAuthNapiClientImpl::GetInstance().CancelAuthentication(1, 0), SUCCESS);
    ASSERT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);

    IpcClientUtils::ResetObj();
    EXPECT_EQ(UserAuthNapiClientImpl::GetInstance().CancelAuthentication(1, 0), GENERAL_ERROR);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
