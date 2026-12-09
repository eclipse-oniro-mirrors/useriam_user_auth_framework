/*
 * Copyright (C) 2022-2024 Huawei Device Co., Ltd.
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

#include "user_auth_client_test.h"

#include "accesstoken_kit.h"
#include "iam_ptr.h"
#include "iuser_auth.h"
#include "modal_callback_service.h"
#include "user_auth_client.h"
#include "user_auth_client_impl.h"
#include "mock_remote_auth_client_callback.h"
#include <gtest/gtest.h>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "auth_common.h"
#include "iam_common_defines.h"
#include "mock_ipc_client_utils.h"
#include "system_ability_definition.h"
#include "mock_remote_object.h"
#include "mock_user_auth_client_callback.h"
#include "mock_user_auth_service.h"
#include "system_ability_status_change_stub.h"
#include "user_recognition_service_listener.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

void UserAuthClientTest::SetUpTestCase()
{
}

void UserAuthClientTest::TearDownTestCase()
{
}

void UserAuthClientTest::SetUp()
{
    // Bypass production samgr subscription (EnsureUserRecognitionServiceStatusSubscription).
    UserAuthClientImpl::GetInstance().recognitionServiceStatusSubscribed_ = true;
}

void UserAuthClientTest::TearDown()
{
    UserAuthClientImpl::GetInstance().recognitionService_ = nullptr;
    UserAuthClientImpl::GetInstance().proxy_ = nullptr;
    UserAuthClientImpl::GetInstance().deathRecipient_ = nullptr;
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetEnrolledState001, TestSize.Level0)
{
    AuthType testAuthType = FACE;
    int32_t testApiVersion = 0;
    EnrolledState testEnrolledState = {};

    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClientImpl::GetInstance().GetEnrolledState(testApiVersion, testAuthType, testEnrolledState);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetEnrolledState002, TestSize.Level0)
{
    AuthType testAuthType = FACE;
    int32_t testApiVersion = 0;
    EnrolledState testEnrolledState = {};

    uint16_t credentialDigest = 23962;
    uint16_t credentialCount = 1;

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, GetEnrolledState(_, _, _, _)).Times(1);
    ON_CALL(*service, GetEnrolledState)
        .WillByDefault(
            [&testApiVersion, &testAuthType, &credentialDigest, &credentialCount](int32_t apiVersion, int32_t authType,
            IpcEnrolledState &enrolledState, int32_t &funcResult) {
                EXPECT_EQ(apiVersion, testApiVersion);
                EXPECT_EQ(authType, static_cast<AuthType>(testAuthType));

                enrolledState.credentialDigest = credentialDigest;
                enrolledState.credentialCount = credentialCount;
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    int32_t ret = UserAuthClientImpl::GetInstance().GetEnrolledState(testApiVersion, testAuthType, testEnrolledState);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(testEnrolledState.credentialDigest, credentialDigest);
    EXPECT_EQ(testEnrolledState.credentialCount, credentialCount);

    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetAvailableStatus001, TestSize.Level0)
{
    AuthType testAuthType = FACE;
    AuthTrustLevel testAtl = ATL1;

    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClientImpl::GetInstance().GetAvailableStatus(testAuthType, testAtl);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetAvailableStatus002, TestSize.Level0)
{
    int32_t testApiVersion = 10000;
    AuthType testAuthType = FACE;
    AuthTrustLevel testAtl = ATL1;

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, GetAvailableStatus(_, _, _, _, _)).Times(1);
    ON_CALL(*service, GetAvailableStatus)
        .WillByDefault(
            [&testApiVersion, &testAuthType, &testAtl](int32_t apiVersion, int32_t userId, int32_t authType,
                uint32_t authTrustLevel, int32_t &funcResult) {
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    int32_t ret = UserAuthClientImpl::GetInstance().GetAvailableStatus(testApiVersion, testAuthType, testAtl);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientCheckUserRecognitionCapability001, TestSize.Level0)
{
    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClientImpl::GetInstance().CheckUserRecognitionCapability();
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientCheckUserRecognitionCapability002, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, CheckUserRecognitionCapability).Times(2);
    ON_CALL(*service, CheckUserRecognitionCapability)
        .WillByDefault([](int32_t &checkResult) { checkResult = SUCCESS; return SUCCESS; });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr, 2);

    EXPECT_EQ(UserAuthClientImpl::GetInstance().CheckUserRecognitionCapability(), SUCCESS);
    // capability/permission codes must pass through unchanged (factory maps them to null/201)
    ON_CALL(*service, CheckUserRecognitionCapability)
        .WillByDefault([](int32_t &checkResult) {
            checkResult = DEVICE_CAPABILITY_NOT_SUPPORT;
            return SUCCESS;
        });
    EXPECT_EQ(UserAuthClientImpl::GetInstance().CheckUserRecognitionCapability(), DEVICE_CAPABILITY_NOT_SUPPORT);

    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientNotifyEnterpriseAccountAuthSuccess001, TestSize.Level0)
{
    UserAuthClientImpl::GetInstance().CleanUpResource();
    IpcClientUtils::ResetObj();
    EXPECT_EQ(UserAuthClientImpl::GetInstance().NotifyEnterpriseAccountAuthSuccess(100, "com.example.enterprise",
        Security::AccessToken::TOKEN_HAP), GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientNotifyEnterpriseAccountAuthSuccess002, TestSize.Level0)
{
    UserAuthClientImpl::GetInstance().CleanUpResource();
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, NotifyEnterpriseAccountAuthSuccess(_, _, _, _)).Times(1);
    ON_CALL(*service, NotifyEnterpriseAccountAuthSuccess)
        .WillByDefault(Invoke([](int32_t userId, const std::string &callerName, int32_t callerType,
            int32_t &funcResult) -> int32_t {
            EXPECT_EQ(userId, 100);
            EXPECT_EQ(callerName, "com.example.enterprise");
            EXPECT_EQ(callerType, Security::AccessToken::TOKEN_HAP);
            funcResult = SUCCESS;
            return SUCCESS;
        }));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);

    EXPECT_EQ(UserAuthClientImpl::GetInstance().NotifyEnterpriseAccountAuthSuccess(100, "com.example.enterprise",
        Security::AccessToken::TOKEN_HAP), SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientNotifyEnterpriseAccountAuthSuccess003, TestSize.Level0)
{
    UserAuthClientImpl::GetInstance().CleanUpResource();
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, NotifyEnterpriseAccountAuthSuccess(_, _, _, _)).Times(1);
    ON_CALL(*service, NotifyEnterpriseAccountAuthSuccess)
        .WillByDefault(Invoke([](int32_t, const std::string &, int32_t, int32_t &funcResult) -> int32_t {
            funcResult = CHECK_PERMISSION_FAILED;
            return SUCCESS;
        }));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);

    EXPECT_EQ(UserAuthClientImpl::GetInstance().NotifyEnterpriseAccountAuthSuccess(100, "com.example.enterprise",
        Security::AccessToken::TOKEN_HAP), CHECK_PERMISSION_FAILED);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetProperty001, TestSize.Level0)
{
    int32_t testUserId = 200;
    GetPropertyRequest testRequest = {};

    std::shared_ptr<MockGetPropCallback> testCallback = nullptr;
    UserAuthClient::GetInstance().GetProperty(testUserId, testRequest, testCallback);

    IpcClientUtils::ResetObj();
    testCallback = Common::MakeShared<MockGetPropCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    UserAuthClient::GetInstance().GetProperty(testUserId, testRequest, testCallback);
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetProperty002, TestSize.Level0)
{
    int32_t testUserId = 200;
    GetPropertyRequest testRequest = {};
    testRequest.authType = FACE;
    testRequest.keys = {Attributes::ATTR_RESULT_CODE, Attributes::ATTR_SIGNATURE};

    auto testCallback = Common::MakeShared<MockGetPropCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, GetProperty(_, _, _, _)).Times(1);
    ON_CALL(*service, GetProperty)
        .WillByDefault(
            [&testUserId, &testRequest](int32_t userId, int32_t authType,
                const std::vector<uint32_t> &keys, const sptr<IGetExecutorPropertyCallback> &callback) {
                EXPECT_EQ(userId, testUserId);
                EXPECT_EQ(authType, static_cast<AuthType>(testRequest.authType));
                std::vector<uint32_t> attrkeys;
                attrkeys.resize(testRequest.keys.size());
                std::transform(testRequest.keys.begin(), testRequest.keys.end(), attrkeys.begin(),
                    [](Attributes::AttributeKey key) {
                    return static_cast<uint32_t>(key);
                });

                EXPECT_THAT(keys, ElementsAreArray(attrkeys));
                if (callback != nullptr) {
                    Attributes extraInfo;
                    callback->OnGetExecutorPropertyResult(SUCCESS, extraInfo.Serialize());
                }
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    UserAuthClient::GetInstance().GetProperty(testUserId, testRequest, testCallback);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientSetProperty001, TestSize.Level0)
{
    int32_t testUserId = 200;
    SetPropertyRequest testRequest = {};
    std::shared_ptr<MockSetPropCallback> testCallback = nullptr;
    UserAuthClient::GetInstance().SetProperty(testUserId, testRequest, testCallback);

    IpcClientUtils::ResetObj();
    testCallback = Common::MakeShared<MockSetPropCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    UserAuthClient::GetInstance().SetProperty(testUserId, testRequest, testCallback);
}

HWTEST_F(UserAuthClientTest, UserAuthClientSetProperty002, TestSize.Level0)
{
    int32_t testUserId = 200;
    SetPropertyRequest testRequest = {};
    testRequest.authType = PIN;
    testRequest.mode = PROPERTY_INIT_ALGORITHM;
    EXPECT_EQ(testRequest.attrs.SetInt32Value(static_cast<Attributes::AttributeKey>(testRequest.mode), FAIL), true);
    auto testCallback = Common::MakeShared<MockSetPropCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, SetProperty(_, _, _, _)).Times(1);
    ON_CALL(*service, SetProperty)
        .WillByDefault(
            [&testUserId, &testRequest](int32_t userId, int32_t authType, const std::vector<uint8_t> &attributes,
            const sptr<ISetExecutorPropertyCallback> &callback) {
                EXPECT_EQ(userId, testUserId);
                EXPECT_EQ(authType, static_cast<AuthType>(testRequest.authType));
                if (callback != nullptr) {
                    callback->OnSetExecutorPropertyResult(SUCCESS);
                }
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);

    UserAuthClient::GetInstance().SetProperty(testUserId, testRequest, testCallback);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientBeginNorthAuthentication001, TestSize.Level0)
{
    int32_t testApiVersion = 8;
    std::vector<uint8_t> testChallenge = {1, 2, 3, 4, 3, 2, 1, 0};
    AuthType testAuthType = PIN;
    AuthTrustLevel testAtl = ATL1;
    std::shared_ptr<MockAuthenticationCallback> testCallback = nullptr;
    uint64_t contextId = UserAuthClientImpl::GetInstance().BeginNorthAuthentication(testApiVersion, testChallenge,
        testAuthType, testAtl, testCallback);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);

    IpcClientUtils::ResetObj();
    testCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    contextId = UserAuthClientImpl::GetInstance().BeginNorthAuthentication(testApiVersion, testChallenge,
        testAuthType, testAtl, testCallback);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
}

HWTEST_F(UserAuthClientTest, UserAuthClientBeginNorthAuthentication002, TestSize.Level0)
{
    int32_t testApiVersion = 9;
    std::vector<uint8_t> testChallenge = {1, 2, 3, 4, 3, 2, 1, 0};
    AuthType testAuthType = PIN;
    AuthTrustLevel testAtl = ATL1;
    auto testCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);

    uint64_t testContextId = 15858;

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, Auth(_, _, _, _)).Times(1);
    ON_CALL(*service, Auth)
        .WillByDefault(
            [&testApiVersion, &testChallenge, &testAuthType, &testAtl, &testContextId](int32_t apiVersion,
            const IpcAuthParamInner &ipcAuthParamInner, const sptr<IIamCallback> &callback,
            uint64_t &contextId) {
                EXPECT_EQ(apiVersion, testApiVersion);
                EXPECT_THAT(ipcAuthParamInner.challenge, ElementsAreArray(testChallenge));
                EXPECT_EQ(ipcAuthParamInner.authType, static_cast<AuthType>(testAuthType));
                EXPECT_EQ(ipcAuthParamInner.authTrustLevel, testAtl);
                if (callback != nullptr) {
                    Attributes extraInfo;
                    callback->OnResult(SUCCESS, extraInfo.Serialize());
                }
                contextId = testContextId;
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);

    uint64_t contextId = UserAuthClientImpl::GetInstance().BeginNorthAuthentication(testApiVersion, testChallenge,
        testAuthType, testAtl, testCallback);
    EXPECT_EQ(contextId, testContextId);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientBeginAuthentication001, TestSize.Level0)
{
    AuthParam testAuthParam = {
        .userId = 84548,
        .challenge = {1, 2, 3, 4, 8, 7, 5, 4},
        .authType = PIN,
        .authTrustLevel = ATL1
    };
    std::shared_ptr<MockAuthenticationCallback> testCallback = nullptr;
    uint64_t contextId = UserAuthClient::GetInstance().BeginAuthentication(testAuthParam, testCallback);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);

    IpcClientUtils::ResetObj();
    testCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    contextId = UserAuthClient::GetInstance().BeginAuthentication(testAuthParam, testCallback);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
}

HWTEST_F(UserAuthClientTest, UserAuthClientBeginAuthentication002, TestSize.Level0)
{
    AuthParam testAuthParam = {
        .userId = 84548,
        .challenge = {1, 2, 3, 4, 8, 7, 5, 4},
        .authType = PIN,
        .authTrustLevel = ATL1,
    };
    auto testCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);

    uint64_t testContextId = 15858;

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, AuthUser(_, _, _, _)).Times(1);
    ON_CALL(*service, AuthUser)
        .WillByDefault(
            [&testAuthParam, &testContextId](const IpcAuthParamInner &authParam,
            const IpcRemoteAuthParam &remoteAuthParam, const sptr<IIamCallback> &callback,
            uint64_t &contextId) {
                EXPECT_EQ(authParam.userId, testAuthParam.userId);
                EXPECT_THAT(authParam.challenge, ElementsAreArray(testAuthParam.challenge));
                EXPECT_EQ(authParam.authType, testAuthParam.authType);
                EXPECT_EQ(authParam.authTrustLevel, testAuthParam.authTrustLevel);
                if (callback != nullptr) {
                    Attributes extraInfo;
                    callback->OnResult(SUCCESS, extraInfo.Serialize());
                }
                contextId = testContextId;
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);

    uint64_t contextId = UserAuthClient::GetInstance().BeginAuthentication(testAuthParam, testCallback);
    EXPECT_EQ(contextId, testContextId);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientImplBeginAuthentication001, TestSize.Level0)
{
    std::optional<RemoteAuthParam> remoteAuthParam = {};
    RemoteAuthParam param = {};
    param.verifierNetworkId = "123";
    param.collectorNetworkId = "1233324321423412344134";
    remoteAuthParam = param;
    AuthParam testAuthParam = {
        .userId = 84548,
        .challenge = {1, 2, 3, 4, 8, 7, 5, 4},
        .authType = PIN,
        .authTrustLevel = ATL1,
        .remoteAuthParam = remoteAuthParam
    };
    std::shared_ptr<MockAuthenticationCallback> testCallback = nullptr;
    testCallback = Common::MakeShared<MockAuthenticationCallback>();
    uint64_t contextId = UserAuthClientImpl::GetInstance().BeginAuthentication(testAuthParam, testCallback);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
}

HWTEST_F(UserAuthClientTest, UserAuthClientImplPrepareRemoteAuth, TestSize.Level0)
{
    const std::string networkId = "123";
    std::shared_ptr<PrepareRemoteAuthCallback> testCallback = nullptr;
    uint64_t contextId = UserAuthClientImpl::GetInstance().PrepareRemoteAuth(networkId, testCallback);
    EXPECT_EQ(contextId, 2);
}

HWTEST_F(UserAuthClientTest, UserAuthClientCancelAuthentication001, TestSize.Level0)
{
    uint64_t testContextId = 12345562;

    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClient::GetInstance().CancelAuthentication(testContextId);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientCancelAuthentication002, TestSize.Level0)
{
    uint64_t testContextId = 12345562;
    int32_t testCancelReason = 0;

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, CancelAuthOrIdentify(_, _)).Times(1);
    ON_CALL(*service, CancelAuthOrIdentify)
        .WillByDefault(
            [&testContextId, &testCancelReason](uint64_t contextId, int32_t cancelReason) {
                EXPECT_EQ(contextId, testContextId);
                EXPECT_EQ(cancelReason, testCancelReason);
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);

    int32_t ret = UserAuthClient::GetInstance().CancelAuthentication(testContextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientBeginIdentification_1001, TestSize.Level0)
{
    std::vector<uint8_t> testChallenge = {4, 5, 6, 7, 3, 4, 1, 2};
    AuthType testAuthType = FACE;
    std::shared_ptr<MockIdentificationCallback> testCallback = nullptr;
    uint64_t contextId = UserAuthClient::GetInstance().BeginIdentification(testChallenge, testAuthType, testCallback);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);

    IpcClientUtils::ResetObj();
    testCallback = Common::MakeShared<MockIdentificationCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    contextId = UserAuthClient::GetInstance().BeginIdentification(testChallenge, testAuthType, testCallback);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
}

HWTEST_F(UserAuthClientTest, UserAuthClientBeginIdentification_1002, TestSize.Level0)
{
    std::vector<uint8_t> testChallenge = {4, 5, 6, 7, 3, 4, 1, 2};
    AuthType testAuthType = FACE;
    auto testCallback = Common::MakeShared<MockIdentificationCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);

    uint64_t testContextId = 548781;

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, Identify(_, _, _, _)).Times(1);
    ON_CALL(*service, Identify)
        .WillByDefault(
            [&testChallenge, &testAuthType, &testContextId](const std::vector<uint8_t> &challenge,
                int32_t authType, const sptr<IIamCallback> &callback, uint64_t &contextId) {
                EXPECT_THAT(challenge, ElementsAreArray(testChallenge));
                EXPECT_EQ(authType, static_cast<AuthType>(testAuthType));
                if (callback != nullptr) {
                    Attributes extraInfo;
                    callback->OnResult(SUCCESS, extraInfo.Serialize());
                }
                contextId = testContextId;
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);

    uint64_t contextId = UserAuthClient::GetInstance().BeginIdentification(testChallenge, testAuthType, testCallback);
    EXPECT_EQ(contextId, testContextId);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientCancelIdentification001, TestSize.Level0)
{
    uint64_t testContextId = 1221215;

    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClient::GetInstance().CancelIdentification(testContextId);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientCancelIdentification002, TestSize.Level0)
{
    uint64_t testContextId = 1221215;
    int32_t testCancelReason = 0;

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, CancelAuthOrIdentify(_, _)).Times(1);
    ON_CALL(*service, CancelAuthOrIdentify)
        .WillByDefault(
            [&testContextId, &testCancelReason](uint64_t contextId, int32_t cancelReason) {
                EXPECT_EQ(contextId, testContextId);
                EXPECT_EQ(cancelReason, testCancelReason);
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);

    int32_t ret = UserAuthClient::GetInstance().CancelIdentification(testContextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetVersion001, TestSize.Level0)
{
    IpcClientUtils::ResetObj();
    int32_t version = -1;
    int32_t ret = UserAuthClientImpl::GetInstance().GetVersion(version);
    EXPECT_EQ(ret, GENERAL_ERROR);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetVersion002, TestSize.Level0)
{
    int32_t testVersion = 20000;

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, GetVersion(_)).Times(1);
    ON_CALL(*service, GetVersion)
        .WillByDefault(
            [&testVersion](int32_t &version) {
                version = testVersion;
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    int32_t version;
    int32_t result = UserAuthClientImpl::GetInstance().GetVersion(version);
    EXPECT_EQ(result, SUCCESS);
    EXPECT_EQ(version, testVersion);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetVersion003, TestSize.Level0)
{
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    EXPECT_NE(obj, nullptr);
    EXPECT_CALL(*obj, IsProxyObject()).WillRepeatedly(Return(true));

    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    EXPECT_CALL(*obj, RemoveDeathRecipient(_)).WillRepeatedly(Return(true));
    EXPECT_CALL(*obj, AddDeathRecipient(_))
        .WillOnce(Return(false))
        .WillRepeatedly([&dr](const sptr<IRemoteObject::DeathRecipient> &recipient) {
            dr = recipient;
            return true;
        });

    EXPECT_CALL(*obj, SendRequest(_, _, _, _)).WillRepeatedly(Return(OHOS::NO_ERROR));

    IpcClientUtils::SetObj(obj);

    int32_t version;
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetVersion(version), GENERAL_ERROR);
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetVersion(version), SUCCESS);
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetVersion(version), SUCCESS);

    EXPECT_NE(dr, nullptr);
    sptr<IRemoteObject> remote(nullptr);
    dr->OnRemoteDied(remote);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientBeginWidgetAuth001, TestSize.Level0)
{
    static const int32_t apiVersion = 0;
    WidgetAuthParam authParam;
    WidgetParam widgetParam;
    std::shared_ptr<MockAuthenticationCallback> testCallback = nullptr;
    testCallback = Common::MakeShared<MockAuthenticationCallback>();
    uint64_t widgetAuth = UserAuthClientImpl::GetInstance().BeginWidgetAuth(apiVersion, authParam,
    widgetParam, testCallback);
    EXPECT_EQ(widgetAuth, 0);
    widgetAuth = UserAuthClientImpl::GetInstance().BeginWidgetAuth(authParam, widgetParam, testCallback);
    EXPECT_EQ(widgetAuth, 0);
}

HWTEST_F(UserAuthClientTest, UserAuthClientBeginWidgetAuth002, TestSize.Level0)
{
    static const int32_t apiVersion = 0;
    WidgetAuthParam authParam;
    WidgetParam widgetParam;
    std::shared_ptr<MockAuthenticationCallback> testCallback = nullptr;
    uint64_t widgetAuth = UserAuthClientImpl::GetInstance().BeginWidgetAuth(apiVersion, authParam,
        widgetParam, testCallback);
    EXPECT_EQ(widgetAuth, 0);
}

HWTEST_F(UserAuthClientTest, UserAuthClientBeginWidgetAuth003, TestSize.Level0)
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
                    callback->OnResult(static_cast<int32_t>(ResultCode::SUCCESS), extraInfo.Serialize());
                }
                contextId = testContextId;
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj = new MockRemoteObject();
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    WidgetAuthParam testAuthParam = {};
    testAuthParam.challenge = {0};
    testAuthParam.authTypes = {ALL};
    WidgetParam testWidgetParam = {};
    testWidgetParam.title = "title";
    uint64_t widgetAuth = UserAuthClientImpl::GetInstance().BeginWidgetAuth(testVersion, testAuthParam,
        testWidgetParam, testCallback);
    EXPECT_EQ(widgetAuth, testContextId);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}


HWTEST_F(UserAuthClientTest, UserAuthClientSetWidgetCallback001, TestSize.Level0)
{
    static const int32_t apiVersion = 0;
    auto testCallback = Common::MakeShared<MockIUserAuthWidgetCallback>();
    int32_t widgetCallback = UserAuthClientImpl::GetInstance().SetWidgetCallback(apiVersion, testCallback);
    EXPECT_NE(widgetCallback, SUCCESS);
}

HWTEST_F(UserAuthClientTest, UserAuthClientSetWidgetCallback002, TestSize.Level0)
{
    static const int32_t apiVersion = 0;
    std::shared_ptr<IUserAuthWidgetCallback> testCallback = nullptr;
    int32_t widgetCallback = UserAuthClientImpl::GetInstance().SetWidgetCallback(apiVersion, testCallback);
    EXPECT_EQ(widgetCallback, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientSetWidgetCallback003, TestSize.Level0)
{
    int32_t testVersion = 0;
    auto testCallback = Common::MakeShared<MockIUserAuthWidgetCallback>();
    EXPECT_NE(testCallback, nullptr);

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, RegisterWidgetCallback(_, _)).Times(1);
    ON_CALL(*service, RegisterWidgetCallback)
        .WillByDefault(
            [&testVersion](int32_t version, const sptr<IWidgetCallback> &callback) {
                EXPECT_EQ(version, testVersion);
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj = new MockRemoteObject();
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    uint64_t widgetAuth = UserAuthClientImpl::GetInstance().SetWidgetCallback(testVersion, testCallback);
    EXPECT_EQ(widgetAuth, SUCCESS);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientNotice001, TestSize.Level0)
{
    int32_t notice = UserAuthClientImpl::GetInstance().Notice(NoticeType::WIDGET_NOTICE, "notice");
    EXPECT_NE(notice, SUCCESS);
}

HWTEST_F(UserAuthClientTest, UserAuthClientNotice002, TestSize.Level0)
{
    int32_t notice = UserAuthClientImpl::GetInstance().Notice((enum NoticeType)0, "notice");
    EXPECT_EQ(notice, GENERAL_ERROR);
}

void UserAuthClientTest::CallRemoteObject(const std::shared_ptr<MockUserAuthService> service,
    const sptr<MockRemoteObject> &obj, sptr<IRemoteObject::DeathRecipient> &dr, uint32_t sendRequestTimes)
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
    EXPECT_CALL(*obj, SendRequest(_, _, _, _)).Times(sendRequestTimes);
    ON_CALL(*obj, SendRequest)
        .WillByDefault([service](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            service->OnRemoteRequest(code, data, reply, option);
            return OHOS::NO_ERROR;
        });
}

HWTEST_F(UserAuthClientTest, UserAuthClientRegistUserAuthSuccessEventListener, TestSize.Level0)
{
    std::vector<AuthType> authTypeList;
    authTypeList.push_back(AuthType::PIN);
    authTypeList.push_back(AuthType::FACE);
    authTypeList.push_back(AuthType::FINGERPRINT);

    int32_t ret = UserAuthClientImpl::GetInstance().RegistUserAuthSuccessEventListener(authTypeList, nullptr);
    EXPECT_EQ(ret, INVALID_PARAMETERS);

    auto testCallback = Common::MakeShared<MockAuthSuccessEventListener>();
    ret = UserAuthClientImpl::GetInstance().RegistUserAuthSuccessEventListener(authTypeList, testCallback);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientRegistUserAuthSuccessEventListenerSuccess, TestSize.Level0)
{
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    EXPECT_NE(obj, nullptr);
    IpcClientUtils::SetObj(obj);
    EXPECT_CALL(*obj, IsProxyObject()).WillRepeatedly(Return(true));
    ON_CALL(*obj, SendRequest)
        .WillByDefault([](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            reply.WriteInt32(SUCCESS);
            return OHOS::NO_ERROR;
        });

    std::vector<AuthType> authTypeList = {AuthType::PIN};
    auto testCallback = Common::MakeShared<MockAuthSuccessEventListener>();
    int32_t ret = UserAuthClientImpl::GetInstance().RegistUserAuthSuccessEventListener(authTypeList, testCallback);
    EXPECT_EQ(ret, SUCCESS);

    auto listenerImpl = EventListenerCallbackService::GetInstance();
    int32_t userId = 100;
    int32_t authType = 1;
    int32_t callerType = 1;
    IpcCredChangeEventInfo eventInfo = {};
    listenerImpl->OnNotifyCredChangeEvent(userId, authType, callerType, eventInfo);
    uint32_t ipcCode = 1;
    listenerImpl->CallbackEnter(ipcCode);
    listenerImpl->CallbackExit(ipcCode, SUCCESS);
    ret = UserAuthClientImpl::GetInstance().UnRegistUserAuthSuccessEventListener(testCallback);
    EXPECT_EQ(ret, SUCCESS);
}

HWTEST_F(UserAuthClientTest, UserAuthClientUnRegistUserAuthSuccessEventListener, TestSize.Level0)
{
    int32_t ret = UserAuthClientImpl::GetInstance().UnRegistUserAuthSuccessEventListener(nullptr);
    EXPECT_EQ(ret, INVALID_PARAMETERS);

    auto testCallback = Common::MakeShared<MockAuthSuccessEventListener>();
    ret = UserAuthClientImpl::GetInstance().UnRegistUserAuthSuccessEventListener(testCallback);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientSetGlobalConfigParam001, TestSize.Level0)
{
    GlobalConfigParam param = {};
    int32_t ret = UserAuthClient::GetInstance().SetGlobalConfigParam(param);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientSetGlobalConfigParam002, TestSize.Level0)
{
    GlobalConfigParam param = {};
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);

    param.type = ENABLE_STATUS;
    EXPECT_EQ(UserAuthClient::GetInstance().SetGlobalConfigParam(param), SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetNorthAvailableStatus, TestSize.Level0)
{
    AuthType testAuthType = FACE;
    int32_t testApiVersion = 0;
    AuthTrustLevel testAtl = ATL1;
    int32_t ret = UserAuthClientImpl::GetInstance().GetNorthAvailableStatus(testApiVersion, testAuthType, testAtl);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientInitIpcRemoteAuthParam, TestSize.Level0)
{
    std::optional<RemoteAuthParam> remoteAuthParam = {};
    RemoteAuthParam param = {};
    param.verifierNetworkId = "123";
    param.collectorNetworkId = "1233324321423412344134";
    remoteAuthParam = param;
    IpcRemoteAuthParam ipcRemoteAuthParam = {
        .isHasRemoteAuthParam = true,
    };
    EXPECT_NO_THROW(UserAuthClientImpl::GetInstance().InitIpcRemoteAuthParam(remoteAuthParam, ipcRemoteAuthParam));
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetPropertyById001, TestSize.Level0)
{
    uint64_t testCredentialId = 1;
    std::vector<Attributes::AttributeKey> testKeys;

    std::shared_ptr<MockGetPropCallback> testCallback = nullptr;
    UserAuthClient::GetInstance().GetPropertyById(testCredentialId, testKeys, testCallback);

    IpcClientUtils::ResetObj();
    testCallback = Common::MakeShared<MockGetPropCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    UserAuthClient::GetInstance().GetPropertyById(testCredentialId, testKeys, testCallback);
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetPropertyById002, TestSize.Level0)
{
    uint64_t testCredentialId = 1;
    std::vector<Attributes::AttributeKey> testKeys = {Attributes::ATTR_RESULT_CODE, Attributes::ATTR_SIGNATURE};

    auto testCallback = Common::MakeShared<MockGetPropCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, GetPropertyById(_, _, _)).Times(1);
    ON_CALL(*service, GetPropertyById)
        .WillByDefault(
            [&testCredentialId, &testKeys](uint64_t credentialId, const std::vector<uint32_t> &keys,
            const sptr<IGetExecutorPropertyCallback> &callback) {
                EXPECT_EQ(credentialId, testCredentialId);
                std::vector<uint32_t> attrkeys;
                attrkeys.resize(testKeys.size());
                std::transform(testKeys.begin(), testKeys.end(), attrkeys.begin(), [](Attributes::AttributeKey key) {
                    return static_cast<uint32_t>(key);
                });

                EXPECT_THAT(keys, ElementsAreArray(attrkeys));
                if (callback != nullptr) {
                    Attributes extraInfo;
                    callback->OnGetExecutorPropertyResult(SUCCESS, extraInfo.Serialize());
                }
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    UserAuthClient::GetInstance().GetPropertyById(testCredentialId, testKeys, testCallback);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, QueryReusableAuthResult001, TestSize.Level0)
{
    WidgetAuthParam authParam = {};
    std::vector<uint8_t> token;

    int32_t ret = UserAuthClient::GetInstance().QueryReusableAuthResult(authParam, token);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, QueryReusableAuthResult002, TestSize.Level0)
{
    WidgetAuthParam authParam = {};
    std::vector<uint8_t> token;

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, QueryReusableAuthResult(_, _)).Times(1);
    ON_CALL(*service, QueryReusableAuthResult)
        .WillByDefault(
            [](const IpcAuthParamInner &ipcAuthParamInner, std::vector<uint8_t> &token) {
                static const uint32_t USER_AUTH_TOKEN_LEN = 148;
                token.resize(USER_AUTH_TOKEN_LEN);
                return SUCCESS;
            }
        );
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    int32_t ret = UserAuthClient::GetInstance().QueryReusableAuthResult(authParam, token);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetAuthLockState001, TestSize.Level0)
{
    AuthType testAuthType = FACE;
    IpcClientUtils::ResetObj();
    auto testCallback = Common::MakeShared<MockGetPropCallback>();
    EXPECT_NE(testCallback, nullptr);
    UserAuthClientImpl::GetInstance().GetAuthLockState(testAuthType, testCallback);

    testCallback = nullptr;
    UserAuthClientImpl::GetInstance().GetAuthLockState(testAuthType, testCallback);
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetAuthLockState002, TestSize.Level0)
{
    AuthType testAuthType = FACE;
    auto testCallback = Common::MakeShared<MockGetPropCallback>();
    EXPECT_NE(testCallback, nullptr);
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, GetAuthLockState(_, _))
        .WillRepeatedly(Return(SUCCESS));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    UserAuthClientImpl::GetInstance().GetAuthLockState(testAuthType, testCallback);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetAuthLockState003, TestSize.Level0)
{
    AuthType testAuthType = PIN;
    auto testCallback = Common::MakeShared<MockGetPropCallback>();
    EXPECT_NE(testCallback, nullptr);
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, GetAuthLockState(_, _))
        .WillRepeatedly(Return(FAIL));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    UserAuthClientImpl::GetInstance().GetAuthLockState(testAuthType, testCallback);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientRegisterRemoteAuthCallback001, TestSize.Level0)
{
    std::shared_ptr<RemoteAuthClientCallback> testCallback = nullptr;
    int32_t ret = UserAuthClientImpl::GetInstance().RegisterRemoteAuthCallback(testCallback);
    EXPECT_NE(ret, SUCCESS);
}

HWTEST_F(UserAuthClientTest, UserAuthClientRegisterRemoteAuthCallback002, TestSize.Level0)
{
    IpcClientUtils::ResetObj();
    auto testCallback = Common::MakeShared<MockRemoteAuthClientCallback>();
    EXPECT_NE(testCallback, nullptr);
    int32_t ret = UserAuthClientImpl::GetInstance().RegisterRemoteAuthCallback(testCallback);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientRegisterRemoteAuthCallback003, TestSize.Level0)
{
    auto testCallback = Common::MakeShared<MockRemoteAuthClientCallback>();
    EXPECT_NE(testCallback, nullptr);

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, RegisterRemoteAuthCallback(_)).Times(1);
    ON_CALL(*service, RegisterRemoteAuthCallback)
        .WillByDefault(
            [](const sptr<IRemoteAuthCallback> &remoteAuthCallback) {
                EXPECT_NE(remoteAuthCallback, nullptr);
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    int32_t ret = UserAuthClientImpl::GetInstance().RegisterRemoteAuthCallback(testCallback);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientUnregisterRemoteAuthCallback001, TestSize.Level0)
{
    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClientImpl::GetInstance().UnregisterRemoteAuthCallback();
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientUnregisterRemoteAuthCallback002, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, UnregisterRemoteAuthCallback()).Times(1);
    ON_CALL(*service, UnregisterRemoteAuthCallback)
        .WillByDefault(
            []() {
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    int32_t ret = UserAuthClientImpl::GetInstance().UnregisterRemoteAuthCallback();
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthStubRegistEventListenerDispatch, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, CallbackEnter).WillByDefault(Return(ERR_NONE));
    ON_CALL(*service, CallbackExit).WillByDefault(Return(ERR_NONE));
    ON_CALL(*service, RegistUserAuthSuccessEventListener).WillByDefault(Return(SUCCESS));

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(IUserAuth::GetDescriptor());
    data.WriteRemoteObject(nullptr);

    int32_t ret = service->OnRemoteRequest(
        static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_REGIST_USER_AUTH_SUCCESS_EVENT_LISTENER),
        data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

HWTEST_F(UserAuthClientTest, UserAuthStubUnRegistEventListenerDispatch, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, CallbackEnter).WillByDefault(Return(ERR_NONE));
    ON_CALL(*service, CallbackExit).WillByDefault(Return(ERR_NONE));
    ON_CALL(*service, UnRegistUserAuthSuccessEventListener).WillByDefault(Return(SUCCESS));

    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(IUserAuth::GetDescriptor());
    data.WriteRemoteObject(nullptr);

    int32_t ret = service->OnRemoteRequest(
        static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_UN_REGIST_USER_AUTH_SUCCESS_EVENT_LISTENER),
        data, reply, option);
    EXPECT_EQ(ret, ERR_INVALID_DATA);
}

HWTEST_F(UserAuthClientTest, UserAuthClientSetUserConfigParam001, TestSize.Level0)
{
    GlobalConfigParam param = {};
    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClient::GetInstance().SetUserConfigParam(param);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientSetUserConfigParam002, TestSize.Level0)
{
    GlobalConfigParam param = {};
    param.type = PIN_EXPIRED_PERIOD;
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, SetUserConfigParam(_)).Times(1);
    ON_CALL(*service, SetUserConfigParam).WillByDefault(Return(SUCCESS));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    int32_t ret = UserAuthClient::GetInstance().SetUserConfigParam(param);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetUserConfigParam001, TestSize.Level0)
{
    int32_t userId = 100;
    AuthType authType = PIN;
    GlobalConfigType type = GlobalConfigType::PIN_EXPIRED_PERIOD;
    GlobalConfigValue value = {};
    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClient::GetInstance().GetUserConfigParam(userId, authType, type, value);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetUserConfigParam002, TestSize.Level0)
{
    int32_t userId = 100;
    AuthType authType = PIN;
    GlobalConfigType type = GlobalConfigType::PIN_EXPIRED_PERIOD;
    GlobalConfigValue value = {};
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, GetUserConfigParam(_, _, _, _, _)).Times(1);
    ON_CALL(*service, GetUserConfigParam)
        .WillByDefault([](int32_t userID, int32_t authType, int32_t type,
            IpcGlobalConfigValue &ipcGlobalConfigValue, int32_t &funcResult) {
            funcResult = SUCCESS;
            return SUCCESS;
        });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    int32_t ret = UserAuthClient::GetInstance().GetUserConfigParam(userId, authType, type, value);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetUserRecognitionResult001, TestSize.Level0)
{
    UserRecognitionResult result = {};
    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClient::GetInstance().GetUserRecognitionResult(result);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientGetUserRecognitionResult002, TestSize.Level0)
{
    UserRecognitionResult result = {};
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, GetUserRecognitionResult(_, _)).Times(1);
    ON_CALL(*service, GetUserRecognitionResult)
        .WillByDefault([](IpcUserRecognitionResult &ipcResult, int32_t &funcResult) {
            funcResult = SUCCESS;
            return SUCCESS;
        });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    int32_t ret = UserAuthClient::GetInstance().GetUserRecognitionResult(result);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, UserAuthClientRegisterUserRecognitionEventListener001, TestSize.Level0)
{
    int32_t ret = UserAuthClientImpl::GetInstance().RegisterUserRecognitionEventListener(nullptr);
    EXPECT_EQ(ret, INVALID_PARAMETERS);

    auto listener = Common::MakeShared<MockUserRecognitionEventListener>();
    EXPECT_NE(listener, nullptr);
    IpcClientUtils::ResetObj();
    ret = UserAuthClientImpl::GetInstance().RegisterUserRecognitionEventListener(listener);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientRegisterUserRecognitionEventListener002, TestSize.Level0)
{
    auto &impl = UserAuthClientImpl::GetInstance();
    impl.recognitionServiceStatusSubscribed_ = true; // bypass samgr subscription in UT
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, RegisterUserRecognitionEventListener(_)).Times(1);
    ON_CALL(*service, RegisterUserRecognitionEventListener).WillByDefault(Return(SUCCESS));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    auto listener = Common::MakeShared<MockUserRecognitionEventListener>();
    EXPECT_NE(listener, nullptr);
    int32_t ret = impl.RegisterUserRecognitionEventListener(listener);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
    // reset singleton state to avoid leaking across tests
    impl.recognitionService_ = nullptr;
    impl.recognitionServiceStatusSubscribed_ = false;
}

HWTEST_F(UserAuthClientTest, UserAuthClientUnregisterUserRecognitionEventListener001, TestSize.Level0)
{
    int32_t ret = UserAuthClientImpl::GetInstance().UnregisterUserRecognitionEventListener(nullptr);
    EXPECT_EQ(ret, INVALID_PARAMETERS);

    auto listener = Common::MakeShared<MockUserRecognitionEventListener>();
    EXPECT_NE(listener, nullptr);
    ret = UserAuthClientImpl::GetInstance().UnregisterUserRecognitionEventListener(listener);
    EXPECT_EQ(ret, SUCCESS);
}

HWTEST_F(UserAuthClientTest, UserAuthClientUnregisterUserRecognitionEventListener002, TestSize.Level0)
{
    auto &impl = UserAuthClientImpl::GetInstance();
    impl.recognitionServiceStatusSubscribed_ = true; // bypass samgr subscription in UT
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, RegisterUserRecognitionEventListener(_)).Times(1);
    ON_CALL(*service, RegisterUserRecognitionEventListener).WillByDefault(Return(SUCCESS));
    EXPECT_CALL(*service, UnregisterUserRecognitionEventListener(_)).Times(1);
    ON_CALL(*service, UnregisterUserRecognitionEventListener).WillByDefault(Return(SUCCESS));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr, 2);
    auto listener = Common::MakeShared<MockUserRecognitionEventListener>();
    EXPECT_NE(listener, nullptr);
    int32_t ret = impl.RegisterUserRecognitionEventListener(listener);
    EXPECT_EQ(ret, SUCCESS);
    ret = impl.UnregisterUserRecognitionEventListener(listener);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
    // reset singleton state to avoid leaking across tests
    impl.recognitionServiceStatusSubscribed_ = false;
}

HWTEST_F(UserAuthClientTest, UserAuthClientPrepareRemoteAuth001, TestSize.Level0)
{
    const std::string networkId = "123";
    auto callback = Common::MakeShared<MockPrepareRemoteAuthCallback>();
    EXPECT_NE(callback, nullptr);
    EXPECT_CALL(*callback, OnResult(_)).Times(1);
    IpcClientUtils::ResetObj();
    int32_t ret = UserAuthClientImpl::GetInstance().PrepareRemoteAuth(networkId, callback);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, UserAuthClientPrepareRemoteAuth002, TestSize.Level0)
{
    const std::string networkId = "123";
    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, PrepareRemoteAuth(_, _)).Times(1);
    ON_CALL(*service, PrepareRemoteAuth).WillByDefault(Return(SUCCESS));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    auto callback = Common::MakeShared<MockPrepareRemoteAuthCallback>();
    EXPECT_NE(callback, nullptr);
    int32_t ret = UserAuthClientImpl::GetInstance().PrepareRemoteAuth(networkId, callback);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

namespace {
constexpr size_t KEY_COUNT_OVER_LIMIT = 513; // upper limit 512 plus one
constexpr int32_t TEST_NORTH_API_VERSION = 8;
constexpr int32_t TEST_NORTH_USER_ID = 100;
constexpr int32_t TEST_OTHER_USER_ID = 55;
constexpr int32_t USER_AUTH_SA_ID = SUBSYS_USERIAM_SYS_ABILITY_USERAUTH;
constexpr int32_t FACE_TIP_MAX = static_cast<int32_t>(FACE_AUTH_TIP_MAX);
constexpr int32_t FINGERPRINT_TIP_MAX = static_cast<int32_t>(FINGERPRINT_AUTH_TIP_MAX);

// The stand-in reports itself as a proxy, so the client takes the
// RunOnResidentSync branch and marshals every call through SendRequest.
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

// Hands the service stub itself to the client: it is not a proxy, so
// iface_cast returns the stub and the client calls it in-process without
// marshalling (the direct-call branch of the client helpers).
void WireLocalStub(const sptr<MockUserAuthService> &service)
{
    IpcClientUtils::SetObj(service->AsObject());
}
} // namespace

HWTEST_F(UserAuthClientTest, NorthAcquireInfoSkipsUndefinedTips, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnAcquireInfo).Times(0);
    EXPECT_CALL(*inner, OnResult).Times(0);

    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, Auth).WillByDefault([](int32_t, const IpcAuthParamInner &,
        const sptr<IIamCallback> &callback, uint64_t &contextId) {
        if (callback != nullptr) {
            Attributes extraInfo;
            callback->OnAcquireInfo(AuthType::FACE, 0, extraInfo.Serialize());
            callback->OnAcquireInfo(AuthType::FACE, FACE_TIP_MAX + 1, extraInfo.Serialize());
            callback->OnAcquireInfo(AuthType::FINGERPRINT, FINGERPRINT_TIP_MAX + 1, extraInfo.Serialize());
        }
        contextId = 1;
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    uint64_t contextId = UserAuthClientImpl::GetInstance().BeginNorthAuthentication(TEST_NORTH_API_VERSION,
        {1, 2, 3, 4}, AuthType::FACE, ATL1, inner);
    EXPECT_EQ(contextId, 1u);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, NorthAcquireInfoForwardsValidTips, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnAcquireInfo).Times(3);
    EXPECT_CALL(*inner, OnResult).Times(1);

    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, Auth).WillByDefault([](int32_t, const IpcAuthParamInner &,
        const sptr<IIamCallback> &callback, uint64_t &contextId) {
        if (callback != nullptr) {
            Attributes extraInfo;
            callback->OnAcquireInfo(AuthType::FACE, FACE_TIP_MAX, extraInfo.Serialize());
            callback->OnAcquireInfo(AuthType::FINGERPRINT, 0, extraInfo.Serialize());
            callback->OnAcquireInfo(AuthType::PIN, 999, extraInfo.Serialize());
            callback->OnResult(SUCCESS, extraInfo.Serialize());
        }
        contextId = 2;
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    uint64_t contextId = UserAuthClientImpl::GetInstance().BeginNorthAuthentication(TEST_NORTH_API_VERSION,
        {1, 2, 3, 4}, AuthType::PIN, ATL1, inner);
    EXPECT_EQ(contextId, 2u);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, GetPropertyRejectsBadKeyCount, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockGetPropCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnResult(INVALID_PARAMETERS, _)).Times(2);

    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    EXPECT_CALL(*service, GetProperty).Times(0);
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    GetPropertyRequest request = {};
    request.authType = AuthType::FACE;
    UserAuthClientImpl::GetInstance().GetProperty(TEST_NORTH_USER_ID, request, inner);

    request.keys.assign(KEY_COUNT_OVER_LIMIT, Attributes::ATTR_RESULT);
    UserAuthClientImpl::GetInstance().GetProperty(TEST_NORTH_USER_ID, request, inner);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, GetPropertyReportsProxyFailure, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockGetPropCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnResult(GENERAL_ERROR, _)).Times(1);

    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, GetProperty).WillByDefault(Return(GENERAL_ERROR));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    GetPropertyRequest request = {};
    request.authType = AuthType::FACE;
    request.keys = { Attributes::ATTR_RESULT };
    UserAuthClientImpl::GetInstance().GetProperty(TEST_NORTH_USER_ID, request, inner);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, GetPropertyByIdRejectsBadKeyCount, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockGetPropCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnResult(INVALID_PARAMETERS, _)).Times(2);

    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    EXPECT_CALL(*service, GetPropertyById).Times(0);
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    UserAuthClientImpl::GetInstance().GetPropertyById(TEST_OTHER_USER_ID, {}, inner);
    UserAuthClientImpl::GetInstance().GetPropertyById(TEST_OTHER_USER_ID,
        std::vector<Attributes::AttributeKey>(KEY_COUNT_OVER_LIMIT, Attributes::ATTR_RESULT), inner);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, GetPropertyByIdReportsProxyFailure, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockGetPropCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnResult(GENERAL_ERROR, _)).Times(1);

    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, GetPropertyById).WillByDefault(Return(GENERAL_ERROR));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    UserAuthClientImpl::GetInstance().GetPropertyById(TEST_OTHER_USER_ID, { Attributes::ATTR_RESULT }, inner);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, SetPropertyBothOutcomes, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, SetProperty).WillByDefault(Return(SUCCESS));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto inner = Common::MakeShared<MockSetPropCallback>();
    ASSERT_NE(inner, nullptr);
    SetPropertyRequest request = {};
    request.authType = AuthType::PIN;
    EXPECT_TRUE(request.attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, {0x01, 0x02}));
    UserAuthClientImpl::GetInstance().SetProperty(100, request, inner);

    ON_CALL(*service, SetProperty).WillByDefault(Return(GENERAL_ERROR));
    EXPECT_CALL(*inner, OnResult(GENERAL_ERROR, _)).Times(1);
    UserAuthClientImpl::GetInstance().SetProperty(100, request, inner);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, GetAvailableStatusDirectCallPath, TestSize.Level0)
{
    sptr<MockUserAuthService> service = new MockUserAuthService();
    ON_CALL(*service, GetAvailableStatus).WillByDefault([](int32_t, int32_t, int32_t, uint32_t,
        int32_t &funcResult) {
        funcResult = SUCCESS;
        return SUCCESS;
    });
    WireLocalStub(service);

    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetAvailableStatus(100, AuthType::FACE, ATL1), SUCCESS);
}

HWTEST_F(UserAuthClientTest, GetAvailableStatusReportsServiceAndIpcFailure, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, GetAvailableStatus).WillByDefault([](int32_t, int32_t, int32_t, uint32_t,
        int32_t &funcResult) {
        funcResult = NOT_ENROLLED;
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetAvailableStatus(100, AuthType::FACE, ATL1), NOT_ENROLLED);

    ON_CALL(*service, GetAvailableStatus).WillByDefault([](int32_t, int32_t, int32_t, uint32_t,
        int32_t &funcResult) {
        funcResult = SUCCESS;
        return IPC_ERROR;
    });
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetAvailableStatus(100, AuthType::FACE, ATL1), GENERAL_ERROR);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, GetEnrolledStateDirectCallAndFailures, TestSize.Level0)
{
    sptr<MockUserAuthService> service = new MockUserAuthService();
    ON_CALL(*service, GetEnrolledState).WillByDefault([](int32_t, int32_t, IpcEnrolledState &enrolledState,
        int32_t &funcResult) {
        enrolledState.credentialDigest = 123;
        enrolledState.credentialCount = 2;
        funcResult = SUCCESS;
        return SUCCESS;
    });
    WireLocalStub(service);

    EnrolledState state = {};
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetEnrolledState(8, AuthType::FACE, state), SUCCESS);
    EXPECT_EQ(state.credentialDigest, 123);
    EXPECT_EQ(state.credentialCount, 2u);

    ON_CALL(*service, GetEnrolledState).WillByDefault([](int32_t, int32_t, IpcEnrolledState &,
        int32_t &funcResult) {
        funcResult = NOT_ENROLLED;
        return SUCCESS;
    });
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetEnrolledState(8, AuthType::FACE, state), NOT_ENROLLED);

    ON_CALL(*service, GetEnrolledState).WillByDefault([](int32_t, int32_t, IpcEnrolledState &,
        int32_t &funcResult) {
        funcResult = SUCCESS;
        return IPC_ERROR;
    });
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetEnrolledState(8, AuthType::FACE, state), GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, GetVersionDirectCallPath, TestSize.Level0)
{
    sptr<MockUserAuthService> service = new MockUserAuthService();
    ON_CALL(*service, GetVersion).WillByDefault([](int32_t &version) {
        version = 2;
        return SUCCESS;
    });
    WireLocalStub(service);

    int32_t version = 0;
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetVersion(version), SUCCESS);
    EXPECT_EQ(version, 2);
}

HWTEST_F(UserAuthClientTest, ResetProxyOnRemoteDiedRecreatesProxy, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, GetVersion).WillByDefault([](int32_t &version) {
        version = 1;
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    int32_t version = 0;
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetVersion(version), SUCCESS);
    ASSERT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);

    IpcClientUtils::ResetObj();
    EXPECT_EQ(UserAuthClientImpl::GetInstance().GetVersion(version), GENERAL_ERROR);
}

HWTEST_F(UserAuthClientTest, RecognitionRegisterUnregisterLifecycle, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, RegisterUserRecognitionEventListener).WillByDefault(Return(SUCCESS));
    ON_CALL(*service, UnregisterUserRecognitionEventListener).WillByDefault(Return(SUCCESS));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto listener = Common::MakeShared<MockUserRecognitionEventListener>();
    ASSERT_NE(listener, nullptr);
    auto second = Common::MakeShared<MockUserRecognitionEventListener>();
    ASSERT_NE(second, nullptr);

    auto &client = UserAuthClientImpl::GetInstance();
    EXPECT_EQ(client.RegisterUserRecognitionEventListener(listener), SUCCESS);
    EXPECT_EQ(client.RegisterUserRecognitionEventListener(second), SUCCESS);

    // Removing one of two listeners keeps the service registered.
    EXPECT_EQ(client.UnregisterUserRecognitionEventListener(listener), SUCCESS);
    // Removing the last one unregisters the service from the remote.
    EXPECT_EQ(client.UnregisterUserRecognitionEventListener(second), SUCCESS);
    // Unregister without any listener is an idempotent success.
    EXPECT_EQ(client.UnregisterUserRecognitionEventListener(second), SUCCESS);
    EXPECT_EQ(client.UnregisterUserRecognitionEventListener(nullptr), INVALID_PARAMETERS);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, RecognitionRegisterRejectsServiceFailure, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, RegisterUserRecognitionEventListener).WillByDefault(Return(GENERAL_ERROR));
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto listener = Common::MakeShared<MockUserRecognitionEventListener>();
    ASSERT_NE(listener, nullptr);
    EXPECT_EQ(UserAuthClientImpl::GetInstance().RegisterUserRecognitionEventListener(listener), GENERAL_ERROR);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAuthClientTest, ServiceListenerReactsToSaChanges, TestSize.Level0)
{
    auto &client = UserAuthClientImpl::GetInstance();

    // Service add/remove with no local listener: both listeners just log.
    sptr<UserRecognitionServiceListener> saListener(new UserRecognitionServiceListener());
    ASSERT_NE(saListener, nullptr);
    saListener->OnAddSystemAbility(USER_AUTH_SA_ID + 1, "device");
    saListener->OnRemoveSystemAbility(USER_AUTH_SA_ID + 1, "device");

    // With no remote object the re-register is skipped.
    saListener->OnAddSystemAbility(USER_AUTH_SA_ID, "device");
    saListener->OnRemoveSystemAbility(USER_AUTH_SA_ID, "device");

    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    EXPECT_CALL(*service, RegisterUserRecognitionEventListener).Times(2);
    ON_CALL(*service, RegisterUserRecognitionEventListener).WillByDefault([](const sptr<IUserRecognitionCallback> &) {
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto listener = Common::MakeShared<MockUserRecognitionEventListener>();
    ASSERT_NE(listener, nullptr);
    EXPECT_EQ(client.RegisterUserRecognitionEventListener(listener), SUCCESS);

    // Re-register on service add (fires ClearLatestResult + RegisterUserRecognitionEventListener,
    // no notification), and the removal notification, which falls back to an uncertain result.
    EXPECT_CALL(*listener, OnUserRecognitionEvent(_)).Times(1);
    ON_CALL(*listener, OnUserRecognitionEvent).WillByDefault([](const UserRecognitionResult &result) {
        EXPECT_EQ(result.status, UserRecognitionStatus::UNCERTAIN);
    });
    saListener->OnAddSystemAbility(USER_AUTH_SA_ID, "device");
    saListener->OnRemoveSystemAbility(USER_AUTH_SA_ID, "device");
    IpcClientUtils::ResetObj();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
