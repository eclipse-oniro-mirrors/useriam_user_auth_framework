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

#include "user_access_ctrl_client_test.h"

#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "user_access_ctrl_client.h"
#include "user_access_ctrl_client_impl.h"
#include <gtest/gtest.h>
#include <cstdint>
#include <memory>
#include <vector>
#include "mock_ipc_client_utils.h"
#include "mock_remote_object.h"
#include "mock_user_access_ctrl_client_callback.h"
#include "mock_user_auth_service.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

void UserAccessCtrlClientTest::SetUpTestCase()
{
}

void UserAccessCtrlClientTest::TearDownTestCase()
{
}

void UserAccessCtrlClientTest::SetUp()
{
}

void UserAccessCtrlClientTest::TearDown()
{
    UserAccessCtrlClientImpl::GetInstance().proxy_ = nullptr;
    UserAccessCtrlClientImpl::GetInstance().deathRecipient_ = nullptr;
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAccessCtrlClientTest, UserAccessCtrlClientVerifyAuthToken001, TestSize.Level0)
{
    std::vector<uint8_t> tokenIn;
    uint64_t allowableDuration = 0;
    std::shared_ptr<MockVerifyTokenCallback> testCallback = Common::MakeShared<MockVerifyTokenCallback>();
    EXPECT_NE(testCallback, nullptr);
    UserAccessCtrlClientImpl::GetInstance().VerifyAuthToken(tokenIn, allowableDuration, testCallback);
}

HWTEST_F(UserAccessCtrlClientTest, UserAccessCtrlClientVerifyAuthToken002, TestSize.Level0)
{
    std::vector<uint8_t> testTokenIn;
    uint64_t testAllowableDuration = 0;
    auto testCallback = Common::MakeShared<MockVerifyTokenCallback>();
    EXPECT_NE(testCallback, nullptr);

    auto service = Common::MakeShared<MockUserAuthService>();
    EXPECT_NE(service, nullptr);
    EXPECT_CALL(*service, VerifyAuthToken(_, _, _)).Times(Exactly(1));
    ON_CALL(*service, VerifyAuthToken)
        .WillByDefault(
            [&testTokenIn, &testAllowableDuration, &testCallback]
            (const std::vector<uint8_t> &tokenIn, uint64_t allowableDuration,
                const sptr<IVerifyTokenCallback> &callback) {
                EXPECT_EQ(testTokenIn, tokenIn);
                EXPECT_EQ(testAllowableDuration, allowableDuration);
                return SUCCESS;
            }
        );

    sptr<MockRemoteObject> obj = new MockRemoteObject();
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    CallRemoteObject(service, obj, dr);
    UserAccessCtrlClientImpl::GetInstance().VerifyAuthToken(testTokenIn, testAllowableDuration, testCallback);
    dr->OnRemoteDied(obj);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAccessCtrlClientTest, UserAccessCtrlClientVerifyAuthToken003, TestSize.Level0)
{
    std::vector<uint8_t> tokenIn;
    uint64_t allowableDuration = 0;
    auto testCallback = Common::MakeShared<MockVerifyTokenCallback>();
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcClientUtils::ResetObj();
    UserAccessCtrlClientImpl::GetInstance().VerifyAuthToken(tokenIn, allowableDuration, testCallback);
}

void UserAccessCtrlClientTest::CallRemoteObject(const std::shared_ptr<MockUserAuthService> service,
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

HWTEST_F(UserAccessCtrlClientTest, RedeemScheduledAuthTokenNeedsCallbackAndProxy, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockVerifyTokenCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnResult).Times(0);
    UserAccessCtrlClientImpl::GetInstance().RedeemScheduledAuthToken({}, {}, nullptr);

    IpcClientUtils::ResetObj();
    EXPECT_CALL(*inner, OnResult(GENERAL_ERROR, _)).Times(1);
    UserAccessCtrlClientImpl::GetInstance().RedeemScheduledAuthToken({1}, {2}, inner);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAccessCtrlClientTest, RedeemScheduledAuthTokenSendsWrapper, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, RedeemScheduledAuthToken).WillByDefault([](const std::vector<uint8_t> &challenge,
        const std::vector<uint8_t> &scheduledAuthToken, const sptr<IVerifyTokenCallback> &) {
        EXPECT_THAT(challenge, ElementsAreArray({1, 2}));
        EXPECT_THAT(scheduledAuthToken, ElementsAreArray({3, 4}));
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto inner = Common::MakeShared<MockVerifyTokenCallback>();
    ASSERT_NE(inner, nullptr);
    EXPECT_CALL(*inner, OnResult).Times(0);
    UserAccessCtrlClientImpl::GetInstance().RedeemScheduledAuthToken({1, 2}, {3, 4}, inner);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAccessCtrlClientTest, VerifyAuthTokenReportsProxyNull, TestSize.Level0)
{
    auto inner = Common::MakeShared<MockVerifyTokenCallback>();
    ASSERT_NE(inner, nullptr);
    IpcClientUtils::ResetObj();
    EXPECT_CALL(*inner, OnResult(GENERAL_ERROR, _)).Times(1);
    UserAccessCtrlClientImpl::GetInstance().VerifyAuthToken({1}, 100, inner);
    IpcClientUtils::ResetObj();
}

HWTEST_F(UserAccessCtrlClientTest, ResetProxyOnRemoteDiedRecreatesProxy, TestSize.Level0)
{
    auto service = Common::MakeShared<MockUserAuthService>();
    ASSERT_NE(service, nullptr);
    ON_CALL(*service, RedeemScheduledAuthToken).WillByDefault([](const std::vector<uint8_t> &,
        const std::vector<uint8_t> &, const sptr<IVerifyTokenCallback> &) {
        return SUCCESS;
    });
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(obj, nullptr);
    sptr<IRemoteObject::DeathRecipient> dr(nullptr);
    WireRemoteObject(obj, service, dr);

    auto inner = Common::MakeShared<MockVerifyTokenCallback>();
    ASSERT_NE(inner, nullptr);
    UserAccessCtrlClientImpl::GetInstance().RedeemScheduledAuthToken({}, {}, inner);
    ASSERT_NE(dr, nullptr);
    dr->OnRemoteDied(obj);

    IpcClientUtils::ResetObj();
    EXPECT_CALL(*inner, OnResult(GENERAL_ERROR, _)).Times(1);
    UserAccessCtrlClientImpl::GetInstance().RedeemScheduledAuthToken({}, {}, inner);
    IpcClientUtils::ResetObj();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
