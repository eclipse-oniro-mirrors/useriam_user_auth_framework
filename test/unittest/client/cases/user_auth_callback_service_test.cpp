/*
 * Copyright (C) 2022 Huawei Device Co., Ltd.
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

#include "user_auth_callback_service_test.h"

#include "user_auth_callback_service.h"
#include "iam_ptr.h"
#include "mock_user_auth_client_callback.h"
#include "mock_user_auth_modal_inner_callback.h"
#include <gtest/gtest.h>
#include <cstdint>
#include <memory>
#include <vector>
#include "callback_manager.h"
#include "mock_user_auth_modal_callback.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

void UserAuthCallbackServiceTest::SetUpTestCase()
{
}

void UserAuthCallbackServiceTest::TearDownTestCase()
{
}

void UserAuthCallbackServiceTest::SetUp()
{
}

void UserAuthCallbackServiceTest::TearDown()
{
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest001, TestSize.Level0)
{
    int32_t testResult = FAIL;
    Attributes testExtraInfo;

    int32_t testModule = 52334;
    int32_t testAcquireInfo = 57845;

    std::shared_ptr<AuthenticationCallback> authCallback = nullptr;
    auto service = Common::MakeShared<UserAuthCallbackService>(authCallback);
    EXPECT_NE(service, nullptr);
    service->OnResult(testResult, testExtraInfo.Serialize());
    service->OnAcquireInfo(testModule, testAcquireInfo, testExtraInfo.Serialize());
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest002, TestSize.Level0)
{
    int32_t testResult = FAIL;
    Attributes testExtraInfo;

    int32_t testModule = 52334;
    int32_t testAcquireInfo = 57845;

    auto authCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_NE(authCallback, nullptr);
    EXPECT_CALL(*authCallback, OnResult(_, _)).Times(1);
    ON_CALL(*authCallback, OnResult)
        .WillByDefault(
            [&testResult](int32_t result, const Attributes &extraInfo) {
                EXPECT_EQ(result, testResult);
            }
        );
    EXPECT_CALL(*authCallback, OnAcquireInfo(_, _, _)).Times(1);
    ON_CALL(*authCallback, OnAcquireInfo)
        .WillByDefault(
            [&testModule, &testAcquireInfo](int32_t module, uint32_t acquireInfo, const Attributes &extraInfo) {
                EXPECT_EQ(module, testModule);
                EXPECT_EQ(acquireInfo, testAcquireInfo);
            }
        );
    auto service = Common::MakeShared<UserAuthCallbackService>(authCallback);
    EXPECT_NE(service, nullptr);
    service->OnResult(testResult, testExtraInfo.Serialize());
    service->OnAcquireInfo(testModule, testAcquireInfo, testExtraInfo.Serialize());
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest003, TestSize.Level0)
{
    int32_t testResult = FAIL;
    Attributes testExtraInfo;

    int32_t testModule = 52334;
    int32_t testAcquireInfo = 57845;

    auto identifyCallback = Common::MakeShared<MockIdentificationCallback>();
    EXPECT_NE(identifyCallback, nullptr);
    EXPECT_CALL(*identifyCallback, OnResult(_, _)).Times(1);
    ON_CALL(*identifyCallback, OnResult)
        .WillByDefault(
            [&testResult](int32_t result, const Attributes &extraInfo) {
                EXPECT_EQ(result, testResult);
            }
        );
    EXPECT_CALL(*identifyCallback, OnAcquireInfo(_, _, _)).Times(1);
    ON_CALL(*identifyCallback, OnAcquireInfo)
        .WillByDefault(
            [&testModule, &testAcquireInfo](int32_t module, uint32_t acquireInfo, const Attributes &extraInfo) {
                EXPECT_EQ(module, testModule);
                EXPECT_EQ(acquireInfo, testAcquireInfo);
            }
        );
    auto service = Common::MakeShared<UserAuthCallbackService>(identifyCallback);
    EXPECT_NE(service, nullptr);
    service->OnResult(testResult, testExtraInfo.Serialize());
    service->OnAcquireInfo(testModule, testAcquireInfo, testExtraInfo.Serialize());
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest004, TestSize.Level0)
{
    int32_t testResult = FAIL;
    Attributes testExtraInfo;

    auto authCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_NE(authCallback, nullptr);
    EXPECT_CALL(*authCallback, OnResult(_, _)).Times(1);
    ON_CALL(*authCallback, OnResult)
        .WillByDefault(
            [&testResult](int32_t result, const Attributes &extraInfo) {
                EXPECT_EQ(result, testResult);
            }
        );
    auto service = Common::MakeShared<UserAuthCallbackService>(authCallback);
    EXPECT_NE(service, nullptr);
    service->OnResult(testResult, testExtraInfo.Serialize());
    service->OnResult(testResult, testExtraInfo.Serialize());
}

void UserAuthCallbackServiceTest::OnAcquireInfoForWait(int32_t testAcquireInfo,
    const std::shared_ptr<UserAuthModalInnerCallback> &modalInnerCallback)
{
    int32_t testResult = FAIL;
    Attributes testExtraInfo;
    int32_t testModule = 52334;

    auto authCallback = Common::MakeShared<MockAuthenticationCallback>();
    EXPECT_NE(authCallback, nullptr);
    EXPECT_CALL(*authCallback, OnResult(_, _)).Times(1);

    EXPECT_CALL(*authCallback, OnAcquireInfo(_, _, _)).Times(1);
    ON_CALL(*authCallback, OnAcquireInfo)
        .WillByDefault(
            [&testModule, &testAcquireInfo](int32_t module, uint32_t acquireInfo, const Attributes &extraInfo) {
                EXPECT_EQ(module, testModule);
                EXPECT_EQ(acquireInfo, testAcquireInfo);
            }
        );
    auto service = Common::MakeShared<UserAuthCallbackService>(authCallback, modalInnerCallback);
    EXPECT_NE(service, nullptr);
    service->OnResult(testResult, testExtraInfo.Serialize());
    service->OnAcquireInfo(testModule, testAcquireInfo, testExtraInfo.Serialize());
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest0051, TestSize.Level0)
{
    int32_t testAcquireInfo = 6;

    auto modalInnerCallback = Common::MakeShared<MockUserAuthModalInnerCallback>();
    EXPECT_NE(modalInnerCallback, nullptr);
    EXPECT_CALL(*modalInnerCallback, IsModalInit()).WillRepeatedly(Return(true));
    EXPECT_CALL(*modalInnerCallback, IsModalDestroy()).WillRepeatedly(Return(false));

    OnAcquireInfoForWait(testAcquireInfo, modalInnerCallback);
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest0052, TestSize.Level0)
{
    int32_t testAcquireInfo = 6;

    auto modalInnerCallback = Common::MakeShared<MockUserAuthModalInnerCallback>();
    EXPECT_NE(modalInnerCallback, nullptr);
    EXPECT_CALL(*modalInnerCallback, IsModalInit()).WillRepeatedly(Return(false));
    EXPECT_CALL(*modalInnerCallback, IsModalDestroy()).WillRepeatedly(Return(true));

    OnAcquireInfoForWait(testAcquireInfo, modalInnerCallback);
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest0053, TestSize.Level0)
{
    int32_t testAcquireInfo = 6;

    auto modalInnerCallback = Common::MakeShared<MockUserAuthModalInnerCallback>();
    EXPECT_NE(modalInnerCallback, nullptr);
    EXPECT_CALL(*modalInnerCallback, IsModalInit()).WillRepeatedly(Return(true));
    EXPECT_CALL(*modalInnerCallback, IsModalDestroy()).WillRepeatedly(Return(true));

    OnAcquireInfoForWait(testAcquireInfo, modalInnerCallback);
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest0054, TestSize.Level0)
{
    int32_t testAcquireInfo = 6;

    auto modalInnerCallback = Common::MakeShared<MockUserAuthModalInnerCallback>();
    EXPECT_NE(modalInnerCallback, nullptr);
    EXPECT_CALL(*modalInnerCallback, IsModalInit()).WillRepeatedly(Return(false));
    EXPECT_CALL(*modalInnerCallback, IsModalDestroy()).WillRepeatedly(Return(false));

    OnAcquireInfoForWait(testAcquireInfo, modalInnerCallback);
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest0055, TestSize.Level0)
{
    int32_t testAcquireInfo = 57845;
    auto modalInnerCallback = Common::MakeShared<MockUserAuthModalInnerCallback>();
    EXPECT_NE(modalInnerCallback, nullptr);
    EXPECT_CALL(*modalInnerCallback, IsModalInit()).WillRepeatedly(Return(true));
    EXPECT_CALL(*modalInnerCallback, IsModalDestroy()).WillRepeatedly(Return(false));
    OnAcquireInfoForWait(testAcquireInfo, modalInnerCallback);
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest0056, TestSize.Level0)
{
    int32_t testAcquireInfo = 57845;

    auto modalInnerCallback = Common::MakeShared<MockUserAuthModalInnerCallback>();
    EXPECT_NE(modalInnerCallback, nullptr);
    EXPECT_CALL(*modalInnerCallback, IsModalInit()).WillRepeatedly(Return(false));
    EXPECT_CALL(*modalInnerCallback, IsModalDestroy()).WillRepeatedly(Return(true));

    OnAcquireInfoForWait(testAcquireInfo, modalInnerCallback);
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest0057, TestSize.Level0)
{
    int32_t testAcquireInfo = 57845;

    auto modalInnerCallback = Common::MakeShared<MockUserAuthModalInnerCallback>();
    EXPECT_NE(modalInnerCallback, nullptr);
    EXPECT_CALL(*modalInnerCallback, IsModalInit()).WillRepeatedly(Return(true));
    EXPECT_CALL(*modalInnerCallback, IsModalDestroy()).WillRepeatedly(Return(true));

    OnAcquireInfoForWait(testAcquireInfo, modalInnerCallback);
}

HWTEST_F(UserAuthCallbackServiceTest, UserAuthCallbackServiceTest0058, TestSize.Level0)
{
    int32_t testAcquireInfo = 57845;

    auto modalInnerCallback = Common::MakeShared<MockUserAuthModalInnerCallback>();
    EXPECT_NE(modalInnerCallback, nullptr);
    EXPECT_CALL(*modalInnerCallback, IsModalInit()).WillRepeatedly(Return(false));
    EXPECT_CALL(*modalInnerCallback, IsModalDestroy()).WillRepeatedly(Return(false));

    OnAcquireInfoForWait(testAcquireInfo, modalInnerCallback);
}

HWTEST_F(UserAuthCallbackServiceTest, GetExecutorPropertyCallbackServiceTest001, TestSize.Level0)
{
    int32_t testResult = FAIL;
    Attributes testAttr;

    std::shared_ptr<GetPropCallback> getPropCallback = nullptr;
    auto service = Common::MakeShared<GetExecutorPropertyCallbackService>(getPropCallback);
    EXPECT_NE(service, nullptr);
    service->OnGetExecutorPropertyResult(testResult, testAttr.Serialize());
}

HWTEST_F(UserAuthCallbackServiceTest, GetExecutorPropertyCallbackServiceTest002, TestSize.Level0)
{
    int32_t testResult = FAIL;
    Attributes testAttr;

    auto getPropCallback = Common::MakeShared<MockGetPropCallback>();
    EXPECT_NE(getPropCallback, nullptr);
    EXPECT_CALL(*getPropCallback, OnResult(_, _)).Times(1);
    ON_CALL(*getPropCallback, OnResult)
        .WillByDefault(
            [&testResult](int32_t result, const Attributes &extraInfo) {
                EXPECT_EQ(result, testResult);
            }
        );
    auto service = Common::MakeShared<GetExecutorPropertyCallbackService>(getPropCallback);
    EXPECT_NE(service, nullptr);
    service->OnGetExecutorPropertyResult(testResult, testAttr.Serialize());
}

HWTEST_F(UserAuthCallbackServiceTest, SetExecutorPropertyCallbackServiceTest001, TestSize.Level0)
{
    int32_t testResult = FAIL;

    std::shared_ptr<SetPropCallback> setPropCallback = nullptr;
    auto service = Common::MakeShared<SetExecutorPropertyCallbackService>(setPropCallback);
    EXPECT_NE(service, nullptr);
    service->OnSetExecutorPropertyResult(testResult);
}

HWTEST_F(UserAuthCallbackServiceTest, SetExecutorPropertyCallbackServiceTest002, TestSize.Level0)
{
    int32_t testResult = FAIL;

    auto setPropCallback = Common::MakeShared<MockSetPropCallback>();
    EXPECT_NE(setPropCallback, nullptr);
    EXPECT_CALL(*setPropCallback, OnResult(_, _)).Times(1);
    ON_CALL(*setPropCallback, OnResult)
        .WillByDefault(
            [&testResult](int32_t result, const Attributes &extraInfo) {
                EXPECT_EQ(result, testResult);
            }
        );
    auto service = Common::MakeShared<SetExecutorPropertyCallbackService>(setPropCallback);
    EXPECT_NE(service, nullptr);
    service->OnSetExecutorPropertyResult(testResult);
}

namespace {
// OnServiceDeath runs every action registered by live callback services; each
// test destroys its services in scope so no foreign action fires.
void RunDeathActions()
{
    CallbackManager::GetInstance().OnServiceDeath();
}

Attributes EmptyAttrs()
{
    return Attributes(std::vector<uint8_t>());
}
} // namespace

HWTEST_F(UserAuthCallbackServiceTest, DestroyedServiceDeliversNothingOnDeath, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnResult).Times(0);
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(impl));
    ASSERT_NE(service, nullptr);
    // Destroying the service unregisters its death action, so the death run delivers nothing.
    service = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, DeathActionDeliversDefaultResultOnce, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnResult(GENERAL_ERROR, _)).Times(1);
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(impl));
    ASSERT_NE(service, nullptr);
    RunDeathActions();
    RunDeathActions();
    service = nullptr;
}

HWTEST_F(UserAuthCallbackServiceTest, OnResultIgnoresDuplicates, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnResult(_, _)).Times(1);
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(impl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnResult(SUCCESS, EmptyAttrs().Serialize()), SUCCESS);
    EXPECT_EQ(service->OnResult(GENERAL_ERROR, EmptyAttrs().Serialize()), SUCCESS);
    service = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, OnResultRoutesByIdentityCallback, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockIdentificationCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnResult(SUCCESS, _)).Times(1);
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(impl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnResult(SUCCESS, EmptyAttrs().Serialize()), SUCCESS);
    service = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, OnResultRoutesToPrepareRemoteAuthCallback, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockPrepareRemoteAuthCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnResult(SUCCESS)).Times(1);
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(impl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnResult(SUCCESS, EmptyAttrs().Serialize()), SUCCESS);
    service = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, OnResultWithoutAnyImplFails, TestSize.Level0)
{
    std::shared_ptr<AuthenticationCallback> nullImpl = nullptr;
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(nullImpl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnResult(SUCCESS, EmptyAttrs().Serialize()), GENERAL_ERROR);
    service = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, OnResultWithModalNotInitialisedDelivers, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnResult(SUCCESS, _)).Times(1);
    auto modal = Common::MakeShared<MockUserAuthModalCallback>();
    ASSERT_NE(modal, nullptr);
    ON_CALL(*modal, IsModalInit).WillByDefault(Return(false));
    ON_CALL(*modal, IsModalDestroy).WillByDefault(Return(true));
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(impl, modal));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnResult(SUCCESS, EmptyAttrs().Serialize()), SUCCESS);
    service = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, OnAcquireInfoRoutesByIdentityCallback, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockIdentificationCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnAcquireInfo(AuthType::FACE, 1, _)).Times(1);
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(impl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnAcquireInfo(AuthType::FACE, 1, EmptyAttrs().Serialize()), SUCCESS);
    service = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, OnAcquireInfoSkipsPrepareRemoteAuth, TestSize.Level0)
{
    // Production logs an error and returns SUCCESS without forwarding acquire info
    // to a prepare-remote-auth callback.
    auto impl = Common::MakeShared<MockPrepareRemoteAuthCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnResult).Times(0);
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(impl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnAcquireInfo(AuthType::FACE, 1, EmptyAttrs().Serialize()), SUCCESS);
    service = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, OnAcquireInfoWithoutAnyImplFails, TestSize.Level0)
{
    std::shared_ptr<AuthenticationCallback> nullImpl(nullptr);
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(nullImpl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnAcquireInfo(AuthType::FACE, 1, EmptyAttrs().Serialize()), GENERAL_ERROR);
    service = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, CallbackEnterAndExitReportSuccess, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockAuthenticationCallback>();
    ASSERT_NE(impl, nullptr);
    sptr<UserAuthCallbackService> service(new UserAuthCallbackService(impl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->CallbackEnter(0), SUCCESS);
    EXPECT_EQ(service->CallbackExit(0, SUCCESS), SUCCESS);

    auto getProp = Common::MakeShared<MockGetPropCallback>();
    ASSERT_NE(getProp, nullptr);
    sptr<GetExecutorPropertyCallbackService> getService(new GetExecutorPropertyCallbackService(getProp));
    ASSERT_NE(getService, nullptr);
    EXPECT_EQ(getService->CallbackEnter(0), SUCCESS);
    EXPECT_EQ(getService->CallbackExit(0, SUCCESS), SUCCESS);

    auto setProp = Common::MakeShared<MockSetPropCallback>();
    ASSERT_NE(setProp, nullptr);
    sptr<SetExecutorPropertyCallbackService> setService(new SetExecutorPropertyCallbackService(setProp));
    ASSERT_NE(setService, nullptr);
    EXPECT_EQ(setService->CallbackEnter(0), SUCCESS);
    EXPECT_EQ(setService->CallbackExit(0, SUCCESS), SUCCESS);
    service = nullptr;
    getService = nullptr;
    setService = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, GetExecutorPropertyResultIsForwarded, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockGetPropCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnResult(SUCCESS, _)).Times(1);
    sptr<GetExecutorPropertyCallbackService> service(new GetExecutorPropertyCallbackService(impl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnGetExecutorPropertyResult(SUCCESS, EmptyAttrs().Serialize()), SUCCESS);
    service = nullptr;

    sptr<GetExecutorPropertyCallbackService> nullService(new GetExecutorPropertyCallbackService(nullptr));
    ASSERT_NE(nullService, nullptr);
    EXPECT_EQ(nullService->OnGetExecutorPropertyResult(SUCCESS, EmptyAttrs().Serialize()), GENERAL_ERROR);
    nullService = nullptr;
    RunDeathActions();
}

HWTEST_F(UserAuthCallbackServiceTest, SetExecutorPropertyResultIsForwarded, TestSize.Level0)
{
    auto impl = Common::MakeShared<MockSetPropCallback>();
    ASSERT_NE(impl, nullptr);
    EXPECT_CALL(*impl, OnResult(SUCCESS, _)).Times(1);
    sptr<SetExecutorPropertyCallbackService> service(new SetExecutorPropertyCallbackService(impl));
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnSetExecutorPropertyResult(SUCCESS), SUCCESS);
    service = nullptr;

    sptr<SetExecutorPropertyCallbackService> nullService(new SetExecutorPropertyCallbackService(nullptr));
    ASSERT_NE(nullService, nullptr);
    EXPECT_EQ(nullService->OnSetExecutorPropertyResult(SUCCESS), GENERAL_ERROR);
    nullService = nullptr;
    RunDeathActions();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
