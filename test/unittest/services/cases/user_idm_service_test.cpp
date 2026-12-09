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

#include "fake_thread_handler.h"
#include "user_idm_service_test.h"

#include <future>

#include "iam_common_defines.h"
#include "iam_ptr.h"

#include "context_pool.h"
#include "executor_messenger_service.h"
#include "mock_context.h"
#include "mock_event_listener.h"
#include "mock_ipc_common.h"
#include "mock_user_auth_engine.h"
#include "user_auth_engine.h"
#include "mock_resource_node.h"
#include "mock_user_idm_callback.h"
#include "resource_node_pool.h"
#include "thread_handler.h"
#include "user_idm_service.h"
#include "mock_os_account_manager.h"
#include <cstdint>
#include <string>
#include <gtest/gtest.h>

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;
void UserIdmServiceTest::SetUpTestCase()
{
}

void UserIdmServiceTest::TearDownTestCase()
{
}

namespace {
constexpr int32_t TEST_SYSTEM_ABILITY_ID = 123123;
constexpr const char *ENROLL_BACKGROUND_KEY = "isEnrollBackground";

void DrainIdmSerialThread()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    handler->EnsureTask([]() {});
}
} // namespace

void UserIdmServiceTest::SetUp()
{
    MockUserAuthEngine::Holder::GetInstance().Reset();
}

void UserIdmServiceTest::TearDown()
{
    // StartEnroll/StartDelete post to the serial thread; flush pending tasks before
    // the mock HDI resets so no test leaks work forward
    DrainIdmSerialThread();
    MockUserAuthEngine::Holder::GetInstance().Reset();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceOpenSession_001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    std::vector<uint8_t> testChallenge = {1, 2, 3, 4};
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, OpenSession(_, _)).Times(1);
    ON_CALL(*mockHdi, OpenSession)
        .WillByDefault(
            [&testChallenge](int32_t userId, std::vector<uint8_t> &challenge) {
                challenge = testChallenge;
                return SUCCESS;
            }
        );
    std::vector<uint8_t> challenge;
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    int32_t ret = service.OpenSession(testUserId, challenge);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_THAT(challenge, ElementsAreArray(testChallenge));
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceOpenSession_002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    uint64_t contextId = 1;
    std::vector<uint8_t> testChallenge = {1, 2, 3, 4};

    std::vector<uint8_t> challenge;
    int32_t ret = service.OpenSession(testUserId, challenge);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);

    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    auto context = Common::MakeShared<MockContext>();
    EXPECT_NE(context, nullptr);
    EXPECT_CALL(*context, GetContextType()).WillRepeatedly(Return(CONTEXT_ENROLL));
    EXPECT_CALL(*context, GetContextId()).WillRepeatedly(Return(contextId));
    EXPECT_CALL(*context, Stop()).WillRepeatedly(Return(true));
    EXPECT_TRUE(ContextPool::Instance().Schedule(context));

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, OpenSession(_, _))
        .Times(3)
        .WillOnce(Return(SUCCESS))
        .WillOnce(Return(SUCCESS))
        .WillOnce(Return(GENERAL_ERROR));
    
    EXPECT_EQ(service.OpenSession(testUserId, challenge), SUCCESS);
    EXPECT_EQ(service.OpenSession(testUserId, challenge), SUCCESS);
    EXPECT_EQ(service.OpenSession(testUserId, challenge), GENERAL_ERROR);
    EXPECT_TRUE(ContextPool::Instance().Delete(contextId));

    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceCloseSession, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 3546;

    service.CloseSession(testUserId);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, CloseSession(_)).Times(0);
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.CloseSession(testUserId), SUCCESS);
    EXPECT_EQ(service.CloseSession(testUserId), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetCredentialInfo001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    AuthType testAuthType = PIN;

    sptr<MockIdmGetCredentialInfoCallback> testCallback(new (std::nothrow) MockIdmGetCredentialInfoCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnCredentialInfos(_, _)).Times(2);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _)).WillOnce(Return(GENERAL_ERROR));
    int32_t funcResult = SUCCESS;
    int32_t ret = service.GetCredentialInfo(testUserId, static_cast<AuthType>(testAuthType), testCallback, funcResult);
    EXPECT_EQ(funcResult, CHECK_PERMISSION_FAILED);
    EXPECT_EQ(ret, SUCCESS);
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    ret = service.GetCredentialInfo(testUserId, static_cast<AuthType>(testAuthType), testCallback, funcResult);
    EXPECT_EQ(funcResult, GENERAL_ERROR);
    EXPECT_EQ(ret, SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetCredentialInfo002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    AuthType testAuthType = PIN;
    sptr<IIdmGetCredInfoCallback> testCallback(nullptr);
    int32_t funcResult = SUCCESS;
    int32_t ret = service.GetCredentialInfo(testUserId, static_cast<AuthType>(testAuthType), testCallback, funcResult);
    EXPECT_EQ(funcResult, INVALID_PARAMETERS);
    EXPECT_EQ(ret, SUCCESS);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetCredentialInfo003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    AuthType testAuthType = PIN;
    sptr<MockIdmGetCredentialInfoCallback> testCallback(new (std::nothrow) MockIdmGetCredentialInfoCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnCredentialInfos(_, _)).Times(2);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _)).Times(2);
    ON_CALL(*mockHdi, GetCredential)
        .WillByDefault(
            [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
                HdiCredentialInfo tempInfo = {
                    .credentialId = 1,
                    .executorIndex = 2,
                    .templateId = 3,
                    .authType = static_cast<HdiAuthType>(1),
                    .executorMatcher = 2,
                    .executorSensorHint = 3,
                };
                infos.push_back(tempInfo);
                return SUCCESS;
            }
        );
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    int32_t funcResult = SUCCESS;
    int32_t ret = service.GetCredentialInfo(testUserId, static_cast<AuthType>(testAuthType), testCallback, funcResult);
    EXPECT_EQ(funcResult, SUCCESS);
    EXPECT_EQ(ret, SUCCESS);
    ret = service.GetCredentialInfo(testUserId, static_cast<AuthType>(testAuthType), testCallback, funcResult);
    EXPECT_EQ(funcResult, SUCCESS);
    EXPECT_EQ(ret, SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetCredentialInfo004, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    AuthType testAuthType = PIN;
    sptr<MockIdmGetCredentialInfoCallback> testCallback(new (std::nothrow) MockIdmGetCredentialInfoCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnCredentialInfos(_, _)).Times(1);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _))
        .WillOnce(
            [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
                HdiCredentialInfo tempInfo = {
                    .credentialId = 1,
                    .executorIndex = 2,
                    .templateId = 3,
                    .authType = static_cast<HdiAuthType>(2),
                    .executorMatcher = 2,
                    .executorSensorHint = 3,
                };
                infos.push_back(tempInfo);
                return SUCCESS;
            }
        );

    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    int32_t funcResult = SUCCESS;
    int32_t ret = service.GetCredentialInfo(testUserId, static_cast<AuthType>(testAuthType), testCallback, funcResult);
    EXPECT_EQ(funcResult, SUCCESS);
    EXPECT_EQ(ret, SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetSecInfo001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;

    sptr<MockIdmGetSecureUserInfoCallback> testCallback(new (std::nothrow) MockIdmGetSecureUserInfoCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnSecureUserInfo(_, _)).Times(2);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetUserInfo(_, _, _, _)).WillOnce(Return(GENERAL_ERROR));
    
    int32_t ret = service.GetSecInfo(testUserId, testCallback);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    ret = service.GetSecInfo(testUserId, testCallback);
    EXPECT_EQ(ret, GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetSecInfo002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    sptr<MockIdmGetSecureUserInfoCallback> testCallback(nullptr);
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    int32_t ret = service.GetSecInfo(testUserId, testCallback);
    EXPECT_EQ(ret, INVALID_PARAMETERS);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetUserInfo(_, _, _, _))
        .Times(2)
        .WillOnce(Return(GENERAL_ERROR))
        .WillOnce(
            [](int32_t userId, uint64_t &secureUid, int32_t &pinSubType, std::vector<HdiEnrolledInfo> &infos) {
                HdiEnrolledInfo info = {
                    .enrolledId = 0,
                    .authType = static_cast<HdiAuthType>(1),
                };
                infos.push_back(info);
                pinSubType = static_cast<PinSubType>(10000);
                secureUid = 4542;
                return SUCCESS;
            }
        );

    testCallback = sptr<MockIdmGetSecureUserInfoCallback>(new (std::nothrow) MockIdmGetSecureUserInfoCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnSecureUserInfo(_, _)).Times(2);
    ret = service.GetSecInfo(testUserId, testCallback);
    EXPECT_EQ(ret, GENERAL_ERROR);
    ret = service.GetSecInfo(testUserId, testCallback);
    EXPECT_EQ(ret, SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceAddCredential001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15457;
    IpcCredentialPara testCredPara = {};
    testCredPara.authType = PIN;
    testCredPara.pinType = PIN_SIX;
    testCredPara.token = {1, 2, 3, 4};
    sptr<IIamCallback> testCallback(nullptr);
    EXPECT_EQ(service.AddCredential(testUserId, testCredPara, testCallback, false), INVALID_PARAMETERS);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceAddCredential002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15457;
    IpcCredentialPara testCredPara = {};
    testCredPara.authType = PIN;
    testCredPara.pinType = PIN_SIX;
    testCredPara.token = {1, 2, 3, 4};
    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .Times(2)
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, CHECK_PERMISSION_FAILED);
                return SUCCESS;
            }
        )
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, GENERAL_ERROR);
                return SUCCESS;
            }
        );
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, BeginEnrollmentExt(_, _, _)).WillRepeatedly(Return(GENERAL_ERROR));
    
    EXPECT_EQ(service.AddCredential(testUserId, testCredPara, testCallback, false), CHECK_PERMISSION_FAILED);
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    // Start is posted: the call returns SUCCESS, the GENERAL_ERROR OnResult lands asynchronously
    EXPECT_EQ(service.AddCredential(testUserId, testCredPara, testCallback, false), SUCCESS);
    DrainIdmSerialThread();
    IpcCommon::DeleteAllPermission();
}

static void MockForAddCredentialHdi(const std::shared_ptr<std::shared_ptr<Context>> &context,
    std::promise<void> &promise)
{
    const uint32_t testExecutorIndex = 60;
    const uint32_t testscheduleId = 20;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, BeginEnrollmentExt(_, _, _))
        .WillOnce([context](const std::vector<uint8_t> &authToken, const HdiEnrollParamExt &param,
            HdiScheduleInfo &info) {
            info.executorIndexes.push_back(testExecutorIndex);
            std::vector<uint8_t> executorMessages;
            executorMessages.resize(1);
            info.executorMessages.push_back(executorMessages);
            info.scheduleId = testscheduleId;
            info.authType = HdiAuthType::FACE;
            auto contextList = ContextPool::Instance().Select(CONTEXT_ENROLL);
            if (!contextList.empty()) {
                *context = contextList[0].lock();
            }
            return SUCCESS;
        });
    
    EXPECT_CALL(*mockHdi, UpdateEnrollmentResult(_, _, _)).WillOnce(Return(SUCCESS));
    EXPECT_CALL(*mockHdi, CancelEnrollment(_))
        .WillOnce([&promise](int32_t userId) {
            promise.set_value();
            return SUCCESS;
        });
}

static void MockForIdmResourceNode(std::shared_ptr<MockResourceNode> &resourceNode)
{
    const uint32_t testScheduleId = 20;
    const uint32_t testExecutorIndex = 60;
    EXPECT_CALL(*resourceNode, GetExecutorIndex()).WillRepeatedly(Return(testExecutorIndex));
    EXPECT_CALL(*resourceNode, GetAuthType()).WillRepeatedly(Return(FACE));
    EXPECT_CALL(*resourceNode, GetExecutorRole()).WillRepeatedly(Return(ALL_IN_ONE));
    EXPECT_CALL(*resourceNode, GetExecutorMatcher()).WillRepeatedly(Return(0));
    EXPECT_CALL(*resourceNode, GetExecutorPublicKey()).WillRepeatedly(Return(std::vector<uint8_t>()));
    EXPECT_CALL(*resourceNode, BeginExecute(_, _, _))
        .WillOnce([](uint64_t scheduleId, const std::vector<uint8_t> &publicKey, const Attributes &command) {
            auto messenger = ExecutorMessengerService::GetInstance();
            EXPECT_NE(messenger, nullptr);
            auto finalResult = Common::MakeShared<Attributes>();
            EXPECT_NE(finalResult, nullptr);
            std::vector<uint8_t> scheduleResult = {1, 2, 3, 4};
            EXPECT_TRUE(finalResult->SetUint8ArrayValue(Attributes::ATTR_RESULT, scheduleResult));
            EXPECT_EQ(messenger->Finish(testScheduleId, SUCCESS, finalResult->Serialize()), SUCCESS);
            return SUCCESS;
        });
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceAddCredential003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15457;
    IpcCredentialPara testCredPara = {};
    testCredPara.authType = FACE;
    testCredPara.pinType = PIN_SIX;
    testCredPara.token = {1, 2, 3, 4};
    // shared box: the HDI mock writes it late, the OnResult action reads it from the timer thread
    auto context = Common::MakeShared<std::shared_ptr<Context>>();

    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce(
            [context](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, SUCCESS);
                if (*context != nullptr) {
                    (*context)->Stop();
                }
                return SUCCESS;
            }
        );
    std::promise<void> promise;
    MockForAddCredentialHdi(context, promise);
    
    auto resourceNode = Common::MakeShared<MockResourceNode>();
    EXPECT_NE(resourceNode, nullptr);
    MockForIdmResourceNode(resourceNode);

    EXPECT_TRUE(ResourceNodePool::Instance().Insert(resourceNode));

    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.AddCredential(testUserId, testCredPara, testCallback, false), SUCCESS);
    DrainPendingTasks();
    promise.get_future().get();
    // drop the last context ref: breaks the mock->action->box->context->callback
    // cycle for gmock leak detection
    *context = nullptr;

    EXPECT_TRUE(ResourceNodePool::Instance().Delete(60));
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceUpdateCredential001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1548545;
    IpcCredentialPara testCredPara = {};
    testCredPara.authType = FACE;
    testCredPara.pinType = PIN_SIX;
    testCredPara.token = {1, 2, 3, 4};
    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, NOT_ENROLLED);
                return SUCCESS;
            }
        );
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _)).WillRepeatedly(Return(SUCCESS));
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.UpdateCredential(testUserId, testCredPara, testCallback), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceUpdateCredential002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1548545;
    IpcCredentialPara testCredPara = {};
    testCredPara.authType = FACE;
    testCredPara.pinType = PIN_SIX;
    sptr<MockIdmCallback> testCallback(nullptr);

    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.UpdateCredential(testUserId, testCredPara, testCallback), INVALID_PARAMETERS);

    testCallback = sptr<MockIdmCallback>(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, GENERAL_ERROR);
                return SUCCESS;
            }
        );
    
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _))
        .WillOnce(
            [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
                HdiCredentialInfo tempInfo = {
                    .credentialId = 1,
                    .executorIndex = 2,
                    .templateId = 3,
                    .authType = static_cast<HdiAuthType>(2),
                    .executorMatcher = 2,
                    .executorSensorHint = 3,
                };
                infos.push_back(tempInfo);
                return SUCCESS;
            }
        );

    EXPECT_CALL(*mockHdi, BeginEnrollmentExt(_, _, _)).WillOnce(Return(GENERAL_ERROR));

    testCredPara.token = {1, 2, 3, 4};
    // Start is posted: the call returns SUCCESS, the GENERAL_ERROR OnResult lands asynchronously
    EXPECT_EQ(service.UpdateCredential(testUserId, testCredPara, testCallback), SUCCESS);
    DrainIdmSerialThread();
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceUpdateCredential003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1548545;
    IpcCredentialPara testCredPara = {};
    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce(Return(SUCCESS));
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _))
        .WillOnce(Return(FAIL));
    EXPECT_EQ(service.UpdateCredential(testUserId, testCredPara, testCallback), GENERAL_ERROR);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceCancel001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 154835;
    int32_t ret = service.Cancel(testUserId);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    ret = service.Cancel(testUserId);
    EXPECT_EQ(ret, GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceCancel002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 69874;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, OpenSession(_, _)).WillOnce(Return(SUCCESS));
    
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    std::vector<uint8_t> challenge;
    int32_t ret = service.OpenSession(testUserId, challenge);
    EXPECT_EQ(ret, SUCCESS);
    ret = service.Cancel(testUserId);
    EXPECT_EQ(ret, GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceCancel003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 96874;
    uint32_t tokenId = 123456;
    uint64_t contextId = 2345;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, OpenSession(_, _)).WillOnce(Return(SUCCESS));
    
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    std::vector<uint8_t> challenge;
    int32_t ret = service.OpenSession(testUserId, challenge);
    EXPECT_EQ(ret, SUCCESS);

    auto context = Common::MakeShared<MockContext>();
    EXPECT_NE(context, nullptr);
    EXPECT_CALL(*context, GetContextType()).WillRepeatedly(Return(CONTEXT_ENROLL));
    EXPECT_CALL(*context, GetContextId()).WillRepeatedly(Return(contextId));
    EXPECT_CALL(*context, GetUserId()).WillRepeatedly(Return(testUserId));
    EXPECT_CALL(*context, GetTokenId()).WillRepeatedly(Return(tokenId));
    EXPECT_CALL(*context, GetLatestError()).WillRepeatedly(Return(GENERAL_ERROR));
    EXPECT_CALL(*context, Stop())
        .WillOnce(Return(true))
        .WillRepeatedly
        (Return(false));
    IpcCommon::SetAccessTokenId(tokenId, true);
    EXPECT_TRUE(ContextPool::Instance().Schedule(context));
    // matching by caller token: the cancel is accepted (posted) though the stop lands late
    EXPECT_EQ(service.Cancel(testUserId), SUCCESS);
    EXPECT_EQ(service.Cancel(testUserId), SUCCESS);
    testUserId = -1;
    EXPECT_EQ(service.Cancel(testUserId), SUCCESS);
    IpcCommon::SetAccessTokenId(123, true);
    EXPECT_EQ(service.Cancel(testUserId), GENERAL_ERROR);
    // Drain the posted stops onto the still-pooled context before teardown.
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    handler->EnsureTask([]() {});
    EXPECT_TRUE(ContextPool::Instance().Delete(contextId));
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceEnforceDelUser001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15485;
    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .Times(2)
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, CHECK_PERMISSION_FAILED);
                return SUCCESS;
            }
        )
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, GENERAL_ERROR);
                return SUCCESS;
            }
        );

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetUserInfo(_, _, _, _)).WillOnce(Return(GENERAL_ERROR));
    
    int32_t ret = service.EnforceDelUser(testUserId, testCallback);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
    IpcCommon::AddPermission(ENFORCE_USER_IDM);
    ret = service.EnforceDelUser(testUserId, testCallback);
    EXPECT_EQ(ret, GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceEnforceDelUser002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15485;
    sptr<IIamCallback> testCallback(nullptr);
    int32_t ret = service.EnforceDelUser(testUserId, testCallback);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
}

static void MockForDelUserHdi()
{
    const uint32_t testAuthType = 1;
    const uint32_t testCredentialId = 10;
    const uint32_t testExecutorIndex = 20;
    const uint32_t testExecutorMatcher = 30;
    const uint32_t testExecutorSensorHint = 40;
    const uint32_t testTemplateId = 50;
    const uint32_t testSecureUid = 4542;
    const uint32_t testTimes = 2;
    const uint32_t testPinSubType = 10000;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetUserInfo(_, _, _, _))
        .WillRepeatedly([](int32_t userId, uint64_t &secureUid, int32_t &pinSubType,
            std::vector<HdiEnrolledInfo> &infos) {
            HdiEnrolledInfo info = {
                .enrolledId = 0,
                .authType = static_cast<HdiAuthType>(1),
            };
            infos.push_back(info);
            pinSubType = static_cast<PinSubType>(testPinSubType);
            secureUid = testSecureUid;
            return SUCCESS;
        });

    EXPECT_CALL(*mockHdi, EnforceDeleteUser(_, _))
        .Times(testTimes)
        .WillOnce(Return(GENERAL_ERROR))
        .WillOnce([](int32_t userId, std::vector<HdiCredentialInfo> &deletedInfos) {
            HdiCredentialInfo info = {};
            info.authType = static_cast<HdiAuthType>(testAuthType);
            info.credentialId = testCredentialId;
            info.executorIndex = testExecutorIndex;
            info.executorMatcher = testExecutorMatcher;
            info.executorSensorHint = testExecutorSensorHint;
            info.templateId = testTemplateId;
            deletedInfos.emplace_back(info);
            return SUCCESS;
        });
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceEnforceDelUser003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15485;
    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .Times(2)
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, GENERAL_ERROR);
                return SUCCESS;
            }
        )
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, SUCCESS);
                return SUCCESS;
            }
        );
    MockForDelUserHdi();
    IpcCommon::AddPermission(ENFORCE_USER_IDM);
    int32_t ret = service.EnforceDelUser(testUserId, testCallback);
    EXPECT_EQ(ret, GENERAL_ERROR);
    ret = service.EnforceDelUser(testUserId, testCallback);
    EXPECT_EQ(ret, SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceDelUser001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15486465;
    std::vector<uint8_t> testAuthToken = {1, 2, 3, 4};

    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .Times(2)
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, CHECK_PERMISSION_FAILED);
                return SUCCESS;
            }
        )
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, GENERAL_ERROR);
                return SUCCESS;
            }
        );
    
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, DeleteUser(_, _, _, _)).WillOnce(Return(GENERAL_ERROR));

    EXPECT_EQ(service.DelUser(testUserId, testAuthToken, testCallback), CHECK_PERMISSION_FAILED);
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.DelUser(testUserId, testAuthToken, testCallback), GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceDelUser002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15486465;
    std::vector<uint8_t> testAuthToken = {1, 2, 3, 4};
    sptr<IIamCallback> testCallback(nullptr);
    EXPECT_EQ(service.DelUser(testUserId, testAuthToken, testCallback), INVALID_PARAMETERS);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceDelUser003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15486465;
    std::vector<uint8_t> testAuthToken;
    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, SUCCESS);
                return SUCCESS;
            }
        );
    
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.DelUser(testUserId, testAuthToken, testCallback), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceDelUser004, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 15486465;
    std::vector<uint8_t> testAuthToken = {1, 2, 3, 4};
    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, SUCCESS);
                return SUCCESS;
            }
        );

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, DeleteUser(_, _, _, _))
        .WillOnce(
            [](int32_t userId, const std::vector<uint8_t> &authToken, std::vector<HdiCredentialInfo> &deletedInfos,
            std::vector<uint8_t> &rootSecret) {
                HdiCredentialInfo info = {};
                info.authType = static_cast<HdiAuthType>(1);
                info.credentialId = 10;
                info.executorIndex = 20;
                info.executorMatcher = 30;
                info.executorSensorHint = 40;
                info.templateId = 50;
                deletedInfos.emplace_back(info);
                return SUCCESS;
            }
        );
    
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.DelUser(testUserId, testAuthToken, testCallback), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceDelCredential001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1548865;
    uint64_t testCredentialId = 23424;
    std::vector<uint8_t> testAuthToken = {1, 2, 3, 4};

    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .Times(2)
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, CHECK_PERMISSION_FAILED);
                return SUCCESS;
            }
        )
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, NOT_ENROLLED);
                return SUCCESS;
            }
        );

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, DeleteCredential(_, _, _, _)).WillOnce(Return(NOT_ENROLLED));

    EXPECT_EQ(service.DelCredential(testUserId, testCredentialId, testAuthToken, testCallback),
        CHECK_PERMISSION_FAILED);
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    // Start is posted: the call returns SUCCESS, the NOT_ENROLLED OnResult lands asynchronously
    EXPECT_EQ(service.DelCredential(testUserId, testCredentialId, testAuthToken, testCallback),
        SUCCESS);
    DrainIdmSerialThread();
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceDelCredential002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1548865;
    uint64_t testCredentialId = 23424;
    std::vector<uint8_t> testAuthToken = {1, 2, 3, 4};
    sptr<IIamCallback> testCallback(nullptr);
    EXPECT_EQ(service.DelCredential(testUserId, testCredentialId, testAuthToken, testCallback), INVALID_PARAMETERS);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceDelCredential003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1548865;
    uint64_t testCredentialId = 23424;
    std::vector<uint8_t> testAuthToken = {1, 2, 3, 4};

    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, SUCCESS);
                return SUCCESS;
            }
        );

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, DeleteCredential(_, _, _, _))
        .WillOnce(
            [](int32_t userId, uint64_t credentialId, const std::vector<uint8_t> &authToken,
                HdiCredentialOperateResult &operateResult) {
                operateResult.operateType = HdiCredentialOperateType::CREDENTIAL_DELETE;
                HdiCredentialInfo credentialInfo = {};
                credentialInfo.authType = static_cast<HdiAuthType>(1);
                credentialInfo.credentialId = 10;
                credentialInfo.executorIndex = 20;
                credentialInfo.executorMatcher = 30;
                credentialInfo.executorSensorHint = 40;
                credentialInfo.templateId = 50;
                operateResult.credentialInfos.push_back(credentialInfo);
                return SUCCESS;
            }
        );
    
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.DelCredential(testUserId, testCredentialId, testAuthToken, testCallback), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceTestDump, TestSize.Level0)
{
    int testFd1 = -1;
    int testFd2 = 1;
    std::vector<std::u16string> testArgs;

    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetUserInfo(_, _, _, _))
        .Times(2)
        .WillOnce(Return(GENERAL_ERROR))
        .WillOnce(
            [](int32_t userId, uint64_t &secureUid, int32_t &pinSubType, std::vector<HdiEnrolledInfo> &infos) {
                HdiEnrolledInfo info = {
                    .enrolledId = 0,
                    .authType = static_cast<HdiAuthType>(1),
                };
                infos.push_back(info);
                pinSubType = static_cast<PinSubType>(10000);
                secureUid = 4542;
                return SUCCESS;
            }
        );

    EXPECT_EQ(service.Dump(testFd1, testArgs), INVALID_PARAMETERS);
    EXPECT_EQ(service.Dump(testFd2, testArgs), SUCCESS);
    testArgs.push_back(u"-h");
    EXPECT_EQ(service.Dump(testFd2, testArgs), SUCCESS);
    testArgs.clear();
    testArgs.push_back(u"-l");
    EXPECT_EQ(service.Dump(testFd2, testArgs), GENERAL_ERROR);
    EXPECT_EQ(service.Dump(testFd2, testArgs), SUCCESS);
    testArgs.clear();
    testArgs.push_back(u"-k");
    EXPECT_EQ(service.Dump(testFd2, testArgs), GENERAL_ERROR);
    testArgs.clear();
    testArgs.push_back(u"-l");
    IpcCommon::SetSkipActiveUserIdCallerFlag(true);
    EXPECT_EQ(service.Dump(testFd2, testArgs), GENERAL_ERROR);
    IpcCommon::SetSkipActiveUserIdCallerFlag(false);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceClearRedundancyCredential001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .Times(2)
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, CHECK_PERMISSION_FAILED);
                return SUCCESS;
            }
        )
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, GENERAL_ERROR);
                return SUCCESS;
            }
        );

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAllExtUserInfo(_)).WillOnce(Return(GENERAL_ERROR));

    EXPECT_EQ(service.ClearRedundancyCredential(testCallback), CHECK_PERMISSION_FAILED);
    IpcCommon::AddPermission(CLEAR_REDUNDANCY_PERMISSION);
    EXPECT_EQ(service.ClearRedundancyCredential(testCallback), GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceClearRedundancyCredential002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    // The redundancy scan deletes credentials of users NOT in the account
    // list: arm a created account different from the mocked HDI user (100).
    ArmOsAccountQueryAllCreated(true, 0);
    sptr<MockIdmCallback> testCallback(new (std::nothrow) MockIdmCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .Times(2)
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, SUCCESS);
                return SUCCESS;
            }
        )
        .WillOnce(
            [](int32_t result, const std::vector<uint8_t> &extraInfo) {
                EXPECT_EQ(result, SUCCESS);
                return SUCCESS;
            }
        );

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAllExtUserInfo(_))
        .WillRepeatedly(
            [](std::vector<HdiExtUserInfo> &userInfos) {
                HdiExtUserInfo info = { .userId = 100, };
                userInfos.push_back(info);
                return SUCCESS;
            }
        );

    EXPECT_CALL(*mockHdi, EnforceDeleteUser(_, _))
        .Times(2)
        .WillOnce(Return(GENERAL_ERROR))
        .WillOnce(
            [](int32_t userId, std::vector<HdiCredentialInfo> &deletedInfos) {
                HdiCredentialInfo info = {};
                info.authType = static_cast<HdiAuthType>(1);
                info.credentialId = 10;
                info.executorIndex = 20;
                info.executorMatcher = 30;
                info.executorSensorHint = 40;
                info.templateId = 50;
                deletedInfos.emplace_back(info);
                return SUCCESS;
            }
        );

    IpcCommon::AddPermission(CLEAR_REDUNDANCY_PERMISSION);
    EXPECT_EQ(service.ClearRedundancyCredential(testCallback), SUCCESS);
    EXPECT_EQ(service.ClearRedundancyCredential(testCallback), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceRegistEventListerner_001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    sptr<IEventListenerCallback> testCallback = nullptr;
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    EXPECT_EQ(service.RegistCredChangeEventListener(testCallback), ResultCode::INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceRegistEventListerner_003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    sptr<IEventListenerCallback> testCallback = new MockEventListener();
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    EXPECT_EQ(service.RegistCredChangeEventListener(testCallback),
        ResultCode::CHECK_PERMISSION_FAILED);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceRegistEventListerner_004, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    sptr<IEventListenerCallback> testCallback = new MockEventListener();
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.RegistCredChangeEventListener(testCallback), ResultCode::GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceUnRegistEventListerner_001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    sptr<IEventListenerCallback> testCallback = nullptr;
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    EXPECT_EQ(service.UnRegistCredChangeEventListener(testCallback), ResultCode::INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceUnRegistEventListerner_002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    sptr<IEventListenerCallback> testCallback = new MockEventListener();
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    EXPECT_EQ(service.UnRegistCredChangeEventListener(testCallback), ResultCode::CHECK_PERMISSION_FAILED);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceUnRegistEventListerner_003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    sptr<IEventListenerCallback> testCallback = new MockEventListener();
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.UnRegistCredChangeEventListener(testCallback), ResultCode::GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceUnRegistEventListerner_004, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    sptr<IEventListenerCallback> testCallback = new MockEventListener();
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    EXPECT_EQ(service.RegistCredChangeEventListener(testCallback), ResultCode::GENERAL_ERROR);
    EXPECT_EQ(service.UnRegistCredChangeEventListener(testCallback), ResultCode::GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetCredentialInfoSync001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    AuthType testAuthType = PIN;
    std::vector<IpcCredentialInfo> credentialInfoList;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _)).WillOnce(Return(GENERAL_ERROR));
    int32_t ret = service.GetCredentialInfoSync(testUserId, testAuthType, credentialInfoList);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    ret = service.GetCredentialInfoSync(testUserId, testAuthType, credentialInfoList);
    EXPECT_EQ(ret, GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetCredentialInfoSync002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    AuthType testAuthType = PIN;
    std::vector<IpcCredentialInfo> credentialInfoList;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _)).Times(1);
    ON_CALL(*mockHdi, GetCredential)
        .WillByDefault(
            [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
                return SUCCESS;
            }
        );
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    int32_t ret = service.GetCredentialInfoSync(testUserId, testAuthType, credentialInfoList);
    EXPECT_EQ(ret, SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetCredentialInfoSync003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    AuthType testAuthType = PIN;
    std::vector<IpcCredentialInfo> credentialInfoList;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _)).Times(1);
    ON_CALL(*mockHdi, GetCredential)
        .WillByDefault(
            [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
                HdiCredentialInfo tempInfo = {
                    .credentialId = 1,
                    .executorIndex = 2,
                    .templateId = 3,
                    .authType = static_cast<HdiAuthType>(1),
                    .executorMatcher = 2,
                    .executorSensorHint = 3,
                };
                infos.push_back(tempInfo);
                return SUCCESS;
            }
        );
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    int32_t ret = service.GetCredentialInfoSync(testUserId, testAuthType, credentialInfoList);
    EXPECT_EQ(ret, SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetCredentialInfoSync004, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 0;
    AuthType testAuthType = PIN;
    std::vector<IpcCredentialInfo> credentialInfoList;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _)).Times(1);
    ON_CALL(*mockHdi, GetCredential)
        .WillByDefault(
            [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
                HdiCredentialInfo tmpInfo1 = {
                    .credentialId = 1,
                    .executorIndex = 2,
                    .templateId = 3,
                    .authType = static_cast<HdiAuthType>(1),
                    .executorMatcher = 2,
                    .executorSensorHint = 3,
                    .isAbandoned = true,
                    .validityPeriod = 1000,
                };
                HdiCredentialInfo tmpInfo2 = tmpInfo1;
                tmpInfo2.validityPeriod = 0;
                infos.push_back(tmpInfo1);
                infos.push_back(tmpInfo2);
                return SUCCESS;
            }
        );
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    int32_t ret = service.GetCredentialInfoSync(testUserId, testAuthType, credentialInfoList);
    EXPECT_EQ(ret, SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceClearUnavailableCredential001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, ClearUnavailableCredential(_, _)).WillOnce(Return(GENERAL_ERROR));
    service.ClearUnavailableCredential(testUserId);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceClearUnavailableCredential002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, ClearUnavailableCredential(_, _)).Times(1);
    ON_CALL(*mockHdi, ClearUnavailableCredential)
        .WillByDefault(
            [](const std::vector<int32_t> &userIds, std::vector<HdiCredentialInfo> &infos) {
                return SUCCESS;
            }
        );
    service.ClearUnavailableCredential(testUserId);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceClearUnavailableCredential003, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1;
    std::vector<IpcCredentialInfo> credentialInfoList;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, ClearUnavailableCredential(_, _)).Times(1);
    ON_CALL(*mockHdi, ClearUnavailableCredential)
        .WillByDefault(
            [](const std::vector<int32_t> &userIds, std::vector<HdiCredentialInfo> &infos) {
                HdiCredentialInfo tempInfo = {
                    .credentialId = 1,
                    .executorIndex = 2,
                    .templateId = 3,
                    .authType = static_cast<HdiAuthType>(1),
                    .executorMatcher = 2,
                    .executorSensorHint = 3,
                };
                infos.push_back(tempInfo);
                return SUCCESS;
            }
        );
    service.ClearUnavailableCredential(testUserId);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceOpenSession, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 1;
    std::vector<uint8_t> challenge;
    EXPECT_EQ(CHECK_PERMISSION_FAILED, service.OpenSession(testUserId, challenge));
    EXPECT_EQ(CHECK_PERMISSION_FAILED, service.CloseSession(testUserId));

    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_CALL(*mockHdi, OpenSession(_, _))
        .WillOnce(Return(GENERAL_ERROR))
        .WillRepeatedly(Return(SUCCESS));
    EXPECT_EQ(GENERAL_ERROR, service.OpenSession(testUserId, challenge));
    EXPECT_EQ(SUCCESS, service.OpenSession(testUserId, challenge));

    EXPECT_CALL(*mockHdi, CloseSession(_))
        .WillOnce(Return(GENERAL_ERROR))
        .WillRepeatedly(Return(SUCCESS));
    EXPECT_EQ(GENERAL_ERROR, service.CloseSession(testUserId));
    EXPECT_EQ(SUCCESS, service.CloseSession(testUserId));
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetCredentialInfoImplTest, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t userId = 110;
    AuthType authType = FACE;
    std::vector<CredentialInfo> credInfoList;
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    sptr<MockIdmGetCredentialInfoCallback> testCallback(new (std::nothrow) MockIdmGetCredentialInfoCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnCredentialInfos(_, _))
        .WillOnce(Return(SUCCESS))
        .WillOnce(Return(FAIL));
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _))
        .WillOnce(Return(SUCCESS))
        .WillOnce([](int32_t userId, int32_t authType,
            std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo1 = {
                .credentialId = 1,
                .executorIndex = 2,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(2),
                .executorMatcher = 2,
                .executorSensorHint = 3,
                .isAbandoned = true,
                .validityPeriod = 0,
            };
            HdiCredentialInfo tempInfo2 = tempInfo1;
            tempInfo2.validityPeriod = 23;
            HdiCredentialInfo tempInfo3 = tempInfo1;
            tempInfo3.isAbandoned = false;
            tempInfo3.validityPeriod = 23;
            infos.push_back(tempInfo1);
            infos.push_back(tempInfo2);
            infos.push_back(tempInfo3);
            return SUCCESS;
        });
    EXPECT_EQ(NOT_ENROLLED, service.GetCredentialInfoImpl(userId, authType, testCallback));
    EXPECT_EQ(SUCCESS, service.GetCredentialInfoImpl(userId, authType, testCallback));
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetSecUserTest, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t userId = 110;
    sptr<MockIdmGetSecureUserInfoCallback> testCallback(new (std::nothrow) MockIdmGetSecureUserInfoCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnSecureUserInfo(_, _))
        .WillOnce(Return(FAIL));
    EXPECT_EQ(service.GetSecInfo(userId, testCallback), CHECK_PERMISSION_FAILED);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceSetAuthTypeTest, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    std::vector<std::shared_ptr<CredentialInfoInterface>> credInfos;
    credInfos.emplace_back(nullptr);
    std::shared_ptr<ContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_NO_THROW(service.SetAuthTypeTrace(credInfos, contextCallback));
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceClearRedundancyCredTest, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    std::string callerName = "123";
    int32_t callerType = 1;
    IpcCommon::SetSkipCallerFlag(true);
    EXPECT_EQ(service.ClearRedundancyCredentialInner(callerName,
        callerType), IPC_ERROR);
    IpcCommon::SetSkipCallerFlag(false);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAllExtUserInfo(_))
        .Times(1)
        .WillOnce(Return(SUCCESS));
    EXPECT_EQ(service.ClearRedundancyCredentialInner(callerName,
        callerType), SUCCESS);
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceCloseSession_TokenIdMismatch, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 3546;
    std::vector<uint8_t> challenge;
    uint32_t tokenIdA = 123456;
    uint32_t tokenIdB = 789012;

    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, OpenSession(_, _)).WillOnce(Return(SUCCESS));
    EXPECT_CALL(*mockHdi, CloseSession(_)).Times(0);

    IpcCommon::SetAccessTokenId(tokenIdA, true);
    EXPECT_EQ(service.OpenSession(testUserId, challenge), SUCCESS);

    IpcCommon::SetAccessTokenId(tokenIdB, true);
    EXPECT_EQ(service.CloseSession(testUserId), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceCloseSession_TokenIdMatch, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 3546;
    std::vector<uint8_t> challenge;
    uint32_t tokenId = 123456;

    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, OpenSession(_, _)).WillOnce(Return(SUCCESS));
    EXPECT_CALL(*mockHdi, CloseSession(_))
        .Times(2)
        .WillOnce(Return(GENERAL_ERROR))
        .WillOnce(Return(SUCCESS));

    IpcCommon::SetAccessTokenId(tokenId, true);
    EXPECT_EQ(service.OpenSession(testUserId, challenge), SUCCESS);

    EXPECT_EQ(service.CloseSession(testUserId), GENERAL_ERROR);
    EXPECT_EQ(service.CloseSession(testUserId), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetLatestEnrollmentTime001, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 100;
    int32_t testAuthType = static_cast<int32_t>(PIN);
    uint64_t latestEnrollmentTime = 0;
    int32_t ret = service.GetLatestEnrollmentTime(testUserId, testAuthType, latestEnrollmentTime);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserIdmServiceTest, UserIdmServiceGetLatestEnrollmentTime002, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    int32_t testUserId = 100;
    int32_t testAuthType = static_cast<int32_t>(PIN);
    uint64_t latestEnrollmentTime = 0;
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    int32_t ret = service.GetLatestEnrollmentTime(testUserId, testAuthType, latestEnrollmentTime);
    EXPECT_EQ(ret, CAPABILITY_NOT_SUPPORTED);
    IpcCommon::DeleteAllPermission();
}
namespace {
} // namespace

HWTEST_F(UserIdmServiceTest, GetNeedSubscribeAppStateBackgroundPermissionSkipsSubscribe, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    bool need = service.GetNeedSubscribeAppState("", ENROLL_BACKGROUND_KEY);
    IpcCommon::DeleteAllPermission();
    EXPECT_FALSE(need);
}

HWTEST_F(UserIdmServiceTest, GetNeedSubscribeAppStateEmptyJsonNeedsSubscribe, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    EXPECT_TRUE(service.GetNeedSubscribeAppState("", ENROLL_BACKGROUND_KEY));
}

HWTEST_F(UserIdmServiceTest, GetNeedSubscribeAppStateNonJsonNeedsSubscribe, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    EXPECT_TRUE(service.GetNeedSubscribeAppState("not a json text {", ENROLL_BACKGROUND_KEY));
}

HWTEST_F(UserIdmServiceTest, GetNeedSubscribeAppStateMissingKeyNeedsSubscribe, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    std::string json = R"({"otherFlag": true})";
    EXPECT_TRUE(service.GetNeedSubscribeAppState(json, ENROLL_BACKGROUND_KEY));
}

HWTEST_F(UserIdmServiceTest, GetNeedSubscribeAppStateNonBooleanKeyNeedsSubscribe, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    std::string json = R"({"isEnrollBackground": "yes"})";
    EXPECT_TRUE(service.GetNeedSubscribeAppState(json, ENROLL_BACKGROUND_KEY));
}

HWTEST_F(UserIdmServiceTest, GetNeedSubscribeAppStateBackgroundTrueSkipsSubscribe, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    std::string json = R"({"isEnrollBackground": true})";
    EXPECT_FALSE(service.GetNeedSubscribeAppState(json, ENROLL_BACKGROUND_KEY));
}

HWTEST_F(UserIdmServiceTest, GetNeedSubscribeAppStateBackgroundFalseNeedsSubscribe, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    std::string json = R"({"isEnrollBackground": false})";
    EXPECT_TRUE(service.GetNeedSubscribeAppState(json, ENROLL_BACKGROUND_KEY));
}

HWTEST_F(UserIdmServiceTest, GetNeedSubscribeAppStateOtherJsonTypeNeedsSubscribe, TestSize.Level0)
{
    UserIdmService service(TEST_SYSTEM_ABILITY_ID, true);
    // a json array root has no object key: subscribe is still required
    std::string json = "[1, 2, 3]";
    EXPECT_TRUE(service.GetNeedSubscribeAppState(json, ENROLL_BACKGROUND_KEY));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
