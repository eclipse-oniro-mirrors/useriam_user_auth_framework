/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "hdi_engine.h"

#include <gtest/gtest.h>
#include <vector>

#include "fake_thread_handler.h"
#include "iam_logger.h"
#include "mock_iuser_auth_interface.h"

#include "hdi_engine.h"
#include "hdi_type_convert.h"
#include "iam_common_defines.h"
#include "thread_handler.h"
#include "user_auth_engine_types.h"
#include "gmock/gmock.h"
#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_HDI_ENGINE

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

namespace {
constexpr int32_t TEST_USER_ID = 100;
constexpr uint64_t TEST_CONTEXT_ID = 0x5A5A;
constexpr uint64_t TEST_EXECUTOR_INDEX = 7;
constexpr uint64_t TEST_CREDENTIAL_ID = 42;
constexpr uint32_t TEST_AUTH_TRUST_LEVEL = 1000;
constexpr uint64_t TEST_ALLOWABLE_DURATION = 1000;
constexpr size_t SCHEDULE_LIST_ARG_INDEX = 2;

HdiEngineImpl &GetEngine()
{
    static HdiEngineImpl engine;
    return engine;
}

class HdiEngineTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }
    static void TearDownTestCase()
    {
    }
    void SetUp() override
    {
        auto &holder = MockIUserAuthInterface::Holder::GetInstance();
        auto mock = std::make_shared<MockIUserAuthInterface>();
        ON_CALL(*mock, Init(_)).WillByDefault(Return(0));
        ON_CALL(*mock, AddExecutor(_, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock, DeleteExecutor(_)).WillByDefault(Return(0));
        ON_CALL(*mock, OpenSession(_, _)).WillByDefault(Return(0));
        ON_CALL(*mock, CloseSession(_)).WillByDefault(Return(0));
        holder.Set(mock);
        mock_ = std::move(mock);
    }
    void TearDown() override
    {
        MockIUserAuthInterface::Holder::GetInstance().Reset();
        mock_.reset();
    }
    std::shared_ptr<MockIUserAuthInterface> mock_;
};
} // namespace

HWTEST_F(HdiEngineTest, HdiEngineInit_Success, TestSize.Level0)
{
    EXPECT_CALL(*mock_, Init(std::string("mock-udid"))).Times(1).WillOnce(Return(0));
    EXPECT_EQ(GetEngine().Init("mock-udid"), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineInit_Fail, TestSize.Level0)
{
    EXPECT_CALL(*mock_, Init(_)).Times(1).WillOnce(Return(1));
    EXPECT_NE(GetEngine().Init("mock-udid"), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineAddDeleteExecutor, TestSize.Level0)
{
    CoAuthInterface::ExecutorRegisterInfo info;
    uint64_t index = 0;
    std::vector<uint8_t> publicKey;
    std::vector<uint64_t> templateIds;
    EXPECT_CALL(*mock_, AddExecutor(_, _, _, _)).Times(1).WillOnce(Return(0));
    EXPECT_EQ(GetEngine().AddExecutor(info, index, publicKey, templateIds), 0);

    EXPECT_CALL(*mock_, DeleteExecutor(TEST_EXECUTOR_INDEX)).Times(1).WillOnce(Return(0));
    EXPECT_EQ(GetEngine().DeleteExecutor(TEST_EXECUTOR_INDEX), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineAddExecutor_Fail, TestSize.Level0)
{
    CoAuthInterface::ExecutorRegisterInfo info;
    uint64_t index = 0;
    std::vector<uint8_t> publicKey;
    std::vector<uint64_t> templateIds;
    EXPECT_CALL(*mock_, AddExecutor(_, _, _, _)).Times(1).WillOnce(Return(1));
    EXPECT_NE(GetEngine().AddExecutor(info, index, publicKey, templateIds), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineSession, TestSize.Level0)
{
    const std::vector<uint8_t> SESSION_CHALLENGE_BYTES = { 1, 2, 3 };
    std::vector<uint8_t> challenge;
    ON_CALL(*mock_, OpenSession(_, _)).WillByDefault(DoAll(SetArgReferee<1>(SESSION_CHALLENGE_BYTES), Return(0)));
    EXPECT_CALL(*mock_, OpenSession(TEST_USER_ID, _)).Times(1);
    EXPECT_EQ(GetEngine().OpenSession(TEST_USER_ID, challenge), 0);
    EXPECT_EQ(challenge.size(), SESSION_CHALLENGE_BYTES.size());

    EXPECT_CALL(*mock_, CloseSession(TEST_USER_ID)).Times(1).WillOnce(Return(0));
    EXPECT_EQ(GetEngine().CloseSession(TEST_USER_ID), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineEnrollmentFlow, TestSize.Level0)
{
    const std::vector<uint8_t> ENROLL_AUTH_TOKEN_BYTES = { 9, 8, 7 };
    EngEnrollParam param;
    EngScheduleInfo scheduleInfo;
    ON_CALL(*mock_, BeginEnrollment(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().BeginEnrollment(ENROLL_AUTH_TOKEN_BYTES, param, scheduleInfo), 0);

    std::vector<uint8_t> scheduleResult = { 1 };
    EngEnrollResultInfo enrollResult;
    ON_CALL(*mock_, UpdateEnrollmentResult(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().UpdateEnrollmentResult(TEST_USER_ID, scheduleResult, enrollResult), 0);

    EXPECT_CALL(*mock_, CancelEnrollment(TEST_USER_ID)).Times(1).WillOnce(Return(0));
    EXPECT_EQ(GetEngine().CancelEnrollment(TEST_USER_ID), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineEnrollmentExt, TestSize.Level0)
{
    const std::vector<uint8_t> ENROLL_EXT_AUTH_TOKEN_BYTES = { 6, 6 };
    EngEnrollParamExt param;
    EngScheduleInfo scheduleInfo;
    ON_CALL(*mock_, BeginEnrollmentExt(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().BeginEnrollmentExt(ENROLL_EXT_AUTH_TOKEN_BYTES, param, scheduleInfo), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineAuthenticationFlow, TestSize.Level0)
{
    EngAuthParam param;
    std::vector<EngScheduleInfo> scheduleInfos;
    ON_CALL(*mock_, BeginAuthentication(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().BeginAuthentication(TEST_CONTEXT_ID, param, scheduleInfos), 0);

    const std::vector<uint8_t> AUTH_RESULT_BYTES = { 2 };
    EngAuthResultInfo authResult;
    EngEnrolledState enrolledState;
    AcquireInfoCallback acquireCallback;
    ON_CALL(*mock_, UpdateAuthenticationResult(_, _, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().UpdateAuthenticationResult(TEST_CONTEXT_ID, AUTH_RESULT_BYTES, authResult, enrolledState,
                  acquireCallback),
        0);

    EXPECT_CALL(*mock_, CancelAuthentication(TEST_CONTEXT_ID)).Times(1).WillOnce(Return(0));
    EXPECT_EQ(GetEngine().CancelAuthentication(TEST_CONTEXT_ID), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineAuthenticationExt, TestSize.Level0)
{
    EngAuthParamExt param;
    std::vector<EngScheduleInfo> scheduleInfos;
    AcquireInfoCallback acquireCallback;
    ON_CALL(*mock_, BeginAuthenticationExt(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().BeginAuthenticationExt(TEST_CONTEXT_ID, param, scheduleInfos, acquireCallback), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineIdentificationFlow, TestSize.Level0)
{
    const std::vector<uint8_t> IDENTIFY_CHALLENGE_BYTES = { 4 };
    EngScheduleInfo scheduleInfo;
    ON_CALL(*mock_, BeginIdentification(_, _, _, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().BeginIdentification(TEST_CONTEXT_ID, 1, IDENTIFY_CHALLENGE_BYTES, 1, scheduleInfo), 0);

    const std::vector<uint8_t> IDENTIFY_RESULT_BYTES = { 3 };
    EngIdentifyResultInfo identifyResult;
    ON_CALL(*mock_, UpdateIdentificationResult(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().UpdateIdentificationResult(TEST_CONTEXT_ID, IDENTIFY_RESULT_BYTES, identifyResult), 0);

    EXPECT_CALL(*mock_, CancelIdentification(TEST_CONTEXT_ID)).Times(1).WillOnce(Return(0));
    EXPECT_EQ(GetEngine().CancelIdentification(TEST_CONTEXT_ID), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineCredentialOps, TestSize.Level0)
{
    constexpr size_t credentialListArgIndex = 2;
    std::vector<EngCredentialInfo> infos;
    ON_CALL(*mock_, GetCredential(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<credentialListArgIndex>(std::vector<HdiCredentialInfo>(1)), Return(0)));
    EXPECT_EQ(GetEngine().GetCredential(TEST_USER_ID, 1, infos), 0);

    const std::vector<uint8_t> DELETE_CREDENTIAL_TOKEN_BYTES = { 5 };
    EngCredentialOperateResult operateResult;
    ON_CALL(*mock_, DeleteCredential(_, _, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(
        GetEngine().DeleteCredential(TEST_USER_ID, TEST_CREDENTIAL_ID, DELETE_CREDENTIAL_TOKEN_BYTES, operateResult),
        0);

    EngCredentialInfo credInfo;
    ON_CALL(*mock_, GetCredentialById(_, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().GetCredentialById(TEST_CREDENTIAL_ID, credInfo), 0);

    std::vector<int32_t> userIds = { TEST_USER_ID };
    ON_CALL(*mock_, ClearUnavailableCredential(_, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().ClearUnavailableCredential(userIds, infos), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineUserOps, TestSize.Level0)
{
    uint64_t secureUid = 0;
    int32_t pinSubType = 0;
    std::vector<EnrolledInfo> enrolledInfos;
    ON_CALL(*mock_, GetUserInfo(_, _, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().GetUserInfo(TEST_USER_ID, secureUid, pinSubType, enrolledInfos), 0);

    const std::vector<uint8_t> DELETE_USER_TOKEN_BYTES = { 8 };
    std::vector<EngCredentialInfo> deletedInfos;
    std::vector<uint8_t> rootSecret;
    ON_CALL(*mock_, DeleteUser(_, _, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().DeleteUser(TEST_USER_ID, DELETE_USER_TOKEN_BYTES, deletedInfos, rootSecret), 0);

    ON_CALL(*mock_, EnforceDeleteUser(_, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().EnforceDeleteUser(TEST_USER_ID, deletedInfos), 0);

    std::vector<EngExtUserInfo> extUserInfos;
    ON_CALL(*mock_, GetAllExtUserInfo(_)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().GetAllExtUserInfo(extUserInfos), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineAvailableStatusAndSolution, TestSize.Level0)
{
    int32_t checkResult = 0;
    ON_CALL(*mock_, GetAvailableStatus(_, _, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().GetAvailableStatus(TEST_USER_ID, 1, TEST_AUTH_TRUST_LEVEL, checkResult), 0);

    std::vector<int32_t> authTypes = { AuthType::PIN, AuthType::FACE };
    std::vector<int32_t> validTypes;
    ON_CALL(*mock_, GetValidSolution(_, _, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().GetValidSolution(TEST_USER_ID, authTypes, TEST_AUTH_TRUST_LEVEL, validTypes), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineConfigAndToken, TestSize.Level0)
{
    // only a valid config type reaches the HDI mock
    EngGlobalConfigParam globalParam;
    globalParam.type = static_cast<int32_t>(EngGlobalConfigType::ENABLE_STATUS);
    globalParam.value.enableStatus = true;
    ON_CALL(*mock_, SetGlobalConfigParam(_)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().SetGlobalConfigParam(globalParam), 0);

    EXPECT_NO_THROW(GetEngine().SetUserConfigParam(globalParam));

    EngGlobalConfigValue configValue;
    EXPECT_NO_THROW(GetEngine().GetUserConfigParam(TEST_USER_ID, 1, 0, configValue));

    EngUserAuthTokenPlain tokenPlain;
    EngUserAuthTokenExtraInfo extraInfo;
    std::vector<uint8_t> tokenIn = { 1 };
    ON_CALL(*mock_, VerifyAuthToken(_, _, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().VerifyAuthToken(TEST_USER_ID, tokenIn, TEST_ALLOWABLE_DURATION, tokenPlain, extraInfo), 0);

    EngRedeemTokenInput redeemInput;
    std::vector<uint8_t> authTokenOut;
    EXPECT_NO_THROW(GetEngine().RedeemScheduledAuthToken(redeemInput, authTokenOut));
}

HWTEST_F(HdiEngineTest, HdiEngineRemoteAndMessage, TestSize.Level0)
{
    std::vector<int32_t> authTypes = { 1 };
    std::vector<uint8_t> signedInfo;
    ON_CALL(*mock_, GetSignedExecutorInfo(_, _, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().GetSignedExecutorInfo(authTypes, 1, "remote-udid", signedInfo), 0);

    ON_CALL(*mock_, PrepareRemoteAuth(_)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().PrepareRemoteAuth("remote-udid"), 0);

    const std::vector<uint8_t> REMOTE_MESSAGE_BYTES = { 1, 2 };
    EngScheduleInfo scheduleInfo;
    ON_CALL(*mock_, GetLocalScheduleFromMessage(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().GetLocalScheduleFromMessage("remote-udid", REMOTE_MESSAGE_BYTES, scheduleInfo), 0);

    EngAuthResultInfo authResultInfo;
    ON_CALL(*mock_, GetAuthResultFromMessage(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().GetAuthResultFromMessage("remote-udid", REMOTE_MESSAGE_BYTES, authResultInfo), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineSubProfileAndAbandon, TestSize.Level0)
{
    std::vector<EngCredentialInfo> infos;
    EXPECT_NO_THROW(GetEngine().DeleteSubProfile(TEST_USER_ID, 1, infos));

    std::vector<uint8_t> scheduleResult = { 1 };
    ON_CALL(*mock_, UpdateAbandonResult(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().UpdateAbandonResult(TEST_USER_ID, scheduleResult, infos), 0);

    EngEnrolledState enrolledState;
    ON_CALL(*mock_, GetEnrolledState(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().GetEnrolledState(TEST_USER_ID, 1, enrolledState), 0);
}

HWTEST_F(HdiEngineTest, HdiEngineLaunchServiceAndTime, TestSize.Level0)
{
    std::vector<EngLaunchServiceRegisterInfo> serviceList;
    std::vector<EngLaunchServiceFlatInfo> flatInfos;
    EXPECT_NO_THROW(GetEngine().RegisterLaunchService(serviceList, flatInfos));

    EngLaunchServiceKey key;
    key.serviceName = "mock-service";
    key.moduleName = "mock-module";
    EXPECT_NO_THROW(GetEngine().UnRegisterLaunchService(TEST_USER_ID, key));

    uint64_t latestTime = 0;
    EXPECT_NO_THROW(GetEngine().GetLatestEnrollmentTime(TEST_USER_ID, 1, latestTime));
}

HWTEST_F(HdiEngineTest, HdiEngineMessageCallbackAndDriverState, TestSize.Level0)
{
    sptr<IMessageCallback> callback(nullptr);
    EXPECT_NO_THROW(GetEngine().RegisterMessageCallback(callback));

    const std::vector<uint8_t> SENT_MESSAGE_BYTES = { 7, 8 };
    ON_CALL(*mock_, SendMessage(_, _, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().SendMessage(TEST_CONTEXT_ID, 1, SENT_MESSAGE_BYTES), 0);

    GetEngine().NotifyDriverState(true);
    GetEngine().NotifyDriverState(false);
    GetEngine().OnDriverManagerAdd();
    GetEngine().OnDriverManagerRemove();
}

HWTEST_F(HdiEngineTest, HdiEngineCheckReuseAndCaller, TestSize.Level0)
{
    EngReuseUnlockParam reuseParam;
    EngReuseUnlockInfo reuseInfo;
    ON_CALL(*mock_, CheckReuseUnlockResult(_, _)).WillByDefault(Return(0));
    EXPECT_EQ(GetEngine().CheckReuseUnlockResult(reuseParam, reuseInfo), 0);

    EngCallerAuthInfo callerInfo;
    EXPECT_NO_THROW(GetEngine().IsWidgetCallerAllowedOnLockScreen(callerInfo));
    EXPECT_FALSE(GetEngine().GetType().empty());
}

namespace {
constexpr int32_t SCEN_TEST_USER_ID = 100;
constexpr int32_t SCEN_TEST_PIN_EXPIRED_PERIOD = 60;
constexpr int32_t SCEN_TEST_PIN_EXPIRED_PERIOD_HDI = 7;
constexpr int32_t SCEN_TEST_INVALID_CONFIG_TYPE = 99;
constexpr int32_t SCEN_TEST_ENABLE_STATUS_RAW = 3;
constexpr uint64_t SCEN_TEST_CONTEXT_ID = 0xC0FE;

// HDF status codes the engine maps delegate results to (hdf_base.h values).
constexpr int32_t HDF_SUCCESS_CODE = 0;
constexpr int32_t HDF_FAILURE_CODE = -1;

HdiEngineImpl &GetScenarioEngine()
{
    // Never destroyed: NotifyDriverState posts lambdas capturing `this` onto
    // the shared single thread, so the engine must outlive the binary.
    static HdiEngineImpl engine;
    return engine;
}

// Delegate of HdiMessageCallbackBridge with a test-controlled return code.
class TestEngineMessageCallback : public EngineMessageCallback {
public:
    int32_t OnMessage(uint64_t scheduleId, int32_t destRole, const std::vector<uint8_t> &msg) override
    {
        (void)scheduleId;
        (void)destRole;
        (void)msg;
        return nextResult_;
    }

    int32_t nextResult_ = 0;
};

void MakeAllHdiCallsFail(MockIUserAuthInterface &mock)
{
    ON_CALL(mock, Init(_)).WillByDefault(Return(1));
    ON_CALL(mock, AddExecutor(_, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, DeleteExecutor(_)).WillByDefault(Return(1));
    ON_CALL(mock, OpenSession(_, _)).WillByDefault(Return(1));
    ON_CALL(mock, CloseSession(_)).WillByDefault(Return(1));
    ON_CALL(mock, BeginEnrollment(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, UpdateEnrollmentResult(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, CancelEnrollment(_)).WillByDefault(Return(1));
    ON_CALL(mock, BeginAuthentication(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, UpdateAuthenticationResult(_, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, CancelAuthentication(_)).WillByDefault(Return(1));
    ON_CALL(mock, GetCredential(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, DeleteCredential(_, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, GetAvailableStatus(_, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, GetUserInfo(_, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, DeleteUser(_, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, EnforceDeleteUser(_, _)).WillByDefault(Return(1));
    ON_CALL(mock, GetAllExtUserInfo(_)).WillByDefault(Return(1));
    ON_CALL(mock, GetCredentialById(_, _)).WillByDefault(Return(1));
    ON_CALL(mock, ClearUnavailableCredential(_, _)).WillByDefault(Return(1));
    ON_CALL(mock, UpdateAbandonResult(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, BeginIdentification(_, _, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, UpdateIdentificationResult(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, CancelIdentification(_)).WillByDefault(Return(1));
    ON_CALL(mock, BeginEnrollmentExt(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, BeginAuthenticationExt(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, GetEnrolledState(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, SendMessage(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, GetSignedExecutorInfo(_, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, PrepareRemoteAuth(_)).WillByDefault(Return(1));
    ON_CALL(mock, SetGlobalConfigParam(_)).WillByDefault(Return(1));
    ON_CALL(mock, VerifyAuthToken(_, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, RegisterMessageCallback(_)).WillByDefault(Return(1));
    ON_CALL(mock, GetValidSolution(_, _, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, CheckReuseUnlockResult(_, _)).WillByDefault(Return(1));
    ON_CALL(mock, GetLocalScheduleFromMessage(_, _, _)).WillByDefault(Return(1));
    ON_CALL(mock, GetAuthResultFromMessage(_, _, _)).WillByDefault(Return(1));
}

class HdiEngineScenariosTest : public HdiEngineTest {
public:
    static void SetUpTestCase()
    {
    }
    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
        HdiEngineTest::SetUp();
        // Default: every HDI call succeeds without output, so callers take the
        // conversion path; a test overrides what it drives.
        ON_CALL(*mock_, BeginEnrollment(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, UpdateEnrollmentResult(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, CancelEnrollment(_)).WillByDefault(Return(0));
        ON_CALL(*mock_, BeginAuthentication(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, UpdateAuthenticationResult(_, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, CancelAuthentication(_)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetCredential(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, DeleteCredential(_, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetAvailableStatus(_, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetUserInfo(_, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, DeleteUser(_, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, EnforceDeleteUser(_, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetAllExtUserInfo(_)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetCredentialById(_, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, ClearUnavailableCredential(_, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, UpdateAbandonResult(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, BeginIdentification(_, _, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, UpdateIdentificationResult(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, CancelIdentification(_)).WillByDefault(Return(0));
        ON_CALL(*mock_, BeginEnrollmentExt(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, BeginAuthenticationExt(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetEnrolledState(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, SendMessage(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetSignedExecutorInfo(_, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, PrepareRemoteAuth(_)).WillByDefault(Return(0));
        ON_CALL(*mock_, SetGlobalConfigParam(_)).WillByDefault(Return(0));
        ON_CALL(*mock_, VerifyAuthToken(_, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, RegisterMessageCallback(_)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetValidSolution(_, _, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, CheckReuseUnlockResult(_, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetLocalScheduleFromMessage(_, _, _)).WillByDefault(Return(0));
        ON_CALL(*mock_, GetAuthResultFromMessage(_, _, _)).WillByDefault(Return(0));
    }

    void TearDown() override
    {
        HdiEngineTest::TearDown();
    }
};
} // namespace

// ---- HDI calls whose result code the engine maps through HdfCodeToResult ----

HWTEST_F(HdiEngineScenariosTest, HdiCallFails_SessionAndScheduleOps, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    MakeAllHdiCallsFail(*mock_);

    CoAuthInterface::ExecutorRegisterInfo registerInfo;
    uint64_t index = 0;
    std::vector<uint8_t> publicKey;
    std::vector<uint64_t> templateIds;
    std::vector<uint8_t> challenge;
    std::vector<uint8_t> authToken = { 1 };
    EngEnrollParam enrollParam;
    EngScheduleInfo scheduleInfo;
    EngEnrollResultInfo enrollResult;
    EngAuthParam authParam;
    std::vector<EngScheduleInfo> scheduleInfos;
    EngAuthResultInfo authResult;
    EngEnrolledState enrolledState;
    AcquireInfoCallback acquireCallback;
    EngIdentifyResultInfo identifyResult;
    EngEnrollParamExt enrollParamExt;
    EngAuthParamExt authParamExt;
    std::vector<uint8_t> message = { 1 };

    EXPECT_NE(engine.Init("udid"), SUCCESS);
    EXPECT_NE(engine.AddExecutor(registerInfo, index, publicKey, templateIds), SUCCESS);
    EXPECT_NE(engine.DeleteExecutor(index), SUCCESS);
    EXPECT_NE(engine.OpenSession(SCEN_TEST_USER_ID, challenge), SUCCESS);
    EXPECT_NE(engine.CloseSession(SCEN_TEST_USER_ID), SUCCESS);
    EXPECT_NE(engine.BeginEnrollment(authToken, enrollParam, scheduleInfo), SUCCESS);
    EXPECT_NE(engine.UpdateEnrollmentResult(SCEN_TEST_USER_ID, message, enrollResult), SUCCESS);
    EXPECT_NE(engine.CancelEnrollment(SCEN_TEST_USER_ID), SUCCESS);
    EXPECT_NE(engine.BeginAuthentication(SCEN_TEST_CONTEXT_ID, authParam, scheduleInfos), SUCCESS);
    EXPECT_NE(
        engine.UpdateAuthenticationResult(SCEN_TEST_CONTEXT_ID, message, authResult, enrolledState, acquireCallback),
        SUCCESS);
    EXPECT_NE(engine.CancelAuthentication(SCEN_TEST_CONTEXT_ID), SUCCESS);
    EXPECT_NE(engine.BeginIdentification(SCEN_TEST_CONTEXT_ID, 1, message, 1, scheduleInfo), SUCCESS);
    EXPECT_NE(engine.UpdateIdentificationResult(SCEN_TEST_CONTEXT_ID, message, identifyResult), SUCCESS);
    EXPECT_NE(engine.CancelIdentification(SCEN_TEST_CONTEXT_ID), SUCCESS);
    EXPECT_NE(engine.BeginEnrollmentExt(authToken, enrollParamExt, scheduleInfo), SUCCESS);
    EXPECT_NE(engine.BeginAuthenticationExt(SCEN_TEST_CONTEXT_ID, authParamExt, scheduleInfos, acquireCallback),
        SUCCESS);
    EXPECT_NE(engine.GetEnrolledState(SCEN_TEST_USER_ID, 1, enrolledState), SUCCESS);
    EXPECT_NE(engine.SendMessage(SCEN_TEST_CONTEXT_ID, 1, message), SUCCESS);
    EXPECT_NE(engine.PrepareRemoteAuth("udid"), SUCCESS);
}

HWTEST_F(HdiEngineScenariosTest, HdiCallFails_CredentialConfigAndMessageOps, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    MakeAllHdiCallsFail(*mock_);

    std::vector<EngCredentialInfo> credentialInfos;
    EngCredentialOperateResult operateResult;
    EngCredentialInfo credentialInfo;
    std::vector<uint8_t> authToken = { 1 };
    // a valid config type is required to reach the HDI mock
    EngGlobalConfigParam globalParam;
    globalParam.type = static_cast<int32_t>(EngGlobalConfigType::ENABLE_STATUS);
    EngUserAuthTokenPlain tokenPlain;
    EngUserAuthTokenExtraInfo tokenExtraInfo;
    EngReuseUnlockParam reuseParam;
    EngReuseUnlockInfo reuseInfo;
    EngScheduleInfo localSchedule;
    EngAuthResultInfo authResultFromMessage;
    std::vector<int32_t> userIds = { SCEN_TEST_USER_ID };
    std::vector<int32_t> authTypes = { 1 };
    std::vector<int32_t> validTypes;
    std::vector<uint8_t> signedInfo;
    std::vector<uint8_t> message = { 1 };
    std::vector<EnrolledInfo> enrolledInfos;
    std::vector<EngExtUserInfo> extUserInfos;
    sptr<IMessageCallback> messageCallback(new TestEngineMessageCallback());

    EXPECT_NE(engine.GetCredential(SCEN_TEST_USER_ID, 1, credentialInfos), SUCCESS);
    EXPECT_NE(engine.DeleteCredential(SCEN_TEST_USER_ID, 1, authToken, operateResult), SUCCESS);
    int32_t checkResult = 0;
    EXPECT_NE(engine.GetAvailableStatus(SCEN_TEST_USER_ID, 1, TEST_AUTH_TRUST_LEVEL, checkResult), SUCCESS);
    uint64_t secureUid = 0;
    int32_t pinSubType = 0;
    EXPECT_NE(engine.GetUserInfo(SCEN_TEST_USER_ID, secureUid, pinSubType, enrolledInfos), SUCCESS);
    std::vector<uint8_t> rootSecret;
    EXPECT_NE(engine.DeleteUser(SCEN_TEST_USER_ID, authToken, credentialInfos, rootSecret), SUCCESS);
    EXPECT_NE(engine.EnforceDeleteUser(SCEN_TEST_USER_ID, credentialInfos), SUCCESS);
    EXPECT_NE(engine.GetAllExtUserInfo(extUserInfos), SUCCESS);
    EXPECT_NE(engine.GetCredentialById(1, credentialInfo), SUCCESS);
    EXPECT_NE(engine.ClearUnavailableCredential(userIds, credentialInfos), SUCCESS);
    EXPECT_NE(engine.UpdateAbandonResult(SCEN_TEST_USER_ID, message, credentialInfos), SUCCESS);
    EXPECT_CALL(*mock_, SetGlobalConfigParam(_)).Times(1);
    EXPECT_NE(engine.SetGlobalConfigParam(globalParam), SUCCESS);
    EXPECT_NE(engine.VerifyAuthToken(SCEN_TEST_USER_ID, message, TEST_ALLOWABLE_DURATION, tokenPlain, tokenExtraInfo),
        SUCCESS);
    EXPECT_NE(engine.RegisterMessageCallback(messageCallback), SUCCESS);
    EXPECT_NE(engine.GetValidSolution(SCEN_TEST_USER_ID, authTypes, TEST_AUTH_TRUST_LEVEL, validTypes), SUCCESS);
    EXPECT_NE(engine.CheckReuseUnlockResult(reuseParam, reuseInfo), SUCCESS);
    EXPECT_NE(engine.GetLocalScheduleFromMessage("udid", message, localSchedule), SUCCESS);
    EXPECT_NE(engine.GetAuthResultFromMessage("udid", message, authResultFromMessage), SUCCESS);
    EXPECT_NE(engine.GetSignedExecutorInfo(authTypes, 1, "udid", signedInfo), SUCCESS);
}

// ---- engine unavailable: the HDI instance cannot be obtained ----

HWTEST_F(HdiEngineScenariosTest, EngineUnavailable_SessionAndLoadOps, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    MockIUserAuthInterface::Holder::GetInstance().Set(nullptr);

    CoAuthInterface::ExecutorRegisterInfo registerInfo;
    uint64_t index = 0;
    std::vector<uint8_t> publicKey;
    std::vector<uint64_t> templateIds;
    std::vector<uint8_t> challenge;
    EXPECT_EQ(engine.Init("udid"), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.AddExecutor(registerInfo, index, publicKey, templateIds), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.DeleteExecutor(index), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.OpenSession(SCEN_TEST_USER_ID, challenge), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.CloseSession(SCEN_TEST_USER_ID), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.CancelEnrollment(SCEN_TEST_USER_ID), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.CancelAuthentication(SCEN_TEST_CONTEXT_ID), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.CancelIdentification(SCEN_TEST_CONTEXT_ID), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.SendMessage(SCEN_TEST_CONTEXT_ID, 1, { 1 }), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.PrepareRemoteAuth("udid"), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.Load(), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.Unload(), ENGINE_UNAVAILABLE);
}

HWTEST_F(HdiEngineScenariosTest, EngineUnavailable_EnrollmentAndAuthOps, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    MockIUserAuthInterface::Holder::GetInstance().Set(nullptr);

    std::vector<uint8_t> authToken = { 1 };
    EngEnrollParam enrollParam;
    EngScheduleInfo scheduleInfo;
    EngEnrollResultInfo enrollResult;
    EngAuthParam authParam;
    std::vector<EngScheduleInfo> scheduleInfos;
    EngAuthResultInfo authResult;
    EngEnrolledState enrolledState;
    AcquireInfoCallback acquireCallback;
    EngIdentifyResultInfo identifyResult;
    EngEnrollParamExt enrollParamExt;
    EngAuthParamExt authParamExt;
    std::vector<uint8_t> message = { 1 };
    EngUserAuthTokenPlain tokenPlain;
    EngUserAuthTokenExtraInfo tokenExtraInfo;

    EXPECT_EQ(engine.BeginEnrollment(authToken, enrollParam, scheduleInfo), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.UpdateEnrollmentResult(SCEN_TEST_USER_ID, message, enrollResult), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.BeginAuthentication(SCEN_TEST_CONTEXT_ID, authParam, scheduleInfos), ENGINE_UNAVAILABLE);
    EXPECT_EQ(
        engine.UpdateAuthenticationResult(SCEN_TEST_CONTEXT_ID, message, authResult, enrolledState, acquireCallback),
        ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.BeginIdentification(SCEN_TEST_CONTEXT_ID, 1, message, 1, scheduleInfo), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.UpdateIdentificationResult(SCEN_TEST_CONTEXT_ID, message, identifyResult), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.BeginEnrollmentExt(authToken, enrollParamExt, scheduleInfo), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.BeginAuthenticationExt(SCEN_TEST_CONTEXT_ID, authParamExt, scheduleInfos, acquireCallback),
        ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.GetEnrolledState(SCEN_TEST_USER_ID, 1, enrolledState), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.VerifyAuthToken(SCEN_TEST_USER_ID, message, TEST_ALLOWABLE_DURATION, tokenPlain, tokenExtraInfo),
        ENGINE_UNAVAILABLE);
}

HWTEST_F(HdiEngineScenariosTest, EngineUnavailable_CredentialConfigAndMessageOps, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    MockIUserAuthInterface::Holder::GetInstance().Set(nullptr);

    std::vector<EngCredentialInfo> credentialInfos;
    EngCredentialOperateResult operateResult;
    EngCredentialInfo credentialInfo;
    std::vector<uint8_t> authToken = { 1 };
    EngGlobalConfigParam globalParam;
    EngReuseUnlockParam reuseParam;
    EngReuseUnlockInfo reuseInfo;
    EngScheduleInfo localSchedule;
    EngAuthResultInfo authResultFromMessage;
    std::vector<int32_t> userIds = { SCEN_TEST_USER_ID };
    std::vector<int32_t> authTypes = { 1 };
    std::vector<int32_t> validTypes;
    std::vector<uint8_t> signedInfo;
    std::vector<EnrolledInfo> enrolledInfos;
    std::vector<EngExtUserInfo> extUserInfos;
    sptr<IMessageCallback> messageCallback(new TestEngineMessageCallback());

    EXPECT_EQ(engine.GetCredential(SCEN_TEST_USER_ID, 1, credentialInfos), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.DeleteCredential(SCEN_TEST_USER_ID, 1, authToken, operateResult), ENGINE_UNAVAILABLE);
    uint64_t secureUid = 0;
    int32_t pinSubType = 0;
    EXPECT_EQ(engine.GetUserInfo(SCEN_TEST_USER_ID, secureUid, pinSubType, enrolledInfos), ENGINE_UNAVAILABLE);
    std::vector<uint8_t> rootSecret;
    EXPECT_EQ(engine.DeleteUser(SCEN_TEST_USER_ID, authToken, credentialInfos, rootSecret), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.EnforceDeleteUser(SCEN_TEST_USER_ID, credentialInfos), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.GetAllExtUserInfo(extUserInfos), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.GetCredentialById(1, credentialInfo), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.ClearUnavailableCredential(userIds, credentialInfos), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.UpdateAbandonResult(SCEN_TEST_USER_ID, authToken, credentialInfos), ENGINE_UNAVAILABLE);
    // the type is validated before the HDI is consulted
    globalParam.type = static_cast<int32_t>(EngGlobalConfigType::ENABLE_STATUS);
    EXPECT_EQ(engine.SetGlobalConfigParam(globalParam), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.RegisterMessageCallback(messageCallback), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.GetValidSolution(SCEN_TEST_USER_ID, authTypes, TEST_AUTH_TRUST_LEVEL, validTypes),
        ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.CheckReuseUnlockResult(reuseParam, reuseInfo), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.GetLocalScheduleFromMessage("udid", authToken, localSchedule), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.GetAuthResultFromMessage("udid", authToken, authResultFromMessage), ENGINE_UNAVAILABLE);
    EXPECT_EQ(engine.GetSignedExecutorInfo(authTypes, 1, "udid", signedInfo), ENGINE_UNAVAILABLE);
}

// ---- capability stubs and parameter validation ----

HWTEST_F(HdiEngineScenariosTest, UnsupportedCapabilities_ReturnCapabilityNotSupported, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    std::vector<EngLaunchServiceRegisterInfo> serviceList;
    std::vector<EngLaunchServiceFlatInfo> flatInfos;
    EngLaunchServiceKey launchKey;
    std::optional<EngLaunchServiceKey> key { launchKey };
    EngLaunchServiceType serviceType;
    std::vector<uint8_t> token = { 1 };
    EngRedeemTokenInput redeemInput;
    std::vector<uint8_t> authTokenOut;
    EngGlobalConfigParam globalParam;
    EngGlobalConfigValue configValue;
    std::vector<EngCredentialInfo> credentialInfos;
    uint64_t latestTime = 0;

    EXPECT_EQ(engine.RegisterLaunchService(serviceList, flatInfos), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.UnRegisterLaunchService(SCEN_TEST_USER_ID, key), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.GetLaunchServiceInfo(SCEN_TEST_USER_ID, key, flatInfos), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.GetLaunchServiceList({ SCEN_TEST_USER_ID }, flatInfos), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.GetAppLaunchServiceType(SCEN_TEST_USER_ID, serviceType), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.SetLaunchServiceState(SCEN_TEST_USER_ID, token, EngLaunchServiceState::AGENT_ACTIVE),
        CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.SetDaemonAllowedlist(SCEN_TEST_USER_ID, { "app" }, true), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.SetDaemonForbiddenlist(SCEN_TEST_USER_ID, { "app" }, false), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.CheckEnterpriseAccountAuthCaller(SCEN_TEST_USER_ID, "proc"), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.GetLatestEnrollmentTime(SCEN_TEST_USER_ID, 1, latestTime), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.RedeemScheduledAuthToken(redeemInput, authTokenOut), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.SetUserConfigParam(globalParam), CAPABILITY_NOT_SUPPORTED);
    EXPECT_EQ(engine.GetUserConfigParam(SCEN_TEST_USER_ID, 1, 1, configValue), CAPABILITY_NOT_SUPPORTED);
    // DeleteSubProfile is accepted without reaching the driver
    EXPECT_EQ(engine.DeleteSubProfile(SCEN_TEST_USER_ID, 1, credentialInfos), SUCCESS);
}

HWTEST_F(HdiEngineScenariosTest, BeginAuthenticationExt_WithRedemptionSchedules_IsUnsupported, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    EngAuthParamExt param;
    param.tokenRedemptionSchedules.push_back(RedemptionSchedule {});
    std::vector<EngScheduleInfo> scheduleInfos;
    AcquireInfoCallback acquireCallback;
    EXPECT_EQ(engine.BeginAuthenticationExt(SCEN_TEST_CONTEXT_ID, param, scheduleInfos, acquireCallback),
        CAPABILITY_NOT_SUPPORTED);
    EXPECT_TRUE(scheduleInfos.empty());
}

HWTEST_F(HdiEngineScenariosTest, SetGlobalConfigParam_ValidType_DelegatesToHdi, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    EngGlobalConfigParam pinParam;
    pinParam.type = static_cast<int32_t>(EngGlobalConfigType::PIN_EXPIRED_PERIOD);
    pinParam.value.pinExpiredPeriod = SCEN_TEST_PIN_EXPIRED_PERIOD;
    EXPECT_CALL(*mock_, SetGlobalConfigParam(_)).Times(2).WillRepeatedly(Return(0));
    EXPECT_EQ(engine.SetGlobalConfigParam(pinParam), SUCCESS);

    EngGlobalConfigParam enableParam;
    enableParam.type = static_cast<int32_t>(EngGlobalConfigType::ENABLE_STATUS);
    enableParam.value.enableStatus = 1;
    EXPECT_EQ(engine.SetGlobalConfigParam(enableParam), SUCCESS);

    EngGlobalConfigParam invalidParam;
    invalidParam.type = SCEN_TEST_INVALID_CONFIG_TYPE;
    EXPECT_EQ(engine.SetGlobalConfigParam(invalidParam), INVALID_PARAMETERS);
}

HWTEST_F(HdiEngineScenariosTest, GlobalConfigParamConvert_HandleBothConfigTypes, TestSize.Level0)
{
    HdiGlobalConfigParam hdiEnable;
    hdiEnable.type = static_cast<int32_t>(EngGlobalConfigType::ENABLE_STATUS);
    hdiEnable.value.enableStatus = SCEN_TEST_ENABLE_STATUS_RAW;
    EngGlobalConfigParam engEnable = HdiToEng(hdiEnable);
    EXPECT_EQ(engEnable.type, static_cast<int32_t>(EngGlobalConfigType::ENABLE_STATUS));
    EXPECT_EQ(engEnable.value.enableStatus, true); // bool on the engine side

    HdiGlobalConfigParam hdiPin;
    hdiPin.type = static_cast<int32_t>(EngGlobalConfigType::PIN_EXPIRED_PERIOD);
    hdiPin.value.pinExpiredPeriod = SCEN_TEST_PIN_EXPIRED_PERIOD_HDI;
    EngGlobalConfigParam engPin = HdiToEng(hdiPin);
    EXPECT_EQ(engPin.value.pinExpiredPeriod, SCEN_TEST_PIN_EXPIRED_PERIOD_HDI);
}

HWTEST_F(HdiEngineScenariosTest, RegisterMessageCallback_NullCallback_ReturnsInvalidParameters, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    sptr<IMessageCallback> nullCallback(nullptr);
    EXPECT_EQ(engine.RegisterMessageCallback(nullCallback), INVALID_PARAMETERS);
}

// ---- HdiMessageCallbackBridge ----

HWTEST_F(HdiEngineScenariosTest, MessageBridge_NullDelegate_ReturnsHdfFailure, TestSize.Level0)
{
    sptr<HdiMessageCallbackBridge> bridge = new HdiMessageCallbackBridge(nullptr);
    EXPECT_EQ(bridge->OnMessage(SCEN_TEST_CONTEXT_ID, 1, { 1 }), HDF_FAILURE_CODE);
}

HWTEST_F(HdiEngineScenariosTest, MessageBridge_MapsDelegateResultToHdfCode, TestSize.Level0)
{
    auto delegate = sptr<TestEngineMessageCallback>(new TestEngineMessageCallback());
    sptr<HdiMessageCallbackBridge> bridge = new HdiMessageCallbackBridge(delegate);

    delegate->nextResult_ = SUCCESS;
    EXPECT_EQ(bridge->OnMessage(SCEN_TEST_CONTEXT_ID, 1, { 1 }), HDF_SUCCESS_CODE);

    delegate->nextResult_ = 3;
    EXPECT_EQ(bridge->OnMessage(SCEN_TEST_CONTEXT_ID, 1, { 1 }), HDF_FAILURE_CODE);
}

// ---- driver state listeners ----

HWTEST_F(HdiEngineScenariosTest, SetStatusCallback_CreatesListener_AndDrivesStatusEvents, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    // samgr is stubbed to return no proxy in tests, so subscribing the driver
    // manager listener must fail and the engine reports false.
    EXPECT_FALSE(engine.SetStatusCallback([](bool running) { (void)running; }));
    EXPECT_NE(engine.driverStatusListener_, nullptr);
    // second call reuses the existing driver status listener
    EXPECT_FALSE(engine.SetStatusCallback([](bool running) { (void)running; }));

    const char *serviceName = "user_auth_interface_service";
    HDI::ServiceManager::V1_0::ServiceStatus other = { "another_service", 0,
        HDI::ServiceManager::V1_0::SERVIE_STATUS_START, "" };
    engine.driverStatusListener_->OnReceive(other);

    HDI::ServiceManager::V1_0::ServiceStatus start = { serviceName, 0, HDI::ServiceManager::V1_0::SERVIE_STATUS_START,
        "" };
    engine.driverStatusListener_->OnReceive(start);
    HDI::ServiceManager::V1_0::ServiceStatus stop = { serviceName, 0, HDI::ServiceManager::V1_0::SERVIE_STATUS_STOP,
        "" };
    engine.driverStatusListener_->OnReceive(stop);
    HDI::ServiceManager::V1_0::ServiceStatus change = { serviceName, 0, HDI::ServiceManager::V1_0::SERVIE_STATUS_CHANGE,
        "" };
    engine.driverStatusListener_->OnReceive(change);
}

HWTEST_F(HdiEngineScenariosTest, OnDriverManagerAdd_WithoutListener_ReturnsEarly, TestSize.Level0)
{
    // No SetStatusCallback on this engine: OnDriverManagerAdd returns before touching the
    // service manager. OnDriverManagerRemove is not called on a stack engine: it posts a
    // task that captures `this` onto the shared handler thread.
    HdiEngineImpl engine;
    EXPECT_NO_THROW(engine.OnDriverManagerAdd());
}

HWTEST_F(HdiEngineScenariosTest, OnDriverManagerAdd_WithListener_RegistersAndNotifies, TestSize.Level0)
{
    // the static engine outlives the handler thread, so the posted notifications stay valid
    auto &engine = GetScenarioEngine();
    auto status = std::make_shared<std::atomic<int32_t>>(-1);
    engine.SetStatusCallback([status](bool running) { *status = running ? 1 : 0; });
    // The fake HDI service manager accepts the registration and GetService stays empty,
    // so the engine reports a "not running" snapshot, then the removal does the same.
    EXPECT_NO_THROW(engine.OnDriverManagerAdd());
    EXPECT_NO_THROW(engine.OnDriverManagerRemove());
    // fence: everything posted before this point has run once the fence task
    // runs (the fake thread handler drains its queue synchronously)
    ThreadHandler::GetSingleThreadInstance()->EnsureTask([]() {});
    DrainPendingTasks();
    EXPECT_EQ(*status, 0);
}

HWTEST_F(HdiEngineScenariosTest, EngineBasics_CoverTrivialAccessors, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    EXPECT_EQ(engine.GetCapability(), 0U);
    EXPECT_FALSE(engine.GetType().empty());
    EngCallerAuthInfo callerInfo;
    EXPECT_FALSE(engine.IsWidgetCallerAllowedOnLockScreen(callerInfo));
}

// ---- conversion of non-empty HDI lists ----

HWTEST_F(HdiEngineScenariosTest, BeginAuthentication_ReturnsConvertedScheduleInfos, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    ON_CALL(*mock_, BeginAuthentication(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<SCHEDULE_LIST_ARG_INDEX>(std::vector<HdiScheduleInfo>(1)), Return(0)));
    EngAuthParam param;
    std::vector<EngScheduleInfo> scheduleInfos;
    EXPECT_EQ(engine.BeginAuthentication(SCEN_TEST_CONTEXT_ID, param, scheduleInfos), SUCCESS);
    EXPECT_EQ(scheduleInfos.size(), 1U);
}

HWTEST_F(HdiEngineScenariosTest, GetAllExtUserInfo_ReturnsConvertedInfos, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    ON_CALL(*mock_, GetAllExtUserInfo(_))
        .WillByDefault(DoAll(SetArgReferee<0>(std::vector<HdiExtUserInfo>(1)), Return(0)));
    std::vector<EngExtUserInfo> userInfos;
    EXPECT_EQ(engine.GetAllExtUserInfo(userInfos), SUCCESS);
    EXPECT_EQ(userInfos.size(), 1U);
}

HWTEST_F(HdiEngineScenariosTest, BeginAuthenticationExt_ReturnsConvertedScheduleInfos, TestSize.Level0)
{
    auto &engine = GetScenarioEngine();
    ON_CALL(*mock_, BeginAuthenticationExt(_, _, _))
        .WillByDefault(DoAll(SetArgReferee<SCHEDULE_LIST_ARG_INDEX>(std::vector<HdiScheduleInfo>(1)), Return(0)));
    EngAuthParamExt param;
    std::vector<EngScheduleInfo> scheduleInfos;
    AcquireInfoCallback acquireCallback;
    EXPECT_EQ(engine.BeginAuthenticationExt(SCEN_TEST_CONTEXT_ID, param, scheduleInfos, acquireCallback), SUCCESS);
    EXPECT_EQ(scheduleInfos.size(), 1U);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
