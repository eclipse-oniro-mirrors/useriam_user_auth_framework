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

#include "gtest/gtest.h"

#include "auth_command.h"
#include "iam_check.h"
#include "iam_mem.h"
#include "iam_ptr.h"

#include "executor.h"
#include "mock_iexecutor_messenger.h"
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "attributes.h"
#include "iam_common_defines.h"
#include "mock_record_executor_mgr_wrapper.h"
#include "mock_record_executor_messenger.h"
#include "mock_record_iauth_executor_hdi.h"

using namespace std;
using namespace testing;
using namespace testing::ext;
using namespace OHOS::UserIam;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace {
constexpr uint32_t TEST_EXECUTOR_INDEX = 3;
}


namespace OHOS {
namespace UserIam {
namespace UserAuth {
class AuthCommandTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void AuthCommandTest::SetUpTestCase()
{
}

void AuthCommandTest::TearDownTestCase()
{
}

void AuthCommandTest::SetUp()
{
}

void AuthCommandTest::TearDown()
{
}

HWTEST_F(AuthCommandTest, AuthCommand_OnResultTest_001, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const ResultCode testResultCode = static_cast<ResultCode>(456);
    static const std::vector<uint8_t> testExtraInfo = {7, 8, 9};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, Finish(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](uint64_t scheduleId, int32_t resultCode, const Attributes &finalResult) {
            EXPECT_EQ(scheduleId, testScheduleId);
            EXPECT_EQ(resultCode, testResultCode);
            uint32_t attrResultCode;
            EXPECT_EQ(finalResult.GetUint32Value(Attributes::ATTR_RESULT_CODE, attrResultCode), true);
            EXPECT_EQ(attrResultCode, static_cast<uint32_t>(testResultCode));
            std::vector<uint8_t> extraInfo;
            EXPECT_EQ(finalResult.GetUint8ArrayValue(Attributes::ATTR_RESULT, extraInfo), true);
            EXPECT_EQ(extraInfo, testExtraInfo);
            return USERAUTH_SUCCESS;
        });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, TEST_EXECUTOR_INDEX);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<AuthCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnResult(testResultCode, testExtraInfo);
}

HWTEST_F(AuthCommandTest, AuthCommand_OnResultTest_002, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const ResultCode testResultCode = static_cast<ResultCode>(456);
    static const std::vector<uint8_t> testExtraInfo = {7, 8, 9};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, Finish(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](uint64_t scheduleId, int32_t resultCode, const Attributes &finalResult) {
            return USERAUTH_ERROR;
        });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, TEST_EXECUTOR_INDEX);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<AuthCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnResult(testResultCode, testExtraInfo);
}

HWTEST_F(AuthCommandTest, AuthCommand_OnResultTest_003, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const ResultCode testResultCode = static_cast<ResultCode>(456);
    static const std::vector<uint8_t> testExtraInfo = {};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, Finish(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](uint64_t scheduleId, int32_t resultCode, const Attributes &finalResult) {
            EXPECT_EQ(scheduleId, testScheduleId);
            EXPECT_EQ(resultCode, testResultCode);
            uint32_t attrResultCode;
            EXPECT_EQ(finalResult.GetUint32Value(Attributes::ATTR_RESULT_CODE, attrResultCode), true);
            EXPECT_EQ(attrResultCode, static_cast<uint32_t>(testResultCode));
            std::vector<uint8_t> extraInfo;
            EXPECT_EQ(finalResult.GetUint8ArrayValue(Attributes::ATTR_RESULT, extraInfo), true);
            EXPECT_EQ(extraInfo, testExtraInfo);
            return USERAUTH_SUCCESS;
        });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, TEST_EXECUTOR_INDEX);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<AuthCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnResult(testResultCode);
}

HWTEST_F(AuthCommandTest, AuthCommand_OnResultTest_004, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const ResultCode testResultCode = static_cast<ResultCode>(456);
    static const std::vector<uint8_t> testExtraInfo = {};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, Finish(_, _, _)).Times(Exactly(1));
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, TEST_EXECUTOR_INDEX);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<AuthCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnResult(testResultCode);
    command->OnResult(testResultCode);
    command->OnResult(testResultCode);
}

HWTEST_F(AuthCommandTest, AuthCommand_OnAcquireInfoTest_001, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const uint64_t testAcquire = 456;
    static const std::vector<uint8_t> testExtraInfo = {7, 8, 9};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, SendData(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](uint64_t scheduleId, ExecutorRole dstRole,
                      const std::shared_ptr<AuthMessage> &msg) {
            EXPECT_EQ(scheduleId, testScheduleId);
            EXPECT_EQ(dstRole, SCHEDULER);
            EXPECT_NE(msg, nullptr);
            return USERAUTH_SUCCESS;
        });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, TEST_EXECUTOR_INDEX);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<AuthCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
}

HWTEST_F(AuthCommandTest, AuthCommand_OnAcquireInfoTest_002, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const uint64_t testAcquire = 456;
    static const std::vector<uint8_t> testExtraInfo = {7, 8, 9};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, SendData(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](uint64_t scheduleId, ExecutorRole dstRole,
                      const std::shared_ptr<AuthMessage> &msg) { return USERAUTH_ERROR; });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, TEST_EXECUTOR_INDEX);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<AuthCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
}

HWTEST_F(AuthCommandTest, AuthCommand_OnAcquireInfoTest_003, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const uint64_t testAcquire = 456;
    static const std::vector<uint8_t> testExtraInfo = {7, 8, 9};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, SendData(_, _, _))
        .Times(Exactly(3))
        .WillOnce([](uint64_t scheduleId, ExecutorRole dstRole, const std::shared_ptr<AuthMessage> &msg) {
            return USERAUTH_SUCCESS;
        })
        .WillOnce([](uint64_t scheduleId, ExecutorRole dstRole, const std::shared_ptr<AuthMessage> &msg) {
            return USERAUTH_ERROR;
        })
        .WillOnce([](uint64_t scheduleId, ExecutorRole dstRole, const std::shared_ptr<AuthMessage> &msg) {
            return USERAUTH_SUCCESS;
        });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, TEST_EXECUTOR_INDEX);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<AuthCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
}

HWTEST_F(AuthCommandTest, AuthCommand_MixTest_003, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const uint64_t testAcquire = 456;
    static const ResultCode testResultCode = static_cast<ResultCode>(456);
    static const std::vector<uint8_t> testExtraInfo = {7, 8, 9};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, Finish(_, _, _)).Times(Exactly(1));
    EXPECT_CALL(*messenger, SendData(_, _, _))
        .Times(Exactly(3))
        .WillRepeatedly([](uint64_t scheduleId, ExecutorRole dstRole,
                            const std::shared_ptr<AuthMessage> &msg) { return USERAUTH_SUCCESS; });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, TEST_EXECUTOR_INDEX);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<AuthCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
    command->OnResult(testResultCode);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
    command->OnResult(testResultCode);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
}

HWTEST_F(AuthCommandTest, AuthCommand_MixTest_004, TestSize.Level0)
{
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, TEST_EXECUTOR_INDEX);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    uint64_t testScheduleId = 0;
    auto command = Common::MakeShared<AuthCommand>(executor, testScheduleId, attr, nullptr);
    ASSERT_NE(command, nullptr);
    EXPECT_EQ(command->GetAuthType(), INVALID_AUTH_TYPE);
    EXPECT_EQ(command->GetExecutorHdi(), nullptr);
    int destRole = 0;
    std::vector<uint8_t> msg = {};
    EXPECT_NO_THROW(command->OnMessage(destRole, msg));
    EXPECT_NO_THROW(command->OnHdiDisconnect());
    EXPECT_NO_THROW(command->EndProcess());
}

namespace {
constexpr uint64_t TEST_SCHEDULE_ID = 321;
constexpr uint64_t TEST_TEMPLATE_ID = 55;
constexpr uint32_t TEST_TOKEN_ID = 9;
constexpr int32_t TEST_USER_ID = 101;
const std::vector<uint8_t> TEST_EXTRA_INFO = {7, 8};
const std::string TEST_TITLE = "test-title";

int32_t Success()
{
    return static_cast<int32_t>(ResultCode::SUCCESS);
}

int32_t GeneralError()
{
    return static_cast<int32_t>(ResultCode::GENERAL_ERROR);
}

struct CommandRig {
    std::shared_ptr<MockRecordIAuthExecutorHdi> hdi;
    std::shared_ptr<MockRecordExecutorMessenger> messenger;
    std::shared_ptr<Executor> executor;
};

// Builds the executor and messenger the command is bound to.
CommandRig MakeRig()
{
    CommandRig rig;
    auto mgrWrapper = MakeShared<MockRecordExecutorMgrWrapper>();
    rig.hdi = MakeShared<MockRecordIAuthExecutorHdi>();
    ExecutorInfo info = {};
    info.authType = FACE;
    info.executorRole = ALL_IN_ONE;
    rig.hdi->SetExecutorInfo(info);
    rig.executor = MakeShared<Executor>(mgrWrapper, rig.hdi, 1);
    rig.messenger = MakeShared<MockRecordExecutorMessenger>();
    return rig;
}

// All attributes AuthCommand::SendRequest reads, so the hdi is reached.
Attributes MakeCompleteAttributes()
{
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID}));
    EXPECT_TRUE(attrs.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID));
    EXPECT_TRUE(attrs.SetBoolValue(Attributes::ATTR_END_AFTER_FIRST_FAIL, true));
    EXPECT_TRUE(attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO));
    EXPECT_TRUE(attrs.SetInt32Value(Attributes::ATTR_AUTH_INTENTION, 1));
    EXPECT_TRUE(attrs.SetInt32Value(Attributes::ATTR_USER_ID, TEST_USER_ID));
    return attrs;
}

std::shared_ptr<AuthCommand> MakeCommand(const CommandRig &rig, const Attributes &attrs)
{
    return MakeShared<AuthCommand>(rig.executor, TEST_SCHEDULE_ID, attrs, rig.messenger);
}
} // namespace

// ---- SendRequest: one missing attribute per case ----

HWTEST_F(AuthCommandTest, SendRequest_MissingTemplateIdListFail, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE), 0U);
}

HWTEST_F(AuthCommandTest, SendRequest_MissingTokenIdFail, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID}));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE), 0U);
}

HWTEST_F(AuthCommandTest, SendRequest_MissingEndAfterFirstFailFail, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID}));
    EXPECT_TRUE(attrs.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE), 0U);
}

HWTEST_F(AuthCommandTest, SendRequest_MissingExtraInfoFail, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID}));
    EXPECT_TRUE(attrs.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID));
    EXPECT_TRUE(attrs.SetBoolValue(Attributes::ATTR_END_AFTER_FIRST_FAIL, false));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE), 0U);
}

HWTEST_F(AuthCommandTest, SendRequest_MissingAuthIntentFail, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID}));
    EXPECT_TRUE(attrs.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID));
    EXPECT_TRUE(attrs.SetBoolValue(Attributes::ATTR_END_AFTER_FIRST_FAIL, false));
    EXPECT_TRUE(attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE), 0U);
}

HWTEST_F(AuthCommandTest, SendRequest_MissingUserIdFail, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID}));
    EXPECT_TRUE(attrs.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID));
    EXPECT_TRUE(attrs.SetBoolValue(Attributes::ATTR_END_AFTER_FIRST_FAIL, false));
    EXPECT_TRUE(attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO));
    EXPECT_TRUE(attrs.SetInt32Value(Attributes::ATTR_AUTH_INTENTION, 1));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE), 0U);
}

// ---- SendRequest: success path forwards every parameter ----

HWTEST_F(AuthCommandTest, SendRequest_ForwardsAllParametersToHdi, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs = MakeCompleteAttributes();
    EXPECT_TRUE(attrs.SetInt32Value(Attributes::ATTR_AUTH_SCENE, AUTH_SCENE_WIDGET_AUTH_NO_DISTURB));
    EXPECT_TRUE(attrs.SetStringValue(Attributes::ATTR_WIDGET_TITLE, TEST_TITLE));
    auto command = MakeCommand(rig, attrs);
    EXPECT_EQ(command->StartProcess(), Success());
    EXPECT_EQ(rig.hdi->GetLastScheduleId(), TEST_SCHEDULE_ID);
    AuthenticateParam param = rig.hdi->GetLastAuthenticateParam();
    EXPECT_EQ(param.tokenId, TEST_TOKEN_ID);
    EXPECT_EQ(param.templateIdList, std::vector<uint64_t>({TEST_TEMPLATE_ID}));
    EXPECT_EQ(param.extraInfo, TEST_EXTRA_INFO);
    EXPECT_TRUE(param.endAfterFirstFail);
    EXPECT_EQ(param.authIntent, 1);
    EXPECT_EQ(param.userId, TEST_USER_ID);
    EXPECT_EQ(static_cast<int32_t>(param.authScene), static_cast<int32_t>(AUTH_SCENE_WIDGET_AUTH_NO_DISTURB));
    EXPECT_EQ(param.title, TEST_TITLE);
    EXPECT_NE(rig.hdi->GetLastCallback(), nullptr);
}

HWTEST_F(AuthCommandTest, SendRequest_HdiFailReturnsHdiResult, TestSize.Level0)
{
    auto rig = MakeRig();
    rig.hdi->SetResult(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE, ResultCode::LOCKED);
    auto command = MakeCommand(rig, MakeCompleteAttributes());
    EXPECT_EQ(command->StartProcess(), static_cast<int32_t>(ResultCode::LOCKED));
}

HWTEST_F(AuthCommandTest, SendRequest_HdiDisconnectedFail, TestSize.Level0)
{
    auto rig = MakeRig();
    rig.executor->OnHdiDisconnect();
    auto command = MakeCommand(rig, MakeCompleteAttributes());
    EXPECT_EQ(command->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE), 0U);
}

HWTEST_F(AuthCommandTest, StartProcess_ExecutorReleasedFail, TestSize.Level0)
{
    auto rig = MakeRig();
    auto command = MakeCommand(rig, MakeCompleteAttributes());
    rig.executor.reset();
    EXPECT_EQ(command->StartProcess(), GeneralError());
}

// ---- OnResult: what is reported through the messenger ----

HWTEST_F(AuthCommandTest, OnResult_FinishesWithResultAndExtraInfo, TestSize.Level0)
{
    auto rig = MakeRig();
    auto command = MakeCommand(rig, MakeCompleteAttributes());
    command->OnResult(ResultCode::SUCCESS, TEST_EXTRA_INFO);
    EXPECT_EQ(rig.messenger->GetFinishCount(), 1U);
    EXPECT_EQ(rig.messenger->GetLastResultCode(), static_cast<int32_t>(ResultCode::SUCCESS));
    std::shared_ptr<Attributes> finalResult = rig.messenger->GetLastFinalResult();
    ASSERT_NE(finalResult, nullptr);
    uint32_t resultCode = 0;
    EXPECT_TRUE(finalResult->GetUint32Value(Attributes::ATTR_RESULT_CODE, resultCode));
    EXPECT_EQ(resultCode, static_cast<uint32_t>(ResultCode::SUCCESS));
    std::vector<uint8_t> result;
    EXPECT_TRUE(finalResult->GetUint8ArrayValue(Attributes::ATTR_RESULT, result));
    EXPECT_EQ(result, TEST_EXTRA_INFO);
}

HWTEST_F(AuthCommandTest, OnResult_WithoutExtraInfoFinishes, TestSize.Level0)
{
    auto rig = MakeRig();
    auto command = MakeCommand(rig, MakeCompleteAttributes());
    command->OnResult(ResultCode::TIMEOUT);
    EXPECT_EQ(rig.messenger->GetFinishCount(), 1U);
    EXPECT_EQ(rig.messenger->GetLastResultCode(), static_cast<int32_t>(ResultCode::TIMEOUT));
}

HWTEST_F(AuthCommandTest, OnResult_MessengerFinishFailIsTolerated, TestSize.Level0)
{
    auto rig = MakeRig();
    rig.messenger->SetFinishResult(USERAUTH_ERROR);
    auto command = MakeCommand(rig, MakeCompleteAttributes());
    EXPECT_NO_THROW(command->OnResult(ResultCode::SUCCESS, TEST_EXTRA_INFO));
    EXPECT_EQ(rig.messenger->GetFinishCount(), 1U);
}

HWTEST_F(AuthCommandTest, OnResult_NoMessengerIsTolerated, TestSize.Level0)
{
    auto rig = MakeRig();
    auto command = MakeShared<AuthCommand>(rig.executor, TEST_SCHEDULE_ID, MakeCompleteAttributes(), nullptr);
    EXPECT_NO_THROW(command->OnResult(ResultCode::SUCCESS, TEST_EXTRA_INFO));
    EXPECT_EQ(rig.messenger->GetFinishCount(), 0U);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
