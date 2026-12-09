/*
 * Copyright (c) 2021-2022 Huawei Device Co., Ltd.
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

#include "enroll_command.h"
#include "iam_check.h"
#include "iam_mem.h"
#include "iam_ptr.h"
#include "collect_command.h"
#include "async_command_base.h"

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

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class EnrollCommandTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void EnrollCommandTest::SetUpTestCase()
{
}

void EnrollCommandTest::TearDownTestCase()
{
}

void EnrollCommandTest::SetUp()
{
}

void EnrollCommandTest::TearDown()
{
}

HWTEST_F(EnrollCommandTest, EnrollCommand_OnResultTest_001, TestSize.Level0)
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
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, 3);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<EnrollCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnResult(testResultCode, testExtraInfo);
}

HWTEST_F(EnrollCommandTest, EnrollCommand_OnResultTest_002, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const ResultCode testResultCode = static_cast<ResultCode>(456);
    static const std::vector<uint8_t> testExtraInfo = {7, 8, 9};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, Finish(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](uint64_t scheduleId, int32_t resultCode, const Attributes &finalResult) {
            // return error
            return USERAUTH_ERROR;
        });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, 3);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<EnrollCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnResult(testResultCode, testExtraInfo);
}

HWTEST_F(EnrollCommandTest, EnrollCommand_OnResultTest_003, TestSize.Level0)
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
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, 3);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<EnrollCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnResult(testResultCode);
}

HWTEST_F(EnrollCommandTest, EnrollCommand_OnResultTest_004, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const ResultCode testResultCode = static_cast<ResultCode>(456);
    static const std::vector<uint8_t> testExtraInfo = {};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, Finish(_, _, _)).Times(Exactly(1));
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, 3);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<EnrollCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnResult(testResultCode);
    command->OnResult(testResultCode);
    command->OnResult(testResultCode);
}

HWTEST_F(EnrollCommandTest, EnrollCommand_OnAcquireInfoTest_001, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const uint64_t testAcquire = 456;
    static const std::vector<uint8_t> testExtraInfo = {7, 8, 9};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, SendData(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](uint64_t scheduleId, ExecutorRole dstRole, const std::shared_ptr<AuthMessage> &msg) {
            EXPECT_EQ(scheduleId, testScheduleId);
            EXPECT_EQ(dstRole, SCHEDULER);
            EXPECT_NE(msg, nullptr);
            std::vector<uint8_t> extraInfo;
            return USERAUTH_SUCCESS;
        });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, 3);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<EnrollCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
}

HWTEST_F(EnrollCommandTest, EnrollCommand_OnAcquireInfoTest_002, TestSize.Level0)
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
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, 3);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<EnrollCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
}

HWTEST_F(EnrollCommandTest, EnrollCommand_OnAcquireInfoTest_003, TestSize.Level0)
{
    static const uint64_t testScheduleId = 123;
    static const uint64_t testAcquire = 456;
    static const std::vector<uint8_t> testExtraInfo = {7, 8, 9};

    auto messenger = MakeShared<MockIExecutorMessenger>();
    ASSERT_NE(messenger, nullptr);
    EXPECT_CALL(*messenger, SendData(_, _, _))
        .Times(Exactly(3))
        .WillOnce([](uint64_t scheduleId, int32_t dstType, std::shared_ptr<AuthMessage> msg) {
            return USERAUTH_SUCCESS;
        })
        .WillOnce([](uint64_t scheduleId, int32_t dstType, std::shared_ptr<AuthMessage> msg) {
            return USERAUTH_ERROR;
        })
        .WillOnce([](uint64_t scheduleId, int32_t dstType, std::shared_ptr<AuthMessage> msg) {
            return USERAUTH_SUCCESS;
        });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, 3);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<EnrollCommand>(executor, testScheduleId, attr, messenger);
    ASSERT_NE(command, nullptr);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
    command->OnAcquireInfo(testAcquire, testExtraInfo);
}

HWTEST_F(EnrollCommandTest, EnrollCommand_MixTest_003, TestSize.Level0)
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
        .WillRepeatedly([](uint64_t scheduleId, int32_t dstType,
                            std::shared_ptr<AuthMessage> msg) { return USERAUTH_SUCCESS; });
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, 3);
    ASSERT_NE(executor, nullptr);
    Attributes attr;
    auto command = Common::MakeShared<EnrollCommand>(executor, testScheduleId, attr, messenger);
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

HWTEST_F(EnrollCommandTest, CollectCommand_MixTest_001, TestSize.Level0)
{
    uint16_t hdiId = 3;
    auto executor = Common::MakeShared<Executor>(nullptr, nullptr, hdiId);
    ASSERT_NE(executor, nullptr);

    uint64_t scheduleId = 0;
    Attributes attributes;
    std::shared_ptr<ExecutorMessenger> executorMessenger = {};
    CollectCommand collectCommand = { executor, scheduleId, attributes, executorMessenger };
    collectCommand.SendRequest();
    ResultCode result = ResultCode::SUCCESS;
    std::vector<uint8_t> extraInfo = {};
    collectCommand.OnResultInner(result, extraInfo);
}
// Covers frameworks/native/executors/src/async_command/enroll_command.cpp:
// each "attribute missing" early return of SendRequest, the optional
// additional info, and the result paths of OnResultInner.

namespace {
constexpr uint64_t TEST_SCHEDULE_ID = 654;
constexpr uint32_t TEST_TOKEN_ID = 21;
constexpr int32_t TEST_USER_ID = 102;
const std::vector<uint8_t> TEST_EXTRA_INFO = {9, 9, 9};
const std::string TEST_ADDITIONAL_INFO = "test-additional";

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

Attributes MakeCompleteAttributes()
{
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID));
    EXPECT_TRUE(attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO));
    EXPECT_TRUE(attrs.SetInt32Value(Attributes::ATTR_USER_ID, TEST_USER_ID));
    return attrs;
}

std::shared_ptr<EnrollCommand> MakeCommand(const CommandRig &rig, const Attributes &attrs)
{
    return MakeShared<EnrollCommand>(rig.executor, TEST_SCHEDULE_ID, attrs, rig.messenger);
}
} // namespace

// ---- SendRequest: one missing attribute per case ----

HWTEST_F(EnrollCommandTest, SendRequest_MissingTokenIdFail, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO));
    EXPECT_TRUE(attrs.SetInt32Value(Attributes::ATTR_USER_ID, TEST_USER_ID));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ENROLL), 0U);
}

HWTEST_F(EnrollCommandTest, SendRequest_MissingExtraInfoFail, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID));
    EXPECT_TRUE(attrs.SetInt32Value(Attributes::ATTR_USER_ID, TEST_USER_ID));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ENROLL), 0U);
}

HWTEST_F(EnrollCommandTest, SendRequest_MissingUserIdFail, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs;
    EXPECT_TRUE(attrs.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID));
    EXPECT_TRUE(attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ENROLL), 0U);
}

// ---- SendRequest: success path ----

HWTEST_F(EnrollCommandTest, SendRequest_ForwardsAllParametersToHdi, TestSize.Level0)
{
    auto rig = MakeRig();
    Attributes attrs = MakeCompleteAttributes();
    EXPECT_TRUE(attrs.SetStringValue(Attributes::ATTR_ADDITIONAL_INFO, TEST_ADDITIONAL_INFO));
    EXPECT_EQ(MakeCommand(rig, attrs)->StartProcess(), Success());
    EXPECT_EQ(rig.hdi->GetLastScheduleId(), TEST_SCHEDULE_ID);
    EnrollParam param = rig.hdi->GetLastEnrollParam();
    EXPECT_EQ(param.tokenId, TEST_TOKEN_ID);
    EXPECT_EQ(param.extraInfo, TEST_EXTRA_INFO);
    EXPECT_EQ(param.userId, TEST_USER_ID);
    EXPECT_EQ(param.additionalInfo, TEST_ADDITIONAL_INFO);
    EXPECT_NE(rig.hdi->GetLastCallback(), nullptr);
}

// ATTR_ADDITIONAL_INFO is optional: absent leaves the parameter empty.
HWTEST_F(EnrollCommandTest, SendRequest_WithoutAdditionalInfoIsEmpty, TestSize.Level0)
{
    auto rig = MakeRig();
    EXPECT_EQ(MakeCommand(rig, MakeCompleteAttributes())->StartProcess(), Success());
    EXPECT_TRUE(rig.hdi->GetLastEnrollParam().additionalInfo.empty());
}

HWTEST_F(EnrollCommandTest, SendRequest_HdiFailReturnsHdiResult, TestSize.Level0)
{
    auto rig = MakeRig();
    rig.hdi->SetResult(MockRecordIAuthExecutorHdi::CALL_ENROLL, ResultCode::LOCKED);
    EXPECT_EQ(MakeCommand(rig, MakeCompleteAttributes())->StartProcess(),
        static_cast<int32_t>(ResultCode::LOCKED));
}

HWTEST_F(EnrollCommandTest, SendRequest_HdiDisconnectedFail, TestSize.Level0)
{
    auto rig = MakeRig();
    rig.executor->OnHdiDisconnect();
    EXPECT_EQ(MakeCommand(rig, MakeCompleteAttributes())->StartProcess(), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ENROLL), 0U);
}

HWTEST_F(EnrollCommandTest, StartProcess_ExecutorReleasedFail, TestSize.Level0)
{
    auto rig = MakeRig();
    auto command = MakeCommand(rig, MakeCompleteAttributes());
    rig.executor.reset();
    EXPECT_EQ(command->StartProcess(), GeneralError());
}

// ---- OnResult ----

HWTEST_F(EnrollCommandTest, OnResult_FinishesWithResultAndExtraInfo, TestSize.Level0)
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

HWTEST_F(EnrollCommandTest, OnResult_ExecutorReleasedStillFinishes, TestSize.Level0)
{
    auto rig = MakeRig();
    auto command = MakeCommand(rig, MakeCompleteAttributes());
    rig.executor.reset();
    // GetAuthType reports INVALID_AUTH_TYPE for the trace, the finish still goes out
    EXPECT_NO_THROW(command->OnResult(ResultCode::SUCCESS, TEST_EXTRA_INFO));
    EXPECT_EQ(rig.messenger->GetFinishCount(), 1U);
}

HWTEST_F(EnrollCommandTest, OnResult_MessengerFinishFailIsTolerated, TestSize.Level0)
{
    auto rig = MakeRig();
    rig.messenger->SetFinishResult(USERAUTH_ERROR);
    auto command = MakeCommand(rig, MakeCompleteAttributes());
    EXPECT_NO_THROW(command->OnResult(ResultCode::SUCCESS, TEST_EXTRA_INFO));
    EXPECT_EQ(rig.messenger->GetFinishCount(), 1U);
}

HWTEST_F(EnrollCommandTest, OnResult_NoMessengerIsTolerated, TestSize.Level0)
{
    auto rig = MakeRig();
    auto command = MakeShared<EnrollCommand>(rig.executor, TEST_SCHEDULE_ID, MakeCompleteAttributes(), nullptr);
    EXPECT_NO_THROW(command->OnResult(ResultCode::SUCCESS, TEST_EXTRA_INFO));
    EXPECT_EQ(rig.messenger->GetFinishCount(), 0U);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
