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

// Covers frameworks/native/executors/src/async_command/async_command_base.cpp
// directly. AsyncCommandBase is abstract, so the cases go through
// MockAsyncCommandBase, whose SendRequest result the test injects.

#include "gtest/gtest.h"

#include <cstdint>
#include <memory>
#include <vector>

#include "attributes.h"
#include "executor.h"
#include "iam_common_defines.h"
#include "iam_ptr.h"

#include "mock_record_executor_mgr_wrapper.h"
#include "mock_record_executor_messenger.h"
#include "mock_record_iauth_executor_hdi.h"
#include "mock_async_command_base.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::UserIam;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint64_t TEST_SCHEDULE_ID = 789;
const std::vector<uint8_t> TEST_EXTRA_INFO = {1, 2, 3};
constexpr int32_t TEST_ACQUIRE_INFO = 100;

int32_t Success()
{
    return static_cast<int32_t>(ResultCode::SUCCESS);
}

int32_t GeneralError()
{
    return static_cast<int32_t>(ResultCode::GENERAL_ERROR);
}

std::shared_ptr<Executor> MakeExecutor()
{
    auto mgrWrapper = MakeShared<MockRecordExecutorMgrWrapper>();
    auto hdi = MakeShared<MockRecordIAuthExecutorHdi>();
    ExecutorInfo info = {};
    info.authType = FACE;
    info.executorRole = ALL_IN_ONE;
    hdi->SetExecutorInfo(info);
    return MakeShared<Executor>(mgrWrapper, hdi, 1);
}

std::shared_ptr<MockAsyncCommandBase> MakeCommand(const std::shared_ptr<Executor> &executor,
    std::shared_ptr<ExecutorMessenger> messenger = nullptr)
{
    return MakeShared<MockAsyncCommandBase>(executor, TEST_SCHEDULE_ID, messenger);
}
} // namespace

class AsyncCommandBaseTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }
    static void TearDownTestCase()
    {
    }
    void SetUp()
    {
    }
    void TearDown()
    {
    }
};

// ---- StartProcess ----

HWTEST_F(AsyncCommandBaseTest, StartProcess_ExecutorReleasedFail, TestSize.Level0)
{
    std::shared_ptr<Executor> executor = MakeExecutor();
    auto command = MakeCommand(executor);
    executor.reset();
    EXPECT_EQ(command->StartProcess(), GeneralError());
    EXPECT_EQ(command->GetSendRequestCount(), 0U);
}

HWTEST_F(AsyncCommandBaseTest, StartProcess_SendRequestSuccess, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    EXPECT_EQ(command->StartProcess(), Success());
    EXPECT_EQ(command->GetSendRequestCount(), 1U);
}

HWTEST_F(AsyncCommandBaseTest, StartProcess_SendRequestFailReturnsError, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    command->SetSendRequestResult(ResultCode::INVALID_PARAMETERS);
    EXPECT_EQ(command->StartProcess(), static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
    // StartProcess registered the command, then EndProcess unregistered it: a
    // later disconnect must not report anything back to this command.
    EXPECT_EQ(command->GetOnResultInnerCount(), 0U);
    executor->RespondCallbackOnDisconnect();
    EXPECT_EQ(command->GetOnResultInnerCount(), 0U);
}

// Proves the removal really happened by showing the contrast: when
// SendRequest succeeds the command stays registered and a disconnect DOES
// report to it.
HWTEST_F(AsyncCommandBaseTest, StartProcess_SendRequestSuccessStaysRegistered, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    EXPECT_EQ(command->StartProcess(), Success());
    EXPECT_EQ(command->GetOnResultInnerCount(), 0U);
    executor->RespondCallbackOnDisconnect();
    EXPECT_EQ(command->GetOnResultInnerCount(), 1U);
    EXPECT_EQ(command->GetLastResult(), ResultCode::GENERAL_ERROR);
}

// OnResult after the executor died: OnResultInner still runs, EndProcess
// takes the "executor released" early return.
HWTEST_F(AsyncCommandBaseTest, OnResult_ExecutorReleasedEndProcessIsSafe, TestSize.Level0)
{
    std::shared_ptr<Executor> executor = MakeExecutor();
    auto command = MakeCommand(executor);
    executor.reset();
    command->OnResult(ResultCode::SUCCESS, TEST_EXTRA_INFO);
    EXPECT_EQ(command->GetOnResultInnerCount(), 1U);
    EXPECT_EQ(command->GetLastResult(), ResultCode::SUCCESS);
    EXPECT_EQ(command->GetLastExtraInfo(), TEST_EXTRA_INFO);
}

// ---- OnResult / OnHdiDisconnect ----

HWTEST_F(AsyncCommandBaseTest, OnResult_WithoutExtraInfoForwardsInner, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    command->OnResult(ResultCode::SUCCESS);
    EXPECT_EQ(command->GetOnResultInnerCount(), 1U);
    EXPECT_EQ(command->GetLastResult(), ResultCode::SUCCESS);
    EXPECT_TRUE(command->GetLastExtraInfo().empty());
}

HWTEST_F(AsyncCommandBaseTest, OnResult_TwiceIgnoresSecondCall, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    command->OnResult(ResultCode::SUCCESS, TEST_EXTRA_INFO);
    command->OnResult(ResultCode::GENERAL_ERROR, TEST_EXTRA_INFO);
    EXPECT_EQ(command->GetOnResultInnerCount(), 1U);
    EXPECT_EQ(command->GetLastResult(), ResultCode::SUCCESS);
}

HWTEST_F(AsyncCommandBaseTest, OnAcquireInfo_AfterResultIsIgnored, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    auto command = MakeCommand(executor, messenger);
    command->OnResult(ResultCode::SUCCESS);
    command->OnAcquireInfo(TEST_ACQUIRE_INFO, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 0U);
}

HWTEST_F(AsyncCommandBaseTest, OnMessage_AfterResultIsIgnored, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    auto command = MakeCommand(executor, messenger);
    command->OnResult(ResultCode::SUCCESS);
    command->OnMessage(SCHEDULER, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 0U);
}

HWTEST_F(AsyncCommandBaseTest, OnHdiDisconnect_ReportsGeneralError, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    command->OnHdiDisconnect();
    EXPECT_EQ(command->GetOnResultInnerCount(), 1U);
    EXPECT_EQ(command->GetLastResult(), ResultCode::GENERAL_ERROR);
}

// ---- OnAcquireInfoInner ----

HWTEST_F(AsyncCommandBaseTest, OnAcquireInfo_SendsToScheduler, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    auto command = MakeCommand(executor, messenger);
    command->OnAcquireInfo(TEST_ACQUIRE_INFO, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 1U);
    EXPECT_EQ(messenger->GetLastSendScheduleId(), TEST_SCHEDULE_ID);
    EXPECT_EQ(messenger->GetLastDstRole(), SCHEDULER);
    EXPECT_NE(messenger->GetLastSendMessage(), nullptr);
    // AcquireInfo does not finish the command, so a second one is sent too
    command->OnAcquireInfo(TEST_ACQUIRE_INFO, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 2U);
    EXPECT_EQ(messenger->GetFinishCount(), 0U);
}

HWTEST_F(AsyncCommandBaseTest, OnAcquireInfo_NoMessengerDoesNothing, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor, nullptr);
    EXPECT_NO_THROW(command->OnAcquireInfo(TEST_ACQUIRE_INFO, TEST_EXTRA_INFO));
    EXPECT_EQ(command->GetOnResultInnerCount(), 0U);
}

HWTEST_F(AsyncCommandBaseTest, OnAcquireInfo_SendDataFailDoesNotFinish, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    messenger->SetSendDataResult(USERAUTH_ERROR);
    auto command = MakeCommand(executor, messenger);
    command->OnAcquireInfo(TEST_ACQUIRE_INFO, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 1U);
    EXPECT_EQ(messenger->GetFinishCount(), 0U);
}

// ---- OnMessageInner ----

HWTEST_F(AsyncCommandBaseTest, OnMessage_SendsToGivenRole, TestSize.Level0)
{
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor, messenger);
    command->OnMessage(VERIFIER, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 1U);
    EXPECT_EQ(messenger->GetLastDstRole(), VERIFIER);
    EXPECT_EQ(messenger->GetLastSendScheduleId(), TEST_SCHEDULE_ID);
}

HWTEST_F(AsyncCommandBaseTest, OnMessage_NoMessengerDoesNothing, TestSize.Level0)
{
    // The executor must stay alive so the messenger-null branch of
    // OnMessageInner is the one actually exercised here.
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor, nullptr);
    EXPECT_NO_THROW(command->OnMessage(SCHEDULER, TEST_EXTRA_INFO));
    EXPECT_EQ(command->GetOnResultInnerCount(), 0U);
}

HWTEST_F(AsyncCommandBaseTest, OnMessage_SendDataFailIsTolerated, TestSize.Level0)
{
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    messenger->SetSendDataResult(USERAUTH_ERROR);
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor, messenger);
    command->OnMessage(SCHEDULER, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 1U);
    EXPECT_EQ(command->GetOnResultInnerCount(), 0U);
}

// ---- OnMessageInner with the executor gone ----

HWTEST_F(AsyncCommandBaseTest, OnMessage_ExecutorReleasedDoesNothing, TestSize.Level0)
{
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    std::shared_ptr<Executor> executor = MakeExecutor();
    auto command = MakeCommand(executor, messenger);
    executor.reset();
    command->OnMessage(SCHEDULER, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 0U);
}

HWTEST_F(AsyncCommandBaseTest, OnMessageInner_ExecutorReleasedReturnsEarly, TestSize.Level0)
{
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    std::shared_ptr<Executor> executor = MakeExecutor();
    auto command = MakeCommand(executor, messenger);
    executor.reset();
    command->CallOnMessageInner(SCHEDULER, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 0U);
}

HWTEST_F(AsyncCommandBaseTest, OnMessageInner_ExecutorAliveSendsData, TestSize.Level0)
{
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor, messenger);
    command->CallOnMessageInner(VERIFIER, TEST_EXTRA_INFO);
    EXPECT_EQ(messenger->GetSendDataCount(), 1U);
    EXPECT_EQ(messenger->GetLastDstRole(), VERIFIER);
}

// ---- GetAuthType / GetExecutorHdi / EndProcess with the executor gone ----

HWTEST_F(AsyncCommandBaseTest, GetAuthType_ExecutorReleasedReturnsInvalid, TestSize.Level0)
{
    std::shared_ptr<Executor> executor = MakeExecutor();
    auto command = MakeCommand(executor);
    executor.reset();
    EXPECT_EQ(command->GetAuthType(), static_cast<int32_t>(INVALID_AUTH_TYPE));
}

HWTEST_F(AsyncCommandBaseTest, GetAuthType_ReturnsExecutorAuthType, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    EXPECT_EQ(command->GetAuthType(), static_cast<int32_t>(FACE));
}

HWTEST_F(AsyncCommandBaseTest, GetExecutorHdi_ExecutorReleasedReturnsNull, TestSize.Level0)
{
    std::shared_ptr<Executor> executor = MakeExecutor();
    auto command = MakeCommand(executor);
    executor.reset();
    EXPECT_EQ(command->CallGetExecutorHdi(), nullptr);
}

HWTEST_F(AsyncCommandBaseTest, GetExecutorHdi_ReturnsExecutorHdi, TestSize.Level0)
{
    auto mgrWrapper = MakeShared<MockRecordExecutorMgrWrapper>();
    auto hdi = MakeShared<MockRecordIAuthExecutorHdi>();
    ExecutorInfo info = {};
    info.authType = FACE;
    hdi->SetExecutorInfo(info);
    auto executor = MakeShared<Executor>(mgrWrapper, hdi, 1);
    auto command = MakeCommand(executor);
    EXPECT_EQ(command->CallGetExecutorHdi(), hdi);
}

HWTEST_F(AsyncCommandBaseTest, OnResult_WithExecutorAliveRemovesCommand, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    // StartProcess registers the command with the executor
    EXPECT_EQ(command->StartProcess(), Success());
    command->OnResult(ResultCode::SUCCESS, TEST_EXTRA_INFO);
    EXPECT_EQ(command->GetOnResultInnerCount(), 1U);
    EXPECT_EQ(command->GetLastResult(), ResultCode::SUCCESS);
    // OnResult ran EndProcess: the executor no longer holds the command
    EXPECT_EQ(command.use_count(), 1);
    // a later disconnect must not report to the finished command
    executor->RespondCallbackOnDisconnect();
    EXPECT_EQ(command->GetOnResultInnerCount(), 1U);
}

// StartProcess has no isFinished_ guard, so a finished command can be
// restarted (it re-registers and sends again), while OnResult is guarded and
// drops the later disconnect report.
HWTEST_F(AsyncCommandBaseTest, OnResult_ThenStartProcessAgainResends, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    command->OnResult(ResultCode::SUCCESS);
    EXPECT_EQ(command->StartProcess(), Success());
    EXPECT_EQ(command->GetSendRequestCount(), 1U);
    // the command is finished, so the disconnect report is dropped
    executor->RespondCallbackOnDisconnect();
    EXPECT_EQ(command->GetOnResultInnerCount(), 1U);
    EXPECT_EQ(command->GetLastResult(), ResultCode::SUCCESS);
}

// ---- Messenger helpers ----

HWTEST_F(AsyncCommandBaseTest, MessengerSendData_NoMessengerReturnsError, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor, nullptr);
    EXPECT_EQ(command->CallMessengerSendData(SCHEDULER, nullptr), static_cast<int32_t>(USERAUTH_ERROR));
}

HWTEST_F(AsyncCommandBaseTest, MessengerFinish_NoMessengerReturnsError, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor, nullptr);
    auto finalResult = MakeShared<Attributes>();
    EXPECT_EQ(command->CallMessengerFinish(0, finalResult), static_cast<int32_t>(USERAUTH_ERROR));
}

HWTEST_F(AsyncCommandBaseTest, MessengerFinish_ClearsMessengerAfterwards, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    auto command = MakeCommand(executor, messenger);
    auto finalResult = MakeShared<Attributes>();
    EXPECT_EQ(command->CallMessengerFinish(0, finalResult), Success());
    EXPECT_EQ(messenger->GetFinishCount(), 1U);
    // the messenger is dropped after Finish, so a second call fails
    EXPECT_EQ(command->CallMessengerFinish(0, finalResult), static_cast<int32_t>(USERAUTH_ERROR));
    EXPECT_EQ(messenger->GetFinishCount(), 1U);
}

HWTEST_F(AsyncCommandBaseTest, GetDescription_IsNotEmpty, TestSize.Level0)
{
    auto executor = MakeExecutor();
    auto command = MakeCommand(executor);
    EXPECT_STRNE(command->CallGetDescription(), "");
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
