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

#include "base_context.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "attributes.h"
#include "context_callback.h"
#include "iam_common_defines.h"
#include "iam_framework_stages.h"
#include "iam_ptr.h"
#include "mock_context.h"
#include "mock_schedule_node.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Minimal concrete BaseContext: production state machine (Start/Stop/NotifyResult) is
// exercised; the three pure hooks only record what the base class asked for.
class TestBaseContext final : public BaseContext {
public:
    TestBaseContext(uint64_t contextId, bool needSubscribeAppState,
        const std::shared_ptr<ContextCallback> &callback)
        : BaseContext("TestBaseContext", contextId, needSubscribeAppState, true, callback)
    {
    }

    bool OnStart() override
    {
        onStartCount_++;
        return onStartResult_;
    }

    void OnResult(int32_t resultCode, const std::shared_ptr<Attributes> &scheduleResultAttr) override
    {
        onResultCount_++;
        lastResultCode_ = resultCode;
    }

    bool OnStop() override
    {
        onStopCount_++;
        return onStopResult_;
    }

    ContextType GetContextType() const override
    {
        return CONTEXT_SIMPLE_AUTH;
    }

    uint32_t GetTokenId() const override
    {
        return 0;
    }

    // direct access to the protected helpers, so tests do not need a second subclass
    using BaseContext::AcquireCompletion;
    using BaseContext::EnterWait;
    using BaseContext::ExitWait;
    using BaseContext::Mark;
    using BaseContext::NotifyResult;
    using BaseContext::SetScheduleList;
    using BaseContext::GetScheduleList;
    // Context::SetLatestError is protected and cannot be reached through a
    // TestBaseContext pointer from outside the class, so forward it.
    void SetError(int32_t error)
    {
        SetLatestError(error);
    }

    bool onStartResult_ = true;
    bool onStopResult_ = true;
    int onStartCount_ = 0;
    int onStopCount_ = 0;
    int onResultCount_ = 0;
    int32_t lastResultCode_ = 0;
};

constexpr uint64_t TEST_CONTEXT_ID = 100;

std::shared_ptr<TestBaseContext> MakeContext(const std::shared_ptr<MockContextCallback> &callback,
    uint64_t contextId = TEST_CONTEXT_ID, bool needSubscribeAppState = false)
{
    return Common::MakeShared<TestBaseContext>(contextId, needSubscribeAppState, callback);
}
} // namespace

class BaseContextTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
        contextCallback_ = Common::MakeShared<MockContextCallback>();
    }

    void TearDown() override
    {
        contextCallback_ = nullptr;
    }

    std::shared_ptr<MockContextCallback> contextCallback_ = nullptr;
};

HWTEST_F(BaseContextTest, StartRunsOnStartOnceAndRejectsSecondStart, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    EXPECT_EQ(context->onStartCount_, 0);

    EXPECT_TRUE(context->Start());
    // second start is refused: hasStarted_ guard, OnStart not run again
    EXPECT_FALSE(context->Start());
    EXPECT_EQ(context->onStartCount_, 1);
}

HWTEST_F(BaseContextTest, StopBeforeStartCancelsAndStartIsRefusedAfterwards, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    EXPECT_CALL(*contextCallback_, OnResult(ResultCode::CANCELED, _)).Times(Exactly(1));

    // stop before start: OnStartFailed path, no OnStop
    EXPECT_TRUE(context->Stop());
    EXPECT_EQ(context->onStopCount_, 0);
    EXPECT_EQ(context->onResultCount_, 0);
    // a start after a pending stop is refused with CANCELED
    EXPECT_FALSE(context->Start());
    EXPECT_EQ(context->onStartCount_, 0);
    EXPECT_EQ(context->GetLatestError(), ResultCode::CANCELED);
}

HWTEST_F(BaseContextTest, StopTwiceBeforeStartIsIdempotent, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    EXPECT_CALL(*contextCallback_, OnResult(ResultCode::CANCELED, _)).Times(Exactly(1));

    EXPECT_TRUE(context->Stop());
    // already stop-requested: returns true without delivering a second result
    EXPECT_TRUE(context->Stop());
    EXPECT_EQ(context->onStopCount_, 0);
}

HWTEST_F(BaseContextTest, StopAfterStartDelegatesToOnStop, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    EXPECT_TRUE(context->Start());

    context->onStopResult_ = false;
    // started context: Stop goes to OnStop and returns its value
    EXPECT_FALSE(context->Stop());
    EXPECT_EQ(context->onStopCount_, 1);
}

HWTEST_F(BaseContextTest, OnStartFailedDeliversResultOnce, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    const int32_t errorCode = 12;
    EXPECT_CALL(*contextCallback_, OnResult(errorCode, _)).Times(Exactly(1));

    context->OnStartFailed(errorCode);
    // completion already taken: the second failure is not delivered again
    context->OnStartFailed(errorCode);
}

HWTEST_F(BaseContextTest, OnStartFailedWithNullCallbackIsSafe, TestSize.Level0)
{
    auto context = MakeContext(nullptr);
    ASSERT_NE(context, nullptr);
    EXPECT_NO_THROW(context->OnStartFailed(ResultCode::GENERAL_ERROR));
}

HWTEST_F(BaseContextTest, NotifyResultIsDeliveredOnlyOnce, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    const int32_t resultCode = ResultCode::SUCCESS;
    EXPECT_CALL(*contextCallback_, OnResult(resultCode, _)).Times(Exactly(1));
    EXPECT_CALL(*contextCallback_, SetTraceAuthFinishReason(_)).Times(Exactly(1));

    EXPECT_TRUE(context->NotifyResult(resultCode, "test-first"));
    // exactly-once: later notifications are swallowed and report true
    EXPECT_TRUE(context->NotifyResult(resultCode, "test-second"));
}

HWTEST_F(BaseContextTest, NotifyResultWithNullCallbackReturnsFalse, TestSize.Level0)
{
    auto context = MakeContext(nullptr);
    ASSERT_NE(context, nullptr);
    EXPECT_FALSE(context->NotifyResult(ResultCode::SUCCESS, "test-null"));
}

HWTEST_F(BaseContextTest, AcquireCompletionSucceedsOnlyOnce, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    EXPECT_TRUE(context->AcquireCompletion());
    EXPECT_FALSE(context->AcquireCompletion());
}

HWTEST_F(BaseContextTest, SetLatestErrorIgnoresSuccessAndKeepsFailures, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    const int32_t initialError = context->GetLatestError();
    EXPECT_EQ(initialError, ResultCode::GENERAL_ERROR);

    const int32_t failure = ResultCode::TIMEOUT;
    context->SetError(failure);
    EXPECT_EQ(context->GetLatestError(), failure);
    // SUCCESS must not overwrite a recorded failure
    context->SetError(ResultCode::SUCCESS);
    EXPECT_EQ(context->GetLatestError(), failure);
}

HWTEST_F(BaseContextTest, DefaultGettersAndPrimaryFlag, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    EXPECT_EQ(context->GetContextId(), TEST_CONTEXT_ID);
    EXPECT_EQ(context->GetUserId(), INVALID_USER_ID);
    EXPECT_EQ(context->GetAuthType(), INVALID_AUTH_TYPE);
    EXPECT_TRUE(context->GetCallerName().empty());
    EXPECT_TRUE(context->IsPrimaryContext());
    EXPECT_FALSE(context->IsSceneboardCaller());
    EXPECT_NE(context->GetDescription(), nullptr);
}

HWTEST_F(BaseContextTest, MarkEnterWaitExitWaitWithNullCallbackAreSafe, TestSize.Level0)
{
    auto context = MakeContext(nullptr);
    ASSERT_NE(context, nullptr);
    // callback_ null: every guard returns early, nothing must throw
    EXPECT_NO_THROW(context->Mark(StageId::S_CONTEXT_START));
    EXPECT_NO_THROW(context->EnterWait(StageId::S_BEGIN_SCHEDULE_START));
    EXPECT_NO_THROW(context->ExitWait(StageId::S_BEGIN_SCHEDULE_END));
}

HWTEST_F(BaseContextTest, GetScheduleNodeSkipsNullAndMisses, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    const uint64_t presentId = 1001;
    std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {
        nullptr,
        MockScheduleNode::CreateWithScheduleId(presentId),
        nullptr,
    };
    // the context is not in ContextPool, so RegisterSchedule takes its early return
    EXPECT_NO_THROW(context->SetScheduleList(scheduleList));

    constexpr size_t scheduleListSize = 3;
    EXPECT_EQ(context->GetScheduleList().size(), scheduleListSize);
    EXPECT_NE(context->GetScheduleNode(presentId), nullptr);
    EXPECT_EQ(context->GetScheduleNode(presentId + 1), nullptr);
}

HWTEST_F(BaseContextTest, GetScheduleNodeOnEmptyListReturnsNull, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    EXPECT_EQ(context->GetScheduleNode(1U), nullptr);
}

HWTEST_F(BaseContextTest, OnScheduleStopedForwardsToOnResult, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    const int32_t resultCode = ResultCode::FAIL;
    const auto finalResult = Common::MakeShared<Attributes>();
    ASSERT_NE(finalResult, nullptr);

    std::shared_ptr<ScheduleNodeCallback> nodeCallback = context;
    nodeCallback->OnScheduleStoped(resultCode, finalResult);
    EXPECT_EQ(context->onResultCount_, 1);
    EXPECT_EQ(context->lastResultCode_, resultCode);
}

HWTEST_F(BaseContextTest, OnScheduleProcessedForwardsToCallback, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    const ExecutorRole role = ExecutorRole::SCHEDULER;
    const int32_t moduleType = 4;
    const std::vector<uint8_t> acquireMsg = {1, 2, 3};
    EXPECT_CALL(*contextCallback_, OnAcquireInfo(role, moduleType, acquireMsg)).Times(Exactly(1));

    std::shared_ptr<ScheduleNodeCallback> nodeCallback = context;
    nodeCallback->OnScheduleProcessed(role, moduleType, acquireMsg);
}

HWTEST_F(BaseContextTest, OnScheduleProcessedWithNullCallbackIsSafe, TestSize.Level0)
{
    auto context = MakeContext(nullptr);
    ASSERT_NE(context, nullptr);
    std::shared_ptr<ScheduleNodeCallback> nodeCallback = context;
    EXPECT_NO_THROW(nodeCallback->OnScheduleProcessed(ExecutorRole::SCHEDULER, 1, {1}));
}

HWTEST_F(BaseContextTest, SubscribeAppStateWithEmptyCallerNameTakesEarlyReturn, TestSize.Level0)
{
    // needSubscribeAppState true + empty caller name: SubscribeAppState returns before
    // touching any system ability, so no fake SA is required
    ON_CALL(*contextCallback_, GetCallerName()).WillByDefault(Return(std::string("")));
    constexpr uint64_t subscribeContextId = 101;
    auto context = MakeContext(contextCallback_, subscribeContextId, true);
    ASSERT_NE(context, nullptr);
    EXPECT_EQ(context->GetContextId(), subscribeContextId);
}

HWTEST_F(BaseContextTest, SetRemoteAuthParamOnBaseIsANoOp, TestSize.Level0)
{
    auto context = MakeContext(contextCallback_);
    ASSERT_NE(context, nullptr);
    sptr<IModalCallback> modalCallback = nullptr;
    WidgetParamInner widgetParam;
    EXPECT_NO_THROW(context->SetRemoteAuthParam(widgetParam, modalCallback));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
