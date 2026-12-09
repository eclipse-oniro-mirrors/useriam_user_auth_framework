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

#include "schedule_node_test.h"

#include "fake_relative_timer.h"
#include "fake_thread_handler.h"

#include "attributes.h"
#include "iam_ptr.h"
#include "schedule_node.h"

#include "mock_executor_callback.h"
#include "mock_resource_node.h"
#include "mock_schedule_node_callback.h"
#include "mock_thread_handler.h"
#include "relative_timer.h"
#include "schedule_node_impl.h"
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>
#include <gtest/gtest.h>
#include "mock_user_auth_engine.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;
namespace {
auto &timer = RelativeTimer::GetInstance();
}
void ScheduleNodeTest::SetUpTestCase()
{
}

void ScheduleNodeTest::TearDownTestCase()
{
}

void ScheduleNodeTest::SetUp()
{
}

void ScheduleNodeTest::TearDown()
{
    MockUserAuthEngine::Holder::GetInstance().Reset();
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderWithNullptr, TestSize.Level1)
{
    auto builder = ScheduleNode::Builder::New(nullptr, nullptr);
    EXPECT_EQ(builder, nullptr);
    
    auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
    builder = ScheduleNode::Builder::New(faceAllInOne, nullptr);
    EXPECT_EQ(builder, nullptr);
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderOneCollectorFailed, TestSize.Level1)
{
    {
        auto faceCollector = MockResourceNode::CreateWithExecuteIndex(1, FACE, COLLECTOR);
        auto builder = ScheduleNode::Builder::New(faceCollector, faceCollector);
        EXPECT_EQ(builder, nullptr);
    }
    {
        auto faceVerifier = MockResourceNode::CreateWithExecuteIndex(1, FACE, VERIFIER);
        auto builder = ScheduleNode::Builder::New(faceVerifier, faceVerifier);
        EXPECT_EQ(builder, nullptr);
    }

    {
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_EQ(scheduleNode->GetCollectorExecutor().lock(), faceAllInOne);
        EXPECT_EQ(scheduleNode->GetVerifyExecutor().lock(), faceAllInOne);
    }

    {
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto faceVerifier = MockResourceNode::CreateWithExecuteIndex(1, FACE, VERIFIER);
        auto builder = ScheduleNode::Builder::New(faceVerifier, faceAllInOne);
        EXPECT_EQ(builder, nullptr);
    }

    {
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto faceVerifier = MockResourceNode::CreateWithExecuteIndex(1, FACE, VERIFIER);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceVerifier);
        EXPECT_EQ(builder, nullptr);
    }

    {
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto faceCollector = MockResourceNode::CreateWithExecuteIndex(1, FACE, COLLECTOR);
        auto builder = ScheduleNode::Builder::New(faceCollector, faceAllInOne);
        EXPECT_EQ(builder, nullptr);
    }

    {
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto faceCollector = MockResourceNode::CreateWithExecuteIndex(1, FACE, COLLECTOR);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceCollector);
        EXPECT_EQ(builder, nullptr);
    }
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderOneCollectorSuccess, TestSize.Level1)
{
    {
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_EQ(scheduleNode->GetCollectorExecutor().lock(), faceAllInOne);
        EXPECT_EQ(scheduleNode->GetVerifyExecutor().lock(), faceAllInOne);
    }
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderTwoExecutorsFailed, TestSize.Level1)
{
    {
        auto faceCollector = MockResourceNode::CreateWithExecuteIndex(1, FACE, COLLECTOR);
        auto builder = ScheduleNode::Builder::New(faceCollector, faceCollector);
        EXPECT_EQ(builder, nullptr);
    }

    {
        auto faceVerifier = MockResourceNode::CreateWithExecuteIndex(1, FACE, VERIFIER);
        auto builder = ScheduleNode::Builder::New(faceVerifier, faceVerifier);
        EXPECT_EQ(builder, nullptr);
    }

    {
        auto faceCollector = MockResourceNode::CreateWithExecuteIndex(1, FACE, COLLECTOR);
        auto faceVerifier = MockResourceNode::CreateWithExecuteIndex(1, FACE, VERIFIER);
        // test paras error
        auto builder = ScheduleNode::Builder::New(faceVerifier, faceCollector);
        EXPECT_EQ(builder, nullptr);
    }

    {
        auto faceCollector = MockResourceNode::CreateWithExecuteIndex(1, FACE, COLLECTOR);
        auto pinVerifier = MockResourceNode::CreateWithExecuteIndex(1, PIN, VERIFIER);
        auto builder = ScheduleNode::Builder::New(faceCollector, pinVerifier);
        EXPECT_EQ(builder, nullptr);
    }
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderTwoExecutorsSuccess, TestSize.Level1)
{
    {
        auto faceCollector = MockResourceNode::CreateWithExecuteIndex(1, FACE, COLLECTOR);
        auto faceVerifier = MockResourceNode::CreateWithExecuteIndex(1, FACE, VERIFIER);
        auto builder = ScheduleNode::Builder::New(faceCollector, faceVerifier);
        ASSERT_NE(builder, nullptr);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_EQ(scheduleNode->GetCollectorExecutor().lock(), faceCollector);
        EXPECT_EQ(scheduleNode->GetVerifyExecutor().lock(), faceVerifier);
    }
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderMismatchAuthType, TestSize.Level1)
{
    {
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);
    }

    {
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetAuthType(PIN);
        auto scheduleNode = builder->Build();
        ASSERT_EQ(scheduleNode, nullptr);
    }
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderOtherParameters, TestSize.Level1)
{
    {
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        std::vector<uint64_t> TEMPLATE_LIST = {1, 2, 3, 4};
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);

        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        builder->SetTemplateIdList(TEMPLATE_LIST);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_EQ(scheduleNode->GetCollectorExecutor().lock(), faceAllInOne);
        EXPECT_EQ(scheduleNode->GetVerifyExecutor().lock(), faceAllInOne);

        EXPECT_EQ(scheduleNode->GetAuthType(), FACE);
        EXPECT_EQ(scheduleNode->GetExecutorMatcher(), EXECUTOR_MATCHER);
        EXPECT_EQ(scheduleNode->GetScheduleId(), SCHEDULE_ID);
        EXPECT_EQ(scheduleNode->GetScheduleMode(), IDENTIFY);
        EXPECT_TRUE(scheduleNode->GetTemplateIdList().has_value());
        EXPECT_THAT(scheduleNode->GetTemplateIdList().value(), ElementsAreArray(TEMPLATE_LIST));
    }
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderOtherParametersNoTemplate, TestSize.Level1)
{
    {
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_EQ(scheduleNode->GetCollectorExecutor().lock(), faceAllInOne);
        EXPECT_EQ(scheduleNode->GetVerifyExecutor().lock(), faceAllInOne);

        EXPECT_EQ(scheduleNode->GetAuthType(), FACE);
        EXPECT_EQ(scheduleNode->GetExecutorMatcher(), EXECUTOR_MATCHER);
        EXPECT_EQ(scheduleNode->GetScheduleId(), SCHEDULE_ID);
        EXPECT_EQ(scheduleNode->GetScheduleMode(), IDENTIFY);
        EXPECT_FALSE(scheduleNode->GetTemplateIdList().has_value());
    }
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderWithAdditionalInfo, TestSize.Level1)
{
    {
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        const std::string ADDITIONAL_INFO = "test_additional_info_12345";
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(ENROLL);
        builder->SetAdditionalInfo(ADDITIONAL_INFO);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_EQ(scheduleNode->GetCollectorExecutor().lock(), faceAllInOne);
        EXPECT_EQ(scheduleNode->GetVerifyExecutor().lock(), faceAllInOne);
        EXPECT_EQ(scheduleNode->GetAuthType(), FACE);
        EXPECT_EQ(scheduleNode->GetExecutorMatcher(), EXECUTOR_MATCHER);
        EXPECT_EQ(scheduleNode->GetScheduleId(), SCHEDULE_ID);
        EXPECT_EQ(scheduleNode->GetScheduleMode(), ENROLL);
    }
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderWithEmptyAdditionalInfo, TestSize.Level1)
{
    {
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        const std::string EMPTY_ADDITIONAL_INFO = "";
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(ENROLL);
        builder->SetAdditionalInfo(EMPTY_ADDITIONAL_INFO);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);
    }
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeAdditionalInfoInAttribute, TestSize.Level1)
{
    MockExecutorCallback executor;
    const std::string TEST_ADDITIONAL_INFO = "test_additional_info_for_attribute";
    EXPECT_CALL(executor, OnBeginExecute(_, _, _))
        .WillOnce([&TEST_ADDITIONAL_INFO](uint64_t scheduleId, const std::vector<uint8_t> &publicKey,
            const std::vector<uint8_t> &command) {
            // Deserialize the command to verify additionalInfo
            auto attr = Common::MakeShared<Attributes>(command);
            EXPECT_NE(attr, nullptr);
            std::string additionalInfo;
            bool hasAdditionalInfo = attr->GetStringValue(Attributes::ATTR_ADDITIONAL_INFO, additionalInfo);
            EXPECT_TRUE(hasAdditionalInfo);
            EXPECT_EQ(additionalInfo, TEST_ADDITIONAL_INFO);
            return 0;
        });

    auto callback = MockScheduleNodeCallback::Create();
    EXPECT_CALL(*callback, OnScheduleStarted()).Times(1);

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetThreadHandler(handler);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(ENROLL);
        builder->SetScheduleCallback(callback);
        builder->SetAdditionalInfo(TEST_ADDITIONAL_INFO);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_AUTH_PROCESSING);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeEmptyAdditionalInfoNotInAttribute, TestSize.Level1)
{
    MockExecutorCallback executor;
    EXPECT_CALL(executor, OnBeginExecute(_, _, _))
        .WillOnce([](uint64_t scheduleId, const std::vector<uint8_t> &publicKey,
            const std::vector<uint8_t> &command) {
            // Deserialize the command to verify additionalInfo is not set when empty
            auto attr = Common::MakeShared<Attributes>(command);
            EXPECT_NE(attr, nullptr);
            std::string additionalInfo;
            bool hasAdditionalInfo = attr->GetStringValue(Attributes::ATTR_ADDITIONAL_INFO, additionalInfo);
            // Empty string should not be set in attribute
            EXPECT_FALSE(hasAdditionalInfo);
            return 0;
        });

    auto callback = MockScheduleNodeCallback::Create();
    EXPECT_CALL(*callback, OnScheduleStarted()).Times(1);

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetThreadHandler(handler);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(ENROLL);
        builder->SetScheduleCallback(callback);
        builder->SetAdditionalInfo(""); // Empty additional info

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_AUTH_PROCESSING);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeStartAllInOneFailed, TestSize.Level1)
{
    MockExecutorCallback executor;
    EXPECT_CALL(executor, OnBeginExecute(_, _, _)).WillOnce(Return(1));

    auto callback = MockScheduleNodeCallback::Create();
    EXPECT_CALL(*callback, OnScheduleStarted()).Times(0);
    EXPECT_CALL(*callback, OnScheduleStoped(_, _)).Times(1);

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetThreadHandler(handler);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        builder->SetScheduleCallback(callback);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});

        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_END);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeStartAllInOneSuccess, TestSize.Level1)
{
    MockExecutorCallback executor;
    EXPECT_CALL(executor, OnBeginExecute(_, _, _)).WillOnce(Return(0));

    auto callback = MockScheduleNodeCallback::Create();
    EXPECT_CALL(*callback, OnScheduleStarted()).Times(1);

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetThreadHandler(handler);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        builder->SetScheduleCallback(callback);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_AUTH_PROCESSING);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeStartAllInOneSuccessButTimeout, TestSize.Level1)
{
    using namespace std::chrono;

    std::promise<void> ensure;
    MockExecutorCallback executor;
    auto callback = MockScheduleNodeCallback::Create();
    ON_CALL(*callback, OnScheduleStoped(_, _))
        .WillByDefault(
            [&ensure](int32_t resultCode, const std::shared_ptr<Attributes> &finalResult) { ensure.set_value(); });

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetThreadHandler(handler);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        constexpr uint32_t EXPIRED_TIME_MS = 550;
        builder->SetExpiredTime(EXPIRED_TIME_MS);
        builder->SetScheduleCallback(callback);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        InSequence s; // the following four method will be invoke in sequence
        EXPECT_CALL(executor, OnBeginExecute(_, _, _)).WillOnce(Return(0));
        EXPECT_CALL(*callback, OnScheduleStarted()).Times(1);
        EXPECT_CALL(executor, OnEndExecute(_, _)).WillOnce(Return(0));
        EXPECT_CALL(*callback, OnScheduleStoped(TIMEOUT, _)).Times(1);
        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_AUTH_PROCESSING);
        AdvanceFakeClockMs(EXPIRED_TIME_MS);
        DrainExpiredTimers();
        DrainPendingTasks();
        ensure.get_future().get();
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_END);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeStartAllInOneSuccessButTimeoutAndEndFail, TestSize.Level1)
{
    using namespace std::chrono;

    std::promise<void> ensure;
    MockExecutorCallback executor;
    auto callback = MockScheduleNodeCallback::Create();
    ON_CALL(*callback, OnScheduleStoped(_, _))
        .WillByDefault(
            [&ensure](int32_t resultCode, const std::shared_ptr<Attributes> &finalResult) { ensure.set_value(); });

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        std::vector<uint64_t> TEMPLATE_LIST = {1};
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetThreadHandler(handler);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        constexpr uint32_t EXPIRED_TIME_MS = 550;
        builder->SetExpiredTime(EXPIRED_TIME_MS);
        builder->SetScheduleCallback(callback);
        auto parameters = Common::MakeShared<Attributes>();
        EXPECT_NE(parameters, nullptr);
        builder->SetTemplateIdList(TEMPLATE_LIST);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        InSequence s; // the following four method will be invoke in sequence
        EXPECT_CALL(executor, OnBeginExecute(_, _, _)).WillOnce(Return(0));
        EXPECT_CALL(*callback, OnScheduleStarted()).Times(1);
        EXPECT_CALL(executor, OnEndExecute(_, _)).WillOnce(Return(1)); // mock end failed
        EXPECT_CALL(*callback, OnScheduleStoped(TIMEOUT, _)).Times(1);
        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_AUTH_PROCESSING);
        AdvanceFakeClockMs(EXPIRED_TIME_MS);
        DrainExpiredTimers();
        DrainPendingTasks();
        ensure.get_future().get();
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_END);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeStartAllInOneSuccessGetResult, TestSize.Level1)
{
    using namespace std::chrono;

    std::promise<void> ensure;
    MockExecutorCallback executor;
    auto callback = MockScheduleNodeCallback::Create();
    ON_CALL(*callback, OnScheduleStoped(_, _))
        .WillByDefault(
            [&ensure](int32_t resultCode, const std::shared_ptr<Attributes> &finalResult) { ensure.set_value(); });

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetThreadHandler(handler);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        builder->SetScheduleCallback(callback);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        InSequence s; // the following four method will be invoke in sequence
        EXPECT_CALL(executor, OnBeginExecute(_, _, _)).WillOnce(Return(0));
        EXPECT_CALL(*callback, OnScheduleStarted()).Times(1);
        EXPECT_CALL(*callback, OnScheduleStoped(SUCCESS, _)).Times(1);

        // return success after 550ms
        constexpr uint64_t RESULT_DELAY_MS = 550;
        timer.Register([&scheduleNode]() { scheduleNode->ContinueSchedule(SUCCESS, nullptr); },
            RESULT_DELAY_MS);

        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_AUTH_PROCESSING);
        AdvanceFakeClockMs(RESULT_DELAY_MS);
        DrainExpiredTimers();
        DrainPendingTasks();
        ensure.get_future().get();
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_END);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeStartAllInOneUserStop, TestSize.Level1)
{
    using namespace std::chrono;

    std::promise<void> ensure;
    MockExecutorCallback executor;
    auto callback = MockScheduleNodeCallback::Create();
    ON_CALL(*callback, OnScheduleStoped(_, _))
        .WillByDefault(
            [&ensure](int32_t resultCode, const std::shared_ptr<Attributes> &finalResult) { ensure.set_value(); });

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetThreadHandler(handler);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        builder->SetScheduleCallback(callback);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        InSequence s; // the following four method will be invoke in sequence
        EXPECT_CALL(executor, OnBeginExecute(_, _, _)).WillOnce(Return(0));
        EXPECT_CALL(*callback, OnScheduleStarted()).Times(1);
        EXPECT_CALL(executor, OnEndExecute(_, _)).WillOnce(Return(0));
        EXPECT_CALL(*callback, OnScheduleStoped(CANCELED, _)).Times(1);

        // stop schedule after 550ms
        constexpr uint64_t STOP_DELAY_MS = 550;
        timer.Register([&scheduleNode]() { scheduleNode->StopSchedule(); }, STOP_DELAY_MS);

        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_AUTH_PROCESSING);
        AdvanceFakeClockMs(STOP_DELAY_MS);
        DrainExpiredTimers();
        DrainPendingTasks();
        ensure.get_future().get();
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_END);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeStartAllInOneUserStopAndEndFailed, TestSize.Level1)
{
    using namespace std::chrono;

    std::promise<void> ensure;
    MockExecutorCallback executor;
    auto callback = MockScheduleNodeCallback::Create();
    ON_CALL(*callback, OnScheduleStoped(_, _))
        .WillByDefault(
            [&ensure](int32_t resultCode, const std::shared_ptr<Attributes> &finalResult) { ensure.set_value(); });

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
        auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetThreadHandler(handler);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        builder->SetScheduleCallback(callback);
        builder->SetAccessTokenId(12330);
        builder->SetPinSubType(PIN_SIX);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        InSequence s; // the following four method will be invoke in sequence
        EXPECT_CALL(executor, OnBeginExecute(_, _, _)).WillOnce(Return(0));
        EXPECT_CALL(*callback, OnScheduleStarted()).Times(1);
        EXPECT_CALL(executor, OnEndExecute(_, _)).WillOnce(Return(1)); // Mock end failed
        EXPECT_CALL(*callback, OnScheduleStoped(CANCELED, _)).Times(1);

        // stop schedule after 550ms
        constexpr uint64_t STOP_DELAY_MS = 550;
        timer.Register([&scheduleNode]() { scheduleNode->StopSchedule(); }, STOP_DELAY_MS);

        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_AUTH_PROCESSING);
        AdvanceFakeClockMs(STOP_DELAY_MS);
        DrainExpiredTimers();
        DrainPendingTasks();
        ensure.get_future().get();
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_END);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeTestSendMessage, TestSize.Level1)
{
    std::vector<uint8_t> testMsg;

    constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
    constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
    constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
    MockExecutorCallback executor;
    auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, ALL_IN_ONE, executor);
    auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
    EXPECT_NE(builder, nullptr);
    builder->SetExecutorMatcher(EXECUTOR_MATCHER);
    builder->SetScheduleId(SCHEDULE_ID);
    builder->SetScheduleMode(IDENTIFY);
    std::shared_ptr<MockScheduleNodeCallback> callback = nullptr;
    builder->SetScheduleCallback(callback);

    auto scheduleNode = builder->Build();
    EXPECT_NE(scheduleNode, nullptr);

    ExecutorRole testDstRole = COLLECTOR;
    EXPECT_TRUE(scheduleNode->SendMessage(testDstRole, testMsg));
    testDstRole = SCHEDULER;
    scheduleNode = builder->Build();
    EXPECT_NE(scheduleNode, nullptr);
    Attributes attr;
    EXPECT_TRUE(attr.SetInt32Value(Attributes::ATTR_TIP_INFO, 40));
    testMsg = attr.Serialize();
    EXPECT_FALSE(scheduleNode->SendMessage(testDstRole, testMsg));
    callback = Common::MakeShared<MockScheduleNodeCallback>();
    EXPECT_NE(callback, nullptr);
    EXPECT_CALL(*callback, OnScheduleProcessed(_, _, _)).Times(1);
    builder->SetScheduleCallback(callback);
    builder->SetAuthType(FACE);
    scheduleNode = builder->Build();
    EXPECT_NE(scheduleNode, nullptr);
    EXPECT_TRUE(scheduleNode->SendMessage(testDstRole, testMsg));
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeRemotePinSuccess, TestSize.Level1)
{
    MockExecutorCallback collector;
    MockExecutorCallback verifier;
    EXPECT_CALL(collector, OnBeginExecute(_, _, _)).WillRepeatedly(Return(0));
    EXPECT_CALL(verifier, OnBeginExecute(_, _, _)).WillRepeatedly(Return(0));

    auto callback = MockScheduleNodeCallback::Create();
    EXPECT_CALL(*callback, OnScheduleStarted()).Times(1);

    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    {
        constexpr uint32_t EXECUTOR_INDEX = 0xAAAAAAA;
        constexpr uint32_t EXECUTOR_MATCHER = 0xDEEDBEEF;
        constexpr uint32_t SCHEDULE_ID = 0xBEEFABCD;
        auto pinCollector = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX, FACE, COLLECTOR, collector);
        auto pinVerifier = MockResourceNode::CreateWithExecuteIndex(EXECUTOR_INDEX + 1, FACE, VERIFIER, verifier);
        
        auto builder = ScheduleNode::Builder::New(pinCollector, pinVerifier);
        ASSERT_NE(builder, nullptr);
        builder->SetExecutorMatcher(EXECUTOR_MATCHER);
        builder->SetThreadHandler(handler);
        builder->SetScheduleId(SCHEDULE_ID);
        builder->SetScheduleMode(IDENTIFY);
        builder->SetScheduleCallback(callback);

        auto scheduleNode = builder->Build();
        ASSERT_NE(scheduleNode, nullptr);

        EXPECT_TRUE(scheduleNode->StartSchedule());
        handler->EnsureTask([]() {});
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_AUTH_PROCESSING);
    }
    handler->EnsureTask([]() {});
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderSetTitleAndAuthScene, TestSize.Level1)
{
    auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
    auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
    ASSERT_NE(builder, nullptr);
    
    builder->SetTitle("test_widget_title");
    builder->SetAuthScene(AuthScene::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB);
    builder->SetExecutorMatcher(10);
    builder->SetScheduleId(20);
    builder->SetScheduleMode(AUTH);
    
    auto scheduleNode = builder->Build();
    ASSERT_NE(scheduleNode, nullptr);
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderSetDefaultAuthScene, TestSize.Level1)
{
    auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
    auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
    ASSERT_NE(builder, nullptr);
    
    builder->SetAuthScene(AuthScene::AUTH_SCENE_DEFAULT);
    builder->SetExecutorMatcher(10);
    builder->SetScheduleId(20);
    builder->SetScheduleMode(AUTH);
    
    auto scheduleNode = builder->Build();
    ASSERT_NE(scheduleNode, nullptr);
}

HWTEST_F(ScheduleNodeTest, ScheduleNodeBuilderEmptyTitle, TestSize.Level1)
{
    auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
    auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
    ASSERT_NE(builder, nullptr);
    
    builder->SetTitle("");
    builder->SetExecutorMatcher(10);
    builder->SetScheduleId(20);
    builder->SetScheduleMode(AUTH);
    
    auto scheduleNode = builder->Build();
    ASSERT_NE(scheduleNode, nullptr);
}

namespace {
// values of the shared base schedule info built by MakeBaseScheduleInfo
constexpr uint64_t TEST_SCHEDULE_ID = 55;
constexpr uint64_t TEST_CONTEXT_ID = 77;
constexpr int32_t TEST_AUTH_INTENT = 3;
constexpr int32_t TEST_USER_ID = 100;
constexpr uint64_t TEST_TEMPLATE_ID = 42;

ScheduleNodeImpl::ScheduleInfo MakeBaseScheduleInfo()
{
    ScheduleNodeImpl::ScheduleInfo info = {};
    info.scheduleId = TEST_SCHEDULE_ID;
    info.contextId = TEST_CONTEXT_ID;
    info.authIntent = TEST_AUTH_INTENT;
    info.userId = TEST_USER_ID;
    info.authType = AuthType::FINGERPRINT;
    return info;
}
} // namespace

HWTEST_F(ScheduleNodeTest, CreateNodeAndGetBasicAccessors, TestSize.Level0)
{
    auto info = MakeBaseScheduleInfo();
    info.templateIdList = {TEST_TEMPLATE_ID};
    auto node = ScheduleNodeImpl::Create(info);
    ASSERT_NE(node, nullptr);

    EXPECT_EQ(node->GetScheduleId(), TEST_SCHEDULE_ID);
    EXPECT_EQ(node->GetContextId(), TEST_CONTEXT_ID);
    EXPECT_EQ(node->GetAuthIntent(), TEST_AUTH_INTENT);
    EXPECT_EQ(node->GetAuthType(), AuthType::FINGERPRINT);
    std::optional<std::vector<uint64_t>> templateIds = node->GetTemplateIdList();
    ASSERT_TRUE(templateIds.has_value());
    EXPECT_EQ(templateIds.value(), std::vector<uint64_t>({TEST_TEMPLATE_ID}));
    EXPECT_EQ(node->GetCurrentScheduleState(), ScheduleNode::S_INIT);
    EXPECT_EQ(node->GetScheduleCallback(), nullptr);
}

HWTEST_F(ScheduleNodeTest, GetScheduleAttributeSingleTemplateSetsTemplateId, TestSize.Level0)
{
    auto info = MakeBaseScheduleInfo();
    info.templateIdList = {TEST_TEMPLATE_ID};
    auto node = ScheduleNodeImpl::Create(info);
    ASSERT_NE(node, nullptr);

    Attributes verifierAttr;
    node->GetScheduleAttribute(true, verifierAttr);
    EXPECT_TRUE(verifierAttr.HasAttribute(Attributes::ATTR_TEMPLATE_ID));
    uint64_t templateId = 0;
    EXPECT_TRUE(verifierAttr.GetUint64Value(Attributes::ATTR_TEMPLATE_ID, templateId));
    EXPECT_EQ(templateId, TEST_TEMPLATE_ID);
    EXPECT_TRUE(verifierAttr.HasAttribute(Attributes::ATTR_TEMPLATE_ID_LIST));
    int32_t userId = 0;
    EXPECT_TRUE(verifierAttr.GetInt32Value(Attributes::ATTR_USER_ID, userId));
    EXPECT_EQ(userId, TEST_USER_ID);
    int32_t authIntent = 0;
    EXPECT_TRUE(verifierAttr.GetInt32Value(Attributes::ATTR_AUTH_INTENTION, authIntent));
    EXPECT_EQ(authIntent, TEST_AUTH_INTENT);
}

HWTEST_F(ScheduleNodeTest, GetScheduleAttributeCollectorSideOmitsVerifierKeys, TestSize.Level0)
{
    auto info = MakeBaseScheduleInfo();
    constexpr uint8_t COLLECTOR_MSG_FIRST_BYTE = 9;
    constexpr uint8_t COLLECTOR_MSG_SECOND_BYTE = 8;
    info.collectorMessage = {COLLECTOR_MSG_FIRST_BYTE, COLLECTOR_MSG_SECOND_BYTE};
    auto node = ScheduleNodeImpl::Create(info);
    ASSERT_NE(node, nullptr);

    Attributes collectorAttr;
    node->GetScheduleAttribute(false, collectorAttr);
    EXPECT_FALSE(collectorAttr.HasAttribute(Attributes::ATTR_TEMPLATE_ID_LIST));
    EXPECT_FALSE(collectorAttr.HasAttribute(Attributes::ATTR_ADDITIONAL_INFO));
    EXPECT_FALSE(collectorAttr.HasAttribute(Attributes::ATTR_WIDGET_TITLE));
    std::vector<uint8_t> extraInfo;
    EXPECT_TRUE(collectorAttr.GetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    EXPECT_EQ(extraInfo, std::vector<uint8_t>({COLLECTOR_MSG_FIRST_BYTE, COLLECTOR_MSG_SECOND_BYTE}));
}

HWTEST_F(ScheduleNodeTest, ClearScheduleCallbackDropsCallback, TestSize.Level0)
{
    auto info = MakeBaseScheduleInfo();
    auto node = ScheduleNodeImpl::Create(info);
    ASSERT_NE(node, nullptr);
    node->ClearScheduleCallback();
    EXPECT_EQ(node->GetScheduleCallback(), nullptr);
}

HWTEST_F(ScheduleNodeTest, SendMessageSchedulerTipInfoWithoutCallbackFails, TestSize.Level0)
{
    auto info = MakeBaseScheduleInfo();
    auto node = ScheduleNodeImpl::Create(info);
    ASSERT_NE(node, nullptr);
    Attributes attr;
    constexpr int32_t SCHEDULER_TIP_INFO = 40;
    EXPECT_TRUE(attr.SetInt32Value(Attributes::ATTR_TIP_INFO, SCHEDULER_TIP_INFO));
    EXPECT_FALSE(node->SendMessage(SCHEDULER, attr.Serialize()));
}

HWTEST_F(ScheduleNodeTest, SendMessageSchedulerRelayWithoutExtraInfoFails, TestSize.Level0)
{
    auto info = MakeBaseScheduleInfo();
    auto node = ScheduleNodeImpl::Create(info);
    ASSERT_NE(node, nullptr);
    Attributes attr;
    EXPECT_TRUE(attr.SetInt32Value(Attributes::ATTR_SRC_ROLE, static_cast<int32_t>(ALL_IN_ONE)));
    EXPECT_FALSE(node->SendMessage(SCHEDULER, attr.Serialize()));
}

HWTEST_F(ScheduleNodeTest, SendMessageSchedulerRelayViaEngine, TestSize.Level0)
{
    auto mockEngine = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockEngine, nullptr);
    EXPECT_CALL(*mockEngine, SendMessage(_, _, _)).WillRepeatedly(Return(GENERAL_ERROR));
    auto info = MakeBaseScheduleInfo();
    info.callback = Common::MakeShared<MockScheduleNodeCallback>();
    ASSERT_NE(info.callback, nullptr);
    auto node = ScheduleNodeImpl::Create(info);
    ASSERT_NE(node, nullptr);
    Attributes attr;
    constexpr uint8_t EXTRA_INFO_SECOND_BYTE = 2;
    constexpr uint8_t EXTRA_INFO_THIRD_BYTE = 3;
    EXPECT_TRUE(attr.SetInt32Value(Attributes::ATTR_SRC_ROLE, static_cast<int32_t>(ALL_IN_ONE)));
    EXPECT_TRUE(attr.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO,
        std::vector<uint8_t>({1, EXTRA_INFO_SECOND_BYTE, EXTRA_INFO_THIRD_BYTE})));
    EXPECT_FALSE(node->SendMessage(SCHEDULER, attr.Serialize()));
    EXPECT_CALL(*mockEngine, SendMessage(_, _, _)).WillRepeatedly(Return(SUCCESS));
    EXPECT_TRUE(node->SendMessage(SCHEDULER, attr.Serialize()));
}

HWTEST_F(ScheduleNodeTest, SendMessageToMissingCollectorFails, TestSize.Level0)
{
    auto info = MakeBaseScheduleInfo();
    auto node = ScheduleNodeImpl::Create(info);
    ASSERT_NE(node, nullptr);
    EXPECT_FALSE(node->SendMessage(COLLECTOR, {}));
    EXPECT_FALSE(node->SendMessage(VERIFIER, {}));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
