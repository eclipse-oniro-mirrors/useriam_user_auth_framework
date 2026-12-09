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

#include "message_callback_service.h"

#include <cstdint>
#include <memory>
#include <set>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "attributes.h"
#include "context_pool.h"
#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "mock_context.h"
#include "mock_schedule_node.h"
#include "mock_user_auth_engine.h"
#include "thread_handler.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {
class MessageCallbackServiceTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
        // GetUserAuthEngine() dereferences the holder's mock without a null check,
        // so the mock must exist before any production entry point runs.
        mockEngine_ = MockUserAuthEngine::Holder::GetInstance().Get();
        service_ = MessageCallbackService::GetInstance();
    }

    void TearDown() override
    {
        // Same deterministic flush as context_pool_test.cpp: Schedule/Delete post work to the
        // real thread handler, so drain it (no sleep) before touching leftover state.
        auto handler = ThreadHandler::GetSingleThreadInstance();
        if (handler != nullptr) {
            handler->EnsureTask([]() {});
        }
        for (auto &context : ContextPool::Instance().SelectAll()) {
            auto ctx = context.lock();
            if (ctx != nullptr) {
                ContextPool::Instance().Delete(ctx->GetContextId());
            }
        }
        if (handler != nullptr) {
            handler->EnsureTask([]() {});
        }
        service_ = nullptr;
        mockEngine_ = nullptr;
        MockUserAuthEngine::Holder::GetInstance().Reset();
    }

    std::shared_ptr<MockUserAuthEngine> mockEngine_ = nullptr;
    sptr<MessageCallbackService> service_ = nullptr;
};

HWTEST_F(MessageCallbackServiceTest, GetInstanceReturnsTheSameObject, TestSize.Level0)
{
    ASSERT_NE(service_, nullptr);
    EXPECT_EQ(service_.GetRefPtr(), MessageCallbackService::GetInstance().GetRefPtr());
}

HWTEST_F(MessageCallbackServiceTest, OnEngineConnectRegistersTheCallbackOnSuccess, TestSize.Level0)
{
    ASSERT_NE(service_, nullptr);
    ASSERT_NE(mockEngine_, nullptr);
    EXPECT_CALL(*mockEngine_, RegisterMessageCallback(_)).WillOnce(Return(ResultCode::SUCCESS));

    EXPECT_NO_THROW(service_->OnEngineConnect());
}

HWTEST_F(MessageCallbackServiceTest, OnEngineConnectStopsEarlyOnFailure, TestSize.Level0)
{
    ASSERT_NE(service_, nullptr);
    ASSERT_NE(mockEngine_, nullptr);
    // non-SUCCESS: IF_FALSE_LOGE_AND_RETURN, nothing else is touched
    EXPECT_CALL(*mockEngine_, RegisterMessageCallback(_)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    EXPECT_NO_THROW(service_->OnEngineConnect());
}

HWTEST_F(MessageCallbackServiceTest, OnMessageWithUnknownScheduleReturnsGeneralError, TestSize.Level0)
{
    ASSERT_NE(service_, nullptr);
    const uint64_t unknownScheduleId = 0xFFFFFFFFFFFFFFFF;
    constexpr uint8_t testMessageSecondByte = 2;
    const std::vector<uint8_t> testMessage = {1, testMessageSecondByte};
    EXPECT_EQ(service_->OnMessage(unknownScheduleId, ExecutorRole::SCHEDULER, testMessage), ResultCode::GENERAL_ERROR);
}

HWTEST_F(MessageCallbackServiceTest, OnMessageForwardsSerializedAttributesToTheSchedule, TestSize.Level0)
{
    ASSERT_NE(service_, nullptr);
    const uint64_t contextId = 0x1234;
    const uint64_t scheduleId = 0x5678;
    const std::vector<uint8_t> msg = {10, 20, 30};
    auto scheduleNode = MockScheduleNode::CreateWithScheduleId(scheduleId);
    ASSERT_NE(scheduleNode, nullptr);
    EXPECT_CALL(*scheduleNode, SendMessage(ExecutorRole::COLLECTOR, _))
        .WillOnce([msg](ExecutorRole, const std::vector<uint8_t> &serialized) {
            // Attributes getters take an out-parameter and return success
            Attributes attr(serialized);
            int32_t srcRole = 0;
            std::vector<uint8_t> extraInfo;
            return attr.GetInt32Value(Attributes::ATTR_SRC_ROLE, srcRole) &&
                   srcRole == static_cast<int32_t>(ExecutorRole::SCHEDULER) &&
                   attr.GetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo) && extraInfo == msg;
        });
    auto context = MockContext::CreateContextWithScheduleNode(contextId,
        std::set<std::shared_ptr<ScheduleNode>> {scheduleNode});
    ASSERT_NE(context, nullptr);
    auto &pool = ContextPool::Instance();
    ASSERT_TRUE(pool.Schedule(context));
    pool.RegisterSchedule(scheduleId, contextId);

    EXPECT_EQ(service_->OnMessage(scheduleId, ExecutorRole::COLLECTOR, msg), ResultCode::SUCCESS);
    // remove the context so the pool singleton holds nothing from this test
    EXPECT_TRUE(pool.Delete(contextId));
}

HWTEST_F(MessageCallbackServiceTest, OnMessageReturnsGeneralErrorWhenSendMessageFails, TestSize.Level0)
{
    ASSERT_NE(service_, nullptr);
    const uint64_t contextId = 0x2345;
    const uint64_t scheduleId = 0x6789;
    auto scheduleNode = MockScheduleNode::CreateWithScheduleId(scheduleId);
    ASSERT_NE(scheduleNode, nullptr);
    EXPECT_CALL(*scheduleNode, SendMessage(_, _)).WillOnce(Return(false));
    auto context = MockContext::CreateContextWithScheduleNode(contextId,
        std::set<std::shared_ptr<ScheduleNode>> {scheduleNode});
    ASSERT_NE(context, nullptr);
    auto &pool = ContextPool::Instance();
    ASSERT_TRUE(pool.Schedule(context));
    pool.RegisterSchedule(scheduleId, contextId);

    EXPECT_EQ(service_->OnMessage(scheduleId, ExecutorRole::SCHEDULER, {1}), ResultCode::GENERAL_ERROR);
    EXPECT_TRUE(pool.Delete(contextId));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
