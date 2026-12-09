/*
 * Copyright (C) 2022-2023 Huawei Device Co., Ltd.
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
#include "simple_auth_context.h"

#include <functional>
#include <future>

#include <chrono>

#include "mock_authentication.h"
#include "mock_context.h"
#include "mock_resource_node.h"
#include "mock_schedule_node.h"
#include "schedule_node_impl.h"
#include "mock_user_idm_database.h"
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include "authentication.h"
#include "iam_common_defines.h"
#include "iam_event_dispatcher.h"
#include "iam_ptr.h"
#include "mock_credential_info.h"
#include "user_idm_database.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// RAII: redirects UserIdmDatabase::Instance() to a mock for the test's scope,
// restoring the real instance on destruction (even on ASSERT_* early return).
class UserIdmDatabaseInstanceGuard {
public:
    explicit UserIdmDatabaseInstanceGuard(UserIdmDatabase &db)
    {
        UserIdmDatabase::SetInstanceForTesting(&db);
    }
    ~UserIdmDatabaseInstanceGuard()
    {
        UserIdmDatabase::ResetInstanceForTesting();
    }
};
} // namespace

class SimpleAuthContextTest : public testing::Test {
public:
    static void SetUpTestCase();

    static void TearDownTestCase();

    void SetUp() override;

    void TearDown() override;
};

void SimpleAuthContextTest::SetUpTestCase()
{
}

void SimpleAuthContextTest::TearDownTestCase()
{
}

void SimpleAuthContextTest::SetUp()
{
}

void SimpleAuthContextTest::TearDown()
{
}

HWTEST_F(SimpleAuthContextTest, GetPropertyTemplateIds, TestSize.Level0)
{
    Authentication::AuthResultInfo resultInfo;
    resultInfo.sdkVersion = 0;
    resultInfo.remoteAuthResultMsg = std::vector<uint8_t>(2);
    const uint64_t testContextId = 2;
    std::shared_ptr<Authentication> auth = nullptr;
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto oriContext = Common::MakeShared<SimpleAuthContext>(testContextId, auth, true, false, contextCallback);
    ASSERT_NE(oriContext, nullptr);
    oriContext->GetPropertyTemplateIds(resultInfo);
    Attributes finalResult;
    oriContext->SetCredentialDigest(resultInfo, finalResult);
    oriContext->InvokeResultCallback(resultInfo);
}

HWTEST_F(SimpleAuthContextTest, InvokeResultCallback, TestSize.Level0)
{
    Authentication::AuthResultInfo resultInfo;
    resultInfo.sdkVersion = 0;
    const uint64_t testContextId = 2;
    std::shared_ptr<Authentication> auth = nullptr;
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto oriContext = Common::MakeShared<SimpleAuthContext>(testContextId, auth, true, false, contextCallback);
    ASSERT_NE(oriContext, nullptr);
    oriContext->GetPropertyTemplateIds(resultInfo);
    Attributes finalResult;
    oriContext->SetCredentialDigest(resultInfo, finalResult);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_NullHdi, TestSize.Level0)
{
    const uint64_t testContextId = 2;
    const int32_t testResultCode = 7;
    const auto finalResult = Common::MakeShared<Attributes>();
    ASSERT_NE(finalResult, nullptr);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(Exactly(1));
    // Error: auth is null
    std::shared_ptr<Authentication> auth = nullptr;

    auto oriContext = Common::MakeShared<SimpleAuthContext>(testContextId, auth, true, false, contextCallback);
    ASSERT_NE(oriContext, nullptr);
    std::shared_ptr<Context> context = oriContext;
    std::shared_ptr<ScheduleNodeCallback> nodeCallback = oriContext;

    ASSERT_EQ(context->Start(), false);
    ASSERT_EQ(context->Stop(), false);
    nodeCallback->OnScheduleStoped(testResultCode, finalResult);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_NullCallback, TestSize.Level0)
{
    const uint64_t testContextId = 2;
    const ExecutorRole testRole = static_cast<ExecutorRole>(3);
    const int32_t testModuleType = 4;
    const std::vector<uint8_t> testAcquireMsg = {4, 5, 6};
    const int32_t testResultCode = 7;
    const auto finalResult = Common::MakeShared<Attributes>();
    ASSERT_NE(finalResult, nullptr);

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    // Error: contextCallback is null
    std::shared_ptr<ContextCallback> contextCallback = nullptr;

    auto oriContext = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(oriContext, nullptr);
    std::shared_ptr<ScheduleNodeCallback> nodeCallback = oriContext;

    nodeCallback->OnScheduleStarted();
    nodeCallback->OnScheduleProcessed(testRole, testModuleType, testAcquireMsg);
    nodeCallback->OnScheduleStoped(testResultCode, finalResult);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_BasicInfo, TestSize.Level0)
{
    const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);

    auto oriContext = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(oriContext, nullptr);
    std::shared_ptr<Context> context = oriContext;

    ASSERT_EQ(context->GetContextId(), testContextId);
    ASSERT_EQ(context->GetContextType(), CONTEXT_SIMPLE_AUTH);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_Start_001, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, GetLatestError()).Times(1);
    EXPECT_CALL(*mockAuth, Start(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                      AcquireInfoCallback &acquireInfoCallback,
                      std::shared_ptr<ScheduleNodeCallback> callback) {
            // Error: process authentication start fail
            return false;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    std::shared_ptr<Context> context =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    ASSERT_EQ(context->Start(), false);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_Start_002, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                      AcquireInfoCallback &acquireInfoCallback,
                      std::shared_ptr<ScheduleNodeCallback> callback) {
            // Error: scheduleNodeList size = 0
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    std::shared_ptr<Context> context =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    ASSERT_EQ(context->Start(), false);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_Start_003, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                      AcquireInfoCallback &acquireInfoCallback,
                      std::shared_ptr<ScheduleNodeCallback> callback) {
            // Error: scheduleNodeList size = 2
            scheduleList.push_back(Common::MakeShared<MockScheduleNode>());
            scheduleList.push_back(Common::MakeShared<MockScheduleNode>());
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    std::shared_ptr<Context> context =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    ASSERT_EQ(context->Start(), false);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_Start_004, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                      AcquireInfoCallback &acquireInfoCallback,
                      std::shared_ptr<ScheduleNodeCallback> callback) {
            // Error: schedule node start fail
            auto scheduleNode = Common::MakeShared<MockScheduleNode>();
            EXPECT_CALL(*scheduleNode, StartSchedule()).Times(Exactly(1)).WillOnce(Return(false));
            scheduleList.push_back(scheduleNode);
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    std::shared_ptr<Context> context =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    ASSERT_EQ(context->Start(), false);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_Start_005, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    static const uint64_t testScheduleId = 3;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                      AcquireInfoCallback &acquireInfoCallback,
                      std::shared_ptr<ScheduleNodeCallback> callback) {
            // Success
            EXPECT_EQ(scheduleList.size(), 0U);
            auto scheduleNode = Common::MakeShared<MockScheduleNode>();
            EXPECT_CALL(*scheduleNode, StartSchedule()).Times(Exactly(1)).WillOnce(Return(true));
            EXPECT_CALL(*scheduleNode, GetScheduleId()).WillRepeatedly(Return(testScheduleId));
            scheduleList.push_back(scheduleNode);
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    std::shared_ptr<Context> context =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    ASSERT_EQ(context->Start(), true);
    ASSERT_EQ(context->Start(), false);
    auto node = context->GetScheduleNode(testScheduleId);
    ASSERT_NE(node, nullptr);
    node = context->GetScheduleNode(testScheduleId + 1);
    ASSERT_EQ(node, nullptr);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_Stop_001, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Cancel()).Times(0);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(ResultCode::CANCELED, _)).Times(Exactly(1));
    std::shared_ptr<Context> context =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    ASSERT_EQ(context->Stop(), true);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_Stop_002, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Cancel()).Times(0);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(ResultCode::CANCELED, _)).Times(Exactly(1));
    std::shared_ptr<Context> context =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    ASSERT_EQ(context->Stop(), true);
    ASSERT_EQ(context->Stop(), true);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_Stop_003, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _)).Times(1);
    ON_CALL(*mockAuth, Start)
        .WillByDefault(
            [](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                AcquireInfoCallback &acquireInfoCallback,
                std::shared_ptr<ScheduleNodeCallback> callback) {
                scheduleList.push_back(nullptr);
                return true;
            }
        );
    EXPECT_CALL(*mockAuth, Cancel()).Times(Exactly(1)).WillOnce([]() {
        return true;
    });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    std::shared_ptr<Context> context =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    ASSERT_EQ(context->Start(), false);
    ASSERT_EQ(context->Stop(), true);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_Stop_004, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _)).Times(1);
    ON_CALL(*mockAuth, Start)
        .WillByDefault(
            [](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                AcquireInfoCallback &acquireInfoCallback,
                std::shared_ptr<ScheduleNodeCallback> callback) {
                auto scheduleNode = Common::MakeShared<MockScheduleNode>();
                EXPECT_NE(scheduleNode, nullptr);
                EXPECT_CALL(*scheduleNode, StartSchedule()).Times(1);
                EXPECT_CALL(*scheduleNode, StopSchedule()).Times(1);
                scheduleList.push_back(scheduleNode);
                return true;
            }
        );
    EXPECT_CALL(*mockAuth, GetLatestError()).Times(1);
    EXPECT_CALL(*mockAuth, Cancel()).Times(Exactly(1)).WillOnce([]() {
        return false;
    });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    std::shared_ptr<Context> context =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    ASSERT_EQ(context->Start(), false);
    ASSERT_EQ(context->Stop(), false);
}

// Nothing was started, so the schedule list is empty: the helper must neither cancel the auth
// nor deliver a result on its own.
HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_StopPendingSchedule_001, TestSize.Level0)
{
    static const uint64_t testContextId = 1;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Cancel()).Times(0);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(0);
    auto oriContext = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(oriContext, nullptr);
    oriContext->StopPendingSchedule();
}

// A schedule that never started holds this context through its callback, and Start() fails after the
// schedule list was set. OnStart itself must then stop and detach that schedule and cancel the auth,
// without delivering a result. The helper call that follows finds nothing pending and does nothing.
HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_StopPendingSchedule_002, TestSize.Level0)
{
    static const uint64_t testContextId = 1;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _)).Times(1);
    ON_CALL(*mockAuth, Start)
        .WillByDefault(
            [](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                AcquireInfoCallback &acquireInfoCallback,
                std::shared_ptr<ScheduleNodeCallback> callback) {
                auto scheduleNode = Common::MakeShared<MockScheduleNode>();
                EXPECT_NE(scheduleNode, nullptr);
                // Models a never-started schedule holding the context: the callback is handed back while
                // attached and reads as nullptr once cleared. The weak reference keeps the test cycle-free.
                auto attached = std::make_shared<bool>(true);
                std::weak_ptr<ScheduleNodeCallback> weakCallback = callback;
                EXPECT_CALL(*scheduleNode, StartSchedule()).Times(1);
                EXPECT_CALL(*scheduleNode, GetCurrentScheduleState())
                    .WillRepeatedly(Return(ScheduleNode::S_INIT));
                EXPECT_CALL(*scheduleNode, GetScheduleCallback())
                    .WillRepeatedly([attached, weakCallback]() -> std::shared_ptr<ScheduleNodeCallback> {
                        return *attached ? weakCallback.lock() : std::shared_ptr<ScheduleNodeCallback>(nullptr);
                    });
                EXPECT_CALL(*scheduleNode, ClearScheduleCallback())
                    .WillOnce([attached]() { *attached = false; });
                EXPECT_CALL(*scheduleNode, StopSchedule()).Times(1);
                scheduleList.push_back(scheduleNode);
                return true;
            }
        );
    EXPECT_CALL(*mockAuth, Cancel()).Times(Exactly(1)).WillOnce([]() {
        return true;
    });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(0);
    auto oriContext = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(oriContext, nullptr);
    std::shared_ptr<Context> context = oriContext;
    ASSERT_EQ(context->Start(), false);
    oriContext->StopPendingSchedule();
}

// Real ScheduleNodeImpl that never started: it holds the context through its callback, so with every
// other reference dropped the two survive as a cycle. The helper must break that cycle.
HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_StopPendingSchedule_003, TestSize.Level0)
{
    static const uint64_t testContextId = 1;
    static const uint64_t testScheduleId = 3;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Cancel()).Times(Exactly(1)).WillOnce([]() {
        return true;
    });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(0);

    auto pinAllInOne = MockResourceNode::CreateWithExecuteIndex(1, PIN, ALL_IN_ONE);
    auto builder = ScheduleNode::Builder::New(pinAllInOne, pinAllInOne);
    ASSERT_NE(builder, nullptr);
    builder->SetScheduleId(testScheduleId);

    std::weak_ptr<SimpleAuthContext> weakContext;
    std::weak_ptr<ScheduleNode> weakSchedule;
    {
        auto context = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
        ASSERT_NE(context, nullptr);
        std::shared_ptr<ScheduleNodeCallback> nodeCallback = context;
        builder->SetScheduleCallback(nodeCallback);
        auto scheduleNode = builder->Build();
        nodeCallback.reset();
        builder.reset();
        ASSERT_NE(scheduleNode, nullptr);
        EXPECT_EQ(scheduleNode->GetCurrentScheduleState(), ScheduleNode::S_INIT);

        std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {scheduleNode};
        context->SetScheduleList(scheduleList);
        weakContext = context;
        weakSchedule = scheduleNode;
        scheduleList.clear();
        scheduleNode.reset();
        context.reset();
        // Only the cycle context -> schedule -> context keeps the two alive at this point.
        ASSERT_NE(weakContext.lock(), nullptr);
        ASSERT_NE(weakSchedule.lock(), nullptr);
        weakContext.lock()->StopPendingSchedule();
    }
    EXPECT_EQ(weakContext.lock(), nullptr);
    EXPECT_EQ(weakSchedule.lock(), nullptr);
}

// The schedule finished on its own, as when the timeout races with the normal completion: nothing is
// pending, so the helper must neither stop it again nor cancel the auth (which can only fail and log).
HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_StopPendingSchedule_004, TestSize.Level0)
{
    static const uint64_t testContextId = 1;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _)).Times(1);
    ON_CALL(*mockAuth, Start)
        .WillByDefault(
            [](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                AcquireInfoCallback &acquireInfoCallback,
                std::shared_ptr<ScheduleNodeCallback> callback) {
                auto scheduleNode = Common::MakeShared<MockScheduleNode>();
                EXPECT_NE(scheduleNode, nullptr);
                // just finished: S_END, the callback is not cleared yet
                std::weak_ptr<ScheduleNodeCallback> weakCallback = callback;
                EXPECT_CALL(*scheduleNode, StartSchedule()).Times(1).WillOnce(Return(true));
                EXPECT_CALL(*scheduleNode, GetScheduleId()).WillRepeatedly(Return(uint64_t(1)));
                EXPECT_CALL(*scheduleNode, GetCurrentScheduleState()).WillRepeatedly(Return(ScheduleNode::S_END));
                EXPECT_CALL(*scheduleNode, GetScheduleCallback())
                    .WillRepeatedly([weakCallback]() -> std::shared_ptr<ScheduleNodeCallback> {
                        return weakCallback.lock();
                    });
                EXPECT_CALL(*scheduleNode, StopSchedule()).Times(0);
                scheduleList.push_back(scheduleNode);
                return true;
            }
        );
    EXPECT_CALL(*mockAuth, Cancel()).Times(0);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(0);
    auto oriContext = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(oriContext, nullptr);
    std::shared_ptr<Context> context = oriContext;
    ASSERT_EQ(context->Start(), true);
    oriContext->StopPendingSchedule();
}

// Detached earlier while still listed (callback cleared): there is nothing left to stop either.
HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_StopPendingSchedule_005, TestSize.Level0)
{
    static const uint64_t testContextId = 1;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _)).Times(1);
    ON_CALL(*mockAuth, Start)
        .WillByDefault(
            [](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                AcquireInfoCallback &acquireInfoCallback,
                std::shared_ptr<ScheduleNodeCallback> callback) {
                auto scheduleNode = Common::MakeShared<MockScheduleNode>();
                EXPECT_NE(scheduleNode, nullptr);
                EXPECT_CALL(*scheduleNode, StartSchedule()).Times(1).WillOnce(Return(true));
                EXPECT_CALL(*scheduleNode, GetScheduleId()).WillRepeatedly(Return(uint64_t(1)));
                EXPECT_CALL(*scheduleNode, GetCurrentScheduleState())
                    .WillRepeatedly(Return(ScheduleNode::S_AUTH_PROCESSING));
                EXPECT_CALL(*scheduleNode, GetScheduleCallback())
                    .WillRepeatedly(Return(std::shared_ptr<ScheduleNodeCallback>()));
                EXPECT_CALL(*scheduleNode, StopSchedule()).Times(0);
                scheduleList.push_back(scheduleNode);
                return true;
            }
        );
    EXPECT_CALL(*mockAuth, Cancel()).Times(0);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(0);
    auto oriContext = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(oriContext, nullptr);
    std::shared_ptr<Context> context = oriContext;
    ASSERT_EQ(context->Start(), true);
    oriContext->StopPendingSchedule();
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_OnScheduleStarted, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    nodeCallback->OnScheduleStarted();
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_OnScheduleProcessed, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    const ExecutorRole testRole = static_cast<ExecutorRole>(3);
    const int32_t testModuleType = 4;
    const std::vector<uint8_t> testAcquireMsg = {4, 5, 6};

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    auto contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnAcquireInfo(_, _, _))
        .WillOnce(
            [](ExecutorRole src, int32_t moduleType, const std::vector<uint8_t> &acquireMsg) {
                EXPECT_EQ(moduleType, 4);
            }
        );

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    nodeCallback->OnScheduleProcessed(testRole, testModuleType, testAcquireMsg);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_OnScheduleStoped_001, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    static const int32_t testResultCode = 7;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([](int32_t resultCode, const Attributes &finalResult) { EXPECT_EQ(resultCode, testResultCode); });

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    // Error: result is null when testResultCode is not success
    std::shared_ptr<Attributes> result = nullptr;
    nodeCallback->OnScheduleStoped(testResultCode, result);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_OnScheduleStoped_002, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    static const int32_t testResultCode = ResultCode::SUCCESS;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([](int32_t resultCode, const Attributes &finalResult) {
            EXPECT_EQ(resultCode, ResultCode::GENERAL_ERROR);
        });

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    // Error: result is null when testResultCode is success
    std::shared_ptr<Attributes> result = nullptr;
    nodeCallback->OnScheduleStoped(testResultCode, result);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_OnScheduleStoped_003, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    static const int32_t testResultCode = ResultCode::SUCCESS;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([](int32_t resultCode, const Attributes &finalResult) {
            EXPECT_EQ(resultCode, ResultCode::GENERAL_ERROR);
        });

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    // Error: ATTR_RESULT_CODE is not set
    std::shared_ptr<Attributes> result = Common::MakeShared<Attributes>();
    nodeCallback->OnScheduleStoped(testResultCode, result);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_OnScheduleStoped_004, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    static const int32_t testResultCode = ResultCode::SUCCESS;
    static const std::vector<uint8_t> testScheduleResult = {3, 4, 5, 6};

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, GetLatestError()).Times(1);
    EXPECT_CALL(*mockAuth, Update(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](const std::vector<uint8_t> &scheduleResult, Authentication::AuthResultInfo &resultInfo,
            AcquireInfoCallback &acquireInfoCallback) {
            EXPECT_EQ(scheduleResult, testScheduleResult);
            return false;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([](int32_t resultCode, const Attributes &finalResult) {
            EXPECT_EQ(resultCode, ResultCode::GENERAL_ERROR);
        });

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    // Error: auth_->Update return false
    std::shared_ptr<Attributes> result = Common::MakeShared<Attributes>();
    ASSERT_NE(result, nullptr);
    bool ret = result->SetUint8ArrayValue(Attributes::ATTR_RESULT, testScheduleResult);
    ASSERT_EQ(ret, true);
    nodeCallback->OnScheduleStoped(testResultCode, result);
}

static void MockForContextCallback(std::shared_ptr<MockContextCallback> contextCallback)
{
    static const int32_t testResultCode = 1;
    static const int32_t testFreezingTime = 8;
    static const int32_t testRemainTimes = 9;
    static std::vector<uint8_t> testSignature = {10, 11, 12, 13};
    EXPECT_CALL(*contextCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([](int32_t resultCode, const Attributes &finalResult) {
            EXPECT_EQ(resultCode, testResultCode);
            uint32_t attrResultCode;
            int32_t freezingTime;
            int32_t remainTimes;
            vector<uint8_t> signature;
            bool ret = finalResult.GetUint32Value(Attributes::ATTR_RESULT_CODE, attrResultCode);
            EXPECT_EQ(ret, true);
            ret = finalResult.GetInt32Value(Attributes::ATTR_FREEZING_TIME, freezingTime);
            EXPECT_EQ(ret, true);
            ret = finalResult.GetInt32Value(Attributes::ATTR_REMAIN_TIMES, remainTimes);
            EXPECT_EQ(ret, true);
            ret = finalResult.GetUint8ArrayValue(Attributes::ATTR_SIGNATURE, signature);
            EXPECT_EQ(ret, true);

            EXPECT_EQ(resultCode, testResultCode);
            EXPECT_EQ(freezingTime, testFreezingTime);
            EXPECT_EQ(remainTimes, testRemainTimes);
            EXPECT_EQ(signature, testSignature);
        });
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_OnScheduleStoped_005, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    static const std::vector<uint8_t> testScheduleResult = {3, 4, 5, 6};
    static const int32_t testResultCode = 1;
    static const int32_t testFreezingTime = 8;
    static const int32_t testRemainTimes = 9;
    static const std::vector<uint8_t> testSignature = {10, 11, 12, 13};

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Update(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](const std::vector<uint8_t> &scheduleResult, Authentication::AuthResultInfo &resultInfo,
            AcquireInfoCallback &acquireInfoCallback) {
            EXPECT_EQ(scheduleResult, testScheduleResult);
            resultInfo.result = testResultCode;
            resultInfo.freezingTime = testFreezingTime;
            resultInfo.remainTimes = testRemainTimes;
            resultInfo.token = testSignature;
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    MockForContextCallback(contextCallback);

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    // Success
    std::shared_ptr<Attributes> result = Common::MakeShared<Attributes>();
    ASSERT_NE(result, nullptr);
    bool ret = result->SetUint8ArrayValue(Attributes::ATTR_RESULT, testScheduleResult);
    ASSERT_EQ(ret, true);
    nodeCallback->OnScheduleStoped(testResultCode, result);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_OnScheduleStoped_006, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    static const std::vector<uint8_t> testScheduleResult = {3, 4, 5, 6};
    static const int32_t testResultCode = 7;
    static const int32_t testFreezingTime = 8;
    static const int32_t testRemainTimes = 9;
    static const std::vector<uint8_t> testSignature = {10, 11, 12, 13};

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Update(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](const std::vector<uint8_t> &scheduleResult, Authentication::AuthResultInfo &resultInfo,
            AcquireInfoCallback &acquireInfoCallback) {
            EXPECT_EQ(scheduleResult, testScheduleResult);
            resultInfo.result = testResultCode;
            resultInfo.freezingTime = testFreezingTime;
            resultInfo.remainTimes = testRemainTimes;
            resultInfo.token = testSignature;
            resultInfo.rootSecret = {1, 2, 3, 4};
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(1);

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    // Success
    std::shared_ptr<Attributes> result = Common::MakeShared<Attributes>();
    ASSERT_NE(result, nullptr);
    bool ret = result->SetUint8ArrayValue(Attributes::ATTR_RESULT, testScheduleResult);
    ASSERT_EQ(ret, true);
    nodeCallback->OnScheduleStoped(testResultCode, result);
}

// Drives one schedule round through SimpleAuthContext::OnScheduleStoped: mockAuth->Update
// validates the schedule result, stamps resultCode and lets fillResultInfo decorate the
// AuthResultInfo before the result callback fires.
static void TriggerAuthResult(uint64_t contextId, int32_t resultCode,
    const std::vector<uint8_t> &scheduleResult,
    const std::function<void(Authentication::AuthResultInfo &)> &fillResultInfo)
{
    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Update(_, _, _))
        .Times(Exactly(1))
        .WillOnce([scheduleResult, resultCode, fillResultInfo](const std::vector<uint8_t> &scheduleResultArg,
                       Authentication::AuthResultInfo &resultInfo,
                       AcquireInfoCallback &acquireInfoCallback) {
            EXPECT_EQ(scheduleResultArg, scheduleResult);
            resultInfo.result = resultCode;
            fillResultInfo(resultInfo);
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(Exactly(1));

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(contextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    std::shared_ptr<Attributes> result = Common::MakeShared<Attributes>();
    ASSERT_NE(result, nullptr);
    bool ret = result->SetUint8ArrayValue(Attributes::ATTR_RESULT, scheduleResult);
    ASSERT_EQ(ret, true);
    nodeCallback->OnScheduleStoped(resultCode, result);
}

// PostEvent: a successful auth result carries the result code, ATL and credentialId in the
// EVENT_AUTH_RESULT payload; the token (ATTR_SIGNATURE) is never part of the event.
HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_PostEventSuccessHasNoSignature, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    static const std::vector<uint8_t> testScheduleResult = {3, 4, 5, 6};
    static const std::vector<uint8_t> testSignature = {10, 11, 12, 13};
    static const uint32_t testAuthTrustLevel = static_cast<uint32_t>(AuthTrustLevel::ATL3);
    static const int32_t testResultCode = ResultCode::SUCCESS;

    // Fresh dispatcher so only this test's subscription observes the post.
    SetIamEventDispatcher(CreateIamEventDispatcher());
    std::promise<void> posted;
    auto postedFuture = posted.get_future();
    auto subscription = GetIamEventDispatcher().Subscribe(EVENT_AUTH_RESULT,
        [&posted](const IamEventData &data) {
            EXPECT_NE(data, nullptr);
            if (data == nullptr) {
                posted.set_value();
                return;
            }
            int32_t resultCode = 0;
            EXPECT_TRUE(data->GetInt32Value(Attributes::ATTR_RESULT_CODE, resultCode));
            EXPECT_EQ(resultCode, testResultCode);
            int32_t userId = 0;
            EXPECT_TRUE(data->GetInt32Value(Attributes::ATTR_USER_ID, userId));
            uint32_t authTrustLevel = 0;
            EXPECT_TRUE(data->GetUint32Value(Attributes::ATTR_AUTH_TRUST_LEVEL, authTrustLevel));
            EXPECT_EQ(authTrustLevel, testAuthTrustLevel);
            uint64_t credentialId = 0;
            EXPECT_TRUE(data->GetUint64Value(Attributes::ATTR_CREDENTIAL_ID, credentialId));
            std::vector<uint8_t> signature;
            EXPECT_FALSE(data->GetUint8ArrayValue(Attributes::ATTR_SIGNATURE, signature));
            posted.set_value();
        });
    ASSERT_NE(subscription, nullptr);

    TriggerAuthResult(testContextId, testResultCode, testScheduleResult,
        [](Authentication::AuthResultInfo &resultInfo) {
            resultInfo.token = testSignature;
            resultInfo.authTrustLevel = testAuthTrustLevel;
            resultInfo.credentialId = 12345;
        });

    // The dispatcher posts to the resident thread; wait (bounded) for the event.
    DrainPendingTasks();
    EXPECT_EQ(postedFuture.wait_for(std::chrono::seconds(0)), std::future_status::ready);
    subscription.reset();
    SetIamEventDispatcher(nullptr);
}

// PostEvent: a failed auth result carries no token (ATTR_SIGNATURE) in the EVENT_AUTH_RESULT
// payload (credentialId is filled unconditionally).
HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_PostEventFailureHasNoSignature, TestSize.Level0)
{
    static const uint64_t testContextId = 2;
    static const std::vector<uint8_t> testScheduleResult = {3, 4, 5, 6};
    static const int32_t testResultCode = ResultCode::GENERAL_ERROR;

    SetIamEventDispatcher(CreateIamEventDispatcher());
    std::promise<void> posted;
    auto postedFuture = posted.get_future();
    auto subscription = GetIamEventDispatcher().Subscribe(EVENT_AUTH_RESULT,
        [&posted](const IamEventData &data) {
            EXPECT_NE(data, nullptr);
            if (data == nullptr) {
                posted.set_value();
                return;
            }
            int32_t resultCode = 0;
            EXPECT_TRUE(data->GetInt32Value(Attributes::ATTR_RESULT_CODE, resultCode));
            EXPECT_EQ(resultCode, testResultCode);
            std::vector<uint8_t> signature;
            EXPECT_FALSE(data->GetUint8ArrayValue(Attributes::ATTR_SIGNATURE, signature));
            posted.set_value();
        });
    ASSERT_NE(subscription, nullptr);

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Update(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](const std::vector<uint8_t> &scheduleResult, Authentication::AuthResultInfo &resultInfo,
            AcquireInfoCallback &acquireInfoCallback) {
            EXPECT_EQ(scheduleResult, testScheduleResult);
            resultInfo.result = testResultCode;
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_CALL(*contextCallback, OnResult(_, _)).Times(Exactly(1));

    std::shared_ptr<ScheduleNodeCallback> nodeCallback =
        Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(nodeCallback, nullptr);
    std::shared_ptr<Attributes> result = Common::MakeShared<Attributes>();
    ASSERT_NE(result, nullptr);
    bool ret = result->SetUint8ArrayValue(Attributes::ATTR_RESULT, testScheduleResult);
    ASSERT_EQ(ret, true);
    nodeCallback->OnScheduleStoped(testResultCode, result);

    DrainPendingTasks();
    EXPECT_EQ(postedFuture.wait_for(std::chrono::seconds(0)), std::future_status::ready);
    subscription.reset();
    SetIamEventDispatcher(nullptr);
}

HWTEST_F(SimpleAuthContextTest, SimpleAuthContextTest_ContextFree, TestSize.Level0)
{
    static const uint64_t testContextId = 2;

    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                      AcquireInfoCallback &acquireInfoCallback,
                      std::shared_ptr<ScheduleNodeCallback> callback) {
            EXPECT_EQ(scheduleList.size(), 0U);
            auto faceAllInOne = MockResourceNode::CreateWithExecuteIndex(1, FACE, ALL_IN_ONE);
            auto builder = ScheduleNode::Builder::New(faceAllInOne, faceAllInOne);
            builder->SetScheduleCallback(callback);
            auto scheduleNode = builder->Build();
            EXPECT_NE(scheduleNode, nullptr);
            scheduleList.push_back(scheduleNode);
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);

    EXPECT_CALL(*contextCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([](int32_t resultCode, [[maybe_unused]] const Attributes &finalResult) {
            EXPECT_EQ(resultCode, ResultCode::GENERAL_ERROR);
        });

    std::weak_ptr<Context> weakContext;
    {
        std::shared_ptr<Context> context = Common::MakeShared<SimpleAuthContext>(testContextId,
            mockAuth, true, false, contextCallback);
        ASSERT_NE(context, nullptr);
        weakContext = context;
        context->Start();
        DrainPendingTasks();
    }
    ASSERT_EQ(weakContext.lock(), nullptr);
}

HWTEST_F(SimpleAuthContextTest, GetPropertyTemplateIds_0001, TestSize.Level0)
{
    Authentication::AuthResultInfo resultInfo;
    resultInfo.userId = 100;
    const uint64_t testContextId = 2;
    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto context = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    auto result = context->GetPropertyTemplateIds(resultInfo);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(SimpleAuthContextTest, GetPropertyTemplateIds_0002, TestSize.Level0)
{
    Authentication::AuthResultInfo resultInfo;
    resultInfo.userId = 100;
    const uint64_t testContextId = 2;
    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                      AcquireInfoCallback &acquireInfoCallback,
                      std::shared_ptr<ScheduleNodeCallback> callback) {
            auto scheduleNode = Common::MakeShared<MockScheduleNode>();
            EXPECT_CALL(*scheduleNode, GetAuthType()).WillRepeatedly(Return(FACE));
            EXPECT_CALL(*scheduleNode, GetTemplateIdList())
                .WillRepeatedly(Return(std::vector<uint64_t>{1, 2, 3}));
            scheduleList.push_back(scheduleNode);
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto context = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    context->Start();
    auto result = context->GetPropertyTemplateIds(resultInfo);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value(), std::vector<uint64_t>({1, 2, 3}));
}

HWTEST_F(SimpleAuthContextTest, GetPropertyTemplateIds_0003, TestSize.Level0)
{
    Authentication::AuthResultInfo resultInfo;
    resultInfo.userId = 100;
    const uint64_t testContextId = 2;
    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                      AcquireInfoCallback &acquireInfoCallback,
                      std::shared_ptr<ScheduleNodeCallback> callback) {
            auto scheduleNode = Common::MakeShared<MockScheduleNode>();
            EXPECT_CALL(*scheduleNode, GetAuthType()).WillRepeatedly(Return(PRIVATE_PIN));
            EXPECT_CALL(*scheduleNode, GetAuthIntent()).WillRepeatedly(Return(QUESTION_AUTH));
            scheduleList.push_back(scheduleNode);
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto context = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    MockUserIdmDatabase mockDb;
    EXPECT_CALL(mockDb, GetCredentialInfo(_, _, _)).WillOnce(Return(GENERAL_ERROR));
    UserIdmDatabaseInstanceGuard guard(mockDb);
    context->Start();
    auto result = context->GetPropertyTemplateIds(resultInfo);
    EXPECT_FALSE(result.has_value());
}

HWTEST_F(SimpleAuthContextTest, GetPropertyTemplateIds_0004, TestSize.Level0)
{
    Authentication::AuthResultInfo resultInfo;
    resultInfo.userId = 100;
    const uint64_t testContextId = 2;
    std::shared_ptr<MockAuthentication> mockAuth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(mockAuth, nullptr);
    EXPECT_CALL(*mockAuth, Start(_, _, _))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
                      AcquireInfoCallback &acquireInfoCallback,
                      std::shared_ptr<ScheduleNodeCallback> callback) {
            auto scheduleNode = Common::MakeShared<MockScheduleNode>();
            EXPECT_CALL(*scheduleNode, GetAuthType()).WillRepeatedly(Return(PRIVATE_PIN));
            EXPECT_CALL(*scheduleNode, GetAuthIntent()).WillRepeatedly(Return(AuthIntent::DEFAULT));
            scheduleList.push_back(scheduleNode);
            return true;
        });
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto context = Common::MakeShared<SimpleAuthContext>(testContextId, mockAuth, true, false, contextCallback);
    ASSERT_NE(context, nullptr);
    MockUserIdmDatabase mockDb;
    EXPECT_CALL(mockDb, GetCredentialInfo(_, _, _)).WillOnce(Return(GENERAL_ERROR));
    UserIdmDatabaseInstanceGuard guard(mockDb);
    context->Start();
    auto result = context->GetPropertyTemplateIds(resultInfo);
    EXPECT_FALSE(result.has_value());
}
HWTEST_F(SimpleAuthContextTest, SimpleAuthContextYieldsToSceneboardPinNewcomer, TestSize.Level0)
{
    const uint64_t contextId = 3401;
    std::shared_ptr<MockAuthentication> auth = Common::MakeShared<MockAuthentication>();
    ASSERT_NE(auth, nullptr);
    ON_CALL(*auth, GetUserId()).WillByDefault(Return(1));
    ON_CALL(*auth, GetAuthType()).WillByDefault(Return(AuthType::PIN));
    std::shared_ptr<MockContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    auto context = Common::MakeShared<SimpleAuthContext>(contextId, auth, false, true, contextCallback);
    ASSERT_NE(context, nullptr);

    const uint64_t newcomerId = contextId + 1;
    auto newcomer = MockContext::CreateWithContextId(newcomerId);
    ASSERT_NE(newcomer, nullptr);
    auto newcomerMock = std::static_pointer_cast<MockContext>(newcomer);
    ON_CALL(*newcomerMock, GetContextType()).WillByDefault(Return(ContextType::CONTEXT_SIMPLE_AUTH));
    ON_CALL(*newcomerMock, IsPrimaryContext()).WillByDefault(Return(true));
    ON_CALL(*newcomerMock, GetUserId()).WillByDefault(Return(2));
    ON_CALL(*newcomerMock, GetAuthType()).WillByDefault(Return(AuthType::PIN));
    ON_CALL(*newcomerMock, IsSceneboardCaller()).WillByDefault(Return(true));
    EXPECT_EQ(context->GetPreemptDecision(*newcomer), PreemptDecision::STOP_NOW);

    // without the Sceneboard identity a plain pin newcomer takes nothing
    ON_CALL(*newcomerMock, IsSceneboardCaller()).WillByDefault(Return(false));
    EXPECT_EQ(context->GetPreemptDecision(*newcomer), PreemptDecision::KEEP_RUNNING);

    // Sceneboard identity but the running auth is face: keep running
    ON_CALL(*newcomerMock, IsSceneboardCaller()).WillByDefault(Return(true));
    ON_CALL(*auth, GetAuthType()).WillByDefault(Return(AuthType::FACE));
    EXPECT_EQ(context->GetPreemptDecision(*newcomer), PreemptDecision::KEEP_RUNNING);
}
namespace {
// user and executor-reply data shared by the scenario tests below
constexpr int32_t TEST_USER_ID = 100;
constexpr uint32_t TEST_ACCESS_TOKEN_ID = 12345;
constexpr int32_t TEST_SDK_VERSION = 100000;
constexpr int32_t EXECUTOR_REPORTED_LOCKOUT_DURATION = 30;
constexpr int32_t EXECUTOR_REPORTED_FREEZING_TIME = 5;
constexpr int32_t EXECUTOR_REPORTED_REMAIN_TIMES = 3;

std::shared_ptr<SimpleAuthContext> MakeContext(const std::shared_ptr<MockAuthentication> &auth,
    const std::shared_ptr<ContextCallback> &callback, uint64_t contextId)
{
    std::shared_ptr<Authentication> base = auth;
    return Common::MakeShared<SimpleAuthContext>(contextId, base, false, false, callback);
}

std::shared_ptr<MockCredentialInfo> MakeCredentialMock(PinSubType subType, uint64_t templateId)
{
    auto cred = std::make_shared<MockCredentialInfo>();
    if (cred == nullptr) {
        return cred;
    }
    ON_CALL(*cred, GetAuthSubType()).WillByDefault(Return(subType));
    ON_CALL(*cred, GetTemplateId()).WillByDefault(Return(templateId));
    return cred;
}

void ExpectAuthResultAttributesFilled(const Attributes &finalResult,
    const Authentication::AuthResultInfo &resultInfo)
{
    int32_t resultCode = ResultCode::GENERAL_ERROR;
    EXPECT_TRUE(finalResult.GetInt32Value(Attributes::ATTR_RESULT_CODE, resultCode));
    EXPECT_EQ(resultCode, ResultCode::SUCCESS);
    int32_t freezing = 0;
    EXPECT_TRUE(finalResult.GetInt32Value(Attributes::ATTR_FREEZING_TIME, freezing));
    EXPECT_EQ(freezing, 1);
    int32_t remain = 0;
    EXPECT_TRUE(finalResult.GetInt32Value(Attributes::ATTR_REMAIN_TIMES, remain));
    EXPECT_EQ(remain, resultInfo.remainTimes);
    int32_t userId = 0;
    EXPECT_TRUE(finalResult.GetInt32Value(Attributes::ATTR_USER_ID, userId));
    EXPECT_EQ(userId, resultInfo.userId);
    int64_t expired = 0;
    EXPECT_TRUE(finalResult.GetInt64Value(Attributes::ATTR_PIN_EXPIRED_INFO, expired));
    EXPECT_EQ(expired, resultInfo.pinExpiredInfo);
    std::vector<uint8_t> signature;
    EXPECT_TRUE(finalResult.GetUint8ArrayValue(Attributes::ATTR_SIGNATURE, signature));
    EXPECT_EQ(signature, resultInfo.token);
    std::vector<uint8_t> rootSecret;
    EXPECT_TRUE(finalResult.GetUint8ArrayValue(Attributes::ATTR_ROOT_SECRET, rootSecret));
    EXPECT_EQ(rootSecret, resultInfo.rootSecret);
    std::vector<uint8_t> signedMsg;
    EXPECT_TRUE(finalResult.GetUint8ArrayValue(Attributes::ATTR_SIGNED_AUTH_RESULT, signedMsg));
    EXPECT_EQ(signedMsg, resultInfo.remoteAuthResultMsg);
    bool reEnroll = true;
    EXPECT_TRUE(finalResult.GetBoolValue(Attributes::ATTR_RE_ENROLL_FLAG, reEnroll));
    EXPECT_FALSE(reEnroll);
}


void FillExecutorPropertyReply(MockResourceNode &node, bool withNextLockout, bool withFreezing, bool withRemain,
    int32_t ret)
{
    ON_CALL(node, GetProperty(_, _))
        .WillByDefault([withNextLockout, withFreezing, withRemain, ret]
                       (const Attributes &, Attributes &values) {
            if (withNextLockout) {
                values.SetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION, EXECUTOR_REPORTED_LOCKOUT_DURATION);
            }
            if (withFreezing) {
                values.SetInt32Value(Attributes::ATTR_FREEZING_TIME, EXECUTOR_REPORTED_FREEZING_TIME);
            }
            if (withRemain) {
                values.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, EXECUTOR_REPORTED_REMAIN_TIMES);
            }
            return ret;
        });
}
} // namespace

class SimpleAuthContextScenariosTest : public SimpleAuthContextTest {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
        SimpleAuthContextTest::SetUp();
        auth_ = Common::MakeShared<MockAuthentication>();
        ASSERT_NE(auth_, nullptr);
        ON_CALL(*auth_, GetUserId()).WillByDefault(Return(TEST_USER_ID));
        ON_CALL(*auth_, GetAuthType()).WillByDefault(Return(AuthType::PIN));
        ON_CALL(*auth_, GetAccessTokenId()).WillByDefault(Return(TEST_ACCESS_TOKEN_ID));
        ON_CALL(*auth_, GetAuthExecutorMsgs()).WillByDefault(Return(std::vector<Authentication::AuthExecutorMsg>()));
        callback_ = Common::MakeShared<MockContextCallback>();
        ASSERT_NE(callback_, nullptr);
    }

    std::shared_ptr<MockAuthentication> auth_ = nullptr;
    std::shared_ptr<MockContextCallback> callback_ = nullptr;
};

HWTEST_F(SimpleAuthContextScenariosTest, GetPropertyForAuthResultRejectsBadScheduleList, TestSize.Level0)
{
    constexpr uint64_t testContextId = 200;
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    Authentication::AuthResultInfo resultInfo = {};
    resultInfo.result = ResultCode::FAIL;
    // empty schedule list
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::GENERAL_ERROR);
    // schedule list holding only a null node
    {
        std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {nullptr};
        context->SetScheduleList(scheduleList);
    }
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::GENERAL_ERROR);
}

HWTEST_F(SimpleAuthContextScenariosTest, GetPropertyForAuthResultSkipsExecutorForNonFailResult, TestSize.Level0)
{
    constexpr uint64_t testContextId = 201;
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    auto node = MockScheduleNode::CreateWithScheduleId(1);
    ASSERT_NE(node, nullptr);
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::FACE));
    {
        std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {node};
        context->SetScheduleList(scheduleList);
    }

    Authentication::AuthResultInfo resultInfo = {};
    resultInfo.result = ResultCode::SUCCESS;
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::SUCCESS);
    EXPECT_EQ(resultInfo.nextFailLockoutDuration, FIRST_LOCKOUT_DURATION_EXCEPT_PIN);

    // a PIN schedule node takes the other duration default
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::PIN));
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::SUCCESS);
    EXPECT_EQ(resultInfo.nextFailLockoutDuration, FIRST_LOCKOUT_DURATION_OF_PIN);
}

HWTEST_F(SimpleAuthContextScenariosTest, GetPropertyForAuthResultFailWithoutVerifyExecutor, TestSize.Level0)
{
    constexpr uint64_t testContextId = 202;
    constexpr uint64_t testScheduleId = 2;
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    auto node = MockScheduleNode::CreateWithScheduleId(testScheduleId);
    ASSERT_NE(node, nullptr);
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::FACE));
    ON_CALL(*node, GetVerifyExecutor()).WillByDefault(Return(std::weak_ptr<ResourceNode>()));
    {
        std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {node};
        context->SetScheduleList(scheduleList);
    }

    Authentication::AuthResultInfo resultInfo = {};
    resultInfo.result = ResultCode::FAIL;
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::GENERAL_ERROR);
}

HWTEST_F(SimpleAuthContextScenariosTest, GetPropertyForAuthResultReadsExecutorPropertiesForFace, TestSize.Level0)
{
    constexpr uint64_t testContextId = 203;
    constexpr uint64_t testScheduleId = 3;
    constexpr uint64_t testTemplateId = 7;
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    auto verifyNode = std::make_shared<MockResourceNode>();
    ASSERT_NE(verifyNode, nullptr);
    FillExecutorPropertyReply(*verifyNode, false, true, true, ResultCode::SUCCESS);
    auto node = MockScheduleNode::CreateWithScheduleId(testScheduleId);
    ASSERT_NE(node, nullptr);
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::FACE));
    ON_CALL(*node, GetVerifyExecutor()).WillByDefault(Return(std::weak_ptr<ResourceNode>(verifyNode)));
    ON_CALL(*node, GetTemplateIdList()).WillByDefault(
        Return(std::make_optional<std::vector<uint64_t>>(std::vector<uint64_t> {testTemplateId})));
    {
        std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {node};
        context->SetScheduleList(scheduleList);
    }

    Authentication::AuthResultInfo resultInfo = {};
    resultInfo.result = ResultCode::FAIL;
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::SUCCESS);
    EXPECT_EQ(resultInfo.freezingTime, EXECUTOR_REPORTED_FREEZING_TIME);
    EXPECT_EQ(resultInfo.remainTimes, EXECUTOR_REPORTED_REMAIN_TIMES);

    // executor reports failure
    FillExecutorPropertyReply(*verifyNode, false, true, true, ResultCode::GENERAL_ERROR);
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::GENERAL_ERROR);
    // executor reply misses the remain times entry
    FillExecutorPropertyReply(*verifyNode, false, true, false, ResultCode::SUCCESS);
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::GENERAL_ERROR);
    // executor reply misses the freezing time entry
    FillExecutorPropertyReply(*verifyNode, false, false, true, ResultCode::SUCCESS);
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::GENERAL_ERROR);
}

HWTEST_F(SimpleAuthContextScenariosTest, GetPropertyForAuthResultReadsPinLockoutDuration, TestSize.Level0)
{
    constexpr uint64_t testContextId = 204;
    constexpr uint64_t testScheduleId = 4;
    constexpr uint64_t testTemplateId = 9;
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    auto verifyNode = std::make_shared<MockResourceNode>();
    ASSERT_NE(verifyNode, nullptr);
    FillExecutorPropertyReply(*verifyNode, true, true, true, ResultCode::SUCCESS);
    auto node = MockScheduleNode::CreateWithScheduleId(testScheduleId);
    ASSERT_NE(node, nullptr);
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::PIN));
    ON_CALL(*node, GetVerifyExecutor()).WillByDefault(Return(std::weak_ptr<ResourceNode>(verifyNode)));
    ON_CALL(*node, GetTemplateIdList()).WillByDefault(
        Return(std::make_optional<std::vector<uint64_t>>(std::vector<uint64_t> {testTemplateId})));
    {
        std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {node};
        context->SetScheduleList(scheduleList);
    }

    Authentication::AuthResultInfo resultInfo = {};
    resultInfo.result = ResultCode::LOCKED;
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::SUCCESS);
    EXPECT_EQ(resultInfo.nextFailLockoutDuration, EXECUTOR_REPORTED_LOCKOUT_DURATION);
    EXPECT_EQ(resultInfo.freezingTime, EXECUTOR_REPORTED_FREEZING_TIME);
    EXPECT_EQ(resultInfo.remainTimes, EXECUTOR_REPORTED_REMAIN_TIMES);

    // PIN reply without the lockout duration entry fails the read
    FillExecutorPropertyReply(*verifyNode, false, true, true, ResultCode::SUCCESS);
    EXPECT_EQ(context->GetPropertyForAuthResult(resultInfo), ResultCode::GENERAL_ERROR);
}

HWTEST_F(SimpleAuthContextScenariosTest, GetPropertyTemplateIdsFallbacks, TestSize.Level0)
{
    constexpr uint64_t testContextId = 205;
    constexpr uint64_t testScheduleId = 5;
    constexpr uint64_t testTemplateIdFirst = 11;
    constexpr uint64_t testTemplateIdSecond = 12;
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    Authentication::AuthResultInfo resultInfo = {};
    resultInfo.userId = TEST_USER_ID;
    // empty schedule list
    EXPECT_EQ(context->GetPropertyTemplateIds(resultInfo), std::nullopt);
    // null schedule node
    {
        std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {nullptr};
        context->SetScheduleList(scheduleList);
    }
    EXPECT_EQ(context->GetPropertyTemplateIds(resultInfo), std::nullopt);

    // non PRIVATE_PIN node returns the node template list directly
    auto node = MockScheduleNode::CreateWithScheduleId(testScheduleId);
    ASSERT_NE(node, nullptr);
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::FACE));
    ON_CALL(*node, GetTemplateIdList()).WillByDefault(Return(std::make_optional<std::vector<uint64_t>>(
        std::vector<uint64_t> {testTemplateIdFirst, testTemplateIdSecond})));
    {
        std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {node};
        context->SetScheduleList(scheduleList);
    }
    auto ids = context->GetPropertyTemplateIds(resultInfo);
    ASSERT_TRUE(ids.has_value());
    EXPECT_EQ(ids.value(), std::vector<uint64_t>({testTemplateIdFirst, testTemplateIdSecond}));
}

HWTEST_F(SimpleAuthContextScenariosTest, GetPropertyTemplateIdsQueriesDatabaseForPrivatePin, TestSize.Level0)
{
    constexpr uint64_t testContextId = 206;
    constexpr uint64_t testScheduleId = 6;
    constexpr uint64_t questionTemplateId = 21;
    constexpr uint64_t normalTemplateId = 22;
    Authentication::AuthResultInfo resultInfo = {};
    resultInfo.userId = TEST_USER_ID;
    MockUserIdmDatabase db;
    UserIdmDatabaseInstanceGuard dbGuard(db);
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    auto node = MockScheduleNode::CreateWithScheduleId(testScheduleId);
    ASSERT_NE(node, nullptr);
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::PRIVATE_PIN));
    {
        std::vector<std::shared_ptr<ScheduleNode>> scheduleList = {node};
        context->SetScheduleList(scheduleList);
    }

    // database lookup fails
    ON_CALL(db, GetCredentialInfo(_, _, _)).WillByDefault(Return(ResultCode::GENERAL_ERROR));
    EXPECT_EQ(context->GetPropertyTemplateIds(resultInfo), std::nullopt);

    auto credQuestion = MakeCredentialMock(PinSubType::PIN_QUESTION, questionTemplateId);
    ASSERT_NE(credQuestion, nullptr);
    auto credNormal = MakeCredentialMock(PinSubType::PIN_SIX, normalTemplateId);
    ASSERT_NE(credNormal, nullptr);

    // question auth intent picks the question credential
    ON_CALL(*node, GetAuthIntent()).WillByDefault(Return(AuthIntent::QUESTION_AUTH));
    ON_CALL(db, GetCredentialInfo(_, _, _))
        .WillByDefault([&credQuestion, &credNormal]
                       (int32_t, AuthType, std::vector<std::shared_ptr<CredentialInfoInterface>> &infos) {
            infos = {credNormal, credQuestion};
            return ResultCode::SUCCESS;
        });
    auto ids = context->GetPropertyTemplateIds(resultInfo);
    ASSERT_TRUE(ids.has_value());
    EXPECT_EQ(ids.value(), std::vector<uint64_t>({questionTemplateId}));

    // other intents pick the first non-question credential
    ON_CALL(*node, GetAuthIntent()).WillByDefault(Return(AuthIntent::UNLOCK));
    ids = context->GetPropertyTemplateIds(resultInfo);
    ASSERT_TRUE(ids.has_value());
    EXPECT_EQ(ids.value(), std::vector<uint64_t>({normalTemplateId}));

    // question intent without a question credential yields an empty list
    ON_CALL(*node, GetAuthIntent()).WillByDefault(Return(AuthIntent::QUESTION_AUTH));
    ON_CALL(db, GetCredentialInfo(_, _, _))
        .WillByDefault([&credNormal]
                       (int32_t, AuthType, std::vector<std::shared_ptr<CredentialInfoInterface>> &infos) {
            infos = {credNormal};
            return ResultCode::SUCCESS;
        });
    ids = context->GetPropertyTemplateIds(resultInfo);
    ASSERT_TRUE(ids.has_value());
    EXPECT_TRUE(ids.value().empty());
}

HWTEST_F(SimpleAuthContextScenariosTest, SetAuthResultAttributesFillsResultFields, TestSize.Level0)
{
    constexpr uint64_t testContextId = 207;
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    constexpr int32_t testRemainTimes = 2;
    constexpr int32_t testNextFailLockoutDuration = 3;
    constexpr uint8_t testTokenSecondByte = 2;
    constexpr uint8_t testRootSecretByte = 3;
    constexpr uint8_t testRemoteMsgByte = 4;
    constexpr uint64_t testCredentialId = 42;
    constexpr uint64_t testCredentialDigest = 0xABCD;
    constexpr int64_t testPinExpiredInfo = 77;
    Authentication::AuthResultInfo resultInfo = {};
    resultInfo.result = ResultCode::SUCCESS;
    resultInfo.sdkVersion = TEST_SDK_VERSION;
    resultInfo.freezingTime = 1;
    resultInfo.remainTimes = testRemainTimes;
    resultInfo.nextFailLockoutDuration = testNextFailLockoutDuration;
    resultInfo.token = {1, testTokenSecondByte};
    resultInfo.rootSecret = {testRootSecretByte};
    resultInfo.remoteAuthResultMsg = {testRemoteMsgByte};
    resultInfo.userId = TEST_USER_ID;
    resultInfo.credentialId = testCredentialId;
    resultInfo.credentialDigest = testCredentialDigest;
    resultInfo.credentialCount = 1;
    resultInfo.pinExpiredInfo = testPinExpiredInfo;

    Attributes finalResult;
    context->SetAuthResultAttributes(resultInfo, finalResult);
    ExpectAuthResultAttributesFilled(finalResult, resultInfo);
}

HWTEST_F(SimpleAuthContextScenariosTest, InvokeResultCallbackPostsEventsAndDeliversResult, TestSize.Level0)
{
    constexpr uint64_t testContextId = 208;
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    Authentication::AuthResultInfo resultInfo = {};
    resultInfo.result = ResultCode::FAIL;
    resultInfo.sdkVersion = TEST_SDK_VERSION;
    constexpr uint8_t testTokenByte = 9;
    resultInfo.token = {testTokenByte};
    constexpr uint64_t testCredentialId = 43;
    resultInfo.credentialId = testCredentialId;
    resultInfo.authTrustLevel = ATL1;
    EXPECT_CALL(*callback_, SetTraceAuthFinishReason(_)).Times(Exactly(1));
    EXPECT_CALL(*callback_, OnResult(ResultCode::FAIL, _)).Times(Exactly(1));
    context->InvokeResultCallback(resultInfo);
}

HWTEST_F(SimpleAuthContextScenariosTest, PostEventPublishesPayloadForOptionalFields, TestSize.Level0)
{
    constexpr uint64_t testContextId = 209;
    auto context = MakeContext(auth_, callback_, testContextId);
    ASSERT_NE(context, nullptr);
    AuthEventInfo emptyInfo;
    EXPECT_NO_THROW(context->PostEvent(EVENT_AUTH_INITIATED, emptyInfo));
    AuthEventInfo fullInfo;
    fullInfo.resultCode = ResultCode::SUCCESS;
    constexpr uint64_t testCredentialId = 44;
    fullInfo.credentialId = testCredentialId;
    fullInfo.authTrustLevel = ATL1;
    EXPECT_NO_THROW(context->PostEvent(EVENT_AUTH_RESULT, fullInfo));
}

HWTEST_F(SimpleAuthContextScenariosTest, OnResultKeepsResultWhenUpdateSucceeds, TestSize.Level0)
{
    constexpr uint64_t contextId = 210;
    ON_CALL(*auth_, Update(_, _, _))
        .WillByDefault([](const std::vector<uint8_t> &, Authentication::AuthResultInfo &info,
                       AcquireInfoCallback &) {
            info.result = ResultCode::SUCCESS;
            return true;
        });
    auto context = MakeContext(auth_, callback_, contextId);
    ASSERT_NE(context, nullptr);
    // schedule list empty on purpose: GetPropertyForAuthResult logs and moves on
    auto scheduleResult = Common::MakeShared<Attributes>();
    ASSERT_NE(scheduleResult, nullptr);
    constexpr uint8_t scheduleResultSecondByte = 2;
    constexpr uint8_t scheduleResultThirdByte = 3;
    scheduleResult->SetUint8ArrayValue(Attributes::ATTR_RESULT,
        {1, scheduleResultSecondByte, scheduleResultThirdByte});
    EXPECT_CALL(*callback_, SetTraceAuthFinishReason(_)).Times(Exactly(1));
    EXPECT_CALL(*callback_, OnResult(ResultCode::SUCCESS, _)).Times(Exactly(1));
    context->OnResult(ResultCode::SUCCESS, scheduleResult);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
