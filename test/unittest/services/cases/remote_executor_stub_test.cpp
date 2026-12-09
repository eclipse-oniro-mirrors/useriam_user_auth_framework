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

#include "remote_executor_stub.h"

#include <gtest/gtest.h>

#include "attributes.h"
#include "hisysevent_adapter.h"
#include "iam_ptr.h"
#include "remote_message.h"
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "iam_common_defines.h"
#include "mock_resource_node.h"
#include "mock_user_auth_engine.h"
#include "resource_node_pool.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

namespace {
constexpr uint64_t TEST_SCHEDULE_ID_A = 9001;
constexpr uint64_t TEST_SCHEDULE_ID_B = 9002;
constexpr uint64_t TEST_EXECUTOR_INDEX_A = 771;
constexpr uint64_t TEST_EXECUTOR_INDEX_B = 772;
constexpr uint64_t TEST_EXECUTOR_INDEX_C = 773;
constexpr uint64_t TEST_EXECUTOR_INDEX_D = 775;
constexpr uint64_t TEST_EXECUTOR_INDEX_E = 776;
class RemoteExecutorStubTest : public testing::Test {
public:
    static void SetUpTestCase() {};
    static void TearDownTestCase() {};
    void SetUp() override {}
    void TearDown() override
    {
        MockUserAuthEngine::Holder::GetInstance().Reset();
    }
};

HWTEST_F(RemoteExecutorStubTest, StubCreateDestroy, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    EXPECT_NE(stub, nullptr);
}

HWTEST_F(RemoteExecutorStubTest, ProcBeginExecuteRequest_EmptyAttr, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    Attributes attr = {};
    RemoteExecuteTrace trace = {};
    EXPECT_NO_THROW(stub->ProcBeginExecuteRequest(attr, trace));
}

HWTEST_F(RemoteExecutorStubTest, ProcBeginExecuteRequest_WithScheduleId, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    Attributes attr = {};
    attr.SetUint64Value(Attributes::ATTR_SCHEDULE_ID, 1234);
    attr.SetInt32Value(Attributes::ATTR_EXECUTOR_ROLE, 1);
    RemoteExecuteTrace trace = {};
    EXPECT_NO_THROW(stub->ProcBeginExecuteRequest(attr, trace));
}

HWTEST_F(RemoteExecutorStubTest, OnMessageVector_Empty, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    std::vector<uint8_t> msg;
    EXPECT_NO_THROW(stub->OnMessage(ExecutorRole::SCHEDULER, msg));
    EXPECT_NO_THROW(stub->OnMessage(ExecutorRole::COLLECTOR, msg));
}

HWTEST_F(RemoteExecutorStubTest, OnMessageVector_WithData, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    std::vector<uint8_t> msg = {1, 2, 3};
    EXPECT_NO_THROW(stub->OnMessage(ExecutorRole::SCHEDULER, msg));
}

HWTEST_F(RemoteExecutorStubTest, OnMessageConnection_EmptyRequest, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    std::shared_ptr<Attributes> request = nullptr;
    std::shared_ptr<Attributes> reply = nullptr;
    EXPECT_NO_THROW(
        stub->OnMessage("conn", "endpoint", request, reply));
}

HWTEST_F(RemoteExecutorStubTest, OnMessageConnection_WithRequest, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    auto request = Common::MakeShared<Attributes>();
    ASSERT_NE(request, nullptr);
    request->SetInt32Value(Attributes::ATTR_EXECUTOR_ROLE, 1);
    std::shared_ptr<Attributes> reply = nullptr;
    EXPECT_NO_THROW(
        stub->OnMessage("conn", "endpoint", request, reply));
}

HWTEST_F(RemoteExecutorStubTest, ContinueSchedule_EmptyResult, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    auto finalResult = Common::MakeShared<Attributes>();
    ASSERT_NE(finalResult, nullptr);
    EXPECT_NO_THROW(stub->ContinueSchedule(SUCCESS, finalResult));
    EXPECT_NO_THROW(stub->ContinueSchedule(GENERAL_ERROR, finalResult));
}

HWTEST_F(RemoteExecutorStubTest, ContinueSchedule_NullResult, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    std::shared_ptr<Attributes> nullResult = nullptr;
    EXPECT_NO_THROW(stub->ContinueSchedule(SUCCESS, nullResult));
}
} // namespace
namespace {
// connection names must be unique per test: RegisterConnectionListener is a process-wide
// singleton keyed by (connectionName, endPointName)
int32_t g_nameSeq = 0;

std::string NextConnectionName()
{
    return "test-stub-conn-" + std::to_string(++g_nameSeq);
}

// builds the begin-execute request incrementally so each guard can be hit alone
void FillBeginExecuteAttr(Attributes &attr, uint64_t scheduleId, const std::string &connName)
{
    constexpr uint8_t scheduleDataSecondByte = 2;
    constexpr uint8_t scheduleDataThirdByte = 3;
    attr.SetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId);
    attr.SetStringValue(Attributes::ATTR_CONNECTION_NAME, connName);
    attr.SetStringValue(Attributes::ATTR_MSG_SRC_UDID, "test-src-udid");
    attr.SetUint8ArrayValue(Attributes::ATTR_SCHEDULE_DATA, {1, scheduleDataSecondByte, scheduleDataThirdByte});
}

void SetEngineLocalSchedule(std::shared_ptr<MockUserAuthEngine> engine, std::vector<uint64_t> indexes, int32_t ret)
{
    constexpr uint64_t engineScheduleId = 555;
    constexpr uint8_t engineMsgByte = 9;
    ON_CALL(*engine, GetLocalScheduleFromMessage(_, _, _))
        .WillByDefault([indexes, ret](const std::string &, const std::vector<uint8_t> &, EngScheduleInfo &info) {
            info.scheduleId = engineScheduleId;
            info.executorIndexes = indexes;
            info.executorMessages = {{engineMsgByte, engineMsgByte}};
            return ret;
        });
}

std::shared_ptr<MockResourceNode> MakePoolNode(uint64_t executorIndex)
{
    auto node = std::make_shared<MockResourceNode>();
    ON_CALL(*node, GetExecutorIndex()).WillByDefault(Return(executorIndex));
    ON_CALL(*node, GetAuthType()).WillByDefault(Return(AuthType::PIN));
    ON_CALL(*node, GetExecutorRole()).WillByDefault(Return(ExecutorRole::COLLECTOR));
    ON_CALL(*node, GetExecutorMatcher()).WillByDefault(Return(0));
    ON_CALL(*node, GetExecutorSensorHint()).WillByDefault(Return(0));
    ON_CALL(*node, BeginExecute(_, _, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(*node, SendData(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    ON_CALL(*node, EndExecute(_, _)).WillByDefault(Return(ResultCode::SUCCESS));
    return node;
}
} // namespace

class RemoteExecutorStubScenariosTest : public RemoteExecutorStubTest {
public:
    void SetUp() override
    {
        RemoteExecutorStubTest::SetUp();
        engine_ = MockUserAuthEngine::Holder::GetInstance().Get();
        ASSERT_NE(engine_, nullptr);
    }

    void TearDown() override
    {
        RemoteExecutorStubTest::TearDown();
        if (nodeRegistered_) {
            ResourceNodePool::Instance().Delete(executorIndex_);
        }
    }

    std::shared_ptr<MockUserAuthEngine> engine_ = nullptr;
    uint64_t executorIndex_ = 0;
    bool nodeRegistered_ = false;
};

HWTEST_F(RemoteExecutorStubScenariosTest, ProcBeginExecuteRequestRejectsIncompleteAttr, TestSize.Level0)
{
    const uint64_t scheduleId = TEST_SCHEDULE_ID_A;
    // no schedule id at all
    {
        auto stub = Common::MakeShared<RemoteExecutorStub>();
        ASSERT_NE(stub, nullptr);
        Attributes attr;
        RemoteExecuteTrace trace = {};
        EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::GENERAL_ERROR);
    }
    // schedule id, but no connection name
    {
        auto stub = Common::MakeShared<RemoteExecutorStub>();
        ASSERT_NE(stub, nullptr);
        Attributes attr;
        attr.SetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId);
        RemoteExecuteTrace trace = {};
        EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::GENERAL_ERROR);
    }
    // connection name, but no src udid
    {
        auto stub = Common::MakeShared<RemoteExecutorStub>();
        ASSERT_NE(stub, nullptr);
        Attributes attr;
        attr.SetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId);
        attr.SetStringValue(Attributes::ATTR_CONNECTION_NAME, NextConnectionName());
        RemoteExecuteTrace trace = {};
        EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::GENERAL_ERROR);
    }
    // src udid, but no schedule data
    {
        auto stub = Common::MakeShared<RemoteExecutorStub>();
        ASSERT_NE(stub, nullptr);
        Attributes attr;
        attr.SetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId);
        attr.SetStringValue(Attributes::ATTR_CONNECTION_NAME, NextConnectionName());
        attr.SetStringValue(Attributes::ATTR_MSG_SRC_UDID, "test-src-udid");
        RemoteExecuteTrace trace = {};
        EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::GENERAL_ERROR);
    }
}

HWTEST_F(RemoteExecutorStubScenariosTest, ProcBeginExecuteRequestRejectsBadScheduleData, TestSize.Level0)
{
    const uint64_t scheduleId = TEST_SCHEDULE_ID_B;
    // engine reports failure for the schedule data
    SetEngineLocalSchedule(engine_, {}, ResultCode::GENERAL_ERROR);
    {
        auto stub = Common::MakeShared<RemoteExecutorStub>();
        ASSERT_NE(stub, nullptr);
        Attributes attr;
        FillBeginExecuteAttr(attr, scheduleId, NextConnectionName());
        RemoteExecuteTrace trace = {};
        EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::GENERAL_ERROR);
    }
    // engine reports success but returns zero executor indexes
    SetEngineLocalSchedule(engine_, {}, ResultCode::SUCCESS);
    {
        auto stub = Common::MakeShared<RemoteExecutorStub>();
        ASSERT_NE(stub, nullptr);
        Attributes attr;
        FillBeginExecuteAttr(attr, scheduleId, NextConnectionName());
        RemoteExecuteTrace trace = {};
        EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::GENERAL_ERROR);
    }
    // executor index not present in the resource pool
    SetEngineLocalSchedule(engine_, {TEST_EXECUTOR_INDEX_A}, ResultCode::SUCCESS);
    {
        auto stub = Common::MakeShared<RemoteExecutorStub>();
        ASSERT_NE(stub, nullptr);
        Attributes attr;
        FillBeginExecuteAttr(attr, scheduleId, NextConnectionName());
        RemoteExecuteTrace trace = {};
        EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::GENERAL_ERROR);
    }
    // two executor indexes are rejected
    SetEngineLocalSchedule(engine_, {TEST_EXECUTOR_INDEX_B, TEST_EXECUTOR_INDEX_C}, ResultCode::SUCCESS);
    {
        auto stub = Common::MakeShared<RemoteExecutorStub>();
        ASSERT_NE(stub, nullptr);
        Attributes attr;
        FillBeginExecuteAttr(attr, scheduleId, NextConnectionName());
        RemoteExecuteTrace trace = {};
        EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::GENERAL_ERROR);
    }
}

HWTEST_F(RemoteExecutorStubScenariosTest, ProcBeginExecuteRequestRunsScheduleAndAnswersData, TestSize.Level0)
{
    const uint64_t scheduleId = 555;
    executorIndex_ = TEST_EXECUTOR_INDEX_D;
    auto node = MakePoolNode(executorIndex_);
    ASSERT_NE(node, nullptr);
    EXPECT_TRUE(ResourceNodePool::Instance().Insert(node));
    nodeRegistered_ = true;
    SetEngineLocalSchedule(engine_, {executorIndex_}, ResultCode::SUCCESS);

    const std::string connName = NextConnectionName();
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    Attributes attr;
    FillBeginExecuteAttr(attr, scheduleId, connName);
    RemoteExecuteTrace trace = {};
    EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::SUCCESS);
    EXPECT_EQ(trace.scheduleId, scheduleId);
    EXPECT_EQ(trace.connectionName, connName);
    ASSERT_NE(stub->remoteScheduleNode_, nullptr);
    EXPECT_EQ(stub->remoteScheduleNode_->GetScheduleId(), scheduleId);
    EXPECT_NE(stub->connectionCallback_, nullptr);

    // inner schedule node forwards to the stub; the remote send fails without a socket,
    // so every forwarding entry point reports false
    EXPECT_FALSE(stub->remoteScheduleNode_->ContinueSchedule(ResultCode::SUCCESS, Common::MakeShared<Attributes>()));
    EXPECT_FALSE(stub->remoteScheduleNode_->StopSchedule(ResultCode::SUCCESS));
    EXPECT_FALSE(stub->remoteScheduleNode_->SendMessage(ExecutorRole::COLLECTOR, {1, 2}));
    // a second StartSchedule registers a fresh pool listener, which the pool always accepts
    EXPECT_TRUE(stub->remoteScheduleNode_->StartSchedule());

    // data from the remote side reaches the resource node through ProcSendDataMsg
    auto request = Common::MakeShared<Attributes>();
    ASSERT_NE(request, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::SEND_DATA_TO_EXECUTOR);
    request->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId);
    auto reply = Common::MakeShared<Attributes>();
    ASSERT_NE(reply, nullptr);
    stub->connectionCallback_->OnMessage(connName, "test-endpoint", request, reply);
    int32_t replyCode = ResultCode::GENERAL_ERROR;
    EXPECT_TRUE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));
    EXPECT_EQ(replyCode, ResultCode::SUCCESS);

    // unsupported message type leaves the reply untouched
    auto badRequest = Common::MakeShared<Attributes>();
    ASSERT_NE(badRequest, nullptr);
    badRequest->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::EXECUTOR_FINISH);
    auto badReply = Common::MakeShared<Attributes>();
    ASSERT_NE(badReply, nullptr);
    stub->OnMessage(connName, "test-endpoint", badRequest, badReply);
    EXPECT_FALSE(badReply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));

    // null request and null reply are both refused by the connection callback
    std::shared_ptr<Attributes> nullAttr = nullptr;
    stub->connectionCallback_->OnMessage(connName, "test-endpoint", nullAttr, reply);
    stub->connectionCallback_->OnMessage(connName, "test-endpoint", request, nullAttr);

    // connection status changes: only the disconnected branch posts a task
    EXPECT_NO_THROW(stub->connectionCallback_->OnConnectStatus(connName, ConnectStatus::DISCONNECTED));
    EXPECT_NO_THROW(stub->connectionCallback_->OnConnectStatus(connName, ConnectStatus::CONNECTED));
}

HWTEST_F(RemoteExecutorStubScenariosTest, ProcSendDataMsgPropagatesNodeSendDataFailure, TestSize.Level0)
{
    executorIndex_ = TEST_EXECUTOR_INDEX_E;
    auto node = MakePoolNode(executorIndex_);
    ASSERT_NE(node, nullptr);
    EXPECT_TRUE(ResourceNodePool::Instance().Insert(node));
    nodeRegistered_ = true;
    // data send rejected by the resource node itself
    ON_CALL(*node, SendData(_, _)).WillByDefault(Return(ResultCode::GENERAL_ERROR));
    SetEngineLocalSchedule(engine_, {executorIndex_}, ResultCode::SUCCESS);

    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    Attributes attr;
    FillBeginExecuteAttr(attr, 556, NextConnectionName());
    RemoteExecuteTrace trace = {};
    EXPECT_EQ(stub->ProcBeginExecuteRequest(attr, trace), ResultCode::SUCCESS);

    auto request = Common::MakeShared<Attributes>();
    ASSERT_NE(request, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, MessageType::SEND_DATA_TO_EXECUTOR);
    request->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, 556);
    auto reply = Common::MakeShared<Attributes>();
    ASSERT_NE(reply, nullptr);
    // node->SendData fails, so the reply carries no success code
    stub->OnMessage("any-conn", "test-endpoint", request, reply);
    int32_t replyCode = ResultCode::SUCCESS;
    EXPECT_FALSE(reply->GetInt32Value(Attributes::ATTR_RESULT_CODE, replyCode));
}

HWTEST_F(RemoteExecutorStubScenariosTest, OnMessageVectorWithoutScheduleNodeIsRefused, TestSize.Level0)
{
    auto stub = Common::MakeShared<RemoteExecutorStub>();
    ASSERT_NE(stub, nullptr);
    // no begin-execute was run, so remoteScheduleNode_ is null and the message is refused
    EXPECT_EQ(stub->OnMessage(ExecutorRole::SCHEDULER, {1, 2, 3}), ResultCode::GENERAL_ERROR);
    EXPECT_EQ(stub->ContinueSchedule(ResultCode::SUCCESS, nullptr), ResultCode::GENERAL_ERROR);
    EXPECT_EQ(stub->ContinueSchedule(ResultCode::SUCCESS, Common::MakeShared<Attributes>()),
        ResultCode::GENERAL_ERROR);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
