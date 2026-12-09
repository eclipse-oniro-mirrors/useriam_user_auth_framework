/*
 * Copyright (C) 2023 Huawei Device Co., Ltd.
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

#include "widget_client.h"

#include <future>
#include "iam_callback_proxy.h"
#include "auth_common.h"
#include "iam_check.h"
#include "iam_ptr.h"
#include "widget_json.h"
#include "iwidget_callback.h"

#include "mock_authentication.h"
#include "mock_context.h"
#include "mock_resource_node.h"
#include "mock_schedule_node.h"
#include "mock_widget_schedule_node.h"
#include "mock_widget_callback_interface.h"
#include "schedule_node_impl.h"
#include "widget_schedule_node.h"
#include "widget_callback_proxy.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {

class WidgetClientTest : public testing::Test {
public:
    static void SetUpTestCase();

    static void TearDownTestCase();

    void SetUp() override;

    void TearDown() override;

    std::shared_ptr<WidgetScheduleNode> BuildSchedule();
};

void WidgetClientTest::SetUpTestCase()
{
}

void WidgetClientTest::TearDownTestCase()
{
}

void WidgetClientTest::SetUp()
{
}

void WidgetClientTest::TearDown()
{
}

std::shared_ptr<WidgetScheduleNode> WidgetClientTest::BuildSchedule()
{
    auto schedule = Common::MakeShared<MockWidgetScheduleNode>();
    EXPECT_NE(schedule, nullptr);
    EXPECT_CALL(*schedule, StartSchedule).WillRepeatedly(Return(true));
    EXPECT_CALL(*schedule, StopSchedule).WillRepeatedly(Return(true));
    EXPECT_CALL(*schedule, StartAuthList).WillRepeatedly(Return(true));
    EXPECT_CALL(*schedule, StopAuthList).WillRepeatedly(Return(true));
    EXPECT_CALL(*schedule, NotifyAuthSuccess).WillRepeatedly(Return(true));
    EXPECT_CALL(*schedule, NaviPinAuth).WillRepeatedly(Return(true));
    EXPECT_CALL(*schedule, WidgetReload).WillRepeatedly(Return(true));
    return schedule;
}

HWTEST_F(WidgetClientTest, WidgetClientTestSetWidgetSchedule_0001, TestSize.Level0)
{
    auto schedule = BuildSchedule();
    uint64_t widgetContextId = 1;
    WidgetClient::GetInstance().SetWidgetSchedule(widgetContextId, schedule);
    EXPECT_NE(schedule, nullptr);
    WidgetClient::GetInstance().ClearSchedule(widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestSetWidgetSchedule_0002, TestSize.Level0)
{
    std::shared_ptr<WidgetScheduleNode> nullSchedule(nullptr);
    uint64_t widgetContextId = 1;
    WidgetClient::GetInstance().SetWidgetSchedule(widgetContextId, nullSchedule);
    EXPECT_EQ(nullSchedule, nullptr);
    WidgetClient::GetInstance().ClearSchedule(widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestSetWidgetParam, TestSize.Level0)
{
    WidgetParamInner widgetParam;
    WidgetClient::GetInstance().SetWidgetParam(widgetParam);
    EXPECT_EQ(widgetParam.title, "");
}

HWTEST_F(WidgetClientTest, WidgetClientTestSetWidgetCallback, TestSize.Level0)
{
    sptr<IWidgetCallback> testCallback = nullptr;
    WidgetClient::GetInstance().SetWidgetCallback(testCallback);
    EXPECT_EQ(testCallback, nullptr);
}

HWTEST_F(WidgetClientTest, WidgetClientTestSetAuthTokenId, TestSize.Level0)
{
    uint32_t tokenId = 1;
    WidgetClient::GetInstance().SetAuthTokenId(tokenId);
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), tokenId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0001, TestSize.Level0)
{
    std::string eventData = "";
    WidgetClient::GetInstance().Reset();
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice((NoticeType)0, eventData), ResultCode::INVALID_PARAMETERS);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0002, TestSize.Level0)
{
    std::string eventData = "";
    WidgetClient::GetInstance().Reset();
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData),
        ResultCode::INVALID_PARAMETERS);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0003, TestSize.Level0)
{
    std::string eventData = "invalid_json_string";
    WidgetClient::GetInstance().Reset();
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData),
        ResultCode::INVALID_PARAMETERS);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0004, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData),
        ResultCode::INVALID_PARAMETERS);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0005, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = "INVALID_EVENT_AUTH_TYPE";
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData),
        ResultCode::INVALID_PARAMETERS);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0006, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_AUTH_READY;
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData), ResultCode::GENERAL_ERROR);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0007, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_AUTH_READY;
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData),
        ResultCode::INVALID_PARAMETERS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0008, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_AUTH_READY;
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData),
        ResultCode::INVALID_PARAMETERS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0009, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_AUTH_READY;
    widgetNotice.typeList.push_back("all");
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData),
        ResultCode::INVALID_PARAMETERS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0010, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_AUTH_READY;
    widgetNotice.typeList.push_back("pin");
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::FACE);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData), ResultCode::SUCCESS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0011, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_AUTH_READY;
    widgetNotice.typeList.push_back("pin");
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData), ResultCode::SUCCESS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0012, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_CANCEL_AUTH;
    widgetNotice.typeList.push_back("all");
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData), ResultCode::SUCCESS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0013, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_CANCEL_AUTH;
    widgetNotice.typeList.push_back("pin");
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    authTypeList.emplace_back(AuthType::FACE);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData), ResultCode::SUCCESS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0014, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_CANCEL_AUTH;
    widgetNotice.typeList.push_back("pin");
    widgetNotice.typeList.push_back("face");
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    authTypeList.emplace_back(AuthType::FACE);
    authTypeList.emplace_back(AuthType::FINGERPRINT);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData), ResultCode::SUCCESS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0015, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_CANCEL_AUTH;
    widgetNotice.typeList.push_back("pin");
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData), ResultCode::SUCCESS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0016, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_USER_NAVIGATION;
    widgetNotice.typeList.push_back("pin");
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData), ResultCode::SUCCESS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0017, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_CANCEL_AUTH;
    widgetNotice.typeList.push_back("all");
    widgetNotice.typeList.push_back("face");
    nlohmann::json root = widgetNotice;
    std::string eventData = root.dump();
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, eventData), ResultCode::SUCCESS);
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestOnNotice_0018, TestSize.Level0)
{
    EXPECT_EQ(WidgetClient::GetInstance().OnNotice(NoticeType::WIDGET_NOTICE, "123"), ResultCode::INVALID_PARAMETERS);
}

HWTEST_F(WidgetClientTest, WidgetClientTestReportWidgetResult_0001, TestSize.Level0)
{
    WidgetClient::GetInstance().Reset();
    WidgetClient::GetInstance().SetSensorInfo("fake senor info");
    WidgetClient::GetInstance().ReportWidgetResult(1, AuthType::FINGERPRINT, 1, 1, false, 1, {});
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), 0);
}

HWTEST_F(WidgetClientTest, WidgetClientTestReportWidgetResult_0002, TestSize.Level0)
{
    WidgetClient::GetInstance().Reset();
    WidgetClient::GetInstance().ReportWidgetResult(1, AuthType::FINGERPRINT, 1, 1, false, 1, {});
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), 0);
}

HWTEST_F(WidgetClientTest, WidgetClientTestReportWidgetResult_0003, TestSize.Level0)
{
    WidgetClient::GetInstance().Reset();
    WidgetClient::GetInstance().SetSensorInfo("fake senor info");
    WidgetClient::GetInstance().ReportWidgetResult(1, AuthType::PIN, 1, 1, false, 1, {});
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), 0);
}

HWTEST_F(WidgetClientTest, WidgetClientTestReportWidgetResult_0004, TestSize.Level0)
{
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetPinSubType(PinSubType::PIN_NUMBER);
    WidgetClient::GetInstance().ReportWidgetResult(1, AuthType::PIN, 1, 1, false, 1, {});
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), 0);
}

HWTEST_F(WidgetClientTest, WidgetClientTestReportWidgetResult_0005, TestSize.Level0)
{
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetPinSubType(PinSubType::PIN_NUMBER);
    sptr<MockIWidgetCallback> widgetCallback(new (std::nothrow) MockIWidgetCallback);
    EXPECT_NE(widgetCallback, nullptr);
    EXPECT_CALL(*widgetCallback, SendCommand);
    WidgetClient::GetInstance().SetWidgetCallback(widgetCallback);
    WidgetClient::GetInstance().ReportWidgetResult(1, AuthType::PIN, 1, 1, false, 1, {});
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), 0);
}

HWTEST_F(WidgetClientTest, WidgetClientTestReportWidgetTip, TestSize.Level0)
{
    WidgetClient::GetInstance().Reset();
    int32_t result = 0;
    AuthType authType = ALL;
    int32_t lockoutDuration = 0;
    int32_t remainAttempts = 0;
    bool skipLockedBiometricAuth = false;

    WidgetClient::GetInstance().ReportWidgetResult(result, authType,
        lockoutDuration, remainAttempts, skipLockedBiometricAuth, 1, {});
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), 0);
}

HWTEST_F(WidgetClientTest, WidgetClientTestForceStopAuth_0001, TestSize.Level0)
{
    WidgetClient::GetInstance().Reset();
    WidgetClient::GetInstance().ForceStopAuth();
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), 0);
}

HWTEST_F(WidgetClientTest, WidgetClientTestForceStopAuth_0002, TestSize.Level0)
{
    uint64_t contextId = 6;
    WidgetClient::GetInstance().Reset();
    WidgetClient::GetInstance().SetWidgetSchedule(contextId, BuildSchedule());
    WidgetClient::GetInstance().ForceStopAuth();
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), 0);
}

HWTEST_F(WidgetClientTest, WidgetClientTestForceStopAuthScopedLeavesCurrentSession, TestSize.Level0)
{
    constexpr uint64_t staleId = 21;
    constexpr uint64_t currentId = 22;
    auto &client = WidgetClient::GetInstance();
    client.Reset();

    auto currentSchedule = Common::MakeShared<MockWidgetScheduleNode>();
    EXPECT_CALL(*currentSchedule, StopSchedule).Times(0);
    EXPECT_CALL(*currentSchedule, ClearSchedule).Times(0);
    auto staleSchedule = Common::MakeShared<MockWidgetScheduleNode>();
    EXPECT_CALL(*staleSchedule, StopSchedule).Times(1).WillOnce(Return(true));
    EXPECT_CALL(*staleSchedule, ClearSchedule).Times(1).WillOnce(Return(true));

    client.SetWidgetSchedule(currentId, currentSchedule);
    std::shared_ptr<WidgetScheduleNode> staleNode = staleSchedule;
    client.InsertScheduleNode(staleId, staleNode);

    client.ForceStopAuth(staleId);
    EXPECT_NE(client.GetScheduleNode(currentId), nullptr);
    EXPECT_EQ(client.GetScheduleNode(staleId), nullptr);

    ASSERT_TRUE(Mock::VerifyAndClearExpectations(currentSchedule.get()));
    EXPECT_CALL(*currentSchedule, StopSchedule).WillOnce(Return(true));
    EXPECT_CALL(*currentSchedule, ClearSchedule).WillOnce(Return(true));
    client.ClearSchedule(currentId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestSetPinSubType, TestSize.Level0)
{
    WidgetClient::GetInstance().SetPinSubType(PinSubType::PIN_SIX);
    WidgetClient::GetInstance().SetPinSubType(PinSubType::PIN_NUMBER);
    WidgetClient::GetInstance().SetPinSubType(PinSubType::PIN_MIXED);
    WidgetClient::GetInstance().SetPinSubType(PinSubType::PIN_MAX);
    WidgetClient::GetInstance().SetPinSubType((PinSubType)123);
    EXPECT_EQ(WidgetClient::GetInstance().GetAuthTokenId(), 0);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_001, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_WIDGET_PARA_INVALID;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_002, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_END;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_003, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_RELOAD;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_004, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_RELOAD;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::ALL);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_005, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_RELOAD;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::ALL);
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_006, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_AUTH_WIDGET_LOADED;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_007, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_AUTH_WIDGET_RELEASED;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_008, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_PROCESS_TERMINATE;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_009, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = NOTICE_EVENT_AUTH_SEND_TIP;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_010, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestProcessNotice_011, TestSize.Level0)
{
    WidgetNotice widgetNotice;
    widgetNotice.widgetContextId = 1;
    widgetNotice.event = "xxx";
    widgetNotice.typeList.push_back("pin");
    WidgetClient::GetInstance().Reset();
    std::vector<AuthType> authTypeList;
    authTypeList.emplace_back(AuthType::PIN);
    WidgetClient::GetInstance().SetAuthTypeList(authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(widgetNotice.widgetContextId, BuildSchedule());
    EXPECT_NO_THROW(WidgetClient::GetInstance().ProcessNotice(widgetNotice, authTypeList));
    WidgetClient::GetInstance().ClearSchedule(widgetNotice.widgetContextId);
}

HWTEST_F(WidgetClientTest, WidgetClientTestSetPinSubType_001, TestSize.Level0)
{
    WidgetClient::GetInstance().Reset();
    EXPECT_NO_THROW(WidgetClient::GetInstance().SetPinSubType(PinSubType::PIN_FOUR));
}

HWTEST_F(WidgetClientTest, WidgetClientTestSetPinSubType_002, TestSize.Level0)
{
    WidgetClient::GetInstance().Reset();
    EXPECT_NO_THROW(WidgetClient::GetInstance().SetPinSubType(PinSubType::PIN_PATTERN));
}

HWTEST_F(WidgetClientTest, WidgetClientTestSetPinSubType_003, TestSize.Level0)
{
    uint64_t contextId = 99999;
    std::vector<AuthType> authTypeList = {};
    EXPECT_NO_THROW(WidgetClient::GetInstance().WidgetLoad(contextId, authTypeList));
    WidgetClient::GetInstance().WidgetRelease(contextId, authTypeList);
}

HWTEST_F(WidgetClientTest, WidgetClientTestCompleteAuth_001, TestSize.Level0)
{
    WidgetNotice notice = {};
    notice.widgetContextId = 1;
    std::vector<AuthType> authTypeList = {AuthType::PIN, AuthType::FACE};

    WidgetClient widgetClient = {};
    auto mockScheduleNode = Common::MakeShared<MockWidgetScheduleNode>();
    // per-id routing resolves the registered id; foreign ids are rejected (_002/_003)
    EXPECT_CALL(*mockScheduleNode, OnWidgetResult(_, _, _)).Times(1);
    uint64_t contextId = 1;
    std::shared_ptr<WidgetScheduleNode> baseNode = mockScheduleNode;
    widgetClient.InsertScheduleNode(contextId, baseNode);

    widgetClient.WidgetCompleteAuth(notice, authTypeList);
}

HWTEST_F(WidgetClientTest, WidgetClientTestCompleteAuth_002, TestSize.Level0)
{
    WidgetNotice notice = {};
    notice.widgetContextId = 2;
    std::vector<AuthType> authTypeList = {AuthType::PIN};
    
    WidgetClient widgetClient = {};
    auto mockScheduleNode = Common::MakeShared<MockWidgetScheduleNode>();
    EXPECT_CALL(*mockScheduleNode, OnWidgetResult(_, _, _)).Times(0);
    uint64_t contextId = 1;
    std::shared_ptr<WidgetScheduleNode> baseNode = mockScheduleNode;
    widgetClient.InsertScheduleNode(contextId, baseNode);

    widgetClient.WidgetCompleteAuth(notice, authTypeList);
}

HWTEST_F(WidgetClientTest, WidgetClientTestCompleteAuth_003, TestSize.Level0)
{
    WidgetNotice notice = {};
    notice.widgetContextId = 1;
    std::vector<AuthType> authTypeList = {AuthType::PIN};
    
    WidgetClient widgetClient = {};
    auto mockScheduleNode = Common::MakeShared<MockWidgetScheduleNode>();
    EXPECT_CALL(*mockScheduleNode, OnWidgetResult(_, _, _)).Times(0);

    widgetClient.WidgetCompleteAuth(notice, authTypeList);
}

HWTEST_F(WidgetClientTest, WidgetClientTestIsValidNoticeTypeInvalidEvent, TestSize.Level0)
{
    WidgetClient widgetClient = {};
    WidgetNotice notice = {};
    notice.event = "EVENT_NOT_SUPPORTED_AT_ALL";
    EXPECT_FALSE(widgetClient.IsValidNoticeType(notice));
}

HWTEST_F(WidgetClientTest, WidgetClientTestIsValidNoticeTypeValidEvents, TestSize.Level0)
{
    WidgetClient widgetClient = {};
    const std::vector<std::string> validEvents = {
        NOTICE_EVENT_AUTH_READY,
        NOTICE_EVENT_CANCEL_AUTH,
        NOTICE_EVENT_USER_NAVIGATION,
        NOTICE_EVENT_WIDGET_PARA_INVALID,
        NOTICE_EVENT_RELOAD,
        NOTICE_EVENT_END,
        NOTICE_EVENT_AUTH_WIDGET_LOADED,
        NOTICE_EVENT_AUTH_WIDGET_RELEASED,
        NOTICE_EVENT_PROCESS_TERMINATE,
        NOTICE_EVENT_AUTH_SEND_TIP,
        NOTICE_EVENT_COMPLETE_AUTH,
    };
    for (const auto &event : validEvents) {
        WidgetNotice notice = {};
        notice.event = event;
        EXPECT_TRUE(widgetClient.IsValidNoticeType(notice));
    }
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
