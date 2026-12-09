/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

#include "risk_event_manager_test.h"

#include "risk_event_manager.h"

#include "securec.h"
#include "mock_user_auth_engine.h"
#include <cstdint>
#include <memory>
#include <vector>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "mock_credential_info.h"
#include "mock_resource_node.h"
#include "mock_user_idm_database.h"
#include "resource_node_pool.h"
#include "user_idm_database.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

void RiskEventManagerTest::SetUpTestCase()
{
}

void RiskEventManagerTest::TearDownTestCase()
{
}

void RiskEventManagerTest::SetUp()
{
}

void RiskEventManagerTest::TearDown()
{
    // stale EXPECT_CALL on the process-wide HDI mock would shadow later suites'
    // ON_CALL defaults; reset first
    MockUserAuthEngine::Holder::GetInstance().Reset();
}

HWTEST_F(RiskEventManagerTest, SetRiskEventPropertyForAuthTypeTest, TestSize.Level0)
{
    int32_t mainUserId = 100;
    int32_t inValidUserId = -1;
    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetRiskEventPropertyForAuthType(mainUserId,
        AuthType::FACE, RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetRiskEventPropertyForAuthType(inValidUserId,
        AuthType::FACE, RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetRiskEventPropertyForAuthType(mainUserId,
        AuthType::PIN, RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetRiskEventPropertyForAuthType(mainUserId,
        AuthType::PIN, RiskEventManager::EventType::UNKNOWN));
}

HWTEST_F(RiskEventManagerTest, GetAttributesTest, TestSize.Level0)
{
    int32_t mainUserId = 100;
    int32_t inValidUserId = -1;
    Attributes attributes;
    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetAttributes(mainUserId, AuthType::FACE,
        RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH, attributes));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetAttributes(inValidUserId, AuthType::FACE,
        RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH, attributes));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetAttributes(mainUserId, AuthType::FACE,
        RiskEventManager::EventType::UNKNOWN, attributes));
}

HWTEST_F(RiskEventManagerTest, GetTemplateIdListTest, TestSize.Level0)
{
    int32_t mainUserId = 100;
    int32_t inValidUserId = -1;
    std::vector<uint64_t> templateIds;
    EXPECT_NO_THROW(RiskEventManager::GetInstance().GetTemplateIdList(mainUserId, AuthType::FACE,
        templateIds));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().GetTemplateIdList(inValidUserId, AuthType::FACE,
        templateIds));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().GetTemplateIdList(mainUserId, AuthType::PIN,
        templateIds));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().GetTemplateIdList(inValidUserId, AuthType::PIN,
        templateIds));
}

HWTEST_F(RiskEventManagerTest, GetTemplateIdListTestFail, TestSize.Level0)
{
    int32_t mainUserId = 100;
    AuthType authType = PIN;
    std::vector<uint64_t> templateIds;
    auto mock = MockUserAuthEngine::Holder::GetInstance().Get();

    {
        EXPECT_CALL(*mock, GetCredential(_, _, _)).WillRepeatedly(Return(NOT_ENROLLED));
        EXPECT_NO_THROW(RiskEventManager::GetInstance().GetTemplateIdList(mainUserId, authType, templateIds));
    }

    {
        EXPECT_CALL(*mock, GetCredential(_, _, _)).WillRepeatedly(Return(1));
        EXPECT_NO_THROW(RiskEventManager::GetInstance().GetTemplateIdList(mainUserId, authType, templateIds));
    }
}

HWTEST_F(RiskEventManagerTest, SetAttributesTestFail, TestSize.Level0)
{
    int32_t mainUserId = 100;
    Attributes attributes;
    auto mock = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_CALL(*mock, GetCredential(_, _, _)).WillRepeatedly(Return(1));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetAttributes(mainUserId, AuthType::FACE,
        RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH, attributes));
}

HWTEST_F(RiskEventManagerTest, GetStrongAuthExtraInfoTest, TestSize.Level0)
{
    std::vector<uint8_t> extraInfo;
    int32_t mainUserId = 100;
    int32_t inValidUserId = -1;
    EXPECT_NO_THROW(RiskEventManager::GetInstance().GetStrongAuthExtraInfo(mainUserId,
        AuthType::FACE, extraInfo));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().GetStrongAuthExtraInfo(inValidUserId,
        AuthType::FACE, extraInfo));
}

HWTEST_F(RiskEventManagerTest, HandleStrongAuthEventTest, TestSize.Level0)
{
    int32_t mainUserId = 100;
    int32_t inValidUserId = -1;
    EXPECT_NO_THROW(RiskEventManager::GetInstance().HandleStrongAuthEvent(mainUserId));
    EXPECT_NO_THROW(RiskEventManager::GetInstance().HandleStrongAuthEvent(inValidUserId));
}

HWTEST_F(RiskEventManagerTest, SyncRiskEventsTest, TestSize.Level0)
{
    auto &instance = RiskEventManager::GetInstance();
    EXPECT_NO_THROW(instance.SyncRiskEvents());
    EXPECT_NO_THROW(instance.OnScreenLock());
}
namespace {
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

std::shared_ptr<CredentialInfoInterface> MakeCredentialInfo(uint64_t templateId)
{
    auto info = Common::MakeShared<MockCredentialInfo>();
    if (info != nullptr) {
        ON_CALL(*info, GetTemplateId()).WillByDefault(Return(templateId));
    }
    return info;
}

void FillDatabaseWithCredentials(MockUserIdmDatabase &db, uint64_t templateId)
{
    constexpr size_t CREDENTIAL_INFOS_OUT_PARAM_INDEX = 2;
    std::vector<std::shared_ptr<CredentialInfoInterface>> credentialInfos = {
        nullptr,
        MakeCredentialInfo(templateId),
    };
    ON_CALL(db, GetCredentialInfo(_, _, _)).WillByDefault(
        DoAll(SetArgReferee<CREDENTIAL_INFOS_OUT_PARAM_INDEX>(credentialInfos), Return(ResultCode::SUCCESS)));
}
} // namespace

class RiskEventManagerScenariosTest : public RiskEventManagerTest {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
        RiskEventManagerTest::SetUp();
    }

    void TearDown() override
    {
        ResourceNodePool::Instance().DeleteAll();
        RiskEventManagerTest::TearDown();
    }

    MockUserIdmDatabase mockDatabase_;
};

HWTEST_F(RiskEventManagerScenariosTest, GetTemplateIdListSkipsNullAndCollectsIds, TestSize.Level0)
{
    UserIdmDatabaseInstanceGuard guard(mockDatabase_);
    constexpr uint64_t TEST_TEMPLATE_ID = 42;
    FillDatabaseWithCredentials(mockDatabase_, TEST_TEMPLATE_ID);
    std::vector<uint64_t> templateIds;
    EXPECT_EQ(RiskEventManager::GetInstance().GetTemplateIdList(MAIN_USER_ID, AuthType::FACE, templateIds),
        ResultCode::SUCCESS);
    ASSERT_EQ(templateIds.size(), 1U);
    EXPECT_EQ(templateIds[0], TEST_TEMPLATE_ID);
}

HWTEST_F(RiskEventManagerScenariosTest, GetStrongAuthExtraInfoSerializesTemplateIdList, TestSize.Level0)
{
    UserIdmDatabaseInstanceGuard guard(mockDatabase_);
    constexpr uint64_t TEST_TEMPLATE_ID = 7;
    FillDatabaseWithCredentials(mockDatabase_, TEST_TEMPLATE_ID);
    std::vector<uint8_t> extraInfo;
    EXPECT_EQ(RiskEventManager::GetInstance().GetStrongAuthExtraInfo(MAIN_USER_ID, AuthType::FACE, extraInfo),
        ResultCode::SUCCESS);
    EXPECT_FALSE(extraInfo.empty());
}

HWTEST_F(RiskEventManagerScenariosTest, SetRiskEventPropertyForAuthTypeWithoutNodesReturnsEarly, TestSize.Level0)
{
    UserIdmDatabaseInstanceGuard guard(mockDatabase_);
    constexpr uint64_t TEST_TEMPLATE_ID = 7;
    FillDatabaseWithCredentials(mockDatabase_, TEST_TEMPLATE_ID);
    ResourceNodePool::Instance().DeleteAll();
    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetRiskEventPropertyForAuthType(MAIN_USER_ID, AuthType::FACE,
        RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH));
}

HWTEST_F(RiskEventManagerScenariosTest, SetRiskEventPropertyForAuthTypeSetsPropertyOnNode, TestSize.Level0)
{
    UserIdmDatabaseInstanceGuard guard(mockDatabase_);
    constexpr uint64_t TEST_TEMPLATE_ID = 7;
    FillDatabaseWithCredentials(mockDatabase_, TEST_TEMPLATE_ID);
    auto node = MockResourceNode::CreateWithExecuteIndex(1, AuthType::FACE, ExecutorRole::ALL_IN_ONE);
    ASSERT_NE(node, nullptr);
    auto *mockNode = static_cast<MockResourceNode *>(node.get());
    int32_t setPropertyCount = 0;
    ON_CALL(*mockNode, SetProperty(_, _)).WillByDefault([&setPropertyCount](
        const Attributes &properties, Attributes &values) {
        uint32_t mode = 0;
        EXPECT_TRUE(properties.GetUint32Value(Attributes::ATTR_PROPERTY_MODE, mode));
        EXPECT_EQ(mode, static_cast<uint32_t>(PropertyMode::PROPERTY_MODE_RISK_EVENT));
        setPropertyCount++;
        return SUCCESS;
    });
    ASSERT_TRUE(ResourceNodePool::Instance().Insert(node));

    EXPECT_NO_THROW(RiskEventManager::GetInstance().SetRiskEventPropertyForAuthType(MAIN_USER_ID, AuthType::FACE,
        RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH));
    EXPECT_EQ(setPropertyCount, 1);
}

HWTEST_F(RiskEventManagerScenariosTest, HandleStrongAuthEventWithoutScreenLockReturnsEarly, TestSize.Level0)
{
    EXPECT_NO_THROW(RiskEventManager::GetInstance().HandleStrongAuthEvent(MAIN_USER_ID));
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
