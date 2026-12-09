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

#include "iam_ptr.h"

#include "driver_manager.h"
#include "iam_executor_idriver_manager.h"
#include "mock_iauth_driver_hdi.h"
#include "mock_iauth_executor_hdi.h"
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>
#include "gmock/gmock.h"
#include "iam_executor_iauth_driver_hdi.h"
#include "system_param_manager.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace OHOS::UserIam::UserAuth;
class DriverManagerTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void DriverManagerTest::SetUpTestCase()
{
}

void DriverManagerTest::TearDownTestCase()
{
}

void DriverManagerTest::SetUp()
{
    // Start inits every driver, and Driver::Init reads the bootevent
    // parameter; pin it to the closed state so every case starts with the
    // framework down regardless of the host.
    SystemParamManager::GetInstance().SetParam(FWK_READY_KEY, FALSE_STR);
}

void DriverManagerTest::TearDown()
{
}

HWTEST_F(DriverManagerTest, DriverManagerTest_001, TestSize.Level0)
{
    std::string serviceName = "mockDriver";
    HdiConfig config = {};
    config.id = 10;
    config.driver = nullptr;
    std::map<std::string, HdiConfig> hdiName2Config;
    EXPECT_EQ(DriverManager::GetInstance().Start(hdiName2Config, true), USERAUTH_SUCCESS);
    hdiName2Config.emplace(serviceName, config);
    EXPECT_EQ(DriverManager::GetInstance().Start(hdiName2Config, true), USERAUTH_ERROR);
    config.driver = Common::MakeShared<MockIAuthDriverHdi>();
    EXPECT_EQ(DriverManager::GetInstance().Start(hdiName2Config, true), USERAUTH_ERROR);
}

HWTEST_F(DriverManagerTest, DriverManagerTest_002, TestSize.Level0)
{
    std::string serviceName = "mockDriver";
    HdiConfig config = {};
    config.id = 10;
    config.driver = nullptr;
    std::map<std::string, HdiConfig> hdiName2Config;
    EXPECT_EQ(IDriverManager::Start(hdiName2Config), USERAUTH_SUCCESS);
    hdiName2Config.emplace(serviceName, config);
    EXPECT_EQ(IDriverManager::Start(hdiName2Config), USERAUTH_ERROR);
    config.driver = Common::MakeShared<MockIAuthDriverHdi>();
    EXPECT_EQ(IDriverManager::Start(hdiName2Config), USERAUTH_ERROR);
}

HWTEST_F(DriverManagerTest, DriverManagerTest_004, TestSize.Level0)
{
    std::string serviceName = "mockDriver";
    HdiConfig config = {};
    config.id = 10;
    config.driver = Common::MakeShared<MockIAuthDriverHdi>();
    std::map<std::string, HdiConfig> hdiName2Config;
    hdiName2Config.emplace(serviceName, config);
    EXPECT_EQ(DriverManager::GetInstance().Start(hdiName2Config, true), USERAUTH_SUCCESS);
}

HWTEST_F(DriverManagerTest, DriverManagerTest_005, TestSize.Level0)
{
    std::string serviceName = "mockDriverwer";
    std::string serviceName1 = "mockDriverxxxxx";

    HdiConfig config = {};
    config.id = 1690;
    config.driver = Common::MakeShared<MockIAuthDriverHdi>();
    std::map<std::string, HdiConfig> hdiName2Config;
    EXPECT_EQ(IDriverManager::Start(hdiName2Config), USERAUTH_SUCCESS);
    hdiName2Config.emplace(serviceName, config);
    IDriverManager::Start(hdiName2Config, true);
}

HWTEST_F(DriverManagerTest, DriverManagerTest_006, TestSize.Level0)
{
    std::string serviceName = "mockDriverwer1";
    std::string serviceName1 = "mockDriverxxxxx1";

    HdiConfig config = {};
    config.id = 16900;
    config.driver = Common::MakeShared<MockIAuthDriverHdi>();
    std::map<std::string, HdiConfig> hdiName2Config;
    EXPECT_EQ(IDriverManager::Start(hdiName2Config), USERAUTH_SUCCESS);
    hdiName2Config.emplace(serviceName, config);
    IDriverManager::Start(hdiName2Config, false);
}
// Covers frameworks/native/executors/src/driver_manager.cpp: the duplicate
// driver-name skip of Start and the duplicate-hdi-id rejection of
// HdiConfigIsValid.

namespace {
constexpr uint16_t TEST_HDI_ID = 9;

std::shared_ptr<MockIAuthDriverHdi> MakeDriverHdi()
{
    auto driverHdi = Common::MakeShared<MockIAuthDriverHdi>();
    ON_CALL(*driverHdi, GetExecutorList(_)).WillByDefault(SetArgReferee<0>(
        std::vector<std::shared_ptr<IAuthExecutorHdi>> {}));
    return driverHdi;
}

} // namespace

HWTEST_F(DriverManagerTest, Start_TwiceSkipsAlreadyAddedDriver, TestSize.Level0)
{
    DriverManager driverManager;
    auto driverHdi = Common::MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    ON_CALL(*driverHdi, GetExecutorList(_)).WillByDefault(SetArgReferee<0>(
        std::vector<std::shared_ptr<IAuthExecutorHdi>> {}));
    EXPECT_CALL(*driverHdi, GetExecutorList(_)).Times(1);
    HdiConfig config;
    config.id = TEST_HDI_ID;
    config.driver = driverHdi;
    std::map<std::string, HdiConfig> configs = { { "fake_user_auth_hdi", config } };
    EXPECT_EQ(driverManager.Start(configs, false), USERAUTH_SUCCESS);
    EXPECT_EQ(driverManager.Start(configs, false), USERAUTH_SUCCESS);
    EXPECT_EQ(driverManager.Start(configs, true), USERAUTH_SUCCESS);
}

HWTEST_F(DriverManagerTest, Start_DuplicateHdiIdFails, TestSize.Level0)
{
    DriverManager driverManager;
    std::map<std::string, HdiConfig> configs;
    HdiConfig first;
    first.id = TEST_HDI_ID;
    first.driver = MakeDriverHdi();
    HdiConfig second;
    second.id = TEST_HDI_ID;
    second.driver = MakeDriverHdi();
    configs.emplace("fake_user_auth_hdi_a", first);
    configs.emplace("fake_user_auth_hdi_b", second);
    EXPECT_EQ(driverManager.Start(configs, false), USERAUTH_ERROR);
}

HWTEST_F(DriverManagerTest, Start_NullDriverConfigFails, TestSize.Level0)
{
    DriverManager driverManager;
    HdiConfig config;
    config.id = TEST_HDI_ID;
    config.driver = nullptr;
    std::map<std::string, HdiConfig> configs;
    configs.emplace("fake_user_auth_hdi", config);
    EXPECT_EQ(driverManager.Start(configs, false), USERAUTH_ERROR);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
