/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "driver.h"
#include "iam_executor_idriver_manager.h"
#include "iam_ptr.h"
#include "mock_iauth_driver_hdi.h"
#include "mock_iauth_executor_hdi.h"
#include <cstdint>
#include <memory>
#include <vector>
#include "gmock/gmock.h"
#include "iam_executor_iauth_driver_hdi.h"
#include "iam_scope_guard.h"
#include "system_param_manager.h"
#include "mock_record_iauth_executor_hdi.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::UserIam;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class DriverTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void DriverTest::SetUpTestCase()
{
}

void DriverTest::TearDownTestCase()
{
}

void DriverTest::SetUp()
{
    // Init reads the bootevent parameter; pin it to the closed state so every
    // case starts with the framework down regardless of the device. The one
    // ready-start case overrides it locally and restores afterwards.
    SystemParamManager::GetInstance().SetParam(FWK_READY_KEY, FALSE_STR);
}

void DriverTest::TearDown()
{
}

HWTEST_F(DriverTest, Driver_OnHdiConnect_001, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, GetExecutorList(_))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<IAuthExecutorHdi>> &executorList) {
            auto executorHdi = MakeShared<MockIAuthExecutorHdi>();
            ASSERT_NE(executorHdi, nullptr);
            EXPECT_CALL(*executorHdi, GetExecutorInfo(_))
                .Times(AtLeast(1))
                .WillRepeatedly([](ExecutorInfo &info) {
                    info.authType = static_cast<AuthType>(1);
                    info.executorRole = static_cast<ExecutorRole>(2);
                    info.executorSensorHint = 10;
                    info.executorMatcher = 2;
                    info.esl = static_cast<ExecutorSecureLevel>(4);
                    info.publicKey = {5, 6, 7};
                    return ResultCode::SUCCESS;
                });
            executorList.push_back(executorHdi);
        });
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiConnect();
}

HWTEST_F(DriverTest, Driver_OnHdiConnect_002, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    config.driver = nullptr;
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiConnect();
}

HWTEST_F(DriverTest, Driver_OnHdiConnect_003, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, GetExecutorList(_))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<IAuthExecutorHdi>> &executorList) {
            executorList.clear();
        });
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiConnect();
}

HWTEST_F(DriverTest, Driver_OnHdiConnect_004, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, GetExecutorList(_))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<IAuthExecutorHdi>> &executorList) {
            executorList.push_back(nullptr);
        });
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiConnect();
}

HWTEST_F(DriverTest, Driver_OnHdiConnect_CallTwice, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, GetExecutorList(_))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<IAuthExecutorHdi>> &executorList) {
            auto executorHdi = MakeShared<MockIAuthExecutorHdi>();
            ASSERT_NE(executorHdi, nullptr);
            EXPECT_CALL(*executorHdi, GetExecutorInfo(_))
                .Times(AtLeast(1))
                .WillRepeatedly([](ExecutorInfo &info) {
                    info.authType = static_cast<AuthType>(1);
                    info.executorRole = static_cast<ExecutorRole>(2);
                    info.executorSensorHint = 10;
                    info.executorMatcher = 2;
                    info.esl = static_cast<ExecutorSecureLevel>(4);
                    info.publicKey = {5, 6, 7};
                    return ResultCode::SUCCESS;
                });
            executorList.push_back(executorHdi);
        });
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiConnect();
    driver->OnHdiConnect();
}

HWTEST_F(DriverTest, Driver_OnHdiDisconnect_001, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, GetExecutorList(_))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<IAuthExecutorHdi>> &executorList) {
            auto executorHdi = MakeShared<MockIAuthExecutorHdi>();
            ASSERT_NE(executorHdi, nullptr);
            EXPECT_CALL(*executorHdi, GetExecutorInfo(_))
                .Times(AtLeast(1))
                .WillRepeatedly([](ExecutorInfo &info) {
                    info.authType = static_cast<AuthType>(1);
                    info.executorRole = static_cast<ExecutorRole>(2);
                    info.executorSensorHint = 10;
                    info.executorMatcher = 2;
                    info.esl = static_cast<ExecutorSecureLevel>(4);
                    info.publicKey = {5, 6, 7};
                    return ResultCode::SUCCESS;
                });
            executorList.push_back(executorHdi);
        });
    EXPECT_CALL(*driverHdi, OnHdiDisconnect()).Times(Exactly(1));
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiConnect();
    driver->OnHdiDisconnect();
}

HWTEST_F(DriverTest, Driver_OnHdiDisconnect_002, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    config.driver = nullptr;
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiDisconnect();
}

HWTEST_F(DriverTest, Driver_OnFrameworkReady_001, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, GetExecutorList(_))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<IAuthExecutorHdi>> &executorList) {
            auto executorHdi = MakeShared<MockIAuthExecutorHdi>();
            ASSERT_NE(executorHdi, nullptr);
            EXPECT_CALL(*executorHdi, GetExecutorInfo(_))
                .Times(AtLeast(1))
                .WillRepeatedly([](ExecutorInfo &info) {
                    info.authType = static_cast<AuthType>(1);
                    info.executorRole = static_cast<ExecutorRole>(2);
                    info.executorSensorHint = 10;
                    info.executorMatcher = 2;
                    info.esl = static_cast<ExecutorSecureLevel>(4);
                    info.publicKey = {5, 6, 7};
                    return ResultCode::SUCCESS;
                });
            executorList.push_back(executorHdi);
        });
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiConnect();
    driver->OnFrameworkReady();
}

HWTEST_F(DriverTest, Driver_OnFrameworkReady_NotConnected, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    config.driver = MakeShared<MockIAuthDriverHdi>();
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnFrameworkReady();
}

HWTEST_F(DriverTest, Driver_OnFrameworkReady_CallTwice, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, GetExecutorList(_))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<IAuthExecutorHdi>> &executorList) {
            auto executorHdi = MakeShared<MockIAuthExecutorHdi>();
            ASSERT_NE(executorHdi, nullptr);
            EXPECT_CALL(*executorHdi, GetExecutorInfo(_))
                .Times(AtLeast(1))
                .WillRepeatedly([](ExecutorInfo &info) {
                    info.authType = static_cast<AuthType>(1);
                    info.executorRole = static_cast<ExecutorRole>(2);
                    info.executorSensorHint = 10;
                    info.executorMatcher = 2;
                    info.esl = static_cast<ExecutorSecureLevel>(4);
                    info.publicKey = {5, 6, 7};
                    return ResultCode::SUCCESS;
                });
            executorList.push_back(executorHdi);
        });
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiConnect();
    driver->OnFrameworkReady();
    driver->OnFrameworkReady();
}

HWTEST_F(DriverTest, Driver_OnFrameworkDown_001, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, OnFrameworkDown()).Times(Exactly(1));
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnFrameworkReady();
    driver->OnFrameworkDown();
}

HWTEST_F(DriverTest, Driver_OnFrameworkDown_002, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    config.driver = nullptr;
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnFrameworkDown();
}

HWTEST_F(DriverTest, Driver_OnFrameworkDown_003, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, OnFrameworkDown()).Times(Exactly(0));
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnFrameworkDown();
}

HWTEST_F(DriverTest, Driver_OnFrameworkDown_004, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, OnFrameworkDown()).Times(Exactly(1));
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnFrameworkReady();
    driver->OnFrameworkDown();
    driver->OnFrameworkDown();
}

HWTEST_F(DriverTest, Driver_OnHdiConnect_MultipleExecutors, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 1;
    auto driverHdi = MakeShared<MockIAuthDriverHdi>();
    ASSERT_NE(driverHdi, nullptr);
    config.driver = driverHdi;
    EXPECT_CALL(*driverHdi, GetExecutorList(_))
        .Times(Exactly(1))
        .WillOnce([](std::vector<std::shared_ptr<IAuthExecutorHdi>> &executorList) {
            for (int i = 0; i < 3; i++) {
                auto executorHdi = MakeShared<MockIAuthExecutorHdi>();
                ASSERT_NE(executorHdi, nullptr);
                EXPECT_CALL(*executorHdi, GetExecutorInfo(_))
                    .Times(AtLeast(1))
                    .WillRepeatedly([i](ExecutorInfo &info) {
                        info.authType = static_cast<AuthType>(i + 1);
                        info.executorRole = static_cast<ExecutorRole>(2);
                        info.executorSensorHint = 10 + i;
                        info.executorMatcher = 2;
                        info.esl = static_cast<ExecutorSecureLevel>(4);
                        info.publicKey = {5, 6, 7};
                        return ResultCode::SUCCESS;
                    });
                executorList.push_back(executorHdi);
            }
        });
    EXPECT_CALL(*driverHdi, OnHdiDisconnect()).Times(Exactly(1));
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
    driver->OnHdiConnect();
    driver->OnHdiDisconnect();
}

HWTEST_F(DriverTest, Driver_Constructor, TestSize.Level0)
{
    std::string serviceName = "test_service";
    HdiConfig config = {};
    config.id = 100;
    auto driver = MakeShared<Driver>(serviceName, config.id, config.driver);
    ASSERT_NE(driver, nullptr);
}
// Covers frameworks/native/executors/src/driver.cpp: the stored connect /
// disconnect / framework-ready / framework-down callbacks (both with a live
// driver and after the driver is gone), the guard branches of OnHdiConnect /
// OnHdiDisconnect / OnFrameworkReady / OnFrameworkDown, and the retry-timer
// bookkeeping around EnsureRegisterExecutors.

namespace {
constexpr const char *TEST_SERVICE_NAME = "fake_user_auth_hdi";

struct DriverRig {
    std::shared_ptr<MockRecordIAuthExecutorHdi> executorHdi;
    std::shared_ptr<MockIAuthDriverHdi> driverHdi;
    std::shared_ptr<Driver> driver;
};

DriverRig MakeRig(bool withExecutor, bool withNullDriver = false, bool doInit = true)
{
    DriverRig rig;
    rig.executorHdi = MakeShared<MockRecordIAuthExecutorHdi>();
    ExecutorInfo info = {};
    info.authType = FACE;
    info.executorRole = ALL_IN_ONE;
    rig.executorHdi->SetExecutorInfo(info);
    rig.driverHdi = MakeShared<MockIAuthDriverHdi>();
    std::vector<std::shared_ptr<IAuthExecutorHdi>> executorList;
    if (withExecutor) {
        executorList.push_back(rig.executorHdi);
    }
    ON_CALL(*rig.driverHdi, GetExecutorList(_)).WillByDefault(SetArgReferee<0>(executorList));
    HdiConfig config;
    config.id = 1;
    config.driver = withNullDriver ? nullptr : rig.driverHdi;
    rig.driver = MakeShared<Driver>(TEST_SERVICE_NAME, config.id, config.driver);
    if (doInit) {
        rig.driver->Init();
    }
    return rig;
}
} // namespace

HWTEST_F(DriverTest, OnHdiConnect_RegistersExecutorsOnceFwkReady, TestSize.Level0)
{
    auto rig = MakeRig(true);
    auto driver = rig.driver;
    EXPECT_FALSE(driver->hdiConnected_);
    driver->OnHdiConnect();
    EXPECT_TRUE(driver->hdiConnected_);
    ASSERT_NE(driver->frameworkReadyListener_, nullptr);
    // fwk not ready: the retry timer is armed
    EXPECT_TRUE(driver->frameworkReadyListener_->checkFwkReadyTimerId_.has_value());

    // the framework-ready callback stored on the listener drives the driver
    driver->frameworkReadyListener_->onFrameworkReadyFunc_();
    EXPECT_TRUE(driver->isFwkReady_);
    EXPECT_FALSE(driver->frameworkReadyListener_->checkFwkReadyTimerId_.has_value());

    // a reconnect with fwk ready goes straight to RegisterExecutors
    EXPECT_CALL(*rig.driverHdi, OnHdiDisconnect()).Times(1);
    driver->OnHdiDisconnect();
    EXPECT_FALSE(driver->hdiConnected_);
    driver->OnHdiConnect();
    EXPECT_TRUE(driver->hdiConnected_);
    // two executor constructions plus one Register per executor
    EXPECT_EQ(rig.executorHdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_GET_EXECUTOR_INFO), 4U);
}

HWTEST_F(DriverTest, StoredCallbacks_WithDeadDriver_AreIgnored, TestSize.Level0)
{
    auto rig = MakeRig(true);
    auto deviceListener = rig.driver->deviceManagerListener_;
    auto fwkListener = rig.driver->frameworkReadyListener_;
    ASSERT_NE(deviceListener, nullptr);
    ASSERT_NE(fwkListener, nullptr);
    rig.driver.reset();

    // the callbacks hold only a weak reference to the driver
    EXPECT_NO_THROW(deviceListener->onHdiConnectFunc_());
    EXPECT_NO_THROW(deviceListener->onHdiDisconnectFunc_());
    EXPECT_NO_THROW(fwkListener->onFrameworkReadyFunc_());
    EXPECT_NO_THROW(fwkListener->onFrameworkDownFunc_());
    SUCCEED();
}

HWTEST_F(DriverTest, StoredCallbacks_WithLiveDriver_ForwardToDriver, TestSize.Level0)
{
    auto rig = MakeRig(true);
    auto driver = rig.driver;
    driver->OnHdiConnect();
    EXPECT_TRUE(driver->hdiConnected_);

    auto deviceListener = driver->deviceManagerListener_;
    auto fwkListener = driver->frameworkReadyListener_;
    ASSERT_NE(deviceListener, nullptr);
    ASSERT_NE(fwkListener, nullptr);

    // already connected: the connect callback skips
    deviceListener->onHdiConnectFunc_();
    EXPECT_TRUE(driver->hdiConnected_);

    EXPECT_CALL(*rig.driverHdi, OnHdiDisconnect()).Times(1);
    deviceListener->onHdiDisconnectFunc_();
    EXPECT_FALSE(driver->hdiConnected_);

    fwkListener->onFrameworkReadyFunc_();
    EXPECT_TRUE(driver->isFwkReady_);
    EXPECT_CALL(*rig.driverHdi, OnFrameworkDown()).Times(1);
    fwkListener->onFrameworkDownFunc_();
    EXPECT_FALSE(driver->isFwkReady_);
}

HWTEST_F(DriverTest, OnFrameworkDown_BeforeReady_IsSkipped, TestSize.Level0)
{
    auto rig = MakeRig(false);
    EXPECT_CALL(*rig.driverHdi, OnFrameworkDown()).Times(0);
    rig.driver->OnFrameworkDown();
    EXPECT_FALSE(rig.driver->isFwkReady_);
}

HWTEST_F(DriverTest, OnFrameworkReady_WithoutInit_DoesNotArmTimer, TestSize.Level0)
{
    auto rig = MakeRig(true, false, false);
    ASSERT_EQ(rig.driver->frameworkReadyListener_, nullptr);
    rig.driver->OnFrameworkReady();
    EXPECT_TRUE(rig.driver->isFwkReady_);
}

HWTEST_F(DriverTest, OnHdiConnect_WithoutDriverConfig_ReturnsEarly, TestSize.Level0)
{
    auto rig = MakeRig(true, true, false);
    rig.driver->OnHdiConnect();
    EXPECT_FALSE(rig.driver->hdiConnected_);
    EXPECT_EQ(rig.executorHdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_GET_EXECUTOR_INFO), 0U);
}

HWTEST_F(DriverTest, OnHdiConnect_EmptyExecutorList_DoesNotConnect, TestSize.Level0)
{
    auto rig = MakeRig(false, false, false);
    rig.driver->OnHdiConnect();
    EXPECT_FALSE(rig.driver->hdiConnected_);
}

HWTEST_F(DriverTest, OnHdiConnect_WithoutInit_SkipsFwkTimer, TestSize.Level0)
{
    auto rig = MakeRig(true, false, false);
    rig.driver->OnHdiConnect();
    EXPECT_TRUE(rig.driver->hdiConnected_);
    EXPECT_EQ(rig.driver->frameworkReadyListener_, nullptr);
}

HWTEST_F(DriverTest, OnHdiDisconnect_WithoutDriverConfig_ClearsState, TestSize.Level0)
{
    auto rig = MakeRig(true, true, false);
    rig.driver->OnHdiDisconnect();
    EXPECT_FALSE(rig.driver->hdiConnected_);
}

// With the bootevent parameter already reporting fwk ready, Init must call
// OnFrameworkReady straight away (and the parameter is restored afterwards).
HWTEST_F(DriverTest, Init_WithFwkReadyParam_RegistersExecutorsImmediately, TestSize.Level0)
{
    SystemParamManager::GetInstance().SetParam(FWK_READY_KEY, TRUE_STR);
    IamScopeGuard restoreParam([]() {
        SystemParamManager::GetInstance().SetParam(FWK_READY_KEY, FALSE_STR);
    });
    auto rig = MakeRig(true);
    EXPECT_TRUE(rig.driver->isFwkReady_);
    EXPECT_EQ(rig.executorHdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_GET_EXECUTOR_INFO), 0U);
    // the first connect now skips the retry timer and registers directly
    rig.driver->OnHdiConnect();
    EXPECT_EQ(rig.executorHdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_GET_EXECUTOR_INFO), 2U);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
