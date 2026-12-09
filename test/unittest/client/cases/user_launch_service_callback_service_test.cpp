/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "callback_manager.h"
#include "iam_common_defines.h"
#include "fake_launch_service_callback.h"
#include "fake_launch_service_list_callback.h"
#include "iam_ptr.h"
#include "user_launch_service_callback_service.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;

namespace {
constexpr int32_t FIRST_UID = 100;
constexpr int32_t SECOND_UID = 200;
constexpr int32_t PRIVILEGED_TYPE = static_cast<int32_t>(LaunchServiceType::PRIVILEGED_DAEMON);
constexpr int32_t NORMAL_TYPE = static_cast<int32_t>(LaunchServiceType::NORMAL_AGENT);
constexpr int32_t ACTIVE_STATE = static_cast<int32_t>(LaunchServiceState::ACTIVATE);
constexpr int32_t INACTIVE_STATE = static_cast<int32_t>(LaunchServiceState::DEACTIVATE);

std::vector<IpcLaunchServiceFlatInfo> MakeIpcServiceList()
{
    constexpr auto firstLaunchServiceSize = 3;
    IpcLaunchServiceFlatInfo first = {};
    first.uid = FIRST_UID;
    first.serviceKey = {"firstService", "firstModule"};
    first.bundleInfo = {"com.example.first", 1, "firstIdentifier"};
    first.serviceInfo = {PRIVILEGED_TYPE, "firstAdditional"};
    first.activeState = ACTIVE_STATE;
    first.isForbidden = true;
    first.launchServiceSize = firstLaunchServiceSize;
    IpcLaunchServiceFlatInfo second = {};
    second.uid = SECOND_UID;
    second.serviceKey = {"secondService", "secondModule"};
    second.bundleInfo = {"com.example.second", 0, "secondIdentifier"};
    second.serviceInfo = {NORMAL_TYPE, ""};
    second.activeState = INACTIVE_STATE;
    second.isForbidden = false;
    second.launchServiceSize = 1;
    return {first, second};
}
} // namespace

HWTEST(LaunchServiceCallbackServiceTest, OnLaunchServiceResultWithoutCallbackFails, TestSize.Level0)
{
    auto service = Common::MakeShared<LaunchServiceCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnLaunchServiceResult(SUCCESS), GENERAL_ERROR);
}

HWTEST(LaunchServiceCallbackServiceTest, OnLaunchServiceResultIsForwarded, TestSize.Level0)
{
    auto callback = std::make_shared<FakeLaunchServiceCallback>();
    auto service = Common::MakeShared<LaunchServiceCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnLaunchServiceResult(GENERAL_ERROR), SUCCESS);
    EXPECT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastResult, GENERAL_ERROR);
}

HWTEST(LaunchServiceCallbackServiceTest, CallbackEnterAndExitSucceed, TestSize.Level0)
{
    auto service = Common::MakeShared<LaunchServiceCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->CallbackEnter(1), SUCCESS);
    EXPECT_EQ(service->CallbackExit(1, SUCCESS), SUCCESS);
}

HWTEST(LaunchServiceCallbackServiceTest, ServiceDeathReportsGeneralError, TestSize.Level0)
{
    auto callback = std::make_shared<FakeLaunchServiceCallback>();
    auto service = Common::MakeShared<LaunchServiceCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastResult, GENERAL_ERROR);
}

HWTEST(LaunchServiceCallbackServiceTest, ServiceDeathWithoutCallbackIsIgnored, TestSize.Level0)
{
    auto service = Common::MakeShared<LaunchServiceCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);

    // The death dispatch must still run and clear registered actions while a
    // null-callback service is among them.
    int32_t probeCount = 0;
    CallbackManager::CallbackAction probe = [&probeCount]() {
        ++probeCount;
    };
    CallbackManager::GetInstance().AddCallback(reinterpret_cast<uintptr_t>(&probeCount), probe);
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(probeCount, 1);
    EXPECT_EQ(service->OnLaunchServiceResult(1), GENERAL_ERROR);
}

HWTEST(LaunchServiceCallbackServiceTest, DestructorRemovesDeathCallback, TestSize.Level0)
{
    auto callback = std::make_shared<FakeLaunchServiceCallback>();
    {
        auto service = Common::MakeShared<LaunchServiceCallbackService>(callback);
        ASSERT_NE(service, nullptr);
    }
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(callback->callCount, 0);
}

HWTEST(LaunchServiceListCallbackServiceTest, OnLaunchServiceListResultWithoutCallbackFails, TestSize.Level0)
{
    auto service = Common::MakeShared<LaunchServiceListCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnLaunchServiceListResult(SUCCESS, MakeIpcServiceList()), GENERAL_ERROR);
}

HWTEST(LaunchServiceListCallbackServiceTest, EmptyListIsForwarded, TestSize.Level0)
{
    auto callback = std::make_shared<FakeLaunchServiceListCallback>();
    auto service = Common::MakeShared<LaunchServiceListCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnLaunchServiceListResult(SUCCESS, {}), SUCCESS);
    EXPECT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastResult, SUCCESS);
    EXPECT_TRUE(callback->lastList.empty());
}

HWTEST(LaunchServiceListCallbackServiceTest, ListIsConvertedFieldByField, TestSize.Level0)
{
    auto callback = std::make_shared<FakeLaunchServiceListCallback>();
    auto service = Common::MakeShared<LaunchServiceListCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnLaunchServiceListResult(GENERAL_ERROR, MakeIpcServiceList()), SUCCESS);
    ASSERT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastResult, GENERAL_ERROR);
    ASSERT_EQ(callback->lastList.size(), 2u);
    const LaunchServiceFlatInfo &first = callback->lastList[0];
    EXPECT_EQ(first.uid, FIRST_UID);
    EXPECT_EQ(first.serviceKey.serviceName, std::string("firstService"));
    EXPECT_EQ(first.serviceKey.moduleName, std::string("firstModule"));
    EXPECT_EQ(first.bundleInfo.ownerBundleName, std::string("com.example.first"));
    EXPECT_EQ(first.bundleInfo.appIndex, 1);
    EXPECT_EQ(first.bundleInfo.appIdentifier, std::string("firstIdentifier"));
    EXPECT_TRUE(first.serviceInfo.serviceType == LaunchServiceType::PRIVILEGED_DAEMON);
    EXPECT_EQ(first.serviceInfo.additionalInfo, std::string("firstAdditional"));
    EXPECT_TRUE(first.activeState == LaunchServiceState::ACTIVATE);
    EXPECT_TRUE(first.isForbidden);
    EXPECT_EQ(first.launchServiceSize, 3u);
}

HWTEST(LaunchServiceListCallbackServiceTest, SecondItemIsConvertedFieldByField, TestSize.Level0)
{
    auto callback = std::make_shared<FakeLaunchServiceListCallback>();
    auto service = Common::MakeShared<LaunchServiceListCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnLaunchServiceListResult(SUCCESS, MakeIpcServiceList()), SUCCESS);
    ASSERT_EQ(callback->lastList.size(), 2u);
    const LaunchServiceFlatInfo &second = callback->lastList[1];
    EXPECT_EQ(second.uid, SECOND_UID);
    EXPECT_EQ(second.serviceKey.serviceName, std::string("secondService"));
    EXPECT_EQ(second.serviceKey.moduleName, std::string("secondModule"));
    EXPECT_EQ(second.bundleInfo.ownerBundleName, std::string("com.example.second"));
    EXPECT_EQ(second.bundleInfo.appIndex, 0);
    EXPECT_EQ(second.bundleInfo.appIdentifier, std::string("secondIdentifier"));
    EXPECT_TRUE(second.serviceInfo.serviceType == LaunchServiceType::NORMAL_AGENT);
    EXPECT_TRUE(second.serviceInfo.additionalInfo.empty());
    EXPECT_TRUE(second.activeState == LaunchServiceState::DEACTIVATE);
    EXPECT_FALSE(second.isForbidden);
    EXPECT_EQ(second.launchServiceSize, 1u);
}

HWTEST(LaunchServiceListCallbackServiceTest, CallbackEnterAndExitSucceed, TestSize.Level0)
{
    auto service = Common::MakeShared<LaunchServiceListCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->CallbackEnter(1), SUCCESS);
    EXPECT_EQ(service->CallbackExit(1, SUCCESS), SUCCESS);
}

HWTEST(LaunchServiceListCallbackServiceTest, ServiceDeathReportsGeneralErrorWithEmptyList, TestSize.Level0)
{
    auto callback = std::make_shared<FakeLaunchServiceListCallback>();
    auto service = Common::MakeShared<LaunchServiceListCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastResult, GENERAL_ERROR);
    EXPECT_TRUE(callback->lastList.empty());
}

HWTEST(LaunchServiceListCallbackServiceTest, ServiceDeathWithoutCallbackIsIgnored, TestSize.Level0)
{
    auto service = Common::MakeShared<LaunchServiceListCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);

    // The death dispatch must still run and clear registered actions while a
    // null-callback service is among them.
    int32_t probeCount = 0;
    CallbackManager::CallbackAction probe = [&probeCount]() {
        ++probeCount;
    };
    CallbackManager::GetInstance().AddCallback(reinterpret_cast<uintptr_t>(&probeCount), probe);
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(probeCount, 1);
    EXPECT_EQ(service->OnLaunchServiceListResult(1, {}), GENERAL_ERROR);
}

HWTEST(LaunchServiceListCallbackServiceTest, DestructorRemovesDeathCallback, TestSize.Level0)
{
    auto callback = std::make_shared<FakeLaunchServiceListCallback>();
    {
        auto service = Common::MakeShared<LaunchServiceListCallbackService>(callback);
        ASSERT_NE(service, nullptr);
    }
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(callback->callCount, 0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
