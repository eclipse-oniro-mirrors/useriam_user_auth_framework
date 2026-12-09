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

// Covers frameworks/native/executors/src/listener/device_manager_listener.cpp:

#include "gtest/gtest.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "device_manager_listener.h"
#include "iam_ptr.h"
#include "iservmgr_hdi.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::UserIam;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr const char *TEST_SERVICE_NAME = "fake_user_auth_hdi";

using StatusListener = DeviceManagerListener::HdiServiceStatusListener;

struct Counters {
    uint32_t connect = 0;
    uint32_t disconnect = 0;
};

std::shared_ptr<DeviceManagerListener> MakeListener(Counters &counters)
{
    return MakeShared<DeviceManagerListener>(TEST_SERVICE_NAME,
        [&counters]() { counters.connect++; },
        [&counters]() { counters.disconnect++; });
}

ServiceStatus MakeStatus(const char *serviceName, HDI::ServiceManager::V1_0::ServiceStatusType status)
{
    ServiceStatus result;
    result.serviceName = serviceName;
    result.deviceClass = 0;
    result.status = status;
    result.info = "";
    return result;
}
} // namespace

class DeviceManagerListenerTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp() {}
    void TearDown() {}
};

HWTEST_F(DeviceManagerListenerTest, OnStart_ForwardsMatchingStatusChanges, TestSize.Level0)
{
    Counters counters;
    auto listener = MakeListener(counters);
    listener->OnStart();
    ASSERT_NE(listener->serviceStatusListener_, nullptr);

    // a different service name must be ignored
    listener->serviceStatusListener_->OnReceive(MakeStatus("another_service",
        HDI::ServiceManager::V1_0::SERVIE_STATUS_START));
    EXPECT_EQ(counters.connect, 0U);

    listener->serviceStatusListener_->OnReceive(MakeStatus(TEST_SERVICE_NAME,
        HDI::ServiceManager::V1_0::SERVIE_STATUS_START));
    EXPECT_EQ(counters.connect, 1U);

    listener->serviceStatusListener_->OnReceive(MakeStatus(TEST_SERVICE_NAME,
        HDI::ServiceManager::V1_0::SERVIE_STATUS_STOP));
    EXPECT_EQ(counters.disconnect, 1U);

    // any other status is ignored
    listener->serviceStatusListener_->OnReceive(MakeStatus(TEST_SERVICE_NAME,
        HDI::ServiceManager::V1_0::SERVIE_STATUS_CHANGE));
    EXPECT_EQ(counters.connect, 1U);
    EXPECT_EQ(counters.disconnect, 1U);
}

HWTEST_F(DeviceManagerListenerTest, OnStart_NullCallbacks_AreSkippedSafely, TestSize.Level0)
{
    auto listener = MakeShared<DeviceManagerListener>(TEST_SERVICE_NAME, nullptr, nullptr);
    listener->OnStart();
    ASSERT_NE(listener->serviceStatusListener_, nullptr);
    listener->serviceStatusListener_->OnReceive(MakeStatus(TEST_SERVICE_NAME,
        HDI::ServiceManager::V1_0::SERVIE_STATUS_START));
    listener->serviceStatusListener_->OnReceive(MakeStatus(TEST_SERVICE_NAME,
        HDI::ServiceManager::V1_0::SERVIE_STATUS_STOP));
    SUCCEED();
}

HWTEST_F(DeviceManagerListenerTest, OnRemove_CallsDisconnect_AndClearsListener, TestSize.Level0)
{
    Counters counters;
    auto listener = MakeListener(counters);
    listener->OnStart();
    ASSERT_NE(listener->serviceStatusListener_, nullptr);
    listener->OnRemove();
    EXPECT_EQ(counters.disconnect, 1U);
    EXPECT_EQ(listener->serviceStatusListener_, nullptr);
}

HWTEST_F(DeviceManagerListenerTest, OnRemove_WithoutDisconnectCallback_IsSafe, TestSize.Level0)
{
    auto listener = MakeShared<DeviceManagerListener>(TEST_SERVICE_NAME, nullptr, nullptr);
    EXPECT_NO_THROW(listener->OnRemove());
    EXPECT_EQ(listener->serviceStatusListener_, nullptr);
}

HWTEST_F(DeviceManagerListenerTest, StatusListener_EmptyCallback_IsIgnored, TestSize.Level0)
{
    StatusListener emptyListener(nullptr);
    EXPECT_NO_THROW(emptyListener.OnReceive(MakeStatus(TEST_SERVICE_NAME,
        HDI::ServiceManager::V1_0::SERVIE_STATUS_START)));
}

HWTEST_F(DeviceManagerListenerTest, Destructor_UnregistersListeners, TestSize.Level0)
{
    Counters counters;
    {
        auto listener = MakeListener(counters);
        listener->Subscribe();
        listener->OnStart();
        EXPECT_NO_THROW(listener.reset());
    }
    EXPECT_EQ(counters.connect, 0U);
}

HWTEST_F(DeviceManagerListenerTest, Subscribe_WithoutSamgrProxy_StoresNoListener, TestSize.Level0)
{
    // samgr is stubbed to return no proxy, so Subscribe ends up with no
    // SystemAbilityListener; it must still not crash.
    Counters counters;
    auto listener = MakeListener(counters);
    listener->Subscribe();
    EXPECT_EQ(listener->systemAbilityListener_, nullptr);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
