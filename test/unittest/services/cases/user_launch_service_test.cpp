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

#include "fake_thread_handler.h"
#include "user_auth_service_test.h"

#include "iam_scope_guard.h"

#include <condition_variable>
#include <mutex>

#include "iam_common_defines.h"
#include "user_launch_service_client_defines.h"

#include "mock_ipc_common.h"
#include "mock_launch_service_callback.h"
#include "user_auth_service.h"
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include "mock_user_auth_engine.h"
#include "thread_handler.h"
#include "user_auth_engine_types.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

/**
 * @tc.name: UserLaunchServiceRegisterLaunchService001
 * @tc.desc: Test RegisterLaunchService with nullptr callback.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceRegisterLaunchService001, TestSize.Level0)
{
    UserAuthService service;
    std::vector<IpcLaunchServiceRegisterInfo> serviceList = {};
    sptr<ILaunchServiceListCallback> callback = nullptr;
    int32_t ret = service.RegisterLaunchService(serviceList, callback);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

/**
 * @tc.name: UserLaunchServiceRegisterLaunchService002
 * @tc.desc: Test RegisterLaunchService without permission.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceRegisterLaunchService002, TestSize.Level0)
{
    UserAuthService service;
    std::vector<IpcLaunchServiceRegisterInfo> serviceList = {};
    int32_t ret = service.RegisterLaunchService(serviceList, nullptr);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

/**
 * @tc.name: UserLaunchServiceRegisterLaunchService003
 * @tc.desc: Test RegisterLaunchService with permission but empty list.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceRegisterLaunchService003, TestSize.Level0)
{
    UserAuthService service;
    std::vector<IpcLaunchServiceRegisterInfo> serviceList = {};
    sptr<MockLaunchServiceListCallback> testCallback(new (std::nothrow) MockLaunchServiceListCallback());
    EXPECT_NE(testCallback, nullptr);
    SimpleSync sync;
    EXPECT_CALL(*testCallback, OnLaunchServiceListResult(_, _))
        .WillOnce([&sync](int32_t result, const std::vector<IpcLaunchServiceFlatInfo> &serviceList) {
            EXPECT_EQ(result, INVALID_PARAMETERS);
            sync.Notify();
            return SUCCESS;
        });
    sptr<ILaunchServiceListCallback> callbackInterface = testCallback;
    ScopedPermission perm(USE_USER_ACCESS_MANAGER);
    int32_t ret = service.RegisterLaunchService(serviceList, callbackInterface);
    EXPECT_EQ(ret, SUCCESS);
    sync.Wait();
}

/**
 * @tc.name: UserLaunchServiceUnRegisterLaunchService001
 * @tc.desc: Test UnRegisterLaunchService with nullptr callback.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceUnRegisterLaunchService001, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUid = 100;
    IpcLaunchServiceKey key = {};
    sptr<ILaunchServiceCallback> callback = nullptr;
    int32_t ret = service.UnRegisterLaunchService(testUid, false, key, callback);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

/**
 * @tc.name: UserLaunchServiceUnRegisterLaunchService002
 * @tc.desc: Test UnRegisterLaunchService without permission.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceUnRegisterLaunchService002, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUid = 100;
    IpcLaunchServiceKey key = {};
    sptr<MockLaunchServiceCallback> testCallback(new (std::nothrow) MockLaunchServiceCallback());
    EXPECT_NE(testCallback, nullptr);
    sptr<ILaunchServiceCallback> callbackInterface = testCallback;
    int32_t ret = service.UnRegisterLaunchService(testUid, false, key, callbackInterface);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
}

/**
 * @tc.name: UserLaunchServiceUnRegisterLaunchService003
 * @tc.desc: Test UnRegisterLaunchService with key but invalid serviceName.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceUnRegisterLaunchService003, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUid = 100;
    IpcLaunchServiceKey key = {};
    key.serviceName = "";
    key.moduleName = "mod";
    sptr<MockLaunchServiceCallback> testCallback(new (std::nothrow) MockLaunchServiceCallback());
    EXPECT_NE(testCallback, nullptr);
    SimpleSync sync;
    EXPECT_CALL(*testCallback, OnLaunchServiceResult(_))
        .WillOnce([&sync](int32_t result) {
            EXPECT_EQ(result, INVALID_PARAMETERS);
            sync.Notify();
            return SUCCESS;
        });
    sptr<ILaunchServiceCallback> callbackInterface = testCallback;
    ScopedPermission perm(USE_USER_ACCESS_MANAGER);
    int32_t ret = service.UnRegisterLaunchService(testUid, true, key, callbackInterface);
    EXPECT_EQ(ret, SUCCESS);
    sync.Wait();
}

/**
 * @tc.name: UserLaunchServiceGetLaunchServiceInfo001
 * @tc.desc: Test GetLaunchServiceInfo with nullptr callback.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceGetLaunchServiceInfo001, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUid = 100;
    IpcLaunchServiceKey key = {};
    sptr<ILaunchServiceListCallback> callback = nullptr;
    int32_t ret = service.GetLaunchServiceInfo(testUid, false, key, callback);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

/**
 * @tc.name: UserLaunchServiceGetLaunchServiceInfo002
 * @tc.desc: Test GetLaunchServiceInfo without permission.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceGetLaunchServiceInfo002, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUid = 100;
    IpcLaunchServiceKey key = {};
    sptr<MockLaunchServiceListCallback> testCallback(new (std::nothrow) MockLaunchServiceListCallback());
    EXPECT_NE(testCallback, nullptr);
    sptr<ILaunchServiceListCallback> callbackInterface = testCallback;
    int32_t ret = service.GetLaunchServiceInfo(testUid, false, key, callbackInterface);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
}

/**
 * @tc.name: UserLaunchServiceGetLaunchServiceInfo003
 * @tc.desc: Test GetLaunchServiceInfo with invalid key (empty serviceName).
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceGetLaunchServiceInfo003, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUid = 100;
    IpcLaunchServiceKey key = {};
    key.serviceName = "";
    key.moduleName = "mod";
    sptr<MockLaunchServiceListCallback> testCallback(new (std::nothrow) MockLaunchServiceListCallback());
    EXPECT_NE(testCallback, nullptr);
    SimpleSync sync;
    EXPECT_CALL(*testCallback, OnLaunchServiceListResult(_, _))
        .WillOnce([&sync](int32_t result, const std::vector<IpcLaunchServiceFlatInfo> &serviceList) {
            EXPECT_EQ(result, INVALID_PARAMETERS);
            sync.Notify();
            return SUCCESS;
        });
    sptr<ILaunchServiceListCallback> callbackInterface = testCallback;
    ScopedPermission perm(USE_USER_ACCESS_MANAGER);
    int32_t ret = service.GetLaunchServiceInfo(testUid, true, key, callbackInterface);
    EXPECT_EQ(ret, SUCCESS);
    sync.Wait();
}

/**
 * @tc.name: UserLaunchServiceGetLaunchServiceList001
 * @tc.desc: Test GetLaunchServiceList with nullptr callback.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceGetLaunchServiceList001, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUserId = 100;
    sptr<ILaunchServiceListCallback> callback = nullptr;
    int32_t ret = service.GetLaunchServiceList(true, testUserId, callback);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

/**
 * @tc.name: UserLaunchServiceGetLaunchServiceList002
 * @tc.desc: Test GetLaunchServiceList without permission.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceGetLaunchServiceList002, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUserId = 100;
    sptr<MockLaunchServiceListCallback> testCallback(new (std::nothrow) MockLaunchServiceListCallback());
    EXPECT_NE(testCallback, nullptr);
    sptr<ILaunchServiceListCallback> callbackInterface = testCallback;
    int32_t ret = service.GetLaunchServiceList(true, testUserId, callbackInterface);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
}

/**
 * @tc.name: UserLaunchServiceGetLaunchServiceList003
 * @tc.desc: Test GetLaunchServiceList without userId and GetAllUserId fails.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceGetLaunchServiceList003, TestSize.Level0)
{
    UserAuthService service;
    sptr<MockLaunchServiceListCallback> testCallback(new (std::nothrow) MockLaunchServiceListCallback());
    EXPECT_NE(testCallback, nullptr);
    SimpleSync sync;
    EXPECT_CALL(*testCallback, OnLaunchServiceListResult(_, _))
        .WillOnce([&sync](int32_t result, const std::vector<IpcLaunchServiceFlatInfo> &serviceList) {
            EXPECT_EQ(result, IPC_ERROR);
            sync.Notify();
            return SUCCESS;
        });
    sptr<ILaunchServiceListCallback> callbackInterface = testCallback;
    ScopedPermission perm(USE_USER_ACCESS_MANAGER);
    IpcCommon::SetSkipCallerFlag(true);
    Common::IamScopeGuard skipCallerGuard([]() { IpcCommon::SetSkipCallerFlag(false); });
    int32_t ret = service.GetLaunchServiceList(false, 0, callbackInterface);
    EXPECT_EQ(ret, SUCCESS);
    sync.Wait();
}

/**
 * @tc.name: UserLaunchServiceSetLaunchServiceState001
 * @tc.desc: Test SetLaunchServiceState with nullptr callback.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceSetLaunchServiceState001, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUid = 100;
    std::vector<uint8_t> testToken = {1, 2, 3};
    sptr<ILaunchServiceCallback> callback = nullptr;
    int32_t ret = service.SetLaunchServiceState(testUid, testToken,
        static_cast<int32_t>(EngLaunchServiceState::AGENT_ACTIVE), callback);
    EXPECT_EQ(ret, GENERAL_ERROR);
}

/**
 * @tc.name: UserLaunchServiceSetLaunchServiceState002
 * @tc.desc: Test SetLaunchServiceState without permission.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceSetLaunchServiceState002, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUid = 100;
    std::vector<uint8_t> testToken = {1, 2, 3};
    sptr<MockLaunchServiceCallback> testCallback(new (std::nothrow) MockLaunchServiceCallback());
    EXPECT_NE(testCallback, nullptr);
    sptr<ILaunchServiceCallback> callbackInterface = testCallback;
    int32_t ret = service.SetLaunchServiceState(testUid, testToken,
        static_cast<int32_t>(EngLaunchServiceState::AGENT_ACTIVE), callbackInterface);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
}

/**
 * @tc.name: UserLaunchServiceSetDaemonAllowedlist001
 * @tc.desc: Test SetDaemonAllowedlist without permission.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceSetDaemonAllowedlist001, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUserId = 100;
    std::vector<std::string> testAppIdentifiers = {"app1"};
    int32_t funcRet = SUCCESS;
    int32_t ret = service.SetDaemonAllowedlist(testUserId, testAppIdentifiers, true, funcRet);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(funcRet, CHECK_PERMISSION_FAILED);
}

/**
 * @tc.name: UserLaunchServiceSetDaemonForbiddenlist001
 * @tc.desc: Test SetDaemonForbiddenlist without permission.
 * @tc.type: FUNC
 */
HWTEST_F(UserAuthServiceTest, UserLaunchServiceSetDaemonForbiddenlist001, TestSize.Level0)
{
    UserAuthService service;
    int32_t testUserId = 100;
    std::vector<std::string> testAppIdentifiers = {"app1"};
    int32_t funcRet = SUCCESS;
    int32_t ret = service.SetDaemonForbiddenlist(testUserId, testAppIdentifiers, true, funcRet);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(funcRet, CHECK_PERMISSION_FAILED);
}
namespace {
// uids and bundle fields the launch-service fixtures operate on
constexpr int32_t TEST_UID = 100;
constexpr int32_t TEST_IPC_UID = 200;
constexpr int32_t TEST_ENGINE_APP_INDEX = 2;
constexpr int32_t TEST_IPC_APP_INDEX = 5;
constexpr uint32_t TEST_LAUNCH_SERVICE_SIZE = 3;

void DrainSerialThread()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    handler->EnsureTask([]() {});
}

EngLaunchServiceFlatInfo MakeEngFlatInfo(EngLaunchServiceState state)
{
    EngLaunchServiceFlatInfo info = {};
    info.uid = TEST_UID;
    info.serviceKey = EngLaunchServiceKey {"svc", "mod"};
    info.bundleInfo = EngBundleExtInfo {"com.bundle", TEST_ENGINE_APP_INDEX, "identifier"};
    info.serviceInfo = EngServiceExtInfo {EngLaunchServiceType::NORMAL_AGENT, "extra"};
    info.activeState = state;
    info.isForbidden = true;
    info.launchServiceSize = TEST_LAUNCH_SERVICE_SIZE;
    return info;
}

IpcLaunchServiceRegisterInfo MakeIpcRegisterInfo()
{
    IpcLaunchServiceRegisterInfo ipcInfo = {};
    ipcInfo.uid = TEST_IPC_UID;
    ipcInfo.serviceKey = IpcLaunchServiceKey {"svcIpc", "modIpc"};
    ipcInfo.bundleInfo = IpcBundleExtInfo {"com.ipc", TEST_IPC_APP_INDEX, "ipcId"};
    ipcInfo.serviceInfo = IpcServiceExtInfo {static_cast<int32_t>(LaunchServiceType::PRIVILEGED_DAEMON), "ipcExtra"};
    return ipcInfo;
}
} // namespace

class UserLaunchServiceScenariosTest : public UserAuthServiceTest {
public:
    void SetUp() override
    {
        UserAuthServiceTest::SetUp();
        MockUserAuthEngine::Holder::GetInstance().Reset();
    }

    void TearDown() override
    {
        DrainSerialThread();
        MockUserAuthEngine::Holder::GetInstance().Reset();
            UserAuthServiceTest::TearDown();
    }
};

HWTEST_F(UserLaunchServiceScenariosTest, RegisterLaunchServiceInnerRejectsEmptyList, TestSize.Level0)
{
    UserAuthService service;
    std::vector<IpcLaunchServiceFlatInfo> infos;
    EXPECT_EQ(service.RegisterLaunchServiceInner({}, infos), INVALID_PARAMETERS);
    EXPECT_TRUE(infos.empty());
}

HWTEST_F(UserLaunchServiceScenariosTest, RegisterLaunchServiceInnerPropagatesEngineFailure, TestSize.Level0)
{
    UserAuthService service;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, RegisterLaunchService(_, _)).WillOnce(Return(GENERAL_ERROR));

    std::vector<IpcLaunchServiceFlatInfo> infos;
    EXPECT_EQ(service.RegisterLaunchServiceInner({MakeIpcRegisterInfo()}, infos), GENERAL_ERROR);
    EXPECT_TRUE(infos.empty());
}

HWTEST_F(UserLaunchServiceScenariosTest, RegisterLaunchServiceInnerConvertsEngineInfos, TestSize.Level0)
{
    UserAuthService service;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, RegisterLaunchService(_, _)).WillOnce([](
        const std::vector<EngLaunchServiceRegisterInfo> &engineList,
        std::vector<EngLaunchServiceFlatInfo> &engineInfos) {
        EXPECT_EQ(engineList.size(), 1U);
        EXPECT_EQ(engineList[0].uid, TEST_IPC_UID);
        engineInfos.push_back(MakeEngFlatInfo(EngLaunchServiceState::AGENT_ACTIVE));
        return SUCCESS;
    });

    std::vector<IpcLaunchServiceFlatInfo> infos;
    EXPECT_EQ(service.RegisterLaunchServiceInner({MakeIpcRegisterInfo()}, infos), SUCCESS);
    ASSERT_EQ(infos.size(), 1U);
    EXPECT_EQ(infos[0].activeState, static_cast<int32_t>(LaunchServiceState::ACTIVATE));
}

HWTEST_F(UserLaunchServiceScenariosTest, UnRegisterLaunchServiceInnerRejectsEmptyKey, TestSize.Level0)
{
    UserAuthService service;
    IpcLaunchServiceKey key = {"", "mod"};
    EXPECT_EQ(service.UnRegisterLaunchServiceInner(TEST_UID, std::optional<IpcLaunchServiceKey>(key)),
        INVALID_PARAMETERS);
}

HWTEST_F(UserLaunchServiceScenariosTest, UnRegisterLaunchServiceInnerPassesKeyToEngine, TestSize.Level0)
{
    UserAuthService service;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, UnRegisterLaunchService(_, _)).WillOnce([](
        int32_t uid, const std::optional<EngLaunchServiceKey> &engineKey) {
        EXPECT_EQ(uid, TEST_UID);
        EXPECT_TRUE(engineKey.has_value());
        EXPECT_EQ(engineKey->serviceName, "svc");
        return SUCCESS;
    });

    IpcLaunchServiceKey key = {"svc", "mod"};
    EXPECT_EQ(service.UnRegisterLaunchServiceInner(TEST_UID, std::optional<IpcLaunchServiceKey>(key)), SUCCESS);
}

HWTEST_F(UserLaunchServiceScenariosTest, GetLaunchServiceInfoInnerRejectsEmptyKey, TestSize.Level0)
{
    UserAuthService service;
    IpcLaunchServiceKey key = {"svc", ""};
    std::vector<IpcLaunchServiceFlatInfo> infos;
    EXPECT_EQ(service.GetLaunchServiceInfoInner(TEST_UID, std::optional<IpcLaunchServiceKey>(key), infos),
        INVALID_PARAMETERS);
}

HWTEST_F(UserLaunchServiceScenariosTest, GetLaunchServiceInfoInnerWithoutKeyQueriesEngine, TestSize.Level0)
{
    UserAuthService service;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetLaunchServiceInfo(_, _, _)).WillOnce([](
        int32_t uid, const std::optional<EngLaunchServiceKey> &engineKey,
        std::vector<EngLaunchServiceFlatInfo> &serviceList) {
        EXPECT_EQ(uid, TEST_UID);
        EXPECT_FALSE(engineKey.has_value());
        serviceList.push_back(MakeEngFlatInfo(EngLaunchServiceState::AGENT_ACTIVE));
        return SUCCESS;
    });

    std::vector<IpcLaunchServiceFlatInfo> infos;
    EXPECT_EQ(service.GetLaunchServiceInfoInner(TEST_UID, std::nullopt, infos), SUCCESS);
    ASSERT_EQ(infos.size(), 1U);
    EXPECT_EQ(infos[0].activeState, static_cast<int32_t>(LaunchServiceState::ACTIVATE));
}

HWTEST_F(UserLaunchServiceScenariosTest, GetLaunchServiceListInnerWithUserIdQueriesEngine, TestSize.Level0)
{
    UserAuthService service;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    constexpr int32_t TEST_QUERY_USER_ID = 7;
    EXPECT_CALL(*mockHdi, GetLaunchServiceList(_, _)).WillOnce([](
        const std::vector<int32_t> &userIds, std::vector<EngLaunchServiceFlatInfo> &serviceList) {
        EXPECT_EQ(userIds, std::vector<int32_t>({TEST_QUERY_USER_ID}));
        serviceList.push_back(MakeEngFlatInfo(EngLaunchServiceState::DAEMON_ACTIVE));
        return SUCCESS;
    });

    std::vector<IpcLaunchServiceFlatInfo> infos;
    EXPECT_EQ(service.GetLaunchServiceListInner(std::optional<int32_t>(TEST_QUERY_USER_ID), infos), SUCCESS);
    ASSERT_EQ(infos.size(), 1U);
    EXPECT_EQ(infos[0].activeState, static_cast<int32_t>(LaunchServiceState::ACTIVATE));
}

HWTEST_F(UserLaunchServiceScenariosTest, GetLaunchServiceListInnerGetAllUserFailIsIpcError, TestSize.Level0)
{
    UserAuthService service;
    IpcCommon::SetSkipCallerFlag(true);
    Common::IamScopeGuard skipCallerGuard([]() { IpcCommon::SetSkipCallerFlag(false); });
    std::vector<IpcLaunchServiceFlatInfo> infos;
    EXPECT_EQ(service.GetLaunchServiceListInner(std::nullopt, infos), IPC_ERROR);
    EXPECT_TRUE(infos.empty());
}

HWTEST_F(UserLaunchServiceScenariosTest, MakeLaunchServiceActivatorHandlesFailureAndEmptyToken, TestSize.Level0)
{
    UserAuthService service;
    sptr<MockLaunchServiceCallback> callback(new (std::nothrow) MockLaunchServiceCallback());
    ASSERT_NE(callback, nullptr);
    EXPECT_CALL(*callback, OnLaunchServiceResult(TIMEOUT)).Times(1);
    EXPECT_CALL(*callback, OnLaunchServiceResult(GENERAL_ERROR)).Times(1);

    auto activator = service.MakeLaunchServiceActivator(TEST_UID, EngLaunchServiceState::AGENT_ACTIVE, callback);
    constexpr uint8_t TEST_TOKEN_SECOND_BYTE = 2;
    activator(TIMEOUT, {1, TEST_TOKEN_SECOND_BYTE});
    activator(SUCCESS, {});
}

HWTEST_F(UserLaunchServiceScenariosTest, AdminAuthForTokenWithoutRunningAppFails, TestSize.Level0)
{
    UserAuthService service;
    LaunchServiceActivator noopActivator = [](int32_t, std::vector<uint8_t>) {};
    EXPECT_EQ(service.AdminAuthForToken(TEST_UID, noopActivator), GENERAL_ERROR);
}

HWTEST_F(UserLaunchServiceScenariosTest, SetDaemonAllowedlistReachesEngine, TestSize.Level0)
{
    UserAuthService service;
    int32_t funcRet = SUCCESS;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, SetDaemonAllowedlist(_, _, _)).WillOnce([](
        int32_t userId, const std::vector<std::string> &appIdentifiers, bool isAdd) {
        EXPECT_EQ(userId, 0);
        EXPECT_EQ(appIdentifiers, std::vector<std::string>({"com.app"}));
        EXPECT_TRUE(isAdd);
        return GENERAL_ERROR;
    });

    ScopedPermission perm(ENTERPRISE_DEVICE_MGR);
    EXPECT_EQ(service.SetDaemonAllowedlist(0, {"com.app"}, true, funcRet), SUCCESS);
    EXPECT_EQ(funcRet, GENERAL_ERROR);
}

HWTEST_F(UserLaunchServiceScenariosTest, SetDaemonForbiddenlistReachesEngine, TestSize.Level0)
{
    UserAuthService service;
    int32_t funcRet = SUCCESS;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, SetDaemonForbiddenlist(_, _, _)).WillOnce(Return(SUCCESS));

    ScopedPermission perm(ENTERPRISE_DEVICE_MGR);
    EXPECT_EQ(service.SetDaemonForbiddenlist(0, {}, false, funcRet), SUCCESS);
    EXPECT_EQ(funcRet, SUCCESS);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
