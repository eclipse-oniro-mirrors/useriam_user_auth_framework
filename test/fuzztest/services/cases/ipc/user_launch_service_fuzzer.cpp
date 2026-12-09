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

// Branch-driven cases for services/ipc/src/user_launch_service.cpp (still

#define LOG_FILE_ID LOG_FILE_USER_LAUNCH_SERVICE

#include "user_auth_service.h"

#include <cstdint>
#include <string>
#include <vector>

#include "context_factory.h"
#include "dummy_launch_service_callback.h"
#include "dummy_launch_service_list_callback.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "mock_ipc_common.h"
#include "parcel.h"
#include "service_fuzz_state.h"
#include "user_launch_service_client_defines.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// the user id the launch-service key ladders query and unregister against
constexpr int32_t LAUNCH_TEST_USER_ID = 100;

void GrantLaunchPermission(bool granted)
{
    IpcCommon::DeleteAllPermission();
    if (granted) {
        IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    }
}

// SetLaunchServiceState: null-callback guard, permission guard, then the
// caller-type ladder down to the success arm.
void FuzzSetLaunchServiceStateLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    int32_t uid = parcel.ReadInt32();
    int32_t activeState = parcel.ReadBool() ? static_cast<int32_t>(LaunchServiceState::ACTIVATE) :
        static_cast<int32_t>(LaunchServiceState::DEACTIVATE);
    std::vector<uint8_t> token;
    sptr<ILaunchServiceCallback> callback = new DummyLaunchServiceCallback();
    (void)service.SetLaunchServiceState(uid, token, activeState, nullptr); // null callback
    GrantLaunchPermission(false);
    (void)service.SetLaunchServiceState(uid, token, activeState, callback); // permission fail
    GrantLaunchPermission(true);
    (void)service.SetLaunchServiceState(uid, token, activeState, callback); // TOKEN_HAP caller: rejected
    DrainPendingTasks();
    IAM_LOGI("end");
}

// AuthWidgetForToken directly: with an empty title StartAuthWidget stops at
// CheckAuthWidgetParam; with a valid title it stops at the empty valid-solution
// list (no executor is registered).
void FuzzAuthWidgetForTokenDirect(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    ContextFactory::AuthWidgetContextPara para = {};
    para.userId = parcel.ReadInt32();
    para.callerName = "fuzz.launcher";
    para.widgetParam.title = "";
    sptr<ILaunchServiceCallback> callback = new DummyLaunchServiceCallback();
    auto activator = service.MakeLaunchServiceActivator(
        para.userId, EngLaunchServiceState::AGENT_ACTIVE, callback);
    (void)service.AuthWidgetForToken(para, activator); // invalid widget param
    para.widgetParam.title = "launch";
    (void)service.AuthWidgetForToken(para, activator); // no valid solution: returns before any wait
    IAM_LOGI("end");
}

// MakeLaunchServiceActivator arms plus the launch-service query front end and
// the daemon allowedlist / forbiddenlist permission ladders.
void FuzzGetAuthTokenArms(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    ContextFactory::AuthWidgetContextPara para = {};
    para.widgetParam.title = "launch";
    constexpr size_t filledTokenLen = 32;
    std::vector<uint8_t> filledToken(filledTokenLen, 0x5a);
    std::vector<uint8_t> emptyToken;
    sptr<ILaunchServiceCallback> callback = new DummyLaunchServiceCallback();
    auto activator = service.MakeLaunchServiceActivator(
        parcel.ReadInt32(), EngLaunchServiceState::AGENT_ACTIVE, callback);
    activator(GENERAL_ERROR, emptyToken); // auth failed arm
    activator(SUCCESS, emptyToken); // empty token arm
    activator(SUCCESS, filledToken); // valid token -> SetLaunchServiceState
    (void)service.AuthWidgetForToken(para, activator); // widget auth

    std::vector<IpcLaunchServiceFlatInfo> serviceList;
    int32_t userId = parcel.ReadInt32();
    (void)service.GetLaunchServiceListInner(std::nullopt, serviceList); // caller user id list
    (void)service.GetLaunchServiceListInner(userId, serviceList); // given user id

    GrantLaunchPermission(false);
    int32_t funcRet = GENERAL_ERROR;
    std::vector<std::string> appIdentifiers = {"com.ohos.fuzz"};
    (void)service.SetDaemonAllowedlist(MAIN_USER_ID, appIdentifiers, parcel.ReadBool(), funcRet);
    (void)service.SetDaemonForbiddenlist(MAIN_USER_ID, appIdentifiers, parcel.ReadBool(), funcRet);
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    (void)service.SetDaemonAllowedlist(MAIN_USER_ID, appIdentifiers, parcel.ReadBool(), funcRet);
    (void)service.SetDaemonForbiddenlist(MAIN_USER_ID, appIdentifiers, parcel.ReadBool(), funcRet);
    DrainPendingTasks();
    IAM_LOGI("end");
}

// RegisterLaunchServiceInner / UnRegisterLaunchServiceInner /
void RunLaunchServiceInnerLadder(Parcel &parcel, UserAuthService &service)
{
    std::vector<IpcLaunchServiceFlatInfo> flatList;
    (void)service.RegisterLaunchServiceInner({}, flatList); // empty list guard
    constexpr size_t registerListLen = 2;
    std::vector<IpcLaunchServiceRegisterInfo> registerList(registerListLen);
    registerList[0].uid = parcel.ReadInt32();
    registerList[0].serviceKey.serviceName = "svc";
    registerList[0].serviceKey.moduleName = "mod";
    registerList[0].bundleInfo.ownerBundleName = "bundle";
    registerList[0].bundleInfo.appIndex = 0;
    registerList[0].bundleInfo.appIdentifier = "id";
    registerList[0].serviceInfo.serviceType = static_cast<int32_t>(EngLaunchServiceType::NORMAL_AGENT);
    (void)service.RegisterLaunchServiceInner(registerList, flatList); // convert loop + engine answer

    const std::string keys[][2] = {{"svc", "mod"}, {"", "mod"}, {"svc", ""}, {"", ""}};
    for (const auto &key : keys) { // valid / empty-name / empty-module keys
        IpcLaunchServiceKey ipcKey{key[0], key[1]};
        std::optional<IpcLaunchServiceKey> optKey = ipcKey;
        (void)service.UnRegisterLaunchServiceInner(LAUNCH_TEST_USER_ID, optKey);
        std::vector<IpcLaunchServiceFlatInfo> list;
        (void)service.GetLaunchServiceInfoInner(LAUNCH_TEST_USER_ID, optKey, list);
    }
    std::vector<IpcLaunchServiceFlatInfo> list;
    (void)service.UnRegisterLaunchServiceInner(LAUNCH_TEST_USER_ID, std::nullopt); // no key at all
    (void)service.GetLaunchServiceInfoInner(LAUNCH_TEST_USER_ID, std::nullopt, list);
    (void)service.GetLaunchServiceListInner(std::nullopt, list); // caller user id list
    (void)service.GetLaunchServiceListInner(parcel.ReadInt32(), list); // given user id
    IAM_LOGI("end");
}

// AdminAuthForToken with the running-app knob off and on. With the knob on,
void RunAdminAuthForTokenLadder(Parcel &parcel, UserAuthService &service)
{
    int32_t uid = parcel.ReadInt32();
    sptr<ILaunchServiceCallback> callback = new DummyLaunchServiceCallback();
    auto activator = service.MakeLaunchServiceActivator(
        uid, EngLaunchServiceState::DAEMON_ACTIVE, callback);
    (void)service.AdminAuthForToken(uid, activator); // knob off: GetRunningAppPid fails
    IpcCommon::SetRunningAppPid(true);
    (void)service.AdminAuthForToken(uid, activator); // pid found: AcquireAuthorization IPC
    IpcCommon::SetRunningAppPid(false);
    DrainPendingTasks();
    IAM_LOGI("end");
}

void FuzzLaunchServiceInnerLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunLaunchServiceInnerLadder(parcel, service);
    IAM_LOGI("end");
}

void FuzzAdminAuthForTokenLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    RunAdminAuthForTokenLadder(parcel, service);
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzSetLaunchServiceStateLadder);
IAM_FUZZ_REGISTER(FuzzAuthWidgetForTokenDirect);
IAM_FUZZ_REGISTER(FuzzGetAuthTokenArms);
IAM_FUZZ_REGISTER(FuzzLaunchServiceInnerLadder);
IAM_FUZZ_REGISTER(FuzzAdminAuthForTokenLadder);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
