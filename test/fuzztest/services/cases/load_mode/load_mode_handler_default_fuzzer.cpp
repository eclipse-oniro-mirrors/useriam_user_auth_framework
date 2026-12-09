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

// Branch-driven cases for services/load_mode/src/load_mode_handler_default.cpp.

#define LOG_FILE_ID LOG_FILE_LOAD_MODE_HANDLER_DEFAULT

#include "load_mode_handler_default.h"

#include <cstdint>
#include <new>

#include "fake_auth_proxy_object.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "mock_system_ability_manager_client.h"
#include "parcel.h"
#include "system_ability_definition.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// Credential query arms: empty list -> false; the mock engine's env-driven
// populated / failing answers hit the true and error arms under fuzz.
void FuzzLoadModeCredentialCheck(Parcel &parcel)
{
    IAM_LOGI("start");
    LoadModeHandlerDefault handler;
    (void)handler.AnyUserHasCompanionDeviceCredential(); // empty -> false arm
    if (parcel.ReadBool()) {
        (void)handler.AnyUserHasCompanionDeviceCredential(); // env bytes may flip the engine answer
    }
    IAM_LOGI("end");
}

// Entry-point arms: PIN / FACE early-return, COMPANION_DEVICE and
// CUSTOM_AUTH fall through to the companion SA check (null samgr early
// return), plus the no-op hooks and the idempotent subscribe.
void FuzzLoadModeEntries(Parcel &parcel)
{
    IAM_LOGI("start");
    LoadModeHandlerDefault handler;
    handler.OnCredentialUpdated(AuthType::PIN); // early return arm
    handler.OnCredentialUpdated(AuthType::FACE); // early return arm
    handler.OnCredentialUpdated(AuthType::COMPANION_DEVICE); // check arm
    handler.OnCredentialUpdated(AuthType::CUSTOM_AUTH); // check arm
    handler.OnFwkReady(); // param twice + check
    handler.OnExecutorRegistered(AuthType::PIN, ALL_IN_ONE);
    handler.OnExecutorUnregistered(AuthType::PIN, ALL_IN_ONE);
    handler.OnPinAuthServiceReady();
    handler.OnPinAuthServiceStop();
    handler.OnEngineReady();
    handler.OnEngineUnavailable();
    handler.SubscribeCredentialUpdatedListener();
    handler.OnCommonEventSaStart();
    handler.StartCheckServiceReadyTimer();
    handler.CancelCheckServiceReadyTimer();
    handler.TriggerAllServiceStart();
    handler.StartSubscribe();
    handler.StartSubscribe(); // idempotent arm
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
// The companion-SA check with a live samgr stand-in: with the companion SA
void FuzzLoadModeCompanionSaSamgr(Parcel &parcel)
{
    IAM_LOGI("start");
    sptr<IRemoteObject> fakeSaObj(new (std::nothrow) FakeAuthProxyObject());
    IF_FALSE_LOGE_AND_RETURN(fakeSaObj != nullptr);
    LoadModeHandlerDefault handler;
    ArmMockSystemAbility(SUBSYS_USERIAM_SYS_ABILITY_COMPANIONDEVICEAUTH, fakeSaObj);
    handler.OnFwkReady(); // companion SA already started: early return arm
    ClearMockSystemAbility();
    ArmMockSystemAbility(SOFTBUS_SERVER_SA_ID, fakeSaObj);
    handler.OnFwkReady(); // check runs: no user has a companion credential
    handler.OnCredentialUpdated(AuthType::COMPANION_DEVICE); // same check again
    handler.OnCredentialUpdated(AuthType::CUSTOM_AUTH); // same check again
    ClearMockSystemAbility();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzLoadModeCredentialCheck);
IAM_FUZZ_REGISTER(FuzzLoadModeEntries);
IAM_FUZZ_REGISTER(FuzzLoadModeCompanionSaSamgr);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
