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

// Branch-driven cases for services/core/src/screenlock_status_listener.cpp.

#define LOG_FILE_ID LOG_FILE_SCREENLOCK_STATUS_LISTENER

#include "screenlock_status_listener.h"

#include <cstdint>

#include "common_event_support.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "mock_common_event_manager.h"
#include "mock_system_ability_listener.h"
#include "parcel.h"
#include "system_ability_definition.h"

#include "screenlock_manager.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

void FuzzScreenlockListener(Parcel &parcel)
{
    IAM_LOGI("start");
    ScreenlockStatusListenerManager &manager = ScreenlockStatusListenerManager::GetInstance();
    (void)manager.RegisterCommonEventListener();
    (void)manager.RegisterCommonEventListener(); // idempotent arm
    ScreenLock::ScreenLockManager::SetScreenLocked(true);
    FireSystemAbilityAdd(COMMON_EVENT_SERVICE_ID); // register + sync (locked) arm
    DrainPendingTasks();
    ScreenLock::ScreenLockManager::SetScreenLocked(false);
    FireSystemAbilityAdd(COMMON_EVENT_SERVICE_ID); // sync (unlocked) arm
    FireCommonEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_LOCKED, MAIN_USER_ID); // locked event arm
    FireCommonEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_LOCKED, INVALID_USER_ID); // bad userId arm
    FireCommonEvent(EventFwk::CommonEventSupport::COMMON_EVENT_SCREEN_UNLOCKED, MAIN_USER_ID); // action mismatch arm
    FireSystemAbilityRemove(COMMON_EVENT_SERVICE_ID); // unregister with stored subscriber
    ScreenlockStatusListenerManager::ResetInstance();
    (void)ScreenlockStatusListenerManager::GetInstance().RegisterCommonEventListener();
    FireSystemAbilityAdd(COMMON_EVENT_SERVICE_ID); // fresh manager register again
    FireSystemAbilityRemove(COMMON_EVENT_SERVICE_ID);
    ScreenlockStatusListenerManager::ResetInstance();
    FireSystemAbilityRemove(COMMON_EVENT_SERVICE_ID); // remove with nothing registered arm
    DrainPendingTasks();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzScreenlockListener);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
