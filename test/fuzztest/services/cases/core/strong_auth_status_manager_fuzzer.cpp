/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may use this file except in compliance with the License.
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

// Branch-driven cases for services/core/src/strong_auth_status_manager_impl.cpp.

#define LOG_FILE_ID LOG_FILE_STRONG_AUTH_STATUS_MANAGER_IMPL

#include "strong_auth_status_manager.h"

#include <cstdint>

#include "common_event_support.h"
#include "context_appstate_observer.h"
#include "mock_os_account_manager.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "mock_screenlock_manager.h"
#include "mock_system_ability_listener.h"
#include "parcel.h"
#include "risk_event_manager.h"
#include "screenlock_status_listener.h"
#include "system_ability_definition.h"

#include "screenlock_manager.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// Lifecycle arms: sync before register, duplicate register, both strong-auth
// verdicts, failed unregister answer, SA add/remove wiring through the mock.
void FuzzStrongAuthLifecycle(Parcel &parcel)
{
    IAM_LOGI("start");
    StrongAuthStatusManager &manager = StrongAuthStatusManager::Instance();
    manager.UnRegisterStrongAuthListener(); // fresh instance: listener null early arm
    manager.SyncStrongAuthStatusForAllAccounts(); // listener still null arm
    manager.RegisterStrongAuthListener();
    manager.RegisterStrongAuthListener(); // idempotent arm
    ScreenLock::ScreenLockManager::SetStrongAuthReason(
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::SECURITY_ENHANCEMENT));
    (void)manager.IsScreenLockStrongAuth(MAIN_USER_ID); // security enhancement -> true arm
    ScreenLock::ScreenLockManager::SetStrongAuthReason(
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::NONE));
    (void)manager.IsScreenLockStrongAuth(MAIN_USER_ID); // plain reason -> false arm
    manager.SyncStrongAuthStatusForAllAccounts(); // loop over one armed account
    DrainPendingTasks();
    ScreenLock::ScreenLockManager::SetUnRegisterStrongAuthResult(-1);
    manager.UnRegisterStrongAuthListener(); // unregister answer fail arm
    ScreenLock::ScreenLockManager::SetUnRegisterStrongAuthResult(0);
    manager.UnRegisterStrongAuthListener(); // normal unregister arm
    manager.StartSubscribe();
    manager.StartSubscribe(); // idempotent arm
    FireSystemAbilityAdd(SCREENLOCK_SERVICE_ID); // subscribe callback: register + common event listener
    FireSystemAbilityRemove(SCREENLOCK_SERVICE_ID); // remove callback: unregister arm
    ClearMockOsAccount();
    DrainPendingTasks();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}

// OnStrongAuthChanged task arms: reason NONE (skip trace), AFTER_BOOT (skip
// trace via the first compare), AFTER_TIMEOUT with plain and security
// enhancement screenlock answers (trace arm, and the HandleStrongAuthEvent arm).
void FuzzStrongAuthEvents(Parcel &parcel)
{
    IAM_LOGI("start");
    StrongAuthStatusManager &manager = StrongAuthStatusManager::Instance();
    ArmOsAccountQueryAllCreated(true, MAIN_USER_ID);
    manager.RegisterStrongAuthListener();
    manager.SyncStrongAuthStatusForAllAccounts(); // sync loop walks the armed account
    DrainPendingTasks();
    using ScreenLock::StrongAuthReasonFlags;
    ScreenLock::ScreenLockManager::SetStrongAuthReason(static_cast<int32_t>(StrongAuthReasonFlags::NONE));
    FireStrongAuthChanged(MAIN_USER_ID, static_cast<int32_t>(StrongAuthReasonFlags::NONE));
    FireStrongAuthChanged(MAIN_USER_ID, static_cast<int32_t>(StrongAuthReasonFlags::AFTER_BOOT));
    FireStrongAuthChanged(MAIN_USER_ID, static_cast<int32_t>(StrongAuthReasonFlags::AFTER_TIMEOUT));
    ScreenLock::ScreenLockManager::SetStrongAuthReason(
        static_cast<int32_t>(StrongAuthReasonFlags::SECURITY_ENHANCEMENT));
    FireStrongAuthChanged(MAIN_USER_ID, static_cast<int32_t>(StrongAuthReasonFlags::AFTER_TIMEOUT));
    DrainPendingTasks();
    ClearMockOsAccount();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzStrongAuthLifecycle);
IAM_FUZZ_REGISTER(FuzzStrongAuthEvents);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
