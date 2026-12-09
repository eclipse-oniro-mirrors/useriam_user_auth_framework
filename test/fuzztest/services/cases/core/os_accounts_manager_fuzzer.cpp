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

// Branch-driven cases for services/core/src/os_accounts_manager_impl.cpp.

#define LOG_FILE_ID LOG_FILE_OS_ACCOUNTS_MANAGER_IMPL

#include "os_accounts_manager.h"

#include <cstdint>

#include "mock_os_account_manager.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "mock_system_ability_listener.h"
#include "parcel.h"
#include "system_ability_definition.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// Subscribe lifecycle: idempotent StartSubscribe, SA add with the query
// failing (the un-armed stand-in), subscribe accepted then the active-id
// query answering an invalid id, and both unsubscribe outcomes.
void FuzzOsAccountsSubscribe(Parcel &parcel)
{
    IAM_LOGI("start");
    OsAccountsManager &manager = OsAccountsManager::Instance();
    manager.StartSubscribe();
    manager.StartSubscribe(); // idempotent arm
    FireSystemAbilityAdd(SUBSYS_ACCOUNT_SYS_ABILITY_ID_BEGIN); // stored SA listener add arm
    ArmOsAccountSubscribe(true);
    manager.OnOsAccountSaAdd(); // subscribe ok, active-id query fails arm
    ArmOsAccountQueryActiveIds(true, INVALID_USER_ID);
    manager.OnOsAccountSaAdd(); // subscriber already stored arm (early return)
    manager.OnOsAccountSaRemove(); // unsubscribe ok arm
    manager.OnOsAccountSaAdd(); // subscribe ok again
    ArmOsAccountSubscribe(false);
    manager.OnOsAccountSaRemove(); // unsubscribe fail arm
    FireSystemAbilityRemove(SUBSYS_ACCOUNT_SYS_ABILITY_ID_BEGIN); // stored SA listener remove arm
    ClearMockOsAccount();
    DrainPendingTasks();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}

// Valid active id sync plus the subscriber callback fan-in: OnAccountsChanged
// posts ProcessUserIdChange, drained in-case while the singleton is alive.
void FuzzOsAccountsEvents(Parcel &parcel)
{
    IAM_LOGI("start");
    OsAccountsManager &manager = OsAccountsManager::Instance();
    ArmOsAccountSubscribe(true);
    ArmOsAccountQueryActiveIds(true, MAIN_USER_ID);
    manager.OnOsAccountSaAdd(); // subscribe ok, sync with valid user id
    FireOsAccountAccountsChanged(MAIN_USER_ID); // OnAccountsChanged -> HandleAccountsChanged
    FireOsAccountAccountsChanged(MAIN_USER_ID);
    DrainPendingTasks();
    ArmOsAccountQueryActiveIds(true, INVALID_USER_ID);
    FireOsAccountAccountsChanged(INVALID_USER_ID); // invalid id survives the sync path
    DrainPendingTasks();
    ClearMockOsAccount();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzOsAccountsSubscribe);
IAM_FUZZ_REGISTER(FuzzOsAccountsEvents);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
