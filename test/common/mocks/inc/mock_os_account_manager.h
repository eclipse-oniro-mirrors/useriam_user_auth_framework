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

#ifndef IAM_MOCK_OS_ACCOUNT_MANAGER_H
#define IAM_MOCK_OS_ACCOUNT_MANAGER_H

#include <cstdint>

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Case-side knobs over the link-time OsAccountManager stand-in (see

// The next query for active account ids answers ERR_OK with one id.
void ArmOsAccountQueryActiveIds(bool succeed, int32_t userId);
// The next "query all created accounts" answers ERR_OK with one account.
void ArmOsAccountQueryAllCreated(bool succeed, int32_t userId);
// SubscribeOsAccount / UnsubscribeOsAccount answer ERR_OK while armed.
void ArmOsAccountSubscribe(bool succeed);
// Deliver OnAccountsChanged(id) to the subscriber SubscribeOsAccount stored.
void FireOsAccountAccountsChanged(int32_t id);
// Drop the stored subscriber and all armed knobs (case teardown).
void ClearMockOsAccount();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_MOCK_OS_ACCOUNT_MANAGER_H
