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

#ifndef IAM_MOCK_SYSTEM_ABILITY_MANAGER_CLIENT_H
#define IAM_MOCK_SYSTEM_ABILITY_MANAGER_CLIENT_H

#include <cstdint>

#include "iremote_object.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Case-side knobs over the link-time samgr client stand-in (see

// Route the samgr lookups of saId to object (the manager is non-null).
void ArmMockSystemAbility(int32_t saId, const sptr<IRemoteObject> &object);
// Route every samgr lookup of any id to object until the next clear.
void ArmMockSystemAbilityForAll(const sptr<IRemoteObject> &object);
// Drop every armed object: GetSystemAbilityManager answers nullptr again
// (per-case teardown, run before the singletons reset).
void ClearMockSystemAbility();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_MOCK_SYSTEM_ABILITY_MANAGER_CLIENT_H
