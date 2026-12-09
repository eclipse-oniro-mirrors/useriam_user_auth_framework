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

#ifndef IAM_MOCK_SYSTEM_ABILITY_LISTENER_H
#define IAM_MOCK_SYSTEM_ABILITY_LISTENER_H

#include <cstdint>

// Link-time replacement for the implementation of the production
#include "system_ability_listener.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Fuzz helpers over the mock's listener registry (shared by the executor,
void FireSystemAbilityAdd(int32_t systemAbilityId);
void FireSystemAbilityRemove(int32_t systemAbilityId);
void FireAllSystemAbilityListeners(bool isAdd);
void ClearSystemAbilityListeners();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_MOCK_SYSTEM_ABILITY_LISTENER_H
