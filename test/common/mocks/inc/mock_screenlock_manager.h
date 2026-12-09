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

#ifndef IAM_MOCK_SCREENLOCK_MANAGER_H
#define IAM_MOCK_SCREENLOCK_MANAGER_H

#include <cstdint>

// Free helpers over the ScreenLockManager stand-in (implemented in
namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Deliver OnStrongAuthChanged(userId, reason) to every StrongAuthListener the
// production code registered via RegisterStrongAuthListener.
void FireStrongAuthChanged(int32_t userId, int32_t reason);
// Drops every stored StrongAuthListener and puts the four Set* knobs back to
// their defaults (per-dispatch teardown).
void ClearMockScreenLock();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_MOCK_SCREENLOCK_MANAGER_H
