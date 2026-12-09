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

#ifndef IAM_SERVICE_SINGLETON_RESET_H
#define IAM_SERVICE_SINGLETON_RESET_H

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Destroys every stateful service-side singleton so each test starts from a clean slate.
void ResetServiceSingletonsForTest();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_SERVICE_SINGLETON_RESET_H
