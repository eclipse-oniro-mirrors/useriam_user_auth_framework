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

#ifndef IAM_FAKE_IMMORTAL_STORAGE_H
#define IAM_FAKE_IMMORTAL_STORAGE_H

#include <new>
#include <utility>

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Heap-allocates a T on first use and never frees it, so static-destruction
// callbacks still find live state.
template <typename T, typename... Args>
T &Immortal(Args &&...args)
{
    static T *instance = new T(std::forward<Args>(args)...);
    return *instance;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_FAKE_IMMORTAL_STORAGE_H
