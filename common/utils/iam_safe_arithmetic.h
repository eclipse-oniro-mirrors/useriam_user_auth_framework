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

#ifndef IAM_SAFE_ARITHMETIC_H
#define IAM_SAFE_ARITHMETIC_H

#include <optional>
#include <type_traits>

namespace OHOS {
namespace UserIam {
namespace Common {

template <typename T>
std::optional<T> SafeAdd(T a, T b)
{
    static_assert(std::is_integral_v<T>, "integral only");
    T result;
    if (__builtin_add_overflow(a, b, &result)) {
        return std::nullopt;
    }
    return result;
}

template <typename T>
std::optional<T> SafeSub(T a, T b)
{
    static_assert(std::is_integral_v<T>, "integral only");
    T result;
    if (__builtin_sub_overflow(a, b, &result)) {
        return std::nullopt;
    }
    return result;
}

template <typename T>
std::optional<T> SafeMul(T a, T b)
{
    static_assert(std::is_integral_v<T>, "integral only");
    T result;
    if (__builtin_mul_overflow(a, b, &result)) {
        return std::nullopt;
    }
    return result;
}

} // namespace Common
} // namespace UserIam
} // namespace OHOS

#endif
