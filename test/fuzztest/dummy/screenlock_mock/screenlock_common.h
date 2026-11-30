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

#ifndef MOCK_SCREENLOCK_COMMON_H
#define MOCK_SCREENLOCK_COMMON_H

#include <cstdint>

namespace OHOS {
namespace ScreenLock {
enum class Action : uint8_t {
    LOCK = 0,
    UNLOCK,
    UNLOCKSCREEN,
};

enum class StrongAuthReasonFlags : int32_t {
    NONE = 0x00000000,
    AFTER_BOOT = 0x00000001,
    AFTER_TIMEOUT = 0x00000002,
    ACTIVE_REQUEST = 0x00000004,
    DPM_RESTRICT = 0x00000008,
    SECURITY_ENHANCEMENT = 0x00000016,
    AFTER_CREDENTIAL_CHANGED = 0x00000020,
};

enum class SpecialUserId : int32_t {
    USER_ALL = -1,
    USER_CURRENT = -2,
    USER_UNDEFINED = -10000,
};

enum class ListenType : int32_t {
    STRONG_AUTH,
    DEVICE_LOCK,
    LISTEN_TYPE_BUT,
};
} // namespace ScreenLock
} // namespace OHOS

#endif // MOCK_SCREENLOCK_COMMON_H