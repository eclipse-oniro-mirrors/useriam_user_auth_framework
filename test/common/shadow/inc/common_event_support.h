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

#ifndef COMMON_EVENT_SUPPORT_H
#define COMMON_EVENT_SUPPORT_H

#include <string>

namespace OHOS {
namespace EventFwk {
class CommonEventSupport {
public:
    static inline const std::string COMMON_EVENT_SCREEN_LOCKED = "usual.event.SCREEN_LOCKED";
    static inline const std::string COMMON_EVENT_SCREEN_UNLOCKED = "usual.event.SCREEN_UNLOCKED";
    static inline const std::string COMMON_EVENT_SCREEN_OFF = "usual.event.SCREEN_OFF";
    static inline const std::string COMMON_EVENT_SCREEN_ON = "usual.event.SCREEN_ON";
    static inline const std::string COMMON_EVENT_USER_UNLOCKED = "usual.event.USER_UNLOCKED";
};
}  // namespace EventFwk
}  // namespace OHOS

#endif  // COMMON_EVENT_SUPPORT_H
