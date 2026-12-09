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

// Test shadow for dsoftbus softbus_error_code.h; only the codes this
// component references are declared.
#ifndef SOFTBUS_ERROR_CODE_H
#define SOFTBUS_ERROR_CODE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SOFTBUS_SUB_SYSTEM 203

constexpr int SOFTBUS_SUBSYSTEM_SHIFT = 21;
constexpr int SOFTBUS_MODULE_SHIFT = 16;

constexpr int SoftbusErrno(int sub)
{
    return -((SOFTBUS_SUB_SYSTEM << SOFTBUS_SUBSYSTEM_SHIFT) | ((sub) << SOFTBUS_MODULE_SHIFT) | 0xFFFF);
}

typedef enum {
    SOFTBUS_OK = 0,
    SOFTBUS_PUBLIC_ERR_BASE = SoftbusErrno(10),
    SOFTBUS_TIMOUT,
    SOFTBUS_INVALID_PARAM,
} SoftBusErrorCode;

#ifdef __cplusplus
}
#endif
#endif // SOFTBUS_ERROR_CODE_H
