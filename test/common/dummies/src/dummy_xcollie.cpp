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

// Link-time stand-in for HiviewDFX::XCollie: avoids linking libhicollie and
// registering real watchdog timers during unit and fuzz runs.

#include "xcollie/xcollie.h"

namespace OHOS {
namespace HiviewDFX {
XCollie::XCollie() = default;

XCollie::~XCollie() = default;

int XCollie::SetTimer(const std::string &name, unsigned int timeout, XCollieCallback func, void *arg,
    unsigned int flag)
{
    (void)name;
    (void)timeout;
    (void)func;
    (void)arg;
    (void)flag;
    return 0;
}

void XCollie::CancelTimer(int id)
{
    (void)id;
}
} // namespace HiviewDFX
} // namespace OHOS
