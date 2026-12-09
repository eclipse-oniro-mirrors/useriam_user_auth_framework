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

// Link-time stand-in for the config-policy SDK: no widget config file is
// installed on the test device, so the lookup always misses and the caller
// falls back to its default path, and the binary stops referencing
// libconfigpolicy_util.

#include "config_policy_utils.h"

extern "C" char *GetOneCfgFile(const char *pathSuffix, char *buf, unsigned int bufLength)
{
    (void)pathSuffix;
    (void)buf;
    (void)bufLength;
    return nullptr;
}
