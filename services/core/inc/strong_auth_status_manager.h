/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#ifndef STRONG_AUTH_STATUS_MANAGER_H
#define STRONG_AUTH_STATUS_MANAGER_H

#include "iam_common_defines.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class StrongAuthStatusManager {
public:
    static StrongAuthStatusManager &Instance();
#ifdef ENABLE_TEST
    static void ResetInstance();
#endif
    virtual ~StrongAuthStatusManager() = default;

    virtual void RegisterStrongAuthListener() = 0;
    virtual void UnRegisterStrongAuthListener() = 0;
    virtual void StartSubscribe() = 0;
    virtual bool IsScreenLockStrongAuth(int32_t userId) = 0;
    virtual void SyncStrongAuthStatusForAllAccounts() = 0;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // STRONG_AUTH_STATUS_MANAGER_H