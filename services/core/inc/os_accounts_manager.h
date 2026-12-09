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

#ifndef OS_ACCOUNTS_MANAGER_H
#define OS_ACCOUNTS_MANAGER_H

#include <memory>
#include <mutex>

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class OsAccountsManager {
public:
    static OsAccountsManager &Instance();
#ifdef ENABLE_TEST
    static void ResetInstance();
#endif
    virtual ~OsAccountsManager() = default;

    virtual void StartSubscribe() = 0;
    virtual void OnOsAccountSaAdd() = 0;
    virtual void OnOsAccountSaRemove() = 0;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // OS_ACCOUNTS_MANAGER_H