/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#ifndef USER_AUTH_SERVICE_FUZZER_H
#define USER_AUTH_SERVICE_FUZZER_H

#include <cstdint>
#include <initializer_list>

#include "mock_ipc_common.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Permission sets the cases switch between when they walk a permission guard.
enum class FuzzPermissionSet : uint32_t {
    // no permission at all
    NONE = 0,
    // USE_USER_ACCESS_MANAGER only: passes the first Query guard
    USER_ACCESS_MANAGER_ONLY = 1,
    // USE_USER_ACCESS_MANAGER + IS_SYSTEM_CALLER: passes both guards
    USER_ACCESS_MANAGER_AND_SYSTEM_APP = 2,
    // ACCESS_USER_AUTH_INTERNAL_PERMISSION alone: first Query guard passes, second fails
    USER_AUTH_INTERNAL_ONLY = 3,
    // ACCESS_USER_AUTH_INTERNAL_PERMISSION + IS_SYSTEM_CALLER: both Query guards pass
    USER_AUTH_INTERNAL_AND_SYSTEM_APP = 4,
};

// Replaces the permission set of the IpcCommon mock with the given one.
inline void GrantPermissionSet(FuzzPermissionSet which)
{
    IpcCommon::DeleteAllPermission();
    using PermList = std::initializer_list<Permission>;
    static const PermList SETS[] = {{}, {USE_USER_ACCESS_MANAGER}, {USE_USER_ACCESS_MANAGER, IS_SYSTEM_CALLER},
        {ACCESS_USER_AUTH_INTERNAL_PERMISSION}, {ACCESS_USER_AUTH_INTERNAL_PERMISSION, IS_SYSTEM_CALLER}};
    for (Permission perm : SETS[static_cast<size_t>(which)]) {
        IpcCommon::AddPermission(perm);
    }
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // USER_AUTH_SERVICE_FUZZER_H
