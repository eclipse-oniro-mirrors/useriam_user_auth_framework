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

// Link-time stand-in for the token SDK: mirrors the test device, where no
// access-token service answers the IPC queries and every check resolves to
// the invalid/denied answer, so the binaries stop referencing
// libaccesstoken_sdk / libtokenid_sdk.

#include "accesstoken_kit.h"
#include "tokenid_kit.h"

namespace OHOS {
namespace Security {
namespace AccessToken {
ATokenTypeEnum AccessTokenKit::GetTokenTypeFlag(AccessTokenID tokenID)
{
    (void)tokenID;
    return TOKEN_INVALID;
}

int AccessTokenKit::VerifyAccessToken(AccessTokenID tokenID, const std::string &permissionName)
{
    (void)tokenID;
    (void)permissionName;
    return PERMISSION_DENIED;
}

bool TokenIdKit::IsSystemAppByFullTokenID(uint64_t fullTokenID)
{
    (void)fullTokenID;
    return false;
}
} // namespace AccessToken
} // namespace Security
} // namespace OHOS
