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

#ifndef USER_AUTH_SERVICE_INNER_H
#define USER_AUTH_SERVICE_INNER_H

#include <cstdint>
#include <vector>

#include "attributes.h"
#include "iremote_stub.h"
#include "user_auth_engine_types.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class UserAuthServiceInner final {
public:
    static int32_t VerifyAuthToken(IPCObjectStub &stub, const std::vector<uint8_t> &tokenIn,
        uint64_t allowableDuration, Attributes &extraInfo);
    static int32_t RedeemScheduledAuthToken(IPCObjectStub &stub, const std::vector<uint8_t> &challenge,
        const std::vector<uint8_t> &scheduledAuthToken, Attributes &extraInfo);
    static bool GetAuthTokenAttr(const EngUserAuthTokenPlain &tokenPlain,
        const EngUserAuthTokenExtraInfo &extraInfo, Attributes &attributes);
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // USER_AUTH_SERVICE_INNER_H
