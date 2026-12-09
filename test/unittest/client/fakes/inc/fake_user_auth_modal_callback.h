/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#ifndef FAKE_USER_AUTH_MODAL_CALLBACK_H
#define FAKE_USER_AUTH_MODAL_CALLBACK_H

#include <cstdint>
#include <string>

#include "user_auth_modal_client_callback.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Fake of UserAuthModalClientCallback: records the commands and cancellations it
// receives and always reports the modal as neither initialised nor destroyed.
class FakeUserAuthModalCallback final : public UserAuthModalClientCallback {
public:
    void SendCommand(uint64_t contextId, const std::string &cmdData) override
    {
        lastContextId = contextId;
        lastCmdData = cmdData;
        ++sendCommandCount;
    }

    bool IsModalInit() override
    {
        return false;
    }

    bool IsModalDestroy() override
    {
        return false;
    }

private:
    void CancelAuthentication(uint64_t contextId, int32_t cancelReason) override
    {
        lastCancelContextId = contextId;
        lastCancelReason = cancelReason;
        ++cancelCount;
    }

public:
    int32_t sendCommandCount = 0;
    uint64_t lastContextId = 0;
    std::string lastCmdData;
    int32_t cancelCount = 0;
    uint64_t lastCancelContextId = 0;
    int32_t lastCancelReason = 0;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // FAKE_USER_AUTH_MODAL_CALLBACK_H
