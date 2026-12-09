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

#ifndef IAM_DUMMY_AUTH_MODAL_CLIENT_CALLBACK_H
#define IAM_DUMMY_AUTH_MODAL_CLIENT_CALLBACK_H

#include <cstdint>
#include <string>

#include "user_auth_modal_client_callback.h"

// Dummy UserAuthModalClientCallback. It
// records nothing; the cases only need the dispatch to happen.
//
// IsModalInit() answers false on purpose: UserAuthCallbackService::OnResult /
// OnAcquireInfo usleep(100ms / 300ms) while a modal is "init and not
// destroyed". Returning false keeps those sleeps out of the fuzz process (the
// sleep arms stay uncovered by design).

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class DummyAuthModalClientCallback : public UserAuthModalClientCallback {
public:
    virtual ~DummyAuthModalClientCallback() = default;

    void SendCommand(uint64_t contextId, const std::string &cmdData) override
    {
        static_cast<void>(contextId);
        static_cast<void>(cmdData);
    }

    bool IsModalInit() override
    {
        return false;
    }

    bool IsModalDestroy() override
    {
        return true;
    }

    void CancelAuthentication(uint64_t contextId, int32_t cancelReason) override
    {
        static_cast<void>(contextId);
        static_cast<void>(cancelReason);
    }
};

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_DUMMY_AUTH_MODAL_CLIENT_CALLBACK_H
