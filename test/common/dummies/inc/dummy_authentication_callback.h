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

#ifndef IAM_DUMMY_AUTHENTICATION_CALLBACK_H
#define IAM_DUMMY_AUTHENTICATION_CALLBACK_H

#include <cstdint>
#include <string>

#include "attributes.h"
#include "user_auth_client_callback.h"

// Dummy AuthenticationCallback: records
// nothing; the cases only need the dispatch to happen.

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class DummyAuthenticationCallback : public AuthenticationCallback {
public:
    virtual ~DummyAuthenticationCallback() = default;

    void OnAcquireInfo(int32_t module, uint32_t acquireInfo, const Attributes &extraInfo) override
    {
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
    }

    void OnResult(int32_t result, const Attributes &extraInfo) override
    {
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_DUMMY_AUTHENTICATION_CALLBACK_H
