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

#ifndef IAM_DUMMY_VERIFY_TOKEN_CALLBACK_H
#define IAM_DUMMY_VERIFY_TOKEN_CALLBACK_H

#include <cstdint>
#include <vector>

#include "iverify_token_callback.h"

// Dummy IVerifyTokenCallback: a placeholder so
// the service-side VerifyAuthToken / RedeemScheduledAuthToken paths have a live
// callback to report into. It records nothing; the cases only need the call to
// be made, not what is delivered.

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class DummyVerifyTokenCallback : public IVerifyTokenCallback {
public:
    ErrCode OnVerifyTokenResult(int32_t resultCode, const std::vector<uint8_t> &extraInfo) override
    {
        static_cast<void>(resultCode);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_DUMMY_VERIFY_TOKEN_CALLBACK_H
