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

// Link-time stand-in for the account authorization SDK: mirrors the test
// device, where the authorization service IPC fails, so the binaries stop
// referencing libauthorization_innerkits. The out-of-line Parcelable
// definitions keep the option vtable local.

#include "authorization_client.h"

namespace OHOS {
namespace AccountSA {
namespace {
// Any non-ERR_OK ErrCode, like the IPC error path.
constexpr ErrCode AUTHORIZATION_FAIL_CODE = 1;
} // namespace

AuthorizationClient &AuthorizationClient::GetInstance()
{
    static AuthorizationClient instance;
    return instance;
}

AuthorizationClient::AuthorizationClient() {}

AuthorizationClient::~AuthorizationClient() {}

ErrCode AuthorizationClient::AcquireAuthorization(const std::string &privilege,
    const AcquireAuthorizationOptions &options, const std::shared_ptr<AuthorizationCallback> &callback)
{
    (void)privilege;
    (void)options;
    (void)callback;
    return AUTHORIZATION_FAIL_CODE;
}

bool AcquireAuthorizationOptions::Marshalling(Parcel &parcel) const
{
    (void)parcel;
    return false;
}

AcquireAuthorizationOptions::~AcquireAuthorizationOptions() {}
} // namespace AccountSA
} // namespace OHOS
