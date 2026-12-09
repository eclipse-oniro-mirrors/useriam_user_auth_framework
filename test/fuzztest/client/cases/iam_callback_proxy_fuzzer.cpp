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

#include <cstdint>
#include <vector>

#include <message_option.h>
#include <message_parcel.h>
#include <parcel.h>
#include <refbase.h>

#include "fake_remote_object.h"
#include "fuzz_registry.h"
#include "iam_callback_proxy.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Drives every IamCallbackProxy method through its failure sides: a proxy
// whose remote is null (Remote() nullptr branch) and a remote whose
// SendRequest returns an error; extraInfo is fuzz-filled.

constexpr int32_t SEND_FAIL_RESULT = -1;

void FuzzIamCallbackProxyFailurePaths(Parcel &parcel)
{
    std::vector<uint8_t> extraInfo;
    Common::FillFuzzUint8Vector(parcel, extraInfo);

    sptr<IRemoteObject> nullRemote(nullptr);
    sptr<IamCallbackProxy> nullRemoteProxy = new (std::nothrow) IamCallbackProxy(nullRemote);
    sptr<FakeRemoteObject> remote = new (std::nothrow) FakeRemoteObject();
    if (remote == nullptr || nullRemoteProxy == nullptr) {
        return;
    }
    sptr<IamCallbackProxy> proxy = new (std::nothrow) IamCallbackProxy(remote);
    if (proxy == nullptr) {
        return;
    }

    constexpr int32_t roundCount = 2;
    for (int32_t round = 0; round < roundCount; ++round) {
        FakeRemoteObject::ResetAll();
        sptr<IamCallbackProxy> current = proxy;
        if (round == 0) {
            current = nullRemoteProxy;
        } else {
            FakeRemoteObject::sendRequestResult = SEND_FAIL_RESULT;
        }

        (void)current->OnResult(ResultCode::SUCCESS, extraInfo);
        (void)current->OnResult(ResultCode::FAIL, extraInfo);
        (void)current->OnAcquireInfo(parcel.ReadInt32(), parcel.ReadInt32(), extraInfo);
    }
}

IAM_FUZZ_REGISTER(FuzzIamCallbackProxyFailurePaths);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
