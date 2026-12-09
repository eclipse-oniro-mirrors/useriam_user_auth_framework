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
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "idm_get_cred_info_callback_proxy.h"
#include "user_auth_types.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Drives IdmGetCredInfoCallbackProxy::OnCredentialInfos through its failure

constexpr int32_t SEND_FAIL_RESULT = -1;

void FuzzIdmGetCredInfoCallbackProxyFailurePaths(Parcel &parcel)
{
    sptr<IRemoteObject> nullRemote(nullptr);
    sptr<IdmGetCredInfoCallbackProxy> nullRemoteProxy =
        new (std::nothrow) IdmGetCredInfoCallbackProxy(nullRemote);
    sptr<FakeRemoteObject> remote = new (std::nothrow) FakeRemoteObject();
    if (remote == nullptr || nullRemoteProxy == nullptr) {
        return;
    }
    sptr<IdmGetCredInfoCallbackProxy> proxy = new (std::nothrow) IdmGetCredInfoCallbackProxy(remote);
    if (proxy == nullptr) {
        return;
    }

    IpcCredentialInfo credInfo;
    credInfo.authType = parcel.ReadInt32();
    credInfo.pinType = parcel.ReadInt32();
    credInfo.credentialId = parcel.ReadUint64();
    credInfo.templateId = parcel.ReadUint64();
    credInfo.isAbandoned = false;
    credInfo.validityPeriod = parcel.ReadInt64();

    std::vector<IpcCredentialInfo> emptyList;
    constexpr size_t infoListSize = 2;
    std::vector<IpcCredentialInfo> infoList(infoListSize, credInfo);

    constexpr int32_t roundCount = 2;
    for (int32_t round = 0; round < roundCount; ++round) {
        FakeRemoteObject::ResetAll();
        sptr<IdmGetCredInfoCallbackProxy> current = proxy;
        if (round == 0) {
            current = nullRemoteProxy;
        } else {
            FakeRemoteObject::sendRequestResult = SEND_FAIL_RESULT;
        }

        (void)current->OnCredentialInfos(ResultCode::SUCCESS, emptyList);
        (void)current->OnCredentialInfos(ResultCode::FAIL, infoList);
    }
}

IAM_FUZZ_REGISTER(FuzzIdmGetCredInfoCallbackProxyFailurePaths);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
