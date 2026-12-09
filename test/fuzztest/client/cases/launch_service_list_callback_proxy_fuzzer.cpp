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
#include "launch_service_list_callback_proxy.h"
#include "user_auth_types.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Drives LaunchServiceListCallbackProxy::OnLaunchServiceListResult through

constexpr int32_t SEND_FAIL_RESULT = -1;

void FuzzLaunchServiceListCallbackProxyFailurePaths(Parcel &parcel)
{
    sptr<IRemoteObject> nullRemote(nullptr);
    sptr<LaunchServiceListCallbackProxy> nullRemoteProxy =
        new (std::nothrow) LaunchServiceListCallbackProxy(nullRemote);
    sptr<FakeRemoteObject> remote = new (std::nothrow) FakeRemoteObject();
    if (remote == nullptr || nullRemoteProxy == nullptr) {
        return;
    }
    sptr<LaunchServiceListCallbackProxy> proxy = new (std::nothrow) LaunchServiceListCallbackProxy(remote);
    if (proxy == nullptr) {
        return;
    }

    IpcLaunchServiceFlatInfo info;
    info.uid = parcel.ReadInt32();
    info.serviceKey.serviceName = "fuzz.service";
    info.serviceKey.moduleName = "fuzz.module";
    info.bundleInfo.ownerBundleName = "fuzz.bundle";
    info.bundleInfo.appIndex = parcel.ReadInt32();
    info.bundleInfo.appIdentifier = "fuzz.identifier";
    info.serviceInfo.serviceType = parcel.ReadInt32();
    info.serviceInfo.additionalInfo = "fuzz.additional";
    info.activeState = parcel.ReadInt32();
    info.isForbidden = false;
    info.launchServiceSize = static_cast<uint32_t>(parcel.ReadUint32());

    std::vector<IpcLaunchServiceFlatInfo> emptyList;
    constexpr size_t infoListSize = 2;
    std::vector<IpcLaunchServiceFlatInfo> infoList(infoListSize, info);

    constexpr int32_t roundCount = 2;
    for (int32_t round = 0; round < roundCount; ++round) {
        FakeRemoteObject::ResetAll();
        sptr<LaunchServiceListCallbackProxy> current = proxy;
        if (round == 0) {
            current = nullRemoteProxy;
        } else {
            FakeRemoteObject::sendRequestResult = SEND_FAIL_RESULT;
        }

        (void)current->OnLaunchServiceListResult(ResultCode::SUCCESS, emptyList);
        (void)current->OnLaunchServiceListResult(ResultCode::FAIL, infoList);
    }
}

IAM_FUZZ_REGISTER(FuzzLaunchServiceListCallbackProxyFailurePaths);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
