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

#include "event_listener_callback_proxy.h"
#include "fake_remote_object.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "user_auth_types.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Drives every EventListenerCallbackProxy method through its failure sides:

constexpr int32_t SEND_FAIL_RESULT = -1;

void FuzzEventListenerCallbackProxyFailurePaths(Parcel &parcel)
{
    std::vector<uint8_t> payload;
    Common::FillFuzzUint8Vector(parcel, payload);

    sptr<IRemoteObject> nullRemote(nullptr);
    sptr<EventListenerCallbackProxy> nullRemoteProxy =
        new (std::nothrow) EventListenerCallbackProxy(nullRemote);
    sptr<FakeRemoteObject> remote = new (std::nothrow) FakeRemoteObject();
    if (remote == nullptr || nullRemoteProxy == nullptr) {
        return;
    }
    sptr<EventListenerCallbackProxy> proxy = new (std::nothrow) EventListenerCallbackProxy(remote);
    if (proxy == nullptr) {
        return;
    }

    IpcAuthSuccessEventInfo successInfo;
    successInfo.callerName = "fuzz.caller";
    successInfo.callerType = parcel.ReadInt32();
    successInfo.isWidgetAuth = (payload.size() & 1) != 0;

    IpcCredChangeEventInfo changeInfo;
    changeInfo.callerName = "fuzz.caller";
    changeInfo.callerType = parcel.ReadInt32();
    changeInfo.credentialId = payload.size();
    changeInfo.lastCredentialId = payload.size() + 1;
    constexpr size_t silentCredChangeBit = 2;
    changeInfo.isSilentCredChange = (payload.size() & silentCredChangeBit) != 0;

    constexpr int32_t roundCount = 2;
    for (int32_t round = 0; round < roundCount; ++round) {
        FakeRemoteObject::ResetAll();
        sptr<EventListenerCallbackProxy> current = proxy;
        if (round == 0) {
            current = nullRemoteProxy;
        } else {
            FakeRemoteObject::sendRequestResult = SEND_FAIL_RESULT;
        }

        (void)current->OnNotifyAuthSuccessEvent(parcel.ReadInt32(), parcel.ReadInt32(), successInfo);
        (void)current->OnNotifyCredChangeEvent(parcel.ReadInt32(), parcel.ReadInt32(),
            parcel.ReadInt32(), changeInfo);
    }
}

IAM_FUZZ_REGISTER(FuzzEventListenerCallbackProxyFailurePaths);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
