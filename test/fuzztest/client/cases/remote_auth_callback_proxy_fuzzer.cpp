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
#include "fake_set_widget_param_callback_stub.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "imodal_callback.h"
#include "iset_widget_param_callback.h"
#include "remote_auth_callback_proxy.h"
#include "user_auth_types.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Drives every RemoteAuthCallbackProxy method through its failure sides: a

// Callback used only as a marshalling argument: AsObject() returning null
// fails the proxy's WriteRemoteObject side.
class NullObjectWidgetParamCallback final : public ISetWidgetParamCallback {
public:
    ~NullObjectWidgetParamCallback() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }

    ErrCode OnSetRemoteAuthWidgetParam(
        const IpcWidgetParamInner &ipcWidgetParamInner, const sptr<IModalCallback> &modalCallback) override
    {
        static_cast<void>(ipcWidgetParamInner);
        static_cast<void>(modalCallback);
        return ERR_OK;
    }
};

constexpr int32_t SEND_FAIL_RESULT = -1;

void FuzzRemoteAuthCallbackProxyFailurePaths(Parcel &parcel)
{
    std::vector<uint8_t> challenge;
    Common::FillFuzzUint8Vector(parcel, challenge);
    std::vector<uint8_t> extraInfo;
    Common::FillFuzzUint8Vector(parcel, extraInfo);

    sptr<ISetWidgetParamCallback> callback = new (std::nothrow) FakeSetWidgetParamCallbackStub();
    sptr<ISetWidgetParamCallback> nullObjectCallback = new (std::nothrow) NullObjectWidgetParamCallback();
    sptr<IRemoteObject> nullRemote(nullptr);
    sptr<RemoteAuthCallbackProxy> nullRemoteProxy = new (std::nothrow) RemoteAuthCallbackProxy(nullRemote);
    sptr<FakeRemoteObject> remote = new (std::nothrow) FakeRemoteObject();
    if (remote == nullptr || nullRemoteProxy == nullptr || nullObjectCallback == nullptr || callback == nullptr) {
        return;
    }
    sptr<RemoteAuthCallbackProxy> proxy = new (std::nothrow) RemoteAuthCallbackProxy(remote);
    if (proxy == nullptr) {
        return;
    }

    constexpr int32_t roundCount = 2;
    for (int32_t round = 0; round < roundCount; ++round) {
        FakeRemoteObject::ResetAll();
        sptr<RemoteAuthCallbackProxy> current = proxy;
        if (round == 0) {
            current = nullRemoteProxy;
        } else {
            FakeRemoteObject::sendRequestResult = SEND_FAIL_RESULT;
        }

        (void)current->OnGetRemoteAuthWidgetParam(challenge, callback);
        (void)current->OnRemoteAuthResult(challenge, parcel.ReadInt32(), extraInfo);
    }

    // OnGetRemoteAuthWidgetParam's own argument failure sides.
    FakeRemoteObject::ResetAll();
    (void)proxy->OnGetRemoteAuthWidgetParam(challenge, nullptr);
    (void)proxy->OnGetRemoteAuthWidgetParam(challenge, nullObjectCallback);
}

IAM_FUZZ_REGISTER(FuzzRemoteAuthCallbackProxyFailurePaths);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
