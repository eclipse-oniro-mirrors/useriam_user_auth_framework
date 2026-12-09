/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Cases for RemoteAuthCallbackManager: add / get / delete / caller-name over
// the token-id keyed callback map, both callback shapes (null AsObject and a
// real object so the death-recipient branch runs) and the death recipient
// itself driven directly through its null and real wptr arms.

#include <cstdint>
#include <string>
#include <vector>

#include "parcel.h"

#include "co_auth_service.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_fuzz_test.h"
#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "iam_logger.h"
#include "remote_auth_callback_manager.h"
#include "iremote_auth_callback.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_REMOTE_AUTH_CALLBACK_MANAGER

#undef private

using namespace std;
using namespace OHOS::UserIam::Common;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

class DummyIRemoteAuthCallback : public IRemoteAuthCallback {
public:
    ErrCode OnGetRemoteAuthWidgetParam(const std::vector<uint8_t> &challenge,
        const sptr<ISetWidgetParamCallback> &setWidgetParamCallback) override
    {
        return SUCCESS;
    }
    ErrCode OnRemoteAuthResult(const std::vector<uint8_t> &challenge, int32_t resultCode,
        const std::vector<uint8_t> &extraInfo) override
    {
        return SUCCESS;
    }
    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

// Same interface, but AsObject hands out a real in-process binder object (the
// CoAuth service ability) so AddRemoteAuthCallback takes the death-recipient
// branch instead of the "object is nullptr" one.
class DummyObjectAuthCallback : public IRemoteAuthCallback {
public:
    ErrCode OnGetRemoteAuthWidgetParam(const std::vector<uint8_t> &challenge,
        const sptr<ISetWidgetParamCallback> &setWidgetParamCallback) override
    {
        return SUCCESS;
    }
    ErrCode OnRemoteAuthResult(const std::vector<uint8_t> &challenge, int32_t resultCode,
        const std::vector<uint8_t> &extraInfo) override
    {
        return SUCCESS;
    }
    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(CoAuthService::GetInstance());
    }
};

void FuzzAddRemoteAuthCallback(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto manager = &RemoteAuthCallbackManager::GetInstance();
    if (manager == nullptr) {
        return;
    }
    uint32_t tokenId = parcel.ReadUint32();
    sptr<DummyIRemoteAuthCallback> callback = nullptr;
    bool hasCallback = parcel.ReadBool();
    if (hasCallback) {
        callback = new (std::nothrow) DummyIRemoteAuthCallback();
    }
    manager->AddRemoteAuthCallback(tokenId, callback);
    manager->DelRemoteAuthCallback(tokenId);
    IAM_LOGI("end");
}

void FuzzDelRemoteAuthCallback(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto manager = &RemoteAuthCallbackManager::GetInstance();
    if (manager == nullptr) {
        return;
    }
    uint32_t tokenId = parcel.ReadUint32();
    sptr<DummyIRemoteAuthCallback> callback = new (std::nothrow) DummyIRemoteAuthCallback();
    if (callback != nullptr) {
        manager->AddRemoteAuthCallback(tokenId, callback);
    }
    manager->DelRemoteAuthCallback(tokenId);
    IAM_LOGI("end");
}

void FuzzGetRemoteAuthCallback(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto manager = &RemoteAuthCallbackManager::GetInstance();
    if (manager == nullptr) {
        return;
    }
    uint32_t tokenId = parcel.ReadUint32();
    sptr<DummyIRemoteAuthCallback> callback = new (std::nothrow) DummyIRemoteAuthCallback();
    if (callback != nullptr) {
        manager->AddRemoteAuthCallback(tokenId, callback);
    }
    auto result = manager->GetRemoteAuthCallback(tokenId);
    static_cast<void>(result);
    manager->DelRemoteAuthCallback(tokenId);
    IAM_LOGI("end");
}

void FuzzGetCallbackDeathRecipientMap(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto manager = &RemoteAuthCallbackManager::GetInstance();
    if (manager == nullptr) {
        return;
    }
    uint32_t tokenId = parcel.ReadUint32();
    sptr<DummyObjectAuthCallback> callback = new (std::nothrow) DummyObjectAuthCallback();
    if (callback != nullptr) {
        (void)manager->AddRemoteAuthCallback(tokenId, callback); // death recipient branch
        (void)manager->AddRemoteAuthCallback(tokenId, callback); // already-register branch
    }
    (void)manager->AddRemoteAuthCallback(tokenId + 1U, nullptr); // nullptr branch
    sptr<IRemoteAuthCallback> result = manager->GetRemoteAuthCallback(tokenId);
    static_cast<void>(result);
    (void)manager->GetRemoteAuthCallback(tokenId + 5U); // not-found branch
    manager->DelRemoteAuthCallback(tokenId);
    IAM_LOGI("end");
}

void FuzzMultipleCallbacks(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto manager = &RemoteAuthCallbackManager::GetInstance();
    if (manager == nullptr) {
        return;
    }
    uint32_t tokenId1 = parcel.ReadUint32();
    uint32_t tokenId2 = parcel.ReadUint32();
    uint32_t tokenId3 = parcel.ReadUint32();
    sptr<DummyObjectAuthCallback> callback1 = new (std::nothrow) DummyObjectAuthCallback();
    sptr<DummyObjectAuthCallback> callback2 = new (std::nothrow) DummyObjectAuthCallback();
    sptr<DummyIRemoteAuthCallback> callback3 = new (std::nothrow) DummyIRemoteAuthCallback();

    if (callback1 != nullptr) {
        manager->AddRemoteAuthCallback(tokenId1, callback1);
    }
    if (callback2 != nullptr) {
        manager->AddRemoteAuthCallback(tokenId2, callback2);
    }
    if (callback3 != nullptr) {
        manager->AddRemoteAuthCallback(tokenId3, callback3);
    }

    auto result1 = manager->GetRemoteAuthCallback(tokenId1);
    auto result2 = manager->GetRemoteAuthCallback(tokenId2);
    auto result3 = manager->GetRemoteAuthCallback(tokenId3);
    static_cast<void>(result1);
    static_cast<void>(result2);
    static_cast<void>(result3);

    manager->DelRemoteAuthCallback(tokenId1);
    manager->DelRemoteAuthCallback(tokenId2);
    manager->DelRemoteAuthCallback(tokenId3);
    IAM_LOGI("end");
}

void FuzzGetRemoteAuthCallerName(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto manager = &RemoteAuthCallbackManager::GetInstance();
    if (manager == nullptr) {
        return;
    }
    uint32_t tokenId = parcel.ReadUint32();
    sptr<DummyObjectAuthCallback> callback = new (std::nothrow) DummyObjectAuthCallback();
    if (callback != nullptr) {
        manager->AddRemoteAuthCallback(tokenId, callback);
    }
    auto result = manager->GetRemoteAuthCallerName(tokenId);
    static_cast<void>(result);
    manager->DelRemoteAuthCallback(tokenId);
    IAM_LOGI("end");
}

// Death recipient driven directly: the null-wptr arm logs and returns, the
// real-wptr arm deletes the entry through the manager singleton; deleting the
// same token twice exercises both map states of DelRemoteAuthCallback.
void FuzzDeathRecipientFlow(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto manager = &RemoteAuthCallbackManager::GetInstance();
    uint32_t tokenId = parcel.ReadUint32();
    sptr<DummyObjectAuthCallback> callback = new (std::nothrow) DummyObjectAuthCallback();
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    (void)manager->AddRemoteAuthCallback(tokenId, callback);
    RemoteAuthCallbackManager::RemoteAuthCallbackDeathRecipient recipient(tokenId);
    wptr<IRemoteObject> nullRemote;
    recipient.OnRemoteDied(nullRemote);
    sptr<IRemoteObject> object = callback->AsObject();
    if (object != nullptr) {
        wptr<IRemoteObject> realRemote(object);
        recipient.OnRemoteDied(realRemote);
    }
    manager->DelRemoteAuthCallback(tokenId); // possibly already gone: no-map arm
    IAM_LOGI("end");
}

// Delete-path arms: a null-AsObject callback deletes without touching the
// death map, a real-object callback runs the RemoveDeathRecipient arm, a
// second delete takes the no-entry arm, and the caller-name lookup returns
// the stored name for a registered token.
void FuzzCallbackManagerDeleteArms(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto manager = &RemoteAuthCallbackManager::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(manager != nullptr);
    const uint32_t nullToken = parcel.ReadUint32();
    const uint32_t realToken = nullToken + 1U;
    sptr<DummyIRemoteAuthCallback> nullObject = new (std::nothrow) DummyIRemoteAuthCallback();
    IF_FALSE_LOGE_AND_RETURN(nullObject != nullptr);
    (void)manager->AddRemoteAuthCallback(nullToken, nullObject); // AsObject null: no death entry
    (void)manager->AddRemoteAuthCallback(nullToken, nullObject); // already-register arm
    manager->DelRemoteAuthCallback(nullToken); // null AsObject arm inside delete
    manager->DelRemoteAuthCallback(nullToken); // callbackMap_ no-entry arm
    sptr<DummyObjectAuthCallback> realObject = new (std::nothrow) DummyObjectAuthCallback();
    IF_FALSE_LOGE_AND_RETURN(realObject != nullptr);
    (void)manager->AddRemoteAuthCallback(realToken, realObject); // death recipient emplace + AddDeathRecipient
    (void)manager->GetRemoteAuthCallerName(realToken); // caller name found arm
    manager->DelRemoteAuthCallback(realToken); // RemoveDeathRecipient arm + erase
    (void)manager->GetRemoteAuthCallback(realToken); // not-found arm after delete
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzCallbackManagerDeleteArms);
IAM_FUZZ_REGISTER(FuzzAddRemoteAuthCallback);
IAM_FUZZ_REGISTER(FuzzDelRemoteAuthCallback);
IAM_FUZZ_REGISTER(FuzzGetRemoteAuthCallback);
IAM_FUZZ_REGISTER(FuzzGetCallbackDeathRecipientMap);
IAM_FUZZ_REGISTER(FuzzMultipleCallbacks);
IAM_FUZZ_REGISTER(FuzzGetRemoteAuthCallerName);
IAM_FUZZ_REGISTER(FuzzDeathRecipientFlow);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
