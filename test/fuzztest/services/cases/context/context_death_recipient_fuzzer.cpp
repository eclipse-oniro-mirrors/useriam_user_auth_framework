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

// Branch-driven cases for services/context/src/context_death_recipient.cpp.

#define LOG_FILE_ID LOG_FILE_CONTEXT_DEATH_RECIPIENT

#include "context_death_recipient.h"

#include <cstdint>
#include <memory>
#include <vector>

#include "context_callback.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iiam_callback.h"
#include "iremote_object.h"
#include "message_option.h"
#include "message_parcel.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// Local remote object with a fixed AddDeathRecipient verdict, so the success
// and the "AddDeathRecipient failed" arm of the manager both run.
class FuzzRecipientRemoteObject : public IRemoteObject {
public:
    explicit FuzzRecipientRemoteObject(bool acceptRecipient) : IRemoteObject(u"fuzz.userauth.ctxdeath")
    {
        acceptRecipient_ = acceptRecipient;
    }
    ~FuzzRecipientRemoteObject() override = default;

    int32_t GetObjectRefCount() override
    {
        return 1;
    }

    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        static_cast<void>(code);
        static_cast<void>(data);
        static_cast<void>(reply);
        static_cast<void>(option);
        return 0;
    }

    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        static_cast<void>(recipient);
        return acceptRecipient_;
    }

    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        static_cast<void>(recipient);
        return true;
    }

    int Dump(int fd, const std::vector<std::u16string> &args) override
    {
        static_cast<void>(fd);
        static_cast<void>(args);
        return 0;
    }

private:
    bool acceptRecipient_ = true;
};

// IAM callback whose AsObject hands out the object chosen at construction.
class FuzzIamCallback : public IIamCallback {
public:
    explicit FuzzIamCallback(sptr<IRemoteObject> object) : object_(std::move(object)) {}
    ~FuzzIamCallback() override = default;

    int32_t OnResult(int32_t result, const std::vector<uint8_t> &extraInfo) override
    {
        static_cast<void>(result);
        static_cast<void>(extraInfo);
        return 0;
    }

    int32_t OnAcquireInfo(int32_t module, int32_t acquireInfo, const std::vector<uint8_t> &extraInfo) override
    {
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
        return 0;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return object_;
    }

private:
    sptr<IRemoteObject> object_;
};

// Add with a null callback, a null remote object and a rejecting object;
// then the accepting object arms the recipient and Remove walks all arms.
void FuzzContextDeathArms(Parcel &parcel)
{
    IAM_LOGI("start");
    ContextDeathRecipientManager manager;
    std::shared_ptr<ContextCallback> nullCallback(nullptr);
    manager.AddDeathRecipient(nullCallback, parcel.ReadUint64());
    sptr<IIamCallback> nullObjCallback(new (std::nothrow) FuzzIamCallback(nullptr));
    std::shared_ptr<ContextCallback> callback(
        ContextCallback::NewInstance(nullObjCallback, static_cast<OperationType>(1)));
    IF_FALSE_LOGE_AND_RETURN(callback != nullptr);
    manager.AddDeathRecipient(callback, parcel.ReadUint64()); // iamCallback ok, AsObject null arm
    sptr<IIamCallback> rejectCallback(new (std::nothrow) FuzzIamCallback(
        sptr<IRemoteObject>(new (std::nothrow) FuzzRecipientRemoteObject(false))));
    std::shared_ptr<ContextCallback> rejectHolder(
        ContextCallback::NewInstance(rejectCallback, static_cast<OperationType>(1)));
    IF_FALSE_LOGE_AND_RETURN(rejectHolder != nullptr);
    manager.AddDeathRecipient(rejectHolder, parcel.ReadUint64()); // AddDeathRecipient fail arm
    manager.RemoveDeathRecipient(nullCallback); // null callback arm
    manager.RemoveDeathRecipient(callback); // deathRecipient still null arm
    sptr<IIamCallback> acceptCallback(new (std::nothrow) FuzzIamCallback(
        sptr<IRemoteObject>(new (std::nothrow) FuzzRecipientRemoteObject(true))));
    std::shared_ptr<ContextCallback> acceptHolder(
        ContextCallback::NewInstance(acceptCallback, static_cast<OperationType>(1)));
    IF_FALSE_LOGE_AND_RETURN(acceptHolder != nullptr);
    manager.AddDeathRecipient(acceptHolder, parcel.ReadUint64()); // success arm
    manager.RemoveDeathRecipient(acceptHolder); // remove success arm
    manager.RemoveDeathRecipient(acceptHolder); // deathRecipient cleared arm
    IAM_LOGI("end");
}

// The recipient itself: a null remote handle early-returns, a live handle
// cancels the (unknown) context id through the pool.
void FuzzContextDeathFire(Parcel &parcel)
{
    IAM_LOGI("start");
    ContextDeathRecipient recipient(parcel.ReadUint64());
    wptr<IRemoteObject> nullRemote;
    recipient.OnRemoteDied(nullRemote);
    sptr<IRemoteObject> live(new (std::nothrow) FuzzRecipientRemoteObject(true));
    IF_FALSE_LOGE_AND_RETURN(live != nullptr);
    recipient.OnRemoteDied(live);
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzContextDeathArms);
IAM_FUZZ_REGISTER(FuzzContextDeathFire);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
