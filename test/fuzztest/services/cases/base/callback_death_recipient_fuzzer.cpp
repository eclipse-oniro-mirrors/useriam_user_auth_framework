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

// Branch-driven cases for services/base/src/callback_death_recipient.cpp.

#define LOG_FILE_ID LOG_FILE_CALLBACK_DEATH_RECIPIENT

#include "callback_death_recipient.h"

#include <cstdint>
#include <utility>
#include <vector>

#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "iremote_object.h"
#include "message_option.h"
#include "message_parcel.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// In-process remote object whose AddDeathRecipient verdict the case controls.
class FuzzDeathRemoteObject : public IRemoteObject {
public:
    explicit FuzzDeathRemoteObject(bool acceptRecipient) : IRemoteObject(u"fuzz.userauth.death")
    {
        acceptRecipient_ = acceptRecipient;
    }
    ~FuzzDeathRemoteObject() override = default;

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

void FuzzDeathRecipientRegister(Parcel &parcel)
{
    IAM_LOGI("start");
    sptr<IRemoteObject> nullObj(nullptr);
    sptr<IRemoteObject> accepting(new (std::nothrow) FuzzDeathRemoteObject(true));
    sptr<IRemoteObject> rejecting(new (std::nothrow) FuzzDeathRemoteObject(false));
    IF_FALSE_LOGE_AND_RETURN(accepting != nullptr && rejecting != nullptr);
    (void)CallbackDeathRecipient::Register(nullObj, []() {});
    (void)CallbackDeathRecipient::Register(accepting, nullptr);
    sptr<CallbackDeathRecipient> recipient = CallbackDeathRecipient::Register(accepting, []() {
        IAM_LOGI("death cleanup ran");
    });
    IF_FALSE_LOGE_AND_RETURN(recipient != nullptr);
    sptr<CallbackDeathRecipient> rejected = CallbackDeathRecipient::Register(rejecting, []() {});
    IF_FALSE_LOGE_AND_RETURN(rejected == nullptr);
    recipient->OnRemoteDied(accepting);
    wptr<IRemoteObject> nullRemote;
    recipient->OnRemoteDied(nullRemote);
    DrainPendingTasks();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzDeathRecipientRegister);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
