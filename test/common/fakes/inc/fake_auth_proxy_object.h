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

// Fake remote object the fake system ability manager hands out: it reports

#ifndef FAKE_AUTH_PROXY_OBJECT_H
#define FAKE_AUTH_PROXY_OBJECT_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <mutex>
#include <vector>

#include "fuzz_env.h"
#include "immortal_storage.h"
#include "iremote_object.h"
#include "message_parcel.h"

namespace OHOS {

// Replays the SA status callbacks of every listener the fake system ability
// manager captured: each listener gets a call with its own SA id and one with
// a non-matching id, so the matching body and the early-return arm both run.
void FireClientSystemAbilityStatus(bool isAdd);

// Drops the captured SA listeners (post-dispatch cleanup).
void ClearClientSystemAbilityListeners();

// One-shot deterministic fault knobs for the cov cases: arm one before a
void ArmNextSendRequestFailure();
// The next SendRequest succeeds but its reply carries a non-SUCCESS errCode.
void ArmNextSendRequestErrCode();
// The next AddDeathRecipient is rejected (the client GetProxy "add death
// recipient fail" arm).
void ArmNextAddDeathRecipientFailure();
// The next SA lookup (GetSystemAbility / CheckSystemAbility) returns null
// once (the client GetProxy "proxy is nullptr" arm). Defined in
// fake_system_ability_manager_client.cpp next to the fake manager.
void ArmNextSaLookupNull();

class FakeAuthProxyObject : public IRemoteObject {
public:
    FakeAuthProxyObject() : IRemoteObject(u"fake.userauth.client") {}

    ~FakeAuthProxyObject() override
    {
        std::lock_guard<std::mutex> lock(RegistryMutex());
        auto &recipients = DeathRecipients();
        recipients.erase(std::remove_if(recipients.begin(), recipients.end(),
            [this](const std::pair<wptr<IRemoteObject>, sptr<DeathRecipient>> &entry) {
                return entry.first.GetRefPtr() == static_cast<IRemoteObject *>(this);
            }),
            recipients.end());
    }

    int32_t GetObjectRefCount() override
    {
        return 1;
    }

    // True so the generated proxies wrap this object and the client GetProxy
    // helpers register death recipients on it, exactly like on a real device.
    bool IsProxyObject() const override
    {
        return true;
    }

    int SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        static_cast<void>(code);
        static_cast<void>(data);
        static_cast<void>(option);
        bool sendFailure;
        bool sendErrCode;
        {
            std::lock_guard<std::mutex> lock(RegistryMutex());
            sendFailure = ConsumeKnob(SendRequestFailureArmed());
            sendErrCode = sendFailure ? false : ConsumeKnob(SendRequestErrCodeArmed());
        }
        if (sendFailure) {
            return -1; // transport-level IPC error, no reply parsing
        }
        auto &env = UserIam::Common::FuzzEnv::Current();
        if (sendErrCode) {
            reply.WriteInt32(syncReplyErrCode);
            WriteSmallReply(env, reply);
            return 0;
        }
        if (!env.HasBytes()) {
            reply.WriteInt32(0); // SUCCESS; downstream parsing covers zero-value paths
            return 0;
        }
        constexpr auto sendErrorChanceDen = 5;
        if (env.ConsumeChance(1, sendErrorChanceDen)) {
            constexpr auto ipcErrorCodeMax = 1000;
            return -env.ConsumeInRange<uint32_t>(1, ipcErrorCodeMax, 1); // SendRequest-level IPC error
        }
        constexpr auto maxResultCode = 75;
        reply.WriteInt32(env.ConsumeResultCode(maxResultCode));
        WriteSmallReply(env, reply);
        return 0;
    }

    bool AddDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        auto &env = UserIam::Common::FuzzEnv::Current();
        constexpr auto addRecipientFailChanceDen = 5;
        if (env.ConsumeChance(1, addRecipientFailChanceDen)) {
            return false;
        }
        std::lock_guard<std::mutex> lock(RegistryMutex());
        if (ConsumeKnob(AddDeathRecipientFailureArmed())) {
            return false;
        }
        auto &recipients = DeathRecipients();
        for (const auto &entry : recipients) {
            // Keep the registry deduplicated: re-registering the same
            // recipient on the same object must not grow it (the registries
            // now survive across dispatches), nor fire that recipient twice.
            if (entry.first.GetRefPtr() == static_cast<IRemoteObject *>(this) &&
                entry.second.GetRefPtr() == recipient.GetRefPtr()) {
                return true;
            }
        }
        // Full: the new recipient is not stored. The registry survives across
        // dispatches and the client singletons register only once, so emptying
        // it here would silence them for the rest of the run.
        if (recipients.size() >= maxRecipients) {
            return true;
        }
        recipients.emplace_back(wptr<IRemoteObject>(this), recipient);
        return true;
    }

    bool RemoveDeathRecipient(const sptr<DeathRecipient> &recipient) override
    {
        std::lock_guard<std::mutex> lock(RegistryMutex());
        auto &recipients = DeathRecipients();
        recipients.erase(std::remove_if(recipients.begin(), recipients.end(),
            [&recipient](const std::pair<wptr<IRemoteObject>, sptr<DeathRecipient>> &entry) {
                return entry.second.GetRefPtr() == recipient.GetRefPtr();
            }),
            recipients.end());
        return true;
    }

    int Dump(int fd, const std::vector<std::u16string> &args) override
    {
        static_cast<void>(fd);
        static_cast<void>(args);
        return 0;
    }

    // Fires every stored recipient's OnRemoteDied on a copy, so recipients
    // that reset their proxy during the fire (and thus remove themselves from
    // the registry) do not invalidate the iteration.
    static void FireAllDeathRecipients()
    {
        std::decay_t<decltype(DeathRecipients())> recipients;
        {
            std::lock_guard<std::mutex> lock(RegistryMutex());
            recipients = DeathRecipients();
        }
        for (const auto &entry : recipients) {
            entry.second->OnRemoteDied(entry.first);
        }
    }

    static void ClearDeathRecipients()
    {
        std::lock_guard<std::mutex> lock(RegistryMutex());
        DeathRecipients().clear();
    }

    // One-shot fault knobs, exposed as free functions (see declarations above).
    friend void ArmNextSendRequestFailure();
    friend void ArmNextSendRequestErrCode();
    friend void ArmNextAddDeathRecipientFailure();

private:
    static constexpr size_t maxRecipients = 32;
    // Reply errCode of the armed errCode fault: ResultCode::FAIL, so every
    // "service call return fail" arm of the client implementations runs.
    static constexpr int32_t syncReplyErrCode = 1;

    // The weak handle keeps the recipient-list alive without extending the
    // object's lifetime; a promote that fails means the object is gone.
    static std::vector<std::pair<wptr<IRemoteObject>, sptr<DeathRecipient>>> &DeathRecipients()
    {
        return OHOS::UserIam::UserAuth::Immortal<std::vector<std::pair<wptr<IRemoteObject>, sptr<DeathRecipient>>>>();
    }

    // Serializes the recipient registry and the one-shot knobs: client fakes
    // run on real IPC threads, so callers can race despite the fuzz runner.
    static std::mutex &RegistryMutex()
    {
        static std::mutex mutex;
        return mutex;
    }

    // One-shot knob flags. Function-local statics (one instance for all
    // Translation Units that include this header), armed per dispatch by the
    // cov cases and consumed by the next matching call.
    static bool &SendRequestFailureArmed()
    {
        static bool armed = false;
        return armed;
    }

    static bool &SendRequestErrCodeArmed()
    {
        static bool armed = false;
        return armed;
    }

    static bool &AddDeathRecipientFailureArmed()
    {
        static bool armed = false;
        return armed;
    }

    // Caller must hold RegistryMutex().
    static bool ConsumeKnob(bool &flag)
    {
        if (!flag) {
            return false;
        }
        flag = false;
        return true;
    }

    // Bounded values after the errCode: proxies that read more than the error
    // code get small ints (any vector length they read stays in 0..2) or
    // empty strings, so reply parsing can never over-allocate.
    static void WriteSmallReply(UserIam::Common::FuzzEnv &env, MessageParcel &reply)
    {
        constexpr auto smallReplyValueMax = 2;
        (void)reply.WriteInt32(env.ConsumeInRange<int32_t>(0, smallReplyValueMax, 0));
        (void)reply.WriteInt32(env.ConsumeInRange<int32_t>(0, smallReplyValueMax, 0));
        (void)reply.WriteUint64(env.ConsumeInRange<uint64_t>(0, smallReplyValueMax, 0));
        (void)reply.WriteUint8(env.ConsumeBool() ? 1U : 0U);
        (void)reply.WriteString16(u"");
    }
};

inline void ArmNextSendRequestFailure()
{
    std::lock_guard<std::mutex> lock(FakeAuthProxyObject::RegistryMutex());
    FakeAuthProxyObject::SendRequestFailureArmed() = true;
}

inline void ArmNextSendRequestErrCode()
{
    std::lock_guard<std::mutex> lock(FakeAuthProxyObject::RegistryMutex());
    FakeAuthProxyObject::SendRequestErrCodeArmed() = true;
}

inline void ArmNextAddDeathRecipientFailure()
{
    std::lock_guard<std::mutex> lock(FakeAuthProxyObject::RegistryMutex());
    FakeAuthProxyObject::AddDeathRecipientFailureArmed() = true;
}
} // namespace OHOS

#endif // FAKE_AUTH_PROXY_OBJECT_H
