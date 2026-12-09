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

// Fuzz-side replacement for system_ability_manager_client.cpp (the dummy sibling is

#include "iservice_registry.h"

#include <algorithm>
#include <list>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "fake_auth_proxy_object.h"
#include "fuzz_env.h"
#include "immortal_storage.h"

namespace OHOS {
namespace {
constexpr auto SA_LOOKUP_NULL_CHANCE_DEN = 5;

// SA status listeners captured by SubscribeSystemAbility, so the fuzz cases
// can replay their add/remove callbacks (see FireClientSystemAbilityStatus).
std::vector<std::pair<int32_t, sptr<ISystemAbilityStatusChange>>> &SaListeners()
{
    return OHOS::UserIam::UserAuth::Immortal<std::vector<std::pair<int32_t, sptr<ISystemAbilityStatusChange>>>>();
}

constexpr size_t MAX_SA_LISTENERS = 32;

// One-shot knob: the next SA lookup returns null so the "proxy is nullptr"
// arms of the client GetProxy helpers run without env bytes (short seeds
// leave the FuzzEnv cursor empty, so the chance-based fault never fires).
bool &SaLookupNullArmed()
{
    static bool armed = false;
    return armed;
}

bool ConsumeSaLookupKnob()
{
    if (!SaLookupNullArmed()) {
        return false;
    }
    SaLookupNullArmed() = false;
    return true;
}

class FakeSystemAbilityManager : public ISystemAbilityManager {
public:
    ~FakeSystemAbilityManager() override = default;

    virtual std::vector<std::u16string> ListSystemAbilities(unsigned int dumpFlags = DUMP_FLAG_PRIORITY_ALL) override
    {
        return {};
    }

    // Hands out the in-process fake; ~20% of env-armed lookups return null so
    // the "proxy is nullptr" arms of the client GetProxy helpers run, and the
    // one-shot knob does the same deterministically when armed.
    virtual sptr<IRemoteObject> GetSystemAbility(int32_t systemAbilityId) override
    {
        if (ConsumeSaLookupKnob() || UserIam::Common::FuzzEnv::Current().ConsumeChance(1, SA_LOOKUP_NULL_CHANCE_DEN)) {
            return nullptr;
        }
        return sptr<IRemoteObject>(new (std::nothrow) FakeAuthProxyObject());
    }

    virtual sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId) override
    {
        if (ConsumeSaLookupKnob() || UserIam::Common::FuzzEnv::Current().ConsumeChance(1, SA_LOOKUP_NULL_CHANCE_DEN)) {
            return nullptr;
        }
        return sptr<IRemoteObject>(new (std::nothrow) FakeAuthProxyObject());
    }

    int32_t RemoveSystemAbility(int32_t systemAbilityId) override
    {
        return 0;
    }

    // Stores the listener for FireClientSystemAbilityStatus; ~20% of armed
    int32_t SubscribeSystemAbility(int32_t systemAbilityId, const sptr<ISystemAbilityStatusChange>& listener) override
    {
        constexpr auto saSubscribeFailChanceDen = 5;
        if (UserIam::Common::FuzzEnv::Current().ConsumeChance(1, saSubscribeFailChanceDen)) {
            return -1;
        }
        auto &listeners = SaListeners();
        for (const auto &entry : listeners) {
            if (entry.first == systemAbilityId && entry.second.GetRefPtr() == listener.GetRefPtr()) {
                return 0;
            }
        }
        // Full: the new listener is not stored. The registry survives across
        // dispatches and the long-lived client singletons register only once,
        // so emptying it here would silence them for the rest of the run.
        if (listeners.size() >= MAX_SA_LISTENERS) {
            return 0;
        }
        listeners.emplace_back(systemAbilityId, listener);
        return 0;
    }

    int32_t UnSubscribeSystemAbility(int32_t systemAbilityId, const sptr<ISystemAbilityStatusChange>& listener) override
    {
        auto &listeners = SaListeners();
        listeners.erase(std::remove_if(listeners.begin(), listeners.end(),
            [&listener](const std::pair<int32_t, sptr<ISystemAbilityStatusChange>> &entry) {
                return entry.second.GetRefPtr() == listener.GetRefPtr();
            }),
            listeners.end());
        return 0;
    }

    virtual sptr<IRemoteObject> GetSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override
    {
        return nullptr;
    }

    virtual sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override
    {
        return nullptr;
    }

    int32_t AddOnDemandSystemAbilityInfo(int32_t systemAbilityId,
        const std::u16string& localAbilityManagerName) override
    {
        return 0;
    }

    virtual sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId, bool& isExist) override
    {
        return nullptr;
    }

    int32_t AddSystemAbility(int32_t systemAbilityId, const sptr<IRemoteObject>& ability,
        const SAExtraProp& extraProp = SAExtraProp(false, DUMP_FLAG_PRIORITY_DEFAULT, u"", u"")) override
    {
        return 0;
    }

    int32_t AddSystemProcess(const std::u16string& procName, const sptr<IRemoteObject>& procObject) override
    {
        return 0;
    }

    virtual sptr<IRemoteObject> LoadSystemAbility(int32_t systemAbilityId, int32_t timeout) override
    {
        return nullptr;
    }

    int32_t LoadSystemAbility(int32_t systemAbilityId, const sptr<ISystemAbilityLoadCallback>& callback) override
    {
        return 0;
    }

    int32_t LoadSystemAbility(int32_t systemAbilityId, const std::string& deviceId,
        const sptr<ISystemAbilityLoadCallback>& callback) override
    {
        return 0;
    }

    int32_t UnloadSystemAbility(int32_t systemAbilityId) override
    {
        return 0;
    }

    int32_t CancelUnloadSystemAbility(int32_t systemAbilityId) override
    {
        return 0;
    }

    int32_t UnloadAllIdleSystemAbility() override
    {
        return 0;
    }

    int32_t GetSystemProcessInfo(int32_t systemAbilityId, SystemProcessInfo& systemProcessInfo) override
    {
        return 0;
    }

    int32_t GetRunningSystemProcess(std::list<SystemProcessInfo>& systemProcessInfos) override
    {
        return 0;
    }

    int32_t SubscribeSystemProcess(const sptr<ISystemProcessStatusChange>& listener) override
    {
        return 0;
    }

    int32_t SendStrategy(int32_t type, std::vector<int32_t>& systemAbilityIds, int32_t level,
        std::string& action) override
    {
        return 0;
    }

    int32_t UnSubscribeSystemProcess(const sptr<ISystemProcessStatusChange>& listener) override
    {
        return 0;
    }

    int32_t GetExtensionSaIds(const std::string& extension, std::vector<int32_t> &saIds) override
    {
        return 0;
    }

    int32_t GetExtensionRunningSaList(const std::string& extension, std::vector<sptr<IRemoteObject>>& saList) override
    {
        return 0;
    }

    int32_t GetRunningSaExtensionInfoList(const std::string& extension, std::vector<SaExtensionInfo>& infoList) override
    {
        return 0;
    }

    int32_t GetCommonEventExtraDataIdlist(int32_t saId, std::vector<int64_t>& extraDataIdList,
        const std::string& eventName = "") override
    {
        return 0;
    }

    int32_t GetOnDemandReasonExtraData(int64_t extraDataId, MessageParcel& extraDataParcel) override
    {
        return 0;
    }

    int32_t GetOnDemandPolicy(int32_t systemAbilityId, OnDemandPolicyType type,
        std::vector<SystemAbilityOnDemandEvent>& abilityOnDemandEvents) override
    {
        return 0;
    }

    int32_t UpdateOnDemandPolicy(int32_t systemAbilityId, OnDemandPolicyType type,
        const std::vector<SystemAbilityOnDemandEvent>& abilityOnDemandEvents) override
    {
        return 0;
    }

    int32_t GetOnDemandSystemAbilityIds(std::vector<int32_t>& systemAbilityIds) override
    {
        return 0;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }
};

sptr<ISystemAbilityManager> g_fakeSystemAbilityManager =
    sptr<ISystemAbilityManager>(new (std::nothrow) FakeSystemAbilityManager());
} // namespace

// Replays every captured SA listener's add/remove callback: once with the SA
void FireClientSystemAbilityStatus(bool isAdd)
{
    constexpr auto unmatchedSaIdShift = 100;
    auto listeners = SaListeners();
    for (const auto &entry : listeners) {
        int32_t otherId = entry.first + unmatchedSaIdShift;
        if (isAdd) {
            entry.second->OnAddSystemAbility(entry.first, "fuzz-dev");
            entry.second->OnAddSystemAbility(otherId, "fuzz-dev");
        } else {
            entry.second->OnRemoveSystemAbility(entry.first, "fuzz-dev");
            entry.second->OnRemoveSystemAbility(otherId, "fuzz-dev");
        }
    }
}

void ClearClientSystemAbilityListeners()
{
    SaListeners().clear();
}

// Arms the one-shot SA lookup fault (see the declarations in
// fake_auth_proxy_object.h): the next GetSystemAbility / CheckSystemAbility
// returns null once, then the knob resets itself.
void ArmNextSaLookupNull()
{
    SaLookupNullArmed() = true;
}

// Route samgr lookups to the in-process fake so the client proxy
// path is exercised without any real system service round-trips.
SystemAbilityManagerClient &SystemAbilityManagerClient::GetInstance()
{
    static auto instance = new SystemAbilityManagerClient();
    return *instance;
}

sptr<ISystemAbilityManager> SystemAbilityManagerClient::GetSystemAbilityManager()
{
    return g_fakeSystemAbilityManager;
}
} // namespace OHOS
