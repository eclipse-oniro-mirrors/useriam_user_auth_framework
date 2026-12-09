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

// Link-time replacement for test/common/dummies/dummy_system_ability_manager_client.cpp

#include "mock_system_ability_manager_client.h"

#include <list>
#include <map>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "if_system_ability_manager.h"
#include "iservice_registry.h"
#include "iam_logger.h"
#include "message_option.h"
#include "message_parcel.h"
#include "iremote_broker.h"
#include "iremote_object.h"

#include "app_mgr_interface.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_LOAD_MODE_HANDLER_DEFAULT

namespace OHOS {
namespace {
// Case-armed SA objects: per-id entries plus an everything arm.
struct SaArmState {
    std::map<int32_t, sptr<IRemoteObject>> byId;
    sptr<IRemoteObject> forAll;

    bool Empty() const
    {
        return byId.empty() && forAll == nullptr;
    }
};

SaArmState &GetSaArmState()
{
    static SaArmState state;
    return state;
}

sptr<IRemoteObject> LookupMockSa(int32_t systemAbilityId)
{
    auto &state = GetSaArmState();
    if (state.forAll != nullptr) {
        return state.forAll;
    }
    auto iter = state.byId.find(systemAbilityId);
    return iter == state.byId.end() ? nullptr : iter->second;
}

class MockSystemAbilityManager : public ISystemAbilityManager {
public:
    ~MockSystemAbilityManager() override = default;

    virtual std::vector<std::u16string> ListSystemAbilities(unsigned int dumpFlags = DUMP_FLAG_PRIORITY_ALL) override
    {
        static_cast<void>(dumpFlags);
        return {};
    }

    // Both lookups answer the armed object for the id (or the for-all object);
    // un-armed ids answer nullptr so the "SA not found" arms still run.
    virtual sptr<IRemoteObject> GetSystemAbility(int32_t systemAbilityId) override
    {
        return LookupMockSa(systemAbilityId);
    }

    virtual sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId) override
    {
        return LookupMockSa(systemAbilityId);
    }

    int32_t RemoveSystemAbility(int32_t systemAbilityId) override
    {
        static_cast<void>(systemAbilityId);
        return 0;
    }

    int32_t SubscribeSystemAbility(int32_t systemAbilityId,
        const sptr<ISystemAbilityStatusChange>& listener) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(listener);
        return 0;
    }

    int32_t UnSubscribeSystemAbility(int32_t systemAbilityId,
        const sptr<ISystemAbilityStatusChange>& listener) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(listener);
        return 0;
    }

    virtual sptr<IRemoteObject> GetSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(deviceId);
        return nullptr;
    }

    virtual sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId, const std::string& deviceId) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(deviceId);
        return nullptr;
    }

    int32_t AddOnDemandSystemAbilityInfo(int32_t systemAbilityId,
        const std::u16string& localAbilityManagerName) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(localAbilityManagerName);
        return 0;
    }

    virtual sptr<IRemoteObject> CheckSystemAbility(int32_t systemAbilityId, bool& isExist) override
    {
        static_cast<void>(systemAbilityId);
        isExist = false;
        return nullptr;
    }

    int32_t AddSystemAbility(int32_t systemAbilityId, const sptr<IRemoteObject>& ability,
        const SAExtraProp& extraProp = SAExtraProp(false, DUMP_FLAG_PRIORITY_DEFAULT, u"", u"")) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(ability);
        static_cast<void>(extraProp);
        return 0;
    }

    int32_t AddSystemProcess(const std::u16string& procName, const sptr<IRemoteObject>& procObject) override
    {
        static_cast<void>(procName);
        static_cast<void>(procObject);
        return 0;
    }

    virtual sptr<IRemoteObject> LoadSystemAbility(int32_t systemAbilityId, int32_t timeout) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(timeout);
        return nullptr;
    }

    int32_t LoadSystemAbility(int32_t systemAbilityId, const sptr<ISystemAbilityLoadCallback>& callback) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(callback);
        return 0;
    }

    int32_t LoadSystemAbility(int32_t systemAbilityId, const std::string& deviceId,
        const sptr<ISystemAbilityLoadCallback>& callback) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(deviceId);
        static_cast<void>(callback);
        return 0;
    }

    int32_t UnloadSystemAbility(int32_t systemAbilityId) override
    {
        static_cast<void>(systemAbilityId);
        return 0;
    }

    int32_t CancelUnloadSystemAbility(int32_t systemAbilityId) override
    {
        static_cast<void>(systemAbilityId);
        return 0;
    }

    int32_t UnloadAllIdleSystemAbility() override
    {
        return 0;
    }

    int32_t GetSystemProcessInfo(int32_t systemAbilityId, SystemProcessInfo& systemProcessInfo) override
    {
        static_cast<void>(systemAbilityId);
        systemProcessInfo = {};
        return 0;
    }

    int32_t GetRunningSystemProcess(std::list<SystemProcessInfo>& systemProcessInfos) override
    {
        systemProcessInfos.clear();
        return 0;
    }

    int32_t SubscribeSystemProcess(const sptr<ISystemProcessStatusChange>& listener) override
    {
        static_cast<void>(listener);
        return 0;
    }

    int32_t SendStrategy(int32_t type, std::vector<int32_t>& systemAbilityIds, int32_t level,
        std::string& action) override
    {
        static_cast<void>(type);
        static_cast<void>(systemAbilityIds);
        static_cast<void>(level);
        action.clear();
        return 0;
    }

    int32_t UnSubscribeSystemProcess(const sptr<ISystemProcessStatusChange>& listener) override
    {
        static_cast<void>(listener);
        return 0;
    }

    int32_t GetExtensionSaIds(const std::string& extension, std::vector<int32_t> &saIds) override
    {
        static_cast<void>(extension);
        saIds.clear();
        return 0;
    }

    int32_t GetExtensionRunningSaList(const std::string& extension,
        std::vector<sptr<IRemoteObject>>& saList) override
    {
        static_cast<void>(extension);
        saList.clear();
        return 0;
    }

    int32_t GetRunningSaExtensionInfoList(const std::string& extension,
        std::vector<SaExtensionInfo>& infoList) override
    {
        static_cast<void>(extension);
        infoList.clear();
        return 0;
    }

    int32_t GetCommonEventExtraDataIdlist(int32_t saId, std::vector<int64_t>& extraDataIdList,
        const std::string& eventName = "") override
    {
        static_cast<void>(saId);
        static_cast<void>(eventName);
        extraDataIdList.clear();
        return 0;
    }

    int32_t GetOnDemandReasonExtraData(int64_t extraDataId, MessageParcel& extraDataParcel) override
    {
        static_cast<void>(extraDataId);
        static_cast<void>(extraDataParcel);
        return 0;
    }

    int32_t GetOnDemandPolicy(int32_t systemAbilityId, OnDemandPolicyType type,
        std::vector<SystemAbilityOnDemandEvent>& abilityOnDemandEvents) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(type);
        abilityOnDemandEvents.clear();
        return 0;
    }

    int32_t UpdateOnDemandPolicy(int32_t systemAbilityId, OnDemandPolicyType type,
        const std::vector<SystemAbilityOnDemandEvent>& abilityOnDemandEvents) override
    {
        static_cast<void>(systemAbilityId);
        static_cast<void>(type);
        static_cast<void>(abilityOnDemandEvents);
        return 0;
    }

    int32_t GetOnDemandSystemAbilityIds(std::vector<int32_t>& systemAbilityIds) override
    {
        systemAbilityIds.clear();
        return 0;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }
};

sptr<ISystemAbilityManager> g_mockSamgr;
} // namespace

namespace {
// The app-mgr shadow in test/fuzztest/dummy has no generated proxy, and a real
constexpr uint32_t APP_STATE_OBSERVER_REGISTER_CODE = 1; // IAppMgr::RegisterApplicationStateObserver
constexpr uint32_t APP_STATE_OBSERVER_UNREGISTER_CODE = 2; // IAppMgr::UnregisterApplicationStateObserver

class MockAppMgrProxy : public AppExecFwk::IAppMgr {
public:
    explicit MockAppMgrProxy(const sptr<IRemoteObject> &object) : remote_(object) {}

    int32_t RegisterApplicationStateObserver(const sptr<IRemoteObject> &observer,
        const std::vector<std::string> &bundleNameList) override
    {
        return SendRequest(APP_STATE_OBSERVER_REGISTER_CODE, observer, bundleNameList);
    }

    int32_t UnregisterApplicationStateObserver(const sptr<IRemoteObject> &observer) override
    {
        std::vector<std::string> noList;
        return SendRequest(APP_STATE_OBSERVER_UNREGISTER_CODE, observer, noList);
    }

    int32_t GetForegroundApplications(std::vector<AppExecFwk::AppStateData> &list) override
    {
        list.clear();
        return 0;
    }

    int32_t DisconnectAppMgrService() override
    {
        return 0;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return remote_;
    }

private:
    int32_t SendRequest(uint32_t code, const sptr<IRemoteObject> &observer,
        const std::vector<std::string> &bundleNameList)
    {
        MessageParcel data;
        MessageParcel reply;
        MessageOption option;
        if (!data.WriteInterfaceToken(AppExecFwk::IAppMgr::GetDescriptor()) ||
            !data.WriteRemoteObject(observer) || !data.WriteStringVector(bundleNameList)) {
            return ERR_INVALID_VALUE;
        }
        int32_t ret = remote_->SendRequest(code, data, reply, option);
        if (ret != 0) {
            return ret;
        }
        return reply.ReadInt32();
    }

    sptr<IRemoteObject> remote_;
};

// Minimal stand-in for BrokerDelegator<T> with a registration log.
class MockAppMgrDelegator : public BrokerDelegatorBase {
public:
    MockAppMgrDelegator()
    {
        // the real app_manager creator registers from its own lib init and
        // would win the race with a mismatching (real-header) vtable
        BrokerRegistration::Get().Unregister(AppExecFwk::IAppMgr::GetDescriptor());
        bool ok = BrokerRegistration::Get().Register(AppExecFwk::IAppMgr::GetDescriptor(),
            BrokerCreator<MockAppMgrProxy>(), this);
        IAM_LOGI("MockAppMgr delegator registered %{public}d", ok ? 1 : 0);
    }
};

MockAppMgrDelegator g_mockAppMgrDelegator;
} // namespace

// Route samgr lookups through the in-process mock manager while anything is
// armed; un-armed, answer nullptr exactly like the dummy this file replaces.
SystemAbilityManagerClient &SystemAbilityManagerClient::GetInstance()
{
    static auto instance = new SystemAbilityManagerClient();
    return *instance;
}

sptr<ISystemAbilityManager> SystemAbilityManagerClient::GetSystemAbilityManager()
{
    if (GetSaArmState().Empty()) {
        return nullptr;
    }
    if (g_mockSamgr == nullptr) {
        g_mockSamgr = sptr<ISystemAbilityManager>(new (std::nothrow) MockSystemAbilityManager());
    }
    return g_mockSamgr;
}
} // namespace OHOS

namespace OHOS {
namespace UserIam {
namespace UserAuth {
void ArmMockSystemAbility(int32_t saId, const sptr<IRemoteObject> &object)
{
    GetSaArmState().byId[saId] = object;
}

void ArmMockSystemAbilityForAll(const sptr<IRemoteObject> &object)
{
    GetSaArmState().forAll = object;
}

void ClearMockSystemAbility()
{
    auto &state = GetSaArmState();
    state.byId.clear();
    state.forAll = nullptr;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
