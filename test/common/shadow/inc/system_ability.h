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

// Shadow of safwk's system_ability.h: registration and publish become no-ops
// and every lifecycle callback keeps an empty default, so the SA classes stay
// testable without libsystem_ability_fwk. SystemAbilityOnDemandReason still
// comes from the real safwk header.

#ifndef TEST_SHADOW_SYSTEM_ABILITY_H
#define TEST_SHADOW_SYSTEM_ABILITY_H

#include <string>
#include <vector>

#include "iremote_object.h"
#include "message_parcel.h"
#include "refbase.h"
#include "system_ability_ondemand_reason.h"

namespace OHOS {
#define DECLARE_SYSTEM_ABILITY(className) \
public: \
virtual std::string GetClassName() override { \
return #className; \
}

enum class SystemAbilityState {
    NOT_LOADED = 0,
    ACTIVE,
    IDLE,
};

class SystemAbility {
public:
    virtual ~SystemAbility() = default;

    virtual std::string GetClassName() = 0;

    // Ownership stays with the caller's singleton sptr; the real
    // registration into LocalAbilityManager is a no-op under test.
    static bool MakeAndRegisterAbility(SystemAbility *systemAbility)
    {
        (void)systemAbility;
        return true;
    }

    bool AddSystemAbilityListener(int32_t systemAbilityId)
    {
        (void)systemAbilityId;
        return true;
    }

    bool RemoveSystemAbilityListener(int32_t systemAbilityId)
    {
        (void)systemAbilityId;
        return true;
    }

    sptr<IRemoteObject> GetSystemAbility(int32_t systemAbilityId)
    {
        (void)systemAbilityId;
        return nullptr;
    }

    bool Publish(sptr<IRemoteObject> systemAbility)
    {
        (void)systemAbility;
        return true;
    }

    bool OnStartFail(int32_t errCode)
    {
        (void)errCode;
        return true;
    }

    bool CancelIdle()
    {
        return true;
    }

    static void StopAbility(int32_t systemAbilityId)
    {
        (void)systemAbilityId;
    }

    SystemAbility(bool runOnCreate = false)
    {
        (void)runOnCreate;
    }

    SystemAbility(int32_t systemAbilityId, bool runOnCreate = false)
    {
        (void)systemAbilityId;
        (void)runOnCreate;
    }

    SystemAbilityState GetAbilityState()
    {
        return SystemAbilityState::ACTIVE;
    }

    virtual void OnDump() {}
    virtual void OnStart() {}
    virtual void OnStart(const SystemAbilityOnDemandReason &startReason)
    {
        (void)startReason;
    }
    virtual int32_t OnIdle(const SystemAbilityOnDemandReason &idleReason)
    {
        (void)idleReason;
        return 0;
    }
    virtual void OnActive(const SystemAbilityOnDemandReason &activeReason)
    {
        (void)activeReason;
    }
    virtual void OnStop() {}
    virtual void OnStop(const SystemAbilityOnDemandReason &stopReason)
    {
        (void)stopReason;
    }
    virtual void OnAddSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
    {
        (void)systemAbilityId;
        (void)deviceId;
    }
    virtual void OnRemoveSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
    {
        (void)systemAbilityId;
        (void)deviceId;
    }
    virtual int32_t OnSvcCmd(int32_t fd, const std::vector<std::u16string> &args)
    {
        (void)fd;
        (void)args;
        return 0;
    }
    virtual void OnDeviceLevelChanged(int32_t type, int32_t level, std::string &action)
    {
        (void)type;
        (void)level;
        (void)action;
    }
    virtual int32_t OnExtension(const std::string &extension, MessageParcel &data, MessageParcel &reply)
    {
        (void)extension;
        (void)data;
        (void)reply;
        return 0;
    }
};
} // namespace OHOS
#endif // TEST_SHADOW_SYSTEM_ABILITY_H
