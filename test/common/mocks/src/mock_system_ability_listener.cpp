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

#include "mock_system_ability_listener.h"

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <new>
#include <string>
#include <vector>

#include "fuzz_env.h"
#include "immortal_storage.h"
#include "iam_logger.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_SYSTEM_ABILITY_LISTENER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Cap on the stored listeners so unbounded Subscribe loops cannot grow the
// registry forever; the oldest entry is dropped when full.
constexpr size_t MAX_STORED_LISTENERS = 32;

std::mutex &GetRegistryMutex()
{
    return OHOS::UserIam::UserAuth::Immortal<std::mutex>();
}

std::vector<sptr<SystemAbilityListener>> &GetRegistry()
{
    return OHOS::UserIam::UserAuth::Immortal<std::vector<sptr<SystemAbilityListener>>>();
}

// Copy the registry under the lock, then invoke outside of it: an add/remove
// callback may re-enter Subscribe / UnSubscribe on the same thread.
void FireListeners(bool isAdd, int32_t systemAbilityId)
{
    std::vector<sptr<SystemAbilityListener>> listeners;
    {
        std::lock_guard<std::mutex> lock(GetRegistryMutex());
        listeners = GetRegistry();
    }
    for (const auto &listener : listeners) {
        if (listener == nullptr) {
            continue;
        }
        if (isAdd) {
            listener->OnAddSystemAbility(systemAbilityId, "");
        } else {
            listener->OnRemoveSystemAbility(systemAbilityId, "");
        }
    }
}
} // namespace

SystemAbilityListener::SystemAbilityListener(std::string name, int32_t systemAbilityId,
    AddFunc addFunc, RemoveFunc removeFunc)
    : name_(std::move(name)),
      systemAbilityId_(systemAbilityId),
      addFunc_(std::move(addFunc)),
      removeFunc_(std::move(removeFunc))
{
    IAM_LOGI("start.");
}

// Unlike the production guard (systemAbilityId != systemAbilityId_ -> drop) the
void SystemAbilityListener::OnAddSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
{
    IAM_LOGD("start, fired %{public}d, stored %{public}d.", systemAbilityId, systemAbilityId_);
    if (addFunc_ != nullptr) {
        addFunc_();
    }
}

void SystemAbilityListener::OnRemoveSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
{
    IAM_LOGD("start, fired %{public}d, stored %{public}d.", systemAbilityId, systemAbilityId_);
    if (removeFunc_ != nullptr) {
        removeFunc_();
    }
}

sptr<SystemAbilityListener> SystemAbilityListener::Subscribe(std::string name, int32_t systemAbilityId,
    AddFunc addFunc, RemoveFunc removeFunc)
{
    IAM_LOGI("start.");
    auto &env = Common::FuzzEnv::Current();
    constexpr auto subscribeFailChanceDen = 5;
    if (env.HasBytes() && env.ConsumeChance(1, subscribeFailChanceDen)) {
        IAM_LOGE("subscribe %{public}s fail by fuzz input", name.c_str());
        return nullptr;
    }
    sptr<SystemAbilityListener> listener =
        new (std::nothrow) SystemAbilityListener(name, systemAbilityId, addFunc, removeFunc);
    if (listener == nullptr) {
        IAM_LOGE("create listener failed");
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(GetRegistryMutex());
    auto &registry = GetRegistry();
    if (registry.size() >= MAX_STORED_LISTENERS) {
        registry.erase(registry.begin());
    }
    registry.push_back(listener);
    return listener;
}

int32_t SystemAbilityListener::UnSubscribe(int32_t systemAbilityId, sptr<SystemAbilityListener> &listener)
{
    IAM_LOGI("start.");
    auto &env = Common::FuzzEnv::Current();
    int32_t ret = 0;
    constexpr auto unsubscribeFailChanceDen = 10;
    if (env.HasBytes() && env.ConsumeChance(1, unsubscribeFailChanceDen)) {
        IAM_LOGE("unsubscribe fail by fuzz input");
        ret = -1;
    }
    std::lock_guard<std::mutex> lock(GetRegistryMutex());
    auto &registry = GetRegistry();
    for (auto it = registry.begin(); it != registry.end(); ++it) {
        if (*it == listener) {
            registry.erase(it);
            break;
        }
    }
    return ret;
}

void FireSystemAbilityAdd(int32_t systemAbilityId)
{
    FireListeners(true, systemAbilityId);
}

void FireSystemAbilityRemove(int32_t systemAbilityId)
{
    FireListeners(false, systemAbilityId);
}

void FireAllSystemAbilityListeners(bool isAdd)
{
    FireListeners(isAdd, 0);
}

void ClearSystemAbilityListeners()
{
    std::lock_guard<std::mutex> lock(GetRegistryMutex());
    GetRegistry().clear();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
