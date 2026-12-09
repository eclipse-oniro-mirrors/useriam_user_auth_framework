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

#include "mock_device_manager.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <vector>

#include "device_manager.h"

#include "fuzz_env.h"
#include "immortal_storage.h"
#include "iam_logger.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_DEVICE_MANAGER_UTIL

namespace OHOS {
namespace DistributedHardware {
namespace {
using UserIam::Common::FuzzEnv;

constexpr size_t MAX_INIT_CALLBACKS = 8;
constexpr size_t MOCK_ID_LEN = 64;
constexpr auto DM_API_SUCCESS_CHANCE_DEN = 5;
constexpr auto DM_API_SUCCESS_CHANCE_NUM = 4;
constexpr auto DM_LOOKUP_SUCCESS_CHANCE_DEN = 20;
constexpr auto DM_LOOKUP_SUCCESS_CHANCE_NUM = 17;

// One deterministic 64-char id; a variant byte changes a couple of positions so
// local vs remote ids can be steered to match or differ.
std::string MakeMockId(uint8_t variant)
{
    constexpr auto mockIdDigitCount = 10U;
    std::string id(MOCK_ID_LEN, '0');
    for (size_t i = 0; i < MOCK_ID_LEN; ++i) {
        id[i] = static_cast<char>('0' + ((i + variant) % mockIdDigitCount));
    }
    id[variant % MOCK_ID_LEN] = 'u';
    id[(variant + 1U) % MOCK_ID_LEN] = 'd';
    return id;
}

std::mutex &GetCallbacksMutex()
{
    return OHOS::UserIam::UserAuth::Immortal<std::mutex>();
}

std::vector<std::shared_ptr<DmInitCallback>> &GetInitCallbacks()
{
    return OHOS::UserIam::UserAuth::Immortal<std::vector<std::shared_ptr<DmInitCallback>>>();
}
} // namespace

class MockDeviceManager : public DeviceManager {
public:
    MockDeviceManager() = default;
    ~MockDeviceManager() override = default;

    int32_t InitDeviceManager(const std::string &pkgName,
        std::shared_ptr<DmInitCallback> dmInitCallback) override
    {
        IAM_LOGI("start, pkgName %{public}s.", pkgName.c_str());
        FuzzEnv &env = FuzzEnv::Current();
        if (!env.HasBytes()) {
            return 0;
        }
        if (dmInitCallback != nullptr) {
            std::lock_guard<std::mutex> lock(GetCallbacksMutex());
            auto &callbacks = GetInitCallbacks();
            if (callbacks.size() >= MAX_INIT_CALLBACKS) {
                callbacks.erase(callbacks.begin());
            }
            callbacks.push_back(dmInitCallback);
        }
        return env.ConsumeChance(DM_API_SUCCESS_CHANCE_NUM, DM_API_SUCCESS_CHANCE_DEN) ? 0 : -1;
    }

    int32_t UnInitDeviceManager(const std::string &pkgName) override
    {
        IAM_LOGI("start, pkgName %{public}s.", pkgName.c_str());
        FuzzEnv &env = FuzzEnv::Current();
        if (!env.HasBytes()) {
            return 0;
        }
        return env.ConsumeChance(DM_API_SUCCESS_CHANCE_NUM, DM_API_SUCCESS_CHANCE_DEN) ? 0 : -1;
    }

    int32_t GetTrustedDeviceList(const std::string &pkgName, const std::string &extra,
        std::vector<DmDeviceInfo> &deviceList) override
    {
        IAM_LOGI("start, pkgName %{public}s.", pkgName.c_str());
        FuzzEnv &env = FuzzEnv::Current();
        if (!env.HasBytes()) {
            return 0;
        }
        if (!env.ConsumeChance(DM_API_SUCCESS_CHANCE_NUM, DM_API_SUCCESS_CHANCE_DEN)) {
            return env.ConsumeBool(false) ? -1 : 0;
        }
        FillDeviceList(env, deviceList);
        return 0;
    }

    int32_t GetUdidByNetworkId(const std::string &pkgName, const std::string &netWorkId,
        std::string &udid) override
    {
        IAM_LOGI("start, pkgName %{public}s.", pkgName.c_str());
        FuzzEnv &env = FuzzEnv::Current();
        if (!env.HasBytes()) {
            return 0;
        }
        if (!env.ConsumeChance(DM_LOOKUP_SUCCESS_CHANCE_NUM, DM_LOOKUP_SUCCESS_CHANCE_DEN)) {
            return env.ConsumeBool(false) ? -1 : 0;
        }
        // derived from the queried networkId: the same networkId maps to the
        // same udid, so local and remote lookups agree exactly when the
        // networkIds agree; a knob can still force a fixed id for everyone.
        std::string base = netWorkId.empty() ? MakeMockId(env.ConsumeUint8()) : netWorkId;
        while (base.size() < MOCK_ID_LEN) {
            base += MakeMockId(static_cast<uint8_t>(base.size()));
        }
        base.resize(MOCK_ID_LEN);
        udid = env.ConsumeBool(false) ? MakeMockId(env.ConsumeUint8()) : base;
        return 0;
    }

    int32_t GetLocalDeviceNetWorkId(const std::string &pkgName, std::string &networkId) override
    {
        IAM_LOGI("start, pkgName %{public}s.", pkgName.c_str());
        FuzzEnv &env = FuzzEnv::Current();
        if (!env.HasBytes()) {
            return 0;
        }
        if (!env.ConsumeChance(DM_LOOKUP_SUCCESS_CHANCE_NUM, DM_LOOKUP_SUCCESS_CHANCE_DEN)) {
            return env.ConsumeBool(false) ? -1 : 0;
        }
        networkId = MakeMockId(env.ConsumeUint8());
        return 0;
    }

private:
    static void FillDeviceList(FuzzEnv &env, std::vector<DmDeviceInfo> &deviceList)
    {
        constexpr auto deviceListMaxSize = 2;
        uint32_t count = env.ConsumeInRange<uint32_t>(0, deviceListMaxSize, 1);
        for (uint32_t i = 0; i < count; ++i) {
            DmDeviceInfo info = {};
            std::string udid = MakeMockId(env.ConsumeUint8());
            std::string networkId = MakeMockId(env.ConsumeUint8());
            if (strcpy_s(info.deviceId, sizeof(info.deviceId), udid.c_str()) != EOK ||
                strcpy_s(info.networkId, sizeof(info.networkId), networkId.c_str()) != EOK ||
                strcpy_s(info.deviceName, sizeof(info.deviceName), "fuzzdev") != EOK) {
                continue;
            }
            info.deviceTypeId = static_cast<uint16_t>(env.PickOne<int32_t>(
                {DEVICE_TYPE_PC, DEVICE_TYPE_PHONE, DEVICE_TYPE_PAD}, DEVICE_TYPE_PC));
            deviceList.push_back(info);
        }
    }
};

DeviceManager &DeviceManager::GetInstance()
{
    static MockDeviceManager instance;
    return instance;
}

DeviceManager::~DeviceManager() {}
} // namespace DistributedHardware

namespace UserIam {
namespace UserAuth {

void FireDeviceManagerRemoteDied()
{
    std::vector<std::shared_ptr<DistributedHardware::DmInitCallback>> callbacks;
    {
        std::lock_guard<std::mutex> lock(DistributedHardware::GetCallbacksMutex());
        callbacks = DistributedHardware::GetInitCallbacks();
    }
    for (const auto &callback : callbacks) {
        if (callback != nullptr) {
            callback->OnRemoteDied();
        }
    }
}

void ClearMockDeviceManager()
{
    std::lock_guard<std::mutex> lock(DistributedHardware::GetCallbacksMutex());
    DistributedHardware::GetInitCallbacks().clear();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
