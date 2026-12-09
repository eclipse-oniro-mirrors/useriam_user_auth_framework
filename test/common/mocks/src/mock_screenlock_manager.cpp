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

#include "mock_screenlock_manager.h"

#include <cstdint>
#include <mutex>
#include <vector>

#include "fuzz_env.h"
#include "immortal_storage.h"
#include "iam_logger.h"
#include "screenlock_common.h"
#include "screenlock_manager.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_STRONG_AUTH_STATUS_MANAGER_IMPL

namespace OHOS {
namespace ScreenLock {
namespace {
constexpr uint32_t STRONG_AUTH_CHANCE_NUM = 4;
constexpr uint32_t STRONG_AUTH_CHANCE_DEN = 5;
constexpr uint32_t SCREEN_LOCKED_CHANCE_NUM = 1;
constexpr uint32_t SCREEN_LOCKED_CHANCE_DEN = 4;
using UserIam::Common::FuzzEnv;

constexpr size_t MAX_STORED_LISTENERS = 8;

// Heap-resident and never freed: a listener can still be removed while
// business statics are being destroyed at process exit (see
// test/common/fakes/immortal_storage.h).
struct ListenerRegistry {
    std::mutex mutex;
    std::vector<sptr<StrongAuthListener>> listeners;
};

ListenerRegistry &GetRegistry()
{
    return UserIam::UserAuth::Immortal<ListenerRegistry>();
}

// consult FuzzEnv only when the case armed it; otherwise keep the Set*-driven
// static behavior of the plain stand-in
bool UseEnv()
{
    return FuzzEnv::Current().HasBytes();
}
} // namespace

std::mutex ScreenLockManager::instanceLock_;
sptr<ScreenLockManager> ScreenLockManager::instance_;
std::atomic<int32_t> ScreenLockManager::strongAuthReason_{
    static_cast<int32_t>(StrongAuthReasonFlags::NONE)};
std::atomic<bool> ScreenLockManager::screenLocked_{false};
std::atomic<int32_t> ScreenLockManager::registerStrongAuthResult_{0};
std::atomic<int32_t> ScreenLockManager::unRegisterStrongAuthResult_{0};

ScreenLockManager::ScreenLockManager() {}
ScreenLockManager::~ScreenLockManager() {}

sptr<ScreenLockManager> ScreenLockManager::GetInstance()
{
    if (instance_ == nullptr) {
        std::lock_guard<std::mutex> autoLock(instanceLock_);
        if (instance_ == nullptr) {
            instance_ = new (std::nothrow) ScreenLockManager;
        }
    }
    return instance_;
}

bool ScreenLockManager::IsScreenLocked()
{
    bool isLocked = screenLocked_.load();
    if (UseEnv()) {
        constexpr auto screenLockedChanceNum = 4;
        constexpr auto screenLockedChanceDen = 5;
        isLocked = FuzzEnv::Current().ConsumeChance(screenLockedChanceNum, screenLockedChanceDen, isLocked);
    }
    IAM_LOGI("mock screenlock locked: %{public}d", isLocked);
    return isLocked;
}

int32_t ScreenLockManager::RequestStrongAuth(int reasonFlag, int32_t userId)
{
    IAM_LOGI("mock request strong auth, reasonFlag: %{public}d, userId: %{public}d", reasonFlag, userId);
    // Record what was requested so the Request->Get round trip holds in
    // deterministic mode; env-armed GetStrongAuth still consumes from the
    // stream and ignores this value.
    strongAuthReason_.store(reasonFlag);
    return UseEnv() && !FuzzEnv::Current().ConsumeChance(STRONG_AUTH_CHANCE_NUM, STRONG_AUTH_CHANCE_DEN) ? -1 : 0;
}

int32_t ScreenLockManager::GetStrongAuth(int userId, int32_t &reasonFlag)
{
    reasonFlag = strongAuthReason_.load();
    int32_t result = 0;
    if (UseEnv()) {
        reasonFlag = FuzzEnv::Current().ConsumeInt32(reasonFlag);
        result = FuzzEnv::Current().ConsumeChance(STRONG_AUTH_CHANCE_NUM, STRONG_AUTH_CHANCE_DEN) ? 0 : -1;
    }
    IAM_LOGI("mock get strong auth, userId: %{public}d, reasonFlag: %{public}d, result: %{public}d",
        userId, reasonFlag, result);
    return result;
}

int32_t ScreenLockManager::RegisterStrongAuthListener(const sptr<StrongAuthListener> &listener)
{
    {
        std::lock_guard<std::mutex> lock(GetRegistry().mutex);
        auto &listeners = GetRegistry().listeners;
        if (listeners.size() >= MAX_STORED_LISTENERS) {
            listeners.erase(listeners.begin());
        }
        listeners.push_back(listener);
    }
    int32_t result = registerStrongAuthResult_.load();
    if (UseEnv()) {
        result = FuzzEnv::Current().ConsumeChance(STRONG_AUTH_CHANCE_NUM, STRONG_AUTH_CHANCE_DEN) ? 0 : -1;
    }
    IAM_LOGI("mock register strong auth listener, result: %{public}d", result);
    return result;
}

int32_t ScreenLockManager::UnRegisterStrongAuthListener(const sptr<StrongAuthListener> &listener)
{
    {
        std::lock_guard<std::mutex> lock(GetRegistry().mutex);
        auto &listeners = GetRegistry().listeners;
        for (auto it = listeners.begin(); it != listeners.end(); ++it) {
            if (*it == listener) {
                listeners.erase(it);
                break;
            }
        }
    }
    int32_t result = unRegisterStrongAuthResult_.load();
    if (UseEnv()) {
        result = FuzzEnv::Current().ConsumeChance(STRONG_AUTH_CHANCE_NUM, STRONG_AUTH_CHANCE_DEN) ? 0 : -1;
    }
    IAM_LOGI("mock unregister strong auth listener, result: %{public}d", result);
    return result;
}

void ScreenLockManager::SetStrongAuthReason(int32_t reasonFlag)
{
    strongAuthReason_.store(reasonFlag);
}

void ScreenLockManager::SetScreenLocked(bool isLocked)
{
    screenLocked_.store(isLocked);
}

void ScreenLockManager::SetRegisterStrongAuthResult(int32_t result)
{
    registerStrongAuthResult_.store(result);
}

void ScreenLockManager::SetUnRegisterStrongAuthResult(int32_t result)
{
    unRegisterStrongAuthResult_.store(result);
}
} // namespace ScreenLock

namespace UserIam {
namespace UserAuth {
void FireStrongAuthChanged(int32_t userId, int32_t reason)
{
    std::vector<sptr<ScreenLock::StrongAuthListener>> listeners;
    {
        std::lock_guard<std::mutex> lock(ScreenLock::GetRegistry().mutex);
        listeners = ScreenLock::GetRegistry().listeners;
    }
    for (const auto &listener : listeners) {
        if (listener != nullptr) {
            listener->OnStrongAuthChanged(userId, reason);
        }
    }
}

void ClearMockScreenLock()
{
    std::lock_guard<std::mutex> lock(ScreenLock::GetRegistry().mutex);
    ScreenLock::GetRegistry().listeners.clear();
    ScreenLock::ScreenLockManager::SetStrongAuthReason(static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::NONE));
    ScreenLock::ScreenLockManager::SetScreenLocked(false);
    ScreenLock::ScreenLockManager::SetRegisterStrongAuthResult(0);
    ScreenLock::ScreenLockManager::SetUnRegisterStrongAuthResult(0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
