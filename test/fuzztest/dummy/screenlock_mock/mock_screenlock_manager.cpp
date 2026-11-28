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

#include "screenlock_manager.h"

#include "iam_logger.h"
#include "screenlock_common.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_STRONG_AUTH_STATUS_MANAGER_IMPL

namespace OHOS {
namespace ScreenLock {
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
    IAM_LOGI("mock screenlock locked: %{public}d", isLocked);
    return isLocked;
}

int32_t ScreenLockManager::RequestStrongAuth(int reasonFlag, int32_t userId)
{
    IAM_LOGI("mock request strong auth, reasonFlag: %{public}d, userId: %{public}d", reasonFlag, userId);
    return 0;
}

int32_t ScreenLockManager::GetStrongAuth(int userId, int32_t &reasonFlag)
{
    reasonFlag = strongAuthReason_.load();
    IAM_LOGI("mock get strong auth, userId: %{public}d, reasonFlag: %{public}d", userId, reasonFlag);
    return 0;
}

int32_t ScreenLockManager::RegisterStrongAuthListener(const sptr<StrongAuthListener> &listener)
{
    int32_t result = registerStrongAuthResult_.load();
    IAM_LOGI("mock register strong auth listener, result: %{public}d", result);
    return result;
}

int32_t ScreenLockManager::UnRegisterStrongAuthListener(const sptr<StrongAuthListener> &listener)
{
    int32_t result = unRegisterStrongAuthResult_.load();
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
} // namespace OHOS