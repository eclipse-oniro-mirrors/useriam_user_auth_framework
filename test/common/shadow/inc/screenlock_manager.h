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

#ifndef MOCK_SCREENLOCK_MANAGER_H
#define MOCK_SCREENLOCK_MANAGER_H

#include <atomic>
#include <cstdint>
#include <mutex>

#include "refbase.h"
#include "screenlock_common.h"
#include "screenlock_inner_listener.h"

namespace OHOS {
namespace ScreenLock {
class ScreenLockManager : public RefBase {
public:
    static sptr<ScreenLockManager> GetInstance();
    bool IsScreenLocked();
    int32_t RequestStrongAuth(int reasonFlag, int32_t userId);
    int32_t GetStrongAuth(int userId, int32_t &reasonFlag);
    int32_t RegisterStrongAuthListener(const sptr<StrongAuthListener> &listener);
    int32_t UnRegisterStrongAuthListener(const sptr<StrongAuthListener> &listener);

    static void SetStrongAuthReason(int32_t reasonFlag);
    static void SetScreenLocked(bool isLocked);
    static void SetRegisterStrongAuthResult(int32_t result);
    static void SetUnRegisterStrongAuthResult(int32_t result);

private:
    ScreenLockManager();
    ~ScreenLockManager() override;

    static std::mutex instanceLock_;
    static sptr<ScreenLockManager> instance_;
    static std::atomic<int32_t> strongAuthReason_;
    static std::atomic<bool> screenLocked_;
    static std::atomic<int32_t> registerStrongAuthResult_;
    static std::atomic<int32_t> unRegisterStrongAuthResult_;
};
} // namespace ScreenLock
} // namespace OHOS

#endif // MOCK_SCREENLOCK_MANAGER_H