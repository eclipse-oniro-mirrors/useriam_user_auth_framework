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

#ifndef FAKE_EXECUTOR_MGR_WRAPPER_H
#define FAKE_EXECUTOR_MGR_WRAPPER_H

#include <cstdint>
#include <memory>
#include <mutex>

#include "co_auth_client_callback.h"
#include "executor_mgr_wrapper.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Fake for the executor fuzz binary. The real ExecutorMgrWrapper registers
class FakeExecutorMgrWrapper : public ExecutorMgrWrapper {
public:
    ~FakeExecutorMgrWrapper() override = default;

    static constexpr uint64_t FUZZ_EXECUTOR_INDEX = 1000;

    uint64_t Register(const ExecutorInfo &info, std::shared_ptr<ExecutorRegisterCallback> callback) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        registerCount_++;
        lastCallback_ = callback;
        return FUZZ_EXECUTOR_INDEX;
    }

    void Unregister(uint64_t executorIndex) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        unregisterCount_++;
    }

    // State a case reads back. The callback is returned as a weak reference
    // so the fake never keeps a callback alive across dispatches.
    std::weak_ptr<ExecutorRegisterCallback> GetLastCallback()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastCallback_;
    }

    uint32_t GetRegisterCount() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return registerCount_;
    }

    uint32_t GetUnregisterCount() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return unregisterCount_;
    }

    // Drop the remembered callback so nothing leaks into the next dispatch.
    void Reset()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        lastCallback_ = nullptr;
        registerCount_ = 0;
        unregisterCount_ = 0;
    }

private:
    mutable std::mutex mutex_;
    uint32_t registerCount_ = 0;
    uint32_t unregisterCount_ = 0;
    std::shared_ptr<ExecutorRegisterCallback> lastCallback_ {nullptr};
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // FAKE_EXECUTOR_MGR_WRAPPER_H
