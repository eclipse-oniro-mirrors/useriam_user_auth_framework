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

#ifndef MOCK_RECORD_EXECUTOR_MGR_WRAPPER_H
#define MOCK_RECORD_EXECUTOR_MGR_WRAPPER_H

#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

#include "co_auth_client_callback.h"
#include "executor_mgr_wrapper.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Fake with baked-in, self-contained behavior: it never talks to CoAuthClient
// (the real ExecutorMgrWrapper does an IPC round trip). It records every call
// and answers from the values the test installed beforehand.
class MockRecordExecutorMgrWrapper : public ExecutorMgrWrapper {
public:
    ~MockRecordExecutorMgrWrapper() override = default;

    static constexpr uint64_t DEFAULT_INDEX = 100;

    uint64_t Register(const ExecutorInfo &info, std::shared_ptr<ExecutorRegisterCallback> callback) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        registerCount_++;
        lastInfo_ = info;
        lastCallback_ = callback;
        return nextIndex_;
    }

    void Unregister(uint64_t executorIndex) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        unregisterCount_++;
        unregisteredIndexes_.push_back(executorIndex);
    }

    // Knobs the test turns before driving production code.
    void SetNextRegisterIndex(uint64_t index)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        nextIndex_ = index;
    }

    // Recorded state the test asserts on.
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

    std::vector<uint64_t> GetUnregisteredIndexes() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return unregisteredIndexes_;
    }

    ExecutorInfo GetLastInfo() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastInfo_;
    }

    std::shared_ptr<ExecutorRegisterCallback> GetLastCallback() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastCallback_;
    }

private:
    mutable std::mutex mutex_;
    uint64_t nextIndex_ = DEFAULT_INDEX;
    uint32_t registerCount_ = 0;
    uint32_t unregisterCount_ = 0;
    std::vector<uint64_t> unregisteredIndexes_;
    ExecutorInfo lastInfo_ = {};
    std::shared_ptr<ExecutorRegisterCallback> lastCallback_ {nullptr};
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // MOCK_RECORD_EXECUTOR_MGR_WRAPPER_H
