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

#ifndef MOCK_RECORD_EXECUTOR_MESSENGER_H
#define MOCK_RECORD_EXECUTOR_MESSENGER_H

#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

#include "co_auth_client_defines.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Mock (hand-written, recording): counts SendData/Finish, remembers their
// arguments and returns the result code the test installed beforehand.
class MockRecordExecutorMessenger : public ExecutorMessenger {
public:
    // ExecutorMessenger declares no destructor, so its implicit one is
    // non-virtual: this introduces a virtual one instead of overriding.
    virtual ~MockRecordExecutorMessenger() = default;

    int32_t SendData(uint64_t scheduleId, ExecutorRole dstRole, const std::shared_ptr<AuthMessage> &msg) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sendDataCount_++;
        lastSendScheduleId_ = scheduleId;
        lastDstRole_ = dstRole;
        lastSendMessage_ = msg;
        return PickResult(sendDataResults_, sendDataResult_);
    }

    int32_t Finish(uint64_t scheduleId, int32_t resultCode, const Attributes &finalResult) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        finishCount_++;
        lastFinishScheduleId_ = scheduleId;
        lastResultCode_ = resultCode;
        lastFinalResult_ = std::make_shared<Attributes>(finalResult.Serialize());
        return PickResult(finishResults_, finishResult_);
    }

    // Knobs the test turns before driving production code.
    void SetSendDataResult(int32_t result)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sendDataResult_ = result;
    }

    void QueueSendDataResult(int32_t result)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sendDataResults_.push_back(result);
    }

    void SetFinishResult(int32_t result)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        finishResult_ = result;
    }

    // Recorded state the test asserts on.
    uint32_t GetSendDataCount() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return sendDataCount_;
    }

    uint32_t GetFinishCount() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return finishCount_;
    }

    uint64_t GetLastSendScheduleId() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastSendScheduleId_;
    }

    ExecutorRole GetLastDstRole() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastDstRole_;
    }

    int32_t GetLastResultCode() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastResultCode_;
    }

    std::shared_ptr<AuthMessage> GetLastSendMessage() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastSendMessage_;
    }

    std::shared_ptr<Attributes> GetLastFinalResult() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastFinalResult_;
    }

private:
    static int32_t PickResult(std::vector<int32_t> &queue, int32_t fallback)
    {
        if (queue.empty()) {
            return fallback;
        }
        int32_t result = queue.front();
        queue.erase(queue.begin());
        return result;
    }

    mutable std::mutex mutex_;
    uint32_t sendDataCount_ = 0;
    uint32_t finishCount_ = 0;
    int32_t sendDataResult_ = USERAUTH_SUCCESS;
    int32_t finishResult_ = USERAUTH_SUCCESS;
    std::vector<int32_t> sendDataResults_;
    std::vector<int32_t> finishResults_;
    uint64_t lastSendScheduleId_ = 0;
    uint64_t lastFinishScheduleId_ = 0;
    ExecutorRole lastDstRole_ = SCHEDULER;
    int32_t lastResultCode_ = 0;
    std::shared_ptr<AuthMessage> lastSendMessage_ {nullptr};
    std::shared_ptr<Attributes> lastFinalResult_ {nullptr};
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // MOCK_RECORD_EXECUTOR_MESSENGER_H
