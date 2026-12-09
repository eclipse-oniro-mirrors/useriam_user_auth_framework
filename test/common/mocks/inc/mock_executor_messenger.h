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

#ifndef MOCK_EXECUTOR_MESSENGER_H
#define MOCK_EXECUTOR_MESSENGER_H

#include <cstdint>
#include <memory>
#include <mutex>

#include "co_auth_client_defines.h"
#include "parcel.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Mock for the executor fuzz binary: the case arms via SetParcel whatever the
// fuzzer input says, so the "messenger call failed" branches of the commands
// are reachable. Disarmed (no parcel) it reports success.
class MockExecutorMessenger : public ExecutorMessenger {
public:
    // ExecutorMessenger declares no destructor, so its implicit one is
    // non-virtual: this introduces a virtual one instead of overriding.
    virtual ~MockExecutorMessenger() = default;

    int32_t SendData(uint64_t scheduleId, ExecutorRole dstRole, const std::shared_ptr<AuthMessage> &msg) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        sendDataCount_++;
        return ReadResult();
    }

    int32_t Finish(uint64_t scheduleId, int32_t resultCode, const Attributes &finalResult) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        finishCount_++;
        return ReadResult();
    }

    void SetParcel(const std::shared_ptr<Parcel> &parcel)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        parcel_ = parcel;
    }

    void Reset()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        parcel_ = nullptr;
        sendDataCount_ = 0;
        finishCount_ = 0;
    }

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

private:
    int32_t ReadResult()
    {
        if (parcel_ == nullptr) {
            return USERAUTH_SUCCESS;
        }
        return parcel_->ReadInt32();
    }

    mutable std::mutex mutex_;
    std::shared_ptr<Parcel> parcel_ {nullptr};
    uint32_t sendDataCount_ = 0;
    uint32_t finishCount_ = 0;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // MOCK_EXECUTOR_MESSENGER_H
