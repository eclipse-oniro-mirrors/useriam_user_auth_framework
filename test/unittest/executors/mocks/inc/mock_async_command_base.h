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

#ifndef MOCK_ASYNC_COMMAND_BASE_H
#define MOCK_ASYNC_COMMAND_BASE_H

#include <cstdint>
#include <memory>
#include <vector>

#include "async_command_base.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Mock: AsyncCommandBase is abstract, so the test supplies the two pure
class MockAsyncCommandBase : public AsyncCommandBase {
public:
    ~MockAsyncCommandBase() override = default;

    MockAsyncCommandBase(std::weak_ptr<Executor> executor, uint64_t scheduleId,
        std::shared_ptr<ExecutorMessenger> executorMessenger)
        : AsyncCommandBase("MOCK", scheduleId, executor, executorMessenger)
    {
    }

    ResultCode SendRequest() override
    {
        sendRequestCount_++;
        return sendRequestResult_;
    }

    void OnResultInner(ResultCode result, const std::vector<uint8_t> &extraInfo) override
    {
        onResultInnerCount_++;
        lastResult_ = result;
        lastExtraInfo_ = extraInfo;
    }

    // Expose the protected hooks of the base class to the test.
    void CallOnAcquireInfoInner(int32_t acquire, const std::vector<uint8_t> &extraInfo)
    {
        OnAcquireInfoInner(acquire, extraInfo);
    }

    void CallOnMessageInner(int32_t destRole, const std::vector<uint8_t> &msg)
    {
        OnMessageInner(destRole, msg);
    }

    std::shared_ptr<IAuthExecutorHdi> CallGetExecutorHdi()
    {
        return AsyncCommandBase::GetExecutorHdi();
    }

    int32_t CallMessengerSendData(ExecutorRole dstType, std::shared_ptr<AuthMessage> msg)
    {
        return MessengerSendData(scheduleId_, dstType, msg);
    }

    int32_t CallMessengerFinish(int32_t resultCode, std::shared_ptr<Attributes> finalResult)
    {
        return MessengerFinish(scheduleId_, resultCode, finalResult);
    }

    const char *CallGetDescription()
    {
        return GetDescription();
    }

    // Knobs the test turns before driving production code.
    void SetSendRequestResult(ResultCode result)
    {
        sendRequestResult_ = result;
    }

    // Recorded state the test asserts on.
    uint32_t GetSendRequestCount() const
    {
        return sendRequestCount_;
    }

    uint32_t GetOnResultInnerCount() const
    {
        return onResultInnerCount_;
    }

    ResultCode GetLastResult() const
    {
        return lastResult_;
    }

    std::vector<uint8_t> GetLastExtraInfo() const
    {
        return lastExtraInfo_;
    }

private:
    ResultCode sendRequestResult_ = ResultCode::SUCCESS;
    uint32_t sendRequestCount_ = 0;
    uint32_t onResultInnerCount_ = 0;
    ResultCode lastResult_ = ResultCode::SUCCESS;
    std::vector<uint8_t> lastExtraInfo_;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // MOCK_ASYNC_COMMAND_BASE_H
