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


#ifndef OHOS_USERIAM_USERAUTH_FAKE_EXECUTOR_CALLBACK_STUB_H
#define OHOS_USERIAM_USERAUTH_FAKE_EXECUTOR_CALLBACK_STUB_H

#include <cstdint>

#include "executor_callback_stub.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {

// Fake implementation of the IExecutorCallback interface chain: lets the fuzz
class FakeExecutorCallbackStub : public ExecutorCallbackStub {
public:
    // Codes outside any interface enum, used only to steer the
    // CallbackEnter/CallbackExit failure sides.
    static constexpr uint32_t ENTER_FAIL_CODE = 0x1F000001U;
    static constexpr uint32_t EXIT_FAIL_CODE = 0x1F000002U;

    int32_t CallbackEnter(uint32_t code) override
    {
        return code == ENTER_FAIL_CODE ? -1 : ERR_NONE;
    }

    int32_t CallbackExit(uint32_t code, int32_t result) override
    {
        (void)result;
        return code == EXIT_FAIL_CODE ? -1 : ERR_NONE;
    }

    ErrCode OnMessengerReady(
        const sptr<IExecutorMessenger>& messenger,
        const std::vector<uint8_t>& publicKey,
        const std::vector<uint64_t>& templateIdList) override
    {
        (void)messenger;
        (void)publicKey;
        (void)templateIdList;
        return NextErrCode();
    }

    ErrCode OnBeginExecute(
        uint64_t scheduleId,
        const std::vector<uint8_t>& publicKey,
        const std::vector<uint8_t>& command) override
    {
        (void)scheduleId;
        (void)publicKey;
        (void)command;
        return NextErrCode();
    }

    ErrCode OnEndExecute(uint64_t scheduleId, const std::vector<uint8_t>& command) override
    {
        (void)scheduleId;
        (void)command;
        return NextErrCode();
    }

    ErrCode OnSetProperty(const std::vector<uint8_t>& properties, std::vector<uint8_t>& values) override
    {
        (void)properties;
        FillBigVector(values);
        return NextErrCode();
    }

    ErrCode OnGetProperty(const std::vector<uint8_t>& condition, std::vector<uint8_t>& values) override
    {
        (void)condition;
        FillBigVector(values);
        return NextErrCode();
    }

    ErrCode OnSendData(uint64_t scheduleId, const std::vector<uint8_t>& extraInfo) override
    {
        (void)scheduleId;
        (void)extraInfo;
        return NextErrCode();
    }

private:
    static constexpr size_t kOverLimit = 102401U;

    // exceeds VECTOR_MAX_SIZE: drives the reply size-limit fail sides
    static void FillBigVector(std::vector<uint8_t>& v)
    {
        v.assign(kOverLimit, 0U);
    }

    bool flip_ = true;

    ErrCode NextErrCode()
    {
        flip_ = !flip_;
        return flip_ ? 0 : -1;  // alternate SUCCEEDED / failed
    }
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // OHOS_USERIAM_USERAUTH_FAKE_EXECUTOR_CALLBACK_STUB_H
