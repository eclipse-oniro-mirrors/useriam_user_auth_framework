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


#include <cstdint>
#include <vector>

#include <message_option.h>
#include <message_parcel.h>
#include <refbase.h>

#include "fake_executor_messenger_stub.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "parcel.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Sweeps every interface code of ExecutorMessengerStub through OnRemoteRequest:

constexpr uint32_t FIRST_CODE =
    static_cast<uint32_t>(IExecutorMessengerIpcCode::COMMAND_SEND_DATA);
constexpr uint32_t LAST_CODE =
    static_cast<uint32_t>(IExecutorMessengerIpcCode::COMMAND_FINISH);
constexpr size_t POISON_SIZE = 512; // 512 bytes of 0x7F: a 4-byte read yields 0x7F7F7F7F, over every size limit
                                
void FuzzExecutorMessengerStubOnRemoteRequest(Parcel &parcel)
{
    sptr<FakeExecutorMessengerStub> stub = new (std::nothrow) FakeExecutorMessengerStub();
    if (stub == nullptr) {
        return;
    }
    std::vector<uint8_t> payload;
    Common::FillFuzzUint8Vector(parcel, payload);

    std::vector<uint32_t> codes;
    for (uint32_t code = FIRST_CODE; code <= LAST_CODE; ++code) {
        codes.push_back(code);
    }
    codes.push_back(FakeExecutorMessengerStub::ENTER_FAIL_CODE);
    codes.push_back(FakeExecutorMessengerStub::EXIT_FAIL_CODE);
    codes.push_back(LAST_CODE + 0x40000000U);  // enum out of range
    codes.push_back(0U);                        // below any command

    constexpr int32_t roundCount = 4;
    constexpr int32_t poisonRound = 2;
    constexpr int32_t payloadRound = 3;
    std::vector<uint8_t> poison(POISON_SIZE, 0x7FU);
    for (uint32_t code : codes) {
        for (int32_t round = 0; round < roundCount; ++round) {
            MessageParcel data;
            if (round != 0) {
                (void)data.WriteInterfaceToken(IExecutorMessenger::GetDescriptor());
            }
            if (round == poisonRound) {
                (void)data.WriteBuffer(poison.data(), poison.size());
                (void)data.RewindRead(0);
            }
            if (round == payloadRound && !payload.empty()) {
                (void)data.WriteBuffer(payload.data(), payload.size());
                (void)data.RewindRead(0);
            }
            MessageParcel reply;
            MessageOption option;
            (void)stub->OnRemoteRequest(code, data, reply, option);
        }
    }
}

IAM_FUZZ_REGISTER(FuzzExecutorMessengerStubOnRemoteRequest);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
