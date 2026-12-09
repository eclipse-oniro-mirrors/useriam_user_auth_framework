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

#include "fake_co_auth_stub.h"
#include "fake_executor_callback_stub.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "parcel.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Sweeps every interface code of CoAuthStub through OnRemoteRequest:

constexpr uint32_t FIRST_CODE =
    static_cast<uint32_t>(ICoAuthIpcCode::COMMAND_EXECUTOR_REGISTER);
constexpr uint32_t LAST_CODE =
    static_cast<uint32_t>(ICoAuthIpcCode::COMMAND_EXECUTOR_UNREGISTER);
constexpr size_t POISON_SIZE = 512; // 512 bytes of 0x7F: a 4-byte read yields 0x7F7F7F7F, over every size limit
                                
std::vector<uint32_t> BuildSweepCodes()
{
    std::vector<uint32_t> codes;
    for (uint32_t code = FIRST_CODE; code <= LAST_CODE; ++code) {
        codes.push_back(code);
    }
    codes.push_back(FakeCoAuthStub::ENTER_FAIL_CODE);
    codes.push_back(FakeCoAuthStub::EXIT_FAIL_CODE);
    codes.push_back(LAST_CODE + 0x40000000U);  // enum out of range
    codes.push_back(0U);                        // below any command
    return codes;
}

void SweepCodes(sptr<FakeCoAuthStub> stub, const std::vector<uint32_t> &codes,
    const std::vector<uint8_t> &payload)
{
    constexpr int32_t roundCount = 4;
    constexpr int32_t poisonRound = 2;
    constexpr int32_t payloadRound = 3;
    std::vector<uint8_t> poison(POISON_SIZE, 0x7FU);
    for (uint32_t code : codes) {
        for (int32_t round = 0; round < roundCount; ++round) {
            MessageParcel data;
            if (round != 0) {
                (void)data.WriteInterfaceToken(ICoAuth::GetDescriptor());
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

void FuzzCoAuthStubOnRemoteRequest(Parcel &parcel)
{
    sptr<FakeCoAuthStub> stub = new (std::nothrow) FakeCoAuthStub();
    if (stub == nullptr) {
        return;
    }
    sptr<IRemoteObject> fakeExecutorCallbackObject(new (std::nothrow) FakeExecutorCallbackStub());
    if (fakeExecutorCallbackObject == nullptr) {
        return;
    }
    std::vector<uint8_t> payload;
    Common::FillFuzzUint8Vector(parcel, payload);

    SweepCodes(stub, BuildSweepCodes(), payload);

    // Exact replay of each code's request layout: default values
    {  // COMMAND_EXECUTOR_REGISTER
        MessageParcel data;
        (void)data.WriteInterfaceToken(ICoAuth::GetDescriptor());
        (void)IpcExecutorRegisterInfoBlockMarshalling(data, IpcExecutorRegisterInfo{});
        (void)data.WriteRemoteObject(fakeExecutorCallbackObject);
        (void)data.RewindRead(0);
        MessageParcel reply;
        MessageOption option;
        (void)stub->OnRemoteRequest(
            static_cast<uint32_t>(ICoAuthIpcCode::COMMAND_EXECUTOR_REGISTER),
            data, reply, option);
    }
}

IAM_FUZZ_REGISTER(FuzzCoAuthStubOnRemoteRequest);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
