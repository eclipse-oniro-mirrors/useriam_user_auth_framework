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
#include <functional>
#include <vector>

#include <message_option.h>
#include <message_parcel.h>
#include <refbase.h>

#include "fake_user_idm_stub.h"
#include "fake_event_listener_callback_stub.h"
#include "fake_iam_callback_stub.h"
#include "fake_idm_get_cred_info_callback_stub.h"
#include "fake_idm_get_secure_user_info_callback_stub.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "parcel.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Sweeps every interface code of UserIdmStub through OnRemoteRequest:

constexpr uint32_t FIRST_CODE =
    static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_OPEN_SESSION);
constexpr uint32_t LAST_CODE =
    static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_GET_LATEST_ENROLLMENT_TIME);
constexpr size_t POISON_SIZE = 512; // 512 bytes of 0x7F: a 4-byte read yields 0x7F7F7F7F, over every size limit

struct ReplayObjects final {
    sptr<IRemoteObject> eventListenerCallback;
    sptr<IRemoteObject> iamCallback;
    sptr<IRemoteObject> credInfoCallback;
    sptr<IRemoteObject> secureUserInfoCallback;
};

bool CreateReplayObjects(ReplayObjects &objects)
{
    objects.eventListenerCallback = sptr<IRemoteObject>(new (std::nothrow) FakeEventListenerCallbackStub());
    objects.iamCallback = sptr<IRemoteObject>(new (std::nothrow) FakeIamCallbackStub());
    objects.credInfoCallback = sptr<IRemoteObject>(new (std::nothrow) FakeIdmGetCredInfoCallbackStub());
    objects.secureUserInfoCallback = sptr<IRemoteObject>(new (std::nothrow) FakeIdmGetSecureUserInfoCallbackStub());
    return objects.eventListenerCallback != nullptr && objects.iamCallback != nullptr &&
           objects.credInfoCallback != nullptr && objects.secureUserInfoCallback != nullptr;
}

std::vector<uint32_t> BuildSweepCodes()
{
    std::vector<uint32_t> codes;
    for (uint32_t code = FIRST_CODE; code <= LAST_CODE; ++code) {
        codes.push_back(code);
    }
    codes.push_back(FakeUserIdmStub::ENTER_FAIL_CODE);
    codes.push_back(FakeUserIdmStub::EXIT_FAIL_CODE);
    codes.push_back(LAST_CODE + 0x40000000U);  // enum out of range
    codes.push_back(0U);                        // below any command
    return codes;
}

void SweepCodes(sptr<FakeUserIdmStub> stub, const std::vector<uint32_t> &codes,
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
                (void)data.WriteInterfaceToken(IUserIdm::GetDescriptor());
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

void ReplayCommand(sptr<FakeUserIdmStub> stub, uint32_t code,
    const std::function<void(MessageParcel &)> &fill)
{
    MessageParcel data;
    (void)data.WriteInterfaceToken(IUserIdm::GetDescriptor());
    if (fill != nullptr) {
        fill(data);
    }
    (void)data.RewindRead(0);
    MessageParcel reply;
    MessageOption option;
    (void)stub->OnRemoteRequest(code, data, reply, option);
}

void ReplayInfoAndCredentialRequests(sptr<FakeUserIdmStub> stub, const ReplayObjects &objects)
{
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_GET_CREDENTIAL_INFO),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(0);
            (void)data.WriteRemoteObject(objects.credInfoCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_GET_SEC_INFO),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteRemoteObject(objects.secureUserInfoCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_ADD_CREDENTIAL),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)IpcCredentialParaBlockMarshalling(data, IpcCredentialPara{});
            (void)data.WriteRemoteObject(objects.iamCallback);
            (void)data.WriteInt32(1);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_UPDATE_CREDENTIAL),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)IpcCredentialParaBlockMarshalling(data, IpcCredentialPara{});
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
}

void ReplayDeleteRequests(sptr<FakeUserIdmStub> stub, const ReplayObjects &objects)
{
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_ENFORCE_DEL_USER),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_DEL_USER),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(0);
            (void)data.WriteUint8(0);
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_DEL_CREDENTIAL),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteUint64(0);
            (void)data.WriteInt32(0);
            (void)data.WriteUint8(0);
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_CLEAR_REDUNDANCY_CREDENTIAL),
        [&objects](MessageParcel &data) {
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
}

void ReplayListenerAndSubProfileRequests(sptr<FakeUserIdmStub> stub, const ReplayObjects &objects)
{
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_REGIST_CRED_CHANGE_EVENT_LISTENER),
        [&objects](MessageParcel &data) {
            (void)data.WriteRemoteObject(objects.eventListenerCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_UN_REGIST_CRED_CHANGE_EVENT_LISTENER),
        [&objects](MessageParcel &data) {
            (void)data.WriteRemoteObject(objects.eventListenerCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserIdmIpcCode::COMMAND_DELETE_SUB_PROFILE),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(0);
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
}

void FuzzUserIdmStubOnRemoteRequest(Parcel &parcel)
{
    sptr<FakeUserIdmStub> stub = new (std::nothrow) FakeUserIdmStub();
    if (stub == nullptr) {
        return;
    }
    ReplayObjects objects;
    if (!CreateReplayObjects(objects)) {
        return;
    }
    std::vector<uint8_t> payload;
    Common::FillFuzzUint8Vector(parcel, payload);
    SweepCodes(stub, BuildSweepCodes(), payload);
    ReplayInfoAndCredentialRequests(stub, objects);
    ReplayDeleteRequests(stub, objects);
    ReplayListenerAndSubProfileRequests(stub, objects);
}
IAM_FUZZ_REGISTER(FuzzUserIdmStubOnRemoteRequest);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
