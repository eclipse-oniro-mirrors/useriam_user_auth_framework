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

// Branch-driven cases for the generated user_recognition_callback_stub.cpp

#define LOG_FILE_ID LOG_FILE_USER_RECOGNITION_CALLBACK_SERVICE

#include "fake_user_recognition_callback_stub.h"

#include <cstdint>

#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iuser_recognition_callback.h"
#include "message_parcel.h"
#include "parcel.h"
#include "user_auth_client_defines.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t UNKNOWN_CODE_OFFSET = 100U;

// Marshal one IpcUserRecognitionResult exactly like the generated proxy does
// (int32 status, int32 userId, string16 userInfo, int32 flag, uint32 atl).
bool WriteRecognitionResult(MessageParcel &data, int32_t status, int32_t userId, const std::string &info,
    bool hasAtl, uint32_t atl)
{
    return data.WriteInt32(status) && data.WriteInt32(userId) && data.WriteString16(Str8ToStr16(info)) &&
        data.WriteInt32(hasAtl ? 1 : 0) && data.WriteUint32(atl);
}

// One OnRemoteRequest call on the fake stub; returns the stub's answer.
int32_t SendRecognitionEvent(FakeUserRecognitionCallbackStub &stub, uint32_t code, bool writeToken, bool writeBody,
    int32_t status)
{
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    if (writeToken) {
        (void)data.WriteInterfaceToken(IUserRecognitionCallback::GetDescriptor());
    }
    if (writeBody) {
        (void)WriteRecognitionResult(data, status, MAIN_USER_ID, "fuzz", true, ATL1);
    }
    return stub.OnRemoteRequest(code, data, reply, option);
}

void FuzzRecognitionStubRequest(Parcel &parcel)
{
    IAM_LOGI("start");
    FakeUserRecognitionCallbackStub stub;
    const uint32_t command = static_cast<uint32_t>(IUserRecognitionCallbackIpcCode::COMMAND_ON_USER_RECOGNITION_EVENT);
    // happy path: matching token + full payload, alternating inner errCode
    (void)SendRecognitionEvent(stub, command, true, true, static_cast<int32_t>(UserRecognitionStatus::MATCH));
    (void)SendRecognitionEvent(stub, command, true, true, static_cast<int32_t>(UserRecognitionStatus::MISMATCH));
    // matching token, empty body: unmarshalling reads defaults, still succeeds
    (void)SendRecognitionEvent(stub, command, true, false, 0);
    // missing token: descriptor mismatch arm
    (void)SendRecognitionEvent(stub, command, false, true, 0);
    // unknown code: default arm falls through to IPCObjectStub::OnRemoteRequest
    (void)SendRecognitionEvent(stub, command + UNKNOWN_CODE_OFFSET, true, false, 0);
    // CallbackEnter / CallbackExit failure arms (codes reserved by the fake)
    (void)SendRecognitionEvent(stub, FakeUserRecognitionCallbackStub::ENTER_FAIL_CODE, true, false, 0);
    (void)SendRecognitionEvent(stub, FakeUserRecognitionCallbackStub::EXIT_FAIL_CODE, true, true, 0);
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzRecognitionStubRequest);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
