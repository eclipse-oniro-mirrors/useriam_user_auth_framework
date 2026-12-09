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

#include "fake_user_auth_stub.h"
#include "fake_event_listener_callback_stub.h"
#include "fake_get_executor_property_callback_stub.h"
#include "fake_iam_callback_stub.h"
#include "fake_launch_service_callback_stub.h"
#include "fake_launch_service_list_callback_stub.h"
#include "fake_modal_callback_stub.h"
#include "fake_remote_auth_callback_stub.h"
#include "fake_set_executor_property_callback_stub.h"
#include "fake_user_recognition_callback_stub.h"
#include "fake_verify_token_callback_stub.h"
#include "fake_widget_callback_stub.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "parcel.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Sweeps every interface code of UserAuthStub through OnRemoteRequest:

constexpr uint32_t FIRST_CODE =
    static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_GET_AVAILABLE_STATUS);
constexpr uint32_t LAST_CODE =
    static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_NOTIFY_ENTERPRISE_ACCOUNT_AUTH_SUCCESS);
constexpr size_t POISON_SIZE = 512;
constexpr uint32_t OUT_OF_RANGE_CODE_OFFSET = 0x40000000U;
constexpr int32_t NUM_REQUEST_SHAPES = 4;

struct ReplayObjects final {
    sptr<IRemoteObject> eventListenerCallback;
    sptr<IRemoteObject> getExecutorPropertyCallback;
    sptr<IRemoteObject> iamCallback;
    sptr<IRemoteObject> launchServiceCallback;
    sptr<IRemoteObject> launchServiceListCallback;
    sptr<IRemoteObject> modalCallback;
    sptr<IRemoteObject> remoteAuthCallback;
    sptr<IRemoteObject> setExecutorPropertyCallback;
    sptr<IRemoteObject> userRecognitionCallback;
    sptr<IRemoteObject> verifyTokenCallback;
    sptr<IRemoteObject> widgetCallback;
};

bool CreateReplayObjects(ReplayObjects &objects)
{
    objects.eventListenerCallback = sptr<IRemoteObject>(new (std::nothrow) FakeEventListenerCallbackStub());
    objects.getExecutorPropertyCallback =
        sptr<IRemoteObject>(new (std::nothrow) FakeGetExecutorPropertyCallbackStub());
    objects.iamCallback = sptr<IRemoteObject>(new (std::nothrow) FakeIamCallbackStub());
    objects.launchServiceCallback = sptr<IRemoteObject>(new (std::nothrow) FakeLaunchServiceCallbackStub());
    objects.launchServiceListCallback =
        sptr<IRemoteObject>(new (std::nothrow) FakeLaunchServiceListCallbackStub());
    objects.modalCallback = sptr<IRemoteObject>(new (std::nothrow) FakeModalCallbackStub());
    objects.remoteAuthCallback = sptr<IRemoteObject>(new (std::nothrow) FakeRemoteAuthCallbackStub());
    objects.setExecutorPropertyCallback =
        sptr<IRemoteObject>(new (std::nothrow) FakeSetExecutorPropertyCallbackStub());
    objects.userRecognitionCallback =
        sptr<IRemoteObject>(new (std::nothrow) FakeUserRecognitionCallbackStub());
    objects.verifyTokenCallback = sptr<IRemoteObject>(new (std::nothrow) FakeVerifyTokenCallbackStub());
    objects.widgetCallback = sptr<IRemoteObject>(new (std::nothrow) FakeWidgetCallbackStub());
    return objects.eventListenerCallback != nullptr && objects.getExecutorPropertyCallback != nullptr &&
           objects.iamCallback != nullptr && objects.launchServiceCallback != nullptr &&
           objects.launchServiceListCallback != nullptr && objects.modalCallback != nullptr &&
           objects.remoteAuthCallback != nullptr && objects.setExecutorPropertyCallback != nullptr &&
           objects.userRecognitionCallback != nullptr && objects.verifyTokenCallback != nullptr &&
           objects.widgetCallback != nullptr;
}

std::vector<uint32_t> BuildSweepCodes()
{
    std::vector<uint32_t> codes;
    for (uint32_t code = FIRST_CODE; code <= LAST_CODE; ++code) {
        codes.push_back(code);
    }
    codes.push_back(FakeUserAuthStub::ENTER_FAIL_CODE);
    codes.push_back(FakeUserAuthStub::EXIT_FAIL_CODE);
    codes.push_back(LAST_CODE + OUT_OF_RANGE_CODE_OFFSET); // enum out of range
    codes.push_back(0U);                        // below any command
    return codes;
}

void SweepCodes(sptr<FakeUserAuthStub> stub, const std::vector<uint32_t> &codes,
    const std::vector<uint8_t> &payload)
{
    constexpr int32_t poisonRound = 2;
    constexpr int32_t payloadRound = 3;
    std::vector<uint8_t> poison(POISON_SIZE, 0x7FU);
    for (uint32_t code : codes) {
        for (int32_t round = 0; round < NUM_REQUEST_SHAPES; ++round) {
            MessageParcel data;
            if (round != 0) {
                (void)data.WriteInterfaceToken(IUserAuth::GetDescriptor());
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

void ReplayCommand(sptr<FakeUserAuthStub> stub, uint32_t code,
    const std::function<void(MessageParcel &)> &fill)
{
    MessageParcel data;
    (void)data.WriteInterfaceToken(IUserAuth::GetDescriptor());
    if (fill != nullptr) {
        fill(data);
    }
    (void)data.RewindRead(0);
    MessageParcel reply;
    MessageOption option;
    (void)stub->OnRemoteRequest(code, data, reply, option);
}

void ReplayPropertyRequests(sptr<FakeUserAuthStub> stub, const ReplayObjects &objects)
{
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_GET_PROPERTY),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(0);
            (void)data.WriteUint32(0);
            (void)data.WriteRemoteObject(objects.getExecutorPropertyCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_GET_PROPERTY_BY_ID),
        [&objects](MessageParcel &data) {
            (void)data.WriteUint64(0);
            (void)data.WriteInt32(0);
            (void)data.WriteUint32(0);
            (void)data.WriteRemoteObject(objects.getExecutorPropertyCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_SET_PROPERTY),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(0);
            (void)data.WriteUint8(0);
            (void)data.WriteRemoteObject(objects.setExecutorPropertyCallback);
        });
}

void ReplayAuthRequests(sptr<FakeUserAuthStub> stub, const ReplayObjects &objects)
{
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_AUTH_USER),
        [&objects](MessageParcel &data) {
            (void)IpcAuthParamInnerBlockMarshalling(data, IpcAuthParamInner{});
            (void)IpcRemoteAuthParamBlockMarshalling(data, IpcRemoteAuthParam{});
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_AUTH),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)IpcAuthParamInnerBlockMarshalling(data, IpcAuthParamInner{});
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_AUTH_WIDGET),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)IpcAuthParamInnerBlockMarshalling(data, IpcAuthParamInner{});
            (void)IpcWidgetParamInnerBlockMarshalling(data, IpcWidgetParamInner{});
            (void)data.WriteRemoteObject(objects.iamCallback);
            (void)data.WriteRemoteObject(objects.modalCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_IDENTIFY),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteUint8(0);
            (void)data.WriteInt32(0);
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
    // COMMAND_AUTH_WIDGET with only the first callback attached: the
    // second check then takes its null side.
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_AUTH_WIDGET),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)IpcAuthParamInnerBlockMarshalling(data, IpcAuthParamInner{});
            (void)IpcWidgetParamInnerBlockMarshalling(data, IpcWidgetParamInner{});
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
}

void ReplayListenerRequests(sptr<FakeUserAuthStub> stub, const ReplayObjects &objects)
{
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_REGISTER_WIDGET_CALLBACK),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteRemoteObject(objects.widgetCallback);
        });
    ReplayCommand(stub,
        static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_REGIST_USER_AUTH_SUCCESS_EVENT_LISTENER),
        [&objects](MessageParcel &data) {
            (void)data.WriteRemoteObject(objects.eventListenerCallback);
        });
    ReplayCommand(stub,
        static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_UN_REGIST_USER_AUTH_SUCCESS_EVENT_LISTENER),
        [&objects](MessageParcel &data) {
            (void)data.WriteRemoteObject(objects.eventListenerCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_REGISTER_REMOTE_AUTH_CALLBACK),
        [&objects](MessageParcel &data) {
            (void)data.WriteRemoteObject(objects.remoteAuthCallback);
        });
    ReplayCommand(stub,
        static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_REGISTER_USER_RECOGNITION_EVENT_LISTENER),
        [&objects](MessageParcel &data) {
            (void)data.WriteRemoteObject(objects.userRecognitionCallback);
        });
    ReplayCommand(stub,
        static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_UNREGISTER_USER_RECOGNITION_EVENT_LISTENER),
        [&objects](MessageParcel &data) {
            (void)data.WriteRemoteObject(objects.userRecognitionCallback);
        });
}

void ReplayTokenRequests(sptr<FakeUserAuthStub> stub, const ReplayObjects &objects)
{
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_PREPARE_REMOTE_AUTH),
        [&objects](MessageParcel &data) {
            (void)data.WriteString16(u"");
            (void)data.WriteRemoteObject(objects.iamCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_VERIFY_AUTH_TOKEN),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteUint8(0);
            (void)data.WriteUint64(0);
            (void)data.WriteRemoteObject(objects.verifyTokenCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_GET_AUTH_LOCK_STATE),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteRemoteObject(objects.getExecutorPropertyCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_REDEEM_SCHEDULED_AUTH_TOKEN),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteUint8(0);
            (void)data.WriteInt32(0);
            (void)data.WriteUint8(0);
            (void)data.WriteRemoteObject(objects.verifyTokenCallback);
        });
}

void ReplayLaunchServiceRequests(sptr<FakeUserAuthStub> stub, const ReplayObjects &objects)
{
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_REGISTER_LAUNCH_SERVICE),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)IpcLaunchServiceRegisterInfoBlockMarshalling(data, IpcLaunchServiceRegisterInfo{});
            (void)data.WriteRemoteObject(objects.launchServiceListCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_UN_REGISTER_LAUNCH_SERVICE),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(1);
            (void)IpcLaunchServiceKeyBlockMarshalling(data, IpcLaunchServiceKey{});
            (void)data.WriteRemoteObject(objects.launchServiceCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_GET_LAUNCH_SERVICE_INFO),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(1);
            (void)IpcLaunchServiceKeyBlockMarshalling(data, IpcLaunchServiceKey{});
            (void)data.WriteRemoteObject(objects.launchServiceListCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_GET_LAUNCH_SERVICE_LIST),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(1);
            (void)data.WriteInt32(0);
            (void)data.WriteRemoteObject(objects.launchServiceListCallback);
        });
    ReplayCommand(stub, static_cast<uint32_t>(IUserAuthIpcCode::COMMAND_SET_LAUNCH_SERVICE_STATE),
        [&objects](MessageParcel &data) {
            (void)data.WriteInt32(0);
            (void)data.WriteInt32(0);
            (void)data.WriteUint8(0);
            (void)data.WriteInt32(0);
            (void)data.WriteRemoteObject(objects.launchServiceCallback);
        });
}

void FuzzUserAuthStubOnRemoteRequest(Parcel &parcel)
{
    sptr<FakeUserAuthStub> stub = new (std::nothrow) FakeUserAuthStub();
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
    ReplayPropertyRequests(stub, objects);
    ReplayAuthRequests(stub, objects);
    ReplayListenerRequests(stub, objects);
    ReplayTokenRequests(stub, objects);
    ReplayLaunchServiceRequests(stub, objects);
}
IAM_FUZZ_REGISTER(FuzzUserAuthStubOnRemoteRequest);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
