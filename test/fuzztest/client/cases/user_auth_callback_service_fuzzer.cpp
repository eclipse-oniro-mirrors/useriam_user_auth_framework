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

// Branch-driven cases for frameworks/native/client/src/user_auth_callback_service.cpp

#define LOG_FILE_ID LOG_FILE_USER_AUTH_CALLBACK_SERVICE

#include "auth_common.h"
#include "user_auth_callback_service.h"

#include <cstdint>
#include <memory>
#include <vector>

/* one file per stand-in class */
#include "dummy_authentication_callback.h"
#include "dummy_identification_callback.h"
#include "dummy_prepare_remote_auth_callback.h"
#include "dummy_auth_modal_client_callback.h"
#include "fuzz_registry.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SDK"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

std::vector<uint8_t> ExtraInfoFromParcel(Parcel &parcel)
{
    std::vector<uint8_t> extraInfo;
    Common::FillFuzzUint8Vector(parcel, extraInfo);
    return extraInfo;
}

// Result twice: the first call is delivered, the second hits the first-wins
// guard ("duplicated result ignored").
void DeliverResultTwice(Parcel &parcel, UserAuthCallbackService &service)
{
    int32_t resultCode = parcel.ReadInt32();
    std::vector<uint8_t> extraInfo = ExtraInfoFromParcel(parcel);
    (void)service.OnResult(resultCode, extraInfo);
    (void)service.OnResult(resultCode, extraInfo);
}

void FuzzAuthCallbackServiceOnResult(Parcel &parcel)
{
    IAM_LOGI("start");
    UserAuthCallbackService service(std::make_shared<DummyAuthenticationCallback>());
    DeliverResultTwice(parcel, service);
    IAM_LOGI("end");
}

void FuzzAuthModalCallbackServiceOnResult(Parcel &parcel)
{
    IAM_LOGI("start");
    UserAuthCallbackService service(std::make_shared<DummyAuthenticationCallback>(),
        std::make_shared<DummyAuthModalClientCallback>());
    DeliverResultTwice(parcel, service);
    IAM_LOGI("end");
}

void FuzzIdentifyCallbackServiceOnResult(Parcel &parcel)
{
    IAM_LOGI("start");
    UserAuthCallbackService service(std::make_shared<DummyIdentificationCallback>());
    DeliverResultTwice(parcel, service);
    IAM_LOGI("end");
}

void FuzzPrepareRemoteAuthCallbackServiceOnResult(Parcel &parcel)
{
    IAM_LOGI("start");
    UserAuthCallbackService service(std::make_shared<DummyPrepareRemoteAuthCallback>());
    DeliverResultTwice(parcel, service);
    IAM_LOGI("end");
}

// A null impl in every constructor slot: OnResult falls through all three
// dispatch arms to "all callback is nullptr" -> GENERAL_ERROR.
void FuzzNullCallbackServiceOnResult(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t resultCode = parcel.ReadInt32();
    std::vector<uint8_t> extraInfo = ExtraInfoFromParcel(parcel);
    UserAuthCallbackService auth(std::shared_ptr<AuthenticationCallback>(nullptr));
    (void)auth.OnResult(resultCode, extraInfo);
    UserAuthCallbackService modal(std::shared_ptr<AuthenticationCallback>(nullptr),
        std::make_shared<DummyAuthModalClientCallback>());
    (void)modal.OnResult(resultCode, extraInfo);
    UserAuthCallbackService identify(std::shared_ptr<IdentificationCallback>(nullptr));
    (void)identify.OnResult(resultCode, extraInfo);
    UserAuthCallbackService remote(std::shared_ptr<PrepareRemoteAuthCallback>(nullptr));
    (void)remote.OnResult(resultCode, extraInfo);
    IAM_LOGI("end");
}

void FuzzAuthCallbackServiceOnAcquireInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    UserAuthCallbackService service(std::make_shared<DummyAuthenticationCallback>());
    int32_t module = parcel.ReadInt32();
    int32_t acquireInfo = parcel.ReadInt32();
    std::vector<uint8_t> extraInfo = ExtraInfoFromParcel(parcel);
    (void)service.OnAcquireInfo(module, acquireInfo, extraInfo);
    IAM_LOGI("end");
}

// With a modal: the "modal is init" arm is evaluated (and not taken, the dummy
// reports "not init"), for a normal acquire code and for the widget-released one.
void FuzzAuthModalCallbackServiceOnAcquireInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    UserAuthCallbackService service(std::make_shared<DummyAuthenticationCallback>(),
        std::make_shared<DummyAuthModalClientCallback>());
    int32_t module = parcel.ReadInt32();
    std::vector<uint8_t> extraInfo = ExtraInfoFromParcel(parcel);
    (void)service.OnAcquireInfo(module, parcel.ReadInt32(), extraInfo);
    (void)service.OnAcquireInfo(module, UserAuthTipCode::TIP_CODE_WIDGET_RELEASED, extraInfo);
    IAM_LOGI("end");
}

// Identify (delivered), prepare-remote-auth (logged as unsupported) and the
// all-null fallback: the three remaining arms of the OnAcquireInfo ladder.
void FuzzOtherCallbackServiceOnAcquireInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t module = parcel.ReadInt32();
    int32_t acquireInfo = parcel.ReadInt32();
    std::vector<uint8_t> extraInfo = ExtraInfoFromParcel(parcel);
    UserAuthCallbackService identify(std::make_shared<DummyIdentificationCallback>());
    (void)identify.OnAcquireInfo(module, acquireInfo, extraInfo);
    UserAuthCallbackService remote(std::make_shared<DummyPrepareRemoteAuthCallback>());
    (void)remote.OnAcquireInfo(module, acquireInfo, extraInfo);
    UserAuthCallbackService none(std::shared_ptr<AuthenticationCallback>(nullptr));
    (void)none.OnAcquireInfo(module, acquireInfo, extraInfo);
    IAM_LOGI("end");
}

// CallbackEnter / CallbackExit are plain pass-throughs.
void FuzzCallbackServiceEnterExit(Parcel &parcel)
{
    IAM_LOGI("start");
    UserAuthCallbackService service(std::make_shared<DummyAuthenticationCallback>());
    (void)service.CallbackEnter(parcel.ReadUint32());
    (void)service.CallbackExit(parcel.ReadUint32(), parcel.ReadInt32());
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzAuthCallbackServiceOnResult);
IAM_FUZZ_REGISTER(FuzzAuthModalCallbackServiceOnResult);
IAM_FUZZ_REGISTER(FuzzIdentifyCallbackServiceOnResult);
IAM_FUZZ_REGISTER(FuzzPrepareRemoteAuthCallbackServiceOnResult);
IAM_FUZZ_REGISTER(FuzzNullCallbackServiceOnResult);
IAM_FUZZ_REGISTER(FuzzAuthCallbackServiceOnAcquireInfo);
IAM_FUZZ_REGISTER(FuzzAuthModalCallbackServiceOnAcquireInfo);
IAM_FUZZ_REGISTER(FuzzOtherCallbackServiceOnAcquireInfo);
IAM_FUZZ_REGISTER(FuzzCallbackServiceEnterExit);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
