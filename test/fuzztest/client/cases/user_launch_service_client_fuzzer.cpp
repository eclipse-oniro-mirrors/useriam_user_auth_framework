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

// Branch-driven cases for frameworks/native/client/src/user_launch_service_client_impl.cpp

#define LOG_FILE_ID LOG_FILE_USER_LAUNCH_SERVICE_CLIENT_IMPL

#include "user_launch_service_client.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "dummy_launch_service_client_callback.h"
#include "dummy_launch_service_client_list_callback.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "parcel.h"
#include "user_launch_service_client_defines.h"

#define LOG_TAG "USER_LAUNCH_SERVICE_SDK"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t SERVICE_LIST_MODULO = 4;

std::shared_ptr<LaunchServiceCallback> MakeCallback(bool null)
{
    if (null) {
        return nullptr;
    }
    return std::make_shared<DummyLaunchServiceClientCallback>();
}

std::shared_ptr<LaunchServiceListCallback> MakeListCallback(bool null)
{
    if (null) {
        return nullptr;
    }
    return std::make_shared<DummyLaunchServiceClientListCallback>();
}

// The optional key: absent, or present with parcel-grown names.
std::optional<LaunchServiceKey> MakeKey(Parcel &parcel)
{
    if (!parcel.ReadBool()) {
        return std::nullopt;
    }
    LaunchServiceKey key;
    Common::FillFuzzString(parcel, key.serviceName);
    Common::FillFuzzString(parcel, key.moduleName);
    return key;
}

void FillRegisterInfo(Parcel &parcel, LaunchServiceRegisterInfo &info)
{
    info.uid = parcel.ReadInt32();
    Common::FillFuzzString(parcel, info.serviceKey.serviceName);
    Common::FillFuzzString(parcel, info.serviceKey.moduleName);
    Common::FillFuzzString(parcel, info.bundleInfo.ownerBundleName);
    info.bundleInfo.appIndex = parcel.ReadInt32();
    Common::FillFuzzString(parcel, info.bundleInfo.appIdentifier);
    info.serviceInfo.serviceType = static_cast<LaunchServiceType>(parcel.ReadInt32());
    Common::FillFuzzString(parcel, info.serviceInfo.additionalInfo);
}

// RegisterLaunchService: the null-callback guard, then the success path with a
// parcel-sized list (the conversion loop runs 0..N times).
void FuzzLaunchServiceClientRegister(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<LaunchServiceRegisterInfo> serviceList;
    uint32_t count = parcel.ReadUint32() % SERVICE_LIST_MODULO;
    for (uint32_t i = 0; i < count; ++i) {
        LaunchServiceRegisterInfo info;
        FillRegisterInfo(parcel, info);
        serviceList.push_back(info);
    }
    UserLaunchServiceClient::GetInstance().RegisterLaunchService(serviceList, MakeListCallback(parcel.ReadBool()));
    UserLaunchServiceClient::GetInstance().RegisterLaunchService(serviceList, MakeListCallback(parcel.ReadBool()));
    IAM_LOGI("end");
}

// UnRegisterLaunchService and GetLaunchServiceInfo share the key handling:
// absent key, and present key (both arms of `key.has_value()`).
void FuzzLaunchServiceClientUnRegister(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t uid = parcel.ReadInt32();
    std::optional<LaunchServiceKey> key = MakeKey(parcel);
    UserLaunchServiceClient::GetInstance().UnRegisterLaunchService(uid, key, MakeCallback(parcel.ReadBool()));
    UserLaunchServiceClient::GetInstance().UnRegisterLaunchService(uid, std::nullopt,
        MakeCallback(parcel.ReadBool()));
    IAM_LOGI("end");
}

void FuzzLaunchServiceClientGetInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t uid = parcel.ReadInt32();
    std::optional<LaunchServiceKey> key = MakeKey(parcel);
    UserLaunchServiceClient::GetInstance().GetLaunchServiceInfo(uid, key, MakeListCallback(parcel.ReadBool()));
    UserLaunchServiceClient::GetInstance().GetLaunchServiceInfo(uid, std::nullopt,
        MakeListCallback(parcel.ReadBool()));
    IAM_LOGI("end");
}

// GetLaunchServiceList: userId given and not given (both arms of
// `userId.has_value()`), each with a null and a live callback.
void FuzzLaunchServiceClientGetList(Parcel &parcel)
{
    IAM_LOGI("start");
    std::optional<int32_t> userId = parcel.ReadBool() ? std::optional<int32_t>(parcel.ReadInt32()) : std::nullopt;
    UserLaunchServiceClient &client = UserLaunchServiceClient::GetInstance();
    client.GetLaunchServiceList(userId, MakeListCallback(parcel.ReadBool()));
    client.GetLaunchServiceList(std::nullopt, MakeListCallback(parcel.ReadBool()));
    IAM_LOGI("end");
}

// SetLaunchServiceState: null-callback guard and success path, with a
// parcel-grown token and each LaunchServiceState value.
void FuzzLaunchServiceClientSetState(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t uid = parcel.ReadInt32();
    std::vector<uint8_t> token;
    Common::FillFuzzUint8Vector(parcel, token);
    const LaunchServiceState states[] = {LaunchServiceState::DEACTIVATE, LaunchServiceState::ACTIVATE};
    const LaunchServiceState state = states[parcel.ReadUint32() %
        (sizeof(states) / sizeof(states[0]))];
    UserLaunchServiceClient &client = UserLaunchServiceClient::GetInstance();
    client.SetLaunchServiceState(uid, token, state, MakeCallback(parcel.ReadBool()));
    client.SetLaunchServiceState(uid, token, state, MakeCallback(parcel.ReadBool()));
    IAM_LOGI("end");
}

// The two synchronous list setters: no callback, so both arms of `isAdd` and a
// parcel-sized identifier list are the only inputs.
void FuzzLaunchServiceClientDaemonLists(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t userId = parcel.ReadInt32();
    std::vector<std::string> appIdentifiers;
    uint32_t count = parcel.ReadUint32() % SERVICE_LIST_MODULO;
    for (uint32_t i = 0; i < count; ++i) {
        std::string identifier;
        Common::FillFuzzString(parcel, identifier);
        appIdentifiers.push_back(identifier);
    }
    UserLaunchServiceClient &client = UserLaunchServiceClient::GetInstance();
    (void)client.SetDaemonAllowedlist(userId, appIdentifiers, parcel.ReadBool());
    (void)client.SetDaemonForbiddenlist(userId, appIdentifiers, parcel.ReadBool());
    IAM_LOGI("end");
}

// One dispatch over every entry point with a null callback, so all five
// null-callback guards are taken deterministically on the first run.
void FuzzLaunchServiceClientNullCallbacks(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    UserLaunchServiceClient &client = UserLaunchServiceClient::GetInstance();
    std::shared_ptr<LaunchServiceCallback> nullCallback;
    std::shared_ptr<LaunchServiceListCallback> nullListCallback;
    client.RegisterLaunchService({}, nullListCallback);
    client.UnRegisterLaunchService(0, std::nullopt, nullCallback);
    client.GetLaunchServiceInfo(0, std::nullopt, nullListCallback);
    client.GetLaunchServiceList(std::nullopt, nullListCallback);
    client.SetLaunchServiceState(0, {}, LaunchServiceState::ACTIVATE, nullCallback);
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzLaunchServiceClientRegister);
IAM_FUZZ_REGISTER(FuzzLaunchServiceClientUnRegister);
IAM_FUZZ_REGISTER(FuzzLaunchServiceClientGetInfo);
IAM_FUZZ_REGISTER(FuzzLaunchServiceClientGetList);
IAM_FUZZ_REGISTER(FuzzLaunchServiceClientSetState);
IAM_FUZZ_REGISTER(FuzzLaunchServiceClientDaemonLists);
IAM_FUZZ_REGISTER(FuzzLaunchServiceClientNullCallbacks);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
