/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "user_auth_client_fuzzer.h"

#include "parcel.h"

#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"

#include "modal_callback_service.h"
#include "user_auth_client_impl.h"
#include "user_auth_callback_service.h"
#include "user_auth_modal_inner_callback.h"
#include "user_auth_napi_client_impl.h"
#include "user_launch_service_client.h"
#include "attributes.h"
#include "co_auth_client.h"
#include "co_auth_client_callback.h"
#include "co_auth_client_defines.h"
#include "dummy_auth_modal_client_callback.h"
#include "dummy_launch_service_client_callback.h"
#include "dummy_launch_service_client_list_callback.h"
#include "event_listener_callback_service.h"
#include "executor_callback_service.h"
#include "executor_messenger_client.h"
#include "fake_auth_proxy_object.h"
#include "fake_executor_messenger_stub.h"
#include "fake_set_widget_param_callback_stub.h"
#include "iam_common_defines.h"
#include "remote_auth_callback_service.h"
#include "remote_auth_client_callback.h"
#include "set_widget_param_callback.h"
#include "user_access_ctrl_callback_service.h"
#include "user_access_ctrl_client.h"
#include "user_auth_client_callback.h"
#include "user_auth_client_defines.h"
#include "user_auth_common_defines.h"
#include "user_idm_callback_service.h"
#include "user_idm_client.h"
#include "user_idm_client_callback.h"
#include "user_idm_client_defines.h"
#include "user_launch_service_callback_service.h"
#include "user_recognition_callback_service.h"
#include "widget_callback_service.h"

#define LOG_TAG "USER_AUTH_SDK"
#define LOG_FILE_ID LOG_FILE_USER_AUTH_CLIENT_IMPL

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
class DummyGetPropCallback final : public GetPropCallback {
public:
    void OnResult(int32_t result, const Attributes &extraInfo)
    {
        IAM_LOGI("start");
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummySetPropCallback final : public SetPropCallback {
public:
    void OnResult(int32_t result, const Attributes &extraInfo)
    {
        IAM_LOGI("start");
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyAuthenticationCallback final : public AuthenticationCallback {
public:
    void OnAcquireInfo(int32_t module, uint32_t acquireInfo, const Attributes &extraInfo)
    {
        IAM_LOGI("start");
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
    }

    void OnResult(int32_t result, const Attributes &extraInfo)
    {
        IAM_LOGI("start");
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyIdentificationCallback final : public IdentificationCallback {
public:
    void OnAcquireInfo(int32_t module, uint32_t acquireInfo, const Attributes &extraInfo)
    {
        IAM_LOGI("start");
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
    }

    void OnResult(int32_t result, const Attributes &extraInfo)
    {
        IAM_LOGI("start");
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyPrepareRemoteAuthCallback final : public PrepareRemoteAuthCallback {
public:
    void OnResult(int32_t result)
    {
        IAM_LOGI("start");
        static_cast<void>(result);
    }
};

class DummyIUserAuthWidgetCallback final : public IUserAuthWidgetCallback {
public:
    void SendCommand(const std::string &cmdData)
    {
        IAM_LOGI("start");
        static_cast<void>(cmdData);
    }
};

class DummyAuthSuccessEventListener final : public AuthSuccessEventListener {
public:
    void OnNotifyAuthSuccessEvent(int32_t userId, AuthType authType, const AuthSuccessEventInfo &info) override
    {
        IAM_LOGI("start");
        static_cast<void>(userId);
        static_cast<void>(authType);
        static_cast<void>(info);
    }
};

class DummyUserRecognitionEventListener final : public UserRecognitionEventListener {
public:
    void OnUserRecognitionEvent(const UserRecognitionResult &result) override
    {
        IAM_LOGI("start");
        static_cast<void>(result);
    }
};

class DummyUserAuthModalClientCallback final : public UserAuthModalClientCallback {
public:
    void SendCommand(uint64_t contextId, const std::string &cmdData)
    {
        IAM_LOGI("start");
        static_cast<void>(contextId);
        static_cast<void>(cmdData);
    }

    bool IsModalInit()
    {
        IAM_LOGI("start");
        return true;
    }

    bool IsModalDestroy()
    {
        IAM_LOGI("start");
        return false;
    }

private:
    void CancelAuthentication(uint64_t contextId, int32_t cancelReason)
    {
        IAM_LOGI("start");
        static_cast<void>(contextId);
        static_cast<void>(cancelReason);
    }
};

class DummyLaunchServiceCallback final : public LaunchServiceCallback {
public:
    void OnResult(int32_t result)
    {
        IAM_LOGI("start");
        static_cast<void>(result);
    }
};

class DummyLaunchServiceListCallback final : public LaunchServiceListCallback {
public:
    void OnResult(int32_t result, const std::vector<LaunchServiceFlatInfo> &serviceList)
    {
        IAM_LOGI("start");
        static_cast<void>(result);
        static_cast<void>(serviceList);
    }
};

void FuzzClientGetEnrolledState(Parcel &parcel)
{
    IAM_LOGI("start");
    auto apiVersion = parcel.ReadInt32();
    auto authType = static_cast<AuthType>(parcel.ReadInt32());
    EnrolledState enrolledState = {};
    UserAuthClientImpl::GetInstance().GetEnrolledState(apiVersion, authType, enrolledState);
    IAM_LOGI("end");
}

void FuzzClientGetAvailableStatus(Parcel &parcel)
{
    IAM_LOGI("start");
    auto authType = static_cast<AuthType>(parcel.ReadInt32());
    auto atl = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    auto userId = static_cast<AuthTrustLevel>(parcel.ReadInt32());
    auto apiVersion = static_cast<AuthTrustLevel>(parcel.ReadInt32());
    UserAuthClientImpl::GetInstance().GetAvailableStatus(userId, authType, atl);
    UserAuthClientImpl::GetInstance().GetNorthAvailableStatus(apiVersion, authType, atl);
    UserAuthClientImpl::GetInstance().GetAvailableStatus(authType, atl);
    IAM_LOGI("end");
}

void FuzzClientCheckUserRecognitionCapability(Parcel &parcel)
{
    IAM_LOGI("start");
    UserAuthClientImpl::GetInstance().CheckUserRecognitionCapability();
    IAM_LOGI("end");
}

void FuzzClientGetUserRecognitionResult(Parcel &parcel)
{
    IAM_LOGI("start");
    UserRecognitionResult result;
    UserAuthClientImpl::GetInstance().GetUserRecognitionResult(result);
    IAM_LOGI("end");
}

void FuzzClientRegisterUserRecognitionEventListener(Parcel &parcel)
{
    IAM_LOGI("start");
    if (parcel.ReadBool()) {
        auto listener = Common::MakeShared<DummyUserRecognitionEventListener>();
        UserAuthClientImpl::GetInstance().RegisterUserRecognitionEventListener(listener);
        UserAuthClientImpl::GetInstance().UnregisterUserRecognitionEventListener(listener);
        return;
    }
    std::shared_ptr<UserRecognitionEventListener> nullListener = nullptr;
    UserAuthClientImpl::GetInstance().RegisterUserRecognitionEventListener(nullListener);
    UserAuthClientImpl::GetInstance().UnregisterUserRecognitionEventListener(nullListener);
    IAM_LOGI("end");
}

void FuzzClientGetProperty(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t userId = parcel.ReadInt32();
    GetPropertyRequest request = {};
    request.authType = static_cast<AuthType>(parcel.ReadInt32());
    request.keys.push_back(static_cast<Attributes::AttributeKey>(parcel.ReadUint32()));
    auto callback = Common::MakeShared<DummyGetPropCallback>();
    UserAuthClient::GetInstance().GetProperty(userId, request, callback);
    UserAuthClient::GetInstance().GetProperty(userId, request, nullptr);
    IAM_LOGI("end");
}

void FuzzClientGetAuthLockState(Parcel &parcel)
{
    IAM_LOGI("start");
    auto authType = static_cast<AuthType>(parcel.ReadInt32());
    auto callback = Common::MakeShared<DummyGetPropCallback>();
    UserAuthClientImpl::GetInstance().GetAuthLockState(authType, callback);
    UserAuthClientImpl::GetInstance().GetAuthLockState(authType, nullptr);
    IAM_LOGI("end");
}

void FuzzClientSetProperty(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t userId = parcel.ReadInt32();
    SetPropertyRequest request = {};
    request.authType = static_cast<AuthType>(parcel.ReadInt32());
    request.mode = static_cast<PropertyMode>(parcel.ReadUint32());
    auto callback = Common::MakeShared<DummySetPropCallback>();
    UserAuthClient::GetInstance().SetProperty(userId, request, callback);
    UserAuthClient::GetInstance().SetProperty(userId, request, nullptr);
    IAM_LOGI("end");
}

void FuzzClientBeginAuthentication001(Parcel &parcel)
{
    IAM_LOGI("start");
    AuthParam authParam = {};
    authParam.userId = parcel.ReadInt32();
    Common::FillFuzzUint8Vector(parcel, authParam.challenge);
    authParam.authType = static_cast<AuthType>(parcel.ReadInt32());
    authParam.authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    auto callback = Common::MakeShared<DummyAuthenticationCallback>();
    UserAuthClient::GetInstance().BeginAuthentication(authParam, callback);
    UserAuthClient::GetInstance().BeginAuthentication(authParam, nullptr);
    IAM_LOGI("end");
}

void FuzzClientBeginAuthentication002(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t apiVersion = parcel.ReadInt32();
    std::vector<uint8_t> challenge;
    Common::FillFuzzUint8Vector(parcel, challenge);
    auto authType = static_cast<AuthType>(parcel.ReadInt32());
    auto atl = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    auto callback = Common::MakeShared<DummyAuthenticationCallback>();
    UserAuthClientImpl::GetInstance().BeginNorthAuthentication(apiVersion, challenge, authType, atl, callback);
    UserAuthClientImpl::GetInstance().BeginNorthAuthentication(apiVersion, challenge, authType, atl, nullptr);
    IAM_LOGI("end");
}

void FuzzClientCancelAuthentication(Parcel &parcel)
{
    IAM_LOGI("start");
    uint64_t contextId = parcel.ReadUint64();
    UserAuthClient::GetInstance().CancelAuthentication(contextId);
    IAM_LOGI("end");
}

void FuzzClientBeginIdentification(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<uint8_t> challenge;
    Common::FillFuzzUint8Vector(parcel, challenge);
    auto authType = static_cast<AuthType>(parcel.ReadInt32());
    auto callback = Common::MakeShared<DummyIdentificationCallback>();
    UserAuthClient::GetInstance().BeginIdentification(challenge, authType, callback);
    UserAuthClient::GetInstance().BeginIdentification(challenge, authType, nullptr);
    IAM_LOGI("end");
}

void FuzzCancelIdentification(Parcel &parcel)
{
    IAM_LOGI("start");
    uint64_t contextId = parcel.ReadUint64();
    UserAuthClient::GetInstance().CancelIdentification(contextId);
    IAM_LOGI("end");
}

void FuzzClientGetVersion(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel.ReadInt32());
    int32_t version = -1;
    UserAuthClientImpl::GetInstance().GetVersion(version);
    IAM_LOGI("end");
}

void FuzzClientRegistUserAuthSuccessEventListener(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<AuthType> authTypeList;
    authTypeList.push_back(AuthType::PIN);
    authTypeList.push_back(AuthType::FACE);
    authTypeList.push_back(AuthType::FINGERPRINT);
    auto listener = Common::MakeShared<DummyAuthSuccessEventListener>();
    UserAuthClientImpl::GetInstance().RegistUserAuthSuccessEventListener(authTypeList, listener);
    IAM_LOGI("end");
}

void FuzzClientUnRegistUserAuthSuccessEventListener(Parcel &Parcel)
{
    IAM_LOGI("start");
    auto listener = Common::MakeShared<DummyAuthSuccessEventListener>();
    UserAuthClientImpl::GetInstance().UnRegistUserAuthSuccessEventListener(listener);
    IAM_LOGI("end");
}

void FuzzClientNotifyEnterpriseAccountAuthSuccess(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t userId = parcel.ReadInt32();
    std::string callerName = parcel.ReadString();
    int32_t callerType = parcel.ReadInt32();
    UserAuthClientImpl::GetInstance().NotifyEnterpriseAccountAuthSuccess(userId, callerName, callerType);
    IAM_LOGI("end");
}

void FuzzClientSetGlobalConfigParam(Parcel &parcel)
{
    IAM_LOGI("start");
    GlobalConfigParam param = {};
    UserAuthClientImpl::GetInstance().SetGlobalConfigParam(param);
    IAM_LOGI("end");
}

void FuzzClientPrepareRemoteAuth(Parcel &parcel)
{
    IAM_LOGI("start");
    std::string networkId = parcel.ReadString();
    auto callback = Common::MakeShared<DummyPrepareRemoteAuthCallback>();
    UserAuthClientImpl::GetInstance().PrepareRemoteAuth(networkId, callback);
    UserAuthClientImpl::GetInstance().PrepareRemoteAuth(networkId, nullptr);
    IAM_LOGI("end");
}

void FuzzBeginWidgetAuth(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t apiVersion = parcel.ReadInt32();
    WidgetAuthParam authParam;
    WidgetParam widgetParam;
    Common::FillFuzzUint8Vector(parcel, authParam.challenge);
    std::vector<int32_t> atList;
    parcel.ReadInt32Vector(&atList);
    for (auto at : atList) {
        authParam.authTypes.push_back(static_cast<AuthType>(at));
    }
    authParam.authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadInt32());
    widgetParam.title = parcel.ReadString();
    widgetParam.navigationButtonText = parcel.ReadString();
    widgetParam.windowMode = static_cast<WindowModeType>(parcel.ReadInt32());
    auto callback = Common::MakeShared<DummyAuthenticationCallback>();
    UserAuthClientImpl::GetInstance().BeginWidgetAuth(apiVersion, authParam, widgetParam, callback);
    UserAuthClientImpl::GetInstance().BeginWidgetAuth(authParam, widgetParam, callback);
    IAM_LOGI("end");
}

void FuzzNapiBeginWidgetAuth(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t apiVersion = parcel.ReadInt32();
    AuthParamInner authParam;
    SetWidgetParamClientCallback::WidgetParamExt widgetParamExt;
    Common::FillFuzzUint8Vector(parcel, authParam.challenge);
    std::vector<int32_t> atList;
    parcel.ReadInt32Vector(&atList);
    for (auto at : atList) {
        authParam.authTypes.push_back(static_cast<AuthType>(at));
    }
    authParam.authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadInt32());
    widgetParamExt.title = parcel.ReadString();
    widgetParamExt.navigationButtonText = parcel.ReadString();
    widgetParamExt.windowMode = static_cast<WindowModeType>(parcel.ReadInt32());
    auto callback = Common::MakeShared<DummyAuthenticationCallback>();
    std::shared_ptr<UserAuthModalInnerCallback> modalCallback = Common::MakeShared<UserAuthModalInnerCallback>();
    UserAuthNapiClientImpl::GetInstance().BeginWidgetAuth(apiVersion, authParam, widgetParamExt, callback,
        modalCallback);
    uint64_t contextId = parcel.ReadUint64();
    int32_t cancelReason = parcel.ReadInt32();
    UserAuthNapiClientImpl::GetInstance().CancelAuthentication(contextId, cancelReason);
    IAM_LOGI("end");
}

void FuzzSetWidgetCallback(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t version = -1;
    auto callback = Common::MakeShared<DummyIUserAuthWidgetCallback>();
    UserAuthClientImpl::GetInstance().SetWidgetCallback(version, callback);
    IAM_LOGI("end");
}

void FuzzNotice(Parcel &parcel)
{
    IAM_LOGI("start");
    NoticeType noticeType = static_cast<NoticeType>(parcel.ReadInt32());
    std::string eventData = parcel.ReadString();
    UserAuthClientImpl::GetInstance().Notice(noticeType, eventData);
    IAM_LOGI("end");
}

auto g_UserAuthCallbackService =
    Common::MakeShared<UserAuthCallbackService>(Common::MakeShared<DummyAuthenticationCallback>());

auto g_UserAuthCallbackServiceForWait =
    Common::MakeShared<UserAuthCallbackService>(Common::MakeShared<DummyAuthenticationCallback>(),
        Common::MakeShared<DummyUserAuthModalClientCallback>());

auto g_GetPropCallbackService =
    Common::MakeShared<GetExecutorPropertyCallbackService>(Common::MakeShared<DummyGetPropCallback>());

auto g_SetPropCallbackService =
    Common::MakeShared<SetExecutorPropertyCallbackService>(Common::MakeShared<DummySetPropCallback>());

void FuzzUserAuthCallbackServiceOnResult(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t result = parcel.ReadInt32();
    std::vector<uint8_t> attr;
    Common::FillFuzzUint8Vector(parcel, attr);
    Attributes extraInfo(attr);
    if (g_UserAuthCallbackService != nullptr) {
        g_UserAuthCallbackService->OnResult(result, extraInfo.Serialize());
    }
    IAM_LOGI("end");
}

void FuzzUserAuthCallbackServiceOnAcquireInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t result = parcel.ReadInt32();
    int32_t acquireInfo = parcel.ReadInt32();
    std::vector<uint8_t> attr;
    Common::FillFuzzUint8Vector(parcel, attr);
    Attributes extraInfo(attr);
    if (g_UserAuthCallbackService != nullptr) {
        g_UserAuthCallbackService->OnAcquireInfo(result, acquireInfo, extraInfo.Serialize());
    }
    IAM_LOGI("end");
}

void FuzzUserAuthCallbackServiceOnAcquireInfoForWait(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t result = parcel.ReadInt32();
    int32_t acquireInfo = parcel.ReadInt32();
    std::vector<uint8_t> attr;
    Common::FillFuzzUint8Vector(parcel, attr);
    Attributes extraInfo(attr);
    if (g_UserAuthCallbackServiceForWait != nullptr) {
        g_UserAuthCallbackServiceForWait->OnAcquireInfo(result, acquireInfo, extraInfo.Serialize());
    }
    IAM_LOGI("end");
}

void FuzzGetPropCallbackServiceOnPropResult(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t result = parcel.ReadInt32();
    std::vector<uint8_t> attr;
    Common::FillFuzzUint8Vector(parcel, attr);
    Attributes extraInfo(attr);
    if (g_GetPropCallbackService != nullptr) {
        g_GetPropCallbackService->OnGetExecutorPropertyResult(result, extraInfo.Serialize());
    }
    IAM_LOGI("end");
}

void FuzzSetPropCallbackServiceOnPropResult(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t result = parcel.ReadInt32();
    if (g_SetPropCallbackService != nullptr) {
        g_SetPropCallbackService->OnSetExecutorPropertyResult(result);
    }
    IAM_LOGI("end");
}

void FuzzSetGlobalConfigParam(Parcel &parcel)
{
    IAM_LOGI("start");
    GlobalConfigParam param = {};
    param.value.pinExpiredPeriod = parcel.ReadUint64();
    param.type = static_cast<GlobalConfigType>(parcel.ReadInt32());
    UserAuthClientImpl::GetInstance().SetGlobalConfigParam(param);
    IAM_LOGI("end");
}

void FuzzSetUserConfigParam(Parcel &parcel)
{
    IAM_LOGI("start");
    GlobalConfigParam param = {};
    param.value.pinExpiredPeriod = parcel.ReadUint64();
    param.type = static_cast<GlobalConfigType>(parcel.ReadInt32());
    UserAuthClientImpl::GetInstance().SetUserConfigParam(param);
    IAM_LOGI("end");
}

void FuzzQueryReusableAuthResult(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<uint8_t> token;
    WidgetAuthParam authParam = {};
    authParam.userId = parcel.ReadInt32();
    Common::FillFuzzUint8Vector(parcel, authParam.challenge);
    authParam.authTypes.push_back(static_cast<AuthType>(parcel.ReadInt32()));
    authParam.authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    authParam.reuseUnlockResult.isReuse = parcel.ReadBool();
    authParam.reuseUnlockResult.reuseMode = static_cast<ReuseMode>(parcel.ReadInt32());
    authParam.reuseUnlockResult.reuseDuration = parcel.ReadUint64();
    UserAuthClientImpl::GetInstance().QueryReusableAuthResult(authParam, token);
    IAM_LOGI("end");
}

void FuzzClientRegisterLaunchService(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<LaunchServiceRegisterInfo> serviceList;
    uint32_t listLen = parcel.ReadUint32() % 5; // max 5 items
    serviceList.reserve(listLen);
    for (uint32_t i = 0; i < listLen; i++) {
        LaunchServiceRegisterInfo info = {};
        info.uid = parcel.ReadInt32();
        info.serviceKey.serviceName = parcel.ReadString();
        info.serviceKey.moduleName = parcel.ReadString();
        info.bundleInfo.ownerBundleName = parcel.ReadString();
        info.bundleInfo.appIndex = parcel.ReadInt32();
        info.bundleInfo.appIdentifier = parcel.ReadString();
        info.serviceInfo.serviceType = static_cast<LaunchServiceType>(parcel.ReadInt32());
        info.serviceInfo.additionalInfo = parcel.ReadString();
        serviceList.push_back(info);
    }
    if (parcel.ReadBool()) {
        auto callback = Common::MakeShared<DummyLaunchServiceListCallback>();
        UserLaunchServiceClient::GetInstance().RegisterLaunchService(serviceList, callback);
    } else {
        std::shared_ptr<LaunchServiceListCallback> nullCallback = nullptr;
        UserLaunchServiceClient::GetInstance().RegisterLaunchService(serviceList, nullCallback);
    }
    IAM_LOGI("end");
}

void FuzzClientUnRegisterLaunchService(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t uid = parcel.ReadInt32();
    std::optional<LaunchServiceKey> key = std::nullopt;
    if (parcel.ReadBool()) {
        LaunchServiceKey k;
        k.serviceName = parcel.ReadString();
        k.moduleName = parcel.ReadString();
        key = k;
    }
    if (parcel.ReadBool()) {
        auto callback = Common::MakeShared<DummyLaunchServiceCallback>();
        UserLaunchServiceClient::GetInstance().UnRegisterLaunchService(uid, key, callback);
    } else {
        std::shared_ptr<LaunchServiceCallback> nullCallback = nullptr;
        UserLaunchServiceClient::GetInstance().UnRegisterLaunchService(uid, key, nullCallback);
    }
    IAM_LOGI("end");
}

void FuzzClientGetLaunchServiceInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t uid = parcel.ReadInt32();
    std::optional<LaunchServiceKey> key = std::nullopt;
    if (parcel.ReadBool()) {
        LaunchServiceKey k;
        k.serviceName = parcel.ReadString();
        k.moduleName = parcel.ReadString();
        key = k;
    }
    if (parcel.ReadBool()) {
        auto callback = Common::MakeShared<DummyLaunchServiceListCallback>();
        UserLaunchServiceClient::GetInstance().GetLaunchServiceInfo(uid, key, callback);
    } else {
        std::shared_ptr<LaunchServiceListCallback> nullCallback = nullptr;
        UserLaunchServiceClient::GetInstance().GetLaunchServiceInfo(uid, key, nullCallback);
    }
    IAM_LOGI("end");
}

void FuzzClientGetLaunchServiceList(Parcel &parcel)
{
    IAM_LOGI("start");
    std::optional<int32_t> userId = std::nullopt;
    if (parcel.ReadBool()) {
        userId = parcel.ReadInt32();
    }
    if (parcel.ReadBool()) {
        auto callback = Common::MakeShared<DummyLaunchServiceListCallback>();
        UserLaunchServiceClient::GetInstance().GetLaunchServiceList(userId, callback);
    } else {
        std::shared_ptr<LaunchServiceListCallback> nullCallback = nullptr;
        UserLaunchServiceClient::GetInstance().GetLaunchServiceList(userId, nullCallback);
    }
    IAM_LOGI("end");
}

void FuzzClientSetLaunchServiceState(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t uid = parcel.ReadInt32();
    std::vector<uint8_t> token;
    Common::FillFuzzUint8Vector(parcel, token);
    auto activeState = static_cast<LaunchServiceState>(parcel.ReadInt32());
    if (parcel.ReadBool()) {
        auto callback = Common::MakeShared<DummyLaunchServiceCallback>();
        UserLaunchServiceClient::GetInstance().SetLaunchServiceState(uid, token, activeState, callback);
    } else {
        std::shared_ptr<LaunchServiceCallback> nullCallback = nullptr;
        UserLaunchServiceClient::GetInstance().SetLaunchServiceState(uid, token, activeState, nullCallback);
    }
    IAM_LOGI("end");
}

void FuzzClientSetDaemonAllowedlist(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t userId = parcel.ReadInt32();
    std::vector<std::string> appIdentifiers;
    uint32_t listLen = parcel.ReadUint32() % 5; // max 5 items
    appIdentifiers.reserve(listLen);
    for (uint32_t i = 0; i < listLen; i++) {
        appIdentifiers.push_back(parcel.ReadString());
    }
    bool isAdd = parcel.ReadBool();
    UserLaunchServiceClient::GetInstance().SetDaemonAllowedlist(userId, appIdentifiers, isAdd);
    IAM_LOGI("end");
}

void FuzzClientSetDaemonForbiddenlist(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t userId = parcel.ReadInt32();
    std::vector<std::string> appIdentifiers;
    uint32_t listLen = parcel.ReadUint32() % 5; // max 5 items
    appIdentifiers.reserve(listLen);
    for (uint32_t i = 0; i < listLen; i++) {
        appIdentifiers.push_back(parcel.ReadString());
    }
    bool isAdd = parcel.ReadBool();
    UserLaunchServiceClient::GetInstance().SetDaemonForbiddenlist(userId, appIdentifiers, isAdd);
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzClientGetAuthLockState);
IAM_FUZZ_REGISTER(FuzzClientGetEnrolledState);
IAM_FUZZ_REGISTER(FuzzClientGetAvailableStatus);
IAM_FUZZ_REGISTER(FuzzClientCheckUserRecognitionCapability);
IAM_FUZZ_REGISTER(FuzzClientGetUserRecognitionResult);
IAM_FUZZ_REGISTER(FuzzClientRegisterUserRecognitionEventListener);
IAM_FUZZ_REGISTER(FuzzClientGetProperty);
IAM_FUZZ_REGISTER(FuzzClientSetProperty);
IAM_FUZZ_REGISTER(FuzzClientBeginAuthentication001);
IAM_FUZZ_REGISTER(FuzzClientBeginAuthentication002);
IAM_FUZZ_REGISTER(FuzzClientCancelAuthentication);
IAM_FUZZ_REGISTER(FuzzClientBeginIdentification);
IAM_FUZZ_REGISTER(FuzzClientRegistUserAuthSuccessEventListener);
IAM_FUZZ_REGISTER(FuzzClientUnRegistUserAuthSuccessEventListener);
IAM_FUZZ_REGISTER(FuzzClientNotifyEnterpriseAccountAuthSuccess);
IAM_FUZZ_REGISTER(FuzzClientSetGlobalConfigParam);
IAM_FUZZ_REGISTER(FuzzClientPrepareRemoteAuth);
IAM_FUZZ_REGISTER(FuzzCancelIdentification);
IAM_FUZZ_REGISTER(FuzzClientGetVersion);
IAM_FUZZ_REGISTER(FuzzBeginWidgetAuth);
IAM_FUZZ_REGISTER(FuzzSetWidgetCallback);
IAM_FUZZ_REGISTER(FuzzNotice);
IAM_FUZZ_REGISTER(FuzzUserAuthCallbackServiceOnResult);
IAM_FUZZ_REGISTER(FuzzUserAuthCallbackServiceOnAcquireInfo);
IAM_FUZZ_REGISTER(FuzzUserAuthCallbackServiceOnAcquireInfoForWait);
IAM_FUZZ_REGISTER(FuzzGetPropCallbackServiceOnPropResult);
IAM_FUZZ_REGISTER(FuzzSetPropCallbackServiceOnPropResult);
IAM_FUZZ_REGISTER(FuzzSetGlobalConfigParam);
IAM_FUZZ_REGISTER(FuzzSetUserConfigParam);
IAM_FUZZ_REGISTER(FuzzNapiBeginWidgetAuth);
IAM_FUZZ_REGISTER(FuzzQueryReusableAuthResult);
IAM_FUZZ_REGISTER(FuzzClientRegisterLaunchService);
IAM_FUZZ_REGISTER(FuzzClientUnRegisterLaunchService);
IAM_FUZZ_REGISTER(FuzzClientGetLaunchServiceInfo);
IAM_FUZZ_REGISTER(FuzzClientGetLaunchServiceList);
IAM_FUZZ_REGISTER(FuzzClientSetLaunchServiceState);
IAM_FUZZ_REGISTER(FuzzClientSetDaemonAllowedlist);
IAM_FUZZ_REGISTER(FuzzClientSetDaemonForbiddenlist);
} // namespace

namespace {
constexpr uint64_t COV_CONTEXT_ID = 0x5A5A5A5A;
constexpr int32_t TEST_MAIN_USER_ID = 100;
constexpr int32_t TEST_API_VERSION = 4;

// Registers a death recipient through a live client proxy (when none is
void FireClientProxyDeath()
{
    (void)UserAuthClientImpl::GetInstance().GetNorthAvailableStatus(1, AuthType::PIN, AuthTrustLevel::ATL1);
    FakeAuthProxyObject::FireAllDeathRecipients();
}

class DummyCovGetPropCallback final : public GetPropCallback {
public:
    void OnResult(int32_t result, const Attributes &extraInfo)
    {
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyCovSetPropCallback final : public SetPropCallback {
public:
    void OnResult(int32_t result, const Attributes &extraInfo)
    {
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyCovAuthenticationCallback final : public AuthenticationCallback {
public:
    void OnAcquireInfo(int32_t module, uint32_t acquireInfo, const Attributes &extraInfo) override
    {
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
    }

    void OnResult(int32_t result, const Attributes &extraInfo) override
    {
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyCovIdentificationCallback final : public IdentificationCallback {
public:
    void OnAcquireInfo(int32_t module, uint32_t acquireInfo, const Attributes &extraInfo) override
    {
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
    }

    void OnResult(int32_t result, const Attributes &extraInfo) override
    {
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyCovPrepareRemoteAuthCallback final : public PrepareRemoteAuthCallback {
public:
    void OnResult(int32_t result) override
    {
        static_cast<void>(result);
    }
};

class DummyCovUserIdmClientCallback final : public UserIdmClientCallback {
public:
    void OnAcquireInfo(int32_t module, uint32_t acquireInfo, const Attributes &extraInfo) override
    {
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
    }

    void OnResult(int32_t result, const Attributes &extraInfo) override
    {
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyCovGetCredentialInfoCallback final : public GetCredentialInfoCallback {
public:
    void OnCredentialInfo(int32_t result, const std::vector<CredentialInfo> &infoList) override
    {
        static_cast<void>(result);
        static_cast<void>(infoList);
    }
};

class DummyCovGetSecUserInfoCallback final : public GetSecUserInfoCallback {
public:
    void OnSecUserInfo(int32_t result, const SecUserInfo &info) override
    {
        static_cast<void>(result);
        static_cast<void>(info);
    }
};

class DummyCovCredChangeEventListener final : public CredChangeEventListener {
public:
    void OnNotifyCredChangeEvent(int32_t userId, AuthType authType, CredChangeEventType eventType,
        const CredChangeEventInfo &changeInfo) override
    {
        static_cast<void>(userId);
        static_cast<void>(authType);
        static_cast<void>(eventType);
        static_cast<void>(changeInfo);
    }
};

class DummyCovAuthSuccessEventListener final : public AuthSuccessEventListener {
public:
    void OnNotifyAuthSuccessEvent(int32_t userId, AuthType authType, const AuthSuccessEventInfo &info) override
    {
        static_cast<void>(userId);
        static_cast<void>(authType);
        static_cast<void>(info);
    }
};

class DummyCovUserRecognitionEventListener final : public UserRecognitionEventListener {
public:
    void OnUserRecognitionEvent(const UserRecognitionResult &result) override
    {
        static_cast<void>(result);
    }
};

class DummyCovRemoteAuthClientCallback final : public RemoteAuthClientCallback {
public:
    void OnGetRemoteAuthWidgetParam(const std::vector<uint8_t> &challenge,
        const std::shared_ptr<SetWidgetParamClientCallback> &callback) override
    {
        static_cast<void>(challenge);
        static_cast<void>(callback);
    }

    void OnRemoteAuthResult(const std::vector<uint8_t> &challenge, int32_t result,
        const Attributes &extraInfo) override
    {
        static_cast<void>(challenge);
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyCovVerifyTokenCallback final : public VerifyTokenCallback {
public:
    void OnResult(int32_t result, const Attributes &extraInfo) override
    {
        static_cast<void>(result);
        static_cast<void>(extraInfo);
    }
};

class DummyCovIUserAuthWidgetCallback final : public IUserAuthWidgetCallback {
public:
    void SendCommand(const std::string &cmdData) override
    {
        static_cast<void>(cmdData);
    }
};

class DummyCovExecutorRegisterCallback final : public ExecutorRegisterCallback {
public:
    void OnMessengerReady(const std::shared_ptr<ExecutorMessenger> &messenger,
        const std::vector<uint8_t> &publicKey, const std::vector<uint64_t> &templateIdList) override
    {
        static_cast<void>(messenger);
        static_cast<void>(publicKey);
        static_cast<void>(templateIdList);
    }

    int32_t OnBeginExecute(uint64_t scheduleId, const std::vector<uint8_t> &publicKey,
        const Attributes &commandAttrs) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(publicKey);
        static_cast<void>(commandAttrs);
        return SUCCESS;
    }

    int32_t OnEndExecute(uint64_t scheduleId, const Attributes &commandAttrs) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(commandAttrs);
        return SUCCESS;
    }

    int32_t OnSetProperty(const Attributes &properties, Attributes &results) override
    {
        static_cast<void>(properties);
        static_cast<void>(results);
        return SUCCESS;
    }

    int32_t OnGetProperty(const Attributes &conditions, Attributes &results) override
    {
        static_cast<void>(conditions);
        static_cast<void>(results);
        return SUCCESS;
    }

    int32_t OnSendData(uint64_t scheduleId, const Attributes &data) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(data);
        return SUCCESS;
    }
};

// GetPropertyById (null callback, empty keys, real keys) and the success shape
// of SetProperty (exactly one Uint8Array key), which the per-method cases
// cannot build.
void FuzzCovUserAuthGetPropOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAuthClientImpl::GetInstance();
    auto callback = std::make_shared<DummyCovGetPropCallback>();

    client.GetPropertyById(1U, {}, callback);
    client.GetPropertyById(1U, {}, nullptr);
    std::vector<Attributes::AttributeKey> keys {Attributes::ATTR_EXTRA_INFO, Attributes::ATTR_PIN_SUB_TYPE};
    client.GetPropertyById(1U, keys, callback);

    SetPropertyRequest request = {};
    request.authType = AuthType::FACE;
    request.attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, {1U, 2U});
    auto setCallback = std::make_shared<DummyCovSetPropCallback>();
    client.SetProperty(TEST_MAIN_USER_ID, request, setCallback);
    client.SetProperty(TEST_MAIN_USER_ID, request, nullptr);
    IAM_LOGI("end");
}

// GetUserConfigParam over every GlobalConfigType (each IpcToGlobalConfigValue
// arm plus the bad-type default), and the config setters with a non-empty
// authTypes list (InitIpcGlobalConfigParam's transform) and an empty one.
void FuzzCovUserAuthGlobalConfigOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAuthClientImpl::GetInstance();

    const GlobalConfigType types[] = {GlobalConfigType::PIN_EXPIRED_PERIOD, GlobalConfigType::ENABLE_STATUS,
        GlobalConfigType::PIN_ALGO_TYPE, GlobalConfigType::DISABLE_PIN_DELETION, static_cast<GlobalConfigType>(99)};
    for (auto type : types) {
        GlobalConfigValue value = {};
        (void)client.GetUserConfigParam(TEST_MAIN_USER_ID, AuthType::PIN, type, value);
    }

    GlobalConfigParam param = {};
    param.type = GlobalConfigType::PIN_EXPIRED_PERIOD;
    constexpr int64_t pinExpiredPeriod = 60;
    param.value.pinExpiredPeriod = pinExpiredPeriod;
    param.userIds = {100, 101};
    param.authTypes = {AuthType::PIN, AuthType::FACE};
    (void)client.SetGlobalConfigParam(param);
    (void)client.SetUserConfigParam(param);
    GlobalConfigParam emptyTypes = param;
    emptyTypes.authTypes.clear();
    (void)client.SetGlobalConfigParam(emptyTypes);
    IAM_LOGI("end");
}

// Remote auth callback register/unregister and the north authentication
// wrapper: with a failing fake SendRequest the wrapper delivers OnResult
// through NorthAuthenticationCallback to the inner callback.
void FuzzCovUserAuthRemoteAuthOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAuthClientImpl::GetInstance();

    (void)client.RegisterRemoteAuthCallback(nullptr);
    (void)client.RegisterRemoteAuthCallback(std::make_shared<DummyCovRemoteAuthClientCallback>());
    (void)client.UnregisterRemoteAuthCallback();

    std::vector<uint8_t> challenge {1U, 2U, 3U};
    auto callback = std::make_shared<DummyCovAuthenticationCallback>();
    (void)client.BeginNorthAuthentication(1, challenge, AuthType::FACE, AuthTrustLevel::ATL1, callback);
    (void)client.BeginNorthAuthentication(1, challenge, AuthType::FINGERPRINT, AuthTrustLevel::ATL1, nullptr);
    IAM_LOGI("end");
}

// Auth success and cred change event listeners around the SA status replay:
// registered listeners make both IamServiceListener<T>::OnAddSystemAbility
// dispatchers run, empty maps take their early-return arm.
void FuzzCovUserAuthEventListenersOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &authClient = UserAuthClientImpl::GetInstance();
    auto &idmClient = UserIdmClient::GetInstance();

    std::vector<AuthType> authTypes {AuthType::PIN, AuthType::FACE};
    auto authListener = std::make_shared<DummyCovAuthSuccessEventListener>();
    auto credListener = std::make_shared<DummyCovCredChangeEventListener>();
    (void)authClient.RegistUserAuthSuccessEventListener(authTypes, nullptr);
    (void)authClient.RegistUserAuthSuccessEventListener(authTypes, authListener);
    (void)idmClient.RegistCredChangeEventListener(authTypes, credListener);
    sptr<EventListenerCallbackService> listenerService = EventListenerCallbackService::GetInstance();
    if (listenerService != nullptr) {
        (void)listenerService->CallbackEnter(0);
        (void)listenerService->CallbackExit(0, 0);
    }

    FireClientSystemAbilityStatus(true);
    (void)authClient.UnRegistUserAuthSuccessEventListener(authListener);
    (void)authClient.UnRegistUserAuthSuccessEventListener(nullptr);
    (void)idmClient.UnRegistCredChangeEventListener(credListener);
    (void)idmClient.UnRegistCredChangeEventListener(nullptr);
    FireClientSystemAbilityStatus(false);
    FakeAuthProxyObject::FireAllDeathRecipients();
    IAM_LOGI("end");
}

// User recognition listeners around the SA status replay: the registered
// listener makes ReregisterUserRecognitionListeners take its dispatch arm and
// the removal lets NotifyUserRecognitionServiceUnavailable run standalone.
void FuzzCovUserAuthRecognitionOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAuthClientImpl::GetInstance();

    auto listener = std::make_shared<DummyCovUserRecognitionEventListener>();
    (void)client.RegisterUserRecognitionEventListener(nullptr);
    (void)client.RegisterUserRecognitionEventListener(listener);
    UserRecognitionResult result;
    (void)client.GetUserRecognitionResult(result);
    (void)client.CheckUserRecognitionCapability();
    FireClientSystemAbilityStatus(true);
    (void)client.UnregisterUserRecognitionEventListener(listener);
    (void)client.UnregisterUserRecognitionEventListener(listener);
    FireClientSystemAbilityStatus(false);
    FakeAuthProxyObject::FireAllDeathRecipients();
    IAM_LOGI("end");
}

// Session-shaped idm calls plus the idm proxy death path.
void FuzzCovUserIdmSessionOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserIdmClient::GetInstance();

    std::vector<uint8_t> challenge = client.OpenSession(TEST_MAIN_USER_ID);
    static_cast<void>(challenge);
    client.CloseSession(TEST_MAIN_USER_ID);
    std::vector<CredentialInfo> infoList;
    (void)client.GetCredentialInfoSync(TEST_MAIN_USER_ID, AuthType::PIN, infoList);
    uint64_t enrollmentTime = 0;
    (void)client.GetLatestEnrollmentTime(TEST_MAIN_USER_ID, AuthType::PIN, enrollmentTime);
    (void)client.Cancel(TEST_MAIN_USER_ID);
    FakeAuthProxyObject::FireAllDeathRecipients();
    IAM_LOGI("end");
}

// Credential-shaped idm calls with live and null callbacks, plus the idm proxy
// death path.
void FuzzCovUserIdmCredentialOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserIdmClient::GetInstance();

    CredentialParameters para = {};
    para.authType = AuthType::PIN;
    para.pinType = PinSubType::PIN_SIX;
    para.token = {1U, 2U};
    auto callback = std::make_shared<DummyCovUserIdmClientCallback>();
    client.AddCredential(TEST_MAIN_USER_ID, para, callback);
    client.UpdateCredential(TEST_MAIN_USER_ID, para, callback);
    client.DeleteCredential(TEST_MAIN_USER_ID, 1U, {1U}, callback);
    client.DeleteUser(TEST_MAIN_USER_ID, {1U}, callback);
    (void)client.EraseUser(TEST_MAIN_USER_ID, callback);
    client.ClearRedundancyCredential(callback);
    client.DeleteSubProfile(TEST_MAIN_USER_ID, 1, callback);
    client.DeleteSubProfile(TEST_MAIN_USER_ID, 1, nullptr);
    client.AddCredential(TEST_MAIN_USER_ID, para, nullptr);
    (void)client.GetCredentialInfo(TEST_MAIN_USER_ID, AuthType::PIN,
        std::make_shared<DummyCovGetCredentialInfoCallback>());
    (void)client.GetSecUserInfo(TEST_MAIN_USER_ID, std::make_shared<DummyCovGetSecUserInfoCallback>());
    FakeAuthProxyObject::FireAllDeathRecipients();
    IAM_LOGI("end");
}

// Napi BeginAuthentication with schedules and a remote auth param (both
// optionals set), then the empty-authTypes guard, the single-type fold, the
// null-callback guard and the cancel path.
void FuzzCovUserAuthNapiAuthOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAuthNapiClientImpl::GetInstance();

    AuthParamInner param = {};
    param.userId = TEST_MAIN_USER_ID;
    param.isUserIdSpecified = true;
    param.challenge = {1U, 2U, 3U};
    param.authTypes = {AuthType::PIN, AuthType::FACE};
    param.authTrustLevel = AuthTrustLevel::ATL1;
    param.authIntent = AuthIntent::DEFAULT;
    param.remoteAuthParam = RemoteAuthParam();
    param.remoteAuthParam->verifierNetworkId = "fuzz-verifier";
    param.remoteAuthParam->collectorTokenId = 1U;
    constexpr int64_t windowMs = 60000;
    RedemptionSchedule schedule = {};
    schedule.hasStartTime = true;
    schedule.windowDuration = windowMs;
    param.tokenRedemptionSchedules.push_back(schedule);
    auto callback = std::make_shared<DummyCovAuthenticationCallback>();

    (void)client.BeginAuthentication(TEST_API_VERSION, param, callback);
    AuthParamInner emptyTypes = param;
    emptyTypes.authTypes.clear();
    (void)client.BeginAuthentication(TEST_API_VERSION, emptyTypes, callback);
    AuthParamInner singleType = param;
    singleType.authTypes = {AuthType::FINGERPRINT};
    (void)client.BeginAuthentication(TEST_API_VERSION, singleType, callback);
    (void)client.BeginAuthentication(TEST_API_VERSION, singleType, nullptr);
    (void)client.CancelAuthentication(COV_CONTEXT_ID, CancelReason::ORIGINAL_CANCEL);
    FakeAuthProxyObject::FireAllDeathRecipients();
    IAM_LOGI("end");
}

// Napi widget authentication with a real modal inner callback, then the null
// modal-callback arm and the modal inner callback's own paths.
void FuzzCovUserAuthNapiWidgetOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAuthNapiClientImpl::GetInstance();

    AuthParamInner param = {};
    param.userId = TEST_MAIN_USER_ID;
    param.challenge = {1U, 2U};
    param.authTypes = {AuthType::PIN};
    param.authTrustLevel = AuthTrustLevel::ATL1;
    SetWidgetParamClientCallback::WidgetParamExt widgetParam;
    widgetParam.title = "fuzz-title";
    widgetParam.navigationButtonText = "fuzz-nav";
    widgetParam.windowMode = WindowModeType::DIALOG_BOX;
    auto callback = std::make_shared<DummyCovAuthenticationCallback>();
    auto modalCallback = std::make_shared<UserAuthModalInnerCallback>();

    (void)client.BeginWidgetAuth(TEST_API_VERSION, param, widgetParam, callback, modalCallback);
    (void)client.BeginWidgetAuth(TEST_API_VERSION, param, widgetParam, callback, nullptr);
    modalCallback->SendCommand(COV_CONTEXT_ID, "cmd");
    (void)modalCallback->IsModalInit();
    (void)modalCallback->IsModalDestroy();
    IAM_LOGI("end");
}

// Access ctrl token calls (live and null callbacks) plus the access ctrl
// proxy death path.
void FuzzCovAccessCtrlOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAccessCtrlClient::GetInstance();

    std::vector<uint8_t> token {1U, 2U, 3U};
    auto callback = std::make_shared<DummyCovVerifyTokenCallback>();
    client.VerifyAuthToken(token, INFINITE_DURATION, callback);
    client.VerifyAuthToken(token, INFINITE_DURATION, nullptr);
    client.RedeemScheduledAuthToken(token, token, callback);
    client.RedeemScheduledAuthToken(token, token, nullptr);
    FakeAuthProxyObject::FireAllDeathRecipients();
    IAM_LOGI("end");
}

// CoAuth executor registration (live and null callbacks) plus the coAuth
// proxy death path.
void FuzzCovCoAuthOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = CoAuthClient::GetInstance();

    ExecutorInfo info = {};
    info.authType = AuthType::FACE;
    info.executorRole = static_cast<ExecutorRole>(1);
    info.executorSensorHint = 1U;
    info.executorMatcher = 1U;
    info.esl = ExecutorSecureLevel::ESL1;
    info.publicKey = {1U, 2U};
    auto callback = std::make_shared<DummyCovExecutorRegisterCallback>();

    uint64_t executorIndex = client.Register(info, callback);
    client.Unregister(executorIndex);
    (void)client.Register(info, nullptr);
    FakeAuthProxyObject::FireAllDeathRecipients();
    IAM_LOGI("end");
}

// Every launch service entry point, then the launch service proxy death path.
void FuzzCovLaunchServiceDeathOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserLaunchServiceClient::GetInstance();

    auto listCallback = std::make_shared<DummyLaunchServiceClientListCallback>();
    auto callback = std::make_shared<DummyLaunchServiceClientCallback>();
    LaunchServiceRegisterInfo info = {};
    info.uid = TEST_MAIN_USER_ID;
    client.RegisterLaunchService({info}, listCallback);
    client.UnRegisterLaunchService(TEST_MAIN_USER_ID, std::nullopt, callback);
    client.GetLaunchServiceInfo(TEST_MAIN_USER_ID, std::nullopt, listCallback);
    client.GetLaunchServiceList(std::optional<int32_t>(TEST_MAIN_USER_ID), listCallback);
    client.SetLaunchServiceState(TEST_MAIN_USER_ID, {1U}, LaunchServiceState::ACTIVATE, callback);
    (void)client.SetDaemonAllowedlist(TEST_MAIN_USER_ID, {"fuzz.app"}, true);
    (void)client.SetDaemonForbiddenlist(TEST_MAIN_USER_ID, {"fuzz.app"}, false);
    FakeAuthProxyObject::FireAllDeathRecipients();
    IAM_LOGI("end");
}

// All four UserAuthCallbackService constructor flavors plus the all-null
// dispatch fallbacks of OnResult / OnAcquireInfo.
void FuzzCovUserAuthCallbackServices(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    std::vector<uint8_t> extra {1U, 2U};

    auto auth = std::make_shared<DummyCovAuthenticationCallback>();
    sptr<UserAuthCallbackService> authOnly(new (std::nothrow) UserAuthCallbackService(auth));
    sptr<UserAuthCallbackService> authModal(new (std::nothrow) UserAuthCallbackService(auth,
        std::make_shared<DummyAuthModalClientCallback>()));
    sptr<UserAuthCallbackService> identify(new (std::nothrow) UserAuthCallbackService(
        std::make_shared<DummyCovIdentificationCallback>()));
    sptr<UserAuthCallbackService> prepare(new (std::nothrow) UserAuthCallbackService(
        std::make_shared<DummyCovPrepareRemoteAuthCallback>()));
    sptr<UserAuthCallbackService> nullImpl(new (std::nothrow) UserAuthCallbackService(
        std::shared_ptr<AuthenticationCallback>()));
    sptr<UserAuthCallbackService> identifyUndelivered(new (std::nothrow) UserAuthCallbackService(
        std::make_shared<DummyCovIdentificationCallback>()));
    sptr<UserAuthCallbackService> prepareUndelivered(new (std::nothrow) UserAuthCallbackService(
        std::make_shared<DummyCovPrepareRemoteAuthCallback>()));
    if (authOnly == nullptr || authModal == nullptr || identify == nullptr || prepare == nullptr ||
        nullImpl == nullptr || identifyUndelivered == nullptr || prepareUndelivered == nullptr) {
        return;
    }

    (void)authOnly->OnResult(SUCCESS, extra);
    (void)authModal->OnResult(SUCCESS, extra);
    (void)identify->OnResult(SUCCESS, extra);
    (void)prepare->OnResult(SUCCESS, extra);
    (void)nullImpl->OnResult(SUCCESS, extra);
    (void)authModal->OnAcquireInfo(static_cast<int32_t>(AuthType::FACE), 1, extra);
    (void)identify->OnAcquireInfo(static_cast<int32_t>(AuthType::FACE), 1, extra);
    (void)prepare->OnAcquireInfo(static_cast<int32_t>(AuthType::FACE), 1, extra);
    (void)nullImpl->OnAcquireInfo(static_cast<int32_t>(AuthType::FACE), 1, extra);
    (void)authOnly->CallbackEnter(0);
    (void)authOnly->CallbackExit(0, 0);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// The "service died" side of the callback services: services constructed here
void FuzzCovClientCallbackServiceDeath(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    std::vector<uint8_t> extra {1U};
    auto auth = std::make_shared<DummyCovAuthenticationCallback>();
    sptr<UserAuthCallbackService> undelivered(new (std::nothrow) UserAuthCallbackService(auth));
    sptr<UserAuthCallbackService> modalUndelivered(new (std::nothrow) UserAuthCallbackService(auth,
        std::make_shared<DummyAuthModalClientCallback>()));
    auto getProp = std::make_shared<DummyCovGetPropCallback>();
    sptr<GetExecutorPropertyCallbackService> getUndelivered(new (std::nothrow)
        GetExecutorPropertyCallbackService(getProp));
    auto setProp = std::make_shared<DummyCovSetPropCallback>();
    sptr<SetExecutorPropertyCallbackService> setUndelivered(new (std::nothrow)
        SetExecutorPropertyCallbackService(setProp));
    sptr<GetExecutorPropertyCallbackService> getNull(new (std::nothrow)
        GetExecutorPropertyCallbackService(std::shared_ptr<GetPropCallback>()));
    sptr<SetExecutorPropertyCallbackService> setNull(new (std::nothrow)
        SetExecutorPropertyCallbackService(std::shared_ptr<SetPropCallback>()));
    if (undelivered == nullptr || modalUndelivered == nullptr || getUndelivered == nullptr ||
        setUndelivered == nullptr || getNull == nullptr || setNull == nullptr) {
        return;
    }
    (void)getNull->OnGetExecutorPropertyResult(SUCCESS, extra);
    (void)setNull->OnSetExecutorPropertyResult(SUCCESS);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// Executor property, widget and modal callback services: construction,
// delivery, enter/exit pairs.
void FuzzCovExecutorPropAndModalServices(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);

    auto getProp = std::make_shared<DummyCovGetPropCallback>();
    sptr<GetExecutorPropertyCallbackService> getService(new (std::nothrow)
        GetExecutorPropertyCallbackService(getProp));
    auto setProp = std::make_shared<DummyCovSetPropCallback>();
    sptr<SetExecutorPropertyCallbackService> setService(new (std::nothrow)
        SetExecutorPropertyCallbackService(setProp));
    auto widgetCb = std::make_shared<DummyCovIUserAuthWidgetCallback>();
    sptr<WidgetCallbackService> widgetService(new (std::nothrow) WidgetCallbackService(widgetCb));
    auto modalCb = std::make_shared<DummyAuthModalClientCallback>();
    sptr<ModalCallbackService> modalService(new (std::nothrow) ModalCallbackService(modalCb));
    if (getService == nullptr || setService == nullptr || widgetService == nullptr || modalService == nullptr) {
        return;
    }
    (void)getService->OnGetExecutorPropertyResult(SUCCESS, {1U});
    (void)getService->CallbackEnter(0);
    (void)getService->CallbackExit(0, 0);
    (void)setService->OnSetExecutorPropertyResult(SUCCESS);
    (void)setService->CallbackEnter(0);
    (void)setService->CallbackExit(0, 0);
    (void)widgetService->SendCommand("cmd");
    (void)widgetService->CallbackEnter(0);
    (void)widgetService->CallbackExit(0, 0);
    (void)modalService->SendCommand(COV_CONTEXT_ID, "cmd");
    (void)modalService->CallbackEnter(0);
    (void)modalService->CallbackExit(0, 0);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// Verify token and launch service callback services: construction, delivery
// (including a one-entry conversion list), enter/exit pairs.
void FuzzCovVerifyAndLaunchServices(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);

    auto verifyCb = std::make_shared<DummyCovVerifyTokenCallback>();
    sptr<VerifyTokenCallbackService> verifyService(new (std::nothrow) VerifyTokenCallbackService(verifyCb));
    auto launchCb = std::make_shared<DummyLaunchServiceClientCallback>();
    sptr<LaunchServiceCallbackService> launchService(new (std::nothrow) LaunchServiceCallbackService(launchCb));
    auto listCb = std::make_shared<DummyLaunchServiceClientListCallback>();
    sptr<LaunchServiceListCallbackService> listService(new (std::nothrow)
        LaunchServiceListCallbackService(listCb));
    if (verifyService == nullptr || launchService == nullptr || listService == nullptr) {
        return;
    }
    std::vector<uint8_t> extra {1U};
    IpcLaunchServiceFlatInfo flat = {};
    (void)verifyService->OnVerifyTokenResult(SUCCESS, extra);
    (void)verifyService->CallbackEnter(0);
    (void)verifyService->CallbackExit(0, 0);
    (void)launchService->OnLaunchServiceResult(SUCCESS);
    (void)launchService->CallbackEnter(0);
    (void)launchService->CallbackExit(0, 0);
    (void)listService->OnLaunchServiceListResult(SUCCESS, {flat});
    (void)listService->CallbackEnter(0);
    (void)listService->CallbackExit(0, 0);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// Idm callback services: construction, delivery (including a one-entry
// conversion list), enter/exit pairs.
void FuzzCovIdmCallbackServices(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    std::vector<uint8_t> extra {1U};
    IpcCredentialInfo credInfo = {};
    IpcSecUserInfo secInfo = {};

    auto idmCb = std::make_shared<DummyCovUserIdmClientCallback>();
    sptr<IdmCallbackService> idmService(new (std::nothrow) IdmCallbackService(idmCb));
    auto credCb = std::make_shared<DummyCovGetCredentialInfoCallback>();
    sptr<IdmGetCredInfoCallbackService> credService(new (std::nothrow) IdmGetCredInfoCallbackService(credCb));
    auto secCb = std::make_shared<DummyCovGetSecUserInfoCallback>();
    sptr<IdmGetSecureUserInfoCallbackService> secService(new (std::nothrow)
        IdmGetSecureUserInfoCallbackService(secCb));
    if (idmService == nullptr || credService == nullptr || secService == nullptr) {
        return;
    }
    (void)idmService->OnResult(SUCCESS, extra);
    (void)idmService->OnAcquireInfo(1, 1, extra);
    (void)idmService->CallbackEnter(0);
    (void)idmService->CallbackExit(0, 0);
    (void)credService->OnCredentialInfos(SUCCESS, {credInfo});
    (void)credService->CallbackEnter(0);
    (void)credService->CallbackExit(0, 0);
    (void)secService->OnSecureUserInfo(SUCCESS, secInfo);
    (void)secService->CallbackEnter(0);
    (void)secService->CallbackExit(0, 0);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// Remote auth callback service and SetWidgetParamClientCallback (real modal
// callback, null modal callback, null inner callback), then the recognition
// callback service's listener ladder and inactive drop.
void FuzzCovRemoteAuthAndRecognitionServices(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    std::vector<uint8_t> extra {1U};

    auto remoteCb = std::make_shared<DummyCovRemoteAuthClientCallback>();
    sptr<RemoteAuthCallbackService> remoteService(new (std::nothrow) RemoteAuthCallbackService(remoteCb));
    sptr<ISetWidgetParamCallback> widgetStub(new (std::nothrow) FakeSetWidgetParamCallbackStub());
    if (remoteService == nullptr || widgetStub == nullptr) {
        return;
    }
    (void)remoteService->OnGetRemoteAuthWidgetParam(extra, widgetStub);
    (void)remoteService->OnRemoteAuthResult(extra, SUCCESS, extra);
    (void)remoteService->CallbackEnter(0);
    (void)remoteService->CallbackExit(0, 0);

    SetWidgetParamClientCallback::WidgetParamExt widgetParam;
    SetWidgetParamClientCallback setter(widgetStub);
    auto modalCb = std::make_shared<DummyAuthModalClientCallback>();
    (void)setter.OnSetRemoteAuthWidgetParam(widgetParam, modalCb);
    (void)setter.OnSetRemoteAuthWidgetParam(widgetParam, nullptr);
    SetWidgetParamClientCallback nullSetter(nullptr);
    (void)nullSetter.OnSetRemoteAuthWidgetParam(widgetParam, modalCb);

    auto listener = std::make_shared<DummyCovUserRecognitionEventListener>();
    sptr<UserRecognitionCallbackService> recognition(new (std::nothrow) UserRecognitionCallbackService());
    if (recognition == nullptr) {
        return;
    }
    recognition->AddListener(listener);
    recognition->AddListenerWithCatchUp(listener);
    IpcUserRecognitionResult result = {};
    (void)recognition->OnUserRecognitionEvent(result);
    recognition->RemoveListener(listener);
    recognition->AddListenerWithCatchUp(listener);
    recognition->ClearLatestResult();
    recognition->MarkInactive();
    (void)recognition->OnUserRecognitionEvent(result);
    (void)recognition->CallbackEnter(0);
    (void)recognition->CallbackExit(0, 0);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// ExecutorMessengerClient with a null and a live messenger (the null guards
// of SendData / Finish and the non-null message extraction).
void FuzzCovExecutorMessengerClientOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    sptr<IExecutorMessenger> nullMessenger(nullptr);
    ExecutorMessengerClient nullClient(nullMessenger);
    sptr<IExecutorMessenger> stub(new (std::nothrow) FakeExecutorMessengerStub());
    if (stub == nullptr) {
        return;
    }
    ExecutorMessengerClient fakeClient(stub);
    std::vector<uint8_t> msg {1U, 2U};
    Attributes finalResult;

    (void)nullClient.SendData(COV_CONTEXT_ID, ExecutorRole(1), AuthMessage::As(msg));
    (void)nullClient.Finish(COV_CONTEXT_ID, SUCCESS, finalResult);
    (void)fakeClient.SendData(COV_CONTEXT_ID, ExecutorRole(1), AuthMessage::As(msg));
    (void)fakeClient.Finish(COV_CONTEXT_ID, SUCCESS, finalResult);
    IAM_LOGI("end");
}

// ExecutorCallbackService over a null inner callback: every dispatch method
// takes its "callback is nullptr" arm (the per-method cases only build the
// service over a live callback).
void FuzzCovExecutorCallbackServiceNullImpl(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    sptr<ExecutorCallbackService> service(new (std::nothrow)
        ExecutorCallbackService(std::shared_ptr<ExecutorRegisterCallback>()));
    if (service == nullptr) {
        return;
    }
    std::vector<uint8_t> payload {1U};
    std::vector<uint8_t> values;
    (void)service->OnMessengerReady(nullptr, payload, {1U});
    (void)service->OnBeginExecute(1U, payload, payload);
    (void)service->OnEndExecute(1U, payload);
    (void)service->OnSetProperty(payload, values);
    (void)service->OnGetProperty(payload, values);
    (void)service->OnSendData(1U, payload);
    IAM_LOGI("end");
}

// The "proxy is nullptr" arms of the user auth client: each entry point is
void FuzzCovClientNullProxyOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAuthClientImpl::GetInstance();
    EnrolledState enrolledState = {};
    WidgetAuthParam widgetParam = {};
    widgetParam.userId = TEST_MAIN_USER_ID;
    widgetParam.authTypes = {AuthType::PIN};
    widgetParam.authTrustLevel = AuthTrustLevel::ATL1;
    std::vector<uint8_t> token;

    ArmNextSaLookupNull();
    (void)client.GetNorthAvailableStatus(1, AuthType::PIN, AuthTrustLevel::ATL1);
    ArmNextSaLookupNull();
    (void)client.GetAvailableStatus(AuthType::FACE, AuthTrustLevel::ATL1);
    ArmNextSaLookupNull();
    (void)client.GetAvailableStatus(TEST_MAIN_USER_ID, AuthType::FACE, AuthTrustLevel::ATL1);
    ArmNextSaLookupNull();
    (void)client.GetEnrolledState(1, AuthType::FACE, enrolledState);
    ArmNextSaLookupNull();
    (void)client.CancelAuthentication(COV_CONTEXT_ID);
    ArmNextSaLookupNull();
    (void)client.CancelIdentification(COV_CONTEXT_ID);
    ArmNextSaLookupNull();
    (void)client.Notice(NoticeType::WIDGET_NOTICE, "{}");
    ArmNextSaLookupNull();
    (void)client.PrepareRemoteAuth("fuzz-net", std::make_shared<DummyCovPrepareRemoteAuthCallback>());
    ArmNextSaLookupNull();
    (void)client.QueryReusableAuthResult(widgetParam, token);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// The "ipc call return fail" and "service call return fail" arms of the user
void FuzzCovClientSendFaultOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAuthClientImpl::GetInstance();
    auto callback = std::make_shared<DummyCovGetPropCallback>();
    EnrolledState enrolledState = {};
    std::vector<uint8_t> token;

    ArmNextSendRequestFailure();
    (void)client.GetNorthAvailableStatus(1, AuthType::PIN, AuthTrustLevel::ATL1);
    ArmNextSendRequestErrCode();
    (void)client.GetAvailableStatus(TEST_MAIN_USER_ID, AuthType::FACE, AuthTrustLevel::ATL1);
    ArmNextSendRequestFailure();
    (void)client.GetPropertyById(1U, {Attributes::ATTR_EXTRA_INFO}, callback);
    ArmNextSendRequestErrCode();
    (void)client.GetEnrolledState(1, AuthType::FACE, enrolledState);
    ArmNextSendRequestFailure();
    (void)client.Notice(NoticeType::WIDGET_NOTICE, "{}");
    ArmNextSendRequestErrCode();
    (void)client.PrepareRemoteAuth("fuzz-net", std::make_shared<DummyCovPrepareRemoteAuthCallback>());
    ArmNextSendRequestFailure();
    WidgetAuthParam widgetParam = {};
    widgetParam.userId = TEST_MAIN_USER_ID;
    widgetParam.authTypes = {AuthType::PIN};
    widgetParam.authTrustLevel = AuthTrustLevel::ATL1;
    (void)client.QueryReusableAuthResult(widgetParam, token);
    FakeAuthProxyObject::FireAllDeathRecipients();
    ArmNextAddDeathRecipientFailure();
    (void)client.GetNorthAvailableStatus(1, AuthType::PIN, AuthTrustLevel::ATL1);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// The same armed faults for the idm client: proxy-null, transport failure and
// errCode replies across the credential and session entry points.
void FuzzCovClientIdmFaultOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserIdmClient::GetInstance();
    auto callback = std::make_shared<DummyCovUserIdmClientCallback>();
    CredentialParameters para = {};
    para.authType = AuthType::PIN;
    para.pinType = PinSubType::PIN_SIX;
    para.token = {1U};
    std::vector<CredentialInfo> infoList;
    uint64_t enrollmentTime = 0;

    ArmNextSaLookupNull();
    (void)client.GetCredentialInfoSync(TEST_MAIN_USER_ID, AuthType::PIN, infoList);
    ArmNextSaLookupNull();
    (void)client.GetLatestEnrollmentTime(TEST_MAIN_USER_ID, AuthType::PIN, enrollmentTime);
    ArmNextSendRequestFailure();
    client.AddCredential(TEST_MAIN_USER_ID, para, callback);
    ArmNextSendRequestErrCode();
    client.UpdateCredential(TEST_MAIN_USER_ID, para, callback);
    ArmNextSendRequestFailure();
    client.DeleteCredential(TEST_MAIN_USER_ID, 1U, {1U}, callback);
    ArmNextSendRequestErrCode();
    (void)client.EraseUser(TEST_MAIN_USER_ID, callback);
    ArmNextSendRequestFailure();
    (void)client.GetSecUserInfo(TEST_MAIN_USER_ID, std::make_shared<DummyCovGetSecUserInfoCallback>());
    ArmNextSendRequestErrCode();
    (void)client.GetCredentialInfo(TEST_MAIN_USER_ID, AuthType::PIN,
        std::make_shared<DummyCovGetCredentialInfoCallback>());
    FakeAuthProxyObject::FireAllDeathRecipients();
    ArmNextAddDeathRecipientFailure();
    (void)client.GetLatestEnrollmentTime(TEST_MAIN_USER_ID, AuthType::PIN, enrollmentTime);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// Armed faults for the napi client widget/auth entry points: proxy-null,
// transport failure and errCode replies.
void FuzzCovClientNapiFaultOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &client = UserAuthNapiClientImpl::GetInstance();
    AuthParamInner param = {};
    param.userId = TEST_MAIN_USER_ID;
    param.challenge = {1U};
    param.authTypes = {AuthType::PIN, AuthType::FACE};
    param.authTrustLevel = AuthTrustLevel::ATL1;
    auto callback = std::make_shared<DummyCovAuthenticationCallback>();
    auto modalCallback = std::make_shared<UserAuthModalInnerCallback>();
    SetWidgetParamClientCallback::WidgetParamExt widgetParam;

    ArmNextSendRequestFailure();
    (void)client.BeginAuthentication(TEST_API_VERSION, param, callback);
    ArmNextSendRequestErrCode();
    (void)client.BeginWidgetAuth(TEST_API_VERSION, param, widgetParam, callback, modalCallback);
    ArmNextSaLookupNull();
    (void)client.BeginAuthentication(TEST_API_VERSION, param, callback);
    ArmNextSaLookupNull();
    (void)client.BeginWidgetAuth(TEST_API_VERSION, param, widgetParam, callback, modalCallback);
    ArmNextSendRequestFailure();
    (void)client.BeginWidgetAuth(TEST_API_VERSION, param, widgetParam, callback, modalCallback);
    ArmNextSendRequestErrCode();
    (void)client.BeginAuthentication(TEST_API_VERSION, param, callback);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

// Armed faults for the access ctrl, launch service and coAuth clients.
void FuzzCovClientAccessLaunchFaultOps(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto &access = UserAccessCtrlClient::GetInstance();
    std::vector<uint8_t> token {1U};
    auto verifyCb = std::make_shared<DummyCovVerifyTokenCallback>();

    ArmNextSendRequestFailure();
    access.VerifyAuthToken(token, INFINITE_DURATION, verifyCb);
    ArmNextSendRequestErrCode();
    access.RedeemScheduledAuthToken(token, token, verifyCb);
    ArmNextSaLookupNull();
    access.VerifyAuthToken(token, INFINITE_DURATION, verifyCb);

    auto &launch = UserLaunchServiceClient::GetInstance();
    auto listCallback = std::make_shared<DummyLaunchServiceClientListCallback>();
    auto callback = std::make_shared<DummyLaunchServiceClientCallback>();
    LaunchServiceRegisterInfo info = {};
    info.uid = TEST_MAIN_USER_ID;
    ArmNextSendRequestFailure();
    launch.RegisterLaunchService({info}, listCallback);
    ArmNextSendRequestErrCode();
    launch.GetLaunchServiceInfo(TEST_MAIN_USER_ID, std::nullopt, listCallback);
    ArmNextSendRequestFailure();
    launch.SetLaunchServiceState(TEST_MAIN_USER_ID, {1U}, LaunchServiceState::ACTIVATE, callback);
    ArmNextSendRequestErrCode();
    (void)launch.SetDaemonAllowedlist(TEST_MAIN_USER_ID, {"fuzz.app"}, true);

    auto &coauth = CoAuthClient::GetInstance();
    ExecutorInfo execInfo = {};
    execInfo.authType = AuthType::FACE;
    execInfo.executorRole = static_cast<ExecutorRole>(1);
    ArmNextSendRequestFailure();
    (void)coauth.Register(execInfo, std::make_shared<DummyCovExecutorRegisterCallback>());
    ArmNextSendRequestErrCode();
    coauth.Unregister(1U);
    FireClientProxyDeath();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzCovUserAuthGetPropOps);
IAM_FUZZ_REGISTER(FuzzCovUserAuthGlobalConfigOps);
IAM_FUZZ_REGISTER(FuzzCovUserAuthRemoteAuthOps);
IAM_FUZZ_REGISTER(FuzzCovUserAuthEventListenersOps);
IAM_FUZZ_REGISTER(FuzzCovUserAuthRecognitionOps);
IAM_FUZZ_REGISTER(FuzzCovUserIdmSessionOps);
IAM_FUZZ_REGISTER(FuzzCovUserIdmCredentialOps);
IAM_FUZZ_REGISTER(FuzzCovUserAuthNapiAuthOps);
IAM_FUZZ_REGISTER(FuzzCovUserAuthNapiWidgetOps);
IAM_FUZZ_REGISTER(FuzzCovAccessCtrlOps);
IAM_FUZZ_REGISTER(FuzzCovCoAuthOps);
IAM_FUZZ_REGISTER(FuzzCovLaunchServiceDeathOps);
IAM_FUZZ_REGISTER(FuzzCovUserAuthCallbackServices);
IAM_FUZZ_REGISTER(FuzzCovClientCallbackServiceDeath);
IAM_FUZZ_REGISTER(FuzzCovClientNullProxyOps);
IAM_FUZZ_REGISTER(FuzzCovClientSendFaultOps);
IAM_FUZZ_REGISTER(FuzzCovClientIdmFaultOps);
IAM_FUZZ_REGISTER(FuzzCovClientNapiFaultOps);
IAM_FUZZ_REGISTER(FuzzCovClientAccessLaunchFaultOps);
IAM_FUZZ_REGISTER(FuzzCovExecutorPropAndModalServices);
IAM_FUZZ_REGISTER(FuzzCovVerifyAndLaunchServices);
IAM_FUZZ_REGISTER(FuzzCovIdmCallbackServices);
IAM_FUZZ_REGISTER(FuzzCovRemoteAuthAndRecognitionServices);
IAM_FUZZ_REGISTER(FuzzCovExecutorMessengerClientOps);
IAM_FUZZ_REGISTER(FuzzCovExecutorCallbackServiceNullImpl);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
