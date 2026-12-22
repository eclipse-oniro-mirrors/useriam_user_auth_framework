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


#include <cinttypes>
#include <cstddef>
#include <cstdint>

#include "parcel.h"

#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "mock_ipc_common.h"
#include "user_auth_service.h"
#include "user_auth_service_inner.h"
#include "user_auth_common_defines.h"
#include "user_recognition_callback_stub.h"
#include "ilaunch_service_callback.h"
#include "ilaunch_service_list_callback.h"
#include "dummy_iam_callback_interface.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_USER_AUTH_SERVICE

using namespace std;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr int32_t TEST_USER_ID = 100;

class DummyUserAuthCallback : public IIamCallback {
public:
    ~DummyUserAuthCallback() override = default;

    int32_t OnAcquireInfo(int32_t module, int32_t acquireInfo, const std::vector<uint8_t> &extraInfo) override
    {
        IAM_LOGI("start");
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    int32_t OnResult(int32_t result, const std::vector<uint8_t> &extraInfo) override
    {
        IAM_LOGI("start");
        static_cast<void>(result);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

class DummyGetExecutorPropertyCallback : public IGetExecutorPropertyCallback {
public:
    ~DummyGetExecutorPropertyCallback() override = default;

    int32_t OnGetExecutorPropertyResult(int32_t result, const std::vector<uint8_t> &attributes) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

class DummySetExecutorPropertyCallback : public ISetExecutorPropertyCallback {
public:
    ~DummySetExecutorPropertyCallback() override = default;

    int32_t OnSetExecutorPropertyResult(int32_t resultCode) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

class DummyWidgetCallback : public IWidgetCallback {
public:
    int32_t SendCommand(const std::string &cmdData) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

class DummyAuthEventListener : public IEventListenerCallback {
public:
    ~DummyAuthEventListener() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }

    int32_t OnNotifyAuthSuccessEvent(int32_t userId, int32_t authType,
        const IpcAuthSuccessEventInfo &info) override
    {
        IAM_LOGI("start");
        static_cast<void>(userId);
        static_cast<void>(authType);
        static_cast<void>(info);
        return SUCCESS;
    }
    int32_t OnNotifyCredChangeEvent(int32_t userId, int32_t authType, int32_t eventType,
        const IpcCredChangeEventInfo &changeInfo) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }
};

class DummyUserRecognitionCallback : public IUserRecognitionCallback {
public:
    ~DummyUserRecognitionCallback() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }

    int32_t OnUserRecognitionEvent(const IpcUserRecognitionResult &result) override
    {
        IAM_LOGI("start");
        static_cast<void>(result);
        return SUCCESS;
    }
};

class DummyVerifyTokenCallback : public IVerifyTokenCallback {
public:
    ~DummyVerifyTokenCallback() override = default;

    int32_t OnVerifyTokenResult(int32_t result, const std::vector<uint8_t> &attributes) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

class DummyLaunchServiceCallback : public IRemoteStub<ILaunchServiceCallback> {
public:
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        return SUCCESS;
    }

    int32_t OnLaunchServiceResult(int32_t resultCode) override
    {
        IAM_LOGI("start");
        static_cast<void>(resultCode);
        return SUCCESS;
    }
};

class DummyLaunchServiceListCallback : public IRemoteStub<ILaunchServiceListCallback> {
public:
    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) override
    {
        return SUCCESS;
    }

    int32_t OnLaunchServiceListResult(int32_t resultCode,
        const std::vector<IpcLaunchServiceFlatInfo> &serviceList) override
    {
        IAM_LOGI("start");
        static_cast<void>(resultCode);
        static_cast<void>(serviceList);
        return SUCCESS;
    }
};

void EnsureTask()
{
    auto instance = ThreadHandler::GetSingleThreadInstance();
    if (!instance) {
        IAM_LOGE("GetSingleThreadInstance failed");
        return;
    }
    instance->EnsureTask([]() {});
}

// The process singleton: the fuzz entry keeps the SA singletons alive, so the
// cases never construct a SystemAbility value static of their own.
UserAuthService &GetAuthService()
{
    static UserAuthService &service = *UserAuthService::GetInstance();
    return service;
}

void FuzzGetResourseNode(Parcel &parcel)
{
    IAM_LOGI("begin");
    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    GetAuthService().GetResourseNode(authType);
    uint32_t code = parcel.ReadUint32();
    int32_t result = parcel.ReadInt32();
    GetAuthService().CallbackEnter(code);
    GetAuthService().CallbackExit(code, result);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetEnrolledState(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t apiVersion = parcel.ReadInt32();
    int32_t authType = parcel.ReadInt32();
    IpcEnrolledState enrolledState = {};
    int32_t funcResult = SUCCESS;
    GetAuthService().GetEnrolledState(apiVersion, authType, enrolledState, funcResult);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    GetAuthService().GetEnrolledState(apiVersion, authType, enrolledState, funcResult);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetAvailableStatusOtherScene(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t apiVersion = 8;
    int32_t pin = 1;
    int32_t authTrustLevel = parcel.ReadInt32();
    int32_t userId = parcel.ReadInt32();
    int32_t funcResult = SUCCESS;
    GetAuthService().GetAvailableStatus(apiVersion, userId, pin, authTrustLevel, funcResult);
    GetAuthService().GetAvailableStatus(apiVersion, pin, authTrustLevel, funcResult);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetAvailableStatus(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t apiVersion = parcel.ReadInt32();
    int32_t authType = parcel.ReadInt32();
    int32_t authTrustLevel = parcel.ReadInt32();
    int32_t userId = parcel.ReadInt32();
    int32_t funcResult = SUCCESS;
    GetAuthService().GetAvailableStatus(apiVersion, userId, authType, authTrustLevel, funcResult);
    GetAuthService().GetAvailableStatus(apiVersion, authType, authTrustLevel, funcResult);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    GetAuthService().GetAvailableStatus(apiVersion, userId, authType, authTrustLevel, funcResult);
    GetAuthService().GetAvailableStatus(apiVersion, authType, authTrustLevel, funcResult);
    FuzzGetAvailableStatusOtherScene(parcel);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetProperty(Parcel &parcel)
{
    IAM_LOGI("begin");
    constexpr uint32_t maxDataLen = 50;
    int32_t userId = parcel.ReadInt32();
    int32_t authType = parcel.ReadInt32();
    std::vector<uint32_t> keys;
    uint32_t keysLen = parcel.ReadUint32() % maxDataLen;
    keys.reserve(keysLen);
    for (uint32_t i = 0; i < keysLen; i++) {
        keys.emplace_back(parcel.ReadUint32());
    }

    sptr<IGetExecutorPropertyCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IGetExecutorPropertyCallback>(new (std::nothrow) DummyGetExecutorPropertyCallback());
    }
    GetAuthService().GetProperty(userId, authType, keys, callback);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().GetProperty(userId, authType, keys, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzSetProperty(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    vector<uint8_t> attributesRaw;
    FillFuzzUint8Vector(parcel, attributesRaw);
    Attributes attributes(attributesRaw);
    sptr<ISetExecutorPropertyCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<ISetExecutorPropertyCallback>(new (nothrow) DummySetExecutorPropertyCallback());
    }

    GetAuthService().SetProperty(userId, authType, attributes.Serialize(), callback);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().SetProperty(userId, authType, attributes.Serialize(), callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzAuth(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t apiVersion = parcel.ReadInt32();
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    IpcAuthParamInner ipcAuthParamInner = {};
    ipcAuthParamInner.challenge = challenge;
    ipcAuthParamInner.authType = parcel.ReadInt32();
    ipcAuthParamInner.authTrustLevel =  parcel.ReadInt32();
    sptr<IIamCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IIamCallback>(new (std::nothrow) DummyUserAuthCallback());
    }
    uint64_t contextId = 0;
    GetAuthService().Auth(apiVersion, ipcAuthParamInner, callback, contextId);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().Auth(apiVersion, ipcAuthParamInner, callback, contextId);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzAuthUser(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    sptr<IIamCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IIamCallback>(new (nothrow) DummyUserAuthCallback());
    }
    IpcAuthParamInner param = {
        .userId = parcel.ReadInt32(),
        .challenge = challenge,
        .authType = parcel.ReadInt32(),
        .authTrustLevel = parcel.ReadInt32(),
    };
    if (parcel.ReadBool()) {
        param.authTypes.push_back(parcel.ReadInt32());
    }
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = parcel.ReadBool(),
    };
    uint64_t contextId = 0;
    GetAuthService().AuthUser(param, remoteAuthParam, callback, contextId);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().AuthUser(param, remoteAuthParam, callback, contextId);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzDoPrepareRemoteAuth(Parcel &parcel)
{
    IAM_LOGI("begin");
    const std::string networkId = parcel.ReadString();
    GetAuthService().DoPrepareRemoteAuth(networkId);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzIdentify(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    int32_t authType = parcel.ReadInt32();
    sptr<IIamCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IIamCallback>(new (nothrow) DummyUserAuthCallback());
    }
    uint64_t contextId = 0;
    GetAuthService().Identify(challenge, authType, callback, contextId);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().Identify(challenge, authType, callback, contextId);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzCancelAuthOrIdentify(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    int32_t cancelReason = parcel.ReadInt32();
    GetAuthService().CancelAuthOrIdentify(contextId, cancelReason);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    GetAuthService().CancelAuthOrIdentify(contextId, cancelReason);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetVersion(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t version = -1;
    GetAuthService().GetVersion(version);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    GetAuthService().GetVersion(version);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzAuthWidget(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t apiVersion = parcel.ReadInt32();
    IpcAuthParamInner authParam;
    IpcWidgetParamInner widgetParam;
    FillFuzzUint8Vector(parcel, authParam.challenge);
    parcel.ReadInt32Vector(&authParam.authTypes);
    authParam.authTrustLevel = parcel.ReadInt32();
    authParam.isUserIdSpecified = true;
    sptr<IIamCallback> callback(nullptr);
    widgetParam.title = parcel.ReadString();
    widgetParam.navigationButtonText = parcel.ReadString();
    widgetParam.windowMode = parcel.ReadInt32();
    if (parcel.ReadBool()) {
        callback = sptr<IIamCallback>(new (std::nothrow) DummyUserAuthCallback());
    }
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    GetAuthService().AuthWidget(apiVersion, authParam, widgetParam, callback, testModalCallback, contextId);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().AuthWidget(apiVersion, authParam, widgetParam, callback, testModalCallback, contextId);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzStartAuthWidget(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t apiVersion = parcel.ReadInt32();
    AuthParamInner authParam;
    WidgetParamInner widgetParam;
    FillFuzzUint8Vector(parcel, authParam.challenge);
    authParam.authType = static_cast<AuthType>(parcel.ReadInt32());
    authParam.authTypes = {PIN, FACE, FINGERPRINT};
    authParam.authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadInt32());
    authParam.isUserIdSpecified = true;
    widgetParam.title = parcel.ReadString();
    widgetParam.navigationButtonText = parcel.ReadString();
    widgetParam.windowMode = static_cast<WindowModeType>(parcel.ReadInt32());
    sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (nothrow) DummyIamCallbackInterface);
    std::shared_ptr<ContextCallback> contextCallback =
        ContextCallback::NewInstance(iamCallback, TRACE_AUTH_USER_SECURITY);
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    ContextFactory::AuthWidgetContextPara para;
    para.sdkVersion = apiVersion;
    para.authTypeList = authParam.authTypes;
    para.atl = authParam.authTrustLevel;
    para.challenge = authParam.challenge;
    para.widgetParam = widgetParam;
    GetAuthService().StartAuthWidget(para, contextCallback, testModalCallback, contextId);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzNotice(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t noticeType = parcel.ReadInt32();
    std::string eventData = parcel.ReadString();
    GetAuthService().Notice(noticeType, eventData);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    GetAuthService().Notice(noticeType, eventData);
    IpcCommon::AddPermission(SUPPORT_USER_AUTH);
    GetAuthService().Notice(noticeType, eventData);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzRegisterWidgetCallback(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t version = parcel.ReadInt32();
    sptr<IWidgetCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IWidgetCallback>(new (std::nothrow) DummyWidgetCallback());
    }
    GetAuthService().RegisterWidgetCallback(version, callback);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    GetAuthService().RegisterWidgetCallback(version, callback);
    IpcCommon::AddPermission(SUPPORT_USER_AUTH);
    GetAuthService().RegisterWidgetCallback(version, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzRegistUserAuthSuccessEventListener(Parcel &parcel)
{
    IAM_LOGI("begin");
    sptr<IEventListenerCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IEventListenerCallback>(new (std::nothrow) DummyAuthEventListener());
    }

    GetAuthService().RegistUserAuthSuccessEventListener(callback);
    GetAuthService().UnRegistUserAuthSuccessEventListener(callback);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzNotifyEnterpriseAccountAuthSuccess(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    std::string callerName = parcel.ReadString();
    int32_t callerType = parcel.ReadInt32();
    int32_t funcResult = GENERAL_ERROR;
    GetAuthService().NotifyEnterpriseAccountAuthSuccess(userId, callerName, callerType, funcResult);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().NotifyEnterpriseAccountAuthSuccess(userId, callerName, callerType, funcResult);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzCheckUserRecognitionCapability(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t checkResult = GENERAL_ERROR;
    GetAuthService().CheckUserRecognitionCapability(checkResult);
    IpcCommon::AddPermission(ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION);
    GetAuthService().CheckUserRecognitionCapability(checkResult);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetUserRecognitionResult(Parcel &parcel)
{
    IAM_LOGI("begin");
    IpcUserRecognitionResult result;
    int32_t funcResult = GENERAL_ERROR;
    GetAuthService().GetUserRecognitionResult(result, funcResult);
    IpcCommon::AddPermission(ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION);
    GetAuthService().GetUserRecognitionResult(result, funcResult);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzRegisterUserRecognitionEventListener(Parcel &parcel)
{
    IAM_LOGI("begin");
    sptr<IUserRecognitionCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IUserRecognitionCallback>(new (std::nothrow) DummyUserRecognitionCallback());
    }

    GetAuthService().RegisterUserRecognitionEventListener(callback);
    GetAuthService().UnregisterUserRecognitionEventListener(callback);
    IpcCommon::AddPermission(ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION);
    GetAuthService().RegisterUserRecognitionEventListener(callback);
    GetAuthService().UnregisterUserRecognitionEventListener(callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzSetGlobalConfigParam(Parcel &parcel)
{
    IAM_LOGI("start");
    IpcGlobalConfigParam param = {};
    param.value.pinExpiredPeriod = parcel.ReadUint64();
    param.type = parcel.ReadInt32();
    GetAuthService().SetGlobalConfigParam(param);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    GetAuthService().SetGlobalConfigParam(param);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzSetGlobalConfigParamWithPinAlgo(Parcel &parcel)
{
    IAM_LOGI("start");
    IpcGlobalConfigParam param = {};
    param.type = parcel.ReadInt32();
    int32_t authTypeCount = parcel.ReadInt32() % 3;
    for (int32_t i = 0; i < authTypeCount; i++) {
        param.authTypes.push_back(parcel.ReadInt32());
    }
    param.value.pinAlgoType = parcel.ReadUint32();

    GetAuthService().SetGlobalConfigParam(param);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    GetAuthService().SetGlobalConfigParam(param);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzSetGlobalConfigParamWithUserIds(Parcel &parcel)
{
    IAM_LOGI("start");
    IpcGlobalConfigParam param = {};
    param.type = parcel.ReadInt32();
    param.authTypes.push_back(parcel.ReadInt32());
    param.value.pinAlgoType = parcel.ReadUint32();

    int32_t userIdCount = parcel.ReadInt32() % 5;
    for (int32_t i = 0; i < userIdCount; i++) {
        param.userIds.push_back(parcel.ReadInt32() + TEST_USER_ID);
    }

    GetAuthService().SetGlobalConfigParam(param);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    GetAuthService().SetGlobalConfigParam(param);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzSetGlobalConfigParamInvalid(Parcel &parcel)
{
    IAM_LOGI("start");
    IpcGlobalConfigParam param = {};
    param.type = parcel.ReadInt32();
    param.authTypes.push_back(parcel.ReadInt32());
    param.value.pinAlgoType = TEST_USER_ID;

    GetAuthService().SetGlobalConfigParam(param);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    GetAuthService().SetGlobalConfigParam(param);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzPrepareRemoteAuth(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::string networkId = parcel.ReadString();
    sptr<IIamCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IIamCallback>(new (nothrow) DummyUserAuthCallback());
    }
    GetAuthService().PrepareRemoteAuth(networkId, callback);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().PrepareRemoteAuth(networkId, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzCheckValidSolution(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    AuthParamInner authParam = {
        .userId = parcel.ReadInt32(),
        .challenge = challenge,
        .authType = static_cast<AuthType>(parcel.ReadInt32()),
        .authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadInt32()),
    };
    WidgetParamInner widgetParam;
    widgetParam.title = parcel.ReadString();
    widgetParam.navigationButtonText = parcel.ReadString();
    widgetParam.windowMode = static_cast<WindowModeType>(parcel.ReadInt32());
    std::vector<int32_t> authType;
    std::vector<AuthType> validType;
    parcel.ReadInt32Vector(&authType);
    for (const auto &iter : authType) {
        validType.push_back(static_cast<AuthType>(iter));
    }
    ContextFactory::AuthWidgetContextPara para;
    para.userId = userId;
    para.authTypeList = authParam.authTypes;
    para.atl = authParam.authTrustLevel;
    para.challenge = authParam.challenge;
    para.widgetParam = widgetParam;
    GetAuthService().CheckValidSolution(para, validType);
    EnsureTask();
    IAM_LOGI("end");
}


void FuzzCompleteRemoteAuthParam(Parcel &parcel)
{
    IAM_LOGI("begin");
    RemoteAuthParam remoteAuthParam = {};
    std::string localNetworkId = "1234567890123456789012345678901234567890123456789012345678901234";
    remoteAuthParam.verifierNetworkId = std::nullopt;
    GetAuthService().CompleteRemoteAuthParam(remoteAuthParam, localNetworkId);
    remoteAuthParam.verifierNetworkId = "123";
    remoteAuthParam.collectorNetworkId = "1234123456789012345678901234567890123456789012345678901234567890";
    GetAuthService().CompleteRemoteAuthParam(remoteAuthParam, localNetworkId);
    remoteAuthParam.verifierNetworkId = localNetworkId;
    GetAuthService().CompleteRemoteAuthParam(remoteAuthParam, localNetworkId);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetAuthContextCallback(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t apiVersion = parcel.ReadInt32();
    std::vector<uint8_t> challenge;
    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    AuthTrustLevel authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    sptr<IIamCallback> callback = sptr<IIamCallback>(new (nothrow) DummyUserAuthCallback);
    GetAuthService().GetAuthContextCallback(apiVersion, challenge, authType, authTrustLevel, callback);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzCheckAuthWidgetParam(Parcel &parcel)
{
    IAM_LOGI("begin");
    AuthParamInner authParam = {};
    std::vector<int32_t> authTypes;
    parcel.ReadInt32Vector(&authTypes);
    for (const auto &iter : authTypes) {
        authParam.authTypes.push_back(static_cast<AuthType>(iter));
    }
    WidgetParamInner widgetParam;
    widgetParam.title = parcel.ReadString();
    widgetParam.navigationButtonText = parcel.ReadString();
    widgetParam.windowMode = static_cast<WindowModeType>(parcel.ReadInt32());
    ContextFactory::AuthWidgetContextPara para = {};
    para.authTypeList = authParam.authTypes;
    para.widgetParam = widgetParam;
    GetAuthService().CheckAuthWidgetParam(para);

    authParam.authTypes = {FACE, FINGERPRINT};
    widgetParam.navigationButtonText = "";
    para.authTypeList = authParam.authTypes;
    para.widgetParam = widgetParam;
    GetAuthService().CheckAuthWidgetParam(para);
    authParam.authTypes = {FACE, FINGERPRINT, COMPANION_DEVICE};
    para.authTypeList = authParam.authTypes;
    GetAuthService().CheckAuthWidgetParam(para);
    widgetParam.navigationButtonText = "button";
    para.widgetParam = widgetParam;
    GetAuthService().CheckAuthWidgetParam(para);
    widgetParam.title = "";
    para.widgetParam = widgetParam;
    GetAuthService().CheckAuthWidgetParam(para);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzCheckAuthWidgetType(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<AuthType> authType = {PIN, FACE, FINGERPRINT};
    GetAuthService().CheckAuthWidgetType(authType);
    authType = {PIN, FACE, FINGERPRINT, RECOVERY_KEY};
    GetAuthService().CheckAuthWidgetType(authType);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzCheckAuthTypeOnly(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<AuthType> authType = {PIN, FACE, FINGERPRINT};
    std::set<AuthType> onlyContainTypes = {PIN, FACE, FINGERPRINT};
    GetAuthService().CheckAuthTypeOnly(authType, onlyContainTypes);
    authType = {PIN};
    GetAuthService().CheckAuthTypeOnly(authType, onlyContainTypes);
    authType = {FACE};
    GetAuthService().CheckAuthTypeOnly(authType, onlyContainTypes);
    authType = {FINGERPRINT};
    GetAuthService().CheckAuthTypeOnly(authType, onlyContainTypes);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzAuthRemoteUser(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    AuthParamInner authParam = {
        .userId = -1,
        .challenge = challenge,
        .authType = static_cast<AuthType>(parcel.ReadInt32()),
        .authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadInt32()),
    };
    Authentication::AuthenticationPara para = {};
    RemoteAuthParam remoteAuthParam = {};
    sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (nothrow) DummyIamCallbackInterface);
    std::shared_ptr<ContextCallback> contextCallback = ContextCallback::NewInstance(iamCallback, TRACE_ADD_CREDENTIAL);
    ResultCode failReason = SUCCESS;
    GetAuthService().AuthRemoteUser(authParam, para, remoteAuthParam, contextCallback, failReason);
    authParam.userId = parcel.ReadInt32();
    GetAuthService().AuthRemoteUser(authParam, para, remoteAuthParam, contextCallback, failReason);
    para.authType = PIN;
    GetAuthService().AuthRemoteUser(authParam, para, remoteAuthParam, contextCallback, failReason);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzFillGetPropertyValue(Parcel &parcel)
{
    IAM_LOGI("begin");
    AuthType authType = PIN;
    std::vector<Attributes::AttributeKey> keys = {Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION};
    Attributes values;
    GetAuthService().FillGetPropertyValue(authType, keys, values);
    authType = FACE;
    GetAuthService().FillGetPropertyValue(authType, keys, values);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzFillGetPropertyKeys(Parcel &parcel)
{
    IAM_LOGI("begin");
    AuthType authType = PIN;
    std::vector<Attributes::AttributeKey> keys = {Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION};
    std::vector<uint32_t> uint32Keys = {parcel.ReadInt32(), parcel.ReadInt32()};
    GetAuthService().FillGetPropertyKeys(authType, keys, uint32Keys);
    authType = FACE;
    GetAuthService().FillGetPropertyKeys(authType, keys, uint32Keys);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzStartWidgetContext(Parcel &parcel)
{
    IAM_LOGI("begin");
    sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (nothrow) DummyIamCallbackInterface);
    std::shared_ptr<ContextCallback> contextCallback = ContextCallback::NewInstance(iamCallback, TRACE_ADD_CREDENTIAL);
    ContextFactory::AuthWidgetContextPara para;
    para.authTypeList = {PIN};
    GetAuthService().StartWidgetContext(contextCallback, para, nullptr);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzStartRemoteAuthInvokerContext(Parcel &parcel)
{
    IAM_LOGI("begin");
    AuthParamInner authParam = {};
    RemoteAuthInvokerContextParam param = {};
    sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (nothrow) DummyIamCallbackInterface);
    std::shared_ptr<ContextCallback> contextCallback = ContextCallback::NewInstance(iamCallback, TRACE_ADD_CREDENTIAL);
    GetAuthService().StartRemoteAuthInvokerContext(authParam, param, contextCallback);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzProcessAuthParamForRemoteAuth(Parcel &parcel)
{
    IAM_LOGI("begin");
    AuthParamInner authParam = {};
    Authentication::AuthenticationPara param = {};
    RemoteAuthParam remoteAuthParam = {};
    std::string localNetworkId = "1234567890123456789012345678901234567890123456789012345678901234";
    GetAuthService().ProcessAuthParamForRemoteAuth(authParam, param, remoteAuthParam, localNetworkId);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzCheckAuthPermissionAndParam(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t authType = parcel.ReadInt32();
    int32_t callerType = parcel.ReadInt32();
    std::string callerName = parcel.ReadString();
    AuthTrustLevel authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadInt32());
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    GetAuthService().CheckAuthPermissionAndParam(authType, callerType, callerName, authTrustLevel);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzCheckAuthWidgetPermission(Parcel &parcel)
{
    IAM_LOGI("begin");
    ContextFactory::AuthWidgetContextPara para = {};
    para.sdkVersion = parcel.ReadInt32();
    para.userId = parcel.ReadInt32();
    para.isBackgroundApplication = parcel.ReadBool();
    bool isUserIdSpecified = parcel.ReadBool();
    std::vector<int32_t> authTypes;
    parcel.ReadInt32Vector(&authTypes);
    for (const auto &iter : authTypes) {
        para.authTypeList.push_back(static_cast<AuthType>(iter));
    }
    WidgetParamInner widgetParam;
    widgetParam.title = parcel.ReadString();
    widgetParam.navigationButtonText = parcel.ReadString();
    widgetParam.windowMode = static_cast<WindowModeType>(parcel.ReadInt32());
    para.widgetParam = widgetParam;

    GetAuthService().CheckAuthWidgetInnerPermission(para);
    GetAuthService().CheckAuthWidgetNorthPermission(para, isUserIdSpecified);
    GetAuthService().CheckAuthPermissionAndParam(para, isUserIdSpecified);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    GetAuthService().CheckAuthWidgetNorthPermission(para, isUserIdSpecified);
    GetAuthService().CheckAuthPermissionAndParam(para, isUserIdSpecified);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    GetAuthService().CheckAuthWidgetNorthPermission(para, isUserIdSpecified);
    GetAuthService().CheckAuthPermissionAndParam(para, isUserIdSpecified);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().CheckAuthWidgetInnerPermission(para);
    GetAuthService().CheckAuthWidgetNorthPermission(para, isUserIdSpecified);
    GetAuthService().CheckAuthPermissionAndParam(para, isUserIdSpecified);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzStartLocalRemoteAuthContext(Parcel &parcel)
{
    IAM_LOGI("begin");
    Authentication::AuthenticationPara para;
    LocalRemoteAuthContextParam localRemoteAuthContextParam;
        sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (nothrow) DummyIamCallbackInterface);
    std::shared_ptr<ContextCallback> contextCallback = ContextCallback::NewInstance(iamCallback, TRACE_ADD_CREDENTIAL);
    GetAuthService().StartLocalRemoteAuthContext(para, localRemoteAuthContextParam, contextCallback);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzStartAuth(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t apiVersion = parcel.ReadInt32();
    uint64_t contextId = parcel.ReadUint64();
    Authentication::AuthenticationPara para;
    sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (nothrow) DummyIamCallbackInterface);
    std::shared_ptr<ContextCallback> contextCallback = ContextCallback::NewInstance(iamCallback, TRACE_ADD_CREDENTIAL);
    GetAuthService().StartAuth(apiVersion, para, contextCallback, contextId);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetPropertyById(Parcel &parcel)
{
    IAM_LOGI("begin");
    constexpr uint32_t maxDataLen = 50;
    uint64_t credentialId = parcel.ReadUint64();
    std::vector<uint32_t> keys;
    uint32_t keysLen = parcel.ReadUint32() % maxDataLen;
    keys.reserve(keysLen);
    for (uint32_t i = 0; i < keysLen; i++) {
        keys.emplace_back(parcel.ReadUint32());
    }

    sptr<IGetExecutorPropertyCallback> callback(nullptr);
    callback = sptr<IGetExecutorPropertyCallback>(new (std::nothrow) DummyGetExecutorPropertyCallback());
    GetAuthService().GetPropertyById(credentialId, keys, callback);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    GetAuthService().GetPropertyById(credentialId, keys, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetPropertyInner(Parcel &parcel)
{
    IAM_LOGI("begin");
    constexpr uint32_t maxDataLen = 50;
    AuthType authType = PIN;
    std::vector<Attributes::AttributeKey> keys;
    uint32_t keysLen = parcel.ReadUint32() % maxDataLen;
    keys.reserve(keysLen);
    for (uint32_t i = 0; i < keysLen; i++) {
        keys.emplace_back(static_cast<Attributes::AttributeKey>(parcel.ReadInt32()));
    }

    sptr<IGetExecutorPropertyCallback> callback(nullptr);
    callback = sptr<IGetExecutorPropertyCallback>(new (std::nothrow) DummyGetExecutorPropertyCallback());
    std::vector<uint64_t> templateIds;
    uint32_t templateIdsLen = parcel.ReadUint32() % maxDataLen;
    templateIds.reserve(templateIdsLen);
    for (uint32_t i = 0; i < templateIdsLen; i++) {
        templateIds.emplace_back(parcel.ReadUint64());
    }

    GetAuthService().GetPropertyInner(authType, keys, callback, templateIds);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzVerifyAuthToken(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t allowableDuration = parcel.ReadUint64();
    std::vector<uint8_t> tokenIn = {};
    Common::FillFuzzUint8Vector(parcel, tokenIn);
    sptr<IVerifyTokenCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IVerifyTokenCallback>(new (std::nothrow) DummyVerifyTokenCallback());
    }
    GetAuthService().VerifyAuthToken(tokenIn, allowableDuration, callback);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    GetAuthService().VerifyAuthToken(tokenIn, allowableDuration, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzRedeemScheduledAuthToken(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<uint8_t> scheduledAuthToken = {};
    Common::FillFuzzUint8Vector(parcel, scheduledAuthToken);
    std::vector<uint8_t> challenge = {};
    Common::FillFuzzUint8Vector(parcel, challenge);
    sptr<IVerifyTokenCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IVerifyTokenCallback>(new (std::nothrow) DummyVerifyTokenCallback());
    }
    GetAuthService().RedeemScheduledAuthToken(challenge, scheduledAuthToken, callback);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    GetAuthService().RedeemScheduledAuthToken(challenge, scheduledAuthToken, callback);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    GetAuthService().RedeemScheduledAuthToken(challenge, scheduledAuthToken, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzQueryReusableAuthResult(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<uint8_t> token;
    IpcAuthParamInner ipcAuthParamInner = {};
    ipcAuthParamInner.userId = parcel.ReadInt32();
    Common::FillFuzzUint8Vector(parcel, ipcAuthParamInner.challenge);
    ipcAuthParamInner.authTypes.push_back(parcel.ReadInt32());
    ipcAuthParamInner.authTrustLevel = parcel.ReadUint32();
    ipcAuthParamInner.reuseUnlockResult.isReuse = parcel.ReadBool();
    ipcAuthParamInner.reuseUnlockResult.reuseMode = parcel.ReadInt32();
    ipcAuthParamInner.reuseUnlockResult.reuseDuration = parcel.ReadUint64();
    GetAuthService().QueryReusableAuthResult(ipcAuthParamInner, token);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    GetAuthService().QueryReusableAuthResult(ipcAuthParamInner, token);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetAuthTokenAttr(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    const EngUserAuthTokenPlain tokenPlain = {
        .version = parcel.ReadInt32(),
        .userId = parcel.ReadInt32(),
        .challenge = challenge,
        .timeInterval = parcel.ReadUint64(),
        .authTrustLevel = parcel.ReadUint32(),
        .authType = parcel.ReadInt32(),
        .tokenType = parcel.ReadInt32(),
        .secureUid = parcel.ReadUint64(),
        .enrolledId = parcel.ReadUint64(),
        .credentialId = parcel.ReadUint64()
    };
    std::vector<uint8_t> rootSecret;
    FillFuzzUint8Vector(parcel, rootSecret);
    EngUserAuthTokenExtraInfo extraInfoOut = { .rootSecret = rootSecret };
    Attributes extraInfo;
    UserAuthServiceInner::GetAuthTokenAttr(tokenPlain, extraInfoOut, extraInfo);
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetAuthLockState(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t authType = parcel.ReadInt32();

    sptr<IGetExecutorPropertyCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IGetExecutorPropertyCallback>(new (std::nothrow) DummyGetExecutorPropertyCallback());
    }
    GetAuthService().GetAuthLockState(authType, callback);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    GetAuthService().GetAuthLockState(authType, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzProcessPinExpired(Parcel &parcel)
{
    IAM_LOGI("FuzzProcessPinExpired begin");
    int32_t ret = parcel.ReadInt32();
    std::vector<AuthType> validType = {};
    ContextFactory::AuthWidgetContextPara para = {};
    GetAuthService().ProcessPinExpired(ret, validType, para);
    para.authTypeList = {AuthType::PRIVATE_PIN};
    GetAuthService().ProcessPinExpired(PIN_EXPIRED, validType, para);
    EnsureTask();
    IAM_LOGI("FuzzProcessPinExpired end");
}

void FuzzRegisterLaunchService(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<IpcLaunchServiceRegisterInfo> serviceList;
    uint32_t listLen = parcel.ReadUint32() % 5; // max 5 items
    serviceList.reserve(listLen);
    for (uint32_t i = 0; i < listLen; i++) {
        IpcLaunchServiceRegisterInfo info = {};
        info.uid = parcel.ReadInt32();
        info.serviceKey.serviceName = parcel.ReadString();
        info.serviceKey.moduleName = parcel.ReadString();
        info.bundleInfo.ownerBundleName = parcel.ReadString();
        info.bundleInfo.appIndex = parcel.ReadInt32();
        info.bundleInfo.appIdentifier = parcel.ReadString();
        info.serviceInfo.serviceType = parcel.ReadInt32();
        info.serviceInfo.additionalInfo = parcel.ReadString();
        serviceList.push_back(info);
    }
    sptr<ILaunchServiceListCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<ILaunchServiceListCallback>(new (std::nothrow) DummyLaunchServiceListCallback());
    }
    GetAuthService().RegisterLaunchService(serviceList, callback);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    GetAuthService().RegisterLaunchService(serviceList, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzUnRegisterLaunchService(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t uid = parcel.ReadInt32();
    bool hasKey = parcel.ReadBool();
    IpcLaunchServiceKey key = {};
    if (hasKey) {
        key.serviceName = parcel.ReadString();
        key.moduleName = parcel.ReadString();
    }
    sptr<ILaunchServiceCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<ILaunchServiceCallback>(new (std::nothrow) DummyLaunchServiceCallback());
    }
    GetAuthService().UnRegisterLaunchService(uid, hasKey, key, callback);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    GetAuthService().UnRegisterLaunchService(uid, hasKey, key, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetLaunchServiceInfo(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t uid = parcel.ReadInt32();
    bool hasKey = parcel.ReadBool();
    IpcLaunchServiceKey key = {};
    if (hasKey) {
        key.serviceName = parcel.ReadString();
        key.moduleName = parcel.ReadString();
    }
    sptr<ILaunchServiceListCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<ILaunchServiceListCallback>(new (std::nothrow) DummyLaunchServiceListCallback());
    }
    GetAuthService().GetLaunchServiceInfo(uid, hasKey, key, callback);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    GetAuthService().GetLaunchServiceInfo(uid, hasKey, key, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzGetLaunchServiceList(Parcel &parcel)
{
    IAM_LOGI("begin");
    bool hasUserId = parcel.ReadBool();
    int32_t userId = parcel.ReadInt32();
    sptr<ILaunchServiceListCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<ILaunchServiceListCallback>(new (std::nothrow) DummyLaunchServiceListCallback());
    }
    GetAuthService().GetLaunchServiceList(hasUserId, userId, callback);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    GetAuthService().GetLaunchServiceList(hasUserId, userId, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzSetLaunchServiceState(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t uid = parcel.ReadInt32();
    std::vector<uint8_t> token;
    FillFuzzUint8Vector(parcel, token);
    int32_t activeState = parcel.ReadInt32();
    sptr<ILaunchServiceCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<ILaunchServiceCallback>(new (std::nothrow) DummyLaunchServiceCallback());
    }
    GetAuthService().SetLaunchServiceState(uid, token, activeState, callback);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    GetAuthService().SetLaunchServiceState(uid, token, activeState, callback);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzSetDaemonAllowedlist(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    std::vector<std::string> appIdentifiers;
    uint32_t listLen = parcel.ReadUint32() % 5; // max 5 items
    appIdentifiers.reserve(listLen);
    for (uint32_t i = 0; i < listLen; i++) {
        appIdentifiers.push_back(parcel.ReadString());
    }
    bool isAdd = parcel.ReadBool();
    int32_t funcRet = SUCCESS;
    GetAuthService().SetDaemonAllowedlist(userId, appIdentifiers, isAdd, funcRet);
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    GetAuthService().SetDaemonAllowedlist(userId, appIdentifiers, isAdd, funcRet);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

void FuzzSetDaemonForbiddenlist(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    std::vector<std::string> appIdentifiers;
    uint32_t listLen = parcel.ReadUint32() % 5; // max 5 items
    appIdentifiers.reserve(listLen);
    for (uint32_t i = 0; i < listLen; i++) {
        appIdentifiers.push_back(parcel.ReadString());
    }
    bool isAdd = parcel.ReadBool();
    int32_t funcRet = SUCCESS;
    GetAuthService().SetDaemonForbiddenlist(userId, appIdentifiers, isAdd, funcRet);
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    GetAuthService().SetDaemonForbiddenlist(userId, appIdentifiers, isAdd, funcRet);
    IpcCommon::DeleteAllPermission();
    EnsureTask();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetResourseNode, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetEnrolledState, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetAvailableStatus, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetProperty, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzSetProperty, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzAuth, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzAuthUser, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzDoPrepareRemoteAuth, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzIdentify, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCancelAuthOrIdentify, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetVersion, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzAuthWidget, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzStartAuthWidget, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzNotice, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRegisterWidgetCallback, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRegistUserAuthSuccessEventListener, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzNotifyEnterpriseAccountAuthSuccess, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCheckUserRecognitionCapability, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetUserRecognitionResult, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRegisterUserRecognitionEventListener, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzSetGlobalConfigParam, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzSetGlobalConfigParamWithPinAlgo, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzSetGlobalConfigParamWithUserIds, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzSetGlobalConfigParamInvalid, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzPrepareRemoteAuth, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCheckValidSolution, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCompleteRemoteAuthParam, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetAuthContextCallback, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCheckAuthWidgetParam, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCheckAuthWidgetType, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCheckAuthTypeOnly, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzAuthRemoteUser, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzFillGetPropertyValue, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzFillGetPropertyKeys, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzStartWidgetContext, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzStartRemoteAuthInvokerContext, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzStartAuth, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetPropertyById, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetPropertyInner, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzVerifyAuthToken, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRedeemScheduledAuthToken, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetAuthTokenAttr, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzQueryReusableAuthResult, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetAuthLockState, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzProcessPinExpired, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzProcessAuthParamForRemoteAuth, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCheckAuthPermissionAndParam, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCheckAuthWidgetPermission, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzStartLocalRemoteAuthContext, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRegisterLaunchService, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzUnRegisterLaunchService, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetLaunchServiceInfo, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetLaunchServiceList, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzSetLaunchServiceState, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzSetDaemonAllowedlist, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzSetDaemonForbiddenlist, IpcCommon::ResetAllState);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
