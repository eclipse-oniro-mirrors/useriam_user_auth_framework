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


#ifndef OHOS_USERIAM_USERAUTH_FAKE_USER_AUTH_STUB_H
#define OHOS_USERIAM_USERAUTH_FAKE_USER_AUTH_STUB_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "fuzz_env.h"
#include "user_auth_stub.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {

// Fake implementation of the IUserAuth interface chain: lets the fuzz
class FakeUserAuthStub : public UserAuthStub {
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

    ErrCode GetAvailableStatus(
        int32_t apiVersion,
        int32_t userId,
        int32_t authType,
        uint32_t authTrustLevel,
        int32_t& funcResult) override
    {
        (void)apiVersion;
        (void)userId;
        (void)authType;
        (void)authTrustLevel;
        funcResult = {};
        return NextErrCode();
    }

    ErrCode GetAvailableStatus(
        int32_t apiVersion,
        int32_t authType,
        uint32_t authTrustLevel,
        int32_t& funcResult) override
    {
        (void)apiVersion;
        (void)authType;
        (void)authTrustLevel;
        funcResult = {};
        return NextErrCode();
    }

    ErrCode GetProperty(
        int32_t userId,
        int32_t authType,
        const std::vector<uint32_t>& keys,
        const sptr<IGetExecutorPropertyCallback>& getExecutorPropertyCallback) override
    {
        (void)userId;
        (void)authType;
        (void)keys;
        (void)getExecutorPropertyCallback;
        return NextErrCode();
    }

    ErrCode GetPropertyById(
        uint64_t credentialId,
        const std::vector<uint32_t>& keys,
        const sptr<IGetExecutorPropertyCallback>& getExecutorPropertyCallback) override
    {
        (void)credentialId;
        (void)keys;
        (void)getExecutorPropertyCallback;
        return NextErrCode();
    }

    ErrCode SetProperty(
        int32_t userId,
        int32_t authType,
        const std::vector<uint8_t>& attributes,
        const sptr<ISetExecutorPropertyCallback>& setExecutorPropertyCallback) override
    {
        (void)userId;
        (void)authType;
        (void)attributes;
        (void)setExecutorPropertyCallback;
        return NextErrCode();
    }

    ErrCode AuthUser(
        const IpcAuthParamInner& ipcAuthParamInner,
        const IpcRemoteAuthParam& ipcRemoteAuthParam,
        const sptr<IIamCallback>& userAuthCallback,
        uint64_t& contextId) override
    {
        (void)ipcAuthParamInner;
        (void)ipcRemoteAuthParam;
        (void)userAuthCallback;
        contextId = {};
        return NextErrCode();
    }

    ErrCode Auth(
        int32_t apiVersion,
        const IpcAuthParamInner& ipcAuthParamInner,
        const sptr<IIamCallback>& userAuthCallback,
        uint64_t& contextId) override
    {
        (void)apiVersion;
        (void)ipcAuthParamInner;
        (void)userAuthCallback;
        contextId = {};
        return NextErrCode();
    }

    ErrCode AuthWidget(
        int32_t apiVersion,
        const IpcAuthParamInner& ipcAuthParamInner,
        const IpcWidgetParamInner& ipcWidgetParamInner,
        const sptr<IIamCallback>& userAuthCallback,
        const sptr<IModalCallback>& modalCallback,
        uint64_t& contextId) override
    {
        (void)apiVersion;
        (void)ipcAuthParamInner;
        (void)ipcWidgetParamInner;
        (void)userAuthCallback;
        (void)modalCallback;
        contextId = {};
        return NextErrCode();
    }

    ErrCode Identify(
        const std::vector<uint8_t>& challenge,
        int32_t authType,
        const sptr<IIamCallback>& userAuthCallback,
        uint64_t& contextId) override
    {
        (void)challenge;
        (void)authType;
        (void)userAuthCallback;
        contextId = {};
        return NextErrCode();
    }

    ErrCode CancelAuthOrIdentify(uint64_t contextId, int32_t cancelReason) override
    {
        (void)contextId;
        (void)cancelReason;
        return NextErrCode();
    }

    ErrCode GetVersion(int32_t& version) override
    {
        version = {};
        return NextErrCode();
    }

    ErrCode Notice(int32_t noticeType, const std::string& eventData) override
    {
        (void)noticeType;
        (void)eventData;
        return NextErrCode();
    }

    ErrCode RegisterWidgetCallback(int32_t version, const sptr<IWidgetCallback>& widgetCallback) override
    {
        (void)version;
        (void)widgetCallback;
        return NextErrCode();
    }

    ErrCode GetEnrolledState(
        int32_t apiVersion,
        int32_t authType,
        IpcEnrolledState& ipcEnrolledState,
        int32_t& funcResult) override
    {
        (void)apiVersion;
        (void)authType;
        ipcEnrolledState = {};
        funcResult = {};
        return NextErrCode();
    }

    ErrCode RegistUserAuthSuccessEventListener(const sptr<IEventListenerCallback>& listener) override
    {
        (void)listener;
        return NextErrCode();
    }

    ErrCode UnRegistUserAuthSuccessEventListener(const sptr<IEventListenerCallback>& listener) override
    {
        (void)listener;
        return NextErrCode();
    }

    ErrCode SetGlobalConfigParam(const IpcGlobalConfigParam& ipcGlobalConfigParam) override
    {
        (void)ipcGlobalConfigParam;
        return NextErrCode();
    }

    ErrCode SetUserConfigParam(const IpcGlobalConfigParam& ipcUserConfigParam) override
    {
        (void)ipcUserConfigParam;
        return NextErrCode();
    }

    ErrCode GetUserConfigParam(
        int32_t userId,
        int32_t authType,
        int32_t type,
        IpcGlobalConfigValue& ipcGlobalConfigValue,
        int32_t& funcResult) override
    {
        (void)userId;
        (void)authType;
        (void)type;
        ipcGlobalConfigValue = {};
        funcResult = {};
        return NextErrCode();
    }

    ErrCode PrepareRemoteAuth(const std::string& networkId, const sptr<IIamCallback>& userAuthCallback) override
    {
        (void)networkId;
        (void)userAuthCallback;
        return NextErrCode();
    }

    ErrCode VerifyAuthToken(
        const std::vector<uint8_t>& tokenIn,
        uint64_t allowableDuration,
        const sptr<IVerifyTokenCallback>& verifyTokenCallback) override
    {
        (void)tokenIn;
        (void)allowableDuration;
        (void)verifyTokenCallback;
        return NextErrCode();
    }

    ErrCode QueryReusableAuthResult(const IpcAuthParamInner& ipcAuthParamInner, std::vector<uint8_t>& token) override
    {
        (void)ipcAuthParamInner;
        FillOutputVector(token);
        return NextErrCode();
    }

    ErrCode GetAuthLockState(
        int32_t authType,
        const sptr<IGetExecutorPropertyCallback>& getExecutorPropertyCallback) override
    {
        (void)authType;
        (void)getExecutorPropertyCallback;
        return NextErrCode();
    }

    ErrCode RegisterRemoteAuthCallback(const sptr<IRemoteAuthCallback>& remoteAuthCallback) override
    {
        (void)remoteAuthCallback;
        return NextErrCode();
    }

    ErrCode UnregisterRemoteAuthCallback() override
    {
        return NextErrCode();
    }

    ErrCode GetUserRecognitionResult(IpcUserRecognitionResult& ipcUserRecognitionResult, int32_t& funcResult) override
    {
        ipcUserRecognitionResult = {};
        funcResult = {};
        return NextErrCode();
    }

    ErrCode RegisterUserRecognitionEventListener(const sptr<IUserRecognitionCallback>& listener) override
    {
        (void)listener;
        return NextErrCode();
    }

    ErrCode UnregisterUserRecognitionEventListener(const sptr<IUserRecognitionCallback>& listener) override
    {
        (void)listener;
        return NextErrCode();
    }

    ErrCode CheckUserRecognitionCapability(int32_t& checkResult) override
    {
        checkResult = {};
        return NextErrCode();
    }

    ErrCode RedeemScheduledAuthToken(
        const std::vector<uint8_t>& challenge,
        const std::vector<uint8_t>& scheduledAuthToken,
        const sptr<IVerifyTokenCallback>& verifyTokenCallback) override
    {
        (void)challenge;
        (void)scheduledAuthToken;
        (void)verifyTokenCallback;
        return NextErrCode();
    }

    ErrCode RegisterLaunchService(
        const std::vector<IpcLaunchServiceRegisterInfo>& serviceList,
        const sptr<ILaunchServiceListCallback>& launchServiceListCallback) override
    {
        (void)serviceList;
        (void)launchServiceListCallback;
        return NextErrCode();
    }

    ErrCode UnRegisterLaunchService(
        int32_t uid,
        bool hasKey,
        const IpcLaunchServiceKey& key,
        const sptr<ILaunchServiceCallback>& launchServiceCallback) override
    {
        (void)uid;
        (void)hasKey;
        (void)key;
        (void)launchServiceCallback;
        return NextErrCode();
    }

    ErrCode GetLaunchServiceInfo(
        int32_t uid,
        bool hasKey,
        const IpcLaunchServiceKey& key,
        const sptr<ILaunchServiceListCallback>& launchServiceListCallback) override
    {
        (void)uid;
        (void)hasKey;
        (void)key;
        (void)launchServiceListCallback;
        return NextErrCode();
    }

    ErrCode GetLaunchServiceList(
        bool hasUserId,
        int32_t userId,
        const sptr<ILaunchServiceListCallback>& launchServiceListCallback) override
    {
        (void)hasUserId;
        (void)userId;
        (void)launchServiceListCallback;
        return NextErrCode();
    }

    ErrCode SetLaunchServiceState(
        int32_t uid,
        const std::vector<uint8_t>& token,
        int32_t activeState,
        const sptr<ILaunchServiceCallback>& launchServiceCallback) override
    {
        (void)uid;
        (void)token;
        (void)activeState;
        (void)launchServiceCallback;
        return NextErrCode();
    }

    ErrCode SetDaemonAllowedlist(
        int32_t userId,
        const std::vector<std::string>& appIdentifiers,
        bool isAdd,
        int32_t& funcResult) override
    {
        (void)userId;
        (void)appIdentifiers;
        (void)isAdd;
        funcResult = {};
        return NextErrCode();
    }

    ErrCode SetDaemonForbiddenlist(
        int32_t userId,
        const std::vector<std::string>& appIdentifiers,
        bool isAdd,
        int32_t& funcResult) override
    {
        (void)userId;
        (void)appIdentifiers;
        (void)isAdd;
        funcResult = {};
        return NextErrCode();
    }

    ErrCode NotifyEnterpriseAccountAuthSuccess(
        int32_t userId,
        const std::string& callerName,
        int32_t callerType,
        int32_t& funcResult) override
    {
        (void)userId;
        (void)callerName;
        (void)callerType;
        funcResult = {};
        return NextErrCode();
    }

private:
    static constexpr size_t kOverLimit = 102401U;

    // Env bytes pick the output size: 1/2 keeps the over-limit vector (its
    static void FillOutputVector(std::vector<uint8_t>& v)
    {
        constexpr auto SMALL_OUTPUT_CHANCE_DEN = 2;
        constexpr auto SMALL_OUTPUT_MAX_ITEMS = 2;
        auto& env = Common::FuzzEnv::Current();
        if (env.HasBytes() && env.ConsumeChance(1, SMALL_OUTPUT_CHANCE_DEN)) {
            v.assign(static_cast<size_t>(env.ConsumeInRange<uint32_t>(0, SMALL_OUTPUT_MAX_ITEMS, 0)), 0U);
            return;
        }
        v.assign(kOverLimit, 0U);
    }

    bool flip_ = true;

    // With env bytes the result code comes from the fuzz stream (biased
    // toward success so the output-writing arms dominate); disarmed keeps the
    // alternating SUCCEEDED / failed sweep.
    ErrCode NextErrCode()
    {
        constexpr auto ERR_CODE_SUCCESS_PCT = 75;
        auto& env = Common::FuzzEnv::Current();
        if (env.HasBytes()) {
            return env.ConsumeResultCode(ERR_CODE_SUCCESS_PCT);
        }
        flip_ = !flip_;
        return flip_ ? 0 : -1;
    }
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // OHOS_USERIAM_USERAUTH_FAKE_USER_AUTH_STUB_H
