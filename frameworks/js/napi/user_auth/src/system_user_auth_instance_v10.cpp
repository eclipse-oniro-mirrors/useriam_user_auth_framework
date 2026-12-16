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

#include "system_user_auth_instance_v10.h"

#include "iam_logger.h"
#include "iam_ptr.h"
#include "user_auth_api_event_reporter.h"
#include "user_auth_helper.h"
#include "user_auth_napi_helper.h"
#include "user_auth_napi_client_impl.h"
#include "user_auth_param_utils.h"

#define LOG_TAG "USER_AUTH_NAPI"
#define LOG_FILE_ID LOG_FILE_SYSTEM_USER_AUTH_INSTANCE_V10_NAPI

namespace OHOS {
namespace UserIam {
namespace UserAuth {

SystemUserAuthInstanceNapi::SystemUserAuthInstanceNapi(napi_env env)
    : callback_(Common::MakeShared<UserAuthCallbackV10>(env, true))
{
    if (callback_ == nullptr) {
        IAM_LOGE("get null callback");
    }
    authParam_.authTrustLevel = AuthTrustLevel::ATL1;
    authParam_.userId = INVALID_USER_ID;
    authParam_.isUserIdSpecified = false;
    authParam_.skipLockedBiometricAuth = false;
    authParam_.reuseUnlockResult.isReuse = false;
}

UserAuthResultCode SystemUserAuthInstanceNapi::Init(napi_env env, napi_callback_info info)
{
    if (callback_ == nullptr) {
        IAM_LOGE("callback is null");
        return UserAuthResultCode::GENERAL_ERROR;
    }
    napi_value argv[ARGS_ONE];
    size_t argc = ARGS_ONE;
    napi_status ret = napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (ret != napi_ok) {
        IAM_LOGE("napi_get_cb_info fail:%{public}d", ret);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    if (argc != ARGS_ONE) {
        IAM_LOGE("invalid param, argc:%{public}zu", argc);
        std::string msgStr = "Parameter error. The number of parameters should be 1";
        return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::OHOS_INVALID_PARAM, msgStr);
    }

    UserAuthParamUtils paramUtils(AuthApiContract::SYSTEM_USER_AUTH);
    UserAuthResultCode errCode = paramUtils.InitAuthParam(env, argv[PARAM0], authParam_);
    if (errCode != UserAuthResultCode::SUCCESS) {
        IAM_LOGE("AuthParamInner type error, errorCode: %{public}d", errCode);
        return errCode;
    }
    if (authParam_.authTypes.size() != 1) {
        IAM_LOGE("authType must contain exactly one authentication type, typeCount:%{public}zu",
            authParam_.authTypes.size());
        std::string msgStr = "Parameter error. \"authType\" must contain exactly one authentication type.";
        return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::PARAM_VERIFIED_FAILED, msgStr);
    }
    if (authParam_.remoteAuthParam.has_value() && !authParam_.tokenRedemptionSchedules.empty()) {
        IAM_LOGE("remoteAuthOptions cannot be specified together with tokenRedemptionSchedules");
        std::string msgStr = "Parameter error. \"remoteAuthOptions\" and \"tokenRedemptionSchedules\""
            " cannot be specified together.";
        return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::PARAM_VERIFIED_FAILED, msgStr);
    }
    if (authParam_.authIntent == AuthIntent::SUDO_PIN_AUTH && !authParam_.tokenRedemptionSchedules.empty()) {
        IAM_LOGE("tokenRedemptionSchedules cannot be specified together with SUDO_PIN_AUTH authIntent");
        std::string msgStr = "Parameter error. \"tokenRedemptionSchedules\" cannot be specified together with"
            " the SUDO_PIN_AUTH \"authIntent\".";
        return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::PARAM_VERIFIED_FAILED, msgStr);
    }
    if (!authParam_.tokenRedemptionSchedules.empty() &&
        !UserAuthHelper::CheckRedemptionScheduleAuthType(authParam_.authTypes[0])) {
        std::string msgStr = "Parameter error. \"tokenRedemptionSchedules\" is only supported when \"authType\" is"
            " PIN, FACE, FINGERPRINT or COMPANION_DEVICE.";
        return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::TYPE_NOT_SUPPORT, msgStr);
    }

    IAM_LOGI("Init SUCCESS");
    return UserAuthResultCode::SUCCESS;
}

UserAuthResultCode SystemUserAuthInstanceNapi::SetResultCallback(napi_env env, napi_value value)
{
    IAM_LOGI("start");
    if (callback_ == nullptr) {
        IAM_LOGE("callback is null");
        return UserAuthResultCode::GENERAL_ERROR;
    }
    std::lock_guard<std::mutex> guard(mutex_);
    auto callbackRef = Common::MakeShared<JsRefHolder>(env, value);
    if (callbackRef == nullptr || !callbackRef->IsValid()) {
        IAM_LOGE("getSystemUserAuthInstance onResult GetCallback fail");
        return UserAuthResultCode::OHOS_INVALID_PARAM;
    }
    if (callback_->HasResultCallback()) {
        IAM_LOGE("result callback has been registered");
        return UserAuthResultCode::GENERAL_ERROR;
    }
    callback_->SetResultCallback(callbackRef);
    IAM_LOGI("SetResultCallback success");
    return UserAuthResultCode::SUCCESS;
}

UserAuthResultCode SystemUserAuthInstanceNapi::SetAcquireInfoCallback(napi_env env, napi_value value)
{
    IAM_LOGI("start");
    if (callback_ == nullptr) {
        IAM_LOGE("callback is null");
        return UserAuthResultCode::GENERAL_ERROR;
    }
    std::lock_guard<std::mutex> guard(mutex_);
    auto callbackRef = Common::MakeShared<JsRefHolder>(env, value);
    if (callbackRef == nullptr || !callbackRef->IsValid()) {
        IAM_LOGE("getSystemUserAuthInstance onAcquireInfo GetCallback fail");
        return UserAuthResultCode::OHOS_INVALID_PARAM;
    }
    if (callback_->HasAcquireCallback()) {
        IAM_LOGE("acquire callback has been registered");
        return UserAuthResultCode::GENERAL_ERROR;
    }
    callback_->SetAcquireCallback(callbackRef);
    IAM_LOGI("SetAcquireCallback success");
    return UserAuthResultCode::SUCCESS;
}

UserAuthResultCode SystemUserAuthInstanceNapi::OnResult(napi_env env, napi_callback_info info)
{
    if (callback_ == nullptr) {
        IAM_LOGE("callback is null");
        return UserAuthResultCode::GENERAL_ERROR;
    }
    napi_value argv[ARGS_ONE];
    size_t argc = ARGS_ONE;
    napi_status ret = napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (ret != napi_ok) {
        IAM_LOGE("napi_get_cb_info fail:%{public}d", ret);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    if (argc != ARGS_ONE) {
        IAM_LOGE("invalid param, argc:%{public}zu", argc);
        std::string msgStr = "Parameter error. The number of parameters should be 1";
        return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::OHOS_INVALID_PARAM, msgStr);
    }
    return SetResultCallback(env, argv[PARAM0]);
}

UserAuthResultCode SystemUserAuthInstanceNapi::OffResult(napi_env env, napi_callback_info info)
{
    if (callback_ == nullptr) {
        IAM_LOGE("callback is null");
        return UserAuthResultCode::GENERAL_ERROR;
    }
    napi_value argv[ARGS_ONE];
    size_t argc = ARGS_ONE;
    napi_status ret = napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (ret != napi_ok) {
        IAM_LOGE("napi_get_cb_info fail:%{public}d", ret);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    if (argc != ARGS_ONE && argc != ARGS_ZERO) {
        IAM_LOGE("invalid param, argc:%{public}zu", argc);
        std::string msgStr = "Parameter error. The number of parameters should be 0 or 1";
        return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::OHOS_INVALID_PARAM, msgStr);
    }
    bool isUndefined = false;
    if (argc == ARGS_ONE) {
        isUndefined = UserAuthNapiHelper::CheckNapiType(env, argv[PARAM0], napi_undefined) == napi_ok;
        if (!isUndefined && UserAuthNapiHelper::CheckNapiType(env, argv[PARAM0], napi_function) != napi_ok) {
            IAM_LOGE("offResult param is not a function");
            std::string msgStr = "Parameter error. The type of \"callback\" must be a function.";
            return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::OHOS_INVALID_PARAM, msgStr);
        }
    }
    std::lock_guard<std::mutex> guard(mutex_);
    if (argc == ARGS_ZERO || isUndefined) {
        // no callback passed (or explicitly undefined): clear whatever is registered
        callback_->ClearResultCallback();
    } else {
        bool isEqual = false;
        if (callback_->CompareResultCallback(env, argv[PARAM0], isEqual) && isEqual) {
            callback_->ClearResultCallback();
        } else {
            IAM_LOGI("offResult callback mismatch or none registered, keep current callback");
        }
    }
    IAM_LOGI("offResult success");
    return UserAuthResultCode::SUCCESS;
}

UserAuthResultCode SystemUserAuthInstanceNapi::OnAcquireInfo(napi_env env, napi_callback_info info)
{
    if (callback_ == nullptr) {
        IAM_LOGE("callback is null");
        return UserAuthResultCode::GENERAL_ERROR;
    }
    napi_value argv[ARGS_ONE];
    size_t argc = ARGS_ONE;
    napi_status ret = napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (ret != napi_ok) {
        IAM_LOGE("napi_get_cb_info fail:%{public}d", ret);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    if (argc != ARGS_ONE) {
        IAM_LOGE("invalid param, argc:%{public}zu", argc);
        std::string msgStr = "Parameter error. The number of parameters should be 1";
        return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::OHOS_INVALID_PARAM, msgStr);
    }
    return SetAcquireInfoCallback(env, argv[PARAM0]);
}

UserAuthResultCode SystemUserAuthInstanceNapi::OffAcquireInfo(napi_env env, napi_callback_info info)
{
    if (callback_ == nullptr) {
        IAM_LOGE("callback is null");
        return UserAuthResultCode::GENERAL_ERROR;
    }
    napi_value argv[ARGS_ONE];
    size_t argc = ARGS_ONE;
    napi_status ret = napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (ret != napi_ok) {
        IAM_LOGE("napi_get_cb_info fail:%{public}d", ret);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    if (argc != ARGS_ONE && argc != ARGS_ZERO) {
        IAM_LOGE("invalid param, argc:%{public}zu", argc);
        std::string msgStr = "Parameter error. The number of parameters should be 0 or 1";
        return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::OHOS_INVALID_PARAM, msgStr);
    }
    bool isUndefined = false;
    if (argc == ARGS_ONE) {
        isUndefined = UserAuthNapiHelper::CheckNapiType(env, argv[PARAM0], napi_undefined) == napi_ok;
        if (!isUndefined && UserAuthNapiHelper::CheckNapiType(env, argv[PARAM0], napi_function) != napi_ok) {
            IAM_LOGE("offAcquireInfo param is not a function");
            std::string msgStr = "Parameter error. The type of \"callback\" must be a function.";
            return UserAuthNapiHelper::ThrowErrorMsg(env, UserAuthResultCode::OHOS_INVALID_PARAM, msgStr);
        }
    }
    std::lock_guard<std::mutex> guard(mutex_);
    if (argc == ARGS_ZERO || isUndefined) {
        // no callback passed (or explicitly undefined): clear whatever is registered
        callback_->ClearAcquireCallback();
    } else {
        bool isEqual = false;
        if (callback_->CompareAcquireCallback(env, argv[PARAM0], isEqual) && isEqual) {
            callback_->ClearAcquireCallback();
        } else {
            IAM_LOGI("offAcquireInfo callback mismatch or none registered, keep current callback");
        }
    }
    IAM_LOGI("offAcquireInfo success");
    return UserAuthResultCode::SUCCESS;
}

UserAuthResultCode SystemUserAuthInstanceNapi::Start(napi_env env, napi_callback_info info)
{
    UserAuthApiEventReporter reporter("SystemUserAuthInstance::start");
    if (callback_ == nullptr) {
        IAM_LOGE("callback is null");
        reporter.ReportFailed(UserAuthResultCode::GENERAL_ERROR);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    napi_value argv[ARGS_ONE];
    size_t argc = ARGS_ONE;
    napi_status ret = napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (ret != napi_ok) {
        IAM_LOGE("napi_get_cb_info fail:%{public}d", ret);
        reporter.ReportFailed(UserAuthResultCode::GENERAL_ERROR);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    if (argc != ARGS_ZERO) {
        IAM_LOGE("invalid param, argc:%{public}zu", argc);
        std::string msgStr = "Parameter error. The number of parameters should be 0";
        UserAuthResultCode code = UserAuthNapiHelper::ThrowErrorMsg(
            env, UserAuthResultCode::OHOS_INVALID_PARAM, msgStr);
        reporter.ReportFailed(code);
        return code;
    }
    std::lock_guard<std::mutex> guard(mutex_);
    if (isStarted_ || isFinished_) {
        IAM_LOGE("instance already started or finished");
        reporter.ReportFailed(UserAuthResultCode::GENERAL_ERROR);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    contextId_ = UserAuthNapiClientImpl::Instance().BeginAuthentication(API_VERSION_10, authParam_, callback_);
    if (contextId_ != BAD_CONTEXT_ID && !callback_->IsResultReceived()) {
        isStarted_ = true;
    }
    isFinished_ = true;
    if (contextId_ == BAD_CONTEXT_ID) {
        IAM_LOGE("BeginAuthentication fail");
        reporter.ReportFailed(UserAuthResultCode::GENERAL_ERROR);
        return UserAuthResultCode::SUCCESS;
    }
    reporter.ReportSuccess();
    return UserAuthResultCode::SUCCESS;
}

UserAuthResultCode SystemUserAuthInstanceNapi::Cancel(napi_env env, napi_callback_info info)
{
    UserAuthApiEventReporter reporter("SystemUserAuthInstance::cancel");
    if (callback_ == nullptr) {
        IAM_LOGE("callback is null");
        reporter.ReportFailed(UserAuthResultCode::GENERAL_ERROR);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    napi_value argv[ARGS_ONE];
    size_t argc = ARGS_ONE;
    napi_status ret = napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
    if (ret != napi_ok) {
        IAM_LOGE("napi_get_cb_info fail:%{public}d", ret);
        reporter.ReportFailed(UserAuthResultCode::GENERAL_ERROR);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    if (argc != ARGS_ZERO) {
        IAM_LOGE("invalid param, argc:%{public}zu", argc);
        std::string msgStr = "Parameter error. The number of parameters should be 0";
        UserAuthResultCode code = UserAuthNapiHelper::ThrowErrorMsg(
            env, UserAuthResultCode::OHOS_INVALID_PARAM, msgStr);
        reporter.ReportFailed(code);
        return code;
    }
    std::lock_guard<std::mutex> guard(mutex_);
    if (!isStarted_ || callback_->IsResultReceived()) {
        IAM_LOGE("auth not started or already finished");
        reporter.ReportFailed(UserAuthResultCode::GENERAL_ERROR);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    int32_t result = UserAuthNapiClientImpl::Instance().CancelAuthentication(contextId_, ResultCode::CANCELED);
    if (result != ResultCode::SUCCESS) {
        IAM_LOGE("CancelAuthentication fail:%{public}d", result);
        UserAuthResultCode resultCode = UserAuthResultCode(UserAuthHelper::GetResultCodeV10(result));
        reporter.ReportFailed(resultCode);
        return resultCode;
    }
    isStarted_ = false;
    reporter.ReportSuccess();
    return UserAuthResultCode::SUCCESS;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
