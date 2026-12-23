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

#include "user_auth_service.h"

#include <cinttypes>

#include "auth_common.h"
#include "auth_widget_helper.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "ipc_common.h"
#include "user_auth_engine.h"
#include "user_auth_engine_types.h"
#include "user_auth_helper.h"
#include "user_auth_service_inner.h"
#include "xcollie_helper.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_USER_AUTH_SERVICE

namespace OHOS {
namespace UserIam {
namespace UserAuth {

int32_t UserAuthService::VerifyAuthToken(const std::vector<uint8_t> &tokenIn, uint64_t allowableDuration,
    const sptr<IVerifyTokenCallback> &verifyTokenCallback)
{
    IAM_LOGI("start, duration:%{public}" PRIu64 ", tokenIn size:%{public}zu.", allowableDuration, tokenIn.size());
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    IF_FALSE_LOGE_AND_RETURN_VAL(verifyTokenCallback != nullptr, INVALID_PARAMETERS);

    Attributes extraInfo;
    int32_t result = UserAuthServiceInner::VerifyAuthToken(*this, tokenIn, allowableDuration, extraInfo);
    if (result != SUCCESS) {
        IAM_LOGE("VerifyAuthToken fail result:%{public}d", result);
    }
    verifyTokenCallback->OnVerifyTokenResult(result, extraInfo.Serialize());
    return SUCCESS;
}

int32_t UserAuthService::RedeemScheduledAuthToken(const std::vector<uint8_t> &challenge,
    const std::vector<uint8_t> &scheduledAuthToken,
    const sptr<IVerifyTokenCallback> &verifyTokenCallback)
{
    IAM_LOGI("start, challenge size:%{public}zu, scheduledAuthToken size:%{public}zu", challenge.size(),
        scheduledAuthToken.size());
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    IF_FALSE_LOGE_AND_RETURN_VAL(verifyTokenCallback != nullptr, INVALID_PARAMETERS);

    Attributes extraInfo;
    int32_t result = UserAuthServiceInner::RedeemScheduledAuthToken(*this, challenge, scheduledAuthToken, extraInfo);
    if (result != SUCCESS) {
        IAM_LOGE("RedeemScheduledAuthToken fail result:%{public}d", result);
    }
    verifyTokenCallback->OnVerifyTokenResult(result, extraInfo.Serialize());
    return SUCCESS;
}

int32_t UserAuthService::QueryReusableAuthResult(const IpcAuthParamInner &ipcAuthParamInner,
    std::vector<uint8_t> &token)
{
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }

    if (!IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER)) {
        IAM_LOGE("caller is not systemApp.");
        return CHECK_SYSTEM_APP_FAILED;
    }
    if (!ipcAuthParamInner.tokenRedemptionSchedules.empty()) {
        IAM_LOGE("tokenRedemptionSchedules is not supported by queryReusableAuthResult");
        return INVALID_PARAMETERS;
    }

    AuthParamInner authParam = {};
    InitAuthParam(ipcAuthParamInner, authParam);
    if (!UserAuthHelper::CheckAuthTrustLevel(static_cast<uint32_t>(authParam.authTrustLevel))) {
        IAM_LOGE("invalid authTrustLevel: %{public}u", static_cast<uint32_t>(authParam.authTrustLevel));
        return TRUST_LEVEL_NOT_SUPPORT;
    }
    for (const auto &type : authParam.authTypes) {
        if (!UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(type))) {
            IAM_LOGE("invalid authType: %{public}d", static_cast<int32_t>(type));
            return TYPE_NOT_SUPPORT;
        }
    }
    if (!authParam.isUserIdSpecified) {
        if (IpcCommon::GetCallingUserId(*this, authParam.userId) != SUCCESS) {
            IAM_LOGE("failed to get callingUserId");
            return GENERAL_ERROR;
        }
    }

    EngReuseUnlockInfo reuseResultInfo = {};
    int32_t result = AuthWidgetHelper::QueryReusableAuthResult(authParam.userId, authParam, reuseResultInfo);
    if (result != SUCCESS) {
        IAM_LOGE("CheckReuseUnlockResult failed result:%{public}d userId:%{public}d", result,
            ipcAuthParamInner.userId);
        return result;
    }

    token = reuseResultInfo.token;
    return SUCCESS;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
