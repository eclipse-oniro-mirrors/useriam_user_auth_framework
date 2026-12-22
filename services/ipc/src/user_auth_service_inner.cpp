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

#include "user_auth_service_inner.h"

#include <utility>

#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "ipc_common.h"
#include "user_auth_engine.h"
#include "user_auth_engine_types.h"
#include "user_auth_helper.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_USER_AUTH_SERVICE_INNER

namespace OHOS {
namespace UserIam {
namespace UserAuth {

bool UserAuthServiceInner::GetAuthTokenAttr(const EngUserAuthTokenPlain &tokenPlain,
    const EngUserAuthTokenExtraInfo &extraInfo, Attributes &attributes)
{
    bool setTokenVersionRet = attributes.SetUint32Value(Attributes::ATTR_TOKEN_VERSION, tokenPlain.version);
    IF_FALSE_LOGE_AND_RETURN_VAL(setTokenVersionRet == true, false);
    bool setUserIdRet = attributes.SetInt32Value(Attributes::ATTR_USER_ID, tokenPlain.userId);
    IF_FALSE_LOGE_AND_RETURN_VAL(setUserIdRet == true, false);
    bool setChallengeRet = attributes.SetUint8ArrayValue(Attributes::ATTR_CHALLENGE, tokenPlain.challenge);
    IF_FALSE_LOGE_AND_RETURN_VAL(setChallengeRet == true, false);
    bool setTimeStampRet = attributes.SetUint64Value(Attributes::ATTR_TOKEN_TIME_INTERVAL, tokenPlain.timeInterval);
    IF_FALSE_LOGE_AND_RETURN_VAL(setTimeStampRet == true, false);
    bool setTrustLevelRet = attributes.SetUint32Value(Attributes::ATTR_AUTH_TRUST_LEVEL, tokenPlain.authTrustLevel);
    IF_FALSE_LOGE_AND_RETURN_VAL(setTrustLevelRet == true, false);
    bool setAuthTypeRet = attributes.SetInt32Value(Attributes::ATTR_AUTH_TYPE, tokenPlain.authType);
    IF_FALSE_LOGE_AND_RETURN_VAL(setAuthTypeRet == true, false);
    bool setTokenTypeRet = attributes.SetInt32Value(Attributes::ATTR_TOKEN_TYPE, tokenPlain.tokenType);
    IF_FALSE_LOGE_AND_RETURN_VAL(setTokenTypeRet == true, false);
    bool setSecureUidRet = attributes.SetUint64Value(Attributes::ATTR_SEC_USER_ID, tokenPlain.secureUid);
    IF_FALSE_LOGE_AND_RETURN_VAL(setSecureUidRet == true, false);
    bool setEnrolledIdRet = attributes.SetUint64Value(Attributes::ATTR_CREDENTIAL_DIGEST, tokenPlain.enrolledId);
    IF_FALSE_LOGE_AND_RETURN_VAL(setEnrolledIdRet == true, false);
    bool setCredentialIdRet = attributes.SetUint64Value(Attributes::ATTR_CREDENTIAL_ID, tokenPlain.credentialId);
    IF_FALSE_LOGE_AND_RETURN_VAL(setCredentialIdRet == true, false);
    if (extraInfo.rootSecret.size() != 0) {
        bool setRootSecret = attributes.SetUint8ArrayValue(Attributes::ATTR_ROOT_SECRET, extraInfo.rootSecret);
        IF_FALSE_LOGE_AND_RETURN_VAL(setRootSecret == true, false);
    }
    if (tokenPlain.tokenType == TOKEN_TYPE_SCHEDULED_AUTH) {
        IF_FALSE_LOGE_AND_RETURN_VAL(!tokenPlain.tokenRedemptionSchedules.empty() &&
            tokenPlain.tokenRedemptionSchedules.size() <= MAX_REDEMPTION_SCHEDULE_COUNT, false);
        return UserAuthHelper::SetRedemptionSchedulesAttr(tokenPlain.tokenRedemptionSchedules, attributes);
    }
    return true;
}

int32_t UserAuthServiceInner::VerifyAuthToken(IPCObjectStub &stub, const std::vector<uint8_t> &tokenIn,
    uint64_t allowableDuration, Attributes &extraInfo)
{
    if (!IpcCommon::CheckPermission(stub, IS_SYSTEM_CALLER)) {
        IAM_LOGE("caller is not systemApp.");
        return CHECK_SYSTEM_APP_FAILED;
    }
    if (!IpcCommon::CheckPermission(stub, USE_USER_ACCESS_MANAGER)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }
    if (!UserAuthHelper::CheckAuthTokenParam(tokenIn)) {
        return INVALID_PARAMETERS;
    }

    EngUserAuthTokenPlain tokenPlain = {};
    EngUserAuthTokenExtraInfo extraInfoOut = {};
    int32_t result = GetUserAuthEngine().VerifyAuthToken(INVALID_USER_ID, tokenIn, allowableDuration, tokenPlain,
        extraInfoOut);
    if (result != SUCCESS) {
        IAM_LOGE("VerifyAuthToken failed result:%{public}d", result);
        return result;
    }
    if (!GetAuthTokenAttr(tokenPlain, extraInfoOut, extraInfo)) {
        IAM_LOGE("GetAuthTokenAttr failed");
        return GENERAL_ERROR;
    }
    return SUCCESS;
}

int32_t UserAuthServiceInner::RedeemScheduledAuthToken(IPCObjectStub &stub, const std::vector<uint8_t> &challenge,
    const std::vector<uint8_t> &scheduledAuthToken, Attributes &extraInfo)
{
    if (!IpcCommon::CheckPermission(stub, IS_SYSTEM_CALLER)) {
        IAM_LOGE("caller is not systemApp.");
        return CHECK_SYSTEM_APP_FAILED;
    }
    if (!IpcCommon::CheckPermission(stub, USE_USER_ACCESS_MANAGER)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }
    if (!UserAuthHelper::CheckAuthTokenParam(scheduledAuthToken) || challenge.empty() ||
        !UserAuthHelper::CheckChallengeParam(challenge)) {
        return INVALID_PARAMETERS;
    }
    std::string callerName;
    int32_t callerType = 0;
    if (!IpcCommon::GetCallerName(stub, callerName, callerType)) {
        IAM_LOGE("RedeemScheduledAuthToken get caller name fail");
        return GENERAL_ERROR;
    }
    EngRedeemTokenInput input = {
        .challenge = challenge,
        .scheduledAuthToken = scheduledAuthToken,
        .callerName = std::move(callerName),
        .callerType = callerType,
    };
    IAM_LOGI("RedeemScheduledAuthToken caller:%{public}s, callerType:%{public}d, challengeLen:%{public}zu,"
        " scheduledAuthTokenLen:%{public}zu", input.callerName.c_str(), input.callerType, challenge.size(),
        scheduledAuthToken.size());
    std::vector<uint8_t> authTokenOut = {};
    int32_t result = GetUserAuthEngine().RedeemScheduledAuthToken(input, authTokenOut);
    if (result != SUCCESS) {
        IAM_LOGE("RedeemScheduledAuthToken failed result:%{public}d", result);
        return result;
    }
    if (!extraInfo.SetUint8ArrayValue(Attributes::ATTR_SIGNATURE, authTokenOut)) {
        IAM_LOGE("set ATTR_SIGNATURE fail");
        return GENERAL_ERROR;
    }
    return SUCCESS;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
