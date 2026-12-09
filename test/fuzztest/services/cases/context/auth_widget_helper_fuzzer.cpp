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

// Branch-targeted cases for services/context/src/auth_widget_helper.cpp

#include "auth_widget_helper.h"

#include <cstdint>
#include <string>
#include <vector>

#include "attributes.h"
#include "auth_common.h"
#include "context_factory.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "parcel.h"
#include "user_auth_client_defines.h"
#include "user_auth_common_defines.h"
#include "user_auth_engine_types.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_AUTH_WIDGET_HELPER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t FUZZ_INVALID_AUTH_TYPE = 88;
constexpr int32_t FUZZ_REMAIN_TIMES = 5;
constexpr int32_t FUZZ_LOCKOUT_DURATION = 60;
// Explicit per-auth-type expectations, kept out of any shared path
// (architecture rule): PIN-family keys differ from biometric keys.
void FuzzAuthWidgetHelperPropertyKeys(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    std::vector<uint32_t> pinKeys = AuthWidgetHelper::GetUint32PropertyKeys(AuthType::PIN);
    std::vector<uint32_t> privatePinKeys = AuthWidgetHelper::GetUint32PropertyKeys(AuthType::PRIVATE_PIN);
    std::vector<uint32_t> fingerKeys = AuthWidgetHelper::GetUint32PropertyKeys(AuthType::FINGERPRINT);
    std::vector<uint32_t> faceKeys = AuthWidgetHelper::GetUint32PropertyKeys(AuthType::FACE);
    std::vector<uint32_t> companionKeys = AuthWidgetHelper::GetUint32PropertyKeys(AuthType::COMPANION_DEVICE);
    std::vector<uint32_t> invalidKeys = AuthWidgetHelper::GetUint32PropertyKeys(
        static_cast<AuthType>(FUZZ_INVALID_AUTH_TYPE));
    bool pinHasSubType = pinKeys.size() == privatePinKeys.size() && pinKeys.size() > companionKeys.size();
    bool fingerHasSensor = fingerKeys.size() > companionKeys.size();
    bool faceHasCamera = faceKeys.size() > companionKeys.size();
    bool invalidIsBase = invalidKeys.size() == companionKeys.size();
    IAM_LOGI("keys pin:%{public}zu finger:%{public}zu face:%{public}zu hit:%{public}d%{public}d%{public}d%{public}d",
        pinKeys.size(), fingerKeys.size(), faceKeys.size(), pinHasSubType, fingerHasSensor, faceHasCamera,
        invalidIsBase);
    IAM_LOGI("end");
}

// ParseAttributes per type: missing keys fail, present keys parse, the
// next-fail-lockout gap only logs for PIN family, non-PIN types skip the
// PIN-specific reads entirely.
void FuzzAuthWidgetHelperParseAttributes(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    ContextFactory::AuthProfile profile;
    Attributes emptyValues;
    bool pinFail = AuthWidgetHelper::ParseAttributes(emptyValues, AuthType::PIN, profile);
    bool fingerFail = AuthWidgetHelper::ParseAttributes(emptyValues, AuthType::FINGERPRINT, profile);
    bool faceFail = AuthWidgetHelper::ParseAttributes(emptyValues, AuthType::FACE, profile);
    Attributes fullValues;
    fullValues.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, static_cast<int32_t>(PinSubType::PIN_SIX));
    fullValues.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, FUZZ_REMAIN_TIMES);
    fullValues.SetInt32Value(Attributes::ATTR_FREEZING_TIME, 0);
    fullValues.SetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION, FUZZ_LOCKOUT_DURATION);
    fullValues.SetStringValue(Attributes::ATTR_SENSOR_INFO, "sensorX");
    fullValues.SetUint32Value(Attributes::ATTR_CAMERA_STATUS, 1);
    bool pinOk = AuthWidgetHelper::ParseAttributes(fullValues, AuthType::PIN, profile);
    bool privatePinOk = AuthWidgetHelper::ParseAttributes(fullValues, AuthType::PRIVATE_PIN, profile);
    bool fingerOk = AuthWidgetHelper::ParseAttributes(fullValues, AuthType::FINGERPRINT, profile);
    bool faceOk = AuthWidgetHelper::ParseAttributes(fullValues, AuthType::FACE, profile);
    bool companionOk = AuthWidgetHelper::ParseAttributes(fullValues, AuthType::COMPANION_DEVICE, profile);
    Attributes gapValues;
    gapValues.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, static_cast<int32_t>(PinSubType::PIN_SIX));
    gapValues.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, FUZZ_REMAIN_TIMES);
    gapValues.SetInt32Value(Attributes::ATTR_FREEZING_TIME, 0);
    gapValues.SetStringValue(Attributes::ATTR_SENSOR_INFO, "sensorX");
    gapValues.SetUint32Value(Attributes::ATTR_CAMERA_STATUS, 1);
    bool pinGapMissing = AuthWidgetHelper::ParseAttributes(gapValues, AuthType::PIN, profile);
    Attributes noRemain;
    noRemain.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, static_cast<int32_t>(PinSubType::PIN_SIX));
    bool pinNoRemain = AuthWidgetHelper::ParseAttributes(noRemain, AuthType::PIN, profile);
    IAM_LOGI("parse fail:%{public}d%{public}d%{public}d ok:%{public}d%{public}d%{public}d%{public}d%{public}d"
        " gap:%{public}d noRemain:%{public}d", pinFail, fingerFail, faceFail, pinOk, privatePinOk, fingerOk,
        faceOk, companionOk, pinGapMissing, pinNoRemain);
    IAM_LOGI("end");
}

// Credential lookups: the empty-list path reads the mock engine (disarmed ->
void FuzzAuthWidgetHelperCredentialList(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    std::vector<std::shared_ptr<CredentialInfoInterface>> credInfos;
    bool listed = AuthWidgetHelper::GetAuthCredentialList(MAIN_USER_ID, AuthType::PIN, {}, credInfos);
    std::vector<std::shared_ptr<CredentialInfoInterface>> byIdInfos;
    bool byId = AuthWidgetHelper::GetAuthCredentialList(MAIN_USER_ID, AuthType::PIN, {0x51}, byIdInfos);
    ContextFactory::AuthProfile profile;
    int32_t noEnroll = AuthWidgetHelper::GetUserAuthProfile(MAIN_USER_ID, AuthType::PIN, profile, {});
    int32_t byIdProfile = AuthWidgetHelper::GetUserAuthProfile(MAIN_USER_ID, AuthType::PIN, profile, {0x51});
    int32_t enterprise = AuthWidgetHelper::GetUserAuthProfile(MAIN_USER_ID, AuthType::ENTERPRISE_ACCOUNT,
        profile, {0x52});
    IAM_LOGI("list %{public}d/%{public}d profiles %{public}d/%{public}d/%{public}d", listed, byId, noEnroll,
        byIdProfile, enterprise);
    IAM_LOGI("end");
}

// Reuse validation ladder: every invalid shape returns INVALID_PARAMETERS,
// a valid shape reaches the mock engine (disarmed -> SUCCESS with empty
// token, which then fails the result setter).
void FuzzAuthWidgetHelperQueryReuse(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    AuthParamInner authParam = {};
    authParam.userId = MAIN_USER_ID;
    authParam.authTrustLevel = ATL1;
    authParam.authTypes = {PIN};
    authParam.reuseUnlockResult.isReuse = false;
    EngReuseUnlockInfo reuseInfo;
    int32_t notReusing = AuthWidgetHelper::QueryReusableAuthResult(MAIN_USER_ID, authParam, reuseInfo);
    authParam.reuseUnlockResult.isReuse = true;
    authParam.reuseUnlockResult.reuseMode = AUTH_TYPE_IRRELEVANT;
    authParam.reuseUnlockResult.reuseDuration = 0;
    int32_t zeroDuration = AuthWidgetHelper::QueryReusableAuthResult(MAIN_USER_ID, authParam, reuseInfo);
    authParam.reuseUnlockResult.reuseDuration = MAX_ALLOWABLE_REUSE_DURATION + 1U;
    int32_t overDuration = AuthWidgetHelper::QueryReusableAuthResult(MAIN_USER_ID, authParam, reuseInfo);
    authParam.reuseUnlockResult.reuseDuration = MAX_ALLOWABLE_REUSE_DURATION;
    constexpr int32_t invalidReuseMode = 9;
    authParam.reuseUnlockResult.reuseMode = static_cast<ReuseMode>(invalidReuseMode);
    int32_t badMode = AuthWidgetHelper::QueryReusableAuthResult(MAIN_USER_ID, authParam, reuseInfo);
    authParam.reuseUnlockResult.reuseMode = CALLER_IRRELEVANT_AUTH_TYPE_RELEVANT;
    int32_t valid = AuthWidgetHelper::QueryReusableAuthResult(MAIN_USER_ID, authParam, reuseInfo);
    IAM_LOGI("reuse %d/%d/%d/%d/%d", notReusing, zeroDuration, overDuration, badMode, valid);
    IAM_LOGI("end");
}

// SetReuseUnlockResult with a non-empty token walks every setter; the api
// version border picks the masked vs full digest, and an empty token trips
// the first guard the way the mock engine's silent answers do.
void FuzzAuthWidgetHelperSetReuse(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    EngReuseUnlockInfo reuseInfo;
    reuseInfo.authType = PIN;
    reuseInfo.token = {1, 2, 3, 4};
    reuseInfo.enrolledState.credentialDigest = 0xA17A5;
    constexpr int32_t enrolledCredCount = 2;
    reuseInfo.enrolledState.credentialCount = enrolledCredCount;
    Attributes newApiInfo;
    int32_t newApi = AuthWidgetHelper::SetReuseUnlockResult(INNER_API_VERSION_10000, reuseInfo, newApiInfo);
    Attributes oldApiInfo;
    int32_t oldApi = AuthWidgetHelper::SetReuseUnlockResult(INNER_API_VERSION_10000 - 1, reuseInfo, oldApiInfo);
    EngReuseUnlockInfo emptyInfo;
    Attributes emptyInfo_attr;
    int32_t emptyToken = AuthWidgetHelper::SetReuseUnlockResult(INNER_API_VERSION_10000, emptyInfo, emptyInfo_attr);
    ContextFactory::AuthWidgetContextPara para;
    para.userId = MAIN_USER_ID;
    para.sdkVersion = INNER_API_VERSION_10000;
    para.atl = ATL1;
    para.authTypeList = {PIN};
    ReuseUnlockResult validReuse;
    validReuse.isReuse = true;
    validReuse.reuseMode = AUTH_TYPE_IRRELEVANT;
    validReuse.reuseDuration = MAX_ALLOWABLE_REUSE_DURATION;
    Attributes chainedInfo;
    int32_t chained = AuthWidgetHelper::CheckReuseUnlockResult(para, validReuse, chainedInfo);
    ReuseUnlockResult invalidReuse;
    invalidReuse.isReuse = true;
    invalidReuse.reuseMode = static_cast<ReuseMode>(0);
    invalidReuse.reuseDuration = 1U;
    int32_t rejected = AuthWidgetHelper::CheckReuseUnlockResult(para, invalidReuse, chainedInfo);
    IAM_LOGI("setReuse %d/%d/%d chained:%d rejected:%d", newApi, oldApi, emptyToken, chained, rejected);
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzAuthWidgetHelperPropertyKeys);
IAM_FUZZ_REGISTER(FuzzAuthWidgetHelperParseAttributes);
IAM_FUZZ_REGISTER(FuzzAuthWidgetHelperCredentialList);
IAM_FUZZ_REGISTER(FuzzAuthWidgetHelperQueryReuse);
IAM_FUZZ_REGISTER(FuzzAuthWidgetHelperSetReuse);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
