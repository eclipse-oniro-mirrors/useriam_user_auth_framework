/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "user_auth_helper.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cinttypes>
#include <ctime>
#include <optional>
#include <sstream>
#include <utility>

#include "iam_logger.h"
#include "iam_safe_arithmetic.h"
#include "accesstoken_kit.h"
#include "ipc_skeleton.h"
#include "tokenid_kit.h"

#define LOG_TAG "USER_AUTH_COMMON"
#define LOG_FILE_ID LOG_FILE_USER_AUTH_HELPER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
std::optional<int64_t> GetLocalWallClockTimeMs()
{
    constexpr int64_t msPerSecond = 1000;
    const auto now = std::chrono::system_clock::now();
    const int64_t epochMs = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
    time_t seconds = static_cast<time_t>(epochMs / msPerSecond);
    struct tm localTm = {};
    localtime_r(&seconds, &localTm);
    const auto offsetMs = Common::SafeMul<int64_t>(static_cast<int64_t>(localTm.tm_gmtoff), msPerSecond);
    if (!offsetMs.has_value()) {
        IAM_LOGE("safe mul gmtoff fail");
        return std::nullopt;
    }
    return Common::SafeAdd(epochMs, offsetMs.value());
}

std::string LogScheduleErrorDesc(std::string desc)
{
    IAM_LOGE("%{public}s", desc.c_str());
    return desc;
}

int32_t CheckRedemptionRecurrence(const RedemptionSchedule &schedule, int64_t nowLocalWallMs,
    std::string &errorDesc)
{
    const RedemptionRecurrence &recurrence = schedule.recurrence.value();
    constexpr int64_t minIntervalMs = 60LL * 60 * 1000;
    if (recurrence.interval < minIntervalMs) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"recurrence.interval\" must not be less than 3600000.");
        return INVALID_PARAMETERS;
    }
    /* Exact integer cap floor(15 * R / 100): divide before multiplying, which cannot
     * overflow (e.g. R = 3600001 -> 540000). */
    constexpr int64_t windowCapPercent = 15;
    constexpr int64_t percentBase = 100;
    const int64_t windowUpperBoundMs = (recurrence.interval / percentBase) * windowCapPercent +
        ((recurrence.interval % percentBase) * windowCapPercent) / percentBase;
    if (schedule.windowDuration > windowUpperBoundMs) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"windowDuration\" must not be greater than"
            " 15% of \"recurrence.interval\".");
        return INVALID_PARAMETERS;
    }
    if (!recurrence.hasEndTime) {
        return SUCCESS;
    }
    if (recurrence.endTime < 0) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"recurrence.endTime\" must not be less than 0.");
        return INVALID_PARAMETERS;
    }
    const std::string startDesc = schedule.hasStartTime ? "\"startTime\"" : "the current time";
    /* Omitted startTime anchors to the local wall clock now, matching the value
     * the engine freezes at issuance. */
    const int64_t startTime = schedule.hasStartTime ? schedule.startTime : nowLocalWallMs;
    std::optional<int64_t> span = Common::SafeSub(recurrence.endTime, startTime);
    if (!span.has_value()) {
        errorDesc = LogScheduleErrorDesc("Parameter error. The difference between \"recurrence.endTime\" and " +
            startDesc + " is out of range.");
        return INVALID_PARAMETERS;
    }
    if (recurrence.interval > span.value()) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"recurrence.interval\" must not exceed the difference"
            " between \"recurrence.endTime\" and " + startDesc + ".");
        return INVALID_PARAMETERS;
    }
    return SUCCESS;
}

int32_t CheckOneRedemptionSchedule(const RedemptionSchedule &schedule, int64_t nowLocalWallMs,
    std::string &errorDesc)
{
    constexpr int64_t minWindowDurationMs = 1;
    constexpr int64_t maxWindowDurationMs = 600000;
    if (schedule.windowDuration < minWindowDurationMs || schedule.windowDuration > maxWindowDurationMs) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"windowDuration\" must be between 1 and 600000.");
        return INVALID_PARAMETERS;
    }
    if (schedule.hasStartTime && schedule.startTime < 0) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"startTime\" must not be less than 0.");
        return INVALID_PARAMETERS;
    }
    if (!schedule.recurrence.has_value()) {
        return SUCCESS;
    }
    return CheckRedemptionRecurrence(schedule, nowLocalWallMs, errorDesc);
}
} // namespace

int32_t UserAuthHelper::GetResultCodeV10(int32_t result)
{
    if (result == CHECK_PERMISSION_FAILED) {
        return static_cast<int32_t>(UserAuthResultCode::OHOS_CHECK_PERMISSION_FAILED);
    }
    if (result == INVALID_PARAMETERS) {
        return static_cast<int32_t>(UserAuthResultCode::OHOS_INVALID_PARAM);
    }
    if (result == CHECK_SYSTEM_APP_FAILED) {
        return static_cast<int32_t>(UserAuthResultCode::OHOS_CHECK_SYSTEM_APP_FAILED);
    }
    if (result == CAPABILITY_NOT_SUPPORTED) {
        return static_cast<int32_t>(UserAuthResultCode::OHOS_CAPABILITY_NOT_SUPPORTED);
    }
    if (result == HARDWARE_NOT_SUPPORTED) {
        return static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR);
    }
    if (result > (INT32_MAX - static_cast<int32_t>(UserAuthResultCode::RESULT_CODE_V10_MIN))) {
        return static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR);
    }
    int32_t resultCodeV10 = result + static_cast<int32_t>(UserAuthResultCode::RESULT_CODE_V10_MIN);
    if (resultCodeV10 >= static_cast<int32_t>(UserAuthResultCode::RESULT_CODE_V10_MIN) &&
        resultCodeV10 <= static_cast<int32_t>(UserAuthResultCode::RESULT_CODE_V10_MAX)) {
        IAM_LOGI("version GetResultCodeV10 resultCodeV10 result: %{public}d", resultCodeV10);
        return resultCodeV10;
    }
    IAM_LOGE("version GetResultCodeV10 resultCodeV10 error");
    return static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR);
}

UserAuthResultCode UserAuthHelper::GetResultCodeV16(int32_t result)
{
    static const std::map<int32_t, UserAuthResultCode> resultV16Map = {
        { ResultCode::SUCCESS, UserAuthResultCode::SUCCESS },
        { ResultCode::FAIL, UserAuthResultCode::FAIL },
        { ResultCode::GENERAL_ERROR, UserAuthResultCode::GENERAL_ERROR },
        { ResultCode::CANCELED, UserAuthResultCode::CANCELED },
        { ResultCode::TIMEOUT, UserAuthResultCode::TIMEOUT },
        { ResultCode::TYPE_NOT_SUPPORT, UserAuthResultCode::TYPE_NOT_SUPPORT },
        { ResultCode::TRUST_LEVEL_NOT_SUPPORT, UserAuthResultCode::TRUST_LEVEL_NOT_SUPPORT },
        { ResultCode::BUSY, UserAuthResultCode::BUSY },
        { ResultCode::INVALID_PARAMETERS, UserAuthResultCode::OHOS_INVALID_PARAM },
        { ResultCode::LOCKED, UserAuthResultCode::LOCKED },
        { ResultCode::NOT_ENROLLED, UserAuthResultCode::NOT_ENROLLED },
        { ResultCode::CANCELED_FROM_WIDGET, UserAuthResultCode::CANCELED_FROM_WIDGET },
        { ResultCode::PIN_EXPIRED, UserAuthResultCode::PIN_EXPIRED },
        { ResultCode::AUTH_TOKEN_CHECK_FAILED, UserAuthResultCode::AUTH_TOKEN_CHECK_FAILED },
        { ResultCode::AUTH_TOKEN_EXPIRED, UserAuthResultCode::AUTH_TOKEN_EXPIRED },
        { ResultCode::REUSE_AUTH_RESULT_FAILED, UserAuthResultCode::REUSE_AUTH_RESULT_FAILED },
        { ResultCode::CAPABILITY_NOT_SUPPORTED, UserAuthResultCode::OHOS_CAPABILITY_NOT_SUPPORTED },
        { ResultCode::CHECK_PERMISSION_FAILED, UserAuthResultCode::OHOS_CHECK_PERMISSION_FAILED },
        { ResultCode::CHECK_SYSTEM_APP_FAILED, UserAuthResultCode::OHOS_CHECK_SYSTEM_APP_FAILED },
    };
    auto it = resultV16Map.find(result);
    if (it == resultV16Map.end()) {
        IAM_LOGE("GetResultCodeV16 unmapped result: %{public}d", result);
        return UserAuthResultCode::GENERAL_ERROR;
    }
    IAM_LOGI("GetResultCodeV16 result: %{public}d, resultCodeV16: %{public}d", result,
        static_cast<int32_t>(it->second));
    return it->second;
}

UserAuthResultCode UserAuthHelper::GetResultCodeV26(int32_t result)
{
    if (result == ResultCode::AUTH_TOKEN_NOT_IN_WINDOW) {
        return UserAuthResultCode::AUTH_TOKEN_NOT_IN_WINDOW;
    }
    if (result == ResultCode::AUTH_TOKEN_CREDENTIAL_INVALID) {
        return UserAuthResultCode::AUTH_TOKEN_CREDENTIAL_INVALID;
    }
    if (result == ResultCode::AUTH_TOKEN_CALLER_MISMATCH) {
        return UserAuthResultCode::AUTH_TOKEN_CALLER_MISMATCH;
    }
    if (result == ResultCode::INVALID_PARAMETERS) {
        return UserAuthResultCode::PARAM_VERIFIED_FAILED;
    }
    if (result == ResultCode::TIMEOUT) {
        return UserAuthResultCode::GENERAL_ERROR;
    }
    return GetResultCodeV16(result);
}

int32_t UserAuthHelper::GetResultCodeV20(int32_t result)
{
    if (result == INVALID_PARAMETERS) {
        return static_cast<int32_t>(UserAuthResultCode::PARAM_VERIFIED_FAILED);
    }
    if (result == REUSE_AUTH_RESULT_FAILED) {
        return static_cast<int32_t>(UserAuthResultCode::REUSE_AUTH_RESULT_FAILED);
    }
    return GetResultCodeV10(result);
}

int32_t UserAuthHelper::GetResultCodeV21(int32_t result)
{
    if (result == TYPE_NOT_SUPPORT) {
        return static_cast<int32_t>(UserAuthResultCode::TYPE_NOT_SUPPORT);
    }
    if (result == NOT_ENROLLED) {
        return static_cast<int32_t>(UserAuthResultCode::NOT_ENROLLED);
    }
    return GetResultCodeV20(result);
}
 
bool UserAuthHelper::CheckUserAuthType(int32_t authType)
{
    if (authType != AuthType::PIN && authType != AuthType::FACE &&
        authType != AuthType::FINGERPRINT && authType != AuthType::PRIVATE_PIN &&
        authType != AuthType::COMPANION_DEVICE && authType != AuthType::CUSTOM_AUTH &&
        authType != AuthType::RECOVERY_KEY) {
        IAM_LOGE("authType check fail:%{public}d", authType);
        return false;
    }
    return true;
}

bool UserAuthHelper::CheckAuthTrustLevel(uint32_t authTrustLevel)
{
    if (authTrustLevel != AuthTrustLevel::ATL1 && authTrustLevel != AuthTrustLevel::ATL2 &&
        authTrustLevel != AuthTrustLevel::ATL3 && authTrustLevel != AuthTrustLevel::ATL4) {
        IAM_LOGE("authTrustLevel check fail:%{public}d", authTrustLevel);
        return false;
    }
    return true;
}

bool UserAuthHelper::CheckAuthTokenParam(const std::vector<uint8_t> &authToken)
{
    if (authToken.size() == 0 || authToken.size() > MAX_AUTH_TOKEN_LEN) {
        IAM_LOGE("bad authToken, size:%{public}zu", authToken.size());
        return false;
    }
    return true;
}

bool UserAuthHelper::CheckChallengeParam(const std::vector<uint8_t> &challenge)
{
    if (challenge.size() > MAX_CHALLENG_LEN) {
        IAM_LOGE("bad challenge, size:%{public}zu", challenge.size());
        return false;
    }
    return true;
}

bool UserAuthHelper::ConvertAllowableDuration(double allowableDuration, uint64_t &out)
{
    constexpr double noLimitDuration = -1;
    constexpr double maxAllowableDuration = 24 * 60 * 60 * 1000;
    if (allowableDuration == noLimitDuration) {
        out = INFINITE_DURATION;
        return true;
    }
    if (std::isnan(allowableDuration) || std::isinf(allowableDuration) ||
        std::trunc(allowableDuration) != allowableDuration || allowableDuration <= 0 ||
        allowableDuration > maxAllowableDuration) {
        IAM_LOGE("allowableDuration check fail:%{public}f", allowableDuration);
        return false;
    }
    out = static_cast<uint64_t>(allowableDuration);
    return true;
}

bool UserAuthHelper::RedemptionScheduleToAttr(const RedemptionSchedule &schedule, Attributes &attr)
{
    if (schedule.hasStartTime &&
        !attr.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_START_TIME, schedule.startTime)) {
        IAM_LOGE("set schedule startTime fail");
        return false;
    }
    if (!attr.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_WINDOW_DURATION, schedule.windowDuration)) {
        IAM_LOGE("set schedule windowDuration fail");
        return false;
    }
    if (!schedule.recurrence.has_value()) {
        return true;
    }
    if (!attr.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_INTERVAL, schedule.recurrence->interval)) {
        IAM_LOGE("set schedule interval fail");
        return false;
    }
    if (schedule.recurrence->hasEndTime &&
        !attr.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_END_TIME, schedule.recurrence->endTime)) {
        IAM_LOGE("set schedule endTime fail");
        return false;
    }
    return true;
}

bool UserAuthHelper::SetRedemptionSchedulesAttr(const std::vector<RedemptionSchedule> &schedules, Attributes &attr)
{
    if (schedules.empty()) {
        return true;
    }
    std::vector<Attributes> scheduleList;
    scheduleList.reserve(schedules.size());
    for (const RedemptionSchedule &schedule : schedules) {
        Attributes item;
        if (!RedemptionScheduleToAttr(schedule, item)) {
            return false;
        }
        scheduleList.push_back(Attributes(item.Serialize()));
    }
    return attr.SetAttributesArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULES, scheduleList);
}

bool UserAuthHelper::AttrToRedemptionSchedule(const Attributes &attr, RedemptionSchedule &schedule)
{
    schedule = {};
    if (attr.HasAttribute(Attributes::ATTR_REDEMPTION_SCHEDULE_START_TIME)) {
        if (!attr.GetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_START_TIME, schedule.startTime)) {
            IAM_LOGE("get schedule startTime fail");
            return false;
        }
        schedule.hasStartTime = true;
    }
    if (!attr.GetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_WINDOW_DURATION, schedule.windowDuration)) {
        IAM_LOGE("get schedule windowDuration fail");
        return false;
    }
    bool hasEndTime = attr.HasAttribute(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_END_TIME);
    if (!attr.HasAttribute(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_INTERVAL)) {
        if (hasEndTime) {
            IAM_LOGE("schedule interval/end attrs are unpaired");
            return false;
        }
        return true;
    }
    RedemptionRecurrence recurrence = {};
    if (!attr.GetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_INTERVAL, recurrence.interval)) {
        IAM_LOGE("get schedule interval fail");
        return false;
    }
    if (hasEndTime) {
        if (!attr.GetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_END_TIME, recurrence.endTime)) {
            IAM_LOGE("get schedule endTime fail");
            return false;
        }
        recurrence.hasEndTime = true;
    }
    schedule.recurrence = recurrence;
    return true;
}

bool UserAuthHelper::GetRedemptionSchedulesAttr(const Attributes &attr, std::vector<RedemptionSchedule> &schedules)
{
    schedules.clear();
    std::vector<Attributes> scheduleList;
    if (!attr.GetAttributesArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULES, scheduleList) || scheduleList.empty() ||
        scheduleList.size() > MAX_REDEMPTION_SCHEDULE_COUNT) {
        return false;
    }
    std::vector<RedemptionSchedule> decoded;
    decoded.reserve(scheduleList.size());
    for (const Attributes &item : scheduleList) {
        RedemptionSchedule schedule = {};
        if (!AttrToRedemptionSchedule(item, schedule)) {
            return false;
        }
        decoded.push_back(schedule);
    }
    schedules = std::move(decoded);
    return true;
}

int32_t UserAuthHelper::CheckRedemptionScheduleCount(size_t count, std::string &errorDesc)
{
    if (count == 0 || count > MAX_REDEMPTION_SCHEDULE_COUNT) {
        errorDesc = LogScheduleErrorDesc("Parameter error. The number of elements in \"tokenRedemptionSchedules\""
            " must be between 1 and " + std::to_string(MAX_REDEMPTION_SCHEDULE_COUNT) + ".");
        return INVALID_PARAMETERS;
    }
    return SUCCESS;
}

int32_t UserAuthHelper::CheckRedemptionSchedules(const std::vector<RedemptionSchedule> &schedules,
    std::string &errorDesc)
{
    errorDesc.clear();
    if (schedules.empty()) {
        return SUCCESS;
    }
    if (CheckRedemptionScheduleCount(schedules.size(), errorDesc) != SUCCESS) {
        return INVALID_PARAMETERS;
    }
    /* Omitted startTime: precheck R <= E - S against the local wall clock now; the
     * engine rechecks against the wall value it freezes at issuance. */
    const std::optional<int64_t> nowLocalWallMs = GetLocalWallClockTimeMs();
    if (!nowLocalWallMs.has_value()) {
        IAM_LOGE("get local wall clock fail");
        return GENERAL_ERROR;
    }
    for (size_t i = 0; i < schedules.size(); ++i) {
        if (CheckOneRedemptionSchedule(schedules[i], nowLocalWallMs.value(), errorDesc) != SUCCESS) {
            IAM_LOGE("schedule[%{public}zu] value check fail", i);
            return INVALID_PARAMETERS;
        }
    }
    return SUCCESS;
}

int32_t UserAuthHelper::CheckRedemptionSchedules(const std::vector<RedemptionSchedule> &schedules)
{
    std::string errorDesc;
    return CheckRedemptionSchedules(schedules, errorDesc);
}

bool UserAuthHelper::CheckRedemptionScheduleAuthType(AuthType authType)
{
    if (authType != AuthType::PIN && authType != AuthType::FACE && authType != AuthType::FINGERPRINT &&
        authType != AuthType::COMPANION_DEVICE) {
        IAM_LOGE("schedule token authType check fail:%{public}d", static_cast<int32_t>(authType));
        return false;
    }
    return true;
}

std::string UserAuthHelper::RedemptionScheduleToString(const RedemptionSchedule &schedule)
{
    std::ostringstream oss;
    oss << "[startTime:" << (schedule.hasStartTime ? std::to_string(schedule.startTime) : "unset")
        << " windowDuration:" << schedule.windowDuration << " recurrence:";
    if (schedule.recurrence.has_value()) {
        oss << "{interval:" << schedule.recurrence->interval
            << ", endTime:" << (schedule.recurrence->hasEndTime ?
            std::to_string(schedule.recurrence->endTime) : "unset") << "}";
    } else {
        oss << "none";
    }
    oss << "]";
    return oss.str();
}

std::string UserAuthHelper::RedemptionSchedulesToString(const std::vector<RedemptionSchedule> &schedules)
{
    if (schedules.empty()) {
        return "not set";
    }
    std::ostringstream oss;
    oss << "count:" << schedules.size();
    for (const RedemptionSchedule &schedule : schedules) {
        oss << " " << RedemptionScheduleToString(schedule);
    }
    return oss.str();
}

 bool UserAuthHelper::CheckReuseUnlockResult(ReuseUnlockResult reuseUnlockResult)
 {
    if (reuseUnlockResult.reuseMode != ReuseMode::AUTH_TYPE_RELEVANT &&
        reuseUnlockResult.reuseMode != ReuseMode::AUTH_TYPE_IRRELEVANT &&
        reuseUnlockResult.reuseMode != ReuseMode::CALLER_IRRELEVANT_AUTH_TYPE_RELEVANT &&
        reuseUnlockResult.reuseMode != ReuseMode::CALLER_IRRELEVANT_AUTH_TYPE_IRRELEVANT) {
        IAM_LOGE("reuseMode check fail:%{public}u", reuseUnlockResult.reuseMode);
        return false;
    }
    if (reuseUnlockResult.reuseDuration <= 0 || reuseUnlockResult.reuseDuration > MAX_ALLOWABLE_REUSE_DURATION) {
        IAM_LOGE("reuseDuration check fail:%{public}" PRIu64, reuseUnlockResult.reuseDuration);
        return false;
    }
    return true;
}

size_t UserAuthHelper::GetUtf8CharCount(const std::string &str)
{
    // 统计显示字符数，编码规则解析
    // UTF-8采用变长字节编码，单个字节的最高位为1时表示后续字节采用多字节编码。
    const unsigned char UTF8_TWO_BYTE_MASK = 0xE0; // 0xE0：对应二进制1110 xxxx，表示字符需要2个字节编码。
    const unsigned char UTF8_THREE_BYTE_MASK = 0xF0; // 0xF0：对应二进制1111 0xxx，表示字符需要3个字节编码。
    const unsigned char UTF8_FOUR_BYTE_MASK = 0xF8; // 0xF8：对应二进制1111 1xxx，表示字符需要4个字节编码。
    const unsigned char UTF8_TWO_BYTE_START = 0xC0;
    const unsigned char UTF8_THREE_BYTE_START = 0xE0;
    const unsigned char UTF8_FOUR_BYTE_START = 0xF0;
    const size_t ONE_BYTE_UTF8 = 1;
    const size_t TWO_BYTE_UTF8 = 2;
    const size_t THREE_BYTE_UTF8 = 3;
    const size_t FOUR_BYTE_UTF8 = 4;
    
    size_t charCount = 0;
    for (size_t i = 0; i < str.size();) {
        unsigned char c = static_cast<unsigned char>(str[i]);
        if ((c & UTF8_TWO_BYTE_MASK) == UTF8_TWO_BYTE_START) {
            i += TWO_BYTE_UTF8;
        } else if ((c & UTF8_THREE_BYTE_MASK) == UTF8_THREE_BYTE_START) {
            i += THREE_BYTE_UTF8;
        } else if ((c & UTF8_FOUR_BYTE_MASK) == UTF8_FOUR_BYTE_START) {
            i += FOUR_BYTE_UTF8;
        } else {
            i += ONE_BYTE_UTF8;
        }
        charCount++;
    }
    return charCount;
}

bool UserAuthHelper::IsSystemApiCaller()
{
    uint64_t fullTokenId = IPCSkeleton::GetSelfTokenID();
    Security::AccessToken::AccessTokenID tokenId =
        static_cast<Security::AccessToken::AccessTokenID>(fullTokenId);
    if (Security::AccessToken::AccessTokenKit::GetTokenTypeFlag(tokenId) ==
        Security::AccessToken::TOKEN_NATIVE) {
        return true;
    }
    return Security::AccessToken::TokenIdKit::IsSystemAppByFullTokenID(fullTokenId) &&
        Security::AccessToken::AccessTokenKit::GetTokenTypeFlag(tokenId) ==
        Security::AccessToken::TOKEN_HAP;
}

bool UserAuthHelper::IsPermissionGranted(const std::string &permission)
{
    uint64_t fullTokenId = IPCSkeleton::GetSelfTokenID();
    Security::AccessToken::AccessTokenID tokenId =
        static_cast<Security::AccessToken::AccessTokenID>(fullTokenId);
    return Security::AccessToken::AccessTokenKit::VerifyAccessToken(tokenId, permission) ==
        Security::AccessToken::RET_SUCCESS;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
