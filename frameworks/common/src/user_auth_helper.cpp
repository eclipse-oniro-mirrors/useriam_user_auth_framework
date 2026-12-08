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
int64_t GetCurrentWallClockTimeMs()
{
    /* Schedule fields are wall-clock ms since local 1970: epoch ms plus the local UTC offset.
     * The engine converts back to epoch with the offset frozen at issue time. */
    constexpr int64_t msPerSecond = 1000;
    const auto now = std::chrono::system_clock::now();
    const int64_t epochMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()).count();
    const time_t sec = static_cast<time_t>(epochMs / msPerSecond);
    struct tm local = {};
    localtime_r(&sec, &local);
    return epochMs + local.tm_gmtoff * msPerSecond;
}

std::string LogScheduleErrorDesc(std::string desc)
{
    IAM_LOGE("%{public}s", desc.c_str());
    return desc;
}

int32_t CheckRedemptionWindow(const RedemptionWindow &window, const std::optional<int64_t> &span,
    const std::string &startDesc, std::string &errorDesc)
{
    constexpr int64_t minRepeatIntervalMs = 60LL * 60 * 1000; // 1h
    constexpr int64_t maxWindowDurationMs = 10LL * 60 * 1000; // 10min
    constexpr double windowRatio = 0.15; // 15% of repeatInterval
    if (window.repeatInterval < minRepeatIntervalMs) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"repeatInterval\" must not be less than 3600000.");
        return INVALID_PARAMETERS;
    }
    if (window.windowDuration <= 0) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"windowDuration\" must be greater than 0.");
        return INVALID_PARAMETERS;
    }
    if (window.windowDuration >= window.repeatInterval) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"windowDuration\" must be less than \"repeatInterval\".");
        return INVALID_PARAMETERS;
    }
    const double windowUpperBoundMs =
        std::min(static_cast<double>(maxWindowDurationMs), static_cast<double>(window.repeatInterval) * windowRatio);
    if (static_cast<double>(window.windowDuration) > windowUpperBoundMs) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"windowDuration\" must not be greater than the smaller"
            " of 600000 and 15% of \"repeatInterval\".");
        return INVALID_PARAMETERS;
    }
    if (span.has_value() && window.repeatInterval > span.value()) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"repeatInterval\" must not exceed the difference"
            " between \"validEndTime\" and " + startDesc + ".");
        return INVALID_PARAMETERS;
    }
    return SUCCESS;
}

int64_t ScheduleStartTime(const TokenSchedule &schedule, int64_t nowWallTime)
{
    return schedule.hasValidStartTime ? schedule.validStartTime : nowWallTime;
}

int32_t CheckOneTokenSchedule(const TokenSchedule &schedule, int64_t nowWallTime, std::string &errorDesc)
{
    if (schedule.hasValidStartTime && schedule.validStartTime < 0) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"validStartTime\" must not be less than 0.");
        return INVALID_PARAMETERS;
    }
    if (schedule.hasValidEndTime && schedule.validEndTime < 0) {
        errorDesc = LogScheduleErrorDesc("Parameter error. \"validEndTime\" must not be less than 0.");
        return INVALID_PARAMETERS;
    }
    const std::string startDesc = schedule.hasValidStartTime ? "\"validStartTime\"" : "the current time";
    std::optional<int64_t> span;
    if (schedule.hasValidEndTime) {
        int64_t startTime = ScheduleStartTime(schedule, nowWallTime);
        if (schedule.validEndTime <= startTime) {
            errorDesc = LogScheduleErrorDesc("Parameter error. \"validEndTime\" must be greater than " +
                startDesc + ".");
            return INVALID_PARAMETERS;
        }
        span = Common::SafeSub(schedule.validEndTime, startTime);
        if (!span.has_value()) {
            errorDesc = LogScheduleErrorDesc("Parameter error. The difference between \"validEndTime\" and " +
                startDesc + " is out of range.");
            return INVALID_PARAMETERS;
        }
    }
    if (!schedule.windowConfig.has_value()) {
        if (!span.has_value()) {
            errorDesc = LogScheduleErrorDesc(
                "Parameter error. \"validEndTime\" must be specified when \"windowConfig\" is omitted.");
            return INVALID_PARAMETERS;
        }
        constexpr int64_t maxScheduleSpanMs = 24LL * 60 * 60 * 1000; // 24h
        if (span.value() > maxScheduleSpanMs) {
            errorDesc = LogScheduleErrorDesc("Parameter error. The difference between \"validEndTime\" and " +
                startDesc + " must not exceed 86400000.");
            return INVALID_PARAMETERS;
        }
        return SUCCESS;
    }
    return CheckRedemptionWindow(schedule.windowConfig.value(), span, startDesc, errorDesc);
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

bool UserAuthHelper::TokenScheduleToAttr(const TokenSchedule &schedule, Attributes &attr)
{
    if (schedule.hasValidStartTime &&
        !attr.SetInt64Value(Attributes::ATTR_TOKEN_SCHEDULE_VALID_START, schedule.validStartTime)) {
        IAM_LOGE("set schedule attr fail");
        return false;
    }
    if (schedule.hasValidEndTime &&
        !attr.SetInt64Value(Attributes::ATTR_TOKEN_SCHEDULE_VALID_END, schedule.validEndTime)) {
        IAM_LOGE("set schedule attr fail");
        return false;
    }
    if (!schedule.windowConfig.has_value()) {
        return true;
    }
    if (!attr.SetInt64Value(Attributes::ATTR_TOKEN_SCHEDULE_REPEAT_INTERVAL,
        schedule.windowConfig->repeatInterval)) {
        IAM_LOGE("set schedule repeatInterval fail");
        return false;
    }
    if (!attr.SetInt64Value(Attributes::ATTR_TOKEN_SCHEDULE_WINDOW_DURATION,
        schedule.windowConfig->windowDuration)) {
        IAM_LOGE("set schedule windowDuration fail");
        return false;
    }
    return true;
}

bool UserAuthHelper::SetTokenSchedulesAttr(const std::vector<TokenSchedule> &schedules, Attributes &attr)
{
    if (schedules.empty()) {
        return true;
    }
    std::vector<Attributes> scheduleList;
    scheduleList.reserve(schedules.size());
    for (const TokenSchedule &schedule : schedules) {
        Attributes item;
        if (!TokenScheduleToAttr(schedule, item)) {
            return false;
        }
        scheduleList.push_back(Attributes(item.Serialize()));
    }
    return attr.SetAttributesArrayValue(Attributes::ATTR_TOKEN_SCHEDULES, scheduleList);
}

bool UserAuthHelper::AttrToTokenSchedule(const Attributes &attr, TokenSchedule &schedule)
{
    schedule = {};
    if (attr.HasAttribute(Attributes::ATTR_TOKEN_SCHEDULE_VALID_START)) {
        if (!attr.GetInt64Value(Attributes::ATTR_TOKEN_SCHEDULE_VALID_START, schedule.validStartTime)) {
            IAM_LOGE("get schedule validStartTime fail");
            return false;
        }
        schedule.hasValidStartTime = true;
    }
    if (attr.HasAttribute(Attributes::ATTR_TOKEN_SCHEDULE_VALID_END)) {
        if (!attr.GetInt64Value(Attributes::ATTR_TOKEN_SCHEDULE_VALID_END, schedule.validEndTime)) {
            IAM_LOGE("get schedule validEndTime fail");
            return false;
        }
        schedule.hasValidEndTime = true;
    }
    bool hasRepeatInterval = attr.HasAttribute(Attributes::ATTR_TOKEN_SCHEDULE_REPEAT_INTERVAL);
    bool hasWindowDuration = attr.HasAttribute(Attributes::ATTR_TOKEN_SCHEDULE_WINDOW_DURATION);
    if (!hasRepeatInterval && !hasWindowDuration) {
        return true;
    }
    if (!hasRepeatInterval || !hasWindowDuration) {
        IAM_LOGE("schedule window attrs are unpaired");
        return false;
    }
    RedemptionWindow window = {};
    if (!attr.GetInt64Value(Attributes::ATTR_TOKEN_SCHEDULE_REPEAT_INTERVAL, window.repeatInterval) ||
        !attr.GetInt64Value(Attributes::ATTR_TOKEN_SCHEDULE_WINDOW_DURATION, window.windowDuration)) {
        IAM_LOGE("get schedule window attrs fail");
        return false;
    }
    schedule.windowConfig = window;
    return true;
}

bool UserAuthHelper::GetTokenSchedulesAttr(const Attributes &attr, std::vector<TokenSchedule> &schedules)
{
    schedules.clear();
    std::vector<Attributes> scheduleList;
    if (!attr.GetAttributesArrayValue(Attributes::ATTR_TOKEN_SCHEDULES, scheduleList) || scheduleList.empty() ||
        scheduleList.size() > MAX_TOKEN_SCHEDULE_COUNT) {
        return false;
    }
    std::vector<TokenSchedule> decoded;
    decoded.reserve(scheduleList.size());
    for (const Attributes &item : scheduleList) {
        TokenSchedule schedule = {};
        if (!AttrToTokenSchedule(item, schedule)) {
            return false;
        }
        decoded.push_back(schedule);
    }
    schedules = std::move(decoded);
    return true;
}

int32_t UserAuthHelper::CheckTokenScheduleCount(size_t count, std::string &errorDesc)
{
    if (count == 0 || count > MAX_TOKEN_SCHEDULE_COUNT) {
        errorDesc = LogScheduleErrorDesc("Parameter error. The number of elements in \"scheduledAuthTokenOptions\""
            " must be between 1 and " + std::to_string(MAX_TOKEN_SCHEDULE_COUNT) + ".");
        return INVALID_PARAMETERS;
    }
    return SUCCESS;
}

int32_t UserAuthHelper::CheckTokenSchedules(const std::vector<TokenSchedule> &schedules, std::string &errorDesc)
{
    errorDesc.clear();
    if (schedules.empty()) {
        return SUCCESS;
    }
    if (CheckTokenScheduleCount(schedules.size(), errorDesc) != SUCCESS) {
        return INVALID_PARAMETERS;
    }
    const int64_t nowWallTime = GetCurrentWallClockTimeMs();
    for (size_t i = 0; i < schedules.size(); ++i) {
        if (CheckOneTokenSchedule(schedules[i], nowWallTime, errorDesc) != SUCCESS) {
            IAM_LOGE("schedule[%{public}zu] value check fail", i);
            return INVALID_PARAMETERS;
        }
    }
    return SUCCESS;
}

int32_t UserAuthHelper::CheckTokenSchedules(const std::vector<TokenSchedule> &schedules)
{
    std::string errorDesc;
    return CheckTokenSchedules(schedules, errorDesc);
}

bool UserAuthHelper::CheckTokenScheduleAuthType(AuthType authType)
{
    if (authType != AuthType::PIN && authType != AuthType::FACE && authType != AuthType::FINGERPRINT &&
        authType != AuthType::COMPANION_DEVICE) {
        IAM_LOGE("schedule token authType check fail:%{public}d", static_cast<int32_t>(authType));
        return false;
    }
    return true;
}

std::string UserAuthHelper::TokenScheduleToString(const TokenSchedule &schedule)
{
    std::ostringstream oss;
    oss << "[validStartTime:" << (schedule.hasValidStartTime ? std::to_string(schedule.validStartTime) : "unset")
        << " validEndTime:" << (schedule.hasValidEndTime ? std::to_string(schedule.validEndTime) : "unset")
        << " window:";
    if (schedule.windowConfig.has_value()) {
        oss << "{repeatInterval:" << schedule.windowConfig->repeatInterval
            << ", windowDuration:" << schedule.windowConfig->windowDuration << "}";
    } else {
        oss << "none";
    }
    oss << "]";
    return oss.str();
}

std::string UserAuthHelper::TokenSchedulesToString(const std::vector<TokenSchedule> &schedules)
{
    if (schedules.empty()) {
        return "not set";
    }
    std::ostringstream oss;
    oss << "count:" << schedules.size();
    for (const TokenSchedule &schedule : schedules) {
        oss << " " << TokenScheduleToString(schedule);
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
