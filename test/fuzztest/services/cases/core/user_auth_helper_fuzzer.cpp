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

#include "user_auth_helper.h"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "fuzz_registry.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "attributes.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_USER_AUTH_SERVICE

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

TokenSchedule MakeFuzzSchedule(Parcel &parcel, size_t index)
{
    TokenSchedule schedule;
    schedule.hasValidStartTime = (parcel.ReadUint32() & 1) != 0;
    schedule.validStartTime = parcel.ReadInt64();
    schedule.hasValidEndTime = (parcel.ReadUint32() & 1) != 0;
    schedule.validEndTime = parcel.ReadInt64();
    if ((parcel.ReadUint32() % 3u) == index % 3u) {
        RedemptionWindow window;
        window.repeatInterval = parcel.ReadInt64();
        window.windowDuration = parcel.ReadInt64();
        schedule.windowConfig = window;
    }
    return schedule;
}

void FuzzHelperParamCheck(Parcel &parcel)
{
    IAM_LOGI("start");
    (void)UserAuthHelper::CheckUserAuthType(parcel.ReadInt32());
    (void)UserAuthHelper::CheckAuthTrustLevel(parcel.ReadUint32());
    std::vector<uint8_t> authToken;
    Common::FillFuzzUint8Vector(parcel, authToken);
    (void)UserAuthHelper::CheckAuthTokenParam(authToken);
    std::vector<uint8_t> challenge;
    Common::FillFuzzUint8Vector(parcel, challenge);
    (void)UserAuthHelper::CheckChallengeParam(challenge);
    (void)UserAuthHelper::GetUtf8CharCount(parcel.ReadString());
    IAM_LOGI("end");
}

void FuzzHelperConvertAllowableDuration(Parcel &parcel)
{
    IAM_LOGI("start");
    uint64_t out = 0;
    (void)UserAuthHelper::ConvertAllowableDuration(parcel.ReadDouble(), out);
    IAM_LOGI("end");
}

void FuzzHelperTokenScheduleRoundTrip(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<TokenSchedule> schedules;
    size_t count = parcel.ReadUint32() % 5u;
    schedules.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        schedules.push_back(MakeFuzzSchedule(parcel, i));
    }
    std::string errorDesc;
    (void)UserAuthHelper::CheckTokenScheduleCount(schedules.size(), errorDesc);
    (void)UserAuthHelper::CheckTokenSchedules(schedules, errorDesc);
    (void)UserAuthHelper::CheckTokenSchedules(schedules);
    (void)UserAuthHelper::TokenSchedulesToString(schedules);
    for (const auto &s : schedules) {
        (void)UserAuthHelper::TokenScheduleToString(s);
    }
    (void)UserAuthHelper::CheckTokenScheduleAuthType(static_cast<AuthType>(parcel.ReadInt32()));

    auto attr = Common::MakeShared<Attributes>();
    if (attr != nullptr) {
        (void)UserAuthHelper::SetTokenSchedulesAttr(schedules, *attr);
        std::vector<TokenSchedule> parsed;
        (void)UserAuthHelper::GetTokenSchedulesAttr(*attr, parsed);
        (void)UserAuthHelper::CheckTokenSchedules(parsed, errorDesc);
        for (const auto &s : parsed) {
            TokenSchedule round;
            auto attr2 = Common::MakeShared<Attributes>();
            if (attr2 != nullptr && UserAuthHelper::TokenScheduleToAttr(s, *attr2)) {
                (void)UserAuthHelper::AttrToTokenSchedule(*attr2, round);
            }
        }
        TokenSchedule bogus;
        (void)UserAuthHelper::TokenScheduleToAttr(bogus, *attr);
        (void)UserAuthHelper::AttrToTokenSchedule(*attr, bogus);
    }
    IAM_LOGI("end");
}

void FuzzHelperResultCodeMaps(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t result = parcel.ReadInt32();
    (void)UserAuthHelper::GetResultCodeV10(result);
    (void)UserAuthHelper::GetResultCodeV16(result);
    (void)UserAuthHelper::GetResultCodeV26(result);
    (void)UserAuthHelper::GetResultCodeV20(result);
    (void)UserAuthHelper::GetResultCodeV21(result);
    IAM_LOGI("end");
}

void FuzzHelperCheckReuseUnlockResult(Parcel &parcel)
{
    IAM_LOGI("start");
    ReuseUnlockResult reuse;
    reuse.isReuse = parcel.ReadBool();
    reuse.reuseMode = static_cast<ReuseMode>(parcel.ReadInt32());
    reuse.reuseDuration = parcel.ReadUint64();
    (void)UserAuthHelper::CheckReuseUnlockResult(reuse);
    IAM_LOGI("end");
}

// The self-caller checks hit the real AccessTokenKit lookup (the rest of the
// tree mocks IpcCommon, so these two helpers are otherwise never linked into
// an executed path). One call each over a fixed permission list.
void FuzzHelperCallerChecks(Parcel &parcel)
{
    IAM_LOGI("start");
    (void)UserAuthHelper::IsSystemApiCaller();
    const char *permissions[] = {"ohos.permission.ACCESS_USER_AUTH_INTERNAL",
        "ohos.permission.ACCESS_BIOMETRIC", "ohos.permission.MANAGE_USER_IDM", ""};
    for (const char *permission : permissions) {
        (void)UserAuthHelper::IsPermissionGranted(permission);
    }
    IAM_LOGI("end");
}

// Boundary sweep of the parameter validators: every AuthType and trust-level
// value, token/challenge at the size limit and one over it, and UTF-8 strings
// with multi-byte and truncated sequences for GetUtf8CharCount.
void FuzzHelperParamBoundaries(Parcel &parcel)
{
    IAM_LOGI("start");
    const int32_t authTypeTable[] = {ALL, PIN, FACE, FINGERPRINT, PRIVATE_PIN,
        COMPANION_DEVICE, ENTERPRISE_ACCOUNT, -1};
    for (int32_t authType : authTypeTable) {
        (void)UserAuthHelper::CheckUserAuthType(authType);
        (void)UserAuthHelper::CheckTokenScheduleAuthType(static_cast<AuthType>(authType));
    }
    const uint32_t atlTable[] = {0, ATL1, ATL2, ATL3, ATL4, ATL4 + 1};
    for (uint32_t atl : atlTable) {
        (void)UserAuthHelper::CheckAuthTrustLevel(atl);
    }
    std::vector<uint8_t> maxToken(MAX_AUTH_TOKEN_LEN, 0x5a);
    std::vector<uint8_t> overToken(MAX_AUTH_TOKEN_LEN + 1, 0x5a);
    (void)UserAuthHelper::CheckAuthTokenParam({});
    (void)UserAuthHelper::CheckAuthTokenParam(maxToken);
    (void)UserAuthHelper::CheckAuthTokenParam(overToken);
    std::vector<uint8_t> maxChallenge(MAX_CHALLENG_LEN, 0xa5);
    std::vector<uint8_t> overChallenge(MAX_CHALLENG_LEN + 1, 0xa5);
    (void)UserAuthHelper::CheckChallengeParam({});
    (void)UserAuthHelper::CheckChallengeParam(maxChallenge);
    (void)UserAuthHelper::CheckChallengeParam(overChallenge);
    std::string errorDesc;
    (void)UserAuthHelper::CheckTokenScheduleCount(0, errorDesc);
    (void)UserAuthHelper::CheckTokenScheduleCount(MAX_TOKEN_SCHEDULE_COUNT, errorDesc);
    (void)UserAuthHelper::CheckTokenScheduleCount(MAX_TOKEN_SCHEDULE_COUNT + 1, errorDesc);
    (void)UserAuthHelper::GetUtf8CharCount("");
    (void)UserAuthHelper::GetUtf8CharCount("ascii");
    (void)UserAuthHelper::GetUtf8CharCount("\xE6\xB1\x89\xE5\xAD\x97"); // two three-byte characters
    (void)UserAuthHelper::GetUtf8CharCount("\xC3"); // truncated utf-8 sequence
    (void)UserAuthHelper::GetUtf8CharCount("\xE6\xB1"); // truncated three-byte sequence
    IAM_LOGI("end");
}
// The open-ended schedule ordering arms (a schedule without an end time can
// only be the last element), split out to keep the boundary sweep short.
void RunOpenEndedScheduleArms(int64_t now, int64_t hourMs)
{
    TokenSchedule openEnded;
    openEnded.hasValidStartTime = true;
    openEnded.validStartTime = now;
    TokenSchedule closed = openEnded;
    closed.hasValidEndTime = true;
    closed.validEndTime = now + hourMs;
    std::string errorDesc;
    (void)UserAuthHelper::CheckTokenSchedules({openEnded, closed}, errorDesc);
    (void)UserAuthHelper::CheckTokenSchedules({closed, openEnded}, errorDesc);
    (void)UserAuthHelper::TokenSchedulesToString({openEnded, closed});
}

// Deterministic sweep of the schedule validators: CheckRedemptionWindow and
// CheckTokenSchedules across their boundary tables.
void FuzzHelperScheduleBoundaries(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    constexpr int64_t hourMs = 3600000;
    constexpr int64_t dayMs = 24LL * hourMs;
    constexpr int64_t repeatInterval = 6 * hourMs; // 15% cap exceeds the 10min cap, so the cap is 600000
    constexpr int64_t windowUpper = 600000;
    constexpr int64_t spanHours = 2;
    const RedemptionWindow windows[] = {
        {hourMs - 1, 1},        // repeatInterval below the floor
        {hourMs, 0},            // windowDuration zero
        {hourMs, hourMs},      // windowDuration >= repeatInterval
        {hourMs, hourMs - 1},  // windowDuration above the 15% upper bound
        {repeatInterval, windowUpper},     // windowDuration exactly at the upper bound
        {repeatInterval, windowUpper + 1}, // one past the upper bound
        {dayMs, dayMs / 2},    // a span wider than the window can repeat
    };
    const int64_t now = 1000000;
    for (const RedemptionWindow &window : windows) {
        TokenSchedule schedule;
        schedule.hasValidStartTime = true;
        schedule.validStartTime = now;
        schedule.hasValidEndTime = true;
        schedule.validEndTime = now + spanHours * hourMs;
        schedule.windowConfig = window;
        std::string errorDesc;
        (void)UserAuthHelper::CheckTokenSchedules({schedule}, errorDesc);
        // repeatInterval smaller than the start..end span -> the span guard
        TokenSchedule narrow = schedule;
        narrow.windowConfig = RedemptionWindow {spanHours * hourMs - 1, 1};
        (void)UserAuthHelper::CheckTokenSchedules({narrow}, errorDesc);
    }
    const TokenSchedule noWindow[] = {
        {true, now, true, now - 1, {}},                 // end before start
        {true, now, true, INT64_MAX, {}},               // end - start overflows
        {true, now, true, now + dayMs + 1, {}},        // span past the 24h cap
        {true, now, true, now + dayMs, {}},            // span exactly at the cap
        {false, 0, true, now + 1, {}},                  // span from the current time
    };
    for (const TokenSchedule &schedule : noWindow) {
        std::string errorDesc;
        (void)UserAuthHelper::CheckTokenSchedules({schedule}, errorDesc);
    }
    RunOpenEndedScheduleArms(now, hourMs);
    IAM_LOGI("end");
}

// Every mapped and unmapped arm of the five result-code converters: the
// parcel sweep hits them statistically, this table hits each branch directly.
void FuzzHelperResultCodeBoundaries(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    const int32_t codes[] = {CHECK_PERMISSION_FAILED, INVALID_PARAMETERS, CHECK_SYSTEM_APP_FAILED,
        CAPABILITY_NOT_SUPPORTED, HARDWARE_NOT_SUPPORTED, REUSE_AUTH_RESULT_FAILED, TYPE_NOT_SUPPORT,
        NOT_ENROLLED, AUTH_TOKEN_NOT_IN_WINDOW, AUTH_TOKEN_CREDENTIAL_INVALID, AUTH_TOKEN_CALLER_MISMATCH,
        TIMEOUT, SUCCESS, FAIL, INT32_MAX, INT32_MIN, -1, 0};
    for (int32_t code : codes) {
        (void)UserAuthHelper::GetResultCodeV10(code);
        (void)UserAuthHelper::GetResultCodeV16(code);
        (void)UserAuthHelper::GetResultCodeV26(code);
        (void)UserAuthHelper::GetResultCodeV20(code);
        (void)UserAuthHelper::GetResultCodeV21(code);
    }
    IAM_LOGI("end");
}

// Boundary arms of ConvertAllowableDuration (the no-limit sentinel, NaN/inf,
// fractional, non-positive, past the 24h cap) plus the reuse validator's four
// valid modes and its duration guards.
void FuzzHelperDurationAndReuseBoundaries(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    constexpr double maxDuration = 24 * 60 * 60 * 1000;
    constexpr uint64_t validReuseDuration = 60000;
    uint64_t out = 0;
    const double durations[] = {-1, -0.0, 0, 0.5, -5, maxDuration, maxDuration + 1, 12345,
        std::numeric_limits<double>::quiet_NaN(), std::numeric_limits<double>::infinity()};
    for (double duration : durations) {
        (void)UserAuthHelper::ConvertAllowableDuration(duration, out);
    }
    const ReuseMode MODES[] = {ReuseMode::AUTH_TYPE_RELEVANT, ReuseMode::AUTH_TYPE_IRRELEVANT,
        ReuseMode::CALLER_IRRELEVANT_AUTH_TYPE_RELEVANT, ReuseMode::CALLER_IRRELEVANT_AUTH_TYPE_IRRELEVANT};
    for (ReuseMode mode : MODES) {
        ReuseUnlockResult valid;
        valid.isReuse = true;
        valid.reuseMode = mode;
        valid.reuseDuration = validReuseDuration;
        (void)UserAuthHelper::CheckReuseUnlockResult(valid);
    }
    const uint64_t badDurations[] = {0, MAX_ALLOWABLE_REUSE_DURATION + 1};
    for (uint64_t duration : badDurations) {
        ReuseUnlockResult bad;
        bad.isReuse = true;
        bad.reuseMode = ReuseMode::AUTH_TYPE_RELEVANT;
        bad.reuseDuration = duration;
        (void)UserAuthHelper::CheckReuseUnlockResult(bad);
    }
    ReuseUnlockResult badMode;
    badMode.isReuse = true;
    constexpr int32_t invalidReuseMode = 99;
    badMode.reuseMode = static_cast<ReuseMode>(invalidReuseMode);
    badMode.reuseDuration = validReuseDuration;
    (void)UserAuthHelper::CheckReuseUnlockResult(badMode);
    IAM_LOGI("end");
}

// UTF-8 length counting over every encoding width: 2/3/4-byte characters,
// each truncated mid-sequence, and a 4-byte start byte followed by another
// start byte so the loop skips into a second multi-byte character.
void FuzzHelperUtf8Boundaries(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    (void)UserAuthHelper::GetUtf8CharCount("\xC3\xA9");            // two-byte character
    (void)UserAuthHelper::GetUtf8CharCount("\xC3");                // truncated two-byte
    (void)UserAuthHelper::GetUtf8CharCount("\xE6\xB1\x89");        // three-byte character
    (void)UserAuthHelper::GetUtf8CharCount("\xE6\xB1");            // truncated three-byte
    (void)UserAuthHelper::GetUtf8CharCount("\xF0\x9F\x98\x80");    // four-byte character
    (void)UserAuthHelper::GetUtf8CharCount("\xF0\x9F\x98");        // truncated four-byte
    (void)UserAuthHelper::GetUtf8CharCount("\xF0\x80\x80\x80");    // four-byte start, continuation bytes
    (void)UserAuthHelper::GetUtf8CharCount("a\xC3\xA9\xE6\xB1\x89\xF0\x9F\x98\x80z"); // mixed widths
    IAM_LOGI("end");
}

// CheckUserAuthType and CheckTokenScheduleAuthType over every enum member,
// including the schedule-legal PIN/FACE/FINGERPRINT/COMPANION_DEVICE set and
// the schedule-illegal RECOVERY_KEY/PRIVATE_PIN/CUSTOM_AUTH members.
void FuzzHelperAuthTypeBoundaries(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    const int32_t types[] = {ALL, PIN, FACE, FINGERPRINT, RECOVERY_KEY, PRIVATE_PIN, TUI_PIN,
        COMPANION_DEVICE, CUSTOM_AUTH, ENTERPRISE_ACCOUNT, INVALID_AUTH_TYPE};
    for (int32_t authType : types) {
        (void)UserAuthHelper::CheckUserAuthType(authType);
        (void)UserAuthHelper::CheckTokenScheduleAuthType(static_cast<AuthType>(authType));
    }
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzHelperParamCheck);
IAM_FUZZ_REGISTER(FuzzHelperConvertAllowableDuration);
IAM_FUZZ_REGISTER(FuzzHelperTokenScheduleRoundTrip);
IAM_FUZZ_REGISTER(FuzzHelperResultCodeMaps);
IAM_FUZZ_REGISTER(FuzzHelperCheckReuseUnlockResult);
IAM_FUZZ_REGISTER(FuzzHelperCallerChecks);
IAM_FUZZ_REGISTER(FuzzHelperParamBoundaries);
IAM_FUZZ_REGISTER(FuzzHelperScheduleBoundaries);
IAM_FUZZ_REGISTER(FuzzHelperResultCodeBoundaries);
IAM_FUZZ_REGISTER(FuzzHelperDurationAndReuseBoundaries);
IAM_FUZZ_REGISTER(FuzzHelperUtf8Boundaries);
IAM_FUZZ_REGISTER(FuzzHelperAuthTypeBoundaries);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
