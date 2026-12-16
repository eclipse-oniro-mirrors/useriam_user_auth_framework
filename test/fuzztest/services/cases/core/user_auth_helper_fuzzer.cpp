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

RedemptionSchedule MakeFuzzSchedule(Parcel &parcel, size_t index)
{
    RedemptionSchedule schedule;
    schedule.hasStartTime = (parcel.ReadUint32() & 1) != 0;
    schedule.startTime = parcel.ReadInt64();
    schedule.windowDuration = parcel.ReadInt64();
    if ((parcel.ReadUint32() % 3u) == index % 3u) {
        RedemptionRecurrence recurrence;
        recurrence.interval = parcel.ReadInt64();
        recurrence.hasEndTime = (parcel.ReadUint32() & 1) != 0;
        recurrence.endTime = parcel.ReadInt64();
        schedule.recurrence = recurrence;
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

void FuzzHelperRedemptionScheduleRoundTrip(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<RedemptionSchedule> schedules;
    size_t count = parcel.ReadUint32() % 5u;
    schedules.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        schedules.push_back(MakeFuzzSchedule(parcel, i));
    }
    std::string errorDesc;
    (void)UserAuthHelper::CheckRedemptionScheduleCount(schedules.size(), errorDesc);
    (void)UserAuthHelper::CheckRedemptionSchedules(schedules, errorDesc);
    (void)UserAuthHelper::CheckRedemptionSchedules(schedules);
    (void)UserAuthHelper::RedemptionSchedulesToString(schedules);
    for (const auto &s : schedules) {
        (void)UserAuthHelper::RedemptionScheduleToString(s);
    }
    (void)UserAuthHelper::CheckRedemptionScheduleAuthType(static_cast<AuthType>(parcel.ReadInt32()));

    auto attr = Common::MakeShared<Attributes>();
    if (attr != nullptr) {
        (void)UserAuthHelper::SetRedemptionSchedulesAttr(schedules, *attr);
        std::vector<RedemptionSchedule> parsed;
        (void)UserAuthHelper::GetRedemptionSchedulesAttr(*attr, parsed);
        (void)UserAuthHelper::CheckRedemptionSchedules(parsed, errorDesc);
        for (const auto &s : parsed) {
            RedemptionSchedule round;
            auto attr2 = Common::MakeShared<Attributes>();
            if (attr2 != nullptr && UserAuthHelper::RedemptionScheduleToAttr(s, *attr2)) {
                (void)UserAuthHelper::AttrToRedemptionSchedule(*attr2, round);
            }
        }
        RedemptionSchedule bogus;
        (void)UserAuthHelper::RedemptionScheduleToAttr(bogus, *attr);
        (void)UserAuthHelper::AttrToRedemptionSchedule(*attr, bogus);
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
        (void)UserAuthHelper::CheckRedemptionScheduleAuthType(static_cast<AuthType>(authType));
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
    (void)UserAuthHelper::CheckRedemptionScheduleCount(0, errorDesc);
    (void)UserAuthHelper::CheckRedemptionScheduleCount(MAX_REDEMPTION_SCHEDULE_COUNT, errorDesc);
    (void)UserAuthHelper::CheckRedemptionScheduleCount(MAX_REDEMPTION_SCHEDULE_COUNT + 1, errorDesc);
    (void)UserAuthHelper::GetUtf8CharCount("");
    (void)UserAuthHelper::GetUtf8CharCount("ascii");
    (void)UserAuthHelper::GetUtf8CharCount("\xE6\xB1\x89\xE5\xAD\x97"); // two three-byte characters
    (void)UserAuthHelper::GetUtf8CharCount("\xC3"); // truncated utf-8 sequence
    (void)UserAuthHelper::GetUtf8CharCount("\xE6\xB1"); // truncated three-byte sequence
    IAM_LOGI("end");
}
constexpr int64_t WINDOW_MS = 60000;

void RunOpenEndedScheduleArms(int64_t now, int64_t hourMs)
{
    RedemptionSchedule openEnded;
    openEnded.hasStartTime = true;
    openEnded.startTime = now;
    openEnded.windowDuration = WINDOW_MS;
    openEnded.recurrence = RedemptionRecurrence {hourMs, false, 0};
    RedemptionSchedule closed = openEnded;
    closed.recurrence = RedemptionRecurrence {hourMs, true, now + 2 * hourMs};
    std::string errorDesc;
    (void)UserAuthHelper::CheckRedemptionSchedules({openEnded, closed}, errorDesc);
    (void)UserAuthHelper::CheckRedemptionSchedules({closed, openEnded}, errorDesc);
    (void)UserAuthHelper::RedemptionSchedulesToString({openEnded, closed});
}

// End-window legality (R <= E - S), omitted-start and negative-input rejection
// arms, split out to keep the boundary sweep short.
void RunScheduleEndAndNegativeArms(int64_t now, int64_t hourMs)
{
    auto check = [](RedemptionSchedule schedule) {
        std::string errorDesc;
        (void)UserAuthHelper::CheckRedemptionSchedules({schedule}, errorDesc);
    };
    for (int64_t eOffset : {hourMs - 1, hourMs, hourMs + 1}) {
        RedemptionSchedule schedule = {};
        schedule.hasStartTime = true;
        schedule.startTime = now;
        schedule.windowDuration = WINDOW_MS;
        schedule.recurrence = RedemptionRecurrence {hourMs, true, now + eOffset};
        check(schedule);
    }
    // omitted start: E is compared against the check-time instant; INT64_MAX E keeps
    // it legal whatever the clock reads
    RedemptionSchedule fromNow = {};
    fromNow.windowDuration = WINDOW_MS;
    fromNow.recurrence = RedemptionRecurrence {hourMs, true, INT64_MAX};
    check(fromNow);
    RedemptionSchedule negStart = {};
    negStart.hasStartTime = true;
    negStart.startTime = -1;
    negStart.windowDuration = WINDOW_MS;
    check(negStart);
    RedemptionSchedule negEnd = {};
    negEnd.hasStartTime = true;
    negEnd.startTime = now;
    negEnd.windowDuration = WINDOW_MS;
    negEnd.recurrence = RedemptionRecurrence {hourMs, true, -1};
    check(negEnd);
}

void FuzzHelperScheduleBoundaries(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    constexpr int64_t hourMs = 3600000;
    constexpr int64_t maxWindowDuration = 600000;
    const int64_t now = 1000000;
    auto check = [](RedemptionSchedule schedule) {
        std::string errorDesc;
        (void)UserAuthHelper::CheckRedemptionSchedules({schedule}, errorDesc);
    };
    for (int64_t w : {-1, 0, 1, 599999, 600000, 600001}) {
        RedemptionSchedule schedule = {};
        schedule.hasStartTime = true;
        schedule.startTime = now;
        schedule.windowDuration = w;
        check(schedule);
    }
    for (int64_t r : {hourMs - 1, hourMs}) {
        for (int64_t w : {int64_t{539999}, int64_t{540000}, int64_t{540001}, maxWindowDuration}) {
            RedemptionSchedule schedule = {};
            schedule.hasStartTime = true;
            schedule.startTime = now;
            schedule.windowDuration = w;
            schedule.recurrence = RedemptionRecurrence {r, false, 0};
            check(schedule);
        }
    }
    for (int64_t w : {maxWindowDuration, maxWindowDuration + 1}) {
        RedemptionSchedule schedule = {};
        schedule.hasStartTime = true;
        schedule.startTime = now;
        schedule.windowDuration = w;
        schedule.recurrence = RedemptionRecurrence {4000000, false, 0};
        check(schedule);
    }
    RunScheduleEndAndNegativeArms(now, hourMs);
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

void FuzzHelperAuthTypeBoundaries(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    const int32_t types[] = {ALL, PIN, FACE, FINGERPRINT, RECOVERY_KEY, PRIVATE_PIN, TUI_PIN,
        COMPANION_DEVICE, CUSTOM_AUTH, ENTERPRISE_ACCOUNT, INVALID_AUTH_TYPE};
    for (int32_t authType : types) {
        (void)UserAuthHelper::CheckUserAuthType(authType);
        (void)UserAuthHelper::CheckRedemptionScheduleAuthType(static_cast<AuthType>(authType));
    }
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzHelperParamCheck);
IAM_FUZZ_REGISTER(FuzzHelperConvertAllowableDuration);
IAM_FUZZ_REGISTER(FuzzHelperRedemptionScheduleRoundTrip);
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
