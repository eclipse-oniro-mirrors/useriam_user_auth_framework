/*
 * Copyright (C) 2022-2025 Huawei Device Co., Ltd.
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

#include <chrono>
#include <climits>
#include <cstdint>
#include <utility>
#include <gtest/gtest.h>

#include "attributes.h"
#include "auth_common.h"
#include "iam_common_defines.h"
#include "user_auth_helper.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

class UserAuthHelperTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
    }

    void TearDown() override
    {
    }
};

namespace {
constexpr int32_t TEST_UNKNOWN_RESULT_CODE = 9999;
constexpr int32_t TEST_ATL_BELOW_FLOOR = 5000;
constexpr int32_t TEST_ATL_ABOVE_CEILING = 15000;
constexpr int32_t TEST_ATL_FAR_OUT = 50000;
constexpr int64_t MIN_RECURRENCE_INTERVAL_MS = 60LL * 60 * 1000;
constexpr int64_t MAX_WINDOW_DURATION_MS = 10LL * 60 * 1000;
constexpr int64_t ONE_MINUTE_MS = 60LL * 1000;
constexpr int64_t ONE_SECOND_MS = 1000;
// covers any device timezone offset relative to epoch now
constexpr int64_t LOCAL_CLOCK_MARGIN_MS = 24LL * 60 * 60 * 1000;
constexpr int64_t TEST_BASE_MS = 1000;

int64_t GetEpochTimeMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}
} // namespace

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetUtf8CharCount, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetUtf8CharCount(""), 0);
    EXPECT_EQ(UserAuthHelper::GetUtf8CharCount("Hello"), 5);
    EXPECT_EQ(UserAuthHelper::GetUtf8CharCount("你好"), 2);
    EXPECT_EQ(UserAuthHelper::GetUtf8CharCount("Hello你好World"), 12);
    EXPECT_EQ(UserAuthHelper::GetUtf8CharCount("😀😁"), 2);
    EXPECT_EQ(UserAuthHelper::GetUtf8CharCount("\xE2\x28\xA1"), 1);
    EXPECT_EQ(UserAuthHelper::GetUtf8CharCount("\xC2\xA0"), 1);
    EXPECT_EQ(UserAuthHelper::GetUtf8CharCount("\x80"), 1);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV10_001, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(CHECK_PERMISSION_FAILED),
        static_cast<int32_t>(UserAuthResultCode::OHOS_CHECK_PERMISSION_FAILED));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(INVALID_PARAMETERS),
        static_cast<int32_t>(UserAuthResultCode::OHOS_INVALID_PARAM));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(CHECK_SYSTEM_APP_FAILED),
        static_cast<int32_t>(UserAuthResultCode::OHOS_CHECK_SYSTEM_APP_FAILED));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(HARDWARE_NOT_SUPPORTED),
        static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));
    // DEVICE_CAPABILITY_NOT_SUPPORT falls through the generic offset formula,
    // lands out of the V10 range and clamps to GENERAL_ERROR; bindings
    // special-case it before calling in.
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(DEVICE_CAPABILITY_NOT_SUPPORT),
        static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));
}

// ENGINE_UNAVAILABLE (e.g. auth engine not loaded) must map to GENERAL_ERROR.
HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV10EngineUnavailable, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(ENGINE_UNAVAILABLE),
        static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV10_002, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(SUCCESS), static_cast<int32_t>(UserAuthResultCode::SUCCESS));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(FAIL), static_cast<int32_t>(UserAuthResultCode::FAIL));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(GENERAL_ERROR), static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(CANCELED), static_cast<int32_t>(UserAuthResultCode::CANCELED));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(TIMEOUT), static_cast<int32_t>(UserAuthResultCode::TIMEOUT));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(TYPE_NOT_SUPPORT),
        static_cast<int32_t>(UserAuthResultCode::TYPE_NOT_SUPPORT));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(TRUST_LEVEL_NOT_SUPPORT),
        static_cast<int32_t>(UserAuthResultCode::TRUST_LEVEL_NOT_SUPPORT));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(LOCKED), static_cast<int32_t>(UserAuthResultCode::LOCKED));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(NOT_ENROLLED), static_cast<int32_t>(UserAuthResultCode::NOT_ENROLLED));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV10_003, TestSize.Level0)
{
    int32_t overflowResult = INT32_MAX - static_cast<int32_t>(UserAuthResultCode::RESULT_CODE_V10_MIN) + 1;
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(overflowResult),
        static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));

    int32_t outOfRangeResult = 100;
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(outOfRangeResult),
        static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));

    int32_t negativeResult = -1;
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(negativeResult),
        static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));

    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(AUTH_TOKEN_NOT_IN_WINDOW),
        static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(AUTH_TOKEN_CREDENTIAL_INVALID),
        static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV10(AUTH_TOKEN_CALLER_MISMATCH),
        static_cast<int32_t>(UserAuthResultCode::GENERAL_ERROR));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV16_001, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(SUCCESS), UserAuthResultCode::SUCCESS);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(FAIL), UserAuthResultCode::FAIL);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(AUTH_TOKEN_CHECK_FAILED), UserAuthResultCode::AUTH_TOKEN_CHECK_FAILED);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(AUTH_TOKEN_EXPIRED), UserAuthResultCode::AUTH_TOKEN_EXPIRED);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(INVALID_PARAMETERS), UserAuthResultCode::OHOS_INVALID_PARAM);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(CHECK_PERMISSION_FAILED),
        UserAuthResultCode::OHOS_CHECK_PERMISSION_FAILED);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(CHECK_SYSTEM_APP_FAILED),
        UserAuthResultCode::OHOS_CHECK_SYSTEM_APP_FAILED);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV16_002, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(AUTH_TOKEN_NOT_IN_WINDOW), UserAuthResultCode::GENERAL_ERROR);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(AUTH_TOKEN_CREDENTIAL_INVALID), UserAuthResultCode::GENERAL_ERROR);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(AUTH_TOKEN_CALLER_MISMATCH), UserAuthResultCode::GENERAL_ERROR);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV16(TEST_UNKNOWN_RESULT_CODE), UserAuthResultCode::GENERAL_ERROR);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV26_001, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(AUTH_TOKEN_NOT_IN_WINDOW), UserAuthResultCode::AUTH_TOKEN_NOT_IN_WINDOW);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(AUTH_TOKEN_CREDENTIAL_INVALID),
        UserAuthResultCode::AUTH_TOKEN_CREDENTIAL_INVALID);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(AUTH_TOKEN_CALLER_MISMATCH),
        UserAuthResultCode::AUTH_TOKEN_CALLER_MISMATCH);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV26_002, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(SUCCESS), UserAuthResultCode::SUCCESS);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(FAIL), UserAuthResultCode::FAIL);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(AUTH_TOKEN_CHECK_FAILED), UserAuthResultCode::AUTH_TOKEN_CHECK_FAILED);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(AUTH_TOKEN_EXPIRED), UserAuthResultCode::AUTH_TOKEN_EXPIRED);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(INVALID_PARAMETERS), UserAuthResultCode::PARAM_VERIFIED_FAILED);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(TIMEOUT), UserAuthResultCode::GENERAL_ERROR);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(CHECK_PERMISSION_FAILED),
        UserAuthResultCode::OHOS_CHECK_PERMISSION_FAILED);
    EXPECT_EQ(UserAuthHelper::GetResultCodeV26(TEST_UNKNOWN_RESULT_CODE), UserAuthResultCode::GENERAL_ERROR);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV20_001, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV20(INVALID_PARAMETERS),
        static_cast<int32_t>(UserAuthResultCode::PARAM_VERIFIED_FAILED));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV20(REUSE_AUTH_RESULT_FAILED),
        static_cast<int32_t>(UserAuthResultCode::REUSE_AUTH_RESULT_FAILED));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV20_002, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV20(SUCCESS), static_cast<int32_t>(UserAuthResultCode::SUCCESS));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV20(FAIL), static_cast<int32_t>(UserAuthResultCode::FAIL));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV20(CHECK_PERMISSION_FAILED),
        static_cast<int32_t>(UserAuthResultCode::OHOS_CHECK_PERMISSION_FAILED));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV20(CHECK_SYSTEM_APP_FAILED),
        static_cast<int32_t>(UserAuthResultCode::OHOS_CHECK_SYSTEM_APP_FAILED));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV21_001, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV21(TYPE_NOT_SUPPORT),
        static_cast<int32_t>(UserAuthResultCode::TYPE_NOT_SUPPORT));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV21(NOT_ENROLLED), static_cast<int32_t>(UserAuthResultCode::NOT_ENROLLED));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperGetResultCodeV21_002, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::GetResultCodeV21(SUCCESS), static_cast<int32_t>(UserAuthResultCode::SUCCESS));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV21(FAIL), static_cast<int32_t>(UserAuthResultCode::FAIL));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV21(INVALID_PARAMETERS),
        static_cast<int32_t>(UserAuthResultCode::PARAM_VERIFIED_FAILED));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV21(REUSE_AUTH_RESULT_FAILED),
        static_cast<int32_t>(UserAuthResultCode::REUSE_AUTH_RESULT_FAILED));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV21(CHECK_PERMISSION_FAILED),
        static_cast<int32_t>(UserAuthResultCode::OHOS_CHECK_PERMISSION_FAILED));
    EXPECT_EQ(UserAuthHelper::GetResultCodeV21(CHECK_SYSTEM_APP_FAILED),
        static_cast<int32_t>(UserAuthResultCode::OHOS_CHECK_SYSTEM_APP_FAILED));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckUserAuthType_001, TestSize.Level0)
{
    EXPECT_TRUE(UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(AuthType::PIN)));
    EXPECT_TRUE(UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(AuthType::FACE)));
    EXPECT_TRUE(UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(AuthType::FINGERPRINT)));
    EXPECT_TRUE(UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(AuthType::PRIVATE_PIN)));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckUserAuthType_002, TestSize.Level0)
{
    EXPECT_FALSE(UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(AuthType::ALL)));
    EXPECT_TRUE(UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(AuthType::RECOVERY_KEY)));
    EXPECT_FALSE(UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(AuthType::TUI_PIN)));
    EXPECT_TRUE(UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(AuthType::COMPANION_DEVICE)));
    EXPECT_FALSE(UserAuthHelper::CheckUserAuthType(static_cast<int32_t>(AuthType::INVALID_AUTH_TYPE)));
    EXPECT_FALSE(UserAuthHelper::CheckUserAuthType(999));
    EXPECT_FALSE(UserAuthHelper::CheckUserAuthType(-1));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckAuthTrustLevel_001, TestSize.Level0)
{
    EXPECT_TRUE(UserAuthHelper::CheckAuthTrustLevel(static_cast<uint32_t>(AuthTrustLevel::ATL1)));
    EXPECT_TRUE(UserAuthHelper::CheckAuthTrustLevel(static_cast<uint32_t>(AuthTrustLevel::ATL2)));
    EXPECT_TRUE(UserAuthHelper::CheckAuthTrustLevel(static_cast<uint32_t>(AuthTrustLevel::ATL3)));
    EXPECT_TRUE(UserAuthHelper::CheckAuthTrustLevel(static_cast<uint32_t>(AuthTrustLevel::ATL4)));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckAuthTrustLevel_002, TestSize.Level0)
{
    EXPECT_FALSE(UserAuthHelper::CheckAuthTrustLevel(0));
    EXPECT_FALSE(UserAuthHelper::CheckAuthTrustLevel(TEST_ATL_BELOW_FLOOR));
    EXPECT_FALSE(UserAuthHelper::CheckAuthTrustLevel(TEST_ATL_ABOVE_CEILING));
    EXPECT_FALSE(UserAuthHelper::CheckAuthTrustLevel(TEST_ATL_FAR_OUT));
    EXPECT_FALSE(UserAuthHelper::CheckAuthTrustLevel(UINT32_MAX));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckReuseUnlockResult_001, TestSize.Level0)
{
    ReuseUnlockResult validResult;
    validResult.reuseMode = ReuseMode::AUTH_TYPE_RELEVANT;
    validResult.reuseDuration = ONE_MINUTE_MS;
    EXPECT_TRUE(UserAuthHelper::CheckReuseUnlockResult(validResult));

    validResult.reuseMode = ReuseMode::AUTH_TYPE_IRRELEVANT;
    EXPECT_TRUE(UserAuthHelper::CheckReuseUnlockResult(validResult));

    validResult.reuseMode = ReuseMode::CALLER_IRRELEVANT_AUTH_TYPE_RELEVANT;
    EXPECT_TRUE(UserAuthHelper::CheckReuseUnlockResult(validResult));

    validResult.reuseMode = ReuseMode::CALLER_IRRELEVANT_AUTH_TYPE_IRRELEVANT;
    EXPECT_TRUE(UserAuthHelper::CheckReuseUnlockResult(validResult));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckReuseUnlockResult_002, TestSize.Level0)
{
    ReuseUnlockResult invalidResult;
    invalidResult.reuseDuration = ONE_MINUTE_MS;

    invalidResult.reuseMode = static_cast<ReuseMode>(0);
    EXPECT_FALSE(UserAuthHelper::CheckReuseUnlockResult(invalidResult));

    invalidResult.reuseMode = static_cast<ReuseMode>(5);
    EXPECT_FALSE(UserAuthHelper::CheckReuseUnlockResult(invalidResult));

    invalidResult.reuseMode = static_cast<ReuseMode>(100);
    EXPECT_FALSE(UserAuthHelper::CheckReuseUnlockResult(invalidResult));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckReuseUnlockResult_003, TestSize.Level0)
{
    ReuseUnlockResult invalidResult;
    invalidResult.reuseMode = ReuseMode::AUTH_TYPE_RELEVANT;

    invalidResult.reuseDuration = 0;
    EXPECT_FALSE(UserAuthHelper::CheckReuseUnlockResult(invalidResult));

    invalidResult.reuseDuration = MAX_ALLOWABLE_REUSE_DURATION + 1;
    EXPECT_FALSE(UserAuthHelper::CheckReuseUnlockResult(invalidResult));

    invalidResult.reuseDuration = UINT64_MAX;
    EXPECT_FALSE(UserAuthHelper::CheckReuseUnlockResult(invalidResult));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckReuseUnlockResult_004, TestSize.Level0)
{
    ReuseUnlockResult validResult;
    validResult.reuseMode = ReuseMode::AUTH_TYPE_RELEVANT;

    validResult.reuseDuration = 1;
    EXPECT_TRUE(UserAuthHelper::CheckReuseUnlockResult(validResult));

    validResult.reuseDuration = MAX_ALLOWABLE_REUSE_DURATION;
    EXPECT_TRUE(UserAuthHelper::CheckReuseUnlockResult(validResult));

    validResult.reuseDuration = 5 * ONE_MINUTE_MS;
    EXPECT_TRUE(UserAuthHelper::CheckReuseUnlockResult(validResult));
}

static RedemptionSchedule MakeSingleSchedule(int64_t start, int64_t duration)
{
    RedemptionSchedule schedule = {};
    schedule.hasStartTime = true;
    schedule.startTime = start;
    schedule.windowDuration = duration;
    return schedule;
}

static RedemptionSchedule MakeRecurringSchedule(int64_t start, int64_t duration, int64_t interval)
{
    RedemptionSchedule schedule = MakeSingleSchedule(start, duration);
    schedule.recurrence = RedemptionRecurrence {interval, false, 0};
    return schedule;
}

static void ExpectSchedulesRejected(const std::vector<RedemptionSchedule> &schedules, const std::string &fragment)
{
    std::string errorDesc = "untouched";
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules(schedules, errorDesc), INVALID_PARAMETERS);
    EXPECT_EQ(errorDesc.rfind("Parameter error. ", 0), 0u);
    EXPECT_NE(errorDesc.find(fragment), std::string::npos);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules(schedules), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_001, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({}), SUCCESS);

    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ MakeSingleSchedule(TEST_BASE_MS, ONE_MINUTE_MS) }), SUCCESS);

    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules(
        { MakeRecurringSchedule(TEST_BASE_MS, ONE_MINUTE_MS, MIN_RECURRENCE_INTERVAL_MS) }), SUCCESS);

    RedemptionSchedule noStart = MakeRecurringSchedule(0, ONE_MINUTE_MS, MIN_RECURRENCE_INTERVAL_MS);
    noStart.hasStartTime = false;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ noStart }), SUCCESS);
    const int64_t nowEpochTime = GetEpochTimeMs();
    RedemptionSchedule fromNow = MakeRecurringSchedule(0, ONE_MINUTE_MS, MIN_RECURRENCE_INTERVAL_MS);
    fromNow.hasStartTime = false;
    fromNow.recurrence = RedemptionRecurrence {
        MIN_RECURRENCE_INTERVAL_MS, true, nowEpochTime + 2 * MIN_RECURRENCE_INTERVAL_MS + LOCAL_CLOCK_MARGIN_MS };
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ fromNow }), SUCCESS);
    fromNow.recurrence = RedemptionRecurrence {MIN_RECURRENCE_INTERVAL_MS, true, nowEpochTime - LOCAL_CLOCK_MARGIN_MS};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ fromNow }), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_002, TestSize.Level0)
{
    RedemptionSchedule schedule = MakeRecurringSchedule(TEST_BASE_MS, ONE_MINUTE_MS, MIN_RECURRENCE_INTERVAL_MS);
    schedule.recurrence = RedemptionRecurrence {
        MIN_RECURRENCE_INTERVAL_MS, true, TEST_BASE_MS + MIN_RECURRENCE_INTERVAL_MS - 1 };
    std::string errorDesc;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }, errorDesc), INVALID_PARAMETERS);
    EXPECT_NE(errorDesc.find("\"recurrence.interval\" must not exceed the difference"
        " between \"recurrence.endTime\" and \"startTime\"."), std::string::npos);

    schedule.recurrence = RedemptionRecurrence {MIN_RECURRENCE_INTERVAL_MS, true, TEST_BASE_MS};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);

    schedule.recurrence = RedemptionRecurrence {
        MIN_RECURRENCE_INTERVAL_MS, true, TEST_BASE_MS + MIN_RECURRENCE_INTERVAL_MS };
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);
    schedule.recurrence = RedemptionRecurrence {
        MIN_RECURRENCE_INTERVAL_MS, true, TEST_BASE_MS + MIN_RECURRENCE_INTERVAL_MS + 1 };
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_003, TestSize.Level0)
{
    ExpectSchedulesRejected({ MakeSingleSchedule(TEST_BASE_MS, -1) },
        "\"windowDuration\" must be between 1 and 600000.");
    ExpectSchedulesRejected({ MakeSingleSchedule(TEST_BASE_MS, 0) },
        "\"windowDuration\" must be between 1 and 600000.");
    ExpectSchedulesRejected({ MakeSingleSchedule(TEST_BASE_MS, 600001) },
        "\"windowDuration\" must be between 1 and 600000.");
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ MakeSingleSchedule(TEST_BASE_MS, 1) }), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ MakeSingleSchedule(TEST_BASE_MS, 600000) }), SUCCESS);

    ExpectSchedulesRejected({ MakeSingleSchedule(-1, ONE_MINUTE_MS) },
        "\"startTime\" must not be less than 0.");
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_004, TestSize.Level0)
{
    RedemptionSchedule schedule = MakeRecurringSchedule(TEST_BASE_MS, 539999, MIN_RECURRENCE_INTERVAL_MS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);
    schedule.windowDuration = 540000;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);
    schedule.windowDuration = 540001;
    ExpectSchedulesRejected({ schedule },
        "\"windowDuration\" must not be greater than 15% of \"recurrence.interval\".");

    schedule.recurrence = RedemptionRecurrence {4000000, false, 0};
    schedule.windowDuration = 600000;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);
    schedule.windowDuration = 600001;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);

    schedule.recurrence = RedemptionRecurrence {MIN_RECURRENCE_INTERVAL_MS + 1, false, 0};
    schedule.windowDuration = 540000;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);
    schedule.windowDuration = 540001;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_005, TestSize.Level0)
{
    RedemptionSchedule schedule = MakeRecurringSchedule(TEST_BASE_MS, 1, MIN_RECURRENCE_INTERVAL_MS - 1);
    std::string errorDesc;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }, errorDesc), INVALID_PARAMETERS);
    EXPECT_NE(errorDesc.find("\"recurrence.interval\" must not be less than 3600000."), std::string::npos);

    const std::pair<int64_t, int64_t> widthTable[] = {
        {MIN_RECURRENCE_INTERVAL_MS + 1, 540000},
        {MIN_RECURRENCE_INTERVAL_MS + 4, 540000},
        {MIN_RECURRENCE_INTERVAL_MS + 7, 540001},
        {3999999, 599999},
        {4000000, 600000},
    };
    for (const auto &entry : widthTable) {
        RedemptionSchedule item = MakeRecurringSchedule(TEST_BASE_MS, entry.second, entry.first);
        EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ item }), SUCCESS) << entry.first;
        item.windowDuration = entry.second + 1;
        EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ item }), INVALID_PARAMETERS) << entry.first;
    }
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules(
        { MakeRecurringSchedule(TEST_BASE_MS, MAX_WINDOW_DURATION_MS, INT64_MAX) }), SUCCESS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_006, TestSize.Level0)
{
    // interval at and below the floor (W = 1 keeps the ratio leg quiet)
    RedemptionSchedule schedule = MakeRecurringSchedule(TEST_BASE_MS, 1, MIN_RECURRENCE_INTERVAL_MS - 1);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);
    schedule.recurrence = RedemptionRecurrence {MIN_RECURRENCE_INTERVAL_MS, false, 0};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);

    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ MakeSingleSchedule(TEST_BASE_MS, 1) }), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ MakeSingleSchedule(TEST_BASE_MS, 600000) }), SUCCESS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_007, TestSize.Level0)
{
    RedemptionSchedule schedule = MakeSingleSchedule(INT64_MIN, ONE_MINUTE_MS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);

    schedule.startTime = 0;
    schedule.recurrence = RedemptionRecurrence {MIN_RECURRENCE_INTERVAL_MS, true, INT64_MAX};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);

    schedule.startTime = INT64_MAX;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_008, TestSize.Level0)
{
    RedemptionSchedule schedule = MakeRecurringSchedule(TEST_BASE_MS, ONE_MINUTE_MS, MIN_RECURRENCE_INTERVAL_MS);
    schedule.recurrence = RedemptionRecurrence {MIN_RECURRENCE_INTERVAL_MS, true, -1};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);

    schedule.recurrence = RedemptionRecurrence {MIN_RECURRENCE_INTERVAL_MS, false, 0};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_009, TestSize.Level0)
{
    // startTime is prechecked against the current local wall clock when omitted; the
    // check is re-run against the real issuance time by the engine
    const int64_t nowEpochTime = GetEpochTimeMs();
    RedemptionSchedule schedule = MakeRecurringSchedule(0, ONE_MINUTE_MS, MIN_RECURRENCE_INTERVAL_MS);
    schedule.hasStartTime = false;
    // the success arm keeps a full extra interval of margin so a clock tick between
    // the test read and the check read cannot push E - S below R
    schedule.recurrence = RedemptionRecurrence {
        MIN_RECURRENCE_INTERVAL_MS, true, nowEpochTime + 2 * MIN_RECURRENCE_INTERVAL_MS + LOCAL_CLOCK_MARGIN_MS };
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), SUCCESS);
    schedule.recurrence = RedemptionRecurrence {
        MIN_RECURRENCE_INTERVAL_MS, true, nowEpochTime - LOCAL_CLOCK_MARGIN_MS };
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);
    schedule.recurrence = RedemptionRecurrence {
        MIN_RECURRENCE_INTERVAL_MS, true, nowEpochTime - LOCAL_CLOCK_MARGIN_MS - ONE_SECOND_MS };
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedules_010, TestSize.Level0)
{
    RedemptionSchedule ghostStart = MakeSingleSchedule(-1, ONE_MINUTE_MS);
    ghostStart.hasStartTime = false;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ ghostStart }), SUCCESS);

    RedemptionSchedule ghostEnd = MakeRecurringSchedule(TEST_BASE_MS, ONE_MINUTE_MS, MIN_RECURRENCE_INTERVAL_MS);
    ghostEnd.recurrence = RedemptionRecurrence {MIN_RECURRENCE_INTERVAL_MS, false, -1};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ ghostEnd }), SUCCESS);

    RedemptionSchedule schedule = MakeSingleSchedule(0, 0);
    schedule.hasStartTime = false;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);

    schedule = MakeSingleSchedule(TEST_BASE_MS, ONE_MINUTE_MS);
    schedule.recurrence = RedemptionRecurrence {-1, false, 0};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ schedule }), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckAuthTokenParam_001, TestSize.Level0)
{
    EXPECT_FALSE(UserAuthHelper::CheckAuthTokenParam({}));

    std::vector<uint8_t> token(MAX_AUTH_TOKEN_LEN, 1);
    EXPECT_TRUE(UserAuthHelper::CheckAuthTokenParam(token));

    token.resize(MAX_AUTH_TOKEN_LEN + 1);
    EXPECT_FALSE(UserAuthHelper::CheckAuthTokenParam(token));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckChallengeParam_001, TestSize.Level0)
{
    EXPECT_TRUE(UserAuthHelper::CheckChallengeParam({}));

    std::vector<uint8_t> challenge(MAX_CHALLENG_LEN, 1);
    EXPECT_TRUE(UserAuthHelper::CheckChallengeParam(challenge));

    challenge.resize(MAX_CHALLENG_LEN + 1);
    EXPECT_FALSE(UserAuthHelper::CheckChallengeParam(challenge));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperRedemptionScheduleAttr_001, TestSize.Level0)
{
    Attributes extraInfo;
    RedemptionSchedule schedule = MakeRecurringSchedule(TEST_BASE_MS, 300, 500);
    schedule.recurrence = RedemptionRecurrence {500, true, TEST_BASE_MS * 2};
    EXPECT_TRUE(UserAuthHelper::SetRedemptionSchedulesAttr({ schedule }, extraInfo));

    std::vector<RedemptionSchedule> decoded;
    EXPECT_TRUE(UserAuthHelper::GetRedemptionSchedulesAttr(extraInfo, decoded));
    ASSERT_EQ(decoded.size(), 1u);
    EXPECT_TRUE(decoded[0].hasStartTime);
    EXPECT_EQ(decoded[0].startTime, 1000);
    EXPECT_EQ(decoded[0].windowDuration, 300);
    ASSERT_TRUE(decoded[0].recurrence.has_value());
    EXPECT_EQ(decoded[0].recurrence->interval, 500);
    EXPECT_TRUE(decoded[0].recurrence->hasEndTime);
    EXPECT_EQ(decoded[0].recurrence->endTime, 2000);

    RedemptionSchedule openEnded = MakeRecurringSchedule(TEST_BASE_MS, 300, 500);
    Attributes openEndedInfo;
    EXPECT_TRUE(UserAuthHelper::SetRedemptionSchedulesAttr({ openEnded }, openEndedInfo));
    EXPECT_TRUE(UserAuthHelper::GetRedemptionSchedulesAttr(openEndedInfo, decoded));
    ASSERT_TRUE(decoded[0].recurrence.has_value());
    EXPECT_FALSE(decoded[0].recurrence->hasEndTime);

    RedemptionSchedule noStart = MakeRecurringSchedule(0, 300, 500);
    noStart.hasStartTime = false;
    Attributes noStartInfo;
    EXPECT_TRUE(UserAuthHelper::SetRedemptionSchedulesAttr({ noStart }, noStartInfo));
    EXPECT_TRUE(UserAuthHelper::GetRedemptionSchedulesAttr(noStartInfo, decoded));
    EXPECT_FALSE(decoded[0].hasStartTime);

    Attributes emptyInfo;
    EXPECT_TRUE(UserAuthHelper::SetRedemptionSchedulesAttr({}, emptyInfo));
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(emptyInfo, decoded));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperRedemptionScheduleAttr_004, TestSize.Level0)
{
    const auto makeScheduleList = [](Attributes &attr) {
        std::vector<Attributes> list;
        list.push_back(Attributes(attr.Serialize()));
        return list;
    };
    std::vector<uint8_t> rawValue = { 1, 2, 3 };
    std::vector<RedemptionSchedule> decoded;
    const auto makeSingleItemList = [makeScheduleList](Attributes &item) {
        Attributes info;
        EXPECT_TRUE(info.SetAttributesArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULES, makeScheduleList(item)));
        return info;
    };
    // a wrongly typed value fails the whole list decode; every other field stays
    // valid so the decode reaches the mis-typed key instead of an earlier guard
    Attributes badStart;
    ASSERT_TRUE(badStart.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_WINDOW_DURATION, 60000));
    ASSERT_TRUE(badStart.SetUint8ArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULE_START_TIME, rawValue));
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(makeSingleItemList(badStart), decoded));

    Attributes badDuration;
    ASSERT_TRUE(badDuration.SetUint8ArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULE_WINDOW_DURATION, rawValue));
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(makeSingleItemList(badDuration), decoded));

    Attributes badInterval;
    ASSERT_TRUE(badInterval.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_WINDOW_DURATION, 60000));
    ASSERT_TRUE(badInterval.SetUint8ArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_INTERVAL, rawValue));
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(makeSingleItemList(badInterval), decoded));

    Attributes badEnd;
    ASSERT_TRUE(badEnd.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_WINDOW_DURATION, 60000));
    ASSERT_TRUE(badEnd.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_INTERVAL,
        MIN_RECURRENCE_INTERVAL_MS));
    ASSERT_TRUE(badEnd.SetUint8ArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_END_TIME, rawValue));
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(makeSingleItemList(badEnd), decoded));

    Attributes noDurationItem;
    ASSERT_TRUE(noDurationItem.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_START_TIME, TEST_BASE_MS));
    Attributes noDurationInfo;
    ASSERT_TRUE(noDurationInfo.SetAttributesArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULES,
        makeScheduleList(noDurationItem)));
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(noDurationInfo, decoded));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedulesList001, TestSize.Level0)
{
    const std::string countDesc = "The number of elements in \"tokenRedemptionSchedules\" must be between "
                                  "1 and " +
        std::to_string(MAX_REDEMPTION_SCHEDULE_COUNT) + ".";

    // an empty list means the schedule is not set; the count rule rejects only
    // oversized lists
    std::string errorDesc;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({}, errorDesc), SUCCESS);
    EXPECT_TRUE(errorDesc.empty());
    // the SDK declaration bounds the list at 5
    EXPECT_EQ(MAX_REDEMPTION_SCHEDULE_COUNT, 5u);
    std::vector<RedemptionSchedule> tooMany(MAX_REDEMPTION_SCHEDULE_COUNT + 1, MakeSingleSchedule(1, 500));
    ExpectSchedulesRejected(tooMany, countDesc);
    std::vector<RedemptionSchedule> maxSchedules;
    for (size_t i = 0; i < MAX_REDEMPTION_SCHEDULE_COUNT; i++) {
        maxSchedules.push_back(MakeSingleSchedule(static_cast<int64_t>(i) * 1000, 500));
    }
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules(maxSchedules), SUCCESS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionSchedulesList002, TestSize.Level0)
{
    constexpr int64_t minuteMs = ONE_MINUTE_MS;
    constexpr int64_t hourMs = 60 * minuteMs;

    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules(
        { MakeSingleSchedule(1000, 500), MakeSingleSchedule(1000, 500) }), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules(
        { MakeSingleSchedule(3000, 500), MakeSingleSchedule(1000, 500) }), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules(
        { MakeSingleSchedule(1000, 4000), MakeSingleSchedule(1000, 500) }), SUCCESS);

    RedemptionSchedule openEnded = MakeRecurringSchedule(1000, minuteMs, hourMs);
    RedemptionSchedule withEnd = openEnded;
    withEnd.recurrence = RedemptionRecurrence {hourMs, true, 1000 + hourMs};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ openEnded, withEnd }), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ withEnd, openEnded }), SUCCESS);
    RedemptionSchedule shortSpan = openEnded;
    shortSpan.recurrence = RedemptionRecurrence {hourMs, true, 9000};
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ shortSpan }), INVALID_PARAMETERS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ openEnded, shortSpan }), INVALID_PARAMETERS);

    RedemptionSchedule fromNow = MakeRecurringSchedule(0, minuteMs, hourMs);
    fromNow.hasStartTime = false;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules(
        { MakeSingleSchedule(1000, 500), fromNow }), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionSchedules({ fromNow }), SUCCESS);

    ExpectSchedulesRejected({ MakeSingleSchedule(2000, 0), MakeSingleSchedule(1000, 500) },
        "\"windowDuration\" must be between 1 and 600000.");
    ExpectSchedulesRejected({ MakeSingleSchedule(-1, 500), MakeSingleSchedule(1000, 0) },
        "\"startTime\" must not be less than 0.");
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionScheduleCount001, TestSize.Level0)
{
    std::string errorDesc;
    EXPECT_EQ(UserAuthHelper::CheckRedemptionScheduleCount(1, errorDesc), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckRedemptionScheduleCount(MAX_REDEMPTION_SCHEDULE_COUNT, errorDesc), SUCCESS);

    EXPECT_EQ(UserAuthHelper::CheckRedemptionScheduleCount(0, errorDesc), INVALID_PARAMETERS);
    EXPECT_NE(errorDesc.find("between 1 and " + std::to_string(MAX_REDEMPTION_SCHEDULE_COUNT)),
        std::string::npos);

    EXPECT_EQ(UserAuthHelper::CheckRedemptionScheduleCount(MAX_REDEMPTION_SCHEDULE_COUNT + 1, errorDesc),
        INVALID_PARAMETERS);
    EXPECT_NE(errorDesc.find("\"tokenRedemptionSchedules\""), std::string::npos);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperRedemptionScheduleAttr_002, TestSize.Level0)
{
    RedemptionSchedule first = MakeSingleSchedule(1000, 60000);
    RedemptionSchedule second = MakeSingleSchedule(3000, 60000);
    second.hasStartTime = false;
    RedemptionSchedule third = MakeRecurringSchedule(0, MAX_WINDOW_DURATION_MS, MIN_RECURRENCE_INTERVAL_MS);
    third.hasStartTime = false;

    Attributes attrs;
    EXPECT_TRUE(UserAuthHelper::SetRedemptionSchedulesAttr({}, attrs));
    std::vector<RedemptionSchedule> decoded = { first };
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(attrs, decoded));
    EXPECT_TRUE(decoded.empty());

    EXPECT_TRUE(UserAuthHelper::SetRedemptionSchedulesAttr({ first, second, third }, attrs));
    EXPECT_TRUE(UserAuthHelper::GetRedemptionSchedulesAttr(attrs, decoded));
    ASSERT_EQ(decoded.size(), 3u);
    EXPECT_TRUE(decoded[0].hasStartTime);
    EXPECT_EQ(decoded[0].startTime, 1000);
    EXPECT_EQ(decoded[0].windowDuration, 60000);
    EXPECT_FALSE(decoded[0].recurrence.has_value());
    EXPECT_FALSE(decoded[1].hasStartTime);
    EXPECT_EQ(decoded[1].windowDuration, 60000);
    EXPECT_FALSE(decoded[2].hasStartTime);
    ASSERT_TRUE(decoded[2].recurrence.has_value());
    EXPECT_EQ(decoded[2].recurrence->interval, MIN_RECURRENCE_INTERVAL_MS);
    EXPECT_FALSE(decoded[2].recurrence->hasEndTime);
    EXPECT_EQ(decoded[2].windowDuration, MAX_WINDOW_DURATION_MS);

    Attributes firstItem;
    ASSERT_TRUE(UserAuthHelper::RedemptionScheduleToAttr(first, firstItem));
    Attributes malformedItem;
    ASSERT_TRUE(malformedItem.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_START_TIME, 3000));
    std::vector<Attributes> mixedList;
    mixedList.push_back(Attributes(firstItem.Serialize()));
    mixedList.push_back(Attributes(malformedItem.Serialize()));
    EXPECT_TRUE(attrs.SetAttributesArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULES, mixedList));
    decoded = { first };
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(attrs, decoded));
    EXPECT_TRUE(decoded.empty());
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperRedemptionScheduleAttr_003, TestSize.Level0)
{
    RedemptionSchedule first = MakeSingleSchedule(1000, 60000);
    Attributes firstItem;
    ASSERT_TRUE(UserAuthHelper::RedemptionScheduleToAttr(first, firstItem));

    // an endTime without an interval is unpaired and fails the whole list
    // (windowDuration stays valid so the decode reaches the unpaired check)
    Attributes loneEndItem;
    ASSERT_TRUE(loneEndItem.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_WINDOW_DURATION, 60000));
    ASSERT_TRUE(loneEndItem.SetInt64Value(Attributes::ATTR_REDEMPTION_SCHEDULE_RECURRENCE_END_TIME, 2000));
    std::vector<Attributes> list;
    list.push_back(Attributes(firstItem.Serialize()));
    list.push_back(Attributes(loneEndItem.Serialize()));
    Attributes attrs;
    ASSERT_TRUE(attrs.SetAttributesArrayValue(Attributes::ATTR_REDEMPTION_SCHEDULES, list));
    std::vector<RedemptionSchedule> decoded = { first };
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(attrs, decoded));
    EXPECT_TRUE(decoded.empty());

    std::vector<RedemptionSchedule> schedules(MAX_REDEMPTION_SCHEDULE_COUNT, first);
    ASSERT_TRUE(UserAuthHelper::SetRedemptionSchedulesAttr(schedules, attrs));
    EXPECT_TRUE(UserAuthHelper::GetRedemptionSchedulesAttr(attrs, decoded));
    ASSERT_EQ(decoded.size(), MAX_REDEMPTION_SCHEDULE_COUNT);

    schedules.push_back(first);
    ASSERT_TRUE(UserAuthHelper::SetRedemptionSchedulesAttr(schedules, attrs));
    decoded = { first };
    EXPECT_FALSE(UserAuthHelper::GetRedemptionSchedulesAttr(attrs, decoded));
    EXPECT_TRUE(decoded.empty());
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperRedemptionScheduleToString001, TestSize.Level0)
{
    RedemptionSchedule first = MakeSingleSchedule(1000, 60000);
    RedemptionSchedule second = MakeSingleSchedule(3000, 60000);
    second.hasStartTime = false;
    RedemptionSchedule third = MakeRecurringSchedule(0, MAX_WINDOW_DURATION_MS, MIN_RECURRENCE_INTERVAL_MS);
    third.hasStartTime = false;
    third.recurrence = RedemptionRecurrence {MIN_RECURRENCE_INTERVAL_MS, true, 2000};

    std::string text = UserAuthHelper::RedemptionSchedulesToString({ first, second, third });
    EXPECT_EQ(text.rfind("count:3 [startTime:1000 windowDuration:60000 recurrence:none]", 0), 0u);
    EXPECT_NE(text.find("[startTime:unset windowDuration:60000 recurrence:none]"), std::string::npos);
    EXPECT_NE(text.find(
        "[startTime:unset windowDuration:600000 recurrence:{interval:3600000, endTime:2000}]"),
        std::string::npos);
    EXPECT_EQ(UserAuthHelper::RedemptionSchedulesToString(std::vector<RedemptionSchedule> {}), "not set");
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckRedemptionScheduleAuthType_001, TestSize.Level0)
{
    EXPECT_TRUE(UserAuthHelper::CheckRedemptionScheduleAuthType(PIN));
    EXPECT_TRUE(UserAuthHelper::CheckRedemptionScheduleAuthType(FACE));
    EXPECT_TRUE(UserAuthHelper::CheckRedemptionScheduleAuthType(FINGERPRINT));
    EXPECT_TRUE(UserAuthHelper::CheckRedemptionScheduleAuthType(COMPANION_DEVICE));

    for (AuthType authType :
        { ALL, INVALID_AUTH_TYPE, RECOVERY_KEY, PRIVATE_PIN, TUI_PIN, CUSTOM_AUTH, ENTERPRISE_ACCOUNT }) {
        EXPECT_FALSE(UserAuthHelper::CheckRedemptionScheduleAuthType(authType)) << "authType:" << authType;
    }
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperIsSystemApiCallerDoesNotThrow, TestSize.Level0)
{
    // verdict depends on the test process token type; only require it to evaluate
    // cleanly
    EXPECT_NO_THROW(static_cast<void>(UserAuthHelper::IsSystemApiCaller()));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS