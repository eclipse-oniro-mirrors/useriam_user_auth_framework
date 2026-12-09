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
#include <ctime>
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
constexpr int64_t MIN_REPEAT_INTERVAL_MS = 60LL * 60 * 1000; // 1h
constexpr int64_t MAX_WINDOW_DURATION_MS = 10LL * 60 * 1000; // 10min
constexpr int64_t ONE_MINUTE_MS = 60LL * 1000;               // 1min
constexpr int64_t ONE_SECOND_MS = 1000;
constexpr int64_t TEST_BASE_MS = 1000;
constexpr int64_t TOKEN_SCHEDULE_WINDOW_RATIO_PERCENT = 15;

int64_t GetLocalWallClockTimeMs()
{
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const std::time_t seconds = std::chrono::duration_cast<std::chrono::seconds>(now).count();
    std::tm localTime {};
    EXPECT_NE(localtime_r(&seconds, &localTime), nullptr);
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count() + localTime.tm_gmtoff * 1000LL;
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

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_001, TestSize.Level0)
{
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({}), SUCCESS);

    TokenSchedule singleWindow;
    singleWindow.hasValidStartTime = true;
    singleWindow.validStartTime = TEST_BASE_MS;
    singleWindow.hasValidEndTime = true;
    singleWindow.validEndTime = TEST_BASE_MS + 2LL * 60 * 60 * 1000; // 2h span
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ singleWindow }), SUCCESS);

    TokenSchedule windowed = singleWindow;
    RedemptionWindow window;
    window.repeatInterval = 2LL * 60 * 60 * 1000; // R == span
    window.windowDuration = 2LL * 60 * 1000;
    windowed.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ windowed }), SUCCESS);

    window.windowDuration = 300;
    windowed.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ windowed }), SUCCESS);

    // unset start = from issuance (checked against now); windowless schedule
    // requires validEndTime (span must exist) and caps the span at 24h; omitting
    // the end is only allowed with windowConfig
    const int64_t nowWallTime = GetLocalWallClockTimeMs();
    TokenSchedule openEnded;
    openEnded.hasValidEndTime = true;
    openEnded.validEndTime = nowWallTime + ONE_MINUTE_MS;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ openEnded }), SUCCESS);
    openEnded.validEndTime = nowWallTime;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ openEnded }), INVALID_PARAMETERS);
    openEnded.validEndTime = nowWallTime + 24LL * 60 * 60 * 1000; // 24h upper bound (inclusive)
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ openEnded }), SUCCESS);
    openEnded.validEndTime = nowWallTime + 24LL * 60 * 60 * 1000 + ONE_SECOND_MS; // margin against clock reads
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ openEnded }), INVALID_PARAMETERS);
    openEnded.hasValidEndTime = false;
    openEnded.hasValidStartTime = true;
    openEnded.validStartTime = TEST_BASE_MS;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ openEnded }), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_002, TestSize.Level0)
{
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = TEST_BASE_MS * 2;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = TEST_BASE_MS * 2;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    schedule.validEndTime = TEST_BASE_MS;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_003, TestSize.Level0)
{
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = 0;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = 365LL * 24 * 60 * 60 * 1000;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    // with windowConfig the 24h span cap does not apply (repeatInterval == span
    // is allowed)
    RedemptionWindow window;
    window.repeatInterval = 365LL * 24 * 60 * 60 * 1000;
    window.windowDuration = MAX_WINDOW_DURATION_MS - 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);
    schedule.hasValidEndTime = false;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_004, TestSize.Level0)
{
    constexpr int64_t dayInterval = 24LL * 60 * 60 * 1000; // 24h
    constexpr int64_t twoHours = 2LL * 60 * 60 * 1000;
    constexpr int64_t twentyFiveHours = dayInterval + MIN_REPEAT_INTERVAL_MS; // 25h
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = TEST_BASE_MS;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = TEST_BASE_MS * 2;
    RedemptionWindow window;
    window.repeatInterval = 0;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    window.repeatInterval = MIN_REPEAT_INTERVAL_MS - 1;
    window.windowDuration = 0;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    window.repeatInterval = MIN_REPEAT_INTERVAL_MS;
    window.windowDuration = 0;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    window.windowDuration = MIN_REPEAT_INTERVAL_MS + 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    // span = 2h keeps the span rule quiet (span >= R = 1h) while the ratio leg is
    // exercised
    schedule.validEndTime = TEST_BASE_MS + twoHours;

    // R = 1h: the cap is the ratio leg, 15% of R = 540000 (9min), and equality is
    // allowed
    window.windowDuration = 539999;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    window.windowDuration = 540000;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    window.windowDuration = 540001;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    // R = 24h with span = 25h: 15% of R exceeds 10min, so only repeatInterval and
    // 10min bound the window
    schedule.validEndTime = TEST_BASE_MS + twentyFiveHours;
    window.repeatInterval = dayInterval;
    window.windowDuration = 1000 * TOKEN_SCHEDULE_WINDOW_RATIO_PERCENT / 100;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    window.windowDuration = 1000 * TOKEN_SCHEDULE_WINDOW_RATIO_PERCENT / 100 + 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    // span does not bound the window: 6min + 1 still passes
    window.windowDuration = 6LL * 60 * 1000;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    window.windowDuration = 6LL * 60 * 1000 + 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_010, TestSize.Level0)
{
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = -1000;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    schedule.validStartTime = 1000;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = -500;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    schedule.validEndTime = 1000 + ONE_MINUTE_MS;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedulesWindow001, TestSize.Level0)
{
    constexpr int64_t twoHours = 2LL * 60 * 60 * 1000;
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = TEST_BASE_MS;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = TEST_BASE_MS * 2;
    RedemptionWindow window;

    // R = 2h: 15% of R exceeds 10min, so only the absolute leg bounds the window,
    // and it accepts 10min exactly
    schedule.validEndTime = TEST_BASE_MS + twoHours;
    window.repeatInterval = twoHours;
    window.windowDuration = MAX_WINDOW_DURATION_MS - 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    window.windowDuration = MAX_WINDOW_DURATION_MS;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    window.windowDuration = MAX_WINDOW_DURATION_MS + 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    // 15% of 4000001 first exceeds 600000: the absolute leg bounds the window.
    // The span stays 2h, above R, so the span rule (R must not exceed the span)
    // stays quiet.
    window.repeatInterval = 4000001;
    window.windowDuration = MAX_WINDOW_DURATION_MS - 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    window.windowDuration = MAX_WINDOW_DURATION_MS;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    // 15% of 4000000 equals 600000: both legs accept 600000 and reject 600001
    window.repeatInterval = 4000000;
    window.windowDuration = MAX_WINDOW_DURATION_MS - 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    window.windowDuration = MAX_WINDOW_DURATION_MS;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    window.windowDuration = MAX_WINDOW_DURATION_MS + 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_005, TestSize.Level0)
{
    constexpr int64_t twentyFiveHours = 25LL * 60 * 60 * 1000; // 25h
    constexpr int64_t twentySixHours = 26LL * 60 * 60 * 1000;  // 26h
    // repeatInterval must not exceed the schedule span
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = 0;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = twentyFiveHours;
    RedemptionWindow window;
    window.repeatInterval = MIN_REPEAT_INTERVAL_MS;
    window.windowDuration = ONE_MINUTE_MS;
    schedule.windowConfig = window;
    std::string errorDesc;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), SUCCESS);
    EXPECT_TRUE(errorDesc.empty());

    window.repeatInterval = twentyFiveHours;
    window.windowDuration = 2LL * 60 * 1000;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), SUCCESS);
    EXPECT_TRUE(errorDesc.empty());

    // repeatInterval beyond the span is rejected
    window.repeatInterval = twentySixHours;
    window.windowDuration = ONE_MINUTE_MS; // 1min keeps the duty-cycle cap quiet
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);
    EXPECT_NE(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), SUCCESS);
    EXPECT_NE(errorDesc.find("\"repeatInterval\" must not exceed the difference "
                             "between \"validEndTime\" and "
                             "\"validStartTime\"."),
        std::string::npos);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_006, TestSize.Level0)
{
    // without windowConfig the schedule is a single window capped at 24 hours
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = TEST_BASE_MS;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = TEST_BASE_MS + MAX_WINDOW_DURATION_MS;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    schedule.validEndTime = 1000 + 24LL * 60 * 60 * 1000; // 24h upper bound (inclusive)
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);

    schedule.validEndTime = TEST_BASE_MS + 24LL * 60 * 60 * 1000 + 1;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_007, TestSize.Level0)
{
    // both ends are caller-provided int64; negative values are rejected outright
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = INT64_MIN;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = INT64_MAX;

    // windowless: rejected by the non-negative rule
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    schedule.validStartTime = -1;
    schedule.validEndTime = INT64_MAX;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    schedule.validStartTime = 0;
    schedule.validEndTime = INT64_MAX;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), INVALID_PARAMETERS);

    // windowed: the largest span (INT64_MAX) still accepts R = 1h (R <= span)
    RedemptionWindow window;
    window.repeatInterval = MIN_REPEAT_INTERVAL_MS;
    window.windowDuration = ONE_MINUTE_MS;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }), SUCCESS);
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

HWTEST_F(UserAuthHelperTest, UserAuthHelperTokenScheduleAttr_001, TestSize.Level0)
{
    Attributes extraInfo;
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = TEST_BASE_MS;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = TEST_BASE_MS * 2;
    RedemptionWindow window;
    window.repeatInterval = 500;
    window.windowDuration = 300;
    schedule.windowConfig = window;
    EXPECT_TRUE(UserAuthHelper::SetTokenSchedulesAttr({ schedule }, extraInfo));

    std::vector<TokenSchedule> decoded;
    EXPECT_TRUE(UserAuthHelper::GetTokenSchedulesAttr(extraInfo, decoded));
    ASSERT_EQ(decoded.size(), 1u);
    EXPECT_TRUE(decoded[0].hasValidStartTime);
    EXPECT_EQ(decoded[0].validStartTime, 1000);
    EXPECT_TRUE(decoded[0].hasValidEndTime);
    EXPECT_EQ(decoded[0].validEndTime, 2000);
    ASSERT_TRUE(decoded[0].windowConfig.has_value());
    EXPECT_EQ(decoded[0].windowConfig->repeatInterval, 500);
    EXPECT_EQ(decoded[0].windowConfig->windowDuration, 300);

    TokenSchedule singleWindow;
    singleWindow.hasValidStartTime = true;
    singleWindow.validStartTime = TEST_BASE_MS;
    singleWindow.hasValidEndTime = true;
    singleWindow.validEndTime = 2000;
    Attributes singleInfo;
    EXPECT_TRUE(UserAuthHelper::SetTokenSchedulesAttr({ singleWindow }, singleInfo));
    EXPECT_TRUE(UserAuthHelper::GetTokenSchedulesAttr(singleInfo, decoded));
    EXPECT_FALSE(decoded[0].windowConfig.has_value());

    // optional start/end: only windowConfig is declared, start means issuance and
    // end means no limit
    TokenSchedule windowOnly;
    windowOnly.windowConfig = window;
    Attributes windowOnlyInfo;
    EXPECT_TRUE(UserAuthHelper::SetTokenSchedulesAttr({ windowOnly }, windowOnlyInfo));
    EXPECT_TRUE(UserAuthHelper::GetTokenSchedulesAttr(windowOnlyInfo, decoded));
    EXPECT_FALSE(decoded[0].hasValidStartTime);
    EXPECT_FALSE(decoded[0].hasValidEndTime);
    ASSERT_TRUE(decoded[0].windowConfig.has_value());

    Attributes emptyInfo;
    EXPECT_TRUE(UserAuthHelper::SetTokenSchedulesAttr({}, emptyInfo));
    EXPECT_FALSE(UserAuthHelper::GetTokenSchedulesAttr(emptyInfo, decoded));
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperTokenScheduleAttr_004, TestSize.Level0)
{
    const auto makeScheduleList = [](Attributes &attr) {
        std::vector<Attributes> list;
        list.push_back(Attributes(attr.Serialize()));
        return list;
    };
    std::vector<uint8_t> rawValue = { 1, 2, 3 };
    std::vector<TokenSchedule> decoded;
    Attributes badEndItem;
    ASSERT_TRUE(badEndItem.SetUint8ArrayValue(Attributes::ATTR_TOKEN_SCHEDULE_VALID_END, rawValue));
    Attributes badEndInfo;
    ASSERT_TRUE(badEndInfo.SetAttributesArrayValue(Attributes::ATTR_TOKEN_SCHEDULES, makeScheduleList(badEndItem)));
    EXPECT_FALSE(UserAuthHelper::GetTokenSchedulesAttr(badEndInfo, decoded));

    Attributes badStartItem;
    ASSERT_TRUE(badStartItem.SetUint8ArrayValue(Attributes::ATTR_TOKEN_SCHEDULE_VALID_START, rawValue));
    Attributes badStartInfo;
    ASSERT_TRUE(badStartInfo.SetAttributesArrayValue(Attributes::ATTR_TOKEN_SCHEDULES, makeScheduleList(badStartItem)));
    EXPECT_FALSE(UserAuthHelper::GetTokenSchedulesAttr(badStartInfo, decoded));

    // a legal empty schedule object is still decodable
    Attributes emptyItem;
    Attributes emptyItemInfo;
    ASSERT_TRUE(emptyItemInfo.SetAttributesArrayValue(Attributes::ATTR_TOKEN_SCHEDULES, makeScheduleList(emptyItem)));
    ASSERT_TRUE(UserAuthHelper::GetTokenSchedulesAttr(emptyItemInfo, decoded));
    ASSERT_EQ(decoded.size(), 1u);
    EXPECT_FALSE(decoded[0].hasValidStartTime);
    EXPECT_FALSE(decoded[0].hasValidEndTime);
    EXPECT_FALSE(decoded[0].windowConfig.has_value());
}

static TokenSchedule MakeScheduleWithTimes(int64_t start, int64_t end)
{
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = start;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = end;
    return schedule;
}

static TokenSchedule MakeOpenEndedSchedule(int64_t start)
{
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = start;
    return schedule;
}

static void ExpectTokenSchedulesRejected(const std::vector<TokenSchedule> &schedules, const std::string &fragment)
{
    std::string errorDesc = "untouched";
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules(schedules, errorDesc), INVALID_PARAMETERS);
    EXPECT_EQ(errorDesc.rfind("Parameter error. ", 0), 0u);
    EXPECT_NE(errorDesc.find(fragment), std::string::npos);
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules(schedules), INVALID_PARAMETERS);
}

static void ExpectWindowlessRequiresValidEnd(const RedemptionWindow &openWin)
{
    const std::string endRequiredDesc = "must be specified when \"windowConfig\" is omitted.";
    TokenSchedule openWindowed = MakeOpenEndedSchedule(1000);
    openWindowed.windowConfig = openWin;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ MakeScheduleWithTimes(1000, 2000), openWindowed }), SUCCESS);
    TokenSchedule openWindowedMid = MakeOpenEndedSchedule(2000);
    openWindowedMid.windowConfig = openWin;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ openWindowed, openWindowedMid, MakeScheduleWithTimes(2000, 3000) }),
        SUCCESS);
    ExpectTokenSchedulesRejected({ MakeOpenEndedSchedule(1000) }, endRequiredDesc);
    ExpectTokenSchedulesRejected({ MakeScheduleWithTimes(1000, 2000), MakeOpenEndedSchedule(2000) }, endRequiredDesc);
    ExpectTokenSchedulesRejected({ MakeOpenEndedSchedule(1000), MakeScheduleWithTimes(2000, 3000) }, endRequiredDesc);
    ExpectTokenSchedulesRejected({ MakeOpenEndedSchedule(-3000), MakeScheduleWithTimes(-2000, -1000) },
        "\"validStartTime\" must not be less than 0.");
    TokenSchedule ghostEnd = MakeOpenEndedSchedule(1000);
    ghostEnd.validEndTime = INT64_MAX; // ignored when hasValidEndTime is false
    ExpectTokenSchedulesRejected({ ghostEnd, MakeScheduleWithTimes(2000, 3000) }, endRequiredDesc);
    ExpectTokenSchedulesRejected({ TokenSchedule {} }, endRequiredDesc);
    ExpectTokenSchedulesRejected(
        { MakeScheduleWithTimes(0, 500), MakeOpenEndedSchedule(1000), MakeScheduleWithTimes(2000, 3000) },
        endRequiredDesc);
    ExpectTokenSchedulesRejected(
        { MakeOpenEndedSchedule(1000), MakeOpenEndedSchedule(2000), MakeOpenEndedSchedule(3000) }, endRequiredDesc);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedulesList001, TestSize.Level0)
{
    const std::string countDesc = "The number of elements in \"scheduledAuthTokenOptions\" must be between "
                                  "1 and " +
        std::to_string(MAX_TOKEN_SCHEDULE_COUNT) + ".";

    // an empty list means the schedule is not set; the count rule rejects only
    // oversized lists
    std::string errorDesc;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({}, errorDesc), SUCCESS);
    EXPECT_TRUE(errorDesc.empty());
    // the SDK declaration bounds the list at 5
    EXPECT_EQ(MAX_TOKEN_SCHEDULE_COUNT, 5u);
    std::vector<TokenSchedule> tooMany(MAX_TOKEN_SCHEDULE_COUNT + 1, MakeScheduleWithTimes(1, 2));
    ExpectTokenSchedulesRejected(tooMany, countDesc);
    std::vector<TokenSchedule> maxSchedules;
    for (size_t i = 0; i < MAX_TOKEN_SCHEDULE_COUNT; i++) {
        maxSchedules.push_back(
            MakeScheduleWithTimes(static_cast<int64_t>(i) * 1000, static_cast<int64_t>(i) * 1000 + 500));
    }
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules(maxSchedules), SUCCESS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedulesList002, TestSize.Level0)
{
    constexpr int64_t minuteMs = ONE_MINUTE_MS;
    constexpr int64_t hourMs = 60 * minuteMs;

    // element order and overlap are not restricted
    EXPECT_EQ(
        UserAuthHelper::CheckTokenSchedules({ MakeScheduleWithTimes(1000, 2000), MakeScheduleWithTimes(2000, 3000) }),
        SUCCESS);
    EXPECT_EQ(
        UserAuthHelper::CheckTokenSchedules({ MakeScheduleWithTimes(3000, 4000), MakeScheduleWithTimes(1000, 2000) }),
        SUCCESS);
    EXPECT_EQ(
        UserAuthHelper::CheckTokenSchedules({ MakeScheduleWithTimes(1000, 9000), MakeScheduleWithTimes(2000, 3000) }),
        SUCCESS);
    EXPECT_EQ(
        UserAuthHelper::CheckTokenSchedules({ MakeScheduleWithTimes(1000, 2000), MakeScheduleWithTimes(1000, 3000) }),
        SUCCESS);
    EXPECT_EQ(
        UserAuthHelper::CheckTokenSchedules({ MakeScheduleWithTimes(1000, 2000), MakeScheduleWithTimes(5000, 6000) }),
        SUCCESS);

    // omitting validEndTime requires windowConfig; windowless entries must carry
    // validEndTime (2026-12-07 rule: the span must exist when windowConfig is
    // omitted)
    RedemptionWindow openWin;
    openWin.repeatInterval = hourMs;
    openWin.windowDuration = minuteMs; // 1min <= min(600000, 15% of 1h)
    TokenSchedule openWindowed = MakeOpenEndedSchedule(1000);
    openWindowed.windowConfig = openWin;
    ExpectWindowlessRequiresValidEnd(openWin);

    // a non-first element may omit validStartTime: it starts at issuance (now);
    // without validEndTime such an element must carry windowConfig
    const int64_t nowWallTime = GetLocalWallClockTimeMs();
    TokenSchedule fromNowWin;
    fromNowWin.windowConfig = openWin;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules(
                  { MakeScheduleWithTimes(nowWallTime - 2 * hourMs, nowWallTime - hourMs), fromNowWin }),
        SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules(
                  { MakeScheduleWithTimes(nowWallTime + minuteMs, nowWallTime + 2 * minuteMs), fromNowWin }),
        SUCCESS);
    TokenSchedule fromNow;
    fromNow.hasValidEndTime = true;
    fromNow.validEndTime = nowWallTime + hourMs;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ fromNow, fromNowWin }), SUCCESS);
    EXPECT_EQ(
        UserAuthHelper::CheckTokenSchedules({ MakeScheduleWithTimes(nowWallTime - 2 * hourMs, nowWallTime - hourMs),
            fromNow, MakeScheduleWithTimes(nowWallTime + 2 * hourMs, nowWallTime + 3 * hourMs) }),
        SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ fromNowWin }), SUCCESS);

    // element rules are reported lowest index first
    ExpectTokenSchedulesRejected({ MakeScheduleWithTimes(2000, 1000), MakeScheduleWithTimes(1000, 2000) },
        "must be greater than \"validStartTime\".");
    ExpectTokenSchedulesRejected({ MakeScheduleWithTimes(2000, 1000), openWindowed },
        "must be greater than \"validStartTime\".");
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenScheduleCount001, TestSize.Level0)
{
    std::string errorDesc;
    EXPECT_EQ(UserAuthHelper::CheckTokenScheduleCount(1, errorDesc), SUCCESS);
    EXPECT_EQ(UserAuthHelper::CheckTokenScheduleCount(MAX_TOKEN_SCHEDULE_COUNT, errorDesc), SUCCESS);

    EXPECT_EQ(UserAuthHelper::CheckTokenScheduleCount(0, errorDesc), INVALID_PARAMETERS);
    EXPECT_NE(errorDesc.find("between 1 and " + std::to_string(MAX_TOKEN_SCHEDULE_COUNT)), std::string::npos);

    EXPECT_EQ(UserAuthHelper::CheckTokenScheduleCount(MAX_TOKEN_SCHEDULE_COUNT + 1, errorDesc), INVALID_PARAMETERS);
    EXPECT_NE(errorDesc.find("\"scheduledAuthTokenOptions\""), std::string::npos);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_008, TestSize.Level0)
{
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = 0;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = MIN_REPEAT_INTERVAL_MS; // span == R keeps the span rule quiet
    RedemptionWindow window;
    window.repeatInterval = MIN_REPEAT_INTERVAL_MS;
    window.windowDuration = 539999; // just under 15% of R
    schedule.windowConfig = window;
    std::string errorDesc;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), SUCCESS);

    window.repeatInterval = MIN_REPEAT_INTERVAL_MS - 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), INVALID_PARAMETERS);
    EXPECT_NE(errorDesc.find("\"repeatInterval\" must not be less than 3600000."), std::string::npos);

    window.repeatInterval = MIN_REPEAT_INTERVAL_MS;
    window.windowDuration = 540000; // 9min: exactly 15% of R, the ratio leg accepts equality
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), SUCCESS);
    EXPECT_TRUE(errorDesc.empty());

    window.windowDuration = 540001;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), INVALID_PARAMETERS);
    EXPECT_NE(errorDesc.find("must not be greater than the smaller of 600000 and "
                             "15% of \"repeatInterval\"."),
        std::string::npos);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenSchedules_009, TestSize.Level0)
{
    constexpr int64_t twoIntervals = 2 * MIN_REPEAT_INTERVAL_MS; // 2h
    TokenSchedule schedule;
    schedule.hasValidStartTime = true;
    schedule.validStartTime = 0;
    schedule.hasValidEndTime = true;
    schedule.validEndTime = twoIntervals;
    RedemptionWindow window;
    window.repeatInterval = twoIntervals;
    window.windowDuration = MAX_WINDOW_DURATION_MS; // 10min: the absolute leg accepts equality
    schedule.windowConfig = window;
    std::string errorDesc;
    // R = 2h: 15% of R is 18min, above the 10min cap, so only the absolute leg
    // bounds the window. The span equals R, which keeps the span rule (R must not
    // exceed the span) quiet.
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), SUCCESS);

    window.windowDuration = MAX_WINDOW_DURATION_MS + 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), INVALID_PARAMETERS);
    EXPECT_NE(errorDesc.find("must not be greater than the smaller of 600000 and "
                             "15% of \"repeatInterval\"."),
        std::string::npos);

    // 15% of 4000001 first exceeds 600000: the absolute leg bounds the window
    schedule.hasValidEndTime = false;
    window.repeatInterval = 4000001;
    window.windowDuration = MAX_WINDOW_DURATION_MS - 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), SUCCESS);
    window.repeatInterval = 4000000; // 15% of R equals 600000: both legs meet at the cap
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), SUCCESS);
    window.windowDuration = MAX_WINDOW_DURATION_MS;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), SUCCESS);
    window.windowDuration = MAX_WINDOW_DURATION_MS + 1;
    schedule.windowConfig = window;
    EXPECT_EQ(UserAuthHelper::CheckTokenSchedules({ schedule }, errorDesc), INVALID_PARAMETERS);
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperTokenScheduleAttr_002, TestSize.Level0)
{
    TokenSchedule first;
    first.hasValidStartTime = true;
    first.validStartTime = 1000;
    first.hasValidEndTime = true;
    first.validEndTime = 2000;
    TokenSchedule second;
    second.hasValidStartTime = true;
    second.validStartTime = 3000;
    TokenSchedule third;
    RedemptionWindow window;
    window.repeatInterval = MIN_REPEAT_INTERVAL_MS;
    window.windowDuration = MAX_WINDOW_DURATION_MS;
    third.windowConfig = window;

    Attributes attrs;
    EXPECT_TRUE(UserAuthHelper::SetTokenSchedulesAttr({}, attrs));
    std::vector<TokenSchedule> decoded = { first };
    EXPECT_FALSE(UserAuthHelper::GetTokenSchedulesAttr(attrs, decoded));
    EXPECT_TRUE(decoded.empty());

    EXPECT_TRUE(UserAuthHelper::SetTokenSchedulesAttr({ first, second, third }, attrs));
    EXPECT_TRUE(UserAuthHelper::GetTokenSchedulesAttr(attrs, decoded));
    ASSERT_EQ(decoded.size(), 3u);
    EXPECT_TRUE(decoded[0].hasValidStartTime);
    EXPECT_EQ(decoded[0].validStartTime, 1000);
    EXPECT_TRUE(decoded[0].hasValidEndTime);
    EXPECT_EQ(decoded[0].validEndTime, 2000);
    EXPECT_FALSE(decoded[0].windowConfig.has_value());
    EXPECT_TRUE(decoded[1].hasValidStartTime);
    EXPECT_EQ(decoded[1].validStartTime, 3000);
    EXPECT_FALSE(decoded[1].hasValidEndTime);
    EXPECT_FALSE(decoded[2].hasValidStartTime);
    EXPECT_FALSE(decoded[2].hasValidEndTime);
    ASSERT_TRUE(decoded[2].windowConfig.has_value());
    EXPECT_EQ(decoded[2].windowConfig->repeatInterval, MIN_REPEAT_INTERVAL_MS);
    EXPECT_EQ(decoded[2].windowConfig->windowDuration, MAX_WINDOW_DURATION_MS);

    // a malformed element fails the whole list instead of delivering a truncated
    // one
    Attributes firstItem;
    ASSERT_TRUE(UserAuthHelper::TokenScheduleToAttr(first, firstItem));
    Attributes malformedItem;
    ASSERT_TRUE(malformedItem.SetInt64Value(Attributes::ATTR_TOKEN_SCHEDULE_REPEAT_INTERVAL, MIN_REPEAT_INTERVAL_MS));
    std::vector<Attributes> mixedList;
    mixedList.push_back(Attributes(firstItem.Serialize()));
    mixedList.push_back(Attributes(malformedItem.Serialize()));
    EXPECT_TRUE(attrs.SetAttributesArrayValue(Attributes::ATTR_TOKEN_SCHEDULES, mixedList));
    decoded = { first };
    EXPECT_FALSE(UserAuthHelper::GetTokenSchedulesAttr(attrs, decoded));
    EXPECT_TRUE(decoded.empty());
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperTokenScheduleToString001, TestSize.Level0)
{
    TokenSchedule first;
    first.hasValidStartTime = true;
    first.validStartTime = 1000;
    first.hasValidEndTime = true;
    first.validEndTime = 2000;
    TokenSchedule second;
    second.hasValidStartTime = true;
    second.validStartTime = 3000;
    TokenSchedule third;
    RedemptionWindow window;
    window.repeatInterval = MIN_REPEAT_INTERVAL_MS;
    window.windowDuration = MAX_WINDOW_DURATION_MS;
    third.windowConfig = window;

    std::string text = UserAuthHelper::TokenSchedulesToString({ first, second, third });
    EXPECT_EQ(text.rfind("count:3 [validStartTime:1000 validEndTime:2000 window:none]", 0), 0u);
    EXPECT_NE(text.find("[validStartTime:3000 validEndTime:unset window:none]"), std::string::npos);
    EXPECT_NE(text.find("[validStartTime:unset validEndTime:unset window:{"), std::string::npos);
    EXPECT_EQ(UserAuthHelper::TokenSchedulesToString(std::vector<TokenSchedule> {}), "not set");
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperTokenScheduleAttr_003, TestSize.Level0)
{
    TokenSchedule first;
    first.hasValidStartTime = true;
    first.validStartTime = 1000;
    Attributes firstItem;
    ASSERT_TRUE(UserAuthHelper::TokenScheduleToAttr(first, firstItem));

    // window attrs must be paired: either one alone fails the whole list
    for (const Attributes::AttributeKey loneKey :
        { Attributes::ATTR_TOKEN_SCHEDULE_WINDOW_DURATION, Attributes::ATTR_TOKEN_SCHEDULE_REPEAT_INTERVAL }) {
        Attributes loneItem;
        ASSERT_TRUE(loneItem.SetInt64Value(loneKey, MIN_REPEAT_INTERVAL_MS));
        std::vector<Attributes> list;
        list.push_back(Attributes(firstItem.Serialize()));
        list.push_back(Attributes(loneItem.Serialize()));
        Attributes attrs;
        ASSERT_TRUE(attrs.SetAttributesArrayValue(Attributes::ATTR_TOKEN_SCHEDULES, list));
        std::vector<TokenSchedule> decoded = { first };
        EXPECT_FALSE(UserAuthHelper::GetTokenSchedulesAttr(attrs, decoded));
        EXPECT_TRUE(decoded.empty());
    }

    // the decoded list obeys the same count limit as the request
    std::vector<TokenSchedule> schedules(MAX_TOKEN_SCHEDULE_COUNT, first);
    Attributes attrs;
    ASSERT_TRUE(UserAuthHelper::SetTokenSchedulesAttr(schedules, attrs));
    std::vector<TokenSchedule> decoded;
    EXPECT_TRUE(UserAuthHelper::GetTokenSchedulesAttr(attrs, decoded));
    ASSERT_EQ(decoded.size(), MAX_TOKEN_SCHEDULE_COUNT);

    schedules.push_back(first);
    ASSERT_TRUE(UserAuthHelper::SetTokenSchedulesAttr(schedules, attrs));
    decoded = { first };
    EXPECT_FALSE(UserAuthHelper::GetTokenSchedulesAttr(attrs, decoded));
    EXPECT_TRUE(decoded.empty());
}

HWTEST_F(UserAuthHelperTest, UserAuthHelperCheckTokenScheduleAuthType_001, TestSize.Level0)
{
    EXPECT_TRUE(UserAuthHelper::CheckTokenScheduleAuthType(PIN));
    EXPECT_TRUE(UserAuthHelper::CheckTokenScheduleAuthType(FACE));
    EXPECT_TRUE(UserAuthHelper::CheckTokenScheduleAuthType(FINGERPRINT));
    EXPECT_TRUE(UserAuthHelper::CheckTokenScheduleAuthType(COMPANION_DEVICE));

    for (AuthType authType :
        { ALL, INVALID_AUTH_TYPE, RECOVERY_KEY, PRIVATE_PIN, TUI_PIN, CUSTOM_AUTH, ENTERPRISE_ACCOUNT }) {
        EXPECT_FALSE(UserAuthHelper::CheckTokenScheduleAuthType(authType)) << "authType:" << authType;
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