/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include "user_auth_service_test.h"

#include "iam_common_defines.h"
#include "iam_ptr.h"

#include "mock_context.h"
#include "mock_ipc_common.h"
#include "mock_user_auth_callback.h"
#include "user_auth_service.h"
#include <cstdint>
#include <memory>
#include <vector>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include "mock_verify_token_callback.h"
#include "mock_user_auth_engine.h"
#include "thread_handler.h"
#include "user_auth_client_defines.h"
#include "user_auth_common_defines.h"
#include "template_cache_manager.h"
#include "user_auth_helper.h"
#include "mock_os_account_manager.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

namespace {
constexpr int32_t TEST_OTHER_USER_ID = 125;
constexpr size_t TEST_TOKEN_BYTE_LEN = 17;
constexpr int32_t TEST_INVALID_ENUM_VALUE = 99;
constexpr uint64_t TEST_TOKEN_PLAIN_USER_ID = 100;
constexpr uint64_t TEST_TOKEN_TIME_INTERVAL = 123456;
constexpr uint64_t TEST_SECURE_UID = 7;
constexpr uint64_t TEST_ENROLLED_ID = 8;
constexpr uint64_t TEST_CREDENTIAL_ID = 9;
constexpr uint64_t TEST_REUSE_DURATION_MS = 1000;
constexpr int64_t TEST_START_TIME = 1000;
constexpr int64_t TEST_RECURRENCE_END_TIME = 2000;
constexpr int64_t TEST_RECURRENCE_INTERVAL_MS = 60;
constexpr int64_t TEST_SCHEDULE_WINDOW_DURATION_MS = 30;
} // namespace
HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserRedemptionSchedule001, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner authParam = {
        .userId = TEST_OTHER_USER_ID,
        .challenge = {1, 2, 3, 4},
        .authType = FACE,
        .authTrustLevel = ATL2,
    };
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = false,
    };
    // malformed schedule: window duration over the 10min cap
    authParam.tokenRedemptionSchedules = { IpcRedemptionSchedule {
        .hasStartTime = true,
        .startTime = 2000,
        .windowDuration = 600001,
    } };

    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback());
    EXPECT_NE(testCallback, nullptr);
    // one terminal result per caller class, in order: system-gate rejection for the
    // non-system caller, then schedule rejection for the system caller; a single
    // EXPECT_CALL card, since separate cards match newest-first regardless of order
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .Times(2)
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, CHECK_SYSTEM_APP_FAILED);
            return SUCCESS;
        })
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, INVALID_PARAMETERS);
            return SUCCESS;
        });
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;

    // non-system caller: system gate must reject before schedule validation, fail-closed
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    int32_t ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, CHECK_SYSTEM_APP_FAILED);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);

    // system caller: the same malformed schedule now fails schedule validation
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserRedemptionScheduleAuthType001, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner authParam = {
        .userId = TEST_OTHER_USER_ID,
        .challenge = {1, 2, 3, 4},
        .authType = PRIVATE_PIN,
        .authTrustLevel = ATL2,
    };
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = false,
    };
    authParam.tokenRedemptionSchedules = { IpcRedemptionSchedule {
        .hasStartTime = true,
        .startTime = 1000,
        .windowDuration = 60000,
    } };

    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback());
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, TYPE_NOT_SUPPORT);
            return SUCCESS;
        });
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    int32_t ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserRedemptionScheduleCount001, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner authParam = {
        .userId = INVALID_USER_ID,
        .challenge = {1, 2, 3, 4},
        .authType = FACE,
        .authTrustLevel = ATL2,
    };
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = false,
    };
    IpcRedemptionSchedule schedule {
        .hasStartTime = true,
        .startTime = 1000,
        .windowDuration = 60000,
    };
    authParam.tokenRedemptionSchedules.assign(MAX_REDEMPTION_SCHEDULE_COUNT + 1, schedule);

    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback());
    EXPECT_NE(testCallback, nullptr);
    // the oversized list is rejected before it is copied, logged or traced
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, INVALID_PARAMETERS);
            return SUCCESS;
        });
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    int32_t ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserRedemptionScheduleCount002, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner authParam = {
        .userId = TEST_OTHER_USER_ID,
        .challenge = {1, 2, 3, 4},
        .authType = PRIVATE_PIN,
        .authTrustLevel = ATL2,
    };
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = false,
    };
    authParam.tokenRedemptionSchedules.reserve(MAX_REDEMPTION_SCHEDULE_COUNT);
    constexpr int64_t slotIntervalMs = 2000;
    constexpr int64_t slotWindowMs = 1000;
    for (size_t i = 0; i < MAX_REDEMPTION_SCHEDULE_COUNT; ++i) {
        authParam.tokenRedemptionSchedules.push_back(IpcRedemptionSchedule {
            .hasStartTime = true,
            .startTime = static_cast<int64_t>(i) * slotIntervalMs,
            .windowDuration = slotWindowMs,
        });
    }

    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback());
    EXPECT_NE(testCallback, nullptr);
    // the list reaches the authType gate, which proves the count gate let the maximal list through
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, TYPE_NOT_SUPPORT);
            return SUCCESS;
        });
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    int32_t ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServicePreStartFailResultSync001, TestSize.Level0)
{
    UserAuthService service;
    // contract pin: on pre-start failures the callback code and the sync return must stay
    // identical, the client-side result gate (UserAuthCallbackService) delivers only the first
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    uint64_t contextId = BAD_CONTEXT_ID;

    // identify rejects PIN on both channels
    int32_t identifyCallbackCode = SUCCESS;
    sptr<MockUserAuthCallback> identifyCallback(new (std::nothrow) MockUserAuthCallback());
    EXPECT_NE(identifyCallback, nullptr);
    EXPECT_CALL(*identifyCallback, OnResult(TYPE_NOT_SUPPORT, _))
        .WillOnce([&identifyCallbackCode](int32_t result, const std::vector<uint8_t> &extraInfo) {
            identifyCallbackCode = result;
            return SUCCESS;
        });
    sptr<IIamCallback> callbackInterface = identifyCallback;
    int32_t ret = service.Identify({1, 2, 3, 4}, PIN, callbackInterface, contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    EXPECT_EQ(identifyCallbackCode, ret);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);

    // authUser rejects the oversized schedule list on both channels
    IpcAuthParamInner authParam = {
        .userId = INVALID_USER_ID,
        .challenge = {1, 2, 3, 4},
        .authType = FACE,
        .authTrustLevel = ATL2,
    };
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = false,
    };
    IpcRedemptionSchedule schedule = {
        .hasStartTime = true,
        .startTime = 1000,
        .windowDuration = 60000,
    };
    authParam.tokenRedemptionSchedules.assign(MAX_REDEMPTION_SCHEDULE_COUNT + 1, schedule);
    int32_t countCallbackCode = SUCCESS;
    sptr<MockUserAuthCallback> countCallback(new (std::nothrow) MockUserAuthCallback());
    EXPECT_NE(countCallback, nullptr);
    EXPECT_CALL(*countCallback, OnResult(INVALID_PARAMETERS, _))
        .WillOnce([&countCallbackCode](int32_t result, const std::vector<uint8_t> &extraInfo) {
            countCallbackCode = result;
            return SUCCESS;
        });
    callbackInterface = countCallback;
    ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(countCallbackCode, ret);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}
namespace {
constexpr size_t VALID_CHALLENGE_LEN = 16;

void DrainSerialThread()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    handler->EnsureTask([]() {});
}

void AddTokenPermissions()
{
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
}

EngUserAuthTokenPlain MakeScheduledTokenPlain(size_t redemptionScheduleCount)
{
    EngUserAuthTokenPlain tokenPlain = {};
    tokenPlain.version = 1;
    tokenPlain.userId = TEST_TOKEN_PLAIN_USER_ID;
    tokenPlain.challenge = {1, 2, 3};
    tokenPlain.timeInterval = TEST_TOKEN_TIME_INTERVAL;
    tokenPlain.authTrustLevel = ATL1;
    tokenPlain.authType = AuthType::PIN;
    tokenPlain.tokenType = TOKEN_TYPE_SCHEDULED_AUTH;
    tokenPlain.secureUid = TEST_SECURE_UID;
    tokenPlain.enrolledId = TEST_ENROLLED_ID;
    tokenPlain.credentialId = TEST_CREDENTIAL_ID;
    RedemptionSchedule schedule;
    schedule.hasStartTime = true;
    schedule.startTime = TEST_START_TIME;
    schedule.windowDuration = TEST_SCHEDULE_WINDOW_DURATION_MS;
    schedule.recurrence = RedemptionRecurrence {
        .interval = TEST_RECURRENCE_INTERVAL_MS,
        .hasEndTime = true,
        .endTime = TEST_RECURRENCE_END_TIME,
    };
    tokenPlain.tokenRedemptionSchedules.assign(redemptionScheduleCount, schedule);
    return tokenPlain;
}

sptr<MockVerifyTokenCallback> MakeVerifyCallback(int32_t &reported, std::vector<uint8_t> *extraReported = nullptr)
{
    auto callback = sptr<MockVerifyTokenCallback>(new (std::nothrow) MockVerifyTokenCallback());
    if (callback != nullptr) {
        EXPECT_CALL(*callback, OnVerifyTokenResult(_, _)).WillOnce([&reported, extraReported](
            int32_t result, const std::vector<uint8_t> &extraInfo) {
            reported = result;
            if (extraReported != nullptr) {
                *extraReported = extraInfo;
            }
            return SUCCESS;
        });
    }
    return callback;
}

IpcAuthParamInner MakeReuseAuthParam(int32_t userId, bool isUserIdSpecified)
{
    IpcAuthParamInner param = {};
    param.userId = userId;
    param.isUserIdSpecified = isUserIdSpecified;
    param.authType = AuthType::PIN;
    param.authTypes = {AuthType::PIN};
    param.authTrustLevel = AuthTrustLevel::ATL1;
    param.reuseUnlockResult.isReuse = true;
    param.reuseUnlockResult.reuseMode = ReuseMode::AUTH_TYPE_RELEVANT;
    param.reuseUnlockResult.reuseDuration = TEST_REUSE_DURATION_MS;
    return param;
}
} // namespace

class UserAuthServiceScenariosTest : public UserAuthServiceTest {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
        UserAuthServiceTest::SetUp();
        MockUserAuthEngine::Holder::GetInstance().Reset();
    }

    void TearDown() override
    {
        DrainSerialThread();
        MockUserAuthEngine::Holder::GetInstance().Reset();
        UserAuthServiceTest::TearDown();
    }
};

HWTEST_F(UserAuthServiceScenariosTest, VerifyAuthTokenScheduledAuthSetsScheduleAttrs, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> tokenIn(TEST_TOKEN_BYTE_LEN);
    int32_t reported = -1;
    std::vector<uint8_t> extraReported;
    auto callback = MakeVerifyCallback(reported, &extraReported);
    ASSERT_NE(callback, nullptr);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, VerifyAuthToken(_, _, _, _, _)).WillOnce([](
        int32_t userId, const std::vector<uint8_t> &tokenIn, uint64_t duration,
        EngUserAuthTokenPlain &tokenPlainOut, EngUserAuthTokenExtraInfo &extraInfoOut) {
        tokenPlainOut = MakeScheduledTokenPlain(1);
        extraInfoOut.rootSecret = {9, 9};
        return SUCCESS;
    });

    AddTokenPermissions();
    sptr<IVerifyTokenCallback> cb = callback;
    EXPECT_EQ(service.VerifyAuthToken(tokenIn, 0, cb), SUCCESS);
    IpcCommon::DeleteAllPermission();
    ASSERT_EQ(reported, SUCCESS);
    Attributes extraOut(extraReported);
    RedemptionSchedule expectSchedule = MakeScheduledTokenPlain(1).tokenRedemptionSchedules.front();
    std::vector<RedemptionSchedule> schedules;
    EXPECT_TRUE(UserAuthHelper::GetRedemptionSchedulesAttr(extraOut, schedules));
    ASSERT_EQ(schedules.size(), 1U);
    EXPECT_EQ(schedules[0].hasStartTime, expectSchedule.hasStartTime);
    EXPECT_EQ(schedules[0].startTime, expectSchedule.startTime);
    EXPECT_EQ(schedules[0].windowDuration, expectSchedule.windowDuration);
    ASSERT_TRUE(schedules[0].recurrence.has_value());
    EXPECT_EQ(schedules[0].recurrence->interval, expectSchedule.recurrence->interval);
    EXPECT_EQ(schedules[0].recurrence->hasEndTime, expectSchedule.recurrence->hasEndTime);
    EXPECT_EQ(schedules[0].recurrence->endTime, expectSchedule.recurrence->endTime);
}

HWTEST_F(UserAuthServiceScenariosTest, VerifyAuthTokenScheduledAuthWithoutSchedulesFails, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> tokenIn(TEST_TOKEN_BYTE_LEN);
    int32_t reported = -1;
    auto callback = MakeVerifyCallback(reported);
    ASSERT_NE(callback, nullptr);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, VerifyAuthToken(_, _, _, _, _)).WillOnce([](
        int32_t userId, const std::vector<uint8_t> &tokenIn, uint64_t duration,
        EngUserAuthTokenPlain &tokenPlainOut, EngUserAuthTokenExtraInfo &extraInfoOut) {
        tokenPlainOut = MakeScheduledTokenPlain(0);
        return SUCCESS;
    });

    AddTokenPermissions();
    sptr<IVerifyTokenCallback> cb = callback;
    EXPECT_EQ(service.VerifyAuthToken(tokenIn, 0, cb), GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(reported, GENERAL_ERROR);
}

HWTEST_F(UserAuthServiceScenariosTest, VerifyAuthTokenScheduledAuthTooManySchedulesFails, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> tokenIn(TEST_TOKEN_BYTE_LEN);
    int32_t reported = -1;
    auto callback = MakeVerifyCallback(reported);
    ASSERT_NE(callback, nullptr);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, VerifyAuthToken(_, _, _, _, _)).WillOnce([](
        int32_t userId, const std::vector<uint8_t> &tokenIn, uint64_t duration,
        EngUserAuthTokenPlain &tokenPlainOut, EngUserAuthTokenExtraInfo &extraInfoOut) {
        tokenPlainOut = MakeScheduledTokenPlain(MAX_REDEMPTION_SCHEDULE_COUNT + 1);
        return SUCCESS;
    });

    AddTokenPermissions();
    sptr<IVerifyTokenCallback> cb = callback;
    EXPECT_EQ(service.VerifyAuthToken(tokenIn, 0, cb), GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(reported, GENERAL_ERROR);
}

HWTEST_F(UserAuthServiceScenariosTest, RedeemScheduledAuthTokenEngineFailurePropagates, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> challenge(VALID_CHALLENGE_LEN);
    std::vector<uint8_t> scheduledAuthToken = {1};
    int32_t reported = -1;
    auto callback = MakeVerifyCallback(reported);
    ASSERT_NE(callback, nullptr);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, RedeemScheduledAuthToken(_, _)).WillOnce(Return(GENERAL_ERROR));

    AddTokenPermissions();
    sptr<IVerifyTokenCallback> cb = callback;
    EXPECT_EQ(service.RedeemScheduledAuthToken(challenge, scheduledAuthToken, cb), GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(reported, GENERAL_ERROR);
}

HWTEST_F(UserAuthServiceScenariosTest, RedeemScheduledAuthTokenSuccessReturnsSignature, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> challenge(VALID_CHALLENGE_LEN);
    std::vector<uint8_t> scheduledAuthToken = {1};
    int32_t reported = -1;
    auto callback = MakeVerifyCallback(reported);
    ASSERT_NE(callback, nullptr);

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, RedeemScheduledAuthToken(_, _)).WillOnce([&challenge](
        const EngRedeemTokenInput &input, std::vector<uint8_t> &authTokenOut) {
        EXPECT_EQ(input.challenge, challenge);
        authTokenOut = {7, 8};
        return SUCCESS;
    });

    AddTokenPermissions();
    sptr<IVerifyTokenCallback> cb = callback;
    EXPECT_EQ(service.RedeemScheduledAuthToken(challenge, scheduledAuthToken, cb), SUCCESS);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(reported, SUCCESS);
}

HWTEST_F(UserAuthServiceScenariosTest, QueryReusableAuthResultRejectsBadTrustLevel, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner param = MakeReuseAuthParam(INVALID_USER_ID, false);
    param.authTrustLevel = TEST_INVALID_ENUM_VALUE;
    std::vector<uint8_t> token;

    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    EXPECT_EQ(service.QueryReusableAuthResult(param, token), TRUST_LEVEL_NOT_SUPPORT);
    IpcCommon::DeleteAllPermission();
    EXPECT_TRUE(token.empty());
}

HWTEST_F(UserAuthServiceScenariosTest, QueryReusableAuthResultRejectsBadAuthType, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner param = MakeReuseAuthParam(INVALID_USER_ID, true);
    param.authTypes = {123};
    std::vector<uint8_t> token;

    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    EXPECT_EQ(service.QueryReusableAuthResult(param, token), TYPE_NOT_SUPPORT);
    IpcCommon::DeleteAllPermission();
    EXPECT_TRUE(token.empty());
}

HWTEST_F(UserAuthServiceScenariosTest, QueryReusableAuthResultResolvesUnspecifiedUser, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner param = MakeReuseAuthParam(INVALID_USER_ID, false);
    std::vector<uint8_t> token;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, CheckReuseUnlockResult(_, _)).WillOnce([](
        const EngReuseUnlockParam &reuseParam, EngReuseUnlockInfo &reuseInfo) {
        EXPECT_EQ(reuseParam.baseParam.userId, 548781);
        reuseInfo.token = {5, 6};
        return SUCCESS;
    });

    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    EXPECT_EQ(service.QueryReusableAuthResult(param, token), SUCCESS);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(token, std::vector<uint8_t>({5, 6}));
}

HWTEST_F(UserAuthServiceScenariosTest, GetUserConfigParamClampsNegativePinExpiredPeriod, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigValue value = {};
    int32_t funcResult = SUCCESS;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetUserConfigParam(_, _, _, _)).WillOnce([](
        int32_t userId, int32_t authType, int32_t type, EngGlobalConfigValue &engValue) {
        engValue.pinExpiredPeriod = -5;
        return SUCCESS;
    });

    AddTokenPermissions();
    EXPECT_EQ(service.GetUserConfigParam(0, AuthType::PIN, GlobalConfigType::PIN_EXPIRED_PERIOD, value, funcResult),
        SUCCESS);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(funcResult, SUCCESS);
    EXPECT_EQ(value.pinExpiredPeriod, 0U);
}

HWTEST_F(UserAuthServiceScenariosTest, GetUserConfigParamPassesPositivePinExpiredPeriod, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigValue value = {};
    int32_t funcResult = SUCCESS;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetUserConfigParam(_, _, _, _)).WillOnce([](
        int32_t userId, int32_t authType, int32_t type, EngGlobalConfigValue &engValue) {
        engValue.pinExpiredPeriod = 100;
        return SUCCESS;
    });

    AddTokenPermissions();
    EXPECT_EQ(service.GetUserConfigParam(0, AuthType::PIN, GlobalConfigType::PIN_EXPIRED_PERIOD, value, funcResult),
        SUCCESS);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(funcResult, SUCCESS);
    EXPECT_EQ(value.pinExpiredPeriod, 100U);
}

HWTEST_F(UserAuthServiceScenariosTest, GetUserConfigParamCopiesDisablePinDeletion, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigValue value = {};
    int32_t funcResult = SUCCESS;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetUserConfigParam(_, _, _, _)).WillOnce([](
        int32_t userId, int32_t authType, int32_t type, EngGlobalConfigValue &engValue) {
        engValue.disablePinDeletion = PinDisableDeletion::DISABLE;
        return SUCCESS;
    });

    AddTokenPermissions();
    EXPECT_EQ(service.GetUserConfigParam(0, AuthType::PIN, GlobalConfigType::DISABLE_PIN_DELETION, value, funcResult),
        SUCCESS);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(funcResult, SUCCESS);
    EXPECT_EQ(value.disablePinDeletion, static_cast<uint32_t>(PinDisableDeletion::DISABLE));
}

HWTEST_F(UserAuthServiceScenariosTest, GetUserConfigParamUnknownTypeIsInvalid, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigValue value = {};
    int32_t funcResult = SUCCESS;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetUserConfigParam(_, _, _, _)).WillOnce(Return(SUCCESS));

    AddTokenPermissions();
    EXPECT_EQ(service.GetUserConfigParam(0, AuthType::PIN, TEST_INVALID_ENUM_VALUE, value, funcResult), SUCCESS);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(funcResult, INVALID_PARAMETERS);
}

HWTEST_F(UserAuthServiceScenariosTest, GetUserConfigParamEngineFailurePropagates, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigValue value = {};
    int32_t funcResult = SUCCESS;

    AddTokenPermissions();
    EXPECT_EQ(service.GetUserConfigParam(0, AuthType::PIN, GlobalConfigType::PIN_EXPIRED_PERIOD, value, funcResult),
        SUCCESS);
    IpcCommon::DeleteAllPermission();
    EXPECT_EQ(funcResult, CAPABILITY_NOT_SUPPORTED);
}

HWTEST_F(UserAuthServiceScenariosTest, SetUserConfigParamUnknownTypeIsInvalid, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigParam param = {};
    param.type = TEST_INVALID_ENUM_VALUE;
    param.userIds = {0};
    param.authTypes = {AuthType::PIN};

    AddTokenPermissions();
    EXPECT_EQ(service.SetUserConfigParam(param), INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceScenariosTest, SetUserConfigParamBadPinAlgoIsInvalid, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigParam param = {};
    param.type = GlobalConfigType::PIN_ALGO_TYPE;
    param.userIds = {0};
    param.authTypes = {AuthType::PIN};
    param.value.pinAlgoType = TEST_INVALID_ENUM_VALUE;

    AddTokenPermissions();
    EXPECT_EQ(service.SetUserConfigParam(param), INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceScenariosTest, SetUserConfigParamBadDisableDeletionIsInvalid, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigParam param = {};
    param.type = GlobalConfigType::DISABLE_PIN_DELETION;
    param.userIds = {0};
    param.authTypes = {AuthType::PIN};
    param.value.disablePinDeletion = TEST_INVALID_ENUM_VALUE;

    AddTokenPermissions();
    EXPECT_EQ(service.SetUserConfigParam(param), INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceScenariosTest, SetUserConfigParamValidAlgoReachesEngine, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigParam param = {};
    param.type = GlobalConfigType::PIN_ALGO_TYPE;
    param.userIds = {0};
    param.authTypes = {AuthType::PIN};
    param.value.pinAlgoType = PinEncrypAlgoType::AES_GCM;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, SetUserConfigParam(_)).WillOnce([](const EngGlobalConfigParam &engParam) {
        EXPECT_EQ(engParam.userIds, std::vector<int32_t>({0}));
        EXPECT_EQ(engParam.authTypes,
            std::vector<int32_t>({static_cast<int32_t>(AuthType::PIN)}));
        return SUCCESS;
    });

    AddTokenPermissions();
    EXPECT_EQ(service.SetUserConfigParam(param), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceScenariosTest, SetUserConfigParamUnknownUserIsInvalid, TestSize.Level0)
{
    UserAuthService service;
    ArmOsAccountQueryAllCreated(false, 0);
    IpcGlobalConfigParam param = {};
    param.type = GlobalConfigType::ENABLE_STATUS;
    param.userIds = {100};
    param.authTypes = {AuthType::FACE};
    param.value.enableStatus = true;

    AddTokenPermissions();
    IpcCommon::SetSkipCallerFlag(false);
    EXPECT_EQ(service.SetUserConfigParam(param), INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceScenariosTest, SetGlobalConfigParamEnableStatusReachesEngine, TestSize.Level0)
{
    UserAuthService service;
    IpcGlobalConfigParam param = {};
    param.type = GlobalConfigType::ENABLE_STATUS;
    param.authTypes = {AuthType::FACE};
    param.value.enableStatus = true;

    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    EXPECT_EQ(service.SetGlobalConfigParam(param), SUCCESS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceGetPropertyById007, TestSize.Level0)
{
    auto service = Common::MakeShared<UserAuthService>();
    uint64_t testCredentialId = 1;
    std::vector<uint32_t> testKeys = {Attributes::ATTR_PIN_SUB_TYPE, Attributes::ATTR_SIGNATURE};
    SimpleSync sync(2);
    sptr<MockGetExecutorPropertyCallback> testCallback;
    SetupPropertyCallbackWithTwoSyncs(testCallback, sync);
    sptr<IGetExecutorPropertyCallback> callbackInterface = testCallback;
    int32_t ret = service->GetPropertyById(testCredentialId, testKeys, callbackInterface);
    EXPECT_EQ(ret, SUCCESS);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    ON_CALL(*mockHdi, GetCredentialById(_, _))
        .WillByDefault(Return(GENERAL_ERROR));
    {
        ScopedPermission permission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
        ret = service->GetPropertyById(testCredentialId, testKeys, callbackInterface);
        EXPECT_EQ(ret, SUCCESS);
        sync.Wait();
    }
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceProcessAuthParamForRemoteAuth_InvalidAuthType, TestSize.Level0)
{
    UserAuthService service;
    AuthParamInner authParam = {};
    Authentication::AuthenticationPara para = {};
    RemoteAuthParam remoteAuthParam = {};
    std::string localNetworkId = "local123";
    para.authType = AuthType::FACE;
    EXPECT_FALSE(service.ProcessAuthParamForRemoteAuth(authParam, para, remoteAuthParam, localNetworkId));
    para.authType = AuthType::PIN;
    authParam.userId = 100;
    EXPECT_FALSE(service.ProcessAuthParamForRemoteAuth(authParam, para, remoteAuthParam, localNetworkId));
    localNetworkId = "1234567891123456789212345678931234567894123456789512345678961234";
    remoteAuthParam.verifierNetworkId = "1234567891123456789212345678931234567894123456789512345678961234";
    remoteAuthParam.collectorNetworkId = "1234567891123456789212345678931234567894123456789512345678961234";
    para.tokenId = 789;
    EXPECT_TRUE(service.ProcessAuthParamForRemoteAuth(authParam, para, remoteAuthParam, localNetworkId));
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceCheckAuthPermissionAndParamTest, TestSize.Level0)
{
    auto service = Common::MakeShared<UserAuthService>();
    AuthType authType = FACE;
    int32_t callerType = Security::AccessToken::TOKEN_HAP;
    std::string callerName = "123456";
    AuthTrustLevel testAtl = ATL2;
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::SetSkipUserFlag(true);
    EXPECT_EQ(service->CheckAuthPermissionAndParam(authType, callerType, callerName, testAtl),
        CHECK_PERMISSION_FAILED);
    IpcCommon::SetSkipUserFlag(false);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceStartAuthContextTest, TestSize.Level0)
{
    auto service = Common::MakeShared<UserAuthService>();
    int32_t testApiVersion = 10000;
    Authentication::AuthenticationPara para = {};
    bool testNeedSubscribeAppState = false;
    std::shared_ptr<ContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    EXPECT_NE(service->StartAuthContext(testApiVersion, para, contextCallback, testNeedSubscribeAppState),
        BAD_CONTEXT_ID);
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceStartLocalRemoteAuthContextTest, TestSize.Level0)
{
    auto service = Common::MakeShared<UserAuthService>();
    Authentication::AuthenticationPara para = {};
    LocalRemoteAuthContextParam contextPara = {};
    std::shared_ptr<ContextCallback> contextCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(contextCallback, nullptr);
    // Start is posted: a valid contextId returns before it runs; also the regression
    // guard for the once-inverted handler null-check that always returned BAD_CONTEXT_ID
    uint64_t contextId = service->StartLocalRemoteAuthContext(para, contextPara, contextCallback);
    EXPECT_NE(contextId, BAD_CONTEXT_ID);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    handler->EnsureTask([]() {});
    ContextPool::Instance().Delete(contextId);
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceDoPrepareRemoteAuthTest_001, TestSize.Level0)
{
    auto service = Common::MakeShared<UserAuthService>();
    std::string testNetworkId = "123456";
    sptr<MockUserAuthCallback> testCallback(nullptr);
    sptr<IIamCallback> callbackInterface = testCallback;
    EXPECT_EQ(service->PrepareRemoteAuthInner(testNetworkId, callbackInterface),
        INVALID_PARAMETERS);
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceDoPrepareRemoteAuthTest_002, TestSize.Level0)
{
    auto service = Common::MakeShared<UserAuthService>();
    std::string testNetworkId = "123456";
    sptr<MockUserAuthCallback> testCallback(nullptr);
    sptr<IIamCallback> callbackInterface = testCallback;
    EXPECT_EQ(service->PrepareRemoteAuth(testNetworkId, callbackInterface),
        INVALID_PARAMETERS);
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceUpdateTemplateCacheTest, TestSize.Level0)
{
    AuthType testAuthType = FACE;
    TemplateCacheManager::GetInstance().currUserId_ = 100;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _))
        .Times(2)
        .WillOnce([](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            infos.clear();
            return SUCCESS;
        })
        .WillOnce([](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo = {
                .credentialId = 1,
                .executorIndex = 2,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(1),
                .executorMatcher = 2,
                .executorSensorHint = 3
            };
            infos.push_back(tempInfo);
            return SUCCESS;
        });
    EXPECT_NO_THROW(
        TemplateCacheManager::GetInstance().UpdateTemplateCache(FACE);
        TemplateCacheManager::GetInstance().UpdateTemplateCache(FACE);
    );
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceQueryReusableAuthResultTest, TestSize.Level0)
{
    auto service = Common::MakeShared<UserAuthService>();
    IpcAuthParamInner ipcAuthParamInner = {};
    std::vector<uint8_t> token;
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    ipcAuthParamInner.isUserIdSpecified = false;
    ipcAuthParamInner.userId = 110;
    ipcAuthParamInner.authTrustLevel = ATL3;
    IpcCommon::SetSkipUserFlag(true);
    // a non-invalid userId counts as specified even with the flag cleared, so caller-id
    // resolution is skipped and the empty reuse store rejects with INVALID_PARAMETERS
    EXPECT_EQ(service->QueryReusableAuthResult(ipcAuthParamInner, token), INVALID_PARAMETERS);
    IpcCommon::SetSkipUserFlag(false);
    EXPECT_EQ(service->QueryReusableAuthResult(ipcAuthParamInner, token), INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
