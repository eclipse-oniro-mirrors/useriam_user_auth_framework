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

#include "mock_ipc_common.h"
#include "mock_user_auth_callback.h"
#include "user_auth_service.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;
HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserTokenSchedule001, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner authParam = {
        .userId = 125,
        .challenge = {1, 2, 3, 4},
        .authType = FACE,
        .authTrustLevel = ATL2,
    };
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = false,
    };
    // malformed schedule: end time not after start time
    authParam.tokenSchedules = { IpcTokenSchedule {
        .hasValidStartTime = true,
        .validStartTime = 2000,
        .hasValidEndTime = true,
        .validEndTime = 1000,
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

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserTokenScheduleAuthType001, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner authParam = {
        .userId = 125,
        .challenge = {1, 2, 3, 4},
        .authType = PRIVATE_PIN,
        .authTrustLevel = ATL2,
    };
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = false,
    };
    authParam.tokenSchedules = { IpcTokenSchedule {
        .hasValidStartTime = true,
        .validStartTime = 1000,
        .hasValidEndTime = true,
        .validEndTime = 2000,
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

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserTokenScheduleCount001, TestSize.Level0)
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
    IpcTokenSchedule schedule {
        .hasValidStartTime = true,
        .validStartTime = 1000,
        .hasValidEndTime = true,
        .validEndTime = 2000,
    };
    authParam.tokenSchedules.assign(MAX_TOKEN_SCHEDULE_COUNT + 1, schedule);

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

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserTokenScheduleCount002, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner authParam = {
        .userId = 125,
        .challenge = {1, 2, 3, 4},
        .authType = PRIVATE_PIN,
        .authTrustLevel = ATL2,
    };
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = false,
    };
    authParam.tokenSchedules.reserve(MAX_TOKEN_SCHEDULE_COUNT);
    for (size_t i = 0; i < MAX_TOKEN_SCHEDULE_COUNT; ++i) {
        authParam.tokenSchedules.push_back(IpcTokenSchedule {
            .hasValidStartTime = true,
            .validStartTime = static_cast<int64_t>(i) * 2000,
            .hasValidEndTime = true,
            .validEndTime = static_cast<int64_t>(i) * 2000 + 1000,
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
    IpcTokenSchedule schedule = {
        .hasValidStartTime = true,
        .validStartTime = 1000,
        .hasValidEndTime = true,
        .validEndTime = 2000,
    };
    authParam.tokenSchedules.assign(MAX_TOKEN_SCHEDULE_COUNT + 1, schedule);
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
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
