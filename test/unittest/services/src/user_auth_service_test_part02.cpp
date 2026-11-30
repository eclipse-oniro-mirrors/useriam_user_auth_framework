/*
 * Copyright (C) 2022-2024 Huawei Device Co., Ltd.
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

#include <future>

#include "iam_common_defines.h"
#include "iam_ptr.h"

#include "executor_messenger_service.h"
#include "mock_event_listener.h"
#include "mock_context.h"
#include "mock_user_auth_engine.h"
#include "mock_ipc_common.h"
#include "mock_modal_callback.h"
#include "mock_user_access_ctrl_callback.h"
#include "mock_user_auth_callback.h"
#include "mock_user_auth_service.h"
#include "mock_resource_node.h"
#include "mock_widget_callback_interface.h"
#include "resource_node_pool.h"
#include "user_auth_service.h"
#include "user_auth_helper.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

static void InitIpcAuthParamInner(IpcAuthParamInner &authParam,
    std::vector<uint8_t> &challenge, std::vector<int32_t> &authTypes, int32_t authTrustLevel)
{
    authParam.challenge = challenge;
    authParam.authTypes = authTypes;
    authParam.authTrustLevel = authTrustLevel;
}

static void InitIpcWidgetParamInner(IpcWidgetParamInner &widgetParam,
    const std::string &title, const std::string &navigationButtonText, int32_t windowMode)
{
    widgetParam.title = title;
    widgetParam.navigationButtonText = navigationButtonText;
    widgetParam.windowMode = windowMode;
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_001, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "确定", 0);
    sptr<IIamCallback> testUserAuthCallback(nullptr);
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testUserAuthCallback, testModalCallback,
        contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_002, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_003, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_004, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, CHECK_PERMISSION_FAILED);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidgetTokenSchedule001, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    authParam.tokenSchedules = { IpcTokenSchedule {
        .hasValidStartTime = true,
        .validStartTime = 1000,
        .hasValidEndTime = true,
        .validEndTime = 2000,
    } };
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;

    // non-system caller: system gate must reject before the capability check, fail-closed
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, CHECK_SYSTEM_APP_FAILED);
            return SUCCESS;
        });
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, CHECK_SYSTEM_APP_FAILED);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);

    // system caller: widget auth does not consume token schedule, reject instead of silently ignoring it
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, INVALID_PARAMETERS);
            return SUCCESS;
        });
    ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidgetSystemOnlyParam001, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    authParam.credentialIdList = {1};
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;

    // non-system caller: credentialIdList is system-api-only, so the unified gate rejects it
    // before any widget capability or permission check
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, CHECK_SYSTEM_APP_FAILED);
            return SUCCESS;
        });
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, CHECK_SYSTEM_APP_FAILED);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserAuthTypesNotEmpty001, TestSize.Level0)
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
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback());
    EXPECT_NE(testCallback, nullptr);
    // single-element list: a caller skipped the client-side fold
    authParam.authTypes = {FACE};
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    int32_t ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);

    // multi-element list: internal auth is single-type by contract
    authParam.authTypes = {FACE, FINGERPRINT};
    ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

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
    IpcCommon::AddPermission(IS_SYSTEM_APP);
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
    IpcCommon::AddPermission(IS_SYSTEM_APP);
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
        .userId = 125,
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
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    int32_t ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

namespace {
// one terminal result per case: four system-gate rejections, then an authTypes
// rejection, then a schedule rejection
constexpr int kSystemOnlyParamResultCount = 6;
// arbitrary timestamps; the end not being after the start keeps the schedule malformed
constexpr int64_t kScheduleTestStartTime = 2000;
constexpr int64_t kScheduleTestEndTime = 1000;

// one terminal result per case, in phase order: four system-gate rejections, then a
// non-system caller passing the gate (authTypes rejection), then a system caller
// passing the gate (schedule rejection); a single EXPECT_CALL card, since separate
// cards match newest-first regardless of declaration order
void ExpectAuthUserSystemOnlyParamResults(const sptr<MockUserAuthCallback> &testCallback)
{
    EXPECT_CALL(*testCallback, OnResult(_, _))
        .Times(kSystemOnlyParamResultCount)
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, CHECK_SYSTEM_APP_FAILED);
            return SUCCESS;
        })
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, CHECK_SYSTEM_APP_FAILED);
            return SUCCESS;
        })
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, CHECK_SYSTEM_APP_FAILED);
            return SUCCESS;
        })
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, CHECK_SYSTEM_APP_FAILED);
            return SUCCESS;
        })
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, INVALID_PARAMETERS);
            return SUCCESS;
        })
        .WillOnce([](int32_t result, const std::vector<uint8_t> &extraInfo) {
            EXPECT_EQ(result, INVALID_PARAMETERS);
            return SUCCESS;
        });
}

// runs one AuthUser attempt and asserts the return code and that no context was created
void AuthUserAndExpect(UserAuthService &service, const IpcAuthParamInner &authParam,
    const IpcRemoteAuthParam &remoteAuthParam, const sptr<IIamCallback> &callbackInterface,
    uint64_t &contextId, int32_t expected)
{
    int32_t ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, expected);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
}

// every system-only field at once; the malformed schedule keeps the case self-contained
void SetAllSystemOnlyAuthParams(IpcAuthParamInner &authParam)
{
    authParam.hasAdditionalInfo = true;
    authParam.additionalInfo = "display text";
    authParam.authIntent = static_cast<int32_t>(AuthIntent::QUESTION_AUTH);
    authParam.tokenSchedules = { IpcTokenSchedule {
        .hasValidStartTime = true,
        .validStartTime = kScheduleTestStartTime,
        .hasValidEndTime = true,
        .validEndTime = kScheduleTestEndTime,
    } };
}
} // namespace

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserSystemOnlyParam001, TestSize.Level0)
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
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback());
    EXPECT_NE(testCallback, nullptr);
    ExpectAuthUserSystemOnlyParamResults(testCallback);
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;

    // non-system caller: additionalInfo alone trips the system gate
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    authParam.hasAdditionalInfo = true;
    authParam.additionalInfo = "display text";
    authParam.authIntent = static_cast<int32_t>(AuthIntent::DEFAULT);
    AuthUserAndExpect(service, authParam, remoteAuthParam, callbackInterface, contextId, CHECK_SYSTEM_APP_FAILED);

    authParam.hasAdditionalInfo = false;
    authParam.additionalInfo = "";
    authParam.authIntent = static_cast<int32_t>(AuthIntent::QUESTION_AUTH);
    AuthUserAndExpect(service, authParam, remoteAuthParam, callbackInterface, contextId, CHECK_SYSTEM_APP_FAILED);

    // ABANDONED_PIN_AUTH is above the line as well
    authParam.authIntent = static_cast<int32_t>(AuthIntent::ABANDONED_PIN_AUTH);
    AuthUserAndExpect(service, authParam, remoteAuthParam, callbackInterface, contextId, CHECK_SYSTEM_APP_FAILED);

    // non-system caller: a non-empty credentialIdList alone trips the system gate
    authParam.authIntent = static_cast<int32_t>(AuthIntent::DEFAULT);
    authParam.credentialIdList = {1};
    AuthUserAndExpect(service, authParam, remoteAuthParam, callbackInterface, contextId, CHECK_SYSTEM_APP_FAILED);

    // below the line: SILENT_AUTH passes the gate for a non-system caller and runs
    // into the authTypes check instead
    authParam.credentialIdList.clear();
    authParam.authIntent = static_cast<int32_t>(AuthIntent::SILENT_AUTH);
    authParam.authTypes = {FACE};
    AuthUserAndExpect(service, authParam, remoteAuthParam, callbackInterface, contextId, INVALID_PARAMETERS);

    // system caller: every system-only field at once passes the gate and runs into
    // schedule validation
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    SetAllSystemOnlyAuthParams(authParam);
    AuthUserAndExpect(service, authParam, remoteAuthParam, callbackInterface, contextId, INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthUserRemoteAuthParam001, TestSize.Level0)
{
    UserAuthService service;
    IpcAuthParamInner authParam = {
        .userId = 125,
        .challenge = {1, 2, 3, 4},
        .authType = FACE,
        .authTrustLevel = ATL2,
    };
    IpcRemoteAuthParam remoteAuthParam = {
        .isHasRemoteAuthParam = true,
        .verifierNetworkId = "123",
        .collectorNetworkId = "1233324321423412344134",
    };
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback());
    EXPECT_NE(testCallback, nullptr);
    // one terminal result per caller class, in order: caller-gate rejection for the
    // non-system caller, then the schedule+remote rejection for the system caller; a
    // single EXPECT_CALL card, since separate cards match newest-first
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

    // non-system caller: remoteAuthOptions alone trips the caller gate (no other
    // system-only field present, so the system-only gate does not fire first)
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    int32_t ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, CHECK_SYSTEM_APP_FAILED);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);

    // system caller: remoteAuthOptions passes the gate and runs into the
    // schedule+remote combination check (a valid schedule keeps it self-contained)
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    authParam.tokenSchedules = { IpcTokenSchedule {
        .hasValidStartTime = true,
        .validStartTime = 1000,
        .hasValidEndTime = true,
        .validEndTime = 2000,
    } };
    ret = service.AuthUser(authParam, remoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_005, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).WillRepeatedly(Return(FAIL));
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, FAIL);
    service.CancelAuthOrIdentify(contextId, 0);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_006, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).WillRepeatedly(Return(FAIL));
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, FAIL);
    service.CancelAuthOrIdentify(contextId, 0);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_007, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes;
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(2);
    int32_t userId = 1;
    IpcCommon::GetCallingUserId(service, userId);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);

    authParam.authTypes.push_back(FACE);
    authParam.authTypes.push_back(FACE);
    authParam.authTypes.push_back(FACE);
    authParam.authTypes.push_back(FACE);
    ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_008, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {5};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_009, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {ALL};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_010, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {PIN};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, 50000);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, TRUST_LEVEL_NOT_SUPPORT);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_011, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {PIN};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL1);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_012, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {PIN};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL1);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "WidgetParamTitle", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).WillRepeatedly(Return(FAIL));
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, FAIL);
    service.CancelAuthOrIdentify(contextId, 0);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_013, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    auto *tempCallback = static_cast<MockUserAuthCallback *>(testCallback.GetRefPtr());
    EXPECT_NE(tempCallback, nullptr);
    EXPECT_CALL(*tempCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).WillRepeatedly(Return(FAIL));
    sptr<IModalCallback> modalCallback = new MockModalCallback();
    EXPECT_NE(modalCallback, nullptr);
    auto *testModalCallback = static_cast<MockModalCallback *>(modalCallback.GetRefPtr());
    EXPECT_NE(testModalCallback, nullptr);
    EXPECT_CALL(*testModalCallback, SendCommand(_, _)).Times(0);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, modalCallback,
        contextId);
    EXPECT_EQ(ret, FAIL);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_014, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, 50000);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    auto *tempCallback = static_cast<MockUserAuthCallback *>(testCallback.GetRefPtr());
    EXPECT_NE(tempCallback, nullptr);
    EXPECT_CALL(*tempCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback,
        contextId);
    EXPECT_EQ(ret, TRUST_LEVEL_NOT_SUPPORT);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_015, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {FINGERPRINT};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    auto *tempCallback = static_cast<MockUserAuthCallback *>(testCallback.GetRefPtr());
    EXPECT_NE(tempCallback, nullptr);
    EXPECT_CALL(*tempCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).WillRepeatedly(Return(FAIL));
    ON_CALL(*mockHdi, GetCredential).WillByDefault(
        [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo = {
                .credentialId = 1,
                .executorIndex = 0,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(1),
                .executorMatcher = 2,
                .executorSensorHint = 3,
            };
            infos.push_back(tempInfo);
            return SUCCESS;
        }
    );
    ResourceNodePool::Instance().Insert(nullptr);
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback,
        contextId);
    EXPECT_EQ(ret, FAIL);
    service.CancelAuthOrIdentify(contextId, 0);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_016, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {PIN};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    auto *tempCallback = static_cast<MockUserAuthCallback *>(testCallback.GetRefPtr());
    EXPECT_CALL(*tempCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).WillRepeatedly(Return(FAIL));
    ON_CALL(*mockHdi, GetCredential).WillByDefault(
        [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo = {
                .credentialId = 1,
                .executorIndex = 0,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(1),
                .executorMatcher = 2,
                .executorSensorHint = 3,
            };
            infos.push_back(tempInfo);
            return SUCCESS;
        }
    );
    auto resourceNode1 = Common::MakeShared<MockResourceNode>();
    EXPECT_CALL(*resourceNode1, GetExecutorIndex()).WillRepeatedly(Return(0));
    ResourceNodePool::Instance().Insert(resourceNode1);
    ON_CALL(*resourceNode1, GetProperty).WillByDefault([](const Attributes &condition, Attributes &values) {
            return SUCCESS;
        }
    );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, FAIL);
    EXPECT_TRUE(ResourceNodePool::Instance().Delete(0));
    service.CancelAuthOrIdentify(contextId, 0);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_0017, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FINGERPRINT};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    auto *tempCallback = static_cast<MockUserAuthCallback *>(testCallback.GetRefPtr());
    EXPECT_CALL(*tempCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).WillRepeatedly(Return(FAIL));
    ON_CALL(*mockHdi, GetCredential).WillByDefault(
        [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo = {
                .credentialId = 1,
                .executorIndex = 0,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(1),
                .executorMatcher = 2,
                .executorSensorHint = 3,
            };
            infos.push_back(tempInfo);
            return SUCCESS;
        }
    );
    auto resourceNode1 = Common::MakeShared<MockResourceNode>();
    EXPECT_CALL(*resourceNode1, GetExecutorIndex()).WillRepeatedly(Return(0));
    ResourceNodePool::Instance().Insert(resourceNode1);
    ON_CALL(*resourceNode1, GetProperty).WillByDefault([](const Attributes &condition, Attributes &values) {
            values.SetStringValue(Attributes::ATTR_PIN_SUB_TYPE, "test");
            return SUCCESS;
        }
    );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, FAIL);
    EXPECT_TRUE(ResourceNodePool::Instance().Delete(0));
    service.CancelAuthOrIdentify(contextId, 0);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_0018, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FINGERPRINT};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    auto *tempCallback = static_cast<MockUserAuthCallback *>(testCallback.GetRefPtr());
    EXPECT_NE(tempCallback, nullptr);
    EXPECT_CALL(*tempCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    int32_t acquire = 20;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).WillRepeatedly(Return(FAIL));
    ON_CALL(*mockHdi, GetCredential).WillByDefault(
        [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo = {
                .credentialId = 1,
                .executorIndex = 0,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(1),
            };
            infos.push_back(tempInfo);
            return SUCCESS;
        }
    );
    auto resourceNode1 = Common::MakeShared<MockResourceNode>();
    EXPECT_CALL(*resourceNode1, GetExecutorIndex()).WillRepeatedly(Return(0));
    ResourceNodePool::Instance().Insert(resourceNode1);
    ON_CALL(*resourceNode1, GetProperty).WillByDefault([acquire](const Attributes &condition, Attributes &values) {
            values.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, acquire);
            values.SetStringValue(Attributes::ATTR_SENSOR_INFO, "test");
            return SUCCESS;
        }
    );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, FAIL);
    EXPECT_TRUE(ResourceNodePool::Instance().Delete(0));
    service.CancelAuthOrIdentify(contextId, 0);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_0019, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FINGERPRINT};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    auto *tempCallback = static_cast<MockUserAuthCallback *>(testCallback.GetRefPtr());
    EXPECT_NE(tempCallback, nullptr);
    EXPECT_CALL(*tempCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    int32_t acquire = 20;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).WillRepeatedly(Return(FAIL));
    ON_CALL(*mockHdi, GetCredential).WillByDefault(
        [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo = {
                .credentialId = 1,
                .executorIndex = 0,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(1),
            };
            infos.push_back(tempInfo);
            return SUCCESS;
        }
    );
    auto resourceNode1 = Common::MakeShared<MockResourceNode>();
    EXPECT_CALL(*resourceNode1, GetExecutorIndex()).WillRepeatedly(Return(0));
    ResourceNodePool::Instance().Insert(resourceNode1);
    ON_CALL(*resourceNode1, GetProperty).WillByDefault([acquire](const Attributes &condition, Attributes &values) {
            values.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, acquire);
            values.SetStringValue(Attributes::ATTR_SENSOR_INFO, "test");
            values.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, acquire);
            return SUCCESS;
        }
    );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, FAIL);
    EXPECT_TRUE(ResourceNodePool::Instance().Delete(0));
    service.CancelAuthOrIdentify(contextId, 0);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_0020, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {PIN};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    int32_t acquire = 20;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    ON_CALL(*mockHdi, GetCredential).WillByDefault(
        [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo = {
                .credentialId = 1,
                .executorIndex = 0,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(0),
            };
            infos.push_back(tempInfo);
            return SUCCESS;
        }
    );
    auto resourceNode1 = Common::MakeShared<MockResourceNode>();
    EXPECT_CALL(*resourceNode1, GetExecutorIndex()).WillRepeatedly(Return(0));
    ResourceNodePool::Instance().Insert(resourceNode1);
    ON_CALL(*resourceNode1, GetProperty).WillByDefault(
        [acquire](const Attributes &condition, Attributes &values) {
            values.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, acquire);
            values.SetStringValue(Attributes::ATTR_SENSOR_INFO, "test");
            values.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, acquire);
            values.SetInt32Value(Attributes::ATTR_FREEZING_TIME, acquire);
            return SUCCESS;
        }
    );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    EXPECT_TRUE(ResourceNodePool::Instance().Delete(0));
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_0021, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {ALL};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    int32_t acquire = 20;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    ON_CALL(*mockHdi, GetCredential).WillByDefault(
        [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo = {
                .credentialId = 1,
                .executorIndex = 0,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(0),
            };
            infos.push_back(tempInfo);
            return SUCCESS;
        }
    );
    auto resourceNode1 = Common::MakeShared<MockResourceNode>();
    EXPECT_CALL(*resourceNode1, GetExecutorIndex()).WillRepeatedly(Return(0));
    ResourceNodePool::Instance().Insert(resourceNode1);
    ON_CALL(*resourceNode1, GetProperty).WillByDefault(
        [acquire](const Attributes &condition, Attributes &values) {
            values.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, acquire);
            values.SetStringValue(Attributes::ATTR_SENSOR_INFO, "test");
            values.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, acquire);
            values.SetInt32Value(Attributes::ATTR_FREEZING_TIME, acquire);
            return SUCCESS;
        }
    );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    EXPECT_TRUE(ResourceNodePool::Instance().Delete(0));
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_022, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FINGERPRINT};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    int32_t acquire = 20;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    ON_CALL(*mockHdi, GetCredential).WillByDefault(
        [](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo tempInfo = {
                .credentialId = 1,
                .executorIndex = 0,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(1),
            };
            infos.push_back(tempInfo);
            return SUCCESS;
        }
    );
    auto resourceNode1 = Common::MakeShared<MockResourceNode>();
    EXPECT_CALL(*resourceNode1, GetExecutorIndex()).WillRepeatedly(Return(0));
    ResourceNodePool::Instance().Insert(resourceNode1);
    ON_CALL(*resourceNode1, GetProperty).WillByDefault(
        [acquire](const Attributes &condition, Attributes &values) {
            values.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, acquire);
            values.SetStringValue(Attributes::ATTR_SENSOR_INFO, "test");
            values.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, acquire);
            values.SetInt32Value(Attributes::ATTR_FREEZING_TIME, acquire);
            return SUCCESS;
        }
    );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, TYPE_NOT_SUPPORT);
    EXPECT_TRUE(ResourceNodePool::Instance().Delete(0));
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_023, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FINGERPRINT};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    authParam.reuseUnlockResult.isReuse = true;
    authParam.reuseUnlockResult.reuseMode = AUTH_TYPE_IRRELEVANT;
    authParam.reuseUnlockResult.reuseDuration = 5 * 60 *1000;
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, CheckReuseUnlockResult(_, _)).Times(1);
    ON_CALL(*mockHdi, CheckReuseUnlockResult)
        .WillByDefault(
            [](const HdiReuseUnlockParam &info, HdiReuseUnlockInfo &reuseInfo) {
                static const uint32_t USER_AUTH_TOKEN_LEN = 148;
                reuseInfo.token.resize(USER_AUTH_TOKEN_LEN);
                return SUCCESS;
            }
        );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(contextId, REUSE_AUTH_RESULT_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_024, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "确定", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    ON_CALL(*mockHdi, GetValidSolution)
        .WillByDefault(
            [](int32_t userId, const std::vector<int32_t> &authTypes, uint32_t authTrustLevel,
            std::vector<int32_t> &validTypes) {
                validTypes.clear();
                return INVALID_PARAMETERS;
            }
        );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_025, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "确定", WindowModeType::UNKNOWN_WINDOW_MODE);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    ON_CALL(*mockHdi, GetValidSolution)
        .WillByDefault(
            [](int32_t userId, const std::vector<int32_t> &authTypes, uint32_t authTrustLevel,
            std::vector<int32_t> &validTypes) {
                return PIN_EXPIRED;
            }
        );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_026, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    ON_CALL(*mockHdi, GetValidSolution)
        .WillByDefault(
            [](int32_t userId, const std::vector<int32_t> &authTypes, uint32_t authTrustLevel,
            std::vector<int32_t> &validTypes) {
                validTypes.clear();
                validTypes.push_back(AuthType::FACE);
                return SUCCESS;
            }
        );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_027, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FINGERPRINT};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    ON_CALL(*mockHdi, GetValidSolution)
        .WillByDefault(
            [](int32_t userId, const std::vector<int32_t> &authTypes, uint32_t authTrustLevel,
            std::vector<int32_t> &validTypes) {
                validTypes.clear();
                validTypes.push_back(AuthType::FINGERPRINT);
                return SUCCESS;
            }
        );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_028, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {PIN};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    ON_CALL(*mockHdi, GetValidSolution)
        .WillByDefault(
            [](int32_t userId, const std::vector<int32_t> &authTypes, uint32_t authTrustLevel,
            std::vector<int32_t> &validTypes) {
                validTypes.clear();
                validTypes.push_back(AuthType::PIN);
                return SUCCESS;
            }
        );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_029, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {PIN};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    authParam.isUserIdSpecified = true;
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    ON_CALL(*mockHdi, GetValidSolution)
        .WillByDefault(
            [](int32_t userId, const std::vector<int32_t> &authTypes, uint32_t authTrustLevel,
            std::vector<int32_t> &validTypes) {
                validTypes.clear();
                validTypes.push_back(AuthType::PIN);
                return SUCCESS;
            }
        );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_030, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {PIN};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    authParam.isUserIdSpecified = true;
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    ON_CALL(*mockHdi, GetValidSolution)
        .WillByDefault(
            [](int32_t userId, const std::vector<int32_t> &authTypes, uint32_t authTrustLevel,
            std::vector<int32_t> &validTypes) {
                validTypes.clear();
                validTypes.push_back(AuthType::PIN);
                return SUCCESS;
            }
        );
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_031, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FACE, FINGERPRINT};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_032, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1};
    std::vector<int32_t> authTypes = {FINGERPRINT, FACE};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "使用密码验证", "", WindowModeType::FULLSCREEN);
    sptr<IIamCallback> testCallback = new MockUserAuthCallback();
    EXPECT_NE(testCallback, nullptr);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _)).Times(0);
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, testCallback, testModalCallback, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_CompanionDevice_001, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {static_cast<int32_t>(AuthType::COMPANION_DEVICE)};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "Companion Device Auth", "", WindowModeType::DIALOG_BOX);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).Times(1);
    ON_CALL(*mockHdi, GetValidSolution).WillByDefault([](auto userId, auto &authTypes,
        auto authTrustLevel, auto &validTypes) {
        validTypes = {AuthType::COMPANION_DEVICE};
        return SUCCESS;
    });
    ON_CALL(*mockHdi, GetCredential).WillByDefault([](auto userId, auto authType, auto &infos) {
        infos.push_back({.credentialId = 1, .executorIndex = 0, .templateId = 3,
            .authType = static_cast<HdiAuthType>(AuthType::COMPANION_DEVICE)});
        return SUCCESS;
    });
    auto resourceNode = Common::MakeShared<MockResourceNode>();
    EXPECT_CALL(*resourceNode, GetExecutorIndex()).WillRepeatedly(Return(0));
    ResourceNodePool::Instance().Insert(resourceNode);
    ON_CALL(*resourceNode, GetProperty).WillByDefault([](auto &condition, auto &values) {
        values.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, -1);
        values.SetInt32Value(Attributes::ATTR_FREEZING_TIME, 0);
        return SUCCESS;
    });
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(contextId, BAD_CONTEXT_ID);
    service.CancelAuthOrIdentify(contextId, 0);
    EXPECT_TRUE(ResourceNodePool::Instance().Delete(0));
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_CompanionDeviceWithPin_001, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {static_cast<int32_t>(AuthType::COMPANION_DEVICE), PIN};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "Mixed Auth", "", WindowModeType::DIALOG_BOX);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).Times(0);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_CompanionDeviceWithPrivatePin_001, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {static_cast<int32_t>(AuthType::COMPANION_DEVICE),
        static_cast<int32_t>(AuthType::PRIVATE_PIN)};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "Mixed Auth", "", WindowModeType::DIALOG_BOX);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_CompanionDeviceHdiFail_001, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {static_cast<int32_t>(AuthType::COMPANION_DEVICE)};
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "Companion Device Auth", "", WindowModeType::DIALOG_BOX);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetAvailableStatus(_, _, _, _)).Times(0);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _)).Times(1);
    ON_CALL(*mockHdi, GetValidSolution)
        .WillByDefault(
            [](int32_t userId, const std::vector<int32_t> &authTypes, uint32_t authTrustLevel,
            std::vector<int32_t> &validTypes) {
                validTypes.clear();
                validTypes.push_back(AuthType::COMPANION_DEVICE);
                return GENERAL_ERROR;
            }
        );
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, GENERAL_ERROR);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_ThreeTypesCombo_001, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {
        static_cast<int32_t>(AuthType::FACE),
        static_cast<int32_t>(AuthType::FINGERPRINT),
        static_cast<int32_t>(AuthType::COMPANION_DEVICE)
    };
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "Three Types Auth", "", WindowModeType::DIALOG_BOX);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceAuthWidget_CompanionDeviceWithPinAndPrivatePin_001, TestSize.Level0)
{
    UserAuthService service;
    int32_t apiVersion = 10;
    std::vector<uint8_t> challenge = {1, 2, 3, 4};
    std::vector<int32_t> authTypes = {
        static_cast<int32_t>(AuthType::COMPANION_DEVICE),
        PIN,
        static_cast<int32_t>(AuthType::PRIVATE_PIN)
    };
    IpcAuthParamInner authParam;
    InitIpcAuthParamInner(authParam, challenge, authTypes, ATL2);
    IpcWidgetParamInner widgetParam;
    InitIpcWidgetParamInner(widgetParam, "Three Types Auth", "", WindowModeType::DIALOG_BOX);
    sptr<MockUserAuthCallback> testCallback(new (std::nothrow) MockUserAuthCallback);
    EXPECT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    sptr<IIamCallback> callbackInterface = testCallback;
    sptr<IModalCallback> testModalCallback(nullptr);
    uint64_t contextId = 0;
    int32_t ret = service.AuthWidget(apiVersion, authParam, widgetParam, callbackInterface, testModalCallback,
        contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceCheckPrivatePinEnroll_ThreeTypesWithoutFace_001, TestSize.Level0)
{
    UserAuthService service;
    std::vector<AuthType> authTypeList;
    authTypeList.push_back(AuthType::FINGERPRINT);
    authTypeList.push_back(AuthType::PRIVATE_PIN);
    std::vector<AuthType> validAuthTypeList;
    validAuthTypeList.push_back(AuthType::FINGERPRINT);
    validAuthTypeList.push_back(AuthType::COMPANION_DEVICE);
    validAuthTypeList.push_back(AuthType::PIN);
    EXPECT_EQ(service.CheckPrivatePinEnroll(authTypeList, validAuthTypeList), true);
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceCheckPrivatePinEnroll_ThreeTypesWithoutFinger_001, TestSize.Level0)
{
    UserAuthService service;
    std::vector<AuthType> authTypeList;
    authTypeList.push_back(AuthType::FACE);
    authTypeList.push_back(AuthType::PRIVATE_PIN);
    std::vector<AuthType> validAuthTypeList;
    validAuthTypeList.push_back(AuthType::FACE);
    validAuthTypeList.push_back(AuthType::COMPANION_DEVICE);
    validAuthTypeList.push_back(AuthType::PIN);
    EXPECT_EQ(service.CheckPrivatePinEnroll(authTypeList, validAuthTypeList), true);
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceCheckPrivatePinEnroll_ThreeTypesWithoutCompanion_001, TestSize.Level0)
{
    UserAuthService service;
    std::vector<AuthType> authTypeList;
    authTypeList.push_back(AuthType::FINGERPRINT);
    authTypeList.push_back(AuthType::FACE);
    authTypeList.push_back(AuthType::PRIVATE_PIN);
    std::vector<AuthType> validAuthTypeList;
    validAuthTypeList.push_back(AuthType::FINGERPRINT);
    validAuthTypeList.push_back(AuthType::FACE);
    validAuthTypeList.push_back(AuthType::PIN);
    EXPECT_EQ(service.CheckPrivatePinEnroll(authTypeList, validAuthTypeList), true);
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceCheckValidSolution_NaviBtnWithOnlyCompanion_001, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> challenge = {1};
    ContextFactory::AuthWidgetContextPara para;
    para.userId = 100;
    const WidgetParamInner widgetParam = {
        .title = "test_title",
        .navigationButtonText = "navButton",
        .windowMode = WindowModeType::DIALOG_BOX,
    };
    const AuthParamInner authParam = {
        .userId = para.userId,
        .challenge = challenge,
        .authTypes = {AuthType::COMPANION_DEVICE},
        .authTrustLevel = ATL3,
        .isUserIdSpecified = true,
    };
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    std::vector<AuthType> validTypeList;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _))
        .WillOnce([](int32_t userId, const std::vector<int32_t> &authTypes,
            uint32_t authTrustLevel, std::vector<int32_t> &validTypes) {
            validTypes.push_back(static_cast<int32_t>(AuthType::COMPANION_DEVICE));
            return SUCCESS;
        });
    para.authTypeList = authParam.authTypes;
    para.atl = authParam.authTrustLevel;
    para.widgetParam = widgetParam;
    para.credentialIdList = authParam.credentialIdList;
    para.skipLockedBiometricAuth = authParam.skipLockedBiometricAuth;
    int32_t ret = service.CheckValidSolution(para, validTypeList);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    MockUserAuthEngine::Holder::GetInstance().Reset();
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceCheckValidSolution_Fullscreen_OnlyFace_001, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> challenge = {1};
    ContextFactory::AuthWidgetContextPara para;
    para.userId = 100;
    const WidgetParamInner widgetParam = {
        .title = "test_title",
        .navigationButtonText = "",
        .windowMode = WindowModeType::FULLSCREEN,
    };
    const AuthParamInner authParam = {
        .userId = para.userId,
        .challenge = challenge,
        .authTypes = {AuthType::FACE},
        .authTrustLevel = ATL3,
        .isUserIdSpecified = true,
    };
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    std::vector<AuthType> validTypeList;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _))
        .WillOnce([](int32_t userId, const std::vector<int32_t> &authTypes,
            uint32_t authTrustLevel, std::vector<int32_t> &validTypes) {
            validTypes.push_back(static_cast<int32_t>(AuthType::FACE));
            return SUCCESS;
        });
    para.authTypeList = authParam.authTypes;
    para.atl = authParam.authTrustLevel;
    para.widgetParam = widgetParam;
    para.credentialIdList = authParam.credentialIdList;
    para.skipLockedBiometricAuth = authParam.skipLockedBiometricAuth;
    int32_t ret = service.CheckValidSolution(para, validTypeList);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    MockUserAuthEngine::Holder::GetInstance().Reset();
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceCheckValidSolution_Fullscreen_OnlyFinger_001, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> challenge = {1};
    ContextFactory::AuthWidgetContextPara para;
    para.userId = 100;
    const WidgetParamInner widgetParam = {
        .title = "test_title",
        .navigationButtonText = "",
        .windowMode = WindowModeType::FULLSCREEN,
    };
    const AuthParamInner authParam = {
        .userId = para.userId,
        .challenge = challenge,
        .authTypes = {AuthType::FINGERPRINT},
        .authTrustLevel = ATL3,
        .isUserIdSpecified = true,
    };
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    std::vector<AuthType> validTypeList;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _))
        .WillOnce([](int32_t userId, const std::vector<int32_t> &authTypes,
            uint32_t authTrustLevel, std::vector<int32_t> &validTypes) {
            validTypes.push_back(static_cast<int32_t>(AuthType::FINGERPRINT));
            return SUCCESS;
        });
    para.authTypeList = authParam.authTypes;
    para.atl = authParam.authTrustLevel;
    para.widgetParam = widgetParam;
    para.credentialIdList = authParam.credentialIdList;
    para.skipLockedBiometricAuth = authParam.skipLockedBiometricAuth;
    int32_t ret = service.CheckValidSolution(para, validTypeList);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    MockUserAuthEngine::Holder::GetInstance().Reset();
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceCheckValidSolution_Fullscreen_OnlyCompanion_001, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> challenge = {1};
    ContextFactory::AuthWidgetContextPara para;
    para.userId = 100;
    const WidgetParamInner widgetParam = {
        .title = "test_title",
        .navigationButtonText = "",
        .windowMode = WindowModeType::FULLSCREEN,
    };
    const AuthParamInner authParam = {
        .userId = para.userId,
        .challenge = challenge,
        .authTypes = {AuthType::COMPANION_DEVICE},
        .authTrustLevel = ATL3,
        .isUserIdSpecified = true,
    };
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    std::vector<AuthType> validTypeList;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _))
        .WillOnce([](int32_t userId, const std::vector<int32_t> &authTypes,
            uint32_t authTrustLevel, std::vector<int32_t> &validTypes) {
            validTypes.push_back(static_cast<int32_t>(AuthType::COMPANION_DEVICE));
            return SUCCESS;
        });
    para.authTypeList = authParam.authTypes;
    para.atl = authParam.authTrustLevel;
    para.widgetParam = widgetParam;
    para.credentialIdList = authParam.credentialIdList;
    para.skipLockedBiometricAuth = authParam.skipLockedBiometricAuth;
    int32_t ret = service.CheckValidSolution(para, validTypeList);
    EXPECT_EQ(ret, SUCCESS);
    MockUserAuthEngine::Holder::GetInstance().Reset();
    IpcCommon::DeleteAllPermission();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceCheckValidSolution_Fullscreen_FaceAndFinger_001, TestSize.Level0)
{
    UserAuthService service;
    std::vector<uint8_t> challenge = {1};
    ContextFactory::AuthWidgetContextPara para;
    para.userId = 100;
    const WidgetParamInner widgetParam = {
        .title = "test_title",
        .navigationButtonText = "",
        .windowMode = WindowModeType::FULLSCREEN,
    };
    const AuthParamInner authParam = {
        .userId = para.userId,
        .challenge = challenge,
        .authTypes = {AuthType::FACE, AuthType::FINGERPRINT},
        .authTrustLevel = ATL3,
        .isUserIdSpecified = true,
    };
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_APP);
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    std::vector<AuthType> validTypeList;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetValidSolution(_, _, _, _))
        .WillOnce([](int32_t userId, const std::vector<int32_t> &authTypes,
            uint32_t authTrustLevel, std::vector<int32_t> &validTypes) {
            validTypes.push_back(static_cast<int32_t>(AuthType::FACE));
            validTypes.push_back(static_cast<int32_t>(AuthType::FINGERPRINT));
            return SUCCESS;
        });
    para.authTypeList = authParam.authTypes;
    para.atl = authParam.authTrustLevel;
    para.widgetParam = widgetParam;
    para.credentialIdList = authParam.credentialIdList;
    para.skipLockedBiometricAuth = authParam.skipLockedBiometricAuth;
    int32_t ret = service.CheckValidSolution(para, validTypeList);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    MockUserAuthEngine::Holder::GetInstance().Reset();
    IpcCommon::DeleteAllPermission();
}

static void MockForPinExpiredProfile(uint64_t executorIndex)
{
    constexpr int32_t testRemainTimes = 5;
    constexpr int32_t testFreezingTime = 0;
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _)).WillOnce(
        [executorIndex](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            HdiCredentialInfo temp = {
                .credentialId = 1,
                .executorIndex = executorIndex,
                .templateId = 3,
                .authType = static_cast<HdiAuthType>(AuthType::PRIVATE_PIN),
                .executorMatcher = 2,
                .executorSensorHint = 3,
            };
            infos.push_back(temp);
            return SUCCESS;
        }
    );
    auto resourceNode = Common::MakeShared<MockResourceNode>();
    EXPECT_NE(resourceNode, nullptr);
    EXPECT_CALL(*resourceNode, GetExecutorIndex()).WillRepeatedly(Return(executorIndex));
    ON_CALL(*resourceNode, GetProperty).WillByDefault(
        [](const Attributes &condition, Attributes &values) {
            values.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, PinSubType::PIN_NUMBER);
            values.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, testRemainTimes);
            values.SetInt32Value(Attributes::ATTR_FREEZING_TIME, testFreezingTime);
            return SUCCESS;
        }
    );
    EXPECT_TRUE(ResourceNodePool::Instance().Insert(resourceNode));
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceProcessPinExpired_001, TestSize.Level0)
{
    UserAuthService service;
    int ret = PIN_EXPIRED;
    AuthParamInner authParam = {
        .authTypes = {FACE, PIN, PRIVATE_PIN},
        .authTrustLevel = ATL2,
        .isUserIdSpecified = true,
    };
    std::vector<AuthType> validType = {FACE, PIN, PRIVATE_PIN};
    ContextFactory::AuthWidgetContextPara para = {
        .userId = 100,
        .isPinExpired = true
    };
    para.authTypeList = authParam.authTypes;
    constexpr uint64_t executorIndex = 61;
    MockForPinExpiredProfile(executorIndex);

    int32_t result = service.ProcessPinExpired(ret, validType, para);
    EXPECT_EQ(result, SUCCESS);
    EXPECT_TRUE(para.isPinExpired);
    ASSERT_EQ(validType.size(), 1);
    EXPECT_EQ(validType[0], AuthType::PRIVATE_PIN);
    auto iter = para.authProfileMap.find(AuthType::PRIVATE_PIN);
    EXPECT_NE(iter, para.authProfileMap.end());
    EXPECT_EQ(iter->second.pinSubType, PinSubType::PIN_NUMBER);
    EXPECT_TRUE(ResourceNodePool::Instance().Delete(executorIndex));
    MockUserAuthEngine::Holder::GetInstance().Reset();
}

HWTEST_F(UserAuthServiceTest, UserAuthServiceProcessPinExpired_002, TestSize.Level0)
{
    UserAuthService service;
    int ret = PIN_EXPIRED;
    AuthParamInner authParam = {
        .authTypes = {FACE, PIN, PRIVATE_PIN}, .authTrustLevel = ATL2,
        .isUserIdSpecified = true,
    };
    std::vector<AuthType> validType = {FACE, PIN, PRIVATE_PIN};
    ContextFactory::AuthWidgetContextPara para = {
        .userId = 100, .isPinExpired = true
    };
    para.authTypeList = authParam.authTypes;

    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    EXPECT_NE(mockHdi, nullptr);
    EXPECT_CALL(*mockHdi, GetCredential(_, _, _)).WillOnce(Return(GENERAL_ERROR));

    int32_t result = service.ProcessPinExpired(ret, validType, para);
    EXPECT_EQ(result, GENERAL_ERROR);
    EXPECT_TRUE(para.isPinExpired);
    ASSERT_EQ(validType.size(), 1);
    EXPECT_EQ(validType[0], AuthType::PRIVATE_PIN);
    EXPECT_EQ(para.authProfileMap.find(AuthType::PRIVATE_PIN), para.authProfileMap.end());
    MockUserAuthEngine::Holder::GetInstance().Reset();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
