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

#include "fake_thread_handler.h"

#include "attributes.h"
#include "context_pool.h"
#include "iam_defines.h"
#include "mock_user_auth_engine.h"
#include "mock_ipc_common.h"
#include "mock_resource_node.h"
#include "mock_user_auth_callback.h"
#include "resource_node_pool.h"
#include "sudo_auth_context.h"
#include "thread_handler.h"
#include "widget_context.h"
#include "user_auth_service.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t PIN_EXECUTOR_INDEX = 621;
constexpr int32_t SUDO_TEST_USER = 123;
// drain passes: EnsureTask only waits out tasks posted before it, not their nested posts
constexpr int32_t DRAIN_PASSES = 3;
constexpr uint64_t SEEDED_CONTEXT_ID = 100;
constexpr int32_t REUSE_DURATION_MS = 1000;
constexpr uint64_t FACE_SCHEDULE_ID = 21;
constexpr uint64_t FACE_TEMPLATE_ID = 31;

void DrainSerialThread()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    for (int pass = 0; pass < DRAIN_PASSES; ++pass) {
        handler->EnsureTask([]() {});
    }
}

IpcAuthParamInner MakeSudoIpcParam(const std::string &additionalInfo)
{
    IpcAuthParamInner ipcAuthParamInner = {};
    ipcAuthParamInner.userId = SUDO_TEST_USER;
    ipcAuthParamInner.isUserIdSpecified = true;
    ipcAuthParamInner.challenge = {1, 2, 3};
    ipcAuthParamInner.authType = static_cast<int32_t>(AuthType::PIN);
    ipcAuthParamInner.authTrustLevel = static_cast<int32_t>(ATL2);
    ipcAuthParamInner.authIntent = static_cast<int32_t>(AuthIntent::SUDO_PIN_AUTH);
    ipcAuthParamInner.additionalInfo = additionalInfo;
    ipcAuthParamInner.hasAdditionalInfo = true;
    return ipcAuthParamInner;
}

// The plain auth context must stay pooled and running, so the face credential
// and the executor of its schedule have to exist.
void ArmFaceCredential(const std::shared_ptr<MockUserAuthEngine> &mockHdi)
{
    ON_CALL(*mockHdi, GetCredential(_, _, _))
        .WillByDefault([](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            infos.push_back({.credentialId = 1, .executorIndex = PIN_EXECUTOR_INDEX, .templateId = 9,
                .authType = static_cast<HdiAuthType>(AuthType::FACE), .executorMatcher = 1,
                .executorSensorHint = 1, .authSubType = 0});
            return SUCCESS;
        });
}

void ArmFaceSchedule(const std::shared_ptr<MockUserAuthEngine> &mockHdi)
{
    ON_CALL(*mockHdi, BeginAuthenticationExt(_, _, _, _))
        .WillByDefault([](uint64_t contextId, const HdiAuthParamExt &param,
            std::vector<HdiScheduleInfo> &scheduleInfos, AcquireInfoCallback &) {
            HdiScheduleInfo scheduleInfo = {};
            scheduleInfo.authType = HdiAuthType::FACE;
            scheduleInfo.executorMatcher = 0;
            scheduleInfo.executorIndexes.push_back(PIN_EXECUTOR_INDEX);
            scheduleInfo.scheduleId = FACE_SCHEDULE_ID;
            scheduleInfo.scheduleMode = ScheduleMode::AUTH;
            scheduleInfo.templateIds.push_back(FACE_TEMPLATE_ID);
            scheduleInfo.executorMessages.push_back(std::vector<uint8_t>(1));
            scheduleInfos.push_back(scheduleInfo);
            return SUCCESS;
        });
}
} // namespace

class UserAuthServiceSudoTest : public testing::Test {
public:
    void SetUp() override
    {
        // earlier suites may leave armed HDI expectations on the shared mock that
        // would shadow this suite's ON_CALL defaults
        MockUserAuthEngine::Holder::GetInstance().Reset();
        IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
        IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    }

    void TearDown() override
    {
        DrainSerialThread();
        for (auto &context : ContextPool::Instance().SelectAll()) {
            auto ctx = context.lock();
            if (ctx != nullptr) {
                ContextPool::Instance().Delete(ctx->GetContextId());
            }
        }
        // Deletes can post arbitration starts/stops; flush them before the mocks die
        DrainSerialThread();
        ResourceNodePool::Instance().Delete(PIN_EXECUTOR_INDEX);
        MockUserAuthEngine::Holder::GetInstance().Reset();
        IpcCommon::DeleteAllPermission();
        IpcCommon::SetNativeRootFlag(false);
    }
};

HWTEST_F(UserAuthServiceSudoTest, UserAuthServiceSudoAuthAccepted, TestSize.Level0)
{
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    // No credential -> NOT_ENROLLED terminal keeps the case self-contained.
    ON_CALL(*mockHdi, GetCredential(_, _, _))
        .WillByDefault([](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            return SUCCESS;
        });

    UserAuthService service;
    auto testCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
    ASSERT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(ResultCode::NOT_ENROLLED, _)).Times(1);

    IpcRemoteAuthParam ipcRemoteAuthParam = {};
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    int32_t ret = service.AuthUser(MakeSudoIpcParam("sudo title"), ipcRemoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(contextId, BAD_CONTEXT_ID);
    DrainSerialThread();
    EXPECT_EQ(ContextPool::Instance().Select(contextId).lock(), nullptr);
}

HWTEST_F(UserAuthServiceSudoTest, UserAuthServiceSudoAuthNonSystemCallerRejected, TestSize.Level0)
{
    // an internal-perm hap that is neither a native SA nor a system app is caught by
    // the system-only param gate (sudo intent >= QUESTION_AUTH) before the sudo caller gate
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);

    UserAuthService service;
    auto testCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
    ASSERT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(CHECK_SYSTEM_APP_FAILED, _)).Times(1);

    IpcRemoteAuthParam ipcRemoteAuthParam = {};
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    int32_t ret = service.AuthUser(MakeSudoIpcParam("sudo title"), ipcRemoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, CHECK_SYSTEM_APP_FAILED);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    DrainSerialThread();
}

HWTEST_F(UserAuthServiceSudoTest, UserAuthServiceSudoAuthParamRejected, TestSize.Level0)
{
    UserAuthService service;
    IpcRemoteAuthParam ipcRemoteAuthParam = {};

    auto expectRejected = [&service](IpcAuthParamInner &ipcAuthParamInner, IpcRemoteAuthParam &remoteParam) {
        auto testCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
        ASSERT_NE(testCallback, nullptr);
        EXPECT_CALL(*testCallback, OnResult(ResultCode::INVALID_PARAMETERS, _)).Times(1);
        sptr<IIamCallback> callbackInterface = testCallback;
        uint64_t contextId = SEEDED_CONTEXT_ID;
        int32_t ret = service.AuthUser(ipcAuthParamInner, remoteParam, callbackInterface, contextId);
        EXPECT_EQ(ret, INVALID_PARAMETERS);
        EXPECT_EQ(contextId, BAD_CONTEXT_ID);
        auto contexts = ContextPool::Instance().Select(SUDO_AUTH_CONTEXT);
        EXPECT_TRUE(contexts.empty());
    };

    // authType not PIN
    auto param = MakeSudoIpcParam("sudo title");
    param.authType = static_cast<int32_t>(AuthType::FACE);
    expectRejected(param, ipcRemoteAuthParam);

    // empty additionalInfo
    param = MakeSudoIpcParam("");
    expectRejected(param, ipcRemoteAuthParam);

    // over ADDITIONAL_INFO_MAX characters
    param = MakeSudoIpcParam(std::string(ADDITIONAL_INFO_MAX + 1, 'x'));
    expectRejected(param, ipcRemoteAuthParam);

    // reuse unlock result not allowed
    param = MakeSudoIpcParam("sudo title");
    param.reuseUnlockResult.isReuse = true;
    param.reuseUnlockResult.reuseDuration = REUSE_DURATION_MS;
    expectRejected(param, ipcRemoteAuthParam);

    // remote auth not allowed
    param = MakeSudoIpcParam("sudo title");
    IpcRemoteAuthParam remoteParam = {};
    remoteParam.isHasRemoteAuthParam = true;
    expectRejected(param, remoteParam);

    // tokenRedemptionSchedules with remote param is rejected: sudo does not accept remote param,
    // and schedule+remote is rejected at the AuthUser param gate
    param = MakeSudoIpcParam("sudo title");
    // an otherwise-valid schedule keeps the schedule+remote rule the only violated one
    param.tokenRedemptionSchedules = { IpcRedemptionSchedule { .windowDuration = 60000 } };
    expectRejected(param, remoteParam);
}

HWTEST_F(UserAuthServiceSudoTest, UserAuthServiceAdditionalInfoTooLongRejectedForAllIntents, TestSize.Level0)
{
    // additionalInfo length validation applies to all auth intents, not only sudo
    UserAuthService service;
    IpcRemoteAuthParam ipcRemoteAuthParam = {};
    auto expectRejected = [&service](IpcAuthParamInner &ipcAuthParamInner) {
        auto testCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
        ASSERT_NE(testCallback, nullptr);
        EXPECT_CALL(*testCallback, OnResult(ResultCode::INVALID_PARAMETERS, _)).Times(1);
        sptr<IIamCallback> callbackInterface = testCallback;
        uint64_t contextId = 0;
        IpcRemoteAuthParam remoteParam = {};
        int32_t ret = service.AuthUser(ipcAuthParamInner, remoteParam, callbackInterface, contextId);
        EXPECT_EQ(ret, INVALID_PARAMETERS);
        EXPECT_EQ(contextId, BAD_CONTEXT_ID);
        EXPECT_EQ(ContextPool::Instance().Select(contextId).lock(), nullptr);
    };

    // default intent: over ADDITIONAL_INFO_MAX ASCII characters
    auto param = MakeSudoIpcParam(std::string(ADDITIONAL_INFO_MAX + 1, 'x'));
    param.authIntent = static_cast<int32_t>(AuthIntent::DEFAULT);
    expectRejected(param);

    // multi-byte characters are counted as UTF-8 characters, not bytes
    std::string multiByteInfo;
    for (int32_t i = 0; i < ADDITIONAL_INFO_MAX + 1; ++i) {
        multiByteInfo += "你";
    }
    param = MakeSudoIpcParam(multiByteInfo);
    param.authIntent = static_cast<int32_t>(AuthIntent::DEFAULT);
    expectRejected(param);
}

HWTEST_F(UserAuthServiceSudoTest, UserAuthServiceSudoAuthRejectsRedemptionSchedule, TestSize.Level0)
{
    // sudo auth rejects redemption schedules at the AuthUser param gate; a system caller is required
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);

    UserAuthService service;
    auto testCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
    ASSERT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(ResultCode::INVALID_PARAMETERS, _)).Times(1);

    IpcAuthParamInner param = MakeSudoIpcParam("sudo title");
    param.tokenRedemptionSchedules = { IpcRedemptionSchedule { .windowDuration = 60000 } };

    IpcRemoteAuthParam ipcRemoteAuthParam = {};
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    int32_t ret = service.AuthUser(param, ipcRemoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, INVALID_PARAMETERS);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    auto contexts = ContextPool::Instance().Select(SUDO_AUTH_CONTEXT);
    EXPECT_TRUE(contexts.empty());
}

// pins a last-attempt pin credential behind the mock executor so the SUDO routes
// to the dialog branch
void PrimeDialogBranchExecutor()
{
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    ON_CALL(*mockHdi, GetCredential(_, _, _))
        .WillByDefault([](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            infos.push_back({.credentialId = 1, .executorIndex = PIN_EXECUTOR_INDEX, .templateId = 9,
                .authType = static_cast<HdiAuthType>(AuthType::PIN), .executorMatcher = 1,
                .executorSensorHint = 1, .authSubType = static_cast<uint64_t>(PinSubType::PIN_SIX)});
            return SUCCESS;
        });
    auto resourceNode = MockResourceNode::CreateWithExecuteIndex(PIN_EXECUTOR_INDEX, PIN, ALL_IN_ONE);
    ASSERT_TRUE(ResourceNodePool::Instance().Insert(resourceNode));
    auto *node = static_cast<MockResourceNode *>(resourceNode.get());
    ON_CALL(*node, GetProperty(_, _))
        .WillByDefault([](const Attributes &condition, Attributes &values) {
            values.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, 1);
            values.SetInt32Value(Attributes::ATTR_FREEZING_TIME, 0);
            values.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE, static_cast<int32_t>(PinSubType::PIN_SIX));
            return SUCCESS;
        });
}

HWTEST_F(UserAuthServiceSudoTest, UserAuthServiceSudoAuthDialogBranch, TestSize.Level0)
{
    PrimeDialogBranchExecutor();

    UserAuthService service;
    auto testCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
    ASSERT_NE(testCallback, nullptr);
    // no UI extension here: the dialog child waits in the widget FSM forever, so drive
    // the terminal by cancelling -- the cascade delivers exactly one CANCELED
    EXPECT_CALL(*testCallback, OnResult(ResultCode::CANCELED, _)).Times(1);

    IpcRemoteAuthParam ipcRemoteAuthParam = {};
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    // additionalInfo is a JSON envelope; ResolveWidgetTitle extracts its "title" field
    int32_t ret = service.AuthUser(MakeSudoIpcParam(R"({"title":"last chance"})"), ipcRemoteAuthParam,
        callbackInterface, contextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(contextId, BAD_CONTEXT_ID);
    DrainSerialThread();

    // SUDO orchestrator entered the pool and routed to the dialog branch.
    auto sudoContext = ContextPool::Instance().Select(contextId).lock();
    ASSERT_NE(sudoContext, nullptr);
    EXPECT_EQ(sudoContext->GetContextType(), SUDO_AUTH_CONTEXT);
    EXPECT_EQ(sudoContext->GetAuthIntent(), AuthIntent::SUDO_PIN_AUTH);

    // the dialog title comes from the "title" field of the caller's additionalInfo envelope
    auto widgetChildren = ContextPool::Instance().Select(WIDGET_AUTH_CONTEXT);
    ASSERT_EQ(widgetChildren.size(), 1UL);
    auto dialogChild = std::static_pointer_cast<WidgetContext>(widgetChildren.front().lock());
    ASSERT_NE(dialogChild, nullptr);
    EXPECT_EQ(dialogChild->para_.widgetParam.title, "last chance");
    // the dialog child carries the sudo intent so its inner auth events are traced as sudo,
    // not as a plain default-intent PIN auth
    EXPECT_EQ(dialogChild->para_.authIntent, AuthIntent::SUDO_PIN_AUTH);

    auto cancelHandler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(cancelHandler, nullptr);
    cancelHandler->PostTask([sudoContext]() { sudoContext->Stop(); });
    // the stop cascade is a chain of posted tasks: poll-drain instead of betting
    // on a fixed count
    constexpr int32_t pollRounds = 100;
    bool parentReleased = false;
    for (int32_t i = 0; i < pollRounds; ++i) {
        DrainSerialThread();
        if (ContextPool::Instance().Select(contextId).lock() == nullptr) {
            parentReleased = true;
            break;
        }
    }
    EXPECT_TRUE(parentReleased);
}

HWTEST_F(UserAuthServiceSudoTest, UserAuthServiceSudoAuthPermissionDenied, TestSize.Level0)
{
    IpcCommon::DeleteAllPermission();
    UserAuthService service;
    auto testCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
    ASSERT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(ResultCode::CHECK_SYSTEM_APP_FAILED, _)).Times(1);

    IpcRemoteAuthParam ipcRemoteAuthParam = {};
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = SEEDED_CONTEXT_ID;
    int32_t ret = service.AuthUser(MakeSudoIpcParam("sudo title"), ipcRemoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, CHECK_SYSTEM_APP_FAILED);
    EXPECT_EQ(contextId, BAD_CONTEXT_ID);
    DrainSerialThread();
    auto contexts = ContextPool::Instance().Select(SUDO_AUTH_CONTEXT);
    EXPECT_TRUE(contexts.empty());
}

HWTEST_F(UserAuthServiceSudoTest, UserAuthServiceSudoAuthNativeRootAccepted, TestSize.Level0)
{
    // a native root caller (uid 0) holding ACCESS_USER_AUTH_INTERNAL passes the sudo
    // system-caller gates without IS_SYSTEM_CALLER; only system permission is substituted
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::SetNativeRootFlag(true);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    // No credential -> NOT_ENROLLED terminal keeps the case self-contained.
    ON_CALL(*mockHdi, GetCredential(_, _, _))
        .WillByDefault([](int32_t userId, int32_t authType, std::vector<HdiCredentialInfo> &infos) {
            return SUCCESS;
        });

    UserAuthService service;
    auto testCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
    ASSERT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(ResultCode::NOT_ENROLLED, _)).Times(1);

    IpcRemoteAuthParam ipcRemoteAuthParam = {};
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    int32_t ret = service.AuthUser(MakeSudoIpcParam("sudo title"), ipcRemoteAuthParam, callbackInterface, contextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(contextId, BAD_CONTEXT_ID);
    DrainSerialThread();
    EXPECT_EQ(ContextPool::Instance().Select(contextId).lock(), nullptr);
}

HWTEST_F(UserAuthServiceSudoTest, UserAuthServicePublicAuthNotRoutedToSudo, TestSize.Level0)
{
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    auto mockHdi = MockUserAuthEngine::Holder::GetInstance().Get();
    ASSERT_NE(mockHdi, nullptr);
    ArmFaceCredential(mockHdi);
    auto resourceNode = MockResourceNode::CreateWithExecuteIndex(PIN_EXECUTOR_INDEX, FACE, ALL_IN_ONE);
    ASSERT_TRUE(ResourceNodePool::Instance().Insert(resourceNode));
    ArmFaceSchedule(mockHdi);

    UserAuthService service;
    auto testCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
    ASSERT_NE(testCallback, nullptr);
    EXPECT_CALL(*testCallback, OnResult(_, _)).Times(1);

    auto ipcAuthParamInner = MakeSudoIpcParam("sudo title");
    ipcAuthParamInner.authType = static_cast<int32_t>(AuthType::FACE);
    IpcRemoteAuthParam ipcRemoteAuthParam = {};
    sptr<IIamCallback> callbackInterface = testCallback;
    uint64_t contextId = 0;
    constexpr int32_t legacyApiVersion = 9;
    int32_t ret = service.Auth(legacyApiVersion, ipcAuthParamInner, callbackInterface, contextId);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(contextId, BAD_CONTEXT_ID);
    DrainSerialThread();

    auto sudoContexts = ContextPool::Instance().Select(SUDO_AUTH_CONTEXT);
    EXPECT_TRUE(sudoContexts.empty());
    auto authContext = ContextPool::Instance().Select(contextId).lock();
    ASSERT_NE(authContext, nullptr);
    EXPECT_EQ(authContext->GetContextType(), CONTEXT_SIMPLE_AUTH);
    // Stop the still-running plain auth context: stopping verifies the
    // OnResult(CANCELED) expectation and releases the user callback (a mock
    // that must not leak past the case), like the sibling Auth cases do.
    authContext->Stop();
    DrainSerialThread();
    EXPECT_EQ(ContextPool::Instance().Select(contextId).lock(), nullptr);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
