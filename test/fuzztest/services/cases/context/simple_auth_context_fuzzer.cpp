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

// Branch-targeted cases for services/context/src/simple_auth_context.cpp

#include "simple_auth_context.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "accesstoken_kit.h"
#include "attributes.h"
#include "authentication_impl.h"
#include "context_callback_impl.h"
#include "context_pool.h"
#include "dummy_iam_callback_interface.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_framework_stages.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_SIMPLE_AUTH_CONTEXT

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
std::shared_ptr<ContextCallback> MakeContextCallback()
{
    return Common::MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(TRACE_AUTH_USER_BEHAVIOR));
}

// Null auth / null callback: every guard in the simple-auth and base-context
// guards fires, the Start/Stop ladder takes the double-start and
// stop-before-start arms, and the schedule list carries a null entry.
void FuzzSimpleAuthNullDeps(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    auto ctx = Common::MakeShared<SimpleAuthContext>(contextId, nullptr, false, true, nullptr);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    (void)ctx->GetTokenId();
    (void)ctx->GetUserId();
    (void)ctx->GetAuthType();
    (void)ctx->GetCallerName();
    (void)ctx->GetLatestError();
    (void)ctx->GetContextType();
    ctx->SetLatestError(SUCCESS);
    ctx->SetLatestError(FAIL);
    ctx->Mark(StageId::S_CONTEXT_START);
    ctx->EnterWait(StageId::S_BEGIN_SCHEDULE_START);
    ctx->ExitWait(StageId::S_BEGIN_SCHEDULE_END);
    ctx->OnScheduleProcessed(ExecutorRole::COLLECTOR, 0, {1});
    Attributes emptyAttr;
    (void)ctx->NotifyResult(SUCCESS, "reason", emptyAttr);
    ctx->OnResult(SUCCESS, nullptr);
    ctx->OnStartFailed(CANCELED);
    std::vector<std::shared_ptr<ScheduleNode>> nullList = {nullptr};
    ctx->SetScheduleList(nullList);
    (void)ctx->GetScheduleNode(0x31);
    bool stopped = ctx->Stop(); // fresh -> stopRequested before start -> OnStartFailed(CANCELED)
    bool stoppedAgain = ctx->Stop();
    bool started = ctx->Start(); // stop requested -> start refused
    bool startedAgain = ctx->Start();
    (void)stopped;
    (void)stoppedAgain;
    (void)started;
    (void)startedAgain;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Start ladder on a completed context: double start refuses, mark-after-
// completion keeps the delivered result sticky.
void FuzzSimpleAuthStartLadder(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    auto ctx = Common::MakeShared<SimpleAuthContext>(contextId, nullptr, false, false, nullptr);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    bool firstStop = ctx->Stop(); // stop before first start
    bool firstStart = ctx->Start(); // stopRequested -> false
    bool restart = ctx->Start();
    (void)ctx->GetPreemptDecision(*ctx); // sceneboard/policy on a non-primary simple auth
    std::vector<std::weak_ptr<Context>> predecessors;
    (void)ctx->CanStart(predecessors);
    (void)ctx->IsPrimaryContext();
    (void)firstStop;
    (void)firstStart;
    (void)restart;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Live authentication: Start builds schedules over the mock engine (disarmed
// -> SUCCESS with no schedule info, so OnStart fails at the size gate and the
// result path runs with an empty schedule list).
void FuzzSimpleAuthLive(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    Authentication::AuthenticationPara para = {};
    para.tokenId = 0x21;
    para.userId = MAIN_USER_ID;
    para.authType = PIN;
    para.atl = ATL1;
    para.callerName = "com.test.sample";
    para.callerType = Security::AccessToken::TOKEN_HAP;
    constexpr int32_t simpleAuthSdkVersion = 12;
    para.sdkVersion = simpleAuthSdkVersion;
    para.authIntent = AuthIntent::DEFAULT;
    auto auth = Common::MakeShared<AuthenticationImpl>(contextId, para);
    IF_FALSE_LOGE_AND_RETURN(auth != nullptr);
    auto ctx = Common::MakeShared<SimpleAuthContext>(contextId, auth, false, true, MakeContextCallback());
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    bool started = ctx->Start(); // OnStart -> empty schedule list -> false
    DrainPendingTasks();
    bool stopped = ctx->Stop(); // OnStop -> auth Cancel over the mock engine
    std::vector<uint8_t> raw = {static_cast<uint8_t>(SUCCESS)};
    auto resultAttr = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(resultAttr != nullptr);
    resultAttr->SetUint8ArrayValue(Attributes::ATTR_RESULT, raw);
    ctx->OnResult(SUCCESS, resultAttr); // update + result delivery
    ctx->OnResult(FAIL, nullptr); // null schedule result -> update fails, FAIL keeps its code
    DrainPendingTasks();
    (void)started;
    (void)stopped;
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzSimpleAuthNullDeps);
IAM_FUZZ_REGISTER(FuzzSimpleAuthStartLadder);
IAM_FUZZ_REGISTER(FuzzSimpleAuthLive);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
