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

// Branch-targeted cases for services/context/src/delete_context.cpp (class
// DeleteContext): null-dependency guards and the live-start path.

#include "delete_context.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "accesstoken_kit.h"
#include "attributes.h"
#include "context_callback_impl.h"
#include "context_pool.h"
#include "delete_impl.h"
#include "dummy_iam_callback_interface.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_DELETE_CONTEXT

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint64_t FAKE_CREDENTIAL_ID = 0x61;
constexpr uint64_t FAKE_TOKEN_ID = 0x62;
std::shared_ptr<ContextCallback> MakeContextCallback()
{
    return Common::MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(TRACE_DELETE_CREDENTIAL));
}

void FuzzDeleteNullDeps(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    auto ctx = Common::MakeShared<DeleteContext>(contextId, nullptr, nullptr);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    (void)ctx->GetTokenId();
    (void)ctx->GetUserId();
    (void)ctx->GetContextType();
    bool started = ctx->Start(); // deletion_ null -> OnStart guard
    bool stopped = ctx->Stop(); // fresh -> stop-before-start -> OnStartFailed(CANCELED)
    ctx->OnResult(SUCCESS, nullptr); // update fails, FAIL keeps its code
    ctx->OnStartFailed(BUSY); // callback null -> guard
    Attributes emptyAttr;
    (void)ctx->NotifyResult(SUCCESS, "reason", emptyAttr);
    (void)started;
    (void)stopped;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Live delete over the mock engine (disarmed -> SUCCESS with an empty
// credential list, so OnStart lands on the no-schedule trace arm).
void FuzzDeleteLive(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    Deletion::DeleteParam para = {};
    para.userId = MAIN_USER_ID;
    para.credentialId = FAKE_CREDENTIAL_ID;
    para.tokenId = FAKE_TOKEN_ID;
    para.callerName = "com.test.sample";
    para.callerType = Security::AccessToken::TOKEN_HAP;
    auto deletion = Common::MakeShared<DeleteImpl>(para);
    IF_FALSE_LOGE_AND_RETURN(deletion != nullptr);
    auto ctx = Common::MakeShared<DeleteContext>(contextId, deletion, MakeContextCallback());
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    bool started = ctx->Start();
    DrainPendingTasks();
    bool stopped = ctx->Stop(); // OnStop -> delete Cancel over the mock engine
    std::vector<uint8_t> raw = {static_cast<uint8_t>(SUCCESS)};
    auto resultAttr = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(resultAttr != nullptr);
    resultAttr->SetUint8ArrayValue(Attributes::ATTR_RESULT, raw);
    ctx->OnResult(SUCCESS, resultAttr);
    ctx->OnResult(GENERAL_ERROR, nullptr);
    DrainPendingTasks();
    (void)started;
    (void)stopped;
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzDeleteNullDeps);
IAM_FUZZ_REGISTER(FuzzDeleteLive);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
