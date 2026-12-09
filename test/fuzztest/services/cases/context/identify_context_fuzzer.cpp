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

// Branch-targeted cases for services/context/src/identify_context.cpp

#include "identify_context.h"

#include <cstdint>
#include <memory>
#include <vector>

#include "attributes.h"
#include "context_callback_impl.h"
#include "context_pool.h"
#include "dummy_iam_callback_interface.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "identification_impl.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_IDENTIFY_CONTEXT

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
std::shared_ptr<ContextCallback> MakeContextCallback()
{
    return Common::MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(TRACE_AUTH_USER_BEHAVIOR));
}

void FuzzIdentifyNullDeps(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    auto ctx = Common::MakeShared<IdentifyContext>(contextId, nullptr, nullptr);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    (void)ctx->GetTokenId();
    (void)ctx->GetContextType();
    bool started = ctx->Start(); // identify_ null -> OnStart guard
    bool stopped = ctx->Stop(); // fresh -> stop-before-start -> OnStartFailed(CANCELED)
    ctx->OnResult(SUCCESS, nullptr); // update fails, FAIL path keeps the code
    ctx->OnStartFailed(TIMEOUT); // callback null -> guard
    Attributes emptyAttr;
    (void)ctx->NotifyResult(SUCCESS, "reason", emptyAttr);
    (void)started;
    (void)stopped;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Live identification over the mock engine (disarmed BeginIdentification ->
// SUCCESS with no schedule info -> OnStart fails at the schedule gate).
void FuzzIdentifyLive(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    auto identify = Common::MakeShared<IdentificationImpl>(contextId, FACE);
    IF_FALSE_LOGE_AND_RETURN(identify != nullptr);
    auto ctx = Common::MakeShared<IdentifyContext>(contextId, identify, MakeContextCallback());
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    bool started = ctx->Start();
    DrainPendingTasks();
    bool stopped = ctx->Stop(); // OnStop -> identify Cancel over the mock engine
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

IAM_FUZZ_REGISTER(FuzzIdentifyNullDeps);
IAM_FUZZ_REGISTER(FuzzIdentifyLive);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
