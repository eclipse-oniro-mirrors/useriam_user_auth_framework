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

// Branch-targeted cases for services/context/src/enroll_context.cpp (class
// EnrollContext): null-dependency guards, live start and result payload.

#include "enroll_context.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "accesstoken_kit.h"
#include "attributes.h"
#include "context_callback_impl.h"
#include "context_pool.h"
#include "dummy_iam_callback_interface.h"
#include "enrollment_impl.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "parcel.h"
#include "update_pin_param_impl.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_ENROLL_CONTEXT

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr int32_t FAKE_RESULT_CRED_ONLY = 0x41;
constexpr int32_t FAKE_RESULT_SEC_SET = 0x42;
constexpr int32_t FAKE_UPDATE_PIN_ID = 0x43;
constexpr int32_t FAKE_RESULT_FULL = 0x44;
constexpr uint64_t FAKE_SCHEDULE_ID = 0x33;
constexpr uint64_t FAKE_TOKEN_ID = 0x22;
constexpr int32_t ENROLL_SDK_VERSION = 12;
std::shared_ptr<ContextCallback> MakeContextCallback()
{
    return Common::MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(TRACE_UPDATE_CREDENTIAL));
}

void FuzzEnrollNullDeps(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    auto ctx = Common::MakeShared<EnrollContext>(contextId, nullptr, false, nullptr);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    (void)ctx->GetTokenId();
    (void)ctx->GetUserId();
    (void)ctx->GetContextType();
    bool started = ctx->Start(); // enroll_ null -> OnStart guard
    bool stopped = ctx->Stop(); // fresh -> stop-before-start -> OnStartFailed(CANCELED)
    ctx->OnResult(SUCCESS, nullptr); // update fails (null enroll) -> keep FAIL code path
    ctx->OnStartFailed(CANCELED); // callback null -> result guard
    Attributes emptyAttr;
    (void)ctx->NotifyResult(SUCCESS, "reason", emptyAttr);
    std::vector<std::shared_ptr<ScheduleNode>> nullList = {nullptr};
    ctx->SetScheduleList(nullList);
    (void)ctx->GetScheduleNode(FAKE_SCHEDULE_ID);
    (void)started;
    (void)stopped;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Live enrollment over the mock engine (disarmed BeginEnrollment -> SUCCESS
// with no schedule info -> OnStart fails at the schedule-count gate); result
// delivery covers the update-failure and payload arms.
void FuzzEnrollLive(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    Enrollment::EnrollmentPara para = {};
    para.userId = MAIN_USER_ID;
    para.authType = PIN;
    para.pinType = PinSubType::PIN_SIX;
    para.tokenId = FAKE_TOKEN_ID;
    para.callerName = "com.test.sample";
    para.sdkVersion = ENROLL_SDK_VERSION;
    para.callerType = Security::AccessToken::TOKEN_HAP;
    auto enroll = Common::MakeShared<EnrollmentImpl>(para);
    IF_FALSE_LOGE_AND_RETURN(enroll != nullptr);
    auto ctx = Common::MakeShared<EnrollContext>(contextId, enroll, false, MakeContextCallback());
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    bool started = ctx->Start();
    DrainPendingTasks();
    bool stopped = ctx->Stop(); // OnStop -> enroll Cancel over the mock engine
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

// InvokeResultCallback payload matrix driven directly: secUserId present or
// absent, pin update info with and without secrets, then AcquireCompletion
// stickiness on the second delivery.
void FuzzEnrollResultPayload(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    auto ctx = Common::MakeShared<EnrollContext>(contextId, nullptr, false, MakeContextCallback());
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    std::optional<uint64_t> noSec = std::nullopt;
    ctx->InvokeResultCallback(SUCCESS, FAKE_RESULT_CRED_ONLY, nullptr, noSec); // credential id only
    std::optional<uint64_t> sec = std::optional<uint64_t>(0x9876);
    ctx->InvokeResultCallback(SUCCESS, FAKE_RESULT_SEC_SET, nullptr, sec); // sec user id set
    auto pinFull = std::shared_ptr<UpdatePinParamInterface>(
        new (std::nothrow) UpdatePinParamImpl(FAKE_UPDATE_PIN_ID, {1}, {2}, {3, 4}));
    ctx->InvokeResultCallback(SUCCESS, FAKE_RESULT_FULL, pinFull, sec); // secrets present -> every setter runs
    auto pinBare = std::shared_ptr<UpdatePinParamInterface>(
        new (std::nothrow) UpdatePinParamImpl(0x45, {}, {}, {}));
    ctx->InvokeResultCallback(SUCCESS, 0x46, pinBare, noSec); // empty secrets -> skips secret setters
    ctx->InvokeResultCallback(FAIL, 0x47, nullptr, noSec); // completion already taken -> delivery dropped
    DrainPendingTasks();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzEnrollNullDeps);
IAM_FUZZ_REGISTER(FuzzEnrollLive);
IAM_FUZZ_REGISTER(FuzzEnrollResultPayload);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
