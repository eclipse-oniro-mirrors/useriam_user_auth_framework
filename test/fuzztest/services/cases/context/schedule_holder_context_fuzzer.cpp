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

// Cases for ScheduleHolderContext, the context the remote executor stub's

#include "schedule_holder_context.h"

#include <cstdint>
#include <memory>

#include "context_pool.h"
#include "dummy_resource_node.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "imodal_callback.h"
#include "parcel.h"
#include "schedule_node.h"
#include "user_auth_common_defines.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_SCHEDULE_HOLDER_CONTEXT

using namespace OHOS::UserIam::Common;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t SCHEDULE_ID_MODULO = 7U;

std::shared_ptr<ScheduleNode> MakeHolderNode(Parcel &parcel)
{
    auto builder = ScheduleNode::Builder::New(
        Common::MakeShared<DummyResourceNode>(PIN, COLLECTOR, ESL1),
        Common::MakeShared<DummyResourceNode>(PIN, VERIFIER, ESL1));
    IF_FALSE_LOGE_AND_RETURN_VAL(builder != nullptr, nullptr);
    builder->SetScheduleId(1 + parcel.ReadUint64() % 7U);
    return builder->Build();
}

// Every branch of GetScheduleNode lives on its two guards: a null node (the
// factory never builds one that way, so the context is constructed directly),
// an id mismatch and the matching-id pass.
void FuzzScheduleHolderGetNode(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto node = MakeHolderNode(parcel);
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    const uint64_t scheduleId = node->GetScheduleId();
    ScheduleHolderContext nullHolder(1, nullptr);
    static_cast<void>(nullHolder.GetScheduleNode(scheduleId)); // null node arm
    constexpr uint64_t mismatchArmContextId = 2;
    ScheduleHolderContext holder(mismatchArmContextId, node);
    IF_FALSE_LOGE_AND_RETURN(holder.GetScheduleNode(scheduleId + 1U) == nullptr); // id mismatch arm
    IF_FALSE_LOGE_AND_RETURN(holder.GetScheduleNode(scheduleId) != nullptr); // match arm
    IAM_LOGI("end");
}

// The rest of the holder surface plus the pool lookup the stub registers its
// schedule under (a hit here means a remote begin execute really scheduled a
// holder context in this process).
void FuzzScheduleHolderSurface(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto node = MakeHolderNode(parcel);
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    constexpr uint64_t surfaceArmContextId = 3;
    ScheduleHolderContext holder(surfaceArmContextId, node);
    IF_FALSE_LOGE_AND_RETURN(holder.GetScheduleNode(node->GetScheduleId()) != nullptr);
    static_cast<void>(holder.GetContextId());
    static_cast<void>(holder.GetContextType());
    static_cast<void>(holder.GetTokenId());
    static_cast<void>(holder.GetLatestError());
    static_cast<void>(holder.GetUserId());
    static_cast<void>(holder.GetAuthType());
    static_cast<void>(holder.GetCallerName());
    holder.OnStartFailed(parcel.ReadInt32());
    WidgetParamInner widgetParam = {};
    holder.SetRemoteAuthParam(widgetParam, sptr<IModalCallback>(nullptr));
    IF_FALSE_LOGE_AND_RETURN(holder.Start());
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzScheduleHolderGetNode);
IAM_FUZZ_REGISTER(FuzzScheduleHolderSurface);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
