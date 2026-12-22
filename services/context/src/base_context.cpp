/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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
#include "base_context.h"

#include <sstream>

#include "iam_framework_stages.h"
#include "context_appstate_observer.h"
#include "context_death_recipient.h"
#include "context_pool.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "iam_para2str.h"
#include "system_ability_definition.h"
#include "widget_json.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_BASE_CONTEXT

namespace OHOS {
namespace UserIam {
namespace UserAuth {
BaseContext::BaseContext(const std::string &type, uint64_t contextId, bool needSubscribeAppState,
    bool isPrimaryContext, std::shared_ptr<ContextCallback> callback)
    : callback_(callback),
      isPrimaryContext_(isPrimaryContext),
      contextId_(contextId)
{
    std::ostringstream ss;
    ss << "Context(type:" << type << ", contextId:" << GET_MASKED_STRING(contextId_) << ")";
    description_ = ss.str();
    AddDeathRecipient(callback_, contextId_);

#ifndef ENABLE_TEST
    nlohmann::json jsonBuf = {};
    LoadConfigJsonBuffer(jsonBuf);
    std::string sceneboardName = "";
    isSceneboardCaller_ = GetSceneboardBundleName(jsonBuf, sceneboardName) &&
        sceneboardName == callback->GetCallerName();
    if (isSceneboardCaller_) {
        IAM_LOGI("no need subscribe state for %{public}s", sceneboardName.c_str());
        needSubscribeAppState = false;
    }
#endif

    if (needSubscribeAppState) {
        ContextAppStateObserverManager::GetInstance().SubscribeAppState(contextId_, callback_);
    }
}

BaseContext::~BaseContext()
{
    IAM_LOGD("%{public}s start", GetDescription());
    RemoveDeathRecipient(callback_);
    ContextAppStateObserverManager::GetInstance().UnSubscribeAppState(contextId_);
}

void BaseContext::SetLatestError(int32_t error)
{
    if (error != ResultCode::SUCCESS) {
        latestError_ = error;
    }
}

int32_t BaseContext::GetLatestError() const
{
    return latestError_;
}

uint64_t BaseContext::GetContextId() const
{
    return contextId_;
}

int32_t BaseContext::GetUserId() const
{
    return INVALID_USER_ID;
}

int32_t BaseContext::GetAuthType() const
{
    return INVALID_AUTH_TYPE;
}

std::string BaseContext::GetCallerName() const
{
    return "";
}

bool BaseContext::IsPrimaryContext() const
{
    return isPrimaryContext_;
}

bool BaseContext::Start()
{
    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        IAM_LOGD("%{public}s start", GetDescription());
        if (hasStarted_) {
            IAM_LOGI("%{public}s context has started, cannot start again", GetDescription());
            return false;
        }
        if (stopRequested_) {
            IAM_LOGI("%{public}s stop requested before start", GetDescription());
            SetLatestError(ResultCode::CANCELED);
            return false;
        }
        Mark(StageId::S_CONTEXT_START);
        hasStarted_ = true;
    }
    return OnStart();
}

void BaseContext::OnStartFailed(int32_t errorCode)
{
    IAM_LOGE("%{public}s start fail, errorCode:%{public}d", GetDescription(), errorCode);
    if (!AcquireCompletion()) {
        IAM_LOGI("%{public}s start fail result already delivered", GetDescription());
        return;
    }
    IF_FALSE_LOGE_AND_RETURN(callback_ != nullptr);
    callback_->SetTraceAuthFinishReason("BaseContext start context fail");
    Attributes extraInfo;
    callback_->OnResult(errorCode, extraInfo);
}

bool BaseContext::Stop()
{
    IAM_LOGD("%{public}s start", GetDescription());
    Mark(StageId::S_CANCEL);
    bool stoppedBeforeStart = false;
    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        if (!hasStarted_) {
            if (stopRequested_) {
                IAM_LOGI("%{public}s stop already requested before start", GetDescription());
                return true;
            }
            stopRequested_ = true;
            stoppedBeforeStart = true;
        }
    }
    if (stoppedBeforeStart) {
        OnStartFailed(ResultCode::CANCELED);
        return true;
    }
    return OnStop();
}

std::vector<std::shared_ptr<ScheduleNode>> BaseContext::GetScheduleList() const
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    return scheduleList_;
}

void BaseContext::SetScheduleList(std::vector<std::shared_ptr<ScheduleNode>> &scheduleList)
{
    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        scheduleList_ = scheduleList;
    }
    for (const auto &schedule : scheduleList) {
        if (schedule != nullptr) {
            ContextPool::Instance().RegisterSchedule(schedule->GetScheduleId(), GetContextId());
        }
    }
}

std::shared_ptr<ScheduleNode> BaseContext::GetScheduleNode(uint64_t scheduleId) const
{
    auto scheduleList = GetScheduleList();
    for (auto const &schedule : scheduleList) {
        if (schedule == nullptr) {
            continue;
        }
        if (schedule->GetScheduleId() == scheduleId) {
            return schedule;
        }
    }
    return nullptr;
}

void BaseContext::OnScheduleStarted()
{
    IAM_LOGI("%{public}s start", GetDescription());
}

void BaseContext::OnScheduleProcessed(ExecutorRole src, int32_t moduleType, const std::vector<uint8_t> &acquireMsg)
{
    IAM_LOGD("%{public}s start", GetDescription());
    IF_FALSE_LOGE_AND_RETURN(callback_ != nullptr);
    callback_->OnAcquireInfo(src, moduleType, acquireMsg);
}

void BaseContext::OnScheduleStoped(int32_t resultCode, const std::shared_ptr<Attributes> &finalResult)
{
    OnResult(resultCode, finalResult);
    return;
}

bool BaseContext::AcquireCompletion() const
{
    std::lock_guard<std::recursive_mutex> guard(mutex_);
    if (completed_) {
        IAM_LOGW("%{public}s already completed", GetDescription());
        return false;
    }
    completed_ = true;
    return true;
}

bool BaseContext::NotifyResult(int32_t resultCode, const std::string &finishReason,
    const Attributes &finalResult) const
{
    if (!AcquireCompletion()) {
        return true;
    }
    std::shared_ptr<ContextCallback> callback;
    {
        std::lock_guard<std::recursive_mutex> guard(mutex_);
        IF_FALSE_LOGE_AND_RETURN_VAL(callback_ != nullptr, false);
        callback = callback_;
    }
    callback->SetTraceAuthFinishReason(finishReason);
    callback->OnResult(resultCode, finalResult);
    return true;
}

const char *BaseContext::GetDescription() const
{
    return description_.c_str();
}

void BaseContext::SetRemoteAuthParam(const WidgetParamInner &widgetParam, const sptr<IModalCallback> &modalCallback)
{
    static_cast<void>(widgetParam);
    static_cast<void>(modalCallback);
    IAM_LOGE("not implemented");
}

void BaseContext::Mark(StageId id)
{
    IF_FALSE_LOGE_AND_RETURN(callback_);
    callback_->Mark(id);
}

void BaseContext::EnterWait(StageId id)
{
    IF_FALSE_LOGE_AND_RETURN(callback_);
    callback_->EnterWait(id);
}

void BaseContext::ExitWait(StageId id)
{
    IF_FALSE_LOGE_AND_RETURN(callback_);
    callback_->ExitWait(id);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
