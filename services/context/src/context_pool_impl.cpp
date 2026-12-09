/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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

#include "context_pool.h"

#include <algorithm>
#include <chrono>
#include <deque>
#include <fcntl.h>
#include <map>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include "system_ability_definition.h"

#include "iam_check.h"
#include "iam_logger.h"
#include "iam_para2str.h"
#include "iam_singleton.h"
#include "system_ability_listener.h"
#include "thread_handler.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_CONTEXT_POOL_IMPL

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
const uint32_t MAX_CONTEXT_NUM = 100;
bool GenerateRand(uint8_t *data, size_t len)
{
    FILE *fp = fopen("/dev/random", "rb");
    if (fp == nullptr) {
        IAM_LOGE("fopen read file fail");
        return false;
    }
    size_t readLen = fread(data, sizeof(uint8_t), len, fp);
    (void)fclose(fp);
    if (readLen != len) {
        IAM_LOGE("fread file failed");
        return false;
    }
    return true;
}
}
class ContextPoolImpl final : public ContextPool, public IamSingleton<ContextPoolImpl> {
    DECLARE_IAM_SINGLETON(ContextPoolImpl);

public:
#ifdef ENABLE_TEST
    using IamSingleton<ContextPoolImpl>::ResetInstance;
#endif
    bool Schedule(const std::shared_ptr<Context> &context) override;
    void Cancel(uint64_t contextId) override;
    bool Delete(uint64_t contextId) override;
    void CancelAll() override;
    void NotifyPreemptStateChanged() override;
    std::weak_ptr<Context> Select(uint64_t contextId) const override;
    std::vector<std::weak_ptr<Context>> Select(ContextType contextType) const override;
    std::shared_ptr<ScheduleNode> SelectScheduleNodeByScheduleId(uint64_t scheduleId) override;
    void RegisterSchedule(uint64_t scheduleId, uint64_t contextId) override;
    void StartSubscribeOsAccountSaStatus() override;
#ifdef ENABLE_TEST
    std::vector<std::weak_ptr<Context>> SelectAll() const override;
#endif

private:
    struct AdmissionPlan {
        std::map<uint64_t, std::shared_ptr<Context>> toStop;
        std::vector<std::shared_ptr<Context>> toStart;
    };
    static bool IsSameCallerDuplicate(const Context &incoming, const Context &existing);
    void AdmitWaitingContextsLocked(AdmissionPlan &plan);
    void ExecutePlan(AdmissionPlan plan);
    static bool StopIfPooled(uint64_t contextId);
    static void StartIfPooled(uint64_t contextId);
    std::weak_ptr<Context> SelectLocked(uint64_t contextId) const;
    void ForgetSchedules(const std::shared_ptr<Context> &context);

    mutable std::recursive_mutex poolMutex_;
    std::unordered_map<uint64_t, std::shared_ptr<Context>> runningContexts_;
    std::unordered_map<uint64_t, std::weak_ptr<Context>> scheduleId2Context_;
    sptr<SystemAbilityListener> accountSaStatusListener_ {nullptr};
    std::deque<std::shared_ptr<Context>> waitingFifo_;
    std::unordered_set<uint64_t> cancelRequestedIds_;
};

IMPLEMENT_IAM_SINGLETON(ContextPoolImpl);

ContextPoolImpl::ContextPoolImpl() = default;
ContextPoolImpl::~ContextPoolImpl() = default;

ContextPool &ContextPool::Instance()
{
    return ContextPoolImpl::GetInstance();
}

#ifdef ENABLE_TEST
void ContextPool::ResetInstance()
{
    ContextPoolImpl::ResetInstance();
}
#endif

ContextPool::Cleaner::Cleaner(const std::shared_ptr<Context> &context)
    : contextId_(context != nullptr ? context->GetContextId() : BAD_CONTEXT_ID)
{
}

void ContextPool::Cleaner::operator()()
{
    IAM_LOGD("start");
    if (contextId_ == BAD_CONTEXT_ID) {
        IAM_LOGE("invalid context id");
        return;
    }
    auto result = ContextPool::Instance().Delete(contextId_);
    IAM_LOGI("context ****%{public}hx deleted %{public}s", static_cast<uint16_t>(contextId_), result ? "succ" : "fail");
};

uint64_t ContextPool::GetNewContextId()
{
    static constexpr uint32_t MAX_TRY_TIMES = 10;
    static std::mutex mutex;
    std::lock_guard<std::mutex> lock(mutex);
    uint64_t contextId = BAD_CONTEXT_ID;
    unsigned char *contextIdPtr = static_cast<unsigned char *>(static_cast<void *>(&contextId));
    for (uint32_t i = 0; i < MAX_TRY_TIMES; i++) {
        bool genRandRet = GenerateRand(contextIdPtr, sizeof(uint64_t));
        if (!genRandRet) {
            IAM_LOGE("generate rand fail");
            return BAD_CONTEXT_ID;
        }
        if (contextId == BAD_CONTEXT_ID || contextId == REUSE_AUTH_RESULT_CONTEXT_ID ||
            ContextPool::Instance().Select(contextId).lock() != nullptr) {
            IAM_LOGE("invalid or duplicate context id");
            continue;
        }
        break;
    }
    return contextId;
}

bool ContextPoolImpl::Schedule(const std::shared_ptr<Context> &context)
{
    IF_FALSE_LOGE_AND_RETURN_VAL(context != nullptr, false);
    IF_FALSE_LOGE_AND_RETURN_VAL(context->GetContextId() != BAD_CONTEXT_ID, false);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    IF_FALSE_LOGE_AND_RETURN_VAL(handler != nullptr, false);
    AdmissionPlan plan;
    {
        std::lock_guard<std::recursive_mutex> lock(poolMutex_);
        if (runningContexts_.size() + waitingFifo_.size() >= MAX_CONTEXT_NUM) {
            IAM_LOGE("context pool is full");
            return false;
        }
        if (SelectLocked(context->GetContextId()).lock() != nullptr) {
            IAM_LOGE("failed to insert context ****%{public}hx",
                static_cast<uint16_t>(context->GetContextId()));
            return false;
        }
        waitingFifo_.push_back(context);
        AdmitWaitingContextsLocked(plan);
    }
    ExecutePlan(std::move(plan));
    return true;
}

void ContextPoolImpl::Cancel(uint64_t contextId)
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    IF_FALSE_LOGE_AND_RETURN(handler != nullptr);
    {
        std::lock_guard<std::recursive_mutex> lock(poolMutex_);
        cancelRequestedIds_.insert(contextId);
    }
    handler->PostTask([contextId]() {
        IAM_LOGI("cancel context ****%{public}hx", static_cast<uint16_t>(contextId));
        ContextPoolImpl::StopIfPooled(contextId);
    });
}

bool ContextPoolImpl::Delete(uint64_t contextId)
{
    AdmissionPlan plan;
    std::shared_ptr<Context> detached;
    {
        std::lock_guard<std::recursive_mutex> lock(poolMutex_);
        auto waitingIter = std::find_if(waitingFifo_.begin(), waitingFifo_.end(),
            [contextId](const std::shared_ptr<Context> &context) {
                return context != nullptr && context->GetContextId() == contextId;
            });
        bool removedFromWaiting = waitingIter != waitingFifo_.end();
        if (removedFromWaiting) {
            detached = std::move(*waitingIter);
            waitingFifo_.erase(waitingIter);
            IAM_LOGI("context ****%{public}hx was still waiting, removed from queue",
                static_cast<uint16_t>(contextId));
        }
        auto runningIter = runningContexts_.find(contextId);
        bool removedFromRunning = runningIter != runningContexts_.end();
        if (removedFromRunning) {
            detached = std::move(runningIter->second);
            runningContexts_.erase(runningIter);
        }
        if (!removedFromWaiting && !removedFromRunning) {
            IAM_LOGE("context not found");
            return false;
        }
        ForgetSchedules(detached);
        AdmitWaitingContextsLocked(plan);
    }
    ExecutePlan(std::move(plan));
    return true;
}

void ContextPoolImpl::RegisterSchedule(uint64_t scheduleId, uint64_t contextId)
{
    std::lock_guard<std::recursive_mutex> lock(poolMutex_);
    auto context = SelectLocked(contextId).lock();
    if (context == nullptr) {
        return;
    }
    scheduleId2Context_[scheduleId] = context;
}

void ContextPoolImpl::ForgetSchedules(const std::shared_ptr<Context> &context)
{
    IF_FALSE_LOGE_AND_RETURN(context != nullptr);
    std::lock_guard<std::recursive_mutex> lock(poolMutex_);
    for (auto iter = scheduleId2Context_.begin(); iter != scheduleId2Context_.end();) {
        if (iter->second.lock() == context) {
            iter = scheduleId2Context_.erase(iter);
        } else {
            ++iter;
        }
    }
}

void ContextPoolImpl::CancelAll()
{
    IAM_LOGI("start");
    std::vector<uint64_t> contextIds;
    {
        std::lock_guard<std::recursive_mutex> lock(poolMutex_);
        contextIds.reserve(runningContexts_.size() + waitingFifo_.size());
        for (const auto &[contextId, context] : runningContexts_) {
            if (context != nullptr) {
                contextIds.push_back(contextId);
            }
        }
        for (const auto &context : waitingFifo_) {
            if (context != nullptr) {
                contextIds.push_back(context->GetContextId());
            }
        }
    }
    for (auto contextId : contextIds) {
        Cancel(contextId);
    }
}

void ContextPoolImpl::NotifyPreemptStateChanged()
{
    IAM_LOGI("start");
    AdmissionPlan plan;
    {
        std::lock_guard<std::recursive_mutex> lock(poolMutex_);
        AdmitWaitingContextsLocked(plan);
    }
    ExecutePlan(std::move(plan));
}

std::weak_ptr<Context> ContextPoolImpl::Select(uint64_t contextId) const
{
    std::lock_guard<std::recursive_mutex> lock(poolMutex_);
    return SelectLocked(contextId);
}

std::vector<std::weak_ptr<Context>> ContextPoolImpl::Select(ContextType contextType) const
{
    std::lock_guard<std::recursive_mutex> lock(poolMutex_);
    std::vector<std::weak_ptr<Context>> result;
    result.reserve(runningContexts_.size() + waitingFifo_.size());
    for (const auto &[contextId, context] : runningContexts_) {
        if (context == nullptr) {
            continue;
        }
        if (context->GetContextType() == contextType) {
            result.emplace_back(context);
        }
    }
    for (const auto &context : waitingFifo_) {
        if (context == nullptr) {
            continue;
        }
        if (context->GetContextType() == contextType) {
            result.emplace_back(context);
        }
    }
    return result;
}

std::shared_ptr<ScheduleNode> ContextPoolImpl::SelectScheduleNodeByScheduleId(uint64_t scheduleId)
{
    std::shared_ptr<Context> context;
    {
        std::lock_guard<std::recursive_mutex> lock(poolMutex_);
        auto iter = scheduleId2Context_.find(scheduleId);
        if (iter != scheduleId2Context_.end()) {
            context = iter->second.lock();
            if (context == nullptr) {
                scheduleId2Context_.erase(iter);
            }
        }
    }
    if (context == nullptr) {
        IAM_LOGE("not found");
        return nullptr;
    }
    auto node = context->GetScheduleNode(scheduleId);
    if (node == nullptr) {
        IAM_LOGE("not found");
    }
    return node;
}

void ContextPoolImpl::StartSubscribeOsAccountSaStatus()
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> lock(poolMutex_);
    if (accountSaStatusListener_ != nullptr) {
        return;
    }
    accountSaStatusListener_ = SystemAbilityListener::Subscribe(
        "OsAccountService", SUBSYS_ACCOUNT_SYS_ABILITY_ID_BEGIN,
        []() {},
        []() { ContextPool::Instance().CancelAll(); });
    IF_FALSE_LOGE_AND_RETURN(accountSaStatusListener_ != nullptr);
}

#ifdef ENABLE_TEST
std::vector<std::weak_ptr<Context>> ContextPoolImpl::SelectAll() const
{
    std::lock_guard<std::recursive_mutex> lock(poolMutex_);
    std::vector<std::weak_ptr<Context>> result;
    result.reserve(runningContexts_.size() + waitingFifo_.size());
    for (const auto &[contextId, context] : runningContexts_) {
        if (context != nullptr) {
            result.emplace_back(context);
        }
    }
    for (const auto &context : waitingFifo_) {
        if (context != nullptr) {
            result.emplace_back(context);
        }
    }
    return result;
}
#endif

bool ContextPoolImpl::IsSameCallerDuplicate(const Context &incoming, const Context &existing)
{
    if (!incoming.IsPrimaryContext() || !existing.IsPrimaryContext() ||
        incoming.GetCallerName() != existing.GetCallerName() ||
        incoming.GetContextType() != existing.GetContextType() ||
        incoming.GetAuthType() != existing.GetAuthType() ||
        incoming.GetUserId() != existing.GetUserId()) {
        return false;
    }
    IAM_LOGI("context ****%{public}hx superseded by newer request ****%{public}hx from same caller",
        static_cast<uint16_t>(existing.GetContextId()),
        static_cast<uint16_t>(incoming.GetContextId()));
    return true;
}

// Walks the FIFO once and fills the plan: each waiter stops the predecessors it supersedes
// (same caller) or that yield to it (STOP_NOW), and starts when it can run beside the rest.
// Callers hold poolMutex_ and run the plan after unlocking.
void ContextPoolImpl::AdmitWaitingContextsLocked(AdmissionPlan &plan)
{
    if (waitingFifo_.empty()) {
        return;
    }
    // Every running context, then each waiter as it is visited, admitted or not.
    std::vector<std::shared_ptr<Context>> predecessors;
    predecessors.reserve(runningContexts_.size());
    for (const auto &[contextId, context] : runningContexts_) {
        if (context != nullptr) {
            predecessors.push_back(context);
        }
    }
    for (auto it = waitingFifo_.begin(); it != waitingFifo_.end();) {
        auto waiter = *it;
        if (waiter == nullptr) {
            it = waitingFifo_.erase(it);
            continue;
        }
        // predecessor: an earlier context judged against the waiter; visible: those that stay ahead of it.
        std::vector<std::weak_ptr<Context>> visible;
        for (const auto &predecessor : predecessors) {
            if (predecessor == nullptr) {
                continue;
            }
            // The waiter is a newer request than this predecessor.
            bool isNewRequest = waiter->GetCreateTime() > predecessor->GetCreateTime();
            if (isNewRequest && IsSameCallerDuplicate(*waiter, *predecessor)) {
                plan.toStop.emplace(predecessor->GetContextId(), predecessor);
                continue;
            }
            // The predecessor yields its seat to the waiter.
            if (isNewRequest && predecessor->GetPreemptDecision(*waiter) == PreemptDecision::STOP_NOW) {
                plan.toStop.emplace(predecessor->GetContextId(), predecessor);
                continue;
            }
            visible.emplace_back(predecessor);
        }
        predecessors.push_back(waiter);
        if (!waiter->CanStart(visible)) {
            ++it;
            continue;
        }

        IAM_LOGI("pool admits context ****%{public}hx",
            static_cast<uint16_t>(waiter->GetContextId()));
        plan.toStart.push_back(waiter);
        runningContexts_.emplace(waiter->GetContextId(), waiter);
        it = waitingFifo_.erase(it);
    }
}

void ContextPoolImpl::ExecutePlan(AdmissionPlan plan)
{
    if (plan.toStop.empty() && plan.toStart.empty()) {
        return;
    }
    auto handler = ThreadHandler::GetSingleThreadInstance();
    if (handler == nullptr) {
        IAM_LOGE("thread handler unavailable, drop admission plan");
        return;
    }
    for (const auto &iter : plan.toStop) {
        uint64_t contextId = iter.second->GetContextId();
        handler->PostTask([contextId]() {
            IAM_LOGI("preempted by new request, stop context ****%{public}hx",
                static_cast<uint16_t>(contextId));
            if (!StopIfPooled(contextId)) {
                IAM_LOGE("preemptive stop fail, context ****%{public}hx",
                    static_cast<uint16_t>(contextId));
            }
        });
    }
    for (const auto &context : plan.toStart) {
        uint64_t contextId = context->GetContextId();
        handler->PostTask([contextId]() {
            StartIfPooled(contextId);
        });
    }
}

bool ContextPoolImpl::StopIfPooled(uint64_t contextId)
{
    auto &self = ContextPoolImpl::GetInstance();
    {
        std::lock_guard<std::recursive_mutex> lock(self.poolMutex_);
        self.cancelRequestedIds_.erase(contextId);
    }
    auto context = self.Select(contextId).lock();
    if (context == nullptr) {
        IAM_LOGI("cancel context ****%{public}hx fail or already terminated", static_cast<uint16_t>(contextId));
        return false;
    }
    return context->Stop();
}

void ContextPoolImpl::StartIfPooled(uint64_t contextId)
{
    std::shared_ptr<Context> context;
    {
        auto &pool = ContextPoolImpl::GetInstance();
        std::lock_guard<std::recursive_mutex> lock(pool.poolMutex_);
        auto iter = pool.runningContexts_.find(contextId);
        bool cancelRequested = pool.cancelRequestedIds_.find(contextId) != pool.cancelRequestedIds_.end();
        if (iter == pool.runningContexts_.end() || iter->second == nullptr || cancelRequested) {
            return;
        }
        context = iter->second;
    }
    if (!context->Start()) {
        IAM_LOGE("start fail, context ****%{public}hx", static_cast<uint16_t>(contextId));
        context->OnStartFailed(context->GetLatestError());
    }
}

std::weak_ptr<Context> ContextPoolImpl::SelectLocked(uint64_t contextId) const
{
    auto iter = runningContexts_.find(contextId);
    if (iter != runningContexts_.end()) {
        return iter->second;
    }
    auto waiting = std::find_if(waitingFifo_.begin(), waitingFifo_.end(),
        [contextId](const std::shared_ptr<Context> &context) {
            return context != nullptr && context->GetContextId() == contextId;
        });
    if (waiting != waitingFifo_.end()) {
        return *waiting;
    }
    return {};
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
