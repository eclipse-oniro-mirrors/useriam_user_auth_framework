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

#ifndef MOCK_RECORD_IAUTH_EXECUTOR_HDI_H
#define MOCK_RECORD_IAUTH_EXECUTOR_HDI_H

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <vector>

#include "iam_executor_iauth_executor_hdi.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Mock (hand-written, recording): every call is counted and its arguments are
class MockRecordIAuthExecutorHdi : public IAuthExecutorHdi {
public:
    ~MockRecordIAuthExecutorHdi() override = default;

    enum CallId {
        CALL_GET_EXECUTOR_INFO = 0,
        CALL_ON_REGISTER_FINISH,
        CALL_CANCEL,
        CALL_SEND_MESSAGE,
        CALL_ENROLL,
        CALL_AUTHENTICATE,
        CALL_COLLECT,
        CALL_IDENTIFY,
        CALL_DELETE,
        CALL_DELETE_EXT,
        CALL_SEND_COMMAND,
        CALL_GET_PROPERTY,
        CALL_SET_CACHED_TEMPLATES,
        CALL_NOTIFY_COLLECTOR_READY,
        CALL_ABANDON,
        CALL_MAX,
    };

    ResultCode GetExecutorInfo(ExecutorInfo &info) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_GET_EXECUTOR_INFO);
        info = executorInfo_;
        return PickResult(CALL_GET_EXECUTOR_INFO);
    }

    ResultCode OnRegisterFinish(const std::vector<uint64_t> &templateIdList,
        const std::vector<uint8_t> &frameworkPublicKey, const std::vector<uint8_t> &extraInfo) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_ON_REGISTER_FINISH);
        lastTemplateIdList_ = templateIdList;
        lastPublicKey_ = frameworkPublicKey;
        lastExtraInfo_ = extraInfo;
        return PickResult(CALL_ON_REGISTER_FINISH);
    }

    ResultCode Cancel(uint64_t scheduleId) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_CANCEL);
        lastScheduleId_ = scheduleId;
        return PickResult(CALL_CANCEL);
    }

    ResultCode SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_SEND_MESSAGE);
        lastScheduleId_ = scheduleId;
        lastSrcRole_ = srcRole;
        lastExtraInfo_ = msg;
        return PickResult(CALL_SEND_MESSAGE);
    }

    ResultCode Enroll(uint64_t scheduleId, const EnrollParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_ENROLL);
        lastScheduleId_ = scheduleId;
        lastEnrollParam_ = param;
        lastCallback_ = callbackObj;
        return PickResult(CALL_ENROLL);
    }

    ResultCode Authenticate(uint64_t scheduleId, const AuthenticateParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_AUTHENTICATE);
        lastScheduleId_ = scheduleId;
        lastAuthenticateParam_ = param;
        lastCallback_ = callbackObj;
        return PickResult(CALL_AUTHENTICATE);
    }

    ResultCode Collect(uint64_t scheduleId, const CollectParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_COLLECT);
        lastScheduleId_ = scheduleId;
        lastCollectParam_ = param;
        lastCallback_ = callbackObj;
        return PickResult(CALL_COLLECT);
    }

    ResultCode Identify(uint64_t scheduleId, const IdentifyParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_IDENTIFY);
        lastScheduleId_ = scheduleId;
        lastIdentifyParam_ = param;
        lastCallback_ = callbackObj;
        return PickResult(CALL_IDENTIFY);
    }

    ResultCode Delete(const std::vector<uint64_t> &templateIdList) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_DELETE);
        lastTemplateIdList_ = templateIdList;
        return PickResult(CALL_DELETE);
    }

    ResultCode DeleteExt(const std::vector<uint64_t> &templateIdList, const std::vector<uint8_t> &extraInfo) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_DELETE_EXT);
        lastTemplateIdList_ = templateIdList;
        lastExtraInfo_ = extraInfo;
        return PickResult(CALL_DELETE_EXT);
    }

    ResultCode SendCommand(PropertyMode commandId, const std::vector<uint8_t> &extraInfo,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        ResultCode ret = ResultCode::SUCCESS;
        bool replyNow = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            CountCall(CALL_SEND_COMMAND);
            lastCommandId_ = commandId;
            lastExtraInfo_ = extraInfo;
            lastCallback_ = callbackObj;
            ret = PickResult(CALL_SEND_COMMAND);
            replyNow = replySendCommandSync_;
        }
        // Done outside the lock: the callback re-enters production code.
        if (replyNow && callbackObj != nullptr) {
            callbackObj->OnResult(ret, sendCommandReplyExtraInfo_);
        }
        return ret;
    }

    ResultCode GetProperty(const std::vector<uint64_t> &templateIdList,
        const std::vector<Attributes::AttributeKey> &keys, Property &property) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_GET_PROPERTY);
        lastTemplateIdList_ = templateIdList;
        lastKeys_ = keys;
        property = property_;
        return PickResult(CALL_GET_PROPERTY);
    }

    ResultCode SetCachedTemplates(const std::vector<uint64_t> &templateIdList) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_SET_CACHED_TEMPLATES);
        lastTemplateIdList_ = templateIdList;
        return PickResult(CALL_SET_CACHED_TEMPLATES);
    }

    ResultCode NotifyCollectorReady(uint64_t scheduleId) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_NOTIFY_COLLECTOR_READY);
        lastScheduleId_ = scheduleId;
        return PickResult(CALL_NOTIFY_COLLECTOR_READY);
    }

    ResultCode Abandon(uint64_t scheduleId, const DeleteParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        CountCall(CALL_ABANDON);
        lastScheduleId_ = scheduleId;
        lastDeleteParam_ = param;
        lastCallback_ = callbackObj;
        return PickResult(CALL_ABANDON);
    }

    // Knobs the test turns before driving production code.
    void SetExecutorInfo(const ExecutorInfo &info)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        executorInfo_ = info;
    }

    // Result returned by the given call; later calls of the same kind keep
    // returning it until changed.
    void SetResult(CallId call, ResultCode result)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        results_[call] = result;
    }

    // Queue of results consumed in order by successive calls of that kind;
    // once empty the call falls back to the value set by SetResult.
    void QueueResult(CallId call, ResultCode result)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        resultQueues_[call].push_back(result);
    }

    void SetProperty(const Property &property)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        property_ = property;
    }

    // Make SendCommand answer the executor callback synchronously (before it
    // returns), so CustomCommand::GetResult never has to wait on its future.
    // replyExtraInfo is what the callback receives as OnResult extra info.
    void SetSendCommandSyncReply(bool enable, const std::vector<uint8_t> &replyExtraInfo)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        replySendCommandSync_ = enable;
        sendCommandReplyExtraInfo_ = replyExtraInfo;
    }

    // Recorded state the test asserts on.
    uint32_t GetCallCount(CallId call) const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = callCounts_.find(call);
        return it == callCounts_.end() ? 0 : it->second;
    }

    uint64_t GetLastScheduleId() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastScheduleId_;
    }

    int32_t GetLastSrcRole() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastSrcRole_;
    }

    std::vector<uint64_t> GetLastTemplateIdList() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastTemplateIdList_;
    }

    std::vector<uint8_t> GetLastExtraInfo() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastExtraInfo_;
    }

    std::vector<uint8_t> GetLastPublicKey() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastPublicKey_;
    }

    std::vector<Attributes::AttributeKey> GetLastKeys() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastKeys_;
    }

    EnrollParam GetLastEnrollParam() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastEnrollParam_;
    }

    AuthenticateParam GetLastAuthenticateParam() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastAuthenticateParam_;
    }

    CollectParam GetLastCollectParam() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastCollectParam_;
    }

    IdentifyParam GetLastIdentifyParam() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastIdentifyParam_;
    }

    DeleteParam GetLastDeleteParam() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastDeleteParam_;
    }

    PropertyMode GetLastCommandId() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastCommandId_;
    }

    std::shared_ptr<UserAuth::IExecuteCallback> GetLastCallback() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return lastCallback_;
    }

private:
    void CountCall(CallId call)
    {
        callCounts_[call]++;
    }

    ResultCode PickResult(CallId call)
    {
        auto &queue = resultQueues_[call];
        if (!queue.empty()) {
            ResultCode result = queue.front();
            queue.erase(queue.begin());
            return result;
        }
        auto it = results_.find(call);
        return it == results_.end() ? ResultCode::SUCCESS : it->second;
    }

    mutable std::mutex mutex_;
    std::map<CallId, uint32_t> callCounts_;
    std::map<CallId, ResultCode> results_;
    std::map<CallId, std::vector<ResultCode>> resultQueues_;
    ExecutorInfo executorInfo_ = {};
    Property property_ = {};
    uint64_t lastScheduleId_ = 0;
    int32_t lastSrcRole_ = 0;
    std::vector<uint64_t> lastTemplateIdList_;
    std::vector<uint8_t> lastExtraInfo_;
    std::vector<uint8_t> lastPublicKey_;
    std::vector<Attributes::AttributeKey> lastKeys_;
    EnrollParam lastEnrollParam_ = {};
    AuthenticateParam lastAuthenticateParam_ = {};
    CollectParam lastCollectParam_ = {};
    IdentifyParam lastIdentifyParam_ = {};
    DeleteParam lastDeleteParam_ = {};
    PropertyMode lastCommandId_ = PROPERTY_MODE_GET;
    std::shared_ptr<UserAuth::IExecuteCallback> lastCallback_ {nullptr};
    bool replySendCommandSync_ = false;
    std::vector<uint8_t> sendCommandReplyExtraInfo_;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // MOCK_RECORD_IAUTH_EXECUTOR_HDI_H
