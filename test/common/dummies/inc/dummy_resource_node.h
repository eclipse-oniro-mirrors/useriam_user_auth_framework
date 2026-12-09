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

#ifndef IAM_DUMMY_RESOURCE_NODE_H
#define IAM_DUMMY_RESOURCE_NODE_H

#include <cstdint>
#include <atomic>
#include <memory>
#include <string>
#include <vector>

#include "resource_node.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Placeholder ResourceNode for cases that need nodes in the pool: no-op
// methods answer SUCCESS, GetExecutorIndex hands out a unique index per call,
// and the auth type / role / ESL are fixed at construction.
class DummyResourceNode final : public ResourceNode {
public:
    explicit DummyResourceNode(AuthType authType = PIN, ExecutorRole executorRole = SCHEDULER,
        ExecutorSecureLevel esl = ESL0)
        : authType_(authType), executorRole_(executorRole), esl_(esl)
    {}

    uint64_t GetExecutorIndex() const
    {
        static std::atomic<uint64_t> index { 0 };
        return index.fetch_add(1) + 1;
    }

    std::string GetOwnerDeviceId() const
    {
        return "";
    }

    uint32_t GetOwnerPid() const
    {
        return 0;
    }

    AuthType GetAuthType() const
    {
        return authType_;
    }

    ExecutorRole GetExecutorRole() const
    {
        return executorRole_;
    }

    uint64_t GetExecutorSensorHint() const
    {
        return 0;
    }

    uint64_t GetExecutorMatcher() const
    {
        return 0;
    }

    ExecutorSecureLevel GetExecutorEsl() const
    {
        return esl_;
    }

    std::vector<uint8_t> GetExecutorPublicKey() const
    {
        return {};
    }

    std::string GetExecutorDeviceUdid() const
    {
        return "";
    }

    int32_t BeginExecute(uint64_t scheduleId, const std::vector<uint8_t> &publicKey,
        const Attributes &command)
    {
        static_cast<void>(scheduleId);
        static_cast<void>(publicKey);
        static_cast<void>(command);
        return SUCCESS;
    }

    int32_t EndExecute(uint64_t scheduleId, const Attributes &command)
    {
        static_cast<void>(scheduleId);
        static_cast<void>(command);
        return SUCCESS;
    }

    int32_t SetProperty(const Attributes &properties, Attributes &values)
    {
        static_cast<void>(properties);
        static_cast<void>(values);
        return SUCCESS;
    }

    int32_t GetProperty(const Attributes &condition, Attributes &values)
    {
        static_cast<void>(condition);
        static_cast<void>(values);
        return SUCCESS;
    }

    int32_t SendData(uint64_t scheduleId, const Attributes &data)
    {
        static_cast<void>(scheduleId);
        static_cast<void>(data);
        return SUCCESS;
    }

    void DeleteFromEngine()
    {}

    void DetachFromEngine()
    {}

private:
    AuthType authType_;
    ExecutorRole executorRole_;
    ExecutorSecureLevel esl_;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_DUMMY_RESOURCE_NODE_H
