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


#include "dummy_resource_node.h"
#include "dummy_resource_node_pool_listener.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "attributes.h"
#include "iam_check.h"
#include "message_option.h"
#include "message_parcel.h"
#include "resource_node.h"
#include "resource_node_pool.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_RESOURCE_NODE_POOL_IMPL

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t SLOT_MODULO = 8U;
constexpr uint32_t EXECUTOR_INDEX_BASE = 9000U;

// Resource node with a stable executor index so the same node can be inserted
// twice: the second insert takes the found arm (count bump, engine detach and
// the update notification) that the incrementing dummy can never reach.
class FuzzStableResourceNode : public ResourceNode {
public:
    FuzzStableResourceNode(uint64_t executorIndex, AuthType authType, ExecutorRole role)
        : executorIndex_(executorIndex), authType_(authType), role_(role)
    {}
    ~FuzzStableResourceNode() override = default;

    uint64_t GetExecutorIndex() const override
    {
        return executorIndex_;
    }
    std::string GetOwnerDeviceId() const override
    {
        return "";
    }
    uint32_t GetOwnerPid() const override
    {
        return 0;
    }
    AuthType GetAuthType() const override
    {
        return authType_;
    }
    ExecutorRole GetExecutorRole() const override
    {
        return role_;
    }
    uint64_t GetExecutorSensorHint() const override
    {
        return 0;
    }
    uint64_t GetExecutorMatcher() const override
    {
        return 0;
    }
    ExecutorSecureLevel GetExecutorEsl() const override
    {
        return ESL1;
    }
    std::vector<uint8_t> GetExecutorPublicKey() const override
    {
        return {};
    }
    std::string GetExecutorDeviceUdid() const override
    {
        return "";
    }
    int32_t BeginExecute(uint64_t scheduleId, const std::vector<uint8_t> &publicKey, const Attributes &command) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(publicKey);
        static_cast<void>(command);
        return 0;
    }
    int32_t EndExecute(uint64_t scheduleId, const Attributes &command) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(command);
        return 0;
    }
    int32_t SetProperty(const Attributes &properties, Attributes &values) override
    {
        static_cast<void>(properties);
        static_cast<void>(values);
        return 0;
    }
    int32_t GetProperty(const Attributes &condition, Attributes &values) override
    {
        static_cast<void>(condition);
        static_cast<void>(values);
        return 0;
    }
    int32_t SendData(uint64_t scheduleId, const Attributes &data) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(data);
        return 0;
    }
    void DeleteFromEngine() override
    {
        IAM_LOGI("fuzz node DeleteFromEngine");
    }
    void DetachFromEngine() override
    {
        IAM_LOGI("fuzz node DetachFromEngine");
    }

private:
    uint64_t executorIndex_;
    AuthType authType_;
    ExecutorRole role_;
};

// Null-argument arms of the pool entry points, then a full insert / re-insert
// / delete / delete-all cycle with a registered listener so the notification
// loops and the count-decrement arm run.
void FuzzResourcePoolLifecycle(Parcel &parcel)
{
    IAM_LOGI("start");
    ResourceNodePool &pool = ResourceNodePool::Instance();
    (void)pool.RegisterResourceNodePoolListener(nullptr); // null listener arm
    (void)pool.Enumerate(nullptr); // null action arm
    auto listener = Common::MakeShared<DummyResourceNodePoolListener>();
    IF_FALSE_LOGE_AND_RETURN(listener != nullptr);
    (void)pool.RegisterResourceNodePoolListener(listener);
    auto node = std::make_shared<FuzzStableResourceNode>(
        parcel.ReadUint32() % SLOT_MODULO + EXECUTOR_INDEX_BASE, AuthType::FACE, ExecutorRole::ALL_IN_ONE);
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    (void)pool.Insert(nullptr); // null resource arm
    (void)pool.Insert(node); // fresh insert + listener insert notification
    (void)pool.Insert(node); // found arm: count bump + engine detach + update notification
    uint64_t index = node->GetExecutorIndex();
    (void)pool.Delete(index + 1U); // unknown index arm
    (void)pool.Delete(index); // count above one: decrement arm
    (void)pool.Delete(index); // erase arm: engine delete + listener delete notification
    (void)pool.Insert(node); // insert again so DeleteAll walks a non-empty map
    pool.DeleteAll(); // delete-all with listener notifications
    (void)pool.DeregisterResourceNodePoolListener(listener);
    IAM_LOGI("end");
}

void FuzzResourcePoolInsert(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto node = Common::MakeShared<DummyResourceNode>();
    ResourceNodePool::Instance().Insert(node);
    IAM_LOGI("end");
}

void FuzzResourcePoolDelete(Parcel &parcel)
{
    IAM_LOGI("start");
    uint64_t executorIndex = parcel.ReadUint64();
    ResourceNodePool::Instance().Delete(executorIndex);
    IAM_LOGI("end");
}

void FuzzResourcePoolDeleteAll(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    ResourceNodePool::Instance().DeleteAll();
    IAM_LOGI("end");
}

void FuzzResourcePoolSelect(Parcel &parcel)
{
    IAM_LOGI("start");
    uint64_t executorIndex = parcel.ReadUint64();
    ResourceNodePool::Instance().Select(executorIndex);
    IAM_LOGI("end");
}

void FuzzResourcePoolGetPoolSize(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    ResourceNodePool::Instance().GetPoolSize();
    IAM_LOGI("end");
}

void FuzzRegisterResourceNodePoolListener(Parcel &parcel)
{
    IAM_LOGI("start");
    auto listener = Common::MakeShared<DummyResourceNodePoolListener>();
    ResourceNodePool::Instance().RegisterResourceNodePoolListener(listener);
    IAM_LOGI("end");
}

void FuzzDeregisterResourceNodePoolListener(Parcel &parcel)
{
    IAM_LOGI("start");
    auto listener = Common::MakeShared<DummyResourceNodePoolListener>();
    ResourceNodePool::Instance().DeregisterResourceNodePoolListener(listener);
    IAM_LOGI("end");
}

} // namespace

IAM_FUZZ_REGISTER(FuzzResourcePoolLifecycle);
IAM_FUZZ_REGISTER(FuzzResourcePoolInsert);
IAM_FUZZ_REGISTER(FuzzResourcePoolDelete);
IAM_FUZZ_REGISTER(FuzzResourcePoolDeleteAll);
IAM_FUZZ_REGISTER(FuzzResourcePoolSelect);
IAM_FUZZ_REGISTER(FuzzResourcePoolGetPoolSize);
IAM_FUZZ_REGISTER(FuzzRegisterResourceNodePoolListener);
IAM_FUZZ_REGISTER(FuzzDeregisterResourceNodePoolListener);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
