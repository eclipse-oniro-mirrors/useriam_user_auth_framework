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

// Branch-driven cases for services/core/src/schedule_node_builder.cpp.

#define LOG_FILE_ID LOG_FILE_SCHEDULE_NODE_BUILDER

#include "schedule_node_builder.h"

#include <cstdint>
#include <string>
#include <vector>

#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "message_option.h"
#include "message_parcel.h"
#include "parcel.h"
#include "resource_node.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t FAKE_MATCHER = 7U;

// Resource node with explicit authType / role / matcher so CheckExecutors can
// see every mismatch combination.
class FuzzBuilderResourceNode : public ResourceNode {
public:
    FuzzBuilderResourceNode(AuthType authType, ExecutorRole role, uint64_t matcher)
        : authType_(authType), role_(role), matcher_(matcher)
    {}
    ~FuzzBuilderResourceNode() override = default;

    uint64_t GetExecutorIndex() const override
    {
        return 1;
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
        return matcher_;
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
    void DeleteFromEngine() override {}
    void DetachFromEngine() override {}

private:
    AuthType authType_;
    ExecutorRole role_;
    uint64_t matcher_;
};

// Every CheckExecutors rejection arm plus Builder::New forwarding them.
void FuzzScheduleBuilderReject(Parcel &parcel)
{
    IAM_LOGI("start");
    auto pin = std::make_shared<FuzzBuilderResourceNode>(AuthType::PIN, ExecutorRole::COLLECTOR, 0U);
    auto face = std::make_shared<FuzzBuilderResourceNode>(AuthType::FACE, ExecutorRole::COLLECTOR, 0U);
    auto pinVerifier = std::make_shared<FuzzBuilderResourceNode>(AuthType::PIN, ExecutorRole::VERIFIER, 0U);
    auto pinOtherMatcher = std::make_shared<FuzzBuilderResourceNode>(AuthType::PIN, ExecutorRole::VERIFIER, 7U);
    IF_FALSE_LOGE_AND_RETURN(pin != nullptr && face != nullptr && pinVerifier != nullptr && pinOtherMatcher != nullptr);
    std::shared_ptr<ResourceNode> nullNode;
    (void)ScheduleNode::Builder::New(nullNode, pinVerifier); // missing collector arm
    (void)ScheduleNode::Builder::New(pin, nullNode); // missing verifier arm
    (void)ScheduleNode::Builder::New(pin, face); // authType mismatch arm
    (void)ScheduleNode::Builder::New(pin, pinOtherMatcher); // matcher mismatch arm
    auto bothCollector = std::make_shared<FuzzBuilderResourceNode>(AuthType::PIN, ExecutorRole::COLLECTOR, 0U);
    IF_FALSE_LOGE_AND_RETURN(bothCollector != nullptr);
    (void)ScheduleNode::Builder::New(pin, bothCollector); // role mismatch arm
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}

// Both acceptance arms and the builder chain: all-in-one single node and the
// COLLECTOR + VERIFIER pair; Build with a flipped authType fails, the clean
// chain builds a node.
void FuzzScheduleBuilderAccept(Parcel &parcel)
{
    IAM_LOGI("start");
    auto allInOne = std::make_shared<FuzzBuilderResourceNode>(AuthType::FACE, ExecutorRole::ALL_IN_ONE, 0U);
    auto collector = std::make_shared<FuzzBuilderResourceNode>(AuthType::PIN, ExecutorRole::COLLECTOR, 0U);
    auto verifier = std::make_shared<FuzzBuilderResourceNode>(AuthType::PIN, ExecutorRole::VERIFIER, 0U);
    IF_FALSE_LOGE_AND_RETURN(allInOne != nullptr && collector != nullptr && verifier != nullptr);
    auto singleBuilder = ScheduleNode::Builder::New(allInOne, allInOne); // all-in-one arm
    IF_FALSE_LOGE_AND_RETURN(singleBuilder != nullptr);
    auto allInOneNode = singleBuilder->SetAuthType(AuthType::FACE)->Build(); // matching authType builds
    IF_FALSE_LOGE_AND_RETURN(allInOneNode != nullptr);
    auto pairBuilder = ScheduleNode::Builder::New(collector, verifier); // collector + verifier arm
    IF_FALSE_LOGE_AND_RETURN(pairBuilder != nullptr);
    (void)pairBuilder->SetAuthType(AuthType::FACE); // authType now mismatched: CheckParameters fail arm
    IF_FALSE_LOGE_AND_RETURN(pairBuilder->Build() == nullptr);
    (void)pairBuilder->SetAuthType(AuthType::PIN);
    auto node = pairBuilder->SetScheduleId(parcel.ReadUint64())->SetAccessTokenId(parcel.ReadUint32())->Build();
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzScheduleBuilderReject);
IAM_FUZZ_REGISTER(FuzzScheduleBuilderAccept);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
