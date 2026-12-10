/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "fuzz_registry.h"
#include "parcel.h"

#include "dummy_iam_callback_interface.h"

#include "attributes.h"
#include "context_callback_impl.h"
#include "enroll_context.h"
#include "enrollment.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_UNKNOWN

#undef private

using namespace std;
using namespace OHOS::UserIam::Common;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t OPERATION_TYPE_MAX = 10;
constexpr uint64_t DUMMY_CREDENTIAL_ID = 12345;

class DummyEnrollment : public Enrollment {
public:
    DummyEnrollment() = default;
    ~DummyEnrollment() override = default;

    void SetLatestError(int32_t error) override {};
    int32_t GetLatestError() const override { return 0; };
    void SetExecutorSensorHint(uint32_t executorSensorHint) override {};
    void SetAuthToken(const std::vector<uint8_t> &authToken) override {};
    void SetAccessTokenId(uint32_t tokenId) override {};
    uint32_t GetAccessTokenId() const override { return 0; };
    void SetPinSubType(PinSubType pinSubType) override {};
    void SetIsUpdate(bool isUpdate) override {};
    int32_t GetUserId() const override { return 100; };
    std::optional<std::vector<uint8_t>> GetRestoreData() const override { return std::nullopt; };

    bool Start(std::vector<std::shared_ptr<ScheduleNode>> &scheduleList,
        std::shared_ptr<ScheduleNodeCallback> callback) override
    {
        return true;
    };

    bool Update(const std::vector<uint8_t> &scheduleResult, uint64_t &credentialId,
        std::shared_ptr<CredentialInfoInterface> &info, std::shared_ptr<UpdatePinParamInterface> &pinInfo,
        std::optional<uint64_t> &secUserId) override
    {
        credentialId = DUMMY_CREDENTIAL_ID;
        return true;
    };

    bool Cancel() override { return true; };
};

std::shared_ptr<ContextCallback> CreateContextCallback(Parcel &parcel)
{
    sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (std::nothrow) DummyIamCallbackInterface());
    OperationType operationType = static_cast<OperationType>(parcel.ReadUint32() % OPERATION_TYPE_MAX);
    return ContextCallback::NewInstance(iamCallback, operationType);
}

void FuzzEnrollContextGetContextType(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto enrollment = MakeShared<DummyEnrollment>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto enrollContext = MakeShared<EnrollContext>(contextId, enrollment, needSubscribeAppState,
        contextCallback);
    if (enrollContext != nullptr) {
        enrollContext->GetContextType();
        enrollContext->GetTokenId();
        enrollContext->GetUserId();
    }
    IAM_LOGI("end");
}

void FuzzEnrollContextOnStart(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto enrollment = MakeShared<DummyEnrollment>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto enrollContext = MakeShared<EnrollContext>(contextId, enrollment, needSubscribeAppState,
        contextCallback);
    if (enrollContext != nullptr) {
        enrollContext->OnStart();
    }
    IAM_LOGI("end");
}

void FuzzEnrollContextOnResult(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto enrollment = MakeShared<DummyEnrollment>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto enrollContext = MakeShared<EnrollContext>(contextId, enrollment, needSubscribeAppState,
        contextCallback);
    if (enrollContext != nullptr) {
        int32_t resultCode = parcel.ReadInt32();
        auto attr = MakeShared<Attributes>();
        std::vector<uint8_t> scheduleResult;
        FillFuzzUint8Vector(parcel, scheduleResult);
        attr->SetUint8ArrayValue(Attributes::ATTR_RESULT, scheduleResult);
        attr->SetUint64Value(Attributes::ATTR_CREDENTIAL_ID, parcel.ReadUint64());
        attr->SetUint64Value(Attributes::ATTR_SEC_USER_ID, parcel.ReadUint64());
        enrollContext->OnResult(resultCode, attr);
    }
    IAM_LOGI("end");
}

void FuzzEnrollContextOnStop(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto enrollment = MakeShared<DummyEnrollment>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto enrollContext = MakeShared<EnrollContext>(contextId, enrollment, needSubscribeAppState,
        contextCallback);
    if (enrollContext != nullptr) {
        enrollContext->OnStart();
        enrollContext->OnStop();
    }
    IAM_LOGI("end");
}

void FuzzEnrollContextWithNullEnrollment(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    std::shared_ptr<Enrollment> enrollment = nullptr;
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto enrollContext = MakeShared<EnrollContext>(contextId, enrollment, needSubscribeAppState,
        contextCallback);
    if (enrollContext != nullptr) {
        enrollContext->GetContextType();
        enrollContext->GetTokenId();
        enrollContext->GetUserId();
        enrollContext->OnStart();
        enrollContext->OnStop();
    }
    IAM_LOGI("end");
}

void FuzzEnrollContextWithNullCallback(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto enrollment = MakeShared<DummyEnrollment>();
    std::shared_ptr<ContextCallback> contextCallback = nullptr;
    bool needSubscribeAppState = parcel.ReadBool();

    auto enrollContext = MakeShared<EnrollContext>(contextId, enrollment, needSubscribeAppState,
        contextCallback);
    if (enrollContext != nullptr) {
        enrollContext->GetContextType();
        int32_t resultCode = parcel.ReadInt32();
        auto attr = MakeShared<Attributes>();
        enrollContext->OnResult(resultCode, attr);
    }
    IAM_LOGI("end");
}

void FuzzEnrollContextOnResultWithEmptyAttr(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto enrollment = MakeShared<DummyEnrollment>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto enrollContext = MakeShared<EnrollContext>(contextId, enrollment, needSubscribeAppState,
        contextCallback);
    if (enrollContext != nullptr) {
        int32_t resultCode = parcel.ReadInt32();
        std::shared_ptr<Attributes> attr = nullptr;
        enrollContext->OnResult(resultCode, attr);
        
        attr = MakeShared<Attributes>();
        enrollContext->OnResult(resultCode, attr);
    }
    IAM_LOGI("end");
}

void FuzzEnrollContextMultipleOperations(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto enrollment = MakeShared<DummyEnrollment>();
    auto contextCallback = CreateContextCallback(parcel);

    auto enrollContext = MakeShared<EnrollContext>(contextId, enrollment, true, contextCallback);
    if (enrollContext != nullptr) {
        enrollContext->GetContextType();
        enrollContext->GetTokenId();
        enrollContext->GetUserId();
        enrollContext->OnStart();
        
        int32_t resultCode = parcel.ReadInt32();
        auto attr = MakeShared<Attributes>();
        std::vector<uint8_t> scheduleResult;
        FillFuzzUint8Vector(parcel, scheduleResult);
        attr->SetUint8ArrayValue(Attributes::ATTR_RESULT, scheduleResult);
        enrollContext->OnResult(resultCode, attr);
        
        enrollContext->OnStop();
    }
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzEnrollContextGetContextType);
IAM_FUZZ_REGISTER(FuzzEnrollContextOnStart);
IAM_FUZZ_REGISTER(FuzzEnrollContextOnResult);
IAM_FUZZ_REGISTER(FuzzEnrollContextOnStop);
IAM_FUZZ_REGISTER(FuzzEnrollContextWithNullEnrollment);
IAM_FUZZ_REGISTER(FuzzEnrollContextWithNullCallback);
IAM_FUZZ_REGISTER(FuzzEnrollContextOnResultWithEmptyAttr);
IAM_FUZZ_REGISTER(FuzzEnrollContextMultipleOperations);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
