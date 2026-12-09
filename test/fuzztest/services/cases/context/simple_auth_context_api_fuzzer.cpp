/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "dummy_authentication.h"
#include "dummy_iam_callback_interface.h"

#include "attributes.h"
#include "context_callback_impl.h"
#include "simple_auth_context.h"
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

std::shared_ptr<ContextCallback> CreateContextCallback(Parcel &parcel)
{
    sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (std::nothrow) DummyIamCallbackInterface());
    OperationType operationType = static_cast<OperationType>(parcel.ReadUint32() % OPERATION_TYPE_MAX);
    return ContextCallback::NewInstance(iamCallback, operationType);
}

void FuzzSimpleAuthContextGetContextType(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto auth = MakeShared<DummyAuthentication>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto simpleAuthContext = MakeShared<SimpleAuthContext>(contextId, auth, needSubscribeAppState,
        false, contextCallback);
    if (simpleAuthContext != nullptr) {
        simpleAuthContext->GetContextType();
        simpleAuthContext->GetTokenId();
        simpleAuthContext->GetUserId();
        simpleAuthContext->GetAuthType();
        simpleAuthContext->GetCallerName();
    }
    IAM_LOGI("end");
}

void FuzzSimpleAuthContextOnStart(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto auth = MakeShared<DummyAuthentication>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto simpleAuthContext = MakeShared<SimpleAuthContext>(contextId, auth, needSubscribeAppState,
        false, contextCallback);
    if (simpleAuthContext != nullptr) {
        simpleAuthContext->OnStart();
    }
    IAM_LOGI("end");
}

void FuzzSimpleAuthContextOnResult(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto auth = MakeShared<DummyAuthentication>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto simpleAuthContext = MakeShared<SimpleAuthContext>(contextId, auth, needSubscribeAppState,
        false, contextCallback);
    if (simpleAuthContext != nullptr) {
        int32_t resultCode = parcel.ReadInt32();
        auto attr = MakeShared<Attributes>();
        std::vector<uint8_t> scheduleResult;
        FillFuzzUint8Vector(parcel, scheduleResult);
        attr->SetUint8ArrayValue(Attributes::ATTR_RESULT, scheduleResult);
        attr->SetInt32Value(Attributes::ATTR_RESULT_CODE, parcel.ReadInt32());
        attr->SetInt32Value(Attributes::ATTR_FREEZING_TIME, parcel.ReadInt32());
        attr->SetInt32Value(Attributes::ATTR_REMAIN_TIMES, parcel.ReadInt32());
        std::vector<uint8_t> token;
        FillFuzzUint8Vector(parcel, token);
        attr->SetUint8ArrayValue(Attributes::ATTR_SIGNATURE, token);
        simpleAuthContext->OnResult(resultCode, attr);
    }
    IAM_LOGI("end");
}

void FuzzSimpleAuthContextOnStop(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto auth = MakeShared<DummyAuthentication>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto simpleAuthContext = MakeShared<SimpleAuthContext>(contextId, auth, needSubscribeAppState,
        false, contextCallback);
    if (simpleAuthContext != nullptr) {
        simpleAuthContext->OnStart();
        simpleAuthContext->OnStop();
    }
    IAM_LOGI("end");
}

void FuzzSimpleAuthContextWithNullAuth(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    std::shared_ptr<Authentication> auth = nullptr;
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto simpleAuthContext = MakeShared<SimpleAuthContext>(contextId, auth, needSubscribeAppState,
        false, contextCallback);
    if (simpleAuthContext != nullptr) {
        simpleAuthContext->GetContextType();
        simpleAuthContext->GetTokenId();
        simpleAuthContext->GetUserId();
        simpleAuthContext->GetAuthType();
        simpleAuthContext->OnStart();
        simpleAuthContext->OnStop();
    }
    IAM_LOGI("end");
}

void FuzzSimpleAuthContextWithNullCallback(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto auth = MakeShared<DummyAuthentication>();
    std::shared_ptr<ContextCallback> contextCallback = nullptr;
    bool needSubscribeAppState = parcel.ReadBool();

    auto simpleAuthContext = MakeShared<SimpleAuthContext>(contextId, auth, needSubscribeAppState,
        false, contextCallback);
    if (simpleAuthContext != nullptr) {
        simpleAuthContext->GetContextType();
        simpleAuthContext->GetCallerName();
        int32_t resultCode = parcel.ReadInt32();
        auto attr = MakeShared<Attributes>();
        simpleAuthContext->OnResult(resultCode, attr);
    }
    IAM_LOGI("end");
}

void FuzzSimpleAuthContextOnResultWithEmptyAttr(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto auth = MakeShared<DummyAuthentication>();
    auto contextCallback = CreateContextCallback(parcel);
    bool needSubscribeAppState = parcel.ReadBool();

    auto simpleAuthContext = MakeShared<SimpleAuthContext>(contextId, auth, needSubscribeAppState,
        false, contextCallback);
    if (simpleAuthContext != nullptr) {
        int32_t resultCode = parcel.ReadInt32();
        std::shared_ptr<Attributes> attr = nullptr;
        simpleAuthContext->OnResult(resultCode, attr);
        
        attr = MakeShared<Attributes>();
        simpleAuthContext->OnResult(resultCode, attr);
    }
    IAM_LOGI("end");
}

void FuzzSimpleAuthContextMultipleOperations(Parcel &parcel)
{
    IAM_LOGI("begin");
    uint64_t contextId = parcel.ReadUint64();
    auto auth = MakeShared<DummyAuthentication>();
    auto contextCallback = CreateContextCallback(parcel);

    auto simpleAuthContext = MakeShared<SimpleAuthContext>(contextId, auth, true, false, contextCallback);
    if (simpleAuthContext != nullptr) {
        simpleAuthContext->GetContextType();
        simpleAuthContext->GetTokenId();
        simpleAuthContext->GetUserId();
        simpleAuthContext->GetAuthType();
        simpleAuthContext->GetCallerName();
        simpleAuthContext->OnStart();
        
        int32_t resultCode = parcel.ReadInt32();
        auto attr = MakeShared<Attributes>();
        std::vector<uint8_t> scheduleResult;
        FillFuzzUint8Vector(parcel, scheduleResult);
        attr->SetUint8ArrayValue(Attributes::ATTR_RESULT, scheduleResult);
        attr->SetInt32Value(Attributes::ATTR_RESULT_CODE, parcel.ReadInt32());
        simpleAuthContext->OnResult(resultCode, attr);
        
        simpleAuthContext->OnStop();
    }
    IAM_LOGI("end");
}

void FuzzSimpleAuthContextWithType(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::string type;
    FillFuzzString(parcel, type);
    uint64_t contextId = parcel.ReadUint64();
    auto auth = MakeShared<DummyAuthentication>();
    auto contextCallback = CreateContextCallback(parcel);

    auto simpleAuthContext = MakeShared<SimpleAuthContext>(type, contextId, auth, false, contextCallback);
    if (simpleAuthContext != nullptr) {
        simpleAuthContext->GetContextType();
        simpleAuthContext->GetTokenId();
        simpleAuthContext->GetUserId();
        simpleAuthContext->GetAuthType();
    }
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzSimpleAuthContextGetContextType);
IAM_FUZZ_REGISTER(FuzzSimpleAuthContextOnStart);
IAM_FUZZ_REGISTER(FuzzSimpleAuthContextOnResult);
IAM_FUZZ_REGISTER(FuzzSimpleAuthContextOnStop);
IAM_FUZZ_REGISTER(FuzzSimpleAuthContextWithNullAuth);
IAM_FUZZ_REGISTER(FuzzSimpleAuthContextWithNullCallback);
IAM_FUZZ_REGISTER(FuzzSimpleAuthContextOnResultWithEmptyAttr);
IAM_FUZZ_REGISTER(FuzzSimpleAuthContextMultipleOperations);
IAM_FUZZ_REGISTER(FuzzSimpleAuthContextWithType);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
