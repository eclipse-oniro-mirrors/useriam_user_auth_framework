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

// Fuzz cases for the async commands of frameworks/native/executors/src/async_command/:

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "abandon_command.h"
#include "attributes.h"
#include "auth_command.h"
#include "collect_command.h"
#include "enroll_command.h"
#include "executor.h"
#include "fuzz_registry.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "identify_command.h"
#include "parcel.h"

#include "fake_executor_mgr_wrapper.h"
#include "mock_executor_messenger.h"
#include "mock_iauth_executor_hdi.h"

#undef private

#define LOG_TAG "USER_AUTH_EXECUTOR"
#define LOG_FILE_ID LOG_FILE_ASYNC_COMMAND_BASE

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

// One executor bound to the fakes, shared by the cases of this file. It is
// rebuilt per dispatch from the same fakes; the fakes are disarmed in the
// adapter teardown so no parcel pointer survives the dispatch.
std::shared_ptr<MockIAuthExecutorHdi> g_asyncHdi = MakeShared<MockIAuthExecutorHdi>();
std::shared_ptr<FakeExecutorMgrWrapper> g_asyncMgrWrapper = MakeShared<FakeExecutorMgrWrapper>();
std::shared_ptr<MockExecutorMessenger> g_asyncMessenger = MakeShared<MockExecutorMessenger>();
std::shared_ptr<Executor> g_asyncExecutor;

void RebuildAsyncExecutor(std::shared_ptr<Parcel> &parcel)
{
    g_asyncHdi->SetParcel(parcel);
    g_asyncMessenger->SetParcel(parcel);
    g_asyncMgrWrapper->Reset();
    // The Executor constructor reads authType / executorRole from the hdi.
    g_asyncExecutor = MakeShared<Executor>(g_asyncMgrWrapper, g_asyncHdi, 1);
}

// Reads a toggle then, when on, the value for one key. Toggling each key
// separately lets the fuzzer drop exactly one required attribute.
void MaybeUint32(std::shared_ptr<Parcel> &parcel, Attributes &attrs, Attributes::AttributeKey key)
{
    if (parcel->ReadBool()) {
        attrs.SetUint32Value(key, parcel->ReadUint32());
    }
}

void MaybeInt32(std::shared_ptr<Parcel> &parcel, Attributes &attrs, Attributes::AttributeKey key)
{
    if (parcel->ReadBool()) {
        attrs.SetInt32Value(key, parcel->ReadInt32());
    }
}

void MaybeBool(std::shared_ptr<Parcel> &parcel, Attributes &attrs, Attributes::AttributeKey key)
{
    if (parcel->ReadBool()) {
        attrs.SetBoolValue(key, parcel->ReadBool());
    }
}

void MaybeString(std::shared_ptr<Parcel> &parcel, Attributes &attrs, Attributes::AttributeKey key)
{
    if (parcel->ReadBool()) {
        std::string value;
        FillFuzzString(*parcel, value);
        attrs.SetStringValue(key, value);
    }
}

void MaybeUint8Array(std::shared_ptr<Parcel> &parcel, Attributes &attrs, Attributes::AttributeKey key)
{
    if (parcel->ReadBool()) {
        std::vector<uint8_t> value;
        FillFuzzUint8Vector(*parcel, value);
        attrs.SetUint8ArrayValue(key, value);
    }
}

void MaybeUint64Array(std::shared_ptr<Parcel> &parcel, Attributes &attrs, Attributes::AttributeKey key)
{
    if (parcel->ReadBool()) {
        std::vector<uint64_t> value;
        FillFuzzUint64Vector(*parcel, value);
        attrs.SetUint64ArrayValue(key, value);
    }
}

// All keys any command reads, each behind its own toggle.
void FillCommandAttributes(std::shared_ptr<Parcel> &parcel, Attributes &attrs)
{
    MaybeUint32(parcel, attrs, Attributes::ATTR_ACCESS_TOKEN_ID);
    MaybeUint32(parcel, attrs, Attributes::ATTR_COLLECTOR_TOKEN_ID);
    MaybeInt32(parcel, attrs, Attributes::ATTR_USER_ID);
    MaybeUint8Array(parcel, attrs, Attributes::ATTR_EXTRA_INFO);
    MaybeUint64Array(parcel, attrs, Attributes::ATTR_TEMPLATE_ID_LIST);
    MaybeBool(parcel, attrs, Attributes::ATTR_END_AFTER_FIRST_FAIL);
    MaybeInt32(parcel, attrs, Attributes::ATTR_AUTH_INTENTION);
    MaybeInt32(parcel, attrs, Attributes::ATTR_AUTH_SCENE);
    MaybeString(parcel, attrs, Attributes::ATTR_WIDGET_TITLE);
    MaybeString(parcel, attrs, Attributes::ATTR_ADDITIONAL_INFO);
}

std::shared_ptr<ExecutorMessenger> MaybeMessenger(std::shared_ptr<Parcel> &parcel)
{
    if (parcel->ReadBool()) {
        return g_asyncMessenger;
    }
    return nullptr;
}

void RunEnrollSendRequest(std::shared_ptr<Parcel> parcel)
{
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attrs;
    FillCommandAttributes(parcel, attrs);
    auto command = MakeShared<EnrollCommand>(g_asyncExecutor, scheduleId, attrs, MaybeMessenger(parcel));
    if (command != nullptr) {
        command->StartProcess();
    }
}

void RunIdentifySendRequest(std::shared_ptr<Parcel> parcel)
{
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attrs;
    FillCommandAttributes(parcel, attrs);
    auto command = MakeShared<IdentifyCommand>(g_asyncExecutor, scheduleId, attrs, MaybeMessenger(parcel));
    if (command != nullptr) {
        command->StartProcess();
    }
}

void RunCollectSendRequest(std::shared_ptr<Parcel> parcel)
{
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attrs;
    FillCommandAttributes(parcel, attrs);
    auto command = MakeShared<CollectCommand>(g_asyncExecutor, scheduleId, attrs, MaybeMessenger(parcel));
    if (command != nullptr) {
        command->StartProcess();
    }
}

void RunAbandonSendRequest(std::shared_ptr<Parcel> parcel)
{
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attrs;
    FillCommandAttributes(parcel, attrs);
    auto command = MakeShared<AbandonCommand>(g_asyncExecutor, scheduleId, attrs, MaybeMessenger(parcel));
    if (command != nullptr) {
        command->StartProcess();
    }
}

// OnAcquireInfo / OnMessage before and after a result: the isFinished_ guard
// and the "messenger call failed" branch of the base class.
void RunBaseCallbacks(std::shared_ptr<Parcel> parcel)
{
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attrs;
    auto command = MakeShared<IdentifyCommand>(g_asyncExecutor, scheduleId, attrs, MaybeMessenger(parcel));
    if (command == nullptr) {
        return;
    }
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(*parcel, extraInfo);
    command->OnAcquireInfo(parcel->ReadInt32(), extraInfo);
    command->OnMessage(parcel->ReadInt32(), extraInfo);
    command->OnResult(static_cast<ResultCode>(parcel->ReadInt32()), extraInfo);
    command->OnAcquireInfo(parcel->ReadInt32(), extraInfo);
    command->OnMessage(parcel->ReadInt32(), extraInfo);
}

// Finish after a successful request, with the messenger result taken from the
// input, then the disconnect report on a command that already finished.
void RunCommandResultPaths(std::shared_ptr<Parcel> parcel)
{
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attrs;
    FillCommandAttributes(parcel, attrs);
    auto command = MakeShared<AuthCommand>(g_asyncExecutor, scheduleId, attrs, MaybeMessenger(parcel));
    if (command == nullptr) {
        return;
    }
    command->StartProcess();
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(*parcel, extraInfo);
    command->OnResult(static_cast<ResultCode>(parcel->ReadInt32()), extraInfo);
    command->OnHdiDisconnect();
}

// Adapter: arms the fakes with the dispatch parcel, rebuilds the executor,
// runs the case, then disarms everything so no state crosses dispatches.
void RunAsyncCommandFuzzCase(void (*func)(std::shared_ptr<Parcel>), Parcel &dispatchParcel)
{
    std::shared_ptr<Parcel> parcel(&dispatchParcel, [](Parcel *) {});
    RebuildAsyncExecutor(parcel);
    func(parcel);
    g_asyncExecutor.reset();
    g_asyncHdi->SetParcel(nullptr);
    g_asyncMessenger->Reset();
    g_asyncMgrWrapper->Reset();
}

IAM_FUZZ_REGISTER_VIA(RunAsyncCommandFuzzCase, RunEnrollSendRequest);
IAM_FUZZ_REGISTER_VIA(RunAsyncCommandFuzzCase, RunIdentifySendRequest);
IAM_FUZZ_REGISTER_VIA(RunAsyncCommandFuzzCase, RunCollectSendRequest);
IAM_FUZZ_REGISTER_VIA(RunAsyncCommandFuzzCase, RunAbandonSendRequest);
IAM_FUZZ_REGISTER_VIA(RunAsyncCommandFuzzCase, RunBaseCallbacks);
IAM_FUZZ_REGISTER_VIA(RunAsyncCommandFuzzCase, RunCommandResultPaths);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
