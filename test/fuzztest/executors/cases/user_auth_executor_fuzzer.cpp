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


#include "user_auth_executor_fuzzer.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "executor.h"
#include "executor_mgr_wrapper.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "iam_executor_iauth_executor_hdi.h"
#include "framework_executor_callback.h"
#include "collect_command.h"
#include "auth_command.h"
#include "enroll_command.h"
#include "identify_command.h"
#include "abandon_command.h"
#include "attributes.h"
#include "custom_command.h"
#include "iam_common_defines.h"
#include "parcel.h"
#include "fake_executor_mgr_wrapper.h"
#include "mock_executor_messenger.h"
#include "mock_iauth_executor_hdi.h"

#undef private

#define LOG_TAG "USER_AUTH_EXECUTOR"
#define LOG_FILE_ID LOG_FILE_EXECUTOR

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
using namespace std;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

vector<std::function<void(void)>> g_callbackToReply;
std::mutex g_callbackToReplyMutex;
std::shared_ptr<ExecutorRegisterCallback> g_executorCallback = nullptr;

class DummyAuthExecutorHdi : public IAuthExecutorHdi {
public:
    DummyAuthExecutorHdi() = default;
    ~DummyAuthExecutorHdi() override = default;

    ResultCode SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode GetExecutorInfo(ExecutorInfo &executorInfo) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        // GetExecutorInfo is called in Executor constructor, when fuzzParcel_ is null
        // SUCCESS is returned to generate executor description
        if (fuzzParcel_ == nullptr) {
            return ResultCode::SUCCESS;
        }
        executorInfo.executorSensorHint = fuzzParcel_->ReadInt32();
        executorInfo.authType = static_cast<AuthType>(fuzzParcel_->ReadInt32());
        executorInfo.executorRole = static_cast<ExecutorRole>(fuzzParcel_->ReadInt32());
        executorInfo.executorMatcher = fuzzParcel_->ReadInt32();
        executorInfo.esl = static_cast<ExecutorSecureLevel>(fuzzParcel_->ReadInt32());
        FillFuzzUint8Vector(*fuzzParcel_, executorInfo.publicKey);
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode OnRegisterFinish(const std::vector<uint64_t> &templateIdList,
        const std::vector<uint8_t> &frameworkPublicKey, const std::vector<uint8_t> &extraInfo) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Enroll(uint64_t scheduleId, const EnrollParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Authenticate(uint64_t scheduleId, const AuthenticateParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Identify(uint64_t scheduleId, const IdentifyParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Delete(const std::vector<uint64_t> &templateIdList) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Cancel(uint64_t scheduleId) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode SendCommand(PropertyMode commandId, const std::vector<uint8_t> &extraInfo,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode GetProperty(const std::vector<uint64_t> &templateIdList,
        const std::vector<Attributes::AttributeKey> &keys, Property &property) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        property.authSubType = fuzzParcel_->ReadUint64();
        property.lockoutDuration = fuzzParcel_->ReadInt32();
        property.remainAttempts = fuzzParcel_->ReadInt32();
        property.enrollmentProgress = fuzzParcel_->ReadString();
        property.sensorInfo = fuzzParcel_->ReadString();
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode SetCachedTemplates(const std::vector<uint64_t> &templateIdList) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Abandon(uint64_t scheduleId, const DeleteParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    void SetParcel(const std::shared_ptr<Parcel> &parcel)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        fuzzParcel_ = parcel;
    }

private:
    void FuzzTriggerIExecuteCallback(const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj)
    {
        auto reply = [fuzzParcel(this->fuzzParcel_), callbackObj]() {
            const uint32_t maxTriggerCount = 5;
            uint32_t triggerCount = fuzzParcel->ReadUint32() % maxTriggerCount;
            vector<uint8_t> extraInfo;
            for (uint32_t i = 0; i < triggerCount; i++) {
                FillFuzzUint8Vector(*fuzzParcel, extraInfo);
                bool triggerOnResult = fuzzParcel->ReadBool();
                if (triggerOnResult) {
                    callbackObj->OnAcquireInfo(fuzzParcel->ReadInt32(), extraInfo);
                } else {
                    callbackObj->OnResult(static_cast<ResultCode>(fuzzParcel->ReadInt32()), extraInfo);
                }
            }
        };

        bool instantReply = fuzzParcel_->ReadBool();
        if (instantReply) {
            reply();
        }
        bool delayedReply = fuzzParcel_->ReadBool();
        if (delayedReply) {
            std::lock_guard<std::mutex> guard(g_callbackToReplyMutex);
            g_callbackToReply.push_back(reply);
        }
    }
    std::mutex mutex_;
    std::shared_ptr<Parcel> fuzzParcel_ {nullptr};
};

class DummyExecutorMgrWrapper : public ExecutorMgrWrapper {
public:
    virtual ~DummyExecutorMgrWrapper() = default;
    uint64_t Register(const ExecutorInfo &info, std::shared_ptr<ExecutorRegisterCallback> callback) override
    {
        g_executorCallback = callback;
        return 0;
    }
};

class DummyExecutorMessenger : public ExecutorMessenger {
public:
    virtual ~DummyExecutorMessenger() = default;
    int32_t SendData(uint64_t scheduleId, ExecutorRole dstRole, const std::shared_ptr<AuthMessage> &msg) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(dstRole);
        static_cast<void>(msg);
        return fuzzParcel_->ReadInt32();
    }

    int32_t Finish(uint64_t scheduleId, int32_t resultCode, const Attributes &finalResult) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(resultCode);
        static_cast<void>(finalResult);
        return fuzzParcel_->ReadInt32();
    }

    void SetParcel(const std::shared_ptr<Parcel> &parcel)
    {
        fuzzParcel_ = parcel;
    }

private:
    std::shared_ptr<Parcel> fuzzParcel_;
};

auto g_executorHdi = UserIam::Common::MakeShared<DummyAuthExecutorHdi>();
auto g_executorMgrWrapper = UserIam::Common::MakeShared<DummyExecutorMgrWrapper>();
auto g_executor = UserIam::Common::MakeShared<Executor>(g_executorMgrWrapper, g_executorHdi, 1);
auto g_executorMessenger = UserIam::Common::MakeShared<DummyExecutorMessenger>();

void FuzzExecutorResetExecutor(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    static uint32_t id = 0;
    id++;
    g_executor = UserIam::Common::MakeShared<Executor>(g_executorMgrWrapper, g_executorHdi, id);
    IAM_LOGI("end");
}

constexpr int32_t ON_HDI_DISCONNECT_SKIP_COUNT = 1000;

void FuzzExecutorOnHdiDisconnect(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    static int32_t skipCount = ON_HDI_DISCONNECT_SKIP_COUNT;
    // OnHdiDisconnect affects test of other function, skip it in the first phase
    if (skipCount > 0) {
        skipCount--;
        return;
    }
    g_executor->OnHdiDisconnect();
    g_executorCallback = nullptr;
    IAM_LOGI("end");
}

void FuzzExecutorRegister(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    g_executor->Register();
    IAM_LOGI("end");
}

void FuzzExecutorGetExecutorHdi(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    g_executor->GetExecutorHdi();
    IAM_LOGI("end");
}

void FuzzExecutorGetDescription(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    g_executor->GetDescription();
    IAM_LOGI("end");
}

void FuzzExecutorUnregisterExecutorCallback(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    g_executor->UnregisterExecutorCallback();
    IAM_LOGI("end");
}

void FuzzExecutorRespondCallbackOnDisconnect(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    g_executor->RespondCallbackOnDisconnect();
    IAM_LOGI("end");
}

void FuzzExecutorGetAuthType(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    g_executor->GetAuthType();
    IAM_LOGI("end");
}

void FuzzExecutorGetExecutorRole(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    g_executor->GetExecutorRole();
    IAM_LOGI("end");
}

void FillIExecutorMessenger(std::shared_ptr<Parcel> parcel, shared_ptr<ExecutorMessenger> &messenger)
{
    bool fillNull = parcel->ReadBool();
    if (fillNull) {
        messenger = nullptr;
        return;
    }
    messenger = g_executorMessenger;
}

void FillIAttributes(std::shared_ptr<Parcel> parcel, Attributes &attributes)
{
    bool fillNull = parcel->ReadBool();
    if (fillNull) {
        return;
    }

    attributes.SetUint64Value(Attributes::ATTR_TEMPLATE_ID, parcel->ReadUint64());
    attributes.SetUint64Value(Attributes::ATTR_CALLER_UID, parcel->ReadUint64());
    attributes.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, parcel->ReadUint32());
    std::vector<uint64_t> templateIdList;
    FillFuzzUint64Vector(*parcel, templateIdList);
    attributes.GetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, templateIdList);
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(*parcel, extraInfo);
    attributes.GetUint64ArrayValue(Attributes::ATTR_EXTRA_INFO, templateIdList);
    attributes.SetUint64Value(Attributes::ATTR_CALLER_UID, parcel->ReadUint64());
    attributes.SetUint32Value(Attributes::ATTR_SCHEDULE_MODE, parcel->ReadUint32());
}

void FuzzExecutorCommand(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes properties;
    FillIAttributes(parcel, properties);
    std::shared_ptr<IAsyncCommand> command =
        Common::MakeShared<CollectCommand>(g_executor, scheduleId, properties, g_executorMessenger);
    g_executor->AddCommand(command);
    g_executor->RemoveCommand(command);
    IAM_LOGI("end");
}

void FuzzFrameworkOnMessengerReady(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_executorCallback may be not set
    if (g_executorCallback == nullptr) {
        return;
    }
    shared_ptr<ExecutorMessenger> messenger = nullptr;
    FillIExecutorMessenger(parcel, messenger);
    std::vector<uint8_t> publicKey;
    FillFuzzUint8Vector(*parcel, publicKey);
    std::vector<uint64_t> templateIds;
    FillFuzzUint64Vector(*parcel, templateIds);
    g_executorCallback->OnMessengerReady(messenger, publicKey, templateIds);
    IAM_LOGI("end");
}

void FuzzFrameworkOnBeginExecute(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_executorCallback may be not set
    if (g_executorCallback == nullptr) {
        return;
    }
    uint64_t scheduleId = parcel->ReadUint64();
    std::vector<uint8_t> publicKey;
    FillFuzzUint8Vector(*parcel, publicKey);
    Attributes commandAttrs;
    FillIAttributes(parcel, commandAttrs);
    g_executorCallback->OnBeginExecute(scheduleId, publicKey, commandAttrs);
    IAM_LOGI("end");
}

void FuzzFrameworkOnEndExecute(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_executorCallback may be not set
    if (g_executorCallback == nullptr) {
        return;
    }
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes consumerAttr;
    FillIAttributes(parcel, consumerAttr);
    g_executorCallback->OnEndExecute(scheduleId, consumerAttr);
    IAM_LOGI("end");
}

void FuzzFrameworkOnSetProperty(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_executorCallback may be not set
    if (g_executorCallback == nullptr) {
        return;
    }
    Attributes properties;
    FillIAttributes(parcel, properties);
    Attributes results;
    g_executorCallback->OnSetProperty(properties, results);
    IAM_LOGI("end");
}

void FuzzFrameworkOnGetProperty(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_executorCallback may be not set
    if (g_executorCallback == nullptr) {
        return;
    }
    Attributes conditions;
    FillIAttributes(parcel, conditions);
    Attributes values;
    FillIAttributes(parcel, values);
    g_executorCallback->OnGetProperty(conditions, values);
    IAM_LOGI("end");
}

void FuzzTriggerCallback(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    std::lock_guard<std::mutex> guard(g_callbackToReplyMutex);
    IAM_LOGI("trigger callback num %{public}zu", g_callbackToReply.size());
    for (const auto &reply : g_callbackToReply) {
        reply();
    }
    g_callbackToReply.clear();
    IAM_LOGI("end");
}

std::shared_ptr<FrameworkExecutorCallback> g_frameworkExecutorCallback =
    UserIam::Common::MakeShared<FrameworkExecutorCallback>(g_executor);

void FuzzFrameworkExecutorOnMessengerReady(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_executorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    shared_ptr<ExecutorMessenger> messenger = nullptr;
    FillIExecutorMessenger(parcel, messenger);
    std::vector<uint8_t> publicKey;
    FillFuzzUint8Vector(*parcel, publicKey);
    std::vector<uint64_t> templateIds;
    FillFuzzUint64Vector(*parcel, templateIds);
    g_frameworkExecutorCallback->OnMessengerReady(messenger, publicKey, templateIds);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorOnBeginExecute(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_executorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    uint64_t scheduleId = parcel->ReadUint64();
    std::vector<uint8_t> publicKey;
    FillFuzzUint8Vector(*parcel, publicKey);
    Attributes commandAttrs;
    FillIAttributes(parcel, commandAttrs);
    g_frameworkExecutorCallback->OnBeginExecute(scheduleId, publicKey, commandAttrs);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorOnEndExecute(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes consumerAttr;
    FillIAttributes(parcel, consumerAttr);
    g_frameworkExecutorCallback->OnEndExecute(scheduleId, consumerAttr);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorOnSetProperty(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    Attributes properties;
    FillIAttributes(parcel, properties);
    Attributes results;
    g_frameworkExecutorCallback->OnSetProperty(properties, results);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorOnGetProperty(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    Attributes conditions;
    FillIAttributes(parcel, conditions);
    Attributes values;
    FillIAttributes(parcel, values);
    g_frameworkExecutorCallback->OnGetProperty(conditions, values);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorOnSendData(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes data;
    FillIAttributes(parcel, data);
    g_frameworkExecutorCallback->OnSendData(scheduleId, data);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorProcessEnrollCommand(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes properties;
    FillIAttributes(parcel, properties);
    g_frameworkExecutorCallback->ProcessEnrollCommand(scheduleId, properties);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorProcessAuthCommand(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes properties;
    FillIAttributes(parcel, properties);
    g_frameworkExecutorCallback->ProcessAuthCommand(scheduleId, properties);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorProcessIdentifyCommand(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes properties;
    FillIAttributes(parcel, properties);
    g_frameworkExecutorCallback->ProcessIdentifyCommand(scheduleId, properties);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorProcessCancelCommand(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    uint64_t scheduleId = parcel->ReadUint64();
    g_frameworkExecutorCallback->ProcessCancelCommand(scheduleId);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorProcessTemplateCommand(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    Attributes properties;
    FillIAttributes(parcel, properties);
    g_frameworkExecutorCallback->ProcessDeleteTemplateCommand(properties);
    g_frameworkExecutorCallback->ProcessSetCachedTemplates(properties);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorProcessNotifyExecutorReady(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    Attributes properties;
    FillIAttributes(parcel, properties);
    g_frameworkExecutorCallback->ProcessNotifyExecutorReady(properties);
    IAM_LOGI("end");
}

void FuzzFrameworkExecutorProcessGetPropertyCommand(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    std::shared_ptr<Attributes> conditions = UserIam::Common::MakeShared<Attributes>();
    std::shared_ptr<Attributes> values = UserIam::Common::MakeShared<Attributes>();
    g_frameworkExecutorCallback->ProcessGetPropertyCommand(conditions, values);
    IAM_LOGI("end");
}

void FuzzAuthCommandOnResultInner(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attributes;
    FillIAttributes(parcel, attributes);
    ResultCode result = static_cast<ResultCode>(parcel->ReadInt32());
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(*parcel, extraInfo);
    shared_ptr<ExecutorMessenger> messenger = nullptr;
    FillIExecutorMessenger(parcel, messenger);
    auto command = Common::MakeShared<AuthCommand>(g_executor, scheduleId, attributes, messenger);
    if (command == nullptr) {
        IAM_LOGE("command is null");
        return;
    }
    command->OnResult(result, extraInfo);
    IAM_LOGI("end");
}

void FuzzEnrollCommandOnResultInner(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attributes;
    FillIAttributes(parcel, attributes);
    ResultCode result = static_cast<ResultCode>(parcel->ReadInt32());
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(*parcel, extraInfo);
    shared_ptr<ExecutorMessenger> messenger = nullptr;
    FillIExecutorMessenger(parcel, messenger);
    auto command = Common::MakeShared<EnrollCommand>(g_executor, scheduleId, attributes, messenger);
    if (command == nullptr) {
        IAM_LOGE("command is null");
        return;
    }
    command->OnResult(result, extraInfo);
    IAM_LOGI("end");
}

void FuzzIdentifyCommandOnResultInner(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attributes;
    FillIAttributes(parcel, attributes);
    ResultCode result = static_cast<ResultCode>(parcel->ReadInt32());
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(*parcel, extraInfo);
    shared_ptr<ExecutorMessenger> messenger = nullptr;
    FillIExecutorMessenger(parcel, messenger);
    auto command = Common::MakeShared<IdentifyCommand>(g_executor, scheduleId, attributes, messenger);
    if (command == nullptr) {
        IAM_LOGE("command is null");
        return;
    }
    command->OnResult(result, extraInfo);
    IAM_LOGI("end");
}

void FuzzCollectCommandOnResultInner(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attributes;
    FillIAttributes(parcel, attributes);
    ResultCode result = static_cast<ResultCode>(parcel->ReadInt32());
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(*parcel, extraInfo);
    shared_ptr<ExecutorMessenger> messenger = nullptr;
    FillIExecutorMessenger(parcel, messenger);
    auto command = Common::MakeShared<CollectCommand>(g_executor, scheduleId, attributes, messenger);
    if (command == nullptr) {
        IAM_LOGE("command is null");
        return;
    }
    command->OnResult(result, extraInfo);
    IAM_LOGI("end");
}

void FuzzAbandonCommandOnResultInner(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attributes;
    FillIAttributes(parcel, attributes);
    ResultCode result = static_cast<ResultCode>(parcel->ReadInt32());
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(*parcel, extraInfo);
    shared_ptr<ExecutorMessenger> messenger = nullptr;
    FillIExecutorMessenger(parcel, messenger);
    auto command = Common::MakeShared<AbandonCommand>(g_executor, scheduleId, attributes, messenger);
    if (command == nullptr) {
        IAM_LOGE("command is null");
        return;
    }
    command->OnResult(result, extraInfo);
    IAM_LOGI("end");
}

void FillAuthCommandAttributes(std::shared_ptr<Parcel> parcel, Attributes &attributes)
{
    bool fillNull = parcel->ReadBool();
    if (fillNull) {
        return;
    }

    bool setTemplateIdList = parcel->ReadBool();
    if (setTemplateIdList) {
        std::vector<uint64_t> templateIdList;
        FillFuzzUint64Vector(*parcel, templateIdList);
        attributes.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, templateIdList);
    }

    bool setTokenId = parcel->ReadBool();
    if (setTokenId) {
        attributes.SetUint32Value(Attributes::ATTR_ACCESS_TOKEN_ID, parcel->ReadUint32());
    }

    bool setEndAfterFirstFail = parcel->ReadBool();
    if (setEndAfterFirstFail) {
        attributes.SetBoolValue(Attributes::ATTR_END_AFTER_FIRST_FAIL, parcel->ReadBool());
    }

    bool setExtraInfo = parcel->ReadBool();
    if (setExtraInfo) {
        std::vector<uint8_t> extraInfo;
        FillFuzzUint8Vector(*parcel, extraInfo);
        attributes.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo);
    }

    bool setAuthIntent = parcel->ReadBool();
    if (setAuthIntent) {
        attributes.SetInt32Value(Attributes::ATTR_AUTH_INTENTION, parcel->ReadInt32());
    }

    bool setUserId = parcel->ReadBool();
    if (setUserId) {
        attributes.SetInt32Value(Attributes::ATTR_USER_ID, parcel->ReadInt32());
    }

    bool setAuthScene = parcel->ReadBool();
    if (setAuthScene) {
        attributes.SetInt32Value(Attributes::ATTR_AUTH_SCENE, parcel->ReadInt32());
    }

    bool setTitle = parcel->ReadBool();
    if (setTitle) {
        std::string title;
        FillFuzzString(*parcel, title);
        attributes.SetStringValue(Attributes::ATTR_WIDGET_TITLE, title);
    }
}

void FuzzAuthCommandSendRequest(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attributes;
    FillAuthCommandAttributes(parcel, attributes);
    shared_ptr<ExecutorMessenger> messenger = nullptr;
    FillIExecutorMessenger(parcel, messenger);
    auto command = Common::MakeShared<AuthCommand>(g_executor, scheduleId, attributes, messenger);
    if (command == nullptr) {
        IAM_LOGE("command is null");
        return;
    }
    g_executor->AddCommand(command);
    command->StartProcess();
    IAM_LOGI("end");
}

void FuzzFillPropertyToAttribute(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    // g_frameworkExecutorCallback may be not set
    if (g_frameworkExecutorCallback == nullptr) {
        return;
    }
    std::vector<Attributes::AttributeKey> keyList = {
        Attributes::ATTR_PIN_SUB_TYPE,
        Attributes::ATTR_FREEZING_TIME,
        Attributes::ATTR_REMAIN_TIMES,
        Attributes::ATTR_ENROLL_PROGRESS,
        Attributes::ATTR_SENSOR_INFO,
        Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION,
        Attributes::ATTR_CAMERA_STATUS,
        Attributes::ATTR_ROOT
    };
    Property property = {};
    std::shared_ptr<Attributes> values = UserIam::Common::MakeShared<Attributes>();
    g_frameworkExecutorCallback->FillPropertyToAttribute(keyList, property, values);
    IAM_LOGI("end");
}

// Per-family adapter: cases take shared_ptr<Parcel>; hand each case a
// non-owning alias of the dispatch parcel and arm the HDI/Messenger mocks.
void RunExecutorFuzzCase(void (*func)(std::shared_ptr<Parcel>), Parcel &dispatchParcel)
{
    std::shared_ptr<Parcel> parcel(&dispatchParcel, [](Parcel *) {});
    g_executorHdi->SetParcel(parcel);
    g_executorMessenger->SetParcel(parcel);
    func(parcel);
}

IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorResetExecutor);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorOnHdiDisconnect);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorRegister);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorGetExecutorHdi);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorGetDescription);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorUnregisterExecutorCallback);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorRespondCallbackOnDisconnect);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorGetAuthType);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorGetExecutorRole);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzExecutorCommand);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkOnMessengerReady);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkOnBeginExecute);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkOnEndExecute);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkOnSetProperty);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkOnGetProperty);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzTriggerCallback);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorOnMessengerReady);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorOnBeginExecute);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorOnEndExecute);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorOnSetProperty);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorOnGetProperty);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorOnSendData);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorProcessEnrollCommand);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorProcessAuthCommand);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorProcessIdentifyCommand);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorProcessCancelCommand);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorProcessTemplateCommand);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorProcessNotifyExecutorReady);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFrameworkExecutorProcessGetPropertyCommand);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzFillPropertyToAttribute);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzAuthCommandOnResultInner);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzEnrollCommandOnResultInner);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzIdentifyCommandOnResultInner);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzCollectCommandOnResultInner);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzAbandonCommandOnResultInner);
IAM_FUZZ_REGISTER_VIA(RunExecutorFuzzCase, FuzzAuthCommandSendRequest);
} // namespace

namespace {
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

// Shared by the cases of this file and rebuilt per dispatch by the adapter,
// which disarms the fakes again afterwards.
std::shared_ptr<MockIAuthExecutorHdi> g_cbHdi = MakeShared<MockIAuthExecutorHdi>();
std::shared_ptr<FakeExecutorMgrWrapper> g_cbMgrWrapper = MakeShared<FakeExecutorMgrWrapper>();
std::shared_ptr<MockExecutorMessenger> g_cbMessenger = MakeShared<MockExecutorMessenger>();
std::shared_ptr<Executor> g_cbExecutor;
std::shared_ptr<FrameworkExecutorCallback> g_cbCallback;

void RebuildCallback(std::shared_ptr<Parcel> &parcel)
{
    g_cbHdi->SetParcel(parcel);
    g_cbMessenger->SetParcel(parcel);
    g_cbMgrWrapper->Reset();
    g_cbExecutor = MakeShared<Executor>(g_cbMgrWrapper, g_cbHdi, 1);
    g_cbCallback = MakeShared<FrameworkExecutorCallback>(g_cbExecutor);
}

void MaybeUint32(std::shared_ptr<Parcel> &parcel, Attributes &attrs, Attributes::AttributeKey key)
{
    if (parcel->ReadBool()) {
        attrs.SetUint32Value(key, parcel->ReadUint32());
    }
}

void MaybeUint64(std::shared_ptr<Parcel> &parcel, Attributes &attrs, Attributes::AttributeKey key)
{
    if (parcel->ReadBool()) {
        attrs.SetUint64Value(key, parcel->ReadUint64());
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

// ATTR_KEY_LIST decides which property fillers run, including the unknown-key
// return, so its content comes straight from the input.
void MaybeKeyList(std::shared_ptr<Parcel> &parcel, Attributes &attrs)
{
    if (!parcel->ReadBool()) {
        return;
    }
    const uint32_t maxKeyCount = 16;
    uint32_t count = parcel->ReadUint32() % maxKeyCount;
    std::vector<uint32_t> keys;
    keys.reserve(count);
    for (uint32_t i = 0; i < count; i++) {
        keys.push_back(parcel->ReadUint32());
    }
    attrs.SetUint32ArrayValue(Attributes::ATTR_KEY_LIST, keys);
}

// Every attribute the callback reads, each behind its own toggle.
void FillCallbackAttributes(std::shared_ptr<Parcel> &parcel, Attributes &attrs)
{
    MaybeUint32(parcel, attrs, Attributes::ATTR_PROPERTY_MODE);
    MaybeUint32(parcel, attrs, Attributes::ATTR_SCHEDULE_MODE);
    MaybeUint64(parcel, attrs, Attributes::ATTR_TEMPLATE_ID);
    MaybeUint64(parcel, attrs, Attributes::ATTR_SCHEDULE_ID);
    MaybeBool(parcel, attrs, Attributes::ATTR_ABANDON_FLAG);
    MaybeInt32(parcel, attrs, Attributes::ATTR_SRC_ROLE);
    MaybeUint64Array(parcel, attrs, Attributes::ATTR_TEMPLATE_ID_LIST);
    MaybeKeyList(parcel, attrs);
    MaybeString(parcel, attrs, Attributes::ATTR_TEMPLATE_CHANGE_REASON);
    MaybeUint8Array(parcel, attrs, Attributes::ATTR_EXTRA_INFO);
}

void RunOnBeginExecute(std::shared_ptr<Parcel> parcel)
{
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes attrs;
    FillCallbackAttributes(parcel, attrs);
    std::vector<uint8_t> publicKey;
    FillFuzzUint8Vector(*parcel, publicKey);
    g_cbCallback->OnBeginExecute(scheduleId, publicKey, attrs);
}

void RunOnSetProperty(std::shared_ptr<Parcel> parcel)
{
    Attributes properties;
    FillCallbackAttributes(parcel, properties);
    Attributes results;
    g_cbCallback->OnSetProperty(properties, results);
}

// OnGetProperty: the conditions are filled from the input; the values
// attribute is passed in with content too, to cover the move-back of results.
void RunOnGetProperty(std::shared_ptr<Parcel> parcel)
{
    Attributes conditions;
    FillCallbackAttributes(parcel, conditions);
    Attributes values;
    MaybeUint32(parcel, values, Attributes::ATTR_PROPERTY_MODE);
    g_cbCallback->OnGetProperty(conditions, values);
}

void RunOnSendData(std::shared_ptr<Parcel> parcel)
{
    uint64_t scheduleId = parcel->ReadUint64();
    Attributes data;
    FillCallbackAttributes(parcel, data);
    g_cbCallback->OnSendData(scheduleId, data);
}

void RunOnMessengerReady(std::shared_ptr<Parcel> parcel)
{
    std::shared_ptr<ExecutorMessenger> messenger = parcel->ReadBool() ? g_cbMessenger : nullptr;
    std::vector<uint8_t> publicKey;
    FillFuzzUint8Vector(*parcel, publicKey);
    std::vector<uint64_t> templateIds;
    FillFuzzUint64Vector(*parcel, templateIds);
    g_cbCallback->OnMessengerReady(messenger, publicKey, templateIds);
}

// Register through the Executor so the callback is the one the framework
// holds, then drive it and disconnect the hdi to reach the "hdi is null"
// branches of every handler in turn.
void RunRegisterThenDisconnect(std::shared_ptr<Parcel> parcel)
{
    g_cbExecutor->Register();
    std::shared_ptr<ExecutorRegisterCallback> registered = g_cbMgrWrapper->GetLastCallback().lock();
    if (registered == nullptr) {
        return;
    }
    Attributes attrs;
    FillCallbackAttributes(parcel, attrs);
    Attributes results;
    registered->OnSetProperty(attrs, results);
    g_cbExecutor->OnHdiDisconnect();
    registered->OnSetProperty(attrs, results);
    registered->OnEndExecute(parcel->ReadUint64(), attrs);
}

void RunOnEndExecute(std::shared_ptr<Parcel> parcel)
{
    Attributes attrs;
    FillCallbackAttributes(parcel, attrs);
    g_cbCallback->OnEndExecute(parcel->ReadUint64(), attrs);
}

// One OnGetProperty whose conditions ask exactly for ATTR_CREDENTIAL_LENGTH
// (the only property filler the other cases miss). A zero credential length
// takes the filler's early-true arm, a non-zero one writes the attribute.
// The mock HDI is armed with a deterministic Property answer built in this
// scope (the mock only borrows the parcel).
void RunGetPropertyCredentialLength(std::shared_ptr<Parcel> parcel)
{
    static_cast<void>(parcel);
    const uint32_t lengths[] = {0U, 5U};
    for (uint32_t length : lengths) {
        Parcel armed;
        (void)armed.WriteUint64(0);
        (void)armed.WriteInt32(0);
        (void)armed.WriteInt32(0);
        (void)armed.WriteString("");
        (void)armed.WriteString("");
        (void)armed.WriteInt32(0);
        (void)armed.WriteUint32(length);
        (void)armed.WriteUint32(0);
        (void)armed.WriteInt32(static_cast<int32_t>(ResultCode::SUCCESS));
        g_cbHdi->SetParcel(std::shared_ptr<Parcel>(&armed, [](Parcel *) {}));
        Attributes conditions;
        conditions.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, static_cast<uint32_t>(PROPERTY_MODE_GET));
        conditions.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, {1U});
        conditions.SetUint32ArrayValue(Attributes::ATTR_KEY_LIST,
            {static_cast<uint32_t>(Attributes::ATTR_CREDENTIAL_LENGTH)});
        Attributes values;
        (void)g_cbCallback->OnGetProperty(conditions, values);
        g_cbHdi->SetParcel(nullptr);
    }
}

// OnSendData's "executor has been released" arm: the callback outlives its
// executor while both send-data guards (src role, extra info) pass, so the
// executor_.lock() failure is the only thing that can stop the send.
void RunOnSendDataExecutorReleased(std::shared_ptr<Parcel> parcel)
{
    static_cast<void>(parcel);
    auto executor = MakeShared<Executor>(g_cbMgrWrapper, g_cbHdi, 1);
    auto callback = MakeShared<FrameworkExecutorCallback>(executor);
    if (executor == nullptr || callback == nullptr) {
        return;
    }
    executor.reset();
    Attributes data;
    data.SetInt32Value(Attributes::ATTR_SRC_ROLE, 1);
    data.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, {1U});
    (void)callback->OnSendData(1, data);
}

// Builds an executor over a deterministic GetExecutorInfo answer (written to
// a parcel owned by this scope) so it carries a known auth type and role.
std::shared_ptr<Executor> MakeExecutorWithAuthType(AuthType authType)
{
    Parcel armed;
    (void)armed.WriteUint32(1);
    (void)armed.WriteUint32(1);
    (void)armed.WriteUint32(1);
    (void)armed.WriteInt32(static_cast<int32_t>(authType));
    (void)armed.WriteInt32(static_cast<int32_t>(ExecutorRole::COLLECTOR));
    (void)armed.WriteInt32(static_cast<int32_t>(ExecutorSecureLevel::ESL1));
    (void)armed.WriteInt32(static_cast<int32_t>(ResultCode::SUCCESS));
    g_cbHdi->SetParcel(std::shared_ptr<Parcel>(&armed, [](Parcel *) {}));
    auto executor = MakeShared<Executor>(g_cbMgrWrapper, g_cbHdi, 1);
    g_cbHdi->SetParcel(nullptr);
    return executor;
}

// ProcessDeleteTemplateCommand: a PIN executor with the abandon flag routes
// to DeleteExt carrying the HAL abandon flag (both flag values); the same
// delete on a non-PIN executor takes the plain Delete arm.
void RunDeleteTemplateAbandon(std::shared_ptr<Parcel> parcel)
{
    static_cast<void>(parcel);
    const std::pair<AuthType, bool> cases[] = {
        {AuthType::PIN, true}, {AuthType::PIN, false}, {AuthType::FACE, true},
    };
    for (const auto &testCase : cases) {
        auto executor = MakeExecutorWithAuthType(testCase.first);
        auto callback = MakeShared<FrameworkExecutorCallback>(executor);
        if (executor == nullptr || callback == nullptr) {
            return;
        }
        Attributes properties;
        properties.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, static_cast<uint32_t>(PROPERTY_MODE_DEL));
        properties.SetUint64Value(Attributes::ATTR_TEMPLATE_ID, 1U);
        properties.SetBoolValue(Attributes::ATTR_ABANDON_FLAG, testCase.second);
        Attributes results;
        (void)callback->OnSetProperty(properties, results);
    }
}

// ProcessCustomCommandWithOutput's success arm: the custom command's
// SendCommand is armed to answer SUCCESS with a non-empty reply, so GetResult
// succeeds and the reply lands in the results attributes.
void RunCustomCommandSuccessOutput(std::shared_ptr<Parcel> parcel)
{
    static_cast<void>(parcel);
    Parcel armed;
    (void)armed.WriteInt32(static_cast<int32_t>(ResultCode::SUCCESS));
    const uint8_t reply[] = {1U, 2U};
    (void)armed.WriteUint32(sizeof(reply));
    (void)armed.WriteBuffer(reply, sizeof(reply));
    g_cbHdi->SetParcel(std::shared_ptr<Parcel>(&armed, [](Parcel *) {}));
    Attributes properties;
    properties.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, 99U);
    properties.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, {1U});
    Attributes results;
    (void)g_cbCallback->OnSetProperty(properties, results);
    g_cbHdi->SetParcel(nullptr);
}

// Executor callback lifecycle: registering twice takes the "callback exists,
// index set -> unregister first" arm, a command attached to the executor is
// notified on HDI disconnect, and a command whose executor was released
// takes the released arms of GetAuthType and OnResult -> EndProcess. The
// GetExecutorInfo answer stays armed through both registers so each one
// passes the executor info lookup (the second reads an exhausted parcel,
// whose zero reads still decode to SUCCESS).
void RunExecutorCallbackLifecycle(std::shared_ptr<Parcel> parcel)
{
    static_cast<void>(parcel);
    Parcel armed;
    (void)armed.WriteUint32(1);
    (void)armed.WriteUint32(1);
    (void)armed.WriteUint32(1);
    (void)armed.WriteInt32(static_cast<int32_t>(AuthType::PIN));
    (void)armed.WriteInt32(static_cast<int32_t>(ExecutorRole::COLLECTOR));
    (void)armed.WriteInt32(static_cast<int32_t>(ExecutorSecureLevel::ESL1));
    (void)armed.WriteInt32(static_cast<int32_t>(ResultCode::SUCCESS));
    g_cbHdi->SetParcel(std::shared_ptr<Parcel>(&armed, [](Parcel *) {}));
    auto executor = MakeShared<Executor>(g_cbMgrWrapper, g_cbHdi, 1);
    if (executor == nullptr) {
        return;
    }
    executor->Register();
    executor->Register();
    g_cbHdi->SetParcel(nullptr);
    Attributes attrs;
    attrs.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, 1U);
    auto attached = MakeShared<CustomCommand>(executor, attrs);
    if (attached == nullptr) {
        return;
    }
    executor->AddCommand(attached);
    executor->OnHdiDisconnect();
    auto released = MakeShared<CustomCommand>(executor, attrs);
    if (released == nullptr) {
        return;
    }
    executor.reset();
    (void)released->GetAuthType();
    released->OnResult(ResultCode::SUCCESS);
}

// Adapter: arms the fakes with the dispatch parcel, rebuilds the executor and
// callback, runs the case, then drops them and disarms the fakes.
void RunCallbackFuzzCase(void (*func)(std::shared_ptr<Parcel>), Parcel &dispatchParcel)
{
    std::shared_ptr<Parcel> parcel(&dispatchParcel, [](Parcel *) {});
    RebuildCallback(parcel);
    func(parcel);
    g_cbCallback.reset();
    g_cbExecutor.reset();
    g_cbHdi->SetParcel(nullptr);
    g_cbMessenger->Reset();
    g_cbMgrWrapper->Reset();
}

IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunOnBeginExecute);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunOnSetProperty);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunOnGetProperty);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunOnSendData);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunOnMessengerReady);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunOnEndExecute);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunRegisterThenDisconnect);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunGetPropertyCredentialLength);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunOnSendDataExecutorReleased);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunDeleteTemplateAbandon);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunCustomCommandSuccessOutput);
IAM_FUZZ_REGISTER_VIA(RunCallbackFuzzCase, RunExecutorCallbackLifecycle);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
