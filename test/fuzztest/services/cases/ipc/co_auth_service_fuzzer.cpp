/*
 * Copyright (c) 2022-2023 Huawei Device Co., Ltd.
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


#include <cstdio>
#include "parcel.h"

#include "co_auth_service.h"
#include "executor_messenger_service.h"
#include "iexecutor_callback.h"
#include "mock_ipc_common.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "resource_node.h"
#include "resource_node_pool.h"
#include "thread_handler.h"
#include "service_fuzz_state.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_CO_AUTH_SERVICE

using namespace std;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;
using ExecutorRegisterInfo = CoAuthInterface::ExecutorRegisterInfo;

namespace OHOS {
namespace UserIam {
namespace CoAuth {
namespace {
const int CMD_LEN = 19;
std::u16string g_cmd[] = {u"-h", u"-lc", u"-ls", u"-c", u"-c [base system]", u"-s", u"-s [SA0 SA1]", u"-s [SA] -a [-h]",
    u"-e", u"--net", u"--storage", u"-p", u"-p [pid]", u"--cpuusage [pid]", u"cified pid", u"--cpufreq", u"--mem [pid]",
    u"--zip", u"--mem-smaps pid [-v]"};

class CoAuthServiceFuzzer : public IExecutorCallback {
public:
    CoAuthServiceFuzzer(int32_t onBeginExecuteResult, int32_t onEndExecuteResult, int32_t onSetPropertyResult,
        int32_t onGetPropertyResult, int32_t onSendDataResult)
        : onBeginExecuteResult_(onBeginExecuteResult),
          onEndExecuteResult_(onEndExecuteResult),
          onSetPropertyResult_(onSetPropertyResult),
          onGetPropertyResult_(onGetPropertyResult),
          onSendDataResult_(onSendDataResult)
    {
    }

    virtual ~CoAuthServiceFuzzer() = default;

    int32_t OnMessengerReady(const sptr<IExecutorMessenger> &messenger,
        const std::vector<uint8_t> &publicKey, const std::vector<uint64_t> &templateIdList) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }

    int32_t OnBeginExecute(uint64_t scheduleId, const std::vector<uint8_t> &publicKey,
        const std::vector<uint8_t> &command) override
    {
        IAM_LOGI("start");
        return onBeginExecuteResult_;
    }

    int32_t OnEndExecute(uint64_t scheduleId, const std::vector<uint8_t> &command) override
    {
        IAM_LOGI("start");
        return onEndExecuteResult_;
    }

    int32_t OnSetProperty(const std::vector<uint8_t> &properties, std::vector<uint8_t> &values) override
    {
        IAM_LOGI("start");
        static_cast<void>(values);
        return onSetPropertyResult_;
    }

    int32_t OnGetProperty(const std::vector<uint8_t> &condition, std::vector<uint8_t> &values) override
    {
        IAM_LOGI("start");
        return onGetPropertyResult_;
    }

    int32_t OnSendData(uint64_t scheduleId, const std::vector<uint8_t> &data) override
    {
        IAM_LOGI("start");
        return onSendDataResult_;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }

private:
    int32_t onBeginExecuteResult_;
    int32_t onEndExecuteResult_;
    int32_t onSetPropertyResult_;
    int32_t onGetPropertyResult_;
    int32_t onSendDataResult_;
};

void FillFuzzExecutorRegisterInfo(Parcel &parcel, IpcExecutorRegisterInfo &executorInfo)
{
    executorInfo.authType = static_cast<UserIam::UserAuth::AuthType>(parcel.ReadInt32());
    executorInfo.executorRole = static_cast<UserIam::UserAuth::ExecutorRole>(parcel.ReadInt32());
    executorInfo.executorSensorHint = parcel.ReadUint32();
    executorInfo.executorMatcher = parcel.ReadUint32();
    executorInfo.esl = static_cast<UserIam::UserAuth::ExecutorSecureLevel>(parcel.ReadInt32());
    FillFuzzUint8Vector(parcel, executorInfo.publicKey);
    IAM_LOGI("FillFuzzExecutorRegisterInfo success");
}

sptr<CoAuthService> g_coAuthService = CoAuthService::GetInstance();
sptr<ExecutorMessengerService> executorMessengerService = ExecutorMessengerService::GetInstance();

void FuzzRegister(Parcel &parcel)
{
    IAM_LOGI("FuzzRegister begin");
    IpcExecutorRegisterInfo executorInfo;
    FillFuzzExecutorRegisterInfo(parcel, executorInfo);
    sptr<IExecutorCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IExecutorCallback>(new (std::nothrow)
            CoAuthServiceFuzzer(parcel.ReadInt32(), parcel.ReadInt32(), parcel.ReadInt32(), parcel.ReadInt32(),
                parcel.ReadInt32()));
    }
    uint64_t executorIndex = 0;
    g_coAuthService->ExecutorRegister(executorInfo, callback, executorIndex);
    IAM_LOGI("FuzzRegister end");
}

void FuzzOther(Parcel &parcel)
{
    IAM_LOGI("begin");
    if (g_coAuthService == nullptr) {
        return;
    }

    auto callback = Common::MakeShared<CoAuthServiceFuzzer>(parcel.ReadInt32(), parcel.ReadInt32(),
        parcel.ReadInt32(), parcel.ReadInt32(), parcel.ReadInt32());
    uint64_t executorIndex = parcel.ReadUint64();
    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    ExecutorRole executorRole = static_cast<ExecutorRole>(parcel.ReadInt32());
    g_coAuthService->AddExecutorDeathRecipient(executorIndex, authType, executorRole, callback);
    IAM_LOGI("end");
}

void FuzzSendData(Parcel &parcel)
{
    IAM_LOGI("FuzzSendData begin");
    uint64_t scheduleId = parcel.ReadUint64();
    ExecutorRole dstRole = static_cast<ExecutorRole>(parcel.ReadInt32());
    std::vector<uint8_t> msg;
    Common::FillFuzzUint8Vector(parcel, msg);

    if (executorMessengerService != nullptr) {
        executorMessengerService->SendData(scheduleId, dstRole, msg);
    }
    IAM_LOGI("FuzzSendData end");
}

void FuzzFinish(Parcel &parcel)
{
    IAM_LOGI("FuzzFinish begin");
    uint64_t scheduleId = parcel.ReadUint64();
    ResultCode resultCode = static_cast<ResultCode>(parcel.ReadInt32());
    auto finalResult = Common::MakeShared<Attributes>();

    if (executorMessengerService != nullptr) {
        executorMessengerService->Finish(scheduleId, resultCode, finalResult->Serialize());
    }
    IAM_LOGI("FuzzFinish end");
}

void FuzzDump(Parcel &parcel)
{
    IAM_LOGI("FuzzDump begin");
    std::vector<uint8_t> msg;
    Common::FillFuzzUint8Vector(parcel, msg);
    int32_t fd = parcel.ReadInt32();
    EnsureFuzzScratchDir();
    std::string fileName = GetFuzzScratchFilePath(to_string(fd) + ".txt");
    FILE *file = fopen(fileName.c_str(), "w");
    if (file != nullptr) {
        fd = fileno(file);
        std::vector<std::u16string> args;
        for (uint32_t i = 0; i < msg.size(); i++) {
            args.push_back(g_cmd[msg[i] % CMD_LEN]);
        }
        g_coAuthService->Dump(fd, args);
        fclose(file);
        remove(fileName.c_str());
    }
    IAM_LOGI("FuzzDump end");
}

void FuzzInitExecutorRegisterInfo(Parcel &parcel)
{
    IAM_LOGI("FuzzInitExecutorRegisterInfo begin");
    IpcExecutorRegisterInfo ipcExecutorRegisterInfo = {};
    ipcExecutorRegisterInfo.authType = static_cast<AuthType>(parcel.ReadUint32());
    ExecutorRegisterInfo executorRegisterInfo = {};
    g_coAuthService->InitExecutorRegisterInfo(ipcExecutorRegisterInfo, executorRegisterInfo);
    IAM_LOGI("FuzzInitExecutorRegisterInfo end");
}

void FuzzProcExecutorRegisterSuccess(Parcel &parcel)
{
    IAM_LOGI("FuzzProcExecutorRegisterSuccess begin");
    bool addPerm = parcel.ReadBool();
    if (addPerm) {
        IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    } else {
        IpcCommon::DeleteAllPermission();
    }

    IpcExecutorRegisterInfo executorInfo;
    FillFuzzExecutorRegisterInfo(parcel, executorInfo);
    sptr<IExecutorCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IExecutorCallback>(new (std::nothrow)
            CoAuthServiceFuzzer(parcel.ReadInt32(), parcel.ReadInt32(), parcel.ReadInt32(), parcel.ReadInt32(),
                parcel.ReadInt32()));
    }
    uint64_t executorIndex = 0;
    int32_t ret = g_coAuthService->ExecutorRegister(executorInfo, callback, executorIndex);
    IAM_LOGI("FuzzProcExecutorRegisterSuccess ret %{public}d, executorIndex ****%{public}hx", ret,
        static_cast<uint16_t>(executorIndex));
    if (executorIndex != INVALID_EXECUTOR_INDEX) {
        ResourceNodePool::Instance().Delete(executorIndex);
    }
    IAM_LOGI("FuzzProcExecutorRegisterSuccess end");
}

void FuzzCallbackEnter(Parcel &parcel)
{
    IAM_LOGI("FuzzCallbackEnter begin");
    g_coAuthService->CallbackEnter(parcel.ReadUint32());
    IAM_LOGI("FuzzCallbackEnter end");
}

void FuzzCallbackExit(Parcel &parcel)
{
    IAM_LOGI("FuzzCallbackExit begin");
    g_coAuthService->CallbackExit(parcel.ReadUint32(), parcel.ReadInt32());
    IAM_LOGI("FuzzCallbackExit end");
}

// Posts an empty task so the co-auth single thread drains queued items
// after each case; kept out of the registration lambda to stay shallow.
void EnsureCoAuthTaskDrain()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    if (handler != nullptr) {
        handler->EnsureTask([]() {});
    }
}

IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzRegister, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzSendData, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzFinish, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzDump, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzOther, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzInitExecutorRegisterInfo, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzCallbackEnter, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzCallbackExit, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);
IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzProcExecutorRegisterSuccess, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);

void FuzzExecutorUnregister(Parcel &parcel)
{
    IAM_LOGI("FuzzExecutorUnregister begin");
    if (parcel.ReadBool()) {
        IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    } else {
        IpcCommon::DeleteAllPermission();
    }
    IpcExecutorRegisterInfo executorInfo;
    FillFuzzExecutorRegisterInfo(parcel, executorInfo);
    sptr<IExecutorCallback> callback = sptr<IExecutorCallback>(new (std::nothrow)
        CoAuthServiceFuzzer(parcel.ReadInt32(), parcel.ReadInt32(), parcel.ReadInt32(), parcel.ReadInt32(),
            parcel.ReadInt32()));
    uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
    g_coAuthService->ExecutorRegister(executorInfo, callback, executorIndex);
    if (executorIndex != INVALID_EXECUTOR_INDEX) {
        g_coAuthService->ExecutorUnregister(executorIndex);
    }
    g_coAuthService->ExecutorUnregister(parcel.ReadUint64());
    IAM_LOGI("FuzzExecutorUnregister end");
}

IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzExecutorUnregister, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);

// ---- branch-ladder additions --------------------------------------------------
//
// The arms the generic cases never select: the plain "-l" dump (the cmd table
// above has no bare "-l", so the enumerate lambda stayed unexecuted), the
// null-callback and real-AsObject arms of AddExecutorDeathRecipient, and
// PublishSelf on an already published service.

class CoAuthRealObjectCallback : public IExecutorCallback {
public:
    ~CoAuthRealObjectCallback() override = default;

    int32_t OnMessengerReady(const sptr<IExecutorMessenger> &messenger,
        const std::vector<uint8_t> &publicKey, const std::vector<uint64_t> &templateIdList) override
    {
        static_cast<void>(messenger);
        static_cast<void>(publicKey);
        static_cast<void>(templateIdList);
        return SUCCESS;
    }

    int32_t OnBeginExecute(uint64_t scheduleId, const std::vector<uint8_t> &publicKey,
        const std::vector<uint8_t> &command) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(publicKey);
        static_cast<void>(command);
        return SUCCESS;
    }

    int32_t OnEndExecute(uint64_t scheduleId, const std::vector<uint8_t> &command) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(command);
        return SUCCESS;
    }

    int32_t OnSetProperty(const std::vector<uint8_t> &properties, std::vector<uint8_t> &values) override
    {
        static_cast<void>(properties);
        static_cast<void>(values);
        return SUCCESS;
    }

    int32_t OnGetProperty(const std::vector<uint8_t> &condition, std::vector<uint8_t> &values) override
    {
        static_cast<void>(condition);
        static_cast<void>(values);
        return SUCCESS;
    }

    int32_t OnSendData(uint64_t scheduleId, const std::vector<uint8_t> &data) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(data);
        return SUCCESS;
    }

    // The registered service is a live IRemoteObject, so the death-recipient
    // registration arm runs for real.
    sptr<IRemoteObject> AsObject() override
    {
        return g_coAuthService;
    }
};

void FuzzCoAuthLadders(Parcel &parcel)
{
    IAM_LOGI("begin");
    if (g_coAuthService == nullptr) {
        return;
    }
    IpcCommon::ResetAllState();
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    IpcExecutorRegisterInfo info = {};
    info.authType = PIN;
    info.executorRole = ALL_IN_ONE;
    info.executorSensorHint = 1;
    info.executorMatcher = 0;
    info.esl = static_cast<int32_t>(ESL1);
    uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
    sptr<IExecutorCallback> registerCallback = sptr<IExecutorCallback>(new (std::nothrow) CoAuthServiceFuzzer(
        SUCCESS, SUCCESS, SUCCESS, SUCCESS, SUCCESS));
    (void)g_coAuthService->ExecutorRegister(info, registerCallback, executorIndex);

    FILE *nullFile = fopen("/dev/null", "w");
    int32_t dumpFd = nullFile != nullptr ? fileno(nullFile) : -1;
    if (dumpFd >= 0) {
        (void)g_coAuthService->Dump(dumpFd, {u"-l"}); // enumerate arm over the live node
        (void)g_coAuthService->Dump(dumpFd, {}); // usage arm
    }
    if (nullFile != nullptr) {
        fclose(nullFile);
    }

    AuthType deathType = PIN;
    ExecutorRole deathRole = ALL_IN_ONE;
    g_coAuthService->AddExecutorDeathRecipient(parcel.ReadUint64(), deathType, deathRole,
        std::shared_ptr<IExecutorCallback>(nullptr)); // null callback arm
    std::shared_ptr<IExecutorCallback> realCallback = std::make_shared<CoAuthRealObjectCallback>();
    g_coAuthService->AddExecutorDeathRecipient(executorIndex, deathType, deathRole, realCallback); // real object

    g_coAuthService->PublishSelf();
    g_coAuthService->PublishSelf(); // already published: Publish fails
    if (executorIndex != INVALID_EXECUTOR_INDEX) {
        (void)g_coAuthService->ExecutorUnregister(executorIndex); // success arm
    }
    IpcCommon::DeleteAllPermission();
    (void)g_coAuthService->ExecutorUnregister(executorIndex); // permission arm
    EnsureCoAuthTaskDrain();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzCoAuthLadders, IpcCommon::ResetAllState, EnsureCoAuthTaskDrain);
} // namespace
} // namespace CoAuth
} // namespace UserIam
} // namespace OHOS
