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
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cstdint>
#include <future>
#include <memory>
#include <string>
#include <vector>
#include "parcel.h"
#include "securec.h"

#include "iam_callback_proxy.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "mock_ipc_common.h"
#include "user_idm_service.h"
#include "dummy_iam_callback_interface.h"
#include "attributes.h"
#include "co_auth_service.h"
#include "context_pool.h"
#include "fake_thread_handler.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "mock_executor_callback_fuzz.h"
#include "user_auth_common_defines.h"
#include "user_auth_service.h"
#include "service_fuzz_state.h"

using namespace std;
using namespace OHOS::UserIam::Common;

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_USER_IDM_SERVICE

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
const int CMD_LEN = 19;
std::u16string g_cmd[] = {u"-h", u"-lc", u"-ls", u"-c", u"-c [base system]", u"-s", u"-s [SA0 SA1]", u"-s [SA] -a [-h]",
    u"-e", u"--net", u"--storage", u"-p", u"-p [pid]", u"--cpuusage [pid]", u"cified pid", u"--cpufreq", u"--mem [pid]",
    u"--zip", u"--mem-smaps pid [-v]"};
// auth/PIN token blob length the service guards accept
constexpr size_t FUZZ_TOKEN_LEN = 64;
// RunIdmDeleteOp arms and RunIdmOp dispatch codes (0/1 stay literal)
constexpr uint32_t IDM_DELETE_OP_DEL_USER = 2;
constexpr uint32_t IDM_DELETE_OP_ENFORCE_DEL_USER = 3;
constexpr uint32_t IDM_QUERY_OP_REDUNDANCY = 2;
constexpr uint32_t IDM_OP_UPDATE_ENROLL = 2;
constexpr uint32_t IDM_OP_DELETE = 3;
constexpr uint32_t IDM_OP_QUERY = 4;
constexpr uint32_t IDM_OP_LISTENER_REG = 5;
constexpr uint32_t IDM_OP_LISTENER_UNREG = 6;
constexpr uint32_t IDM_OP_CRED_SYNC = 7;
constexpr uint32_t IDM_OP_ENROLL_TIME = 8;
// the SUBSCRIBE_STATE_DOCS entry whose answer short-circuits the guard
constexpr uint32_t SUBSCRIBE_STATE_TRUE_INDEX = 7;

class DummyIdmGetCredentialInfoCallback : public IIdmGetCredInfoCallback {
public:
    int32_t OnCredentialInfos(int32_t result, const std::vector<IpcCredentialInfo> &credInfoList) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

class DummyIdmGetSecureUserInfoCallback : public IIdmGetSecureUserInfoCallback {
public:
    int32_t OnSecureUserInfo(int32_t result, const IpcSecUserInfo &secUserInfo) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

class DummyIdmCallback : public IIamCallback {
public:
    int32_t OnResult(int32_t result, const std::vector<uint8_t> &reqRet) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }

    int32_t OnAcquireInfo(int32_t module, int32_t acquire, const std::vector<uint8_t> &reqRet) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

class DummyCredChangeEventListener : public IEventListenerCallback {
public:
    ~DummyCredChangeEventListener() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }

    int32_t OnNotifyAuthSuccessEvent(int32_t userId, int32_t authType,
        const IpcAuthSuccessEventInfo &info) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }
    int32_t OnNotifyCredChangeEvent(int32_t userId, int32_t authType, int32_t eventType,
        const IpcCredChangeEventInfo &changeInfo) override
    {
        IAM_LOGI("start");
        return SUCCESS;
    }
};

int32_t GetFuzzOptionalUserId(Parcel &parcel)
{
    if (parcel.ReadBool()) {
        return parcel.ReadInt32();
    }
    return 0;
}

sptr<IIdmGetCredInfoCallback> GetFuzzIdmGetCredentialInfoCallback(Parcel &parcel)
{
    sptr<IIdmGetCredInfoCallback> tmp(nullptr);
    if (parcel.ReadBool()) {
        tmp = sptr<IIdmGetCredInfoCallback>(new (std::nothrow) DummyIdmGetCredentialInfoCallback());
    }
    return tmp;
}

sptr<IIdmGetSecureUserInfoCallback> GetFuzzIdmGetSecureUserInfoCallback(Parcel &parcel)
{
    sptr<IIdmGetSecureUserInfoCallback> tmp(nullptr);
    if (parcel.ReadBool()) {
        tmp = sptr<IIdmGetSecureUserInfoCallback>(new (std::nothrow) DummyIdmGetSecureUserInfoCallback());
    }
    return tmp;
}

sptr<IIamCallback> GetFuzzIdmCallback(Parcel &parcel)
{
    sptr<IIamCallback> tmp(nullptr);
    if (parcel.ReadBool()) {
        tmp = sptr<IIamCallback>(new (std::nothrow) DummyIdmCallback());
    }
    return tmp;
}

// The process singleton: the fuzz entry keeps the SA singletons alive, so the
// cases never construct a SystemAbility value static of their own.
UserIdmService &GetIdmService()
{
    static UserIdmService &service = *UserIdmService::GetInstance();
    return service;
}

void FuzzOpenSession(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = GetFuzzOptionalUserId(parcel);
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    GetIdmService().OpenSession(userId, challenge);
    IAM_LOGI("end");
}

void FuzzCloseSession(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = GetFuzzOptionalUserId(parcel);
    GetIdmService().CloseSession(userId);
    IAM_LOGI("end");
}

void FuzzGetCredentialInfo(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = GetFuzzOptionalUserId(parcel);
    int32_t authType = parcel.ReadUint32();
    sptr<IIdmGetCredInfoCallback> callback = GetFuzzIdmGetCredentialInfoCallback(parcel);
    int32_t funcResult = SUCCESS;
    GetIdmService().GetCredentialInfo(userId, authType, callback, funcResult);
    IAM_LOGI("end");
}

void FuzzGetCredentialInfoInner(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = GetFuzzOptionalUserId(parcel);
    auto authType = static_cast<AuthType>(parcel.ReadUint32());
    std::vector<CredentialInfo> credInfoList;
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    GetIdmService().GetCredentialInfoInner(userId, authType, credInfoList);
    IpcCommon::DeleteAllPermission();
    IAM_LOGI("end");
}

void FuzzGetSecInfo(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = GetFuzzOptionalUserId(parcel);
    sptr<IIdmGetSecureUserInfoCallback> callback = GetFuzzIdmGetSecureUserInfoCallback(parcel);
    GetIdmService().GetSecInfo(userId, callback);
    IAM_LOGI("end");
}

void FuzzAddCredential(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    IpcCredentialPara para = {};
    para.authType = parcel.ReadInt32();
    para.pinType = parcel.ReadInt32();
    FillFuzzUint8Vector(parcel, para.token);
    sptr<IIamCallback> callback = GetFuzzIdmCallback(parcel);
    GetIdmService().AddCredential(userId, para, callback, false);
    IAM_LOGI("end");
}

void FuzzUpdateCredential(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    IpcCredentialPara para = {};
    para.authType = parcel.ReadInt32();
    para.pinType = parcel.ReadInt32();
    FillFuzzUint8Vector(parcel, para.token);
    sptr<IIamCallback> callback = GetFuzzIdmCallback(parcel);
    GetIdmService().UpdateCredential(userId, para, callback);
    IAM_LOGI("end");
}

void FuzzCancel(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    GetIdmService().Cancel(userId);
    IAM_LOGI("end");
}

void FuzzEnforceDelUser(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    sptr<IIamCallback> callback = GetFuzzIdmCallback(parcel);
    GetIdmService().EnforceDelUser(userId, callback);
    IAM_LOGI("end");
}

void FuzzDelUser(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    std::vector<uint8_t> authToken;
    FillFuzzUint8Vector(parcel, authToken);
    sptr<IIamCallback> callback = GetFuzzIdmCallback(parcel);
    GetIdmService().DelUser(userId, authToken, callback);
    IAM_LOGI("end");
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
        GetIdmService().Dump(fd, args);
        fclose(file);
        remove(fileName.c_str());
    }
    IAM_LOGI("FuzzDump end");
}

void DelCredential(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    uint64_t credentialId = parcel.ReadUint64();
    std::vector<uint8_t> authToken;
    FillFuzzUint8Vector(parcel, authToken);
    sptr<IIamCallback> callback = GetFuzzIdmCallback(parcel);
    GetIdmService().DelCredential(userId, credentialId, authToken, callback);
    IAM_LOGI("end");
}

void FuzzClearRedundancyCredential(Parcel &parcel)
{
    IAM_LOGI("begin");
    sptr<IIamCallback> callback = GetFuzzIdmCallback(parcel);
    GetIdmService().ClearRedundancyCredential(callback);
    IAM_LOGI("end");
}

void FuzzClearRedundancyCredentialInner(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::string callerName = parcel.ReadString();
    int32_t callerType = parcel.ReadInt32();
    GetIdmService().ClearRedundancyCredentialInner(callerName, callerType);
    IAM_LOGI("end");
}

void FuzzEnforceDelUserInner(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = 100;
    sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (nothrow) DummyIamCallbackInterface);
    std::shared_ptr<ContextCallback> callbackForTrace =
        ContextCallback::NewInstance(iamCallback, TRACE_ENFORCE_DELETE_USER);
    std::string changeReasonTrace = parcel.ReadString();
    CredChangeEventInfo changeInfo = {};
    changeInfo.credentialId = parcel.ReadUint64();
    changeInfo.lastCredentialId = parcel.ReadUint64();
    changeInfo.callerName = parcel.ReadString();
    changeInfo.isSilentCredChange = parcel.ReadBool();
    GetIdmService().EnforceDelUserInner(userId, callbackForTrace, changeReasonTrace, changeInfo);
    IAM_LOGI("end");
}

void FuzzCancelCurrentEnroll(Parcel &parcel)
{
    IAM_LOGI("begin");
    GetIdmService().CancelCurrentEnrollIfExist();
    IAM_LOGI("end");
}

void FuzzStartEnroll(Parcel &parcel)
{
    IAM_LOGI("begin");
    Enrollment::EnrollmentPara para = {};
    sptr<IIamCallback> iamCallback = sptr<IIamCallback>(new (nothrow) DummyIamCallbackInterface);
    std::shared_ptr<ContextCallback> contextCallback = ContextCallback::NewInstance(iamCallback, TRACE_ADD_CREDENTIAL);
    Attributes extraInfo;
    GetIdmService().StartEnroll(para, contextCallback, extraInfo, true);
    IAM_LOGI("end");
}

void FuzzRegistCredChangeEventListener(Parcel &parcel)
{
    IAM_LOGI("begin");
    sptr<IEventListenerCallback> callback(nullptr);
    if (parcel.ReadBool()) {
        callback = sptr<IEventListenerCallback>(new (std::nothrow) DummyCredChangeEventListener());
    }

    GetIdmService().RegistCredChangeEventListener(callback);
    GetIdmService().UnRegistCredChangeEventListener(callback);
    IAM_LOGI("end");
}

void FuzzGetCredentialInfoSync(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    auto authType = static_cast<AuthType>(parcel.ReadInt32());
    IpcCredentialInfo info = {};
    info.authType = static_cast<AuthType>(parcel.ReadInt32());
    info.credentialId = parcel.ReadUint64();
    info.templateId = parcel.ReadUint64();
    info.pinType = static_cast<PinSubType>(parcel.ReadInt32());
    std::vector<IpcCredentialInfo> credentialInfoList = {info};
    GetIdmService().GetCredentialInfoSync(userId, authType, credentialInfoList);
    IAM_LOGI("end");
}

void FuzzGetLatestEnrollmentTime(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    auto authType = static_cast<AuthType>(parcel.ReadInt32());
    uint64_t latestEnrollmentTime = 0;
    GetIdmService().GetLatestEnrollmentTime(userId, authType, latestEnrollmentTime);
    IAM_LOGI("end");
}

void FuzzClearUnavailableCredential(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    GetIdmService().ClearUnavailableCredential(userId);
    IAM_LOGI("end");
}

void FuzzGetSessionInfoMasked(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    GetIdmService().GetSessionInfoMasked(challenge);
    IAM_LOGI("end");
}

void FuzzOnExtension(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::string extension = parcel.ReadString();
    MessageParcel data;
    MessageParcel reply;
    std::string jsonStr = parcel.ReadString();
    data.WriteString(jsonStr);
    GetIdmService().OnExtension(extension, data, reply);
    IAM_LOGI("end");
}

void FuzzOnBackup(Parcel &parcel)
{
    IAM_LOGI("begin");
    MessageParcel data;
    MessageParcel reply;
    std::string jsonStr = parcel.ReadString();
    data.WriteString(jsonStr);
    GetIdmService().OnBackup(data, reply);
    IAM_LOGI("end");
}

void FuzzOnRestore(Parcel &parcel)
{
    IAM_LOGI("begin");
    MessageParcel data;
    MessageParcel reply;
    // Optionally write a file descriptor for clone data.
    if (parcel.ReadBool()) {
        std::vector<uint8_t> cloneData;
        FillFuzzUint8Vector(parcel, cloneData);
        int fd = open("/data/local/tmp", O_TMPFILE | O_RDWR, S_IRUSR | S_IWUSR);
        if (fd >= 0) {
            if (!cloneData.empty()) {
                write(fd, cloneData.data(), cloneData.size());
            }
            lseek(fd, 0, SEEK_SET);
            data.WriteFileDescriptor(fd);
            close(fd); // the parcel holds its own duplicate
        }
    }
    std::string jsonStr = parcel.ReadString();
    data.WriteString(jsonStr);
    GetIdmService().OnRestore(data, reply);
    IAM_LOGI("end");
}

void FuzzParseCloneInfo(Parcel &parcel)
{
    IAM_LOGI("begin");
    MessageParcel data;
    std::string jsonStr = parcel.ReadString();
    data.WriteString(jsonStr);
    int32_t userId = 0;
    std::vector<uint8_t> peerUdid;
    std::vector<uint8_t> token;
    GetIdmService().ParseCloneInfo(data, userId, peerUdid, token);
    IAM_LOGI("end");
}

void FuzzWriteCloneDataToFile(Parcel &parcel)
{
    IAM_LOGI("begin");
    MessageParcel reply;
    std::vector<uint8_t> backUpData;
    FillFuzzUint8Vector(parcel, backUpData);
    GetIdmService().WriteCloneDataToFile(backUpData, reply);
    IAM_LOGI("end");
}

void FuzzReadCloneDataFromFile(Parcel &parcel)
{
    IAM_LOGI("begin");
    MessageParcel data;
    if (parcel.ReadBool()) {
        std::vector<uint8_t> fileData;
        FillFuzzUint8Vector(parcel, fileData);
        int fd = open("/data/local/tmp", O_TMPFILE | O_RDWR, S_IRUSR | S_IWUSR);
        if (fd >= 0) {
            if (!fileData.empty()) {
                write(fd, fileData.data(), fileData.size());
            }
            lseek(fd, 0, SEEK_SET);
            data.WriteFileDescriptor(fd);
            close(fd); // the parcel holds its own duplicate
        }
    }
    std::vector<uint8_t> cloneData;
    GetIdmService().ReadCloneDataFromFile(data, cloneData);
    IAM_LOGI("end");
}

class FuzzCloneCredentialInfo : public CredentialInfoInterface {
public:
    explicit FuzzCloneCredentialInfo(uint64_t templateId) : templateId_(templateId) {}
    ~FuzzCloneCredentialInfo() override = default;
    uint64_t GetCredentialId() const override
    {
        return templateId_;
    }
    int32_t GetUserId() const override
    {
        return 0;
    }
    uint64_t GetExecutorIndex() const override
    {
        return 0;
    }
    uint64_t GetTemplateId() const override
    {
        return templateId_;
    }
    AuthType GetAuthType() const override
    {
        return AuthType::PRIVATE_PIN;
    }
    uint32_t GetExecutorSensorHint() const override
    {
        return 0;
    }
    uint32_t GetExecutorMatcher() const override
    {
        return 0;
    }
    PinSubType GetAuthSubType() const override
    {
        return PinSubType::DEFAULT_PIN_SUB_TYPE;
    }
    bool GetAbandonFlag() const override
    {
        return false;
    }
    int64_t GetValidPeriod() const override
    {
        return 0;
    }

private:
    uint64_t templateId_;
};

void FuzzBuildBackupExtraIn(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<uint8_t> peerUdid;
    FillFuzzUint8Vector(parcel, peerUdid);
    std::vector<uint8_t> executorMsg;
    FillFuzzUint8Vector(parcel, executorMsg);
    std::vector<std::shared_ptr<CredentialInfoInterface>> credentialInfos;
    uint32_t credCount = parcel.ReadUint32() % 3; // 0, 1 or 2 credentials
    for (uint32_t i = 0; i < credCount; ++i) {
        credentialInfos.push_back(Common::MakeShared<FuzzCloneCredentialInfo>(parcel.ReadUint64()));
    }
    Attributes result;
    int32_t userId = 0;
    GetIdmService().BuildBackupExtraIn(userId, peerUdid, executorMsg, credentialInfos, result);
    (void)result.Serialize();
    IAM_LOGI("end");
}

void FuzzOnBackupInner(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t userId = parcel.ReadInt32();
    auto authType = static_cast<AuthType>(parcel.ReadInt32());
    std::vector<uint8_t> extraInData;
    FillFuzzUint8Vector(parcel, extraInData);
    Attributes extraIn(extraInData);
    Attributes extraOut;
    GetIdmService().OnBackupInner(userId, authType, extraIn, extraOut);
    IAM_LOGI("end");
}

void FuzzDeleteSubProfile(Parcel &parcel)
{
    IAM_LOGI("begin");
    if (parcel.ReadBool()) {
        IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    } else {
        IpcCommon::DeleteAllPermission();
    }
    int32_t userId = parcel.ReadInt32();
    int32_t subProfileId = parcel.ReadInt32();
    sptr<IIamCallback> callback = nullptr;
    if (parcel.ReadBool()) {
        callback = sptr<IIamCallback>(new (std::nothrow) DummyIdmCallback());
    }
    GetIdmService().DeleteSubProfile(userId, subProfileId, callback);
    IAM_LOGI("end");
}

void FuzzGetNeedSubscribeAppState(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::string jsonText = parcel.ReadString();
    GetIdmService().GetNeedSubscribeAppState(jsonText, "isEnrollBackground");
    GetIdmService().GetNeedSubscribeAppState(jsonText, "otherKey");
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER_WITH_SETUP(FuzzOpenSession, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCloseSession, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetCredentialInfo, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetSecInfo, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzAddCredential, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzUpdateCredential, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCancel, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzEnforceDelUser, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzDelUser, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(DelCredential, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzDump, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzClearRedundancyCredential, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzClearRedundancyCredentialInner, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzEnforceDelUserInner, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzCancelCurrentEnroll, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzStartEnroll, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzRegistCredChangeEventListener, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetCredentialInfoSync, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetLatestEnrollmentTime, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzClearUnavailableCredential, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetSessionInfoMasked, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetCredentialInfoInner, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzOnExtension, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzOnBackup, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzOnRestore, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzParseCloneInfo, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzWriteCloneDataToFile, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzReadCloneDataFromFile, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzBuildBackupExtraIn, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzDeleteSubProfile, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzGetNeedSubscribeAppState, IpcCommon::ResetAllState);
IAM_FUZZ_REGISTER_WITH_SETUP(FuzzOnBackupInner, IpcCommon::ResetAllState);
} // namespace

// Defined at namespace scope in services/ipc/src/user_idm_service_restore.cpp.
bool GetCloneAttrKey(AuthType authType, Attributes::AttributeKey &cloneKey);

namespace {

// A 64 byte string: ParseCloneInfo only accepts a peerUdid of exactly that
// length (DEVICE_UDID_LEN).
#define VALID_UDID "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// One document per guard of ParseCloneInfo. Each is a complete JSON array (or
// deliberately not one) and the parcel picks which is used.
const char *g_cloneInfoTable[] = {
    // not JSON at all -> json::accept fails
    "not json",
    // JSON but not an array
    "{}",
    // an array whose first member is not an object -> skipped
    "[1,2]",
    // an object without the "type" key -> skipped; without "detail" -> skipped
    "[{\"detail\":1}]",
    "[{\"type\":\"userId\"}]",
    // "type" present but not a string -> skipped
    "[{\"type\":1,\"detail\":1}]",
    // a valid entry set: userId as number, udid, token
    "[{\"type\":\"userId\",\"detail\":5},{\"type\":\"udid\",\"detail\":\"" VALID_UDID "\"},"
    "{\"type\":\"authToken\",\"detail\":\"1,2,255\"}]",
    // userId as a numeric string -> the std::stoi arm
    "[{\"type\":\"userId\",\"detail\":\"5\"},{\"type\":\"udid\",\"detail\":\"" VALID_UDID "\"}]",
    // userId as a non numeric string -> std::stoi throws -> caught -> GENERAL_ERROR
    "[{\"type\":\"userId\",\"detail\":\"abc\"},{\"type\":\"udid\",\"detail\":\"" VALID_UDID "\"}]",
    // udid of the wrong length -> the DEVICE_UDID_LEN guard
    "[{\"type\":\"udid\",\"detail\":\"short\"}]",
    // udid that is not a string -> throws -> caught
    "[{\"type\":\"udid\",\"detail\":7}]",
    // token: an empty string -> accepted (early return, empty vector)
    "[{\"type\":\"authToken\",\"detail\":\"\"}]",
    // token: a value outside 0..255 -> rejected
    "[{\"type\":\"authToken\",\"detail\":\"1,256\"}]",
    "[{\"type\":\"authToken\",\"detail\":\"-1\"}]",
    // token: a non numeric field -> std::stoi throws -> caught -> false
    "[{\"type\":\"authToken\",\"detail\":\"1,x\"}]",
    // token without a trailing comma -> the last field is still parsed
    "[{\"type\":\"authToken\",\"detail\":\"1,2,3\"}]",
    // token that is not a string -> get_ref throws -> caught
    "[{\"type\":\"authToken\",\"detail\":9}]",
    // no userId at all -> the INVALID_USER_ID guard
    "[{\"type\":\"udid\",\"detail\":\"" VALID_UDID "\"}]",
    // unknown type -> ignored, then the udid guard fails
    "[{\"type\":\"something\",\"detail\":1}]",
};

void FuzzParseCloneInfoShapeTable(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    const uint32_t pick = parcel.ReadUint32() % (sizeof(g_cloneInfoTable) / sizeof(g_cloneInfoTable[0]));
    MessageParcel data;
    (void)data.WriteString(g_cloneInfoTable[pick]);
    int32_t userId = INVALID_USER_ID;
    std::vector<uint8_t> peerUdid;
    std::vector<uint8_t> token;
    (void)service.ParseCloneInfo(data, userId, peerUdid, token);
    IAM_LOGI("end");
}

// Same parser with a parcel-grown JSON string appended to a valid document, so
// the array walk is also exercised by fuzz input rather than only by the table.
void FuzzParseCloneInfoFromParcel(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    std::string json = "[{\"type\":\"udid\",\"detail\":\"" + std::string(VALID_UDID) + "\"},";
    std::string tail;
    Common::FillFuzzString(parcel, tail);
    json += tail;
    json += "]";
    MessageParcel data;
    (void)data.WriteString(json);
    int32_t userId = parcel.ReadInt32();
    std::vector<uint8_t> peerUdid;
    std::vector<uint8_t> token;
    (void)service.ParseCloneInfo(data, userId, peerUdid, token);
    IAM_LOGI("end");
}

// One input per arm of ParseByteStringToVector.
const char *g_byteStringTable[] = {
    "",          // empty -> early return true
    "0",         // single value, no comma
    "1,2,255",   // several values
    "0,0,0",     // repeated
    "256",       // out of range
    "-1",        // negative
    "abc",       // not a number -> stoi throws
    "1,,2",      // empty field -> stoi throws
    "1,256",     // the second field is out of range
    "99999999999999999999", // overflows int -> stoi throws
    " 7 ",       // leading and trailing spaces are accepted by stoi
};

void FuzzParseByteStringToVector(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    const uint32_t pick = parcel.ReadUint32() % (sizeof(g_byteStringTable) / sizeof(g_byteStringTable[0]));
    std::vector<uint8_t> bytes;
    (void)service.ParseByteStringToVector(g_byteStringTable[pick], bytes);
    std::string fromParcel;
    Common::FillFuzzString(parcel, fromParcel);
    (void)service.ParseByteStringToVector(fromParcel, bytes);
    IAM_LOGI("end");
}

// BuildBackupExtraIn: an executor message at or under EXECUTOR_MSG_LEN is
// stored, one over it is rejected before anything is set.
void FuzzBuildBackupExtraInExecutorMsgSizes(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    int32_t userId = parcel.ReadInt32();
    std::vector<uint8_t> peerUdid;
    Common::FillFuzzUint8Vector(parcel, peerUdid);
    constexpr size_t executorMsgLen = 1024;
    // 0, a short message, exactly the limit, and one byte over it
    const size_t sizes[] = {0, 16, executorMsgLen, executorMsgLen + 1};
    const uint32_t pick = parcel.ReadUint32() % (sizeof(sizes) / sizeof(sizes[0]));
    std::vector<uint8_t> executorMsg(sizes[pick], 0x5a);
    std::vector<std::shared_ptr<CredentialInfoInterface>> credentialInfos;
    Attributes attr;
    (void)service.BuildBackupExtraIn(userId, peerUdid, executorMsg, credentialInfos, attr);
    (void)attr.Serialize();
    IAM_LOGI("end");
}

// OnExtension: without the permission it returns early; with it, an extension
// that is neither "backup" nor "restore" skips both and reports GENERAL_ERROR.
void FuzzOnExtensionGuard(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    std::string extension;
    Common::FillFuzzString(parcel, extension);
    if (extension == "backup" || extension == "restore") {
        // never enter the file / promise paths from the fuzzer
        extension = "neither";
    }
    MessageParcel data;
    MessageParcel reply;
    IpcCommon::DeleteAllPermission();
    (void)service.OnExtension(extension, data, reply);
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    (void)service.OnExtension(extension, data, reply);
    (void)service.OnExtension("somethingElse", data, reply);
    IAM_LOGI("end");
}

// ---- IDM mainline operation sequence ----------------------------------------
// Drives the whole credential front end in one case: registers ALL_IN_ONE
// enrollment and then walks the credential operations on top of it.

class IdmCredChangeListener : public IEventListenerCallback {
public:
    ~IdmCredChangeListener() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }

    int32_t OnNotifyAuthSuccessEvent(int32_t userId, int32_t authType,
        const IpcAuthSuccessEventInfo &info) override
    {
        (void)userId;
        (void)authType;
        (void)info;
        return SUCCESS;
    }

    int32_t OnNotifyCredChangeEvent(int32_t userId, int32_t authType, int32_t eventType,
        const IpcCredChangeEventInfo &changeInfo) override
    {
        (void)userId;
        (void)authType;
        (void)eventType;
        (void)changeInfo;
        return SUCCESS;
    }
};

class IdmCredGetInfoCallback : public IIdmGetCredInfoCallback {
public:
    ~IdmCredGetInfoCallback() override = default;

    int32_t OnCredentialInfos(int32_t result, const std::vector<IpcCredentialInfo> &credInfoList) override
    {
        (void)result;
        (void)credInfoList;
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

class IdmCredGetSecCallback : public IIdmGetSecureUserInfoCallback {
public:
    ~IdmCredGetSecCallback() override = default;

    int32_t OnSecureUserInfo(int32_t result, const IpcSecUserInfo &secUserInfo) override
    {
        (void)result;
        (void)secUserInfo;
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

// Full IDM permission set granted unconditionally: without MANAGE_USER_IDM /
// USE_USER_IDM the whole session/enroll/delete front end short-circuits on the
// first guard and no EnrollContext/DeleteContext is ever built.
void GrantIdmPermissions(Parcel &parcel)
{
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    IpcCommon::AddPermission(USE_USER_IDM_PERMISSION);
    IpcCommon::AddPermission(ENFORCE_USER_IDM);
    IpcCommon::AddPermission(CLEAR_REDUNDANCY_PERMISSION);
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    if (parcel.ReadBool()) {
        IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    }
}

void RegisterIdmExecutor(const sptr<CoAuthService> &service, int32_t authType, int32_t role,
    uint32_t executorMatcher)
{
    IpcExecutorRegisterInfo info = {};
    info.authType = authType;
    info.executorRole = role;
    info.executorSensorHint = 1;
    info.executorMatcher = executorMatcher;
    info.esl = static_cast<int32_t>(ESL1);
    uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
    sptr<IExecutorCallback> callback =
        sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
    (void)service->ExecutorRegister(info, callback, executorIndex);
    DrainPendingTasks();
}

// Deterministic baseline: ALL_IN_ONE for every credential type plus a
// (COLLECTOR, VERIFIER) pair, so enroll schedules always find an executor.
void RegisterIdmBaselineExecutors(const sptr<CoAuthService> &service)
{
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    const int32_t types[] = {PIN, FACE, FINGERPRINT, PRIVATE_PIN};
    for (int32_t authType : types) {
        RegisterIdmExecutor(service, authType, ALL_IN_ONE, 0);
    }
    RegisterIdmExecutor(service, PIN, COLLECTOR, 0);
    RegisterIdmExecutor(service, PIN, VERIFIER, 0);
    DrainPendingTasks();
}

void RegisterIdmExecutors(Parcel &parcel)
{
    sptr<CoAuthService> service = CoAuthService::GetInstance();
    RegisterIdmBaselineExecutors(service);
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    const int32_t types[] = {PIN, FACE, FINGERPRINT, PRIVATE_PIN};
    uint32_t rounds = parcel.ReadUint32() % 3U;
    for (uint32_t i = 0; i < rounds; ++i) {
        int32_t authType = types[parcel.ReadUint32() % 4U];
        if (parcel.ReadBool()) {
            RegisterIdmExecutor(service, authType, ALL_IN_ONE, parcel.ReadUint32() % 2U);
        } else {
            RegisterIdmExecutor(service, authType, COLLECTOR, parcel.ReadUint32() % 2U);
            RegisterIdmExecutor(service, authType, VERIFIER, parcel.ReadUint32() % 2U);
        }
    }
}

IpcCredentialPara MakeIdmCredentialPara(Parcel &parcel)
{
    IpcCredentialPara para = {};
    const int32_t types[] = {PIN, FACE, FINGERPRINT};
    para.authType = types[parcel.ReadUint32() % 3U];
    para.pinType = PIN_SIX;
    uint32_t tokenLen = parcel.ReadUint32() % (MAX_AUTH_TOKEN_LEN + 1);
    para.token.assign(tokenLen, parcel.ReadUint8());
    para.additionalInfo = parcel.ReadBool() ? "fuzz" : "";
    return para;
}

sptr<IIamCallback> MakeIdmIamCallback()
{
    return sptr<IIamCallback>(new (std::nothrow) DummyIamCallbackInterface());
}

void RunIdmEnrollOp(Parcel &parcel, UserIdmService &service, bool isUpdate)
{
    IpcCredentialPara para = MakeIdmCredentialPara(parcel);
    sptr<IIamCallback> callback = MakeIdmIamCallback();
    if (isUpdate) {
        (void)service.UpdateCredential(MAIN_USER_ID, para, callback);
    } else {
        (void)service.AddCredential(MAIN_USER_ID, para, callback, parcel.ReadBool());
    }
    DrainPendingTasks();
}

void RunIdmDeleteOp(Parcel &parcel, UserIdmService &service, uint32_t which)
{
    sptr<IIamCallback> callback = MakeIdmIamCallback();
    std::vector<uint8_t> token(FUZZ_TOKEN_LEN, static_cast<uint8_t>(parcel.ReadUint8()));
    switch (which % 5U) {
        case 0:
            (void)service.Cancel(MAIN_USER_ID);
            break;
        case 1:
            (void)service.DelCredential(MAIN_USER_ID, parcel.ReadUint64(), token, callback);
            break;
        case IDM_DELETE_OP_DEL_USER:
            (void)service.DelUser(MAIN_USER_ID, token, callback);
            break;
        case IDM_DELETE_OP_ENFORCE_DEL_USER:
            (void)service.EnforceDelUser(MAIN_USER_ID, callback);
            break;
        default:
            (void)service.DeleteSubProfile(MAIN_USER_ID, static_cast<int32_t>(parcel.ReadUint32() % 4U), callback);
            break;
    }
    DrainPendingTasks();
}

void RunIdmQueryOp(Parcel &parcel, UserIdmService &service, uint32_t which)
{
    switch (which % 3U) {
        case 0: {
            int32_t funcResult = GENERAL_ERROR;
            sptr<IIdmGetCredInfoCallback> callback =
                sptr<IIdmGetCredInfoCallback>(new (std::nothrow) IdmCredGetInfoCallback());
            (void)service.GetCredentialInfo(MAIN_USER_ID, parcel.ReadBool() ? PIN : FACE, callback, funcResult);
            break;
        }
        case 1: {
            sptr<IIdmGetSecureUserInfoCallback> callback =
                sptr<IIdmGetSecureUserInfoCallback>(new (std::nothrow) IdmCredGetSecCallback());
            (void)service.GetSecInfo(MAIN_USER_ID, callback);
            break;
        }
        default:
            (void)service.ClearRedundancyCredential(MakeIdmIamCallback());
            break;
    }
    DrainPendingTasks();
}

void RunIdmListenerOp(UserIdmService &service, bool registerListener)
{
    sptr<IEventListenerCallback> listener =
        sptr<IEventListenerCallback>(new (std::nothrow) IdmCredChangeListener());
    if (registerListener) {
        (void)service.RegistCredChangeEventListener(listener);
    } else {
        (void)service.UnRegistCredChangeEventListener(listener);
    }
    DrainPendingTasks();
}

void RunIdmOp(Parcel &parcel, UserIdmService &service)
{
    std::vector<uint8_t> challenge;
    switch (parcel.ReadUint32() % 13U) {
        case 0:
            (void)service.OpenSession(MAIN_USER_ID, challenge);
            DrainPendingTasks();
            break;
        case 1:
            RunIdmEnrollOp(parcel, service, false);
            break;
        case IDM_OP_UPDATE_ENROLL:
            RunIdmEnrollOp(parcel, service, true);
            break;
        case IDM_OP_DELETE:
            RunIdmDeleteOp(parcel, service, parcel.ReadUint32());
            break;
        case IDM_OP_QUERY:
            RunIdmQueryOp(parcel, service, parcel.ReadUint32());
            break;
        case IDM_OP_LISTENER_REG:
            RunIdmListenerOp(service, true);
            break;
        case IDM_OP_LISTENER_UNREG:
            RunIdmListenerOp(service, false);
            break;
        case IDM_OP_CRED_SYNC: {
            std::vector<IpcCredentialInfo> credInfoList;
            (void)service.GetCredentialInfoSync(MAIN_USER_ID, parcel.ReadBool() ? PIN : FACE, credInfoList);
            break;
        }
        case IDM_OP_ENROLL_TIME: {
            uint64_t latestEnrollmentTime = 0;
            (void)service.GetLatestEnrollmentTime(MAIN_USER_ID, parcel.ReadBool() ? PIN : FACE,
                latestEnrollmentTime);
            break;
        }
        default:
            (void)service.CloseSession(MAIN_USER_ID);
            DrainPendingTasks();
            break;
    }
}

// Deterministic seed-friendly pass: one full credential lifecycle, drained
// synchronously through the fake serial thread.
void RunIdmDeterministicPass(Parcel &parcel, UserIdmService &service)
{
    GrantIdmPermissions(parcel);
    std::vector<uint8_t> challenge;
    (void)service.OpenSession(MAIN_USER_ID, challenge);
    DrainPendingTasks();
    RunIdmEnrollOp(parcel, service, false); // AddCredential(PIN/FACE/FINGERPRINT)
    uint64_t credentialId = 0;
    std::vector<IpcCredentialInfo> credInfoList;
    (void)service.GetCredentialInfoSync(MAIN_USER_ID, PIN, credInfoList);
    if (!credInfoList.empty()) {
        credentialId = credInfoList[0].credentialId;
    }
    RunIdmEnrollOp(parcel, service, true); // UpdateCredential: PIN update path
    sptr<IIamCallback> callback = MakeIdmIamCallback();
    std::vector<uint8_t> token(FUZZ_TOKEN_LEN, 0x11);
    (void)service.DelCredential(MAIN_USER_ID, credentialId, token, callback);
    DrainPendingTasks();
    (void)service.DelUser(MAIN_USER_ID, token, callback);
    DrainPendingTasks();
    (void)service.EnforceDelUser(MAIN_USER_ID, callback);
    DrainPendingTasks();
    (void)service.DeleteSubProfile(MAIN_USER_ID, 1, callback);
    DrainPendingTasks();
    RunIdmQueryOp(parcel, service, 0);
    RunIdmQueryOp(parcel, service, 1);
    RunIdmQueryOp(parcel, service, IDM_QUERY_OP_REDUNDANCY);
    (void)service.CloseSession(MAIN_USER_ID);
    DrainPendingTasks();
    (void)service.CallbackEnter(0);
    (void)service.CallbackExit(0, SUCCESS);
}

void FuzzIdmMainlineSequence(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    GrantIdmPermissions(parcel); // ExecutorRegister's ACCESS_AUTH_RESPOOL gate
    RegisterIdmExecutors(parcel);
    RunIdmDeterministicPass(parcel, service);
    GrantIdmPermissions(parcel);
    uint32_t steps = 6 + parcel.ReadUint32() % 7U; // 6..12 bounded ops per dispatch
    for (uint32_t step = 0; step < steps; ++step) {
        RunIdmOp(parcel, service);
    }
    IAM_LOGI("end");
}

// The restore-enroll helpers: GetCloneAttrKey over every auth type and
// the restore parameter builders, including the invalid-type arm.
void FuzzRestoreEnrollHelpers(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    const AuthType CLONE_TYPES[] = {PIN, FACE, FINGERPRINT, PRIVATE_PIN, INVALID_AUTH_TYPE};
    for (int32_t authType : CLONE_TYPES) {
        Attributes::AttributeKey cloneKey = Attributes::ATTR_ROOT;
        (void)GetCloneAttrKey(static_cast<AuthType>(authType), cloneKey);
    }
    GrantIdmPermissions(parcel);
    RegisterIdmBaselineExecutors(CoAuthService::GetInstance());
    auto promise = std::make_shared<std::promise<int32_t>>();
    std::vector<uint8_t> restoreData(parcel.ReadUint32() % 32U, static_cast<uint8_t>(parcel.ReadUint8()));
    (void)service.StartRestoreEnroll(MAIN_USER_ID, parcel.ReadBool() ? PIN : FACE, restoreData, promise);
    DrainPendingTasks();
    IAM_LOGI("end");
}

// ---- service lifecycle, dump and guard ladders -------------------------------

// OnStart / OnStop (posted init-manager tasks), PublishSelf and the Dump
// option ladder on a throw-away fd so nothing writes to the fuzz stdout.
void FuzzIdmServiceLifecycle(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    service.OnStart();
    DrainPendingTasks();
    service.PublishSelf();
    service.OnStop();
    DrainPendingTasks();
    (void)service.Dump(-1, {}); // invalid fd guard
    int fd = open("/dev/null", O_WRONLY);
    IF_FALSE_LOGE_AND_RETURN(fd >= 0);
    const std::u16string args[] = {u"-h", u"-l", u"-x", u""};
    for (const std::u16string &arg : args) {
        (void)service.Dump(fd, {arg});
        (void)service.Dump(fd, {arg, arg}); // extra tokens: arg0 still decides
    }
    (void)service.Dump(fd, {}); // no args: usage arm
    close(fd);
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Every IDM entry behind a closed permission gate: each call must stop at its
// first permission guard without touching the engine or the context pool.
void FuzzIdmGuardsNoPermission(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    static_cast<void>(parcel);
    IpcCommon::DeleteAllPermission();
    sptr<IIamCallback> callback = MakeIdmIamCallback();
    std::vector<uint8_t> token(FUZZ_TOKEN_LEN, 0x11);
    std::vector<uint8_t> challenge;
    IpcCredentialPara para = {};
    para.authType = PIN;
    para.pinType = PIN_SIX;
    para.token = token;
    (void)service.OpenSession(MAIN_USER_ID, challenge);
    (void)service.CloseSession(MAIN_USER_ID);
    (void)service.AddCredential(MAIN_USER_ID, para, callback, false);
    (void)service.UpdateCredential(MAIN_USER_ID, para, callback);
    (void)service.DelCredential(MAIN_USER_ID, 1, token, callback);
    (void)service.DelUser(MAIN_USER_ID, token, callback);
    (void)service.EnforceDelUser(MAIN_USER_ID, callback);
    (void)service.DeleteSubProfile(MAIN_USER_ID, 1, callback);
    (void)service.ClearRedundancyCredential(callback);
    (void)service.Cancel(MAIN_USER_ID);
    DrainPendingTasks();
    IAM_LOGI("end");
}

// With permissions granted: invalid authType, null callback, re-opening an
// already open session and the close-mismatch arm, plus DelUser /
// EnforceDelUser / DeleteSubProfile / ClearRedundancyCredential null guards.
void FuzzIdmGuardsBadParams(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    GrantIdmPermissions(parcel);
    sptr<IIamCallback> callback = MakeIdmIamCallback();
    std::vector<uint8_t> token(FUZZ_TOKEN_LEN, 0x11);
    std::vector<uint8_t> challenge;
    IpcCredentialPara badType = {};
    badType.authType = INVALID_AUTH_TYPE;
    badType.pinType = PIN_SIX;
    badType.token = token;
    (void)service.OpenSession(MAIN_USER_ID, challenge);
    (void)service.OpenSession(MAIN_USER_ID, challenge); // re-open cancels nothing, replaces session
    (void)service.AddCredential(MAIN_USER_ID, badType, callback, false);
    (void)service.AddCredential(MAIN_USER_ID, badType, nullptr, false);
    (void)service.UpdateCredential(MAIN_USER_ID, badType, nullptr);
    (void)service.DelUser(MAIN_USER_ID, token, nullptr);
    (void)service.EnforceDelUser(MAIN_USER_ID, nullptr);
    (void)service.DeleteSubProfile(MAIN_USER_ID, 1, nullptr);
    (void)service.ClearRedundancyCredential(nullptr);
    (void)service.CloseSession(MAIN_USER_ID);
    (void)service.CloseSession(MAIN_USER_ID); // session mismatch arm
    DrainPendingTasks();
    IAM_LOGI("end");
}

// DelCredential end to end: the ABANDON path schedules a delete context; the
// cancel path then stops the scheduled context.
void FuzzIdmDeleteContextCancel(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    static UserAuthService &authService = *UserAuthService::GetInstance();
    GrantIdmPermissions(parcel);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION); // CancelAuthOrIdentify gate
    IpcCommon::AddPermission(ACCESS_BIOMETRIC_PERMISSION);
    RegisterIdmBaselineExecutors(CoAuthService::GetInstance());
    std::vector<uint8_t> token(FUZZ_TOKEN_LEN, 0x11);
    sptr<IIamCallback> callback = MakeIdmIamCallback();
    (void)service.DelCredential(MAIN_USER_ID, parcel.ReadUint64() % 1000U + 1U, token, callback);
    DrainPendingTasks();
    (void)service.DelCredential(MAIN_USER_ID, parcel.ReadUint64() % 1000U + 1U, token, callback);
    DrainPendingTasks();
    (void)service.Cancel(MAIN_USER_ID); // enroll contexts only; delete stays for the auth cancel
    DrainPendingTasks();
    for (const auto &weakContext : ContextPool::Instance().Select(ContextType::CONTEXT_DELETE)) {
        auto context = weakContext.lock();
        if (context == nullptr) {
            continue;
        }
        (void)authService.CancelAuthOrIdentify(context->GetContextId(), ORIGINAL_CANCEL);
        DrainPendingTasks();
    }
    DrainSingletonThread();
    IAM_LOGI("end");
}

// ---- branch-ladder additions -------------------------------------------------
// GetNeedSubscribeAppState is pure JSON-plus-permission logic and Convert
// GetCredentialResult's both arms; the docs table drives each JSON arm.

const char *g_subscribeStateDocs[] = {
    "",                          // empty: need subscribe
    "not json",                  // not JSON: need subscribe
    "null",                      // null root: need subscribe
    "{}",                        // key missing: need subscribe
    "{\"isEnrollBackground\":1}", // not a boolean: need subscribe
    "{\"isEnrollBackground\":\"x\"}", // string value: need subscribe
    "{\"isEnrollBackground\":false}", // false: need subscribe
    "{\"isEnrollBackground\":true}",  // true: no subscribe
};

void RunGetNeedSubscribeAppState(Parcel &parcel, UserIdmService &service)
{
    IpcCommon::DeleteAllPermission();
    for (const char *doc : g_subscribeStateDocs) {
        (void)service.GetNeedSubscribeAppState(doc, "isEnrollBackground");
    }
    std::string fromParcel;
    Common::FillFuzzString(parcel, fromParcel);
    (void)service.GetNeedSubscribeAppState(fromParcel, "isEnrollBackground");
    IpcCommon::AddPermission(USER_AUTH_FROM_BACKGROUND);
    (void)service.GetNeedSubscribeAppState(g_subscribeStateDocs[SUBSCRIBE_STATE_TRUE_INDEX],
        "isEnrollBackground"); // permission short-cut
    IAM_LOGI("end");
}

class IdmFailingGetInfoCallback : public IIdmGetCredInfoCallback {
public:
    ~IdmFailingGetInfoCallback() override = default;

    int32_t OnCredentialInfos(int32_t result, const std::vector<IpcCredentialInfo> &credInfoList) override
    {
        static_cast<void>(result);
        static_cast<void>(credInfoList);
        return GENERAL_ERROR; // the OnCredentialInfos fail arm
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

class IdmFailingGetSecCallback : public IIdmGetSecureUserInfoCallback {
public:
    ~IdmFailingGetSecCallback() override = default;

    int32_t OnSecureUserInfo(int32_t result, const IpcSecUserInfo &secUserInfo) override
    {
        static_cast<void>(result);
        static_cast<void>(secUserInfo);
        return GENERAL_ERROR; // the OnSecureUserInfo fail arm
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

void RunIdmQueryAndTraceLadder(Parcel &parcel, UserIdmService &service)
{
    const int32_t codes[] = {SUCCESS, NOT_ENROLLED, INVALID_PARAMETERS, CHECK_PERMISSION_FAILED, GENERAL_ERROR};
    for (const int32_t code : codes) {
        (void)service.ConvertGetCredentialResult(code, parcel.ReadBool()); // both isNotEnroll arms
    }
    std::vector<std::shared_ptr<CredentialInfoInterface>> emptyCreds;
    emptyCreds.push_back(nullptr);
    std::shared_ptr<ContextCallback> traceCallback = ContextCallback::NewDummyInstance(TRACE_ADD_CREDENTIAL);
    IF_FALSE_LOGE_AND_RETURN(traceCallback != nullptr);
    service.SetAuthTypeTrace(emptyCreds, traceCallback); // null element arm
    sptr<IIdmGetCredInfoCallback> infoCallback =
        sptr<IIdmGetCredInfoCallback>(new (std::nothrow) IdmFailingGetInfoCallback());
    IF_FALSE_LOGE_AND_RETURN(infoCallback != nullptr);
    (void)service.GetCredentialInfoImpl(MAIN_USER_ID, PIN, infoCallback); // callback reports failure
    sptr<IIdmGetSecureUserInfoCallback> secCallback =
        sptr<IIdmGetSecureUserInfoCallback>(new (std::nothrow) IdmFailingGetSecCallback());
    IF_FALSE_LOGE_AND_RETURN(secCallback != nullptr);
    (void)service.GetSecInfo(MAIN_USER_ID, secCallback); // callback reports failure
    std::vector<std::shared_ptr<CredentialInfoInterface>> cleared;
    (void)service.ClearUnavailableCredential(MAIN_USER_ID); // engine answers empty: no abandoned cred
    IAM_LOGI("end");
}

// Cancel / CancelCurrentEnrollIfExist / CloseSession against a live enroll
// context, then once more after the drain when the pool is empty again.
void RunIdmCancelAndSessionLadder(Parcel &parcel, UserIdmService &service)
{
    GrantIdmPermissions(parcel);
    IpcCredentialPara para = {};
    para.authType = PIN;
    para.pinType = PIN_SIX;
    para.token.assign(FUZZ_TOKEN_LEN, 0x21);
    (void)service.AddCredential(MAIN_USER_ID, para, MakeIdmIamCallback(), false); // enroll context alive
    (void)service.Cancel(MAIN_USER_ID); // token matches: context cancelled, SUCCESS
    (void)service.AddCredential(MAIN_USER_ID, para, MakeIdmIamCallback(), false); // cancels the old context
    DrainPendingTasks();
    (void)service.Cancel(MAIN_USER_ID); // pool empty again: GENERAL_ERROR
    std::vector<uint8_t> challenge;
    (void)service.OpenSession(MAIN_USER_ID, challenge);
    uint32_t realTokenId = IpcCommon::GetAccessTokenId(service);
    IpcCommon::SetAccessTokenId(realTokenId + 1U, true);
    (void)service.CloseSession(MAIN_USER_ID); // token mismatch arm
    IpcCommon::SetAccessTokenId(realTokenId, true);
    (void)service.CloseSession(MAIN_USER_ID); // engine CloseSession arm
    IpcCommon::SetAccessTokenId(0U, false);
    DrainPendingTasks();
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

void RunIdmDumpAndListenerLadder(Parcel &parcel, UserIdmService &service)
{
    int fd = open("/dev/null", O_WRONLY);
    IF_FALSE_LOGE_AND_RETURN(fd >= 0);
    IpcCommon::SetSkipActiveUserIdCallerFlag(true);
    (void)service.Dump(fd, {u"-l"}); // active user id lookup fails
    IpcCommon::SetSkipActiveUserIdCallerFlag(false);
    close(fd);

    GrantIdmPermissions(parcel);
    sptr<IEventListenerCallback> listener = sptr<IEventListenerCallback>(new (std::nothrow) IdmCredChangeListener());
    IF_FALSE_LOGE_AND_RETURN(listener != nullptr);
    (void)service.RegistCredChangeEventListener(listener); // first registration succeeds
    (void)service.RegistCredChangeEventListener(listener); // duplicate: manager fails
    (void)service.UnRegistCredChangeEventListener(listener); // registered: succeeds
    (void)service.UnRegistCredChangeEventListener(listener); // not registered: manager fails
    IpcCommon::DeleteAllPermission();
    (void)service.RegistCredChangeEventListener(listener); // permission arm
    (void)service.UnRegistCredChangeEventListener(listener); // permission arm
    uint64_t latestEnrollmentTime = 0;
    (void)service.GetLatestEnrollmentTime(MAIN_USER_ID, PIN, latestEnrollmentTime); // permission arm
    GrantIdmPermissions(parcel);
    (void)service.GetLatestEnrollmentTime(MAIN_USER_ID, FACE, latestEnrollmentTime); // engine answer
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

void FuzzIdmSubscribeStateLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    RunGetNeedSubscribeAppState(parcel, service);
    IAM_LOGI("end");
}

void FuzzIdmQueryTraceLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    RunIdmQueryAndTraceLadder(parcel, service);
    IAM_LOGI("end");
}

void FuzzIdmCancelSessionLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    RunIdmCancelAndSessionLadder(parcel, service);
    IAM_LOGI("end");
}

void FuzzIdmDumpListenerLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    RunIdmDumpAndListenerLadder(parcel, service);
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzParseCloneInfoShapeTable);
IAM_FUZZ_REGISTER(FuzzParseCloneInfoFromParcel);
IAM_FUZZ_REGISTER(FuzzParseByteStringToVector);
IAM_FUZZ_REGISTER(FuzzBuildBackupExtraInExecutorMsgSizes);
IAM_FUZZ_REGISTER(FuzzOnExtensionGuard);
IAM_FUZZ_REGISTER(FuzzIdmMainlineSequence);
IAM_FUZZ_REGISTER(FuzzRestoreEnrollHelpers);
IAM_FUZZ_REGISTER(FuzzIdmServiceLifecycle);
IAM_FUZZ_REGISTER(FuzzIdmGuardsNoPermission);
IAM_FUZZ_REGISTER(FuzzIdmGuardsBadParams);
IAM_FUZZ_REGISTER(FuzzIdmDeleteContextCancel);
IAM_FUZZ_REGISTER(FuzzIdmSubscribeStateLadder);
IAM_FUZZ_REGISTER(FuzzIdmQueryTraceLadder);
IAM_FUZZ_REGISTER(FuzzIdmCancelSessionLadder);
IAM_FUZZ_REGISTER(FuzzIdmDumpListenerLadder);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
