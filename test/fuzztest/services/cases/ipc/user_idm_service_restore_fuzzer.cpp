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

// Branch-driven cases for services/ipc/src/user_idm_service_restore.cpp

#define LOG_FILE_ID LOG_FILE_USER_IDM_SERVICE

#include "user_idm_service.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "attributes.h"
#include "co_auth_service.h"
#include "context_pool.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "mock_executor_callback_fuzz.h"
#include "mock_ipc_common.h"
#include "parcel.h"
#include "service_fuzz_state.h"
#include "user_auth_common_defines.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// ParseCloneInfo only accepts a peerUdid of exactly this length.
#define RESTORE_UDID "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// Scratch files live in the shared fuzz scratch directory and are removed
// again at the end of every case that creates them, so the parser always sees
// the shape the dispatch picked.

const char *VALID_CLONE_JSON =
    "[{\"type\":\"userId\",\"detail\":100},{\"type\":\"udid\",\"detail\":\"" RESTORE_UDID "\"},"
    "{\"type\":\"authToken\",\"detail\":\"1,2,3\"}]";
const char *BAD_CLONE_JSON = "not json";

int32_t MakeScratchFile(const std::string &name, const std::vector<uint8_t> &content)
{
    EnsureFuzzScratchDir();
    std::string path = GetFuzzScratchFilePath(name);
    int32_t fd = open(path.c_str(), O_RDWR | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
    IF_FALSE_LOGE_AND_RETURN_VAL(fd >= 0, -1);
    if (!content.empty()) {
        ssize_t written = write(fd, content.data(), content.size());
        if (written < 0 || static_cast<size_t>(written) != content.size()) {
            close(fd);
            return -1;
        }
    }
    int32_t seeked = lseek(fd, 0, SEEK_SET);
    static_cast<void>(seeked);
    return fd;
}

void RegisterRestoreExecutor()
{
    sptr<CoAuthService> coAuth = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(coAuth != nullptr);
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL); // ExecutorRegister's gate
    IpcExecutorRegisterInfo info = {};
    info.authType = PRIVATE_PIN;
    info.executorRole = ALL_IN_ONE;
    info.executorSensorHint = 1;
    info.executorMatcher = 0;
    info.esl = static_cast<int32_t>(ESL1);
    uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
    sptr<IExecutorCallback> callback = sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
    (void)coAuth->ExecutorRegister(info, callback, executorIndex);
    DrainPendingTasks();
}

// OnBackup: parse failure, then a valid document. With the engine disarmed
// VerifyAuthToken answers SUCCESS with empty outputs, so the backup walks
// into OnBackupInner's not-enrolled arm and an empty attribute write.
void FuzzOnBackupChain(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    MessageParcel data;
    MessageParcel reply;
    static_cast<void>(data.WriteString(parcel.ReadBool() ? BAD_CLONE_JSON : VALID_CLONE_JSON));
    (void)service.OnBackup(data, reply); // parse fail or the full chain over an empty database
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    static_cast<void>(data.WriteString(VALID_CLONE_JSON));
    MessageParcel reply2;
    (void)service.OnExtension("backup", data, reply2); // same chain through the extension dispatch
    (void)service.OnExtension("restore", data, reply2); // restore dispatch (empty input)
    IAM_LOGI("end");
}

// OnRestoreInner through OnRestore: the parcel carries a readable fd of a
// clone-info file, or deliberately none, to walk both arms.
void FuzzOnRestoreChain(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    IpcCommon::DeleteAllPermission();
    IpcCommon::AddPermission(MANAGE_USER_IDM_PERMISSION);
    RegisterRestoreExecutor();

    MessageParcel noFd;
    MessageParcel noFdReply;
    (void)noFd.WriteString(VALID_CLONE_JSON);
    (void)service.OnRestore(noFd, noFdReply); // no fd: ReadCloneDataFromFile fails

    Attributes emptyClone = {};
    int32_t emptyFd = MakeScratchFile("empty.bin", emptyClone.Serialize());
    IF_FALSE_LOGE_AND_RETURN(emptyFd >= 0);
    MessageParcel emptyData;
    MessageParcel emptyReply;
    (void)emptyData.WriteFileDescriptor(emptyFd);
    (void)emptyData.WriteString(VALID_CLONE_JSON);
    (void)service.OnRestore(emptyData, emptyReply); // no clone attr: skip arm
    close(emptyFd);

    Attributes clone = {};
    std::vector<uint8_t> inner = {0x1, 0x2, 0x3};
    (void)clone.SetUint8ArrayValue(Attributes::ATTR_CLONE_PRIVATE_PIN_INFO, inner);
    int32_t cloneFd = MakeScratchFile("clone.bin", clone.Serialize());
    IF_FALSE_LOGE_AND_RETURN(cloneFd >= 0);
    MessageParcel cloneData;
    MessageParcel cloneReply;
    (void)cloneData.WriteFileDescriptor(cloneFd);
    (void)cloneData.WriteString(parcel.ReadBool() ? BAD_CLONE_JSON : VALID_CLONE_JSON);
    (void)service.OnRestore(cloneData, cloneReply); // restore enroll chain or parse fail
    close(cloneFd);
    RemoveFuzzScratchDir();
    DrainPendingTasks();
    IAM_LOGI("end");
}

// ReadCloneDataFromFile's error arms: a directory fd (read fails with EISDIR
// after fstat succeeds) and a file larger than UINT16_MAX.
void FuzzReadCloneDataArms(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    EnsureFuzzScratchDir();
    int32_t dirFd = open(GetFuzzScratchDirPath().c_str(), O_RDONLY | O_DIRECTORY);
    IF_FALSE_LOGE_AND_RETURN(dirFd >= 0);
    MessageParcel dirData;
    (void)dirData.WriteFileDescriptor(dirFd);
    std::vector<uint8_t> cloneData;
    (void)service.ReadCloneDataFromFile(dirData, cloneData); // fstat ok, read fails
    close(dirFd);

    std::vector<uint8_t> big(static_cast<size_t>(UINT16_MAX) + 1U, 0x2a);
    int32_t bigFd = MakeScratchFile("big.bin", big);
    IF_FALSE_LOGE_AND_RETURN(bigFd >= 0);
    MessageParcel bigData;
    (void)bigData.WriteFileDescriptor(bigFd);
    (void)service.ReadCloneDataFromFile(bigData, cloneData); // clone data size over UINT16_MAX
    close(bigFd);
    RemoveFuzzScratchDir();
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

// OnBackupInner's unsupported-type arm (GetCloneAttrKey returns ATTR_ROOT)
// and WriteCloneDataToFile's empty / open arms.
void FuzzOnBackupInnerArms(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserIdmService &service = *UserIdmService::GetInstance();
    Attributes attrIn = {};
    Attributes attrOut = {};
    (void)service.OnBackupInner(MAIN_USER_ID, FACE, attrIn, attrOut); // unsupported clone type
    (void)service.OnBackupInner(MAIN_USER_ID, PRIVATE_PIN, attrIn, attrOut); // not enrolled over empty db

    MessageParcel writeReply;
    (void)service.WriteCloneDataToFile({}, writeReply); // empty backup data
    Attributes nonEmpty = {};
    (void)nonEmpty.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, {0x1, 0x2});
    (void)service.WriteCloneDataToFile(nonEmpty.Serialize(), writeReply); // O_TMPFILE open arm
    static_cast<void>(parcel);
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzOnBackupChain);
IAM_FUZZ_REGISTER(FuzzOnRestoreChain);
IAM_FUZZ_REGISTER(FuzzReadCloneDataArms);
IAM_FUZZ_REGISTER(FuzzOnBackupInnerArms);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
