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

#include "user_idm_service.h"

#include <fcntl.h>
#include <cstdint>
#include <future>
#include <sys/stat.h>
#include <unistd.h>

#include "unique_fd.h"

#include "accesstoken_kit.h"
#include "device_manager_util.h"
#include "user_auth_engine.h"
#include "iam_common_defines.h"
#include "iam_check.h"
#include "iam_defines.h"
#include "iam_scope_guard.h"
#include "iam_logger.h"
#include "iam_check.h"
#include "ipc_common.h"
#include "nlohmann/json.hpp"
#include "resource_node_utils.h"
#include "user_idm_database.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_USER_IDM_SERVICE

namespace OHOS {
namespace UserIam {
namespace UserAuth {
const std::string CLONE_DATA_TEMP_PATH = "/data/service/el1/public/useriam/";
const std::string JSON_KEY_TYPE = "type";
const std::string JSON_KEY_DETAIL = "detail";
const std::string JSON_VALUE_USER_ID = "userId";
const std::string JSON_VALUE_TOKEN = "authToken";
const std::string JSON_VALUE_UDID = "udid";
const std::string EXTENSION_BACKUP = "backup";
const std::string EXTENSION_RESTORE = "restore";
#ifdef ENABLE_TEST
constexpr int32_t RESTORE_ENROLL_TIMEOUT_MS = 10;
#else
constexpr int32_t RESTORE_ENROLL_TIMEOUT_MS = 60000;
#endif
constexpr uint32_t EXECUTOR_MSG_LEN = 1024;

const std::vector<AuthType> SUPPORTED_CLONE_AUTH_TYPES = {AuthType::PRIVATE_PIN};
bool GetCloneAttrKey(AuthType authType, Attributes::AttributeKey &cloneKey)
{
    switch (authType) {
        case AuthType::PRIVATE_PIN:
            cloneKey = Attributes::ATTR_CLONE_PRIVATE_PIN_INFO;
            return true;
        default:
            IAM_LOGE("unsupported authType for clone, authType:%{public}d", authType);
            return false;
    }
}

class RestoreEnrollCallback : public IIamCallback, public NoCopyable {
public:
    explicit RestoreEnrollCallback(std::shared_ptr<std::promise<int32_t>> promise) : promise_(promise) {}
    ~RestoreEnrollCallback() override = default;
    int32_t OnResult(int32_t resultCode, const std::vector<uint8_t> &extraInfo) override
    {
        IAM_LOGI("restore enroll OnResult, resultCode:%{public}d", resultCode);
        if (promise_ != nullptr) {
            promise_->set_value(resultCode);
        }
        return SUCCESS;
    }
    int32_t OnAcquireInfo(int32_t module, int32_t acquireInfo, const std::vector<uint8_t> &extraInfo) override
    {
        return SUCCESS;
    }
    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }
private:
    std::shared_ptr<std::promise<int32_t>> promise_;
};

int32_t UserIdmService::OnExtension(const std::string& extension, MessageParcel& data, MessageParcel& reply)
{
    if (!IpcCommon::CheckPermission(*this, MANAGE_USER_IDM_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        reply.WriteInt32(CHECK_PERMISSION_FAILED);
        return CHECK_PERMISSION_FAILED;
    }

    IAM_LOGI("Idm OnExtension :%{public}s started.", extension.c_str());
    int ret = GENERAL_ERROR;
    if (extension == EXTENSION_BACKUP) {
        ret = OnBackup(data, reply);
    } else if (extension == EXTENSION_RESTORE) {
        ret = OnRestore(data, reply);
    }

    reply.WriteInt32(ret);
    IAM_LOGI("Idm OnExtension :%{public}d end.", ret);
    return ret;
}

int32_t UserIdmService::OnBackup(MessageParcel &data, MessageParcel &reply)
{
    int32_t userId = INVALID_USER_ID;
    std::vector<uint8_t> peerUdid = {};
    std::vector<uint8_t> token = {};
    int32_t ret = ParseCloneInfo(data, userId, peerUdid, token);
    if (ret != SUCCESS) {
        IAM_LOGE("ParseCloneInfo fail, ret:%{public}d", ret);
        return ret;
    }

    EngUserAuthTokenPlain tokenPlain = {};
    EngUserAuthTokenExtraInfo extraInfo = {};
    const uint32_t ONE_HOUR = 1 * 60 * 60 * 1000;
    int32_t result = GetUserAuthEngine().VerifyAuthToken(userId, token, ONE_HOUR, tokenPlain, extraInfo);
    if (result != SUCCESS) {
        IAM_LOGE("VerifyAuthToken failed, result:%{public}d", result);
        return result;
    }

    Attributes attrOut = {};
    for (auto authType : SUPPORTED_CLONE_AUTH_TYPES) {
        std::vector<std::shared_ptr<CredentialInfoInterface>> creds = {};
        int32_t ret = UserIdmDatabase::Instance().GetCredentialInfo(userId, authType, creds);
        if (ret != SUCCESS || creds.empty()) {
            IAM_LOGI("not enrolled, OnBackup no need to execute, ret:%{public}d", ret);
            continue;
        }

        Attributes attrIn = {};
        ret = BuildBackupExtraIn(userId, peerUdid, extraInfo.executorMsg, creds, attrIn);
        if (ret != SUCCESS) {
            IAM_LOGE("BuildBackupExtraIn fail, ret:%{public}d", ret);
            return ret;
        }
        ret = OnBackupInner(userId, authType, attrIn, attrOut);
        if (ret != SUCCESS) {
            IAM_LOGE("OnBackupInner fail, ret:%{public}d", ret);
            return ret;
        }
    }

    ret = WriteCloneDataToFile(attrOut.Serialize(), reply);
    if (ret != SUCCESS) {
        IAM_LOGE("WriteCloneDataToFile fail, ret:%{public}d", ret);
    }
    return ret;
}

int32_t UserIdmService::OnBackupInner(int32_t userId, AuthType authType,
    const Attributes &attrIn, Attributes &attrOut)
{
    std::vector<std::shared_ptr<CredentialInfoInterface>> creds = {};
    int32_t ret = UserIdmDatabase::Instance().GetCredentialInfo(userId, authType, creds);
    if (ret != SUCCESS || creds.empty()) {
        IAM_LOGI("not enrolled, no need to backup, ret:%{public}d", ret);
        return SUCCESS;
    }

    std::vector<uint8_t> executorOut = {};
    ret = ResourceNodeUtils::SendCommandToExecutor(authType, ExecutorRole::ALL_IN_ONE,
        static_cast<uint32_t>(PROPERTY_MODE_BACK_UP), attrIn.Serialize(), executorOut);
    if (ret != SUCCESS) {
        IAM_LOGE("SendCommandToExecutor fail, ret:%{public}d", ret);
        return ret;
    }

    Attributes::AttributeKey cloneKey = {};
    if (!GetCloneAttrKey(authType, cloneKey)) {
        IAM_LOGE("GetCloneAttrKey fail, authType:%{public}d", authType);
        return GENERAL_ERROR;
    }
    if (!attrOut.SetUint8ArrayValue(cloneKey, executorOut)) {
        IAM_LOGE("set clone attr fail");
        return GENERAL_ERROR;
    }
    return SUCCESS;
}

int32_t UserIdmService::BuildBackupExtraIn(int32_t userId, const std::vector<uint8_t> &peerUdid,
    const std::vector<uint8_t> &executorMsg,
    const std::vector<std::shared_ptr<CredentialInfoInterface>> &credInfos, Attributes &backupAttr)
{
    if (credInfos.empty()) {
        IAM_LOGE("credInfos is empty");
        return GENERAL_ERROR;
    }
    if (executorMsg.size() > EXECUTOR_MSG_LEN) {
        IAM_LOGE("executorMsg too long, size:%{public}zu", executorMsg.size());
        return GENERAL_ERROR;
    }
    if (!backupAttr.SetInt32Value(Attributes::ATTR_USER_ID, userId)) {
        IAM_LOGE("set ATTR_USER_ID fail");
        return GENERAL_ERROR;
    }
    if (!backupAttr.SetUint8ArrayValue(Attributes::HAL_ATTR_PEER_UDID, peerUdid)) {
        IAM_LOGE("set HAL_ATTR_PEER_UDID fail");
        return GENERAL_ERROR;
    }
    if (!backupAttr.SetUint8ArrayValue(Attributes::HAL_ATTR_FWK_MSG, executorMsg)) {
        IAM_LOGE("set HAL_ATTR_FWK_MSG fail");
        return GENERAL_ERROR;
    }
    std::vector<uint64_t> templateIds = {};
    for (const auto &cred : credInfos) {
        if (cred == nullptr) {
            IAM_LOGE("cred is nullptr");
            return GENERAL_ERROR;
        }
        templateIds.push_back(cred->GetTemplateId());
    }
    if (!backupAttr.SetUint64ArrayValue(Attributes::HAL_ATTR_CLONE_TEMPLATE_IDS, templateIds)) {
        IAM_LOGE("set HAL_ATTR_CLONE_TEMPLATE_IDS fail");
        return GENERAL_ERROR;
    }
    return SUCCESS;
}

bool UserIdmService::ParseByteStringToVector(const std::string &byteStr, std::vector<uint8_t> &bytes)
{
    bytes.clear();
    if (byteStr.empty()) {
        IAM_LOGW("byte string is empty");
        return true;
    }
    size_t pos = 0;
    while (pos < byteStr.size()) {
        size_t comma = byteStr.find(',', pos);
        if (comma == std::string::npos) {
            comma = byteStr.size();
        }
        int32_t value = 0;
        try {
            value = std::stoi(byteStr.substr(pos, comma - pos));
        } catch (const std::exception &e) {
            IAM_LOGE("convert byte failed: %{public}s", e.what());
            return false;
        }
        IF_FALSE_LOGE_AND_RETURN_VAL(value >= 0 && value <= UINT8_MAX, false);
        bytes.push_back(static_cast<uint8_t>(value));
        pos = comma + 1;
    }
    return true;
}

int32_t UserIdmService::ParseCloneInfo(MessageParcel &data, int32_t &userId,
    std::vector<uint8_t> &peerUdid, std::vector<uint8_t> &token)
{
    std::string jsonStr = data.ReadString();
    IF_FALSE_LOGE_AND_RETURN_VAL(nlohmann::json::accept(jsonStr), GENERAL_ERROR);
    nlohmann::json jsonObj = nlohmann::json::parse(jsonStr, nullptr, false);
    IF_FALSE_LOGE_AND_RETURN_VAL(!jsonObj.is_discarded(), GENERAL_ERROR);
    IF_FALSE_LOGE_AND_RETURN_VAL(jsonObj.is_array(), GENERAL_ERROR);

    for (const auto &item : jsonObj) {
        if (!item.is_object()) {
            continue;
        }
        if (item.find(JSON_KEY_TYPE) == item.end() || item.find(JSON_KEY_DETAIL) == item.end()) {
            continue;
        }
        if (!item[JSON_KEY_TYPE].is_string()) {
            continue;
        }
        const nlohmann::json &detail = item[JSON_KEY_DETAIL];
        try {
            std::string type = item[JSON_KEY_TYPE].get<std::string>();
            if (type == JSON_VALUE_USER_ID) {
                userId = std::stoi(detail.get<std::string>());
            } else if (type == JSON_VALUE_UDID) {
                const std::string udid = detail.get<std::string>();
                peerUdid.assign(udid.begin(), udid.end());
            } else if (type == JSON_VALUE_TOKEN) {
                IF_FALSE_LOGE_AND_RETURN_VAL(
                    ParseByteStringToVector(detail.get_ref<const std::string &>(), token), GENERAL_ERROR);
            }
        } catch (const std::exception &e) {
            IAM_LOGE("parse clone info failed, type item skipped: %{public}s", e.what());
            return GENERAL_ERROR;
        }
    }
    const uint32_t DEVICE_UDID_LEN = 64;
    IF_FALSE_LOGE_AND_RETURN_VAL(peerUdid.size() == DEVICE_UDID_LEN, GENERAL_ERROR);
    IF_FALSE_LOGE_AND_RETURN_VAL(userId != INVALID_USER_ID, GENERAL_ERROR);
    return SUCCESS;
}

int32_t UserIdmService::WriteCloneDataToFile(const std::vector<uint8_t> &backUpData, MessageParcel &reply)
{
    if (backUpData.empty()) {
        IAM_LOGI("backUpData is empty");
        return SUCCESS;
    }

    UniqueFd fd(open(CLONE_DATA_TEMP_PATH.c_str(), O_TMPFILE | O_RDWR, S_IRUSR | S_IWUSR));
    if (fd.Get() < 0) {
        IAM_LOGE("open backup file failed, errno: %{public}d", errno);
        return GENERAL_ERROR;
    }

    ssize_t written = 0;
    size_t remaining = backUpData.size();
    const uint8_t *data = backUpData.data();
    while (remaining > 0) {
        written = write(fd.Get(), data, remaining);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            IAM_LOGE("write failed, errno: %{public}d", errno);
            return GENERAL_ERROR;
        }
        data += written;
        remaining -= static_cast<size_t>(written);
    }

    if (lseek(fd.Get(), 0, SEEK_SET) != 0) {
        IAM_LOGE("lseek failed.");
        return GENERAL_ERROR;
    }

    if (!reply.WriteFileDescriptor(fd.Get())) {
        IAM_LOGE("OnBackup: reply write fail");
        return GENERAL_ERROR;
    }
    IAM_LOGI("WriteCloneDataToFile size:%{public}zu", backUpData.size());
    return SUCCESS;
}

int32_t UserIdmService::OnRestore(MessageParcel &data, MessageParcel &reply)
{
    std::vector<uint8_t> cloneData = {};
    int32_t ret = ReadCloneDataFromFile(data, cloneData);
    if (ret != SUCCESS) {
        IAM_LOGE("ReadCloneDataFromFile fail, ret:%{public}d", ret);
        return ret;
    }

    int32_t userId = INVALID_USER_ID;
    std::vector<uint8_t> peerUdid = {};
    std::vector<uint8_t> token = {};
    ret = ParseCloneInfo(data, userId, peerUdid, token);
    if (ret != SUCCESS) {
        IAM_LOGE("ParseCloneInfo fail, ret:%{public}d", ret);
        return ret;
    }

    Attributes cloneAttr(cloneData);
    for (auto authType : SUPPORTED_CLONE_AUTH_TYPES) {
        Attributes::AttributeKey cloneKey = {};
        if (!GetCloneAttrKey(authType, cloneKey)) {
            continue;
        }
        std::vector<uint8_t> restoreData = {};
        ret = BuildRestoreExtraIn(cloneAttr, cloneKey, userId, peerUdid, restoreData);
        if (ret == NOT_ENROLLED) {
            continue;
        }
        if (ret != SUCCESS) {
            IAM_LOGE("BuildRestoreExtraIn fail, ret:%{public}d", ret);
            return ret;
        }

        ret = OnRestoreInner(userId, authType, restoreData);
        if (ret != SUCCESS) {
            IAM_LOGE("OnRestoreInner fail, ret:%{public}d", ret);
            return ret;
        }
    }
    return SUCCESS;
}

int32_t UserIdmService::BuildRestoreExtraIn(const Attributes &cloneAttr, Attributes::AttributeKey key,
    int32_t userId, const std::vector<uint8_t> &peerUdid, std::vector<uint8_t> &restoreData)
{
    std::vector<uint8_t> innerData = {};
    if (!cloneAttr.GetUint8ArrayValue(key, innerData)) {
        IAM_LOGI("no clone data, key:%{public}d", static_cast<int32_t>(key));
        return NOT_ENROLLED;
    }
    Attributes restoreAttr(innerData);
    if (!restoreAttr.SetInt32Value(Attributes::ATTR_USER_ID, userId)) {
        IAM_LOGE("set ATTR_USER_ID fail");
        return GENERAL_ERROR;
    }
    if (!restoreAttr.SetUint8ArrayValue(Attributes::HAL_ATTR_PEER_UDID, peerUdid)) {
        IAM_LOGE("set HAL_ATTR_PEER_UDID fail");
        return GENERAL_ERROR;
    }
    restoreData = restoreAttr.Serialize();
    return SUCCESS;
}

int32_t UserIdmService::OnRestoreInner(int32_t userId, AuthType authType, const std::vector<uint8_t> &restoreData)
{
    std::vector<uint8_t> challenge = {};
    int32_t ret = GetUserAuthEngine().OpenSession(userId, challenge);
    if (ret != SUCCESS) {
        IAM_LOGE("failed to open session, error code:%{public}d", ret);
        return GENERAL_ERROR;
    }
    auto closeSessionGuard = Common::IamScopeGuard([userId]() {
        GetUserAuthEngine().CloseSession(userId);
    });

    auto promise = std::make_shared<std::promise<int32_t>>();
    std::future<int32_t> future = promise->get_future();
    ret = StartRestoreEnroll(userId, authType, restoreData, promise);
    if (ret != SUCCESS) {
        IAM_LOGE("StartRestoreEnroll fail, ret:%{public}d", ret);
        return ret;
    }

    std::future_status status = future.wait_for(std::chrono::milliseconds(RESTORE_ENROLL_TIMEOUT_MS));
    if (status != std::future_status::ready) {
        IAM_LOGE("restore enroll timeout");
        return TIMEOUT;
    }
    return future.get();
}

int32_t UserIdmService::StartRestoreEnroll(int32_t userId, AuthType authType,
    const std::vector<uint8_t> &restoreData, std::shared_ptr<std::promise<int32_t>> promise)
{
    IAM_LOGI("StartRestoreEnroll %{public}zu", restoreData.size());
    sptr<IIamCallback> iamCallback(new (std::nothrow) RestoreEnrollCallback(promise));
    if (iamCallback == nullptr) {
        IAM_LOGE("failed to create restore enroll callback");
        return GENERAL_ERROR;
    }
    auto contextCallback = ContextCallback::NewInstance(iamCallback, TRACE_ADD_CREDENTIAL);
    if (contextCallback == nullptr) {
        IAM_LOGE("failed to construct context callback for restore enroll");
        return GENERAL_ERROR;
    }
    std::string callerName = "";
    int32_t callerType = Security::AccessToken::TOKEN_INVALID;
    static_cast<void>(IpcCommon::GetCallerName(*this, callerName, callerType));
    Enrollment::EnrollmentPara para = {};
    para.userId = userId;
    para.authType = authType;
    para.pinType = PinSubType::DEFAULT_PIN_SUB_TYPE;
    para.tokenId = IpcCommon::GetAccessTokenId(*this);
    para.isUpdate = false;
    para.sdkVersion = INNER_API_VERSION_10000;
    para.callerName = callerName;
    para.callerType = callerType;
    para.isRestore = true;
    para.restoreData = restoreData;
    Attributes extraInfo = {};
    {
        std::lock_guard<std::mutex> lock(mutex_);
        int32_t ret = StartEnroll(para, contextCallback, extraInfo, true);
        if (ret != SUCCESS) {
            IAM_LOGE("StartEnroll fail, %{public}d", ret);
        }
    }
    return SUCCESS;
}

int32_t UserIdmService::ReadCloneDataFromFile(MessageParcel &data, std::vector<uint8_t> &cloneData)
{
    UniqueFd fd(data.ReadFileDescriptor());
    struct stat st = {};
    if (fstat(fd.Get(), &st) != 0 || st.st_size <= 0) {
        IAM_LOGE("fstat failed, errno: %{public}d", errno);
        return GENERAL_ERROR;
    }
    if (st.st_size > UINT16_MAX) {
        IAM_LOGE("clone data size exceeds UINT16_MAX");
        return GENERAL_ERROR;
    }
    if (lseek(fd.Get(), 0, SEEK_SET) != 0) {
        IAM_LOGE("lseek to begin failed, errno: %{public}d", errno);
        return GENERAL_ERROR;
    }
    static const size_t RESTORE_BUFFER_SIZE = 1024;
    std::vector<uint8_t> buffer(RESTORE_BUFFER_SIZE);
    ssize_t totalSize = 0;
    while (totalSize < st.st_size) {
        ssize_t bytesRead = read(fd.Get(), buffer.data(), RESTORE_BUFFER_SIZE);
        if (bytesRead <= 0) {
            if (bytesRead < 0 && errno == EINTR) {
                continue;
            }
            IAM_LOGE("read from fd fail, bytesRead:%{public}zd, errno:%{public}d", bytesRead, errno);
            return GENERAL_ERROR;
        }
        cloneData.insert(cloneData.end(), buffer.begin(), buffer.begin() + bytesRead);
        totalSize += bytesRead;
    }
    IAM_LOGI("ReadCloneDataFromFile size %{public}zu", cloneData.size());
    return SUCCESS;
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
