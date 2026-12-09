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

#include "mock_iuser_auth_interface_fuzz.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <vector>

#include "fuzz_env.h"
#include "immortal_storage.h"
#include "hdf_base.h"
#include "hdi_wrapper.h"
#include "iam_logger.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_HDI_WRAPPER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
std::mutex &GetCallbackMutex()
{
    return OHOS::UserIam::UserAuth::Immortal<std::mutex>();
}

// File-local storage for the HDI message callback (not a class member, so the
// fire/clear helpers need no friendship).
sptr<HdiIMessageCallback> &GetMessageCallbackStorage()
{
    return OHOS::UserIam::UserAuth::Immortal<sptr<HdiIMessageCallback>>();
}

// The one process-wide mock. Intentionally leaked (same reasoning as the
// dummy): a process-wide stateless instance avoids use-after-free at fuzzer
// teardown, and GetHdiInstance hands it out behind a no-op deleter.
MockIUserAuthInterface &FuzzMockInstance()
{
    static MockIUserAuthInterface &leaky = *new MockIUserAuthInterface();
    return leaky;
}

// Result arm of every method: without fuzz input the dummy fallback (success);
// with input, ~60% success and otherwise one of the six named HDF errors, so
// every distinct HdfCodeToResult arm of hdi_engine.cpp is reachable.
int32_t ReadHdiStatus()
{
    auto &env = Common::FuzzEnv::Current();
    if (!env.HasBytes()) {
        return HDF_SUCCESS;
    }
    constexpr auto hdiSuccessChanceNum = 3;
    constexpr auto hdiSuccessChanceDen = 5;
    if (env.ConsumeChance(hdiSuccessChanceNum, hdiSuccessChanceDen, true)) {
        return HDF_SUCCESS;
    }
    static const int32_t hdfErrors[] = {
        HDF_FAILURE,           // -1: GENERAL_ERROR
        HDF_ERR_NOT_SUPPORT,   // -2: TYPE_NOT_SUPPORT
        HDF_ERR_INVALID_PARAM, // -3: INVALID_PARAMETERS
        HDF_ERR_TIMEOUT,       // -7: TIMEOUT
        HDF_ERR_DEVICE_BUSY,   // -16: BUSY
        HDF_ERR_NOPERM,        // -19: CHECK_PERMISSION_FAILED
    };
    uint32_t index = env.ConsumeUint32(0) % (sizeof(hdfErrors) / sizeof(hdfErrors[0]));
    return hdfErrors[index];
}

// On success, decide once whether the method also hands back one output
// element; the conversion paths behind it run only when this is true.
bool MaybeFillOutput()
{
    auto &env = Common::FuzzEnv::Current();
    constexpr auto fillOutputChanceDen = 2;
    return env.HasBytes() && env.ConsumeChance(1, fillOutputChanceDen);
}
} // namespace

int32_t MockIUserAuthInterface::Init(const std::string &deviceUdid)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::AddExecutor(const HdiExecutorRegisterInfo &info, uint64_t &index,
    std::vector<uint8_t> &publicKey, std::vector<uint64_t> &templateIds)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::DeleteExecutor(uint64_t index)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::OpenSession(int32_t userId, std::vector<uint8_t> &challenge)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::CloseSession(int32_t userId)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::UpdateEnrollmentResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
    HdiEnrollResultInfo &info)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::CancelEnrollment(int32_t userId)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::DeleteCredential(int32_t userId, uint64_t credentialId,
    const std::vector<uint8_t> &authToken, HdiCredentialOperateResult &operateResult)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::GetCredential(int32_t userId, int32_t authType,
    std::vector<HdiCredentialInfo> &infos)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        infos.push_back(HdiCredentialInfo());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::GetUserInfo(int32_t userId, uint64_t &secureUid, int32_t &pinSubType,
    std::vector<HdiEnrolledInfo> &infos)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        infos.push_back(HdiEnrolledInfo());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::DeleteUser(int32_t userId, const std::vector<uint8_t> &authToken,
    std::vector<HdiCredentialInfo> &deletedInfos, std::vector<uint8_t> &rootSecret)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        deletedInfos.push_back(HdiCredentialInfo());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::EnforceDeleteUser(int32_t userId, std::vector<HdiCredentialInfo> &deletedInfos)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        deletedInfos.push_back(HdiCredentialInfo());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::CancelAuthentication(uint64_t contextId)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::UpdateIdentificationResult(uint64_t contextId,
    const std::vector<uint8_t> &scheduleResult, HdiIdentifyResultInfo &info)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::CancelIdentification(uint64_t contextId)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::GetAvailableStatus(int32_t userId, int32_t authType, uint32_t authTrustLevel,
    int32_t &checkRet)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::GetValidSolution(int32_t userId, const std::vector<int32_t> &authTypes,
    uint32_t authTrustLevel, std::vector<int32_t> &validTypes)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput() && !authTypes.empty()) {
        validTypes.push_back(authTypes.front());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::BeginIdentification(uint64_t contextId, int32_t authType,
    const std::vector<uint8_t> &challenge, uint32_t executorId, HdiScheduleInfo &scheduleInfo)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::GetAllUserInfo(std::vector<HdiUserInfo> &userInfos)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        userInfos.push_back(HdiUserInfo());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::GetAllExtUserInfo(std::vector<HdiExtUserInfo> &userInfos)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        userInfos.push_back(HdiExtUserInfo());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::BeginEnrollment(const std::vector<uint8_t> &authToken, const HdiEnrollParam &param,
    HdiScheduleInfo &info)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::BeginEnrollmentExt(const std::vector<uint8_t> &authToken,
    const HdiEnrollParamExt &param, HdiScheduleInfo &info)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::BeginAuthentication(uint64_t contextId, const HdiAuthParam &param,
    std::vector<HdiScheduleInfo> &scheduleInfos)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        scheduleInfos.push_back(HdiScheduleInfo());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::BeginAuthenticationExt(uint64_t contextId, const HdiAuthParamExt &param,
    std::vector<HdiScheduleInfo> &scheduleInfos)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        scheduleInfos.push_back(HdiScheduleInfo());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::GetEnrolledState(int32_t userId, int32_t authType,
    HdiEnrolledState &hdiEnrolledState)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::UpdateAuthenticationResult(uint64_t contextId,
    const std::vector<uint8_t> &scheduleResult, HdiAuthResultInfo &info, HdiEnrolledState &enrolledState)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::CheckReuseUnlockResult(const HdiReuseUnlockParam &reuseParam,
    HdiReuseUnlockInfo &reuseInfo)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::RegisterMessageCallback(const sptr<HdiIMessageCallback> &messageCallback)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    std::lock_guard<std::mutex> lock(GetCallbackMutex());
    GetMessageCallbackStorage() = messageCallback;
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::PrepareRemoteAuth(const std::string &remoteUdid)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::GetLocalScheduleFromMessage(const std::string &remoteUdid,
    const std::vector<uint8_t> &message, HdiScheduleInfo &scheduleInfo)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::GetSignedExecutorInfo(const std::vector<int32_t> &authTypes, int32_t executorRole,
    const std::string &remoteUdid, std::vector<uint8_t> &signedExecutorInfo)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::SetGlobalConfigParam(const HdiGlobalConfigParam &param)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::GetAuthResultFromMessage(const std::string &remoteUdid,
    const std::vector<uint8_t> &message, HdiAuthResultInfo &authResultInfo)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::VerifyAuthToken(const std::vector<uint8_t> &tokenIn, uint64_t allowableDuration,
    HdiUserAuthTokenPlain &tokenPlainOut, std::vector<uint8_t> &rootSecret)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        rootSecret.push_back(0);
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::GetCredentialById(uint64_t credentialId, HdiCredentialInfo &info)
{
    return ReadHdiStatus();
}

int32_t MockIUserAuthInterface::UpdateAbandonResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
    std::vector<HdiCredentialInfo> &infos)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        infos.push_back(HdiCredentialInfo());
    }
    return HDF_SUCCESS;
}

int32_t MockIUserAuthInterface::ClearUnavailableCredential(const std::vector<int32_t> &userIds,
    std::vector<HdiCredentialInfo> &infos)
{
    int32_t ret = ReadHdiStatus();
    if (ret != HDF_SUCCESS) {
        return ret;
    }
    if (MaybeFillOutput()) {
        infos.push_back(HdiCredentialInfo());
    }
    return HDF_SUCCESS;
}

sptr<HdiIMessageCallback> MockIUserAuthInterface::GetMessageCallback()
{
    std::lock_guard<std::mutex> lock(GetCallbackMutex());
    return GetMessageCallbackStorage();
}

std::shared_ptr<IUserAuthInterface> HdiWrapper::GetHdiInstance()
{
    auto &env = Common::FuzzEnv::Current();
    constexpr auto hdiNullChanceDen = 5;
    if (env.HasBytes() && env.ConsumeChance(1, hdiNullChanceDen)) {
        // Exercises every "hdi == nullptr" arm of hdi_engine.cpp.
        return nullptr;
    }
    return std::shared_ptr<MockIUserAuthInterface>(&FuzzMockInstance(), [](MockIUserAuthInterface *) {});
}

sptr<IRemoteObject> HdiWrapper::GetHdiRemoteObjInstance()
{
    sptr<IRemoteObject> tmp(nullptr);
    return tmp;
}

void FireHdiMessageCallback(uint64_t scheduleId, int32_t destRole, const std::vector<uint8_t> &msg)
{
    sptr<HdiIMessageCallback> callback = FuzzMockInstance().GetMessageCallback();
    if (callback == nullptr) {
        IAM_LOGE("no message callback registered");
        return;
    }
    (void)callback->OnMessage(scheduleId, destRole, msg);
}

void ClearHdiMessageCallback()
{
    std::lock_guard<std::mutex> lock(GetCallbackMutex());
    GetMessageCallbackStorage() = nullptr;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
