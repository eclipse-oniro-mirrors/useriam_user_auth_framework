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

#include "ipc_common.h"
#include <atomic>
#include <sstream>
#include "hisysevent_adapter.h"
#include "iam_time.h"
#include "ipc_skeleton.h"
#include "system_param_manager.h"
#include "accesstoken_kit.h"
#include "app_mgr_interface.h"
#include "bundle_mgr_interface.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iam_para2str.h"
#include "iservice_registry.h"
#include "system_ability_definition.h"
#include "tokenid_kit.h"
#include "user_auth_engine_types.h"
#ifdef HAS_OS_ACCOUNT_PART
#include "os_account_manager.h"
#include "os_account_info.h"
#endif // HAS_OS_ACCOUNT_PART
#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_IPC_COMMON

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace PermissionString {
    const std::string MANAGE_USER_IDM_PERMISSION = "ohos.permission.MANAGE_USER_IDM";
    const std::string USE_USER_IDM_PERMISSION = "ohos.permission.USE_USER_IDM";
    const std::string ACCESS_USER_AUTH_INTERNAL_PERMISSION = "ohos.permission.ACCESS_USER_AUTH_INTERNAL";
    const std::string ACCESS_BIOMETRIC_PERMISSION = "ohos.permission.ACCESS_BIOMETRIC";
    const std::string ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION = "ohos.permission.ACCESS_USER_PASSIVE_RECOGNITION";
    const std::string ACCESS_AUTH_RESPOOL = "ohos.permission.ACCESS_AUTH_RESPOOL";
    const std::string ENFORCE_USER_IDM = "ohos.permission.ENFORCE_USER_IDM";
    const std::string SUPPORT_USER_AUTH = "ohos.permission.SUPPORT_USER_AUTH";
    const std::string USE_USER_ACCESS_MANAGER = "ohos.permission.USE_USER_ACCESS_MANAGER";
    const std::string USER_AUTH_FROM_BACKGROUND = "ohos.permission.USER_AUTH_FROM_BACKGROUND";
    const std::string ENTERPRISE_DEVICE_MGR = "ohos.permission.MANAGE_EDM_POLICY";
    const std::string ENTERPRISE_MANAGE_SECURITY = "ohos.permission.ENTERPRISE_MANAGE_SECURITY";
}

namespace {
    const std::vector<std::pair<int32_t, std::string>> enforceUserIdmWhiteLists = {
        {3058, "accountmgr"},
    };
}

int32_t IpcCommon::GetCallingUserId(IPCObjectStub &stub, int32_t &userId)
{
    uint32_t tokenId = GetAccessTokenId(stub);
    using namespace Security::AccessToken;
    ATokenTypeEnum callingType = AccessTokenKit::GetTokenTypeFlag(tokenId);
    if (callingType != Security::AccessToken::TOKEN_HAP) {
        IAM_LOGE("failed to get calling type");
        return TYPE_NOT_SUPPORT;
    }
    HapTokenInfo hapInfo;
    int result = AccessTokenKit::GetHapTokenInfo(tokenId, hapInfo);
    if (result != SUCCESS) {
        IAM_LOGE("failed to get hap token info, result = %{public}d", result);
        return TYPE_NOT_SUPPORT;
    }
    if (hapInfo.userID != 0) {
        userId = hapInfo.userID;
        IAM_LOGI("hap is not in user0, userId = %{public}d", hapInfo.userID);
        return SUCCESS;
    }

#ifdef HAS_OS_ACCOUNT_PART
    result = AccountSA::OsAccountManager::GetForegroundOsAccountLocalId(userId);
    if (result != SUCCESS) {
        IAM_LOGE("GetForegroundOsAccountLocalId failed result = %{public}d", result);
        return TYPE_NOT_SUPPORT;
    }
#endif
    IAM_LOGI("hapUserId is %{public}d, ForegroundUserId is %{public}d", hapInfo.userID, userId);
    return SUCCESS;
}

int32_t IpcCommon::GetActiveUserId(std::optional<int32_t> &userId)
{
    if (userId.has_value() && userId.value() != 0) {
        return SUCCESS;
    }
    std::vector<int32_t> ids;
#ifdef HAS_OS_ACCOUNT_PART
    ErrCode queryRet = AccountSA::OsAccountManager::QueryActiveOsAccountIds(ids);
    if (queryRet != ERR_OK || ids.empty()) {
        IAM_LOGE("failed to query active account id");
        return GENERAL_ERROR;
    }
#else  // HAS_OS_ACCOUNT_PART
    const int32_t DEFAULT_OS_ACCOUNT_ID = 0;
    ids.push_back(DEFAULT_OS_ACCOUNT_ID);
    IAM_LOGI("there is no os account part, use default id");
#endif // HAS_OS_ACCOUNT_PART
    userId = ids.front();
    return SUCCESS;
}

int32_t IpcCommon::GetAllUserId(std::vector<int32_t> &userIds)
{
#ifdef HAS_OS_ACCOUNT_PART
    std::vector<OHOS::AccountSA::OsAccountInfo> accountInfos = {};
    ErrCode ret = AccountSA::OsAccountManager::QueryAllCreatedOsAccounts(accountInfos);
    if (ret != ERR_OK) {
        IAM_LOGE("failed to query all account id ret %{public}d ", ret);
        return GENERAL_ERROR;
    }

    if (accountInfos.empty()) {
        IAM_LOGE("accountInfos count %{public}zu", accountInfos.size());
        return SUCCESS;
    }

    std::transform(accountInfos.begin(), accountInfos.end(), std::back_inserter(userIds),
        [](auto &iter) { return iter.GetLocalId(); });
#else
    const int32_t DEFAULT_OS_ACCOUNT_ID = 0;
    userIds.push_back(DEFAULT_OS_ACCOUNT_ID);
#endif

    return SUCCESS;
}

static EngUserType MapOsAccountTypeToUserType(int32_t userId, AccountSA::OsAccountType osAccountType)
{
    if (osAccountType == AccountSA::OsAccountType::PRIVATE) {
        return EngUserType::PRIVATE;
    } else if (userId == MAIN_USER_ID) {
        return EngUserType::MAIN;
    } else {
        return EngUserType::SUB;
    }
}

int32_t IpcCommon::GetUserTypeByUserId(int32_t userId, int32_t &userType)
{
#ifdef HAS_OS_ACCOUNT_PART
    AccountSA::OsAccountType osAccountType;
    ErrCode ret = AccountSA::OsAccountManager::GetOsAccountType(userId, osAccountType);
    if (ret != ERR_OK) {
        IAM_LOGE("failed to get osAccountType for userId %d, error code: %d", userId, ret);
        return TYPE_NOT_SUPPORT;
    }
    userType = MapOsAccountTypeToUserType(userId, osAccountType);
    IAM_LOGI("userType:%{public}d", userType);
#else
    const int32_t DEFAULT_OS_ACCOUNT_TYPE = 0;
    userType = DEFAULT_OS_ACCOUNT_TYPE;
#endif

    return SUCCESS;
}

bool IpcCommon::CheckForegroundApplication(const std::string &bundleName)
{
    sptr<ISystemAbilityManager> samgrClient = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (samgrClient == nullptr) {
        IAM_LOGI("Get system ability manager failed");
        return false;
    }
    sptr<AppExecFwk::IAppMgr> iAppManager =
        iface_cast<AppExecFwk::IAppMgr>(samgrClient->GetSystemAbility(APP_MGR_SERVICE_ID));
    if (iAppManager == nullptr) {
        IAM_LOGI("Failed to get ability manager service");
        return false;
    }
    std::vector<AppExecFwk::AppStateData> foregroundAppList;
    iAppManager->GetForegroundApplications(foregroundAppList);
    auto it = std::find_if(foregroundAppList.begin(), foregroundAppList.end(), [bundleName] (auto foregroundApp) {
        return bundleName.compare(foregroundApp.bundleName) == 0;
    });
    if (it == foregroundAppList.end()) {
        IAM_LOGI("app : %{public}s is not foreground", bundleName.c_str());
        return false;
    }
    return true;
}

bool IpcCommon::GetRunningAppPid(int32_t uid, int32_t &pid)
{
    sptr<ISystemAbilityManager> samgrClient = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (samgrClient == nullptr) {
        IAM_LOGE("Get system ability manager failed");
        return false;
    }
    sptr<AppExecFwk::IAppMgr> iAppManager =
        iface_cast<AppExecFwk::IAppMgr>(samgrClient->GetSystemAbility(APP_MGR_SERVICE_ID));
    if (iAppManager == nullptr) {
        IAM_LOGE("Failed to get ability manager service");
        return false;
    }
    std::vector<AppExecFwk::RunningProcessInfo> runningProcesses = {};
    ErrCode ret = iAppManager->GetAllRunningProcesses(runningProcesses);
    if (ret != ERR_OK) {
        IAM_LOGE("GetAllRunningProcesses failed, ret:%{public}d", ret);
        return false;
    }
    auto it = std::find_if(runningProcesses.begin(), runningProcesses.end(), [uid] (const auto &process) {
        return process.uid_ == uid;
    });
    if (it == runningProcesses.end()) {
        IAM_LOGI("app with uid:%{public}d is not running", uid);
        return false;
    }
    pid = it->pid_;
    return true;
}

bool IpcCommon::CheckPermission(IPCObjectStub &stub, Permission permission)
{
    switch (permission) {
        case MANAGE_USER_IDM_PERMISSION:
            return CheckDirectCallerAndFirstCallerIfSet(stub, PermissionString::MANAGE_USER_IDM_PERMISSION);
        case USE_USER_IDM_PERMISSION:
            return CheckDirectCallerAndFirstCallerIfSet(stub, PermissionString::USE_USER_IDM_PERMISSION);
        case ACCESS_USER_AUTH_INTERNAL_PERMISSION:
            return CheckDirectCallerAndFirstCallerIfSet(stub, PermissionString::ACCESS_USER_AUTH_INTERNAL_PERMISSION);
        case ACCESS_BIOMETRIC_PERMISSION:
            return CheckDirectCallerAndFirstCallerIfSet(stub, PermissionString::ACCESS_BIOMETRIC_PERMISSION);
        case ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION:
            return CheckDirectCallerAndFirstCallerIfSet(stub,
                PermissionString::ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION);
        case ACCESS_AUTH_RESPOOL:
            return CheckDirectCaller(stub, PermissionString::ACCESS_AUTH_RESPOOL);
        case ENFORCE_USER_IDM:
            return CheckDirectCaller(stub, PermissionString::ENFORCE_USER_IDM) &&
                CheckNativeCallingProcessWhiteList(stub, permission);
        case SUPPORT_USER_AUTH:
            return CheckDirectCallerAndFirstCallerIfSet(stub, PermissionString::SUPPORT_USER_AUTH);
        case IS_SYSTEM_APP:
            return CheckCallerIsSystemApp(stub);
        case CLEAR_REDUNDANCY_PERMISSION:
            return CheckDirectCaller(stub, PermissionString::ENFORCE_USER_IDM);
        case USE_USER_ACCESS_MANAGER:
            return CheckDirectCaller(stub, PermissionString::USE_USER_ACCESS_MANAGER);
        case USER_AUTH_FROM_BACKGROUND:
            return CheckDirectCallerAndFirstCallerIfSet(stub, PermissionString::USER_AUTH_FROM_BACKGROUND);
        case ENTERPRISE_DEVICE_MGR:
            return CheckDirectCaller(stub, PermissionString::ENTERPRISE_DEVICE_MGR);
        case ENTERPRISE_MANAGE_SECURITY:
            return CheckDirectCaller(stub, PermissionString::ENTERPRISE_MANAGE_SECURITY);
        default:
            IAM_LOGE("failed to check permission");
            return false;
    }
}

uint32_t IpcCommon::GetAccessTokenId(IPCObjectStub &stub)
{
    uint32_t tokenId = stub.GetFirstTokenID();
    IAM_LOGD("get first caller tokenId: %{public}s", GET_MASKED_STRING(tokenId).c_str());
    if (tokenId == 0) {
        tokenId = stub.GetCallingTokenID();
        IAM_LOGD("no first caller, get direct caller tokenId: %{public}s", GET_MASKED_STRING(tokenId).c_str());
    }
    return tokenId;
}

uint32_t IpcCommon::GetTokenId(IPCObjectStub &stub)
{
    uint32_t tokenId = stub.GetCallingTokenID();
    IAM_LOGD("get tokenId: %{public}s", GET_MASKED_STRING(tokenId).c_str());
    return tokenId;
}

std::vector<std::pair<int32_t, std::string>> IpcCommon::GetWhiteLists(Permission permission)
{
    switch (permission) {
        case ENFORCE_USER_IDM:
            return enforceUserIdmWhiteLists;
        default:
            IAM_LOGE("the permission has no white lists");
            return {};
    }
}

bool IpcCommon::CheckNativeCallingProcessWhiteList(IPCObjectStub &stub, Permission permission)
{
    uint32_t tokenId = GetTokenId(stub);
    using namespace Security::AccessToken;
    ATokenTypeEnum callingType = AccessTokenKit::GetTokenTypeFlag(tokenId);
    if (callingType != Security::AccessToken::TOKEN_NATIVE) {
        IAM_LOGE("failed to get calling type");
        return false;
    }
    NativeTokenInfo nativeTokenInfo;
    int result = AccessTokenKit::GetNativeTokenInfo(tokenId, nativeTokenInfo);
    if (result != SUCCESS) {
        IAM_LOGE("failed to get native token info, result = %{public}d", result);
        return false;
    }

    std::vector<std::pair<int32_t, std::string>> whiteLists = IpcCommon::GetWhiteLists(permission);
    std::string processName = nativeTokenInfo.processName;
    int32_t processUid = stub.GetCallingUid();
    for (const auto &whiteList : whiteLists) {
        if (whiteList.first == processUid && whiteList.second == processName) {
            return true;
        }
    }
    IAM_LOGE("failed to check process white list");
    return false;
}

bool IpcCommon::CheckDirectCallerAndFirstCallerIfSet(IPCObjectStub &stub, const std::string &permission)
{
    uint32_t firstTokenId = stub.GetFirstTokenID();
    uint32_t callingTokenId = GetTokenId(stub);
    using namespace Security::AccessToken;
    if ((firstTokenId != 0 && AccessTokenKit::VerifyAccessToken(firstTokenId, permission) != RET_SUCCESS) ||
        AccessTokenKit::VerifyAccessToken(callingTokenId, permission) != RET_SUCCESS) {
        IAM_LOGE("failed to check permission %{public}s", permission.c_str());
        return false;
    }
    return true;
}

bool IpcCommon::CheckDirectCaller(IPCObjectStub &stub, const std::string &permission)
{
    uint32_t callingTokenId = GetTokenId(stub);
    using namespace Security::AccessToken;
    if (AccessTokenKit::VerifyAccessToken(callingTokenId, permission) != RET_SUCCESS) {
        IAM_LOGE("failed to check permission");
        return false;
    }
    return true;
}

bool IpcCommon::CheckCallerIsSystemApp(IPCObjectStub &stub)
{
    uint32_t callingTokenId = GetTokenId(stub);
    using namespace Security::AccessToken;
    uint64_t fullTokenId = IPCSkeleton::GetCallingFullTokenID();
    bool checkRet = TokenIdKit::IsSystemAppByFullTokenID(fullTokenId);
    ATokenTypeEnum callingType = AccessTokenKit::GetTokenTypeFlag(callingTokenId);
    if (checkRet && callingType == Security::AccessToken::TOKEN_HAP) {
        IAM_LOGI("the caller is system application");
        return true;
    }
    IAM_LOGE("the caller is not system application, callingType = %{public}d", callingType);
    return false;
}

int32_t IpcCommon::GetDirectCallerType(IPCObjectStub &stub)
{
    return Security::AccessToken::AccessTokenKit::GetTokenTypeFlag(GetTokenId(stub));
}

bool IpcCommon::IsSystemCaller(IPCObjectStub &stub)
{
    if (GetDirectCallerType(stub) == Security::AccessToken::TOKEN_NATIVE) {
        return true;
    }
    return CheckPermission(stub, IS_SYSTEM_APP);
}

bool IpcCommon::IsCallingNativeRoot()
{
    constexpr int32_t ROOT_UID = 0;
    return IPCSkeleton::GetCallingUid() == ROOT_UID;
}

bool IpcCommon::GetCallerName(IPCObjectStub &stub, std::string &callerName, int32_t &callerType)
{
    uint32_t tokenId = GetAccessTokenId(stub);
    return GetCallerNameByTokenId(tokenId, callerName, callerType);
}

bool IpcCommon::GetCallerNameByTokenId(uint32_t tokenId, std::string &callerName, int32_t &callerType)
{
    using namespace Security::AccessToken;
    callerType = AccessTokenKit::GetTokenTypeFlag(tokenId);
    if (callerType == Security::AccessToken::TOKEN_HAP) {
        HapTokenInfo hapTokenInfo;
        int result = AccessTokenKit::GetHapTokenInfo(tokenId, hapTokenInfo);
        if (result != SUCCESS) {
            IAM_LOGE("failed to get hap token info, result = %{public}d", result);
            return false;
        }
        callerName = hapTokenInfo.bundleName;
        IAM_LOGI("caller bundleName is %{public}s", callerName.c_str());
        return true;
    } else if (callerType == Security::AccessToken::TOKEN_NATIVE) {
        NativeTokenInfo nativeTokenInfo;
        int res = AccessTokenKit::GetNativeTokenInfo(tokenId, nativeTokenInfo);
        if (res != SUCCESS) {
            IAM_LOGE("failed to get native token info, res = %{public}d", res);
            return false;
        }
        callerName = nativeTokenInfo.processName;
        IAM_LOGI("caller processName is %{public}s", callerName.c_str());
        return true;
    }
    IAM_LOGI("caller is not a hap or a native");
    return false;
}

std::optional<EngCallerType> IpcCommon::GetEngCallerType(int32_t callerType)
{
    if (callerType == Security::AccessToken::TOKEN_HAP) {
        return ENG_CALLER_TYPE_HAP;
    }
    if (callerType == Security::AccessToken::TOKEN_NATIVE) {
        return ENG_CALLER_TYPE_NATIVE;
    }
    return std::nullopt;
}

void IpcCommon::ReportInterfaceCall(IPCObjectStub &stub, uint32_t code, const std::string &serviceName)
{
    static std::atomic<bool> bootCompleted(false);
    bool completed = bootCompleted.load(std::memory_order_acquire);
    if (completed) {
        return;
    }
    bool nowCompleted = (SystemParamManager::GetInstance().GetParam(BOOT_COMPLETED_KEY, FALSE_STR) == TRUE_STR);
    if (nowCompleted) {
        bootCompleted.store(true, std::memory_order_release);
        return;
    }
    std::string callerName;
    int32_t callerType;
    GetCallerName(stub, callerName, callerType);
    std::ostringstream ss;
    ss << "InterfaceCall, serviceName: " << serviceName << ", code: " << code << ", callerType: " << callerType
       << ", callerName: " << callerName;
    ReportSystemFault(Common::GetNowTimeString(), ss.str());
}

namespace {
bool GetAppIDAndIdentifierByUid(int32_t callingUid, std::string &callingAppID, std::string &callingAppIdentifier)
{
    sptr<ISystemAbilityManager> samgrClient = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (samgrClient == nullptr) {
        IAM_LOGE("Get system ability manager failed");
        return false;
    }
    sptr<AppExecFwk::IBundleMgr> bundleMgr =
        iface_cast<AppExecFwk::IBundleMgr>(samgrClient->GetSystemAbility(BUNDLE_MGR_SERVICE_SYS_ABILITY_ID));
    if (bundleMgr == nullptr) {
        IAM_LOGE("Failed to get bundle manager service");
        return false;
    }
    AppExecFwk::SignatureInfo signatureInfo;
    ErrCode result = bundleMgr->GetSignatureInfoByUid(callingUid, signatureInfo);
    if (result != ERR_OK) {
        IAM_LOGE("failed to get signature info, result = %{public}d", result);
        return false;
    }
    if (signatureInfo.appId.empty()) {
        IAM_LOGE("signature info carries no app ID");
        return false;
    }
    callingAppID = signatureInfo.appId;
    callingAppIdentifier = signatureInfo.appIdentifier;
    return true;
}
} // namespace

bool IpcCommon::GetCallingAppID(IPCObjectStub &stub, std::string &callingAppID, std::string &callingAppIdentifier)
{
    callingAppID = "";
    callingAppIdentifier = "";
    uint32_t tokenId = GetAccessTokenId(stub);
    using namespace Security::AccessToken;
    ATokenTypeEnum callerTypeTemp = AccessTokenKit::GetTokenTypeFlag(tokenId);
    if (callerTypeTemp != Security::AccessToken::TOKEN_HAP) {
        return false;
    }

    if (stub.GetFirstTokenID() == 0) {
        if (!GetAppIDAndIdentifierByUid(IPCSkeleton::GetCallingUid(), callingAppID, callingAppIdentifier)) {
            IAM_LOGE("failed to get caller app ID and app identifier");
            return false;
        }
        IAM_LOGI("succeeded in getting caller app ID and app identifier");
        return true;
    }

    HapTokenInfoExt hapTokenInfo;
    int result = AccessTokenKit::GetHapTokenInfoExtension(tokenId, hapTokenInfo);
    if (result != SUCCESS) {
        IAM_LOGE("failed to get hap token info, result = %{public}d", result);
        return false;
    }
    callingAppID = hapTokenInfo.appID;
    IAM_LOGI("fallback to access token for caller app ID");
    return true;
}

bool IpcCommon::IsOsAccountVerified(int32_t userId)
{
    bool isOsAccountVerified = false;
#ifdef HAS_OS_ACCOUNT_PART
    ErrCode queryRet = AccountSA::OsAccountManager::IsOsAccountVerified(userId, isOsAccountVerified);
    if (queryRet != ERR_OK) {
        IAM_LOGE("failed to query account verified status");
        return false;
    }
#endif
    return isOsAccountVerified;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS