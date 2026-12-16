/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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

#include "user_auth_service.h"
#include "hisysevent_adapter.h"

#include <algorithm>
#include <cinttypes>

#include "accesstoken_kit.h"
#include "auth_common.h"
#include "event_listener_manager.h"
#include "auth_widget_helper.h"
#include "context_factory.h"
#include "context_pool.h"
#include "user_auth_engine.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iam_para2str.h"
#include "iam_ptr.h"
#include "iam_scope_guard.h"
#include "iam_time.h"
#include "ipc_common.h"
#include "ipc_skeleton.h"
#include "service_init_manager.h"
#include "widget_client.h"
#include "auth_widget_helper.h"
#include "remote_msg_util.h"
#include "remote_iam_callback.h"
#include "remote_auth_service.h"
#include "remote_auth_callback_manager.h"
#include "thread_handler_manager.h"
#include "user_auth_helper.h"
#include "user_auth_service_helper.h"
#include "user_recognition_state_manager.h"
#include "device_manager_util.h"
#include "xcollie_helper.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_USER_AUTH_SERVICE

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// instance_ must be defined before REGISTER_RESULT. sptr's default constructor is
// not constexpr, so instance_ undergoes dynamic initialization (Phase 2) at this
// point. If REGISTER_RESULT (which calls GetInstance) were defined earlier, its
// dynamic initialization would run first, GetInstance would assign instance_, and
// then instance_'s constructor would overwrite refs_ back to nullptr — leaking the
// reference and causing a second instance to be created on the next GetInstance call.
sptr<UserAuthService> UserAuthService::instance_;

namespace {
const int32_t MINIMUM_VERSION = 0;
const int32_t CURRENT_VERSION = 1;
const int32_t USERIAM_IPC_THREAD_NUM = 4;
const uint32_t NETWORK_ID_LENGTH = 64;

bool IsTemplateIdListRequired(const std::vector<Attributes::AttributeKey> &keys)
{
    for (const auto &key : keys) {
        if (key == Attributes::AttributeKey::ATTR_PIN_SUB_TYPE ||
            key == Attributes::AttributeKey::ATTR_REMAIN_TIMES ||
            key == Attributes::AttributeKey::ATTR_FREEZING_TIME ||
            key == Attributes::AttributeKey::ATTR_NEXT_FAIL_LOCKOUT_DURATION ||
            key == Attributes::AttributeKey::ATTR_CREDENTIAL_LENGTH) {
            return true;
        }
    }
    return false;
}

bool IsSensorInfoRequested(const std::vector<Attributes::AttributeKey> &keys)
{
    return std::find(keys.begin(), keys.end(), Attributes::AttributeKey::ATTR_SENSOR_INFO) != keys.end();
}

void GetResourceNodeByTypeAndRole(AuthType authType, ExecutorRole role,
    std::vector<std::weak_ptr<ResourceNode>> &authTypeNodes)
{
    authTypeNodes.clear();
    ResourceNodePool::Instance().Enumerate(
        [&authTypeNodes, role, authType](const std::weak_ptr<ResourceNode> &weakNode) {
            auto node = weakNode.lock();
            if (node == nullptr) {
                return;
            }
            if (node->GetAuthType() != authType) {
                return;
            }
            if (node->GetExecutorRole() != role) {
                return;
            }
            authTypeNodes.push_back(node);
        });
}

int32_t NotifyAuthFail(const std::shared_ptr<ContextCallback> &contextCallback, int32_t resultCode,
    const std::string &finishReason)
{
    contextCallback->SetTraceAuthFinishReason(finishReason);
    contextCallback->OnResult(resultCode, Attributes());
    return resultCode;
}

RedemptionSchedule IpcToRedemptionSchedule(const IpcRedemptionSchedule &ipcSchedule)
{
    RedemptionSchedule schedule = {
        .hasStartTime = ipcSchedule.hasStartTime,
        .startTime = ipcSchedule.hasStartTime ? ipcSchedule.startTime : 0,
        .windowDuration = ipcSchedule.windowDuration,
    };
    if (ipcSchedule.hasRecurrence) {
        schedule.recurrence = RedemptionRecurrence {
            .interval = ipcSchedule.recurrenceInterval,
            .hasEndTime = ipcSchedule.hasRecurrenceEndTime,
            .endTime = ipcSchedule.hasRecurrenceEndTime ? ipcSchedule.recurrenceEndTime : 0,
        };
    }
    return schedule;
}

int32_t CheckTokenRedemptionScheduleConstraints(const AuthParamInner &authParam,
    const std::optional<RemoteAuthParam> &remoteAuthParam, const std::shared_ptr<ContextCallback> &contextCallback,
    Attributes &extraInfo)
{
    int32_t checkRet = UserAuthHelper::CheckRedemptionSchedules(authParam.tokenRedemptionSchedules);
    if (checkRet != SUCCESS) {
        IAM_LOGE("CheckRedemptionSchedules fail");
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthUser CheckRedemptionSchedules fail");
        contextCallback->OnResult(checkRet, extraInfo);
        return checkRet;
    }
    if (!authParam.tokenRedemptionSchedules.empty() && remoteAuthParam.has_value()) {
        IAM_LOGE("tokenRedemptionSchedules with remote auth is not supported");
        contextCallback->SetTraceAuthFinishReason(
            "UserAuthService AuthUser tokenRedemptionSchedules with remote not supported");
        contextCallback->OnResult(INVALID_PARAMETERS, extraInfo);
        return INVALID_PARAMETERS;
    }
    if (!authParam.tokenRedemptionSchedules.empty() && authParam.authIntent == AuthIntent::SUDO_PIN_AUTH) {
        IAM_LOGE("tokenRedemptionSchedules with sudo pin auth is not supported");
        contextCallback->SetTraceAuthFinishReason(
            "UserAuthService AuthUser tokenRedemptionSchedules with sudo not supported");
        contextCallback->OnResult(INVALID_PARAMETERS, extraInfo);
        return INVALID_PARAMETERS;
    }
    if (!authParam.tokenRedemptionSchedules.empty() &&
        !UserAuthHelper::CheckRedemptionScheduleAuthType(authParam.authType)) {
        contextCallback->SetTraceAuthFinishReason(
            "UserAuthService AuthUser tokenRedemptionSchedules authType not supported");
        contextCallback->OnResult(TYPE_NOT_SUPPORT, extraInfo);
        return TYPE_NOT_SUPPORT;
    }
    return SUCCESS;
}

const bool REGISTER_RESULT = SystemAbility::MakeAndRegisterAbility(UserAuthService::GetInstance().GetRefPtr());
} // namespace

sptr<UserAuthService> UserAuthService::GetInstance()
{
    static std::recursive_mutex mutex;
    if (instance_ == nullptr) {
        std::lock_guard<std::recursive_mutex> guard(mutex);
        if (instance_ == nullptr) {
            instance_ = sptr<UserAuthService>::MakeSptr();
            if (instance_ == nullptr) {
                IAM_LOGE("make sptr failed");
            }
        }
    }
    return instance_;
}

UserAuthService::UserAuthService()
    : SystemAbility(SUBSYS_USERIAM_SYS_ABILITY_USERAUTH, true), UserAuthStub(false)
{}

void UserAuthService::OnStart()
{
    IAM_LOGI("Sa start UserAuthService");
    IPCSkeleton::SetMaxWorkThreadNum(USERIAM_IPC_THREAD_NUM);
    ServiceInitManager::GetInstance().OnUserAuthServiceStart();
}

void UserAuthService::OnStop()
{
    IAM_LOGI("Sa stop UserAuthService");
    ServiceInitManager::GetInstance().OnUserAuthServiceStop();
}

void UserAuthService::PublishSelf()
{
    IAM_LOGI("publish UserAuthService");
    if (!Publish(this)) {
        IAM_LOGE("Failed to publish service");
    }
}

bool UserAuthService::CheckAuthTrustLevel(AuthTrustLevel authTrustLevel, int32_t authType)
{
    if (authType == AuthType::COMPANION_DEVICE) {
        IAM_LOGD("companion device auth, omit atl check");
        return true;
    }
    if ((authTrustLevel != ATL1) && (authTrustLevel != ATL2) &&
        (authTrustLevel != ATL3) && (authTrustLevel != ATL4)) {
        IAM_LOGE("authTrustLevel not support %{public}u", authTrustLevel);
        return false;
    }
    return true;
}

bool UserAuthService::CheckAuthTrustLevel(AuthTrustLevel authTrustLevel, const std::vector<AuthType> &authTypes)
{
    for (auto &authType : authTypes) {
        if (!CheckAuthTrustLevel(authTrustLevel, static_cast<int32_t>(authType))) {
            return false;
        }
    }
    return true;
}

int32_t UserAuthService::GetAvailableStatus(int32_t apiVersion, int32_t userId, int32_t authType,
    uint32_t authTrustLevel, int32_t &funcResult)
{
    IAM_LOGD("start");
    funcResult = GetAvailableStatusImpl(apiVersion, userId, authType, authTrustLevel);
    return SUCCESS;
}

int32_t UserAuthService::GetAvailableStatus(int32_t apiVersion, int32_t authType, uint32_t authTrustLevel,
    int32_t &funcResult)
{
    IAM_LOGD("start");
    funcResult = GetAvailableStatusImpl(apiVersion, authType, authTrustLevel);
    return SUCCESS;
}

int32_t UserAuthService::GetAvailableStatusImpl(int32_t apiVersion, int32_t userId, int32_t authType,
    uint32_t authTrustLevel)
{
    IAM_LOGD("start with userId");

    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }
    return GetAvailableStatusInner(apiVersion, userId, static_cast<AuthType>(authType),
        static_cast<AuthTrustLevel>(authTrustLevel));
}

int32_t UserAuthService::GetAvailableStatusImpl(int32_t apiVersion, int32_t authType, uint32_t authTrustLevel)
{
    IAM_LOGD("start without userId");
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION) &&
        !IpcCommon::CheckPermission(*this, ACCESS_BIOMETRIC_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }
    if (apiVersion <= API_VERSION_8 && static_cast<AuthType>(authType) == PIN) {
        IAM_LOGE("authType not support");
        return TYPE_NOT_SUPPORT;
    }
    int32_t userId = INVALID_USER_ID;
    if (IpcCommon::GetCallingUserId(*this, userId) != SUCCESS) {
        IAM_LOGE("failed to get userId");
        return GENERAL_ERROR;
    }
    return GetAvailableStatusInner(apiVersion, userId, static_cast<AuthType>(authType),
        static_cast<AuthTrustLevel>(authTrustLevel));
}

int32_t UserAuthService::GetAvailableStatusInner(int32_t apiVersion, int32_t userId, AuthType authType,
    AuthTrustLevel authTrustLevel)
{
    if (!CheckAuthTrustLevel(authTrustLevel, authType)) {
        IAM_LOGE("authTrustLevel is not in correct range");
        return TRUST_LEVEL_NOT_SUPPORT;
    }
    int32_t checkRet = GENERAL_ERROR;
    int32_t result = GetUserAuthEngine().GetAvailableStatus(userId, authType, authTrustLevel, checkRet);
    if (result != SUCCESS) {
        IAM_LOGE("GetAvailableStatus failed");
        return GENERAL_ERROR;
    }
    IAM_LOGI("GetAvailableStatus result:%{public}d", checkRet);
    return checkRet;
}

void UserAuthService::FillGetPropertyKeys(AuthType authType, const std::vector<Attributes::AttributeKey> &keys,
    std::vector<uint32_t> &uint32Keys)
{
    uint32Keys.reserve(keys.size());
    for (const auto &key : keys) {
        if (key == Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION && authType != PIN) {
            continue;
        }
        uint32Keys.push_back(static_cast<uint32_t>(key));
    }
}

void UserAuthService::FillGetPropertyValue(AuthType authType, const std::vector<Attributes::AttributeKey> &keys,
    Attributes &values)
{
    for (const auto &key : keys) {
        if (key == Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION && authType != PIN) {
            if (!values.SetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION, FIRST_LOCKOUT_DURATION_EXCEPT_PIN)) {
                IAM_LOGE("set nextFailLockoutDuration failed, authType %{public}d", authType);
            }
            break;
        }
    }
}

std::shared_ptr<ResourceNode> UserAuthService::GetResourseNode(AuthType authType)
{
    std::vector<std::weak_ptr<ResourceNode>> authTypeNodes;
    GetResourceNodeByTypeAndRole(authType, ALL_IN_ONE, authTypeNodes);
    if (authTypeNodes.size() != 1) {
        IAM_LOGE("auth type %{public}d resource node num %{public}zu is not expected",
            authType, authTypeNodes.size());
        return nullptr;
    }

    auto resourceNode = authTypeNodes[0].lock();
    if (resourceNode == nullptr) {
        IAM_LOGE("resourceNode is nullptr");
        return nullptr;
    }

    return resourceNode;
}

int32_t UserAuthService::GetPropertyInner(AuthType authType, const std::vector<Attributes::AttributeKey> &keys,
    const sptr<IGetExecutorPropertyCallback> &getExecutorPropertyCallback, std::vector<uint64_t> &templateIds)
{
    Attributes values;
    auto resourceNode = GetResourseNode(authType);
    if (resourceNode == nullptr) {
        IAM_LOGE("resourceNode is nullptr");
        getExecutorPropertyCallback->OnGetExecutorPropertyResult(GENERAL_ERROR, values.Serialize());
        return SUCCESS;
    }

    std::vector<uint32_t> uint32Keys;
    FillGetPropertyKeys(authType, keys, uint32Keys);
    Attributes attr;
    attr.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, PROPERTY_MODE_GET);
    attr.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, templateIds);
    attr.SetUint32ArrayValue(Attributes::ATTR_KEY_LIST, uint32Keys);

    int32_t result = resourceNode->GetProperty(attr, values);
    if (result != SUCCESS) {
        IAM_LOGE("failed to get property, result = %{public}d", result);
    }
    FillGetPropertyValue(authType, keys, values);

    getExecutorPropertyCallback->OnGetExecutorPropertyResult(result, values.Serialize());
    return SUCCESS;
}

int32_t UserAuthService::GetProperty(int32_t userId, int32_t authType,
    const std::vector<uint32_t> &keys, const sptr<IGetExecutorPropertyCallback> &getExecutorPropertyCallback)
{
    IAM_LOGD("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    IF_FALSE_LOGE_AND_RETURN_VAL(getExecutorPropertyCallback != nullptr, INVALID_PARAMETERS);
    Attributes values;

    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION) &&
        !IpcCommon::IsCallingNativeRoot()) {
        IAM_LOGE("failed to check permission");
        getExecutorPropertyCallback->OnGetExecutorPropertyResult(CHECK_PERMISSION_FAILED, values.Serialize());
        return SUCCESS;
    }

    ThreadHandlerManager::GetInstance().PostTaskOnTemporaryThread("GetProperty", [this, userId, authType,
        keys, getExecutorPropertyCallback]() {
            std::vector<Attributes::AttributeKey> attrKeys;
            attrKeys.resize(keys.size());
            std::transform(keys.begin(), keys.end(), attrKeys.begin(), [](uint32_t key) {
                return static_cast<Attributes::AttributeKey>(key);
            });

            (void)GetPropertyHelper(userId, AuthType(authType), attrKeys, getExecutorPropertyCallback);
    });
    return SUCCESS;
}

int32_t UserAuthService::GetPropertyHelper(int32_t userId, int32_t authType,
    const std::vector<Attributes::AttributeKey> &keys,
    const sptr<IGetExecutorPropertyCallback> &getExecutorPropertyCallback)
{
    IAM_LOGD("start");
    Attributes values;
    std::vector<uint64_t> templateIds;
    if (IsTemplateIdListRequired(keys)) {
        int32_t ret = GetTemplatesByAuthType(userId, static_cast<AuthType>(authType), templateIds);
        if (ret != SUCCESS) {
            IAM_LOGE("get templates fail, ret:%{public}d, userId:%{public}d, authType:%{public}d", ret,
                userId, authType);
            getExecutorPropertyCallback->OnGetExecutorPropertyResult(GENERAL_ERROR, values.Serialize());
            return SUCCESS;
        }
        if (templateIds.size() == 0) {
            IAM_LOGE("template id list is required, but templateIds size is 0");
            getExecutorPropertyCallback->OnGetExecutorPropertyResult(NOT_ENROLLED, values.Serialize());
            return SUCCESS;
        }
    } else if (IsSensorInfoRequested(keys)) {
        int32_t ret = GetTemplatesByAuthType(userId, static_cast<AuthType>(authType), templateIds);
        if (ret != SUCCESS) {
            IAM_LOGE("get templates for sensorInfo fail, ret:%{public}d, userId:%{public}d, ignore", ret, userId);
        }
    }

    return GetPropertyInner(static_cast<AuthType>(authType), keys, getExecutorPropertyCallback, templateIds);
}

int32_t UserAuthService::GetPropertyById(uint64_t credentialId, const std::vector<uint32_t> &keys,
    const sptr<IGetExecutorPropertyCallback> &getExecutorPropertyCallback)
{
    IAM_LOGD("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    IF_FALSE_LOGE_AND_RETURN_VAL(getExecutorPropertyCallback != nullptr, INVALID_PARAMETERS);
    Attributes values;

    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        getExecutorPropertyCallback->OnGetExecutorPropertyResult(CHECK_PERMISSION_FAILED, values.Serialize());
        return SUCCESS;
    }

    ThreadHandlerManager::GetInstance().PostTaskOnTemporaryThread("GetPropertyById",
        [this, credentialId, keys, getExecutorPropertyCallback]() {
            std::shared_ptr<CredentialInfoInterface> credInfo;
            std::vector<uint64_t> templateIds;
            Attributes attrValues;
            int32_t ret = UserIdmDatabase::Instance().GetCredentialInfoById(credentialId, credInfo);
            if (ret != SUCCESS) {
                IAM_LOGE("get credentialInfp fail, ret:%{public}d", ret);
                getExecutorPropertyCallback->OnGetExecutorPropertyResult(ret, attrValues.Serialize());
                return;
            }
            if (credInfo == nullptr) {
                IAM_LOGE("credential is nullptr");
                getExecutorPropertyCallback->OnGetExecutorPropertyResult(GENERAL_ERROR, attrValues.Serialize());
                return;
            }

            std::vector<Attributes::AttributeKey> attrKeys;
            attrKeys.resize(keys.size());
            std::transform(keys.begin(), keys.end(), attrKeys.begin(), [](uint32_t key) {
                return static_cast<Attributes::AttributeKey>(key);
            });
            AuthType authType = credInfo->GetAuthType();
            templateIds.push_back(credInfo->GetTemplateId());
            (void)GetPropertyInner(authType, attrKeys, getExecutorPropertyCallback, templateIds);
    });

    return SUCCESS;
}

int32_t UserAuthService::SetProperty(int32_t userId, int32_t authType, const std::vector<uint8_t> &attributes,
    const sptr<ISetExecutorPropertyCallback> &setExecutorPropertyCallback)
{
    IAM_LOGD("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    if (setExecutorPropertyCallback == nullptr) {
        IAM_LOGE("callback is nullptr");
        return INVALID_PARAMETERS;
    }
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("permission check failed");
        setExecutorPropertyCallback->OnSetExecutorPropertyResult(CHECK_PERMISSION_FAILED);
        return CHECK_PERMISSION_FAILED;
    }

    ThreadHandlerManager::GetInstance().PostTaskOnTemporaryThread("setProperty", [this, userId, authType,
        attributes, setExecutorPropertyCallback]() {
            std::vector<std::weak_ptr<ResourceNode>> authTypeNodes;
            GetResourceNodeByTypeAndRole(static_cast<AuthType>(authType), ALL_IN_ONE, authTypeNodes);
            if (authTypeNodes.size() != 1) {
                IAM_LOGE("auth type %{public}d resource node num %{public}zu is not expected",
                    authType, authTypeNodes.size());
                setExecutorPropertyCallback->OnSetExecutorPropertyResult(GENERAL_ERROR);
                return;
            }

            auto resourceNode = authTypeNodes[0].lock();
            if (resourceNode == nullptr) {
                IAM_LOGE("resourceNode is nullptr");
                setExecutorPropertyCallback->OnSetExecutorPropertyResult(GENERAL_ERROR);
                return;
            }
            const Attributes properties(attributes);
            Attributes values;
            int32_t result = resourceNode->SetProperty(properties, values);
            if (result != SUCCESS) {
                IAM_LOGE("set property failed, result = %{public}d", result);
            }
            setExecutorPropertyCallback->OnSetExecutorPropertyResult(result);
    });

    return SUCCESS;
}

std::shared_ptr<ContextCallback> UserAuthService::GetAuthContextCallback(int32_t apiVersion,
    const std::vector<uint8_t> &challenge, AuthType authType,
    AuthTrustLevel authTrustLevel, const sptr<IIamCallback> &userAuthCallback)
{
    if (userAuthCallback == nullptr) {
        IAM_LOGE("callback is nullptr");
        return nullptr;
    }
    auto contextCallback = ContextCallback::NewInstance(userAuthCallback, TRACE_AUTH_USER_BEHAVIOR);
    if (contextCallback == nullptr) {
        IAM_LOGE("failed to construct context callback");
        Attributes extraInfo;
        userAuthCallback->OnResult(GENERAL_ERROR, extraInfo.Serialize());
        return nullptr;
    }
    contextCallback->SetSystemApiCaller(IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER) ||
        IpcCommon::IsCallingNativeRoot());
    contextCallback->SetTraceAuthType(authType);
    contextCallback->SetTraceAuthWidgetType(authType);
    contextCallback->SetTraceAuthTrustLevel(authTrustLevel);
    contextCallback->SetTraceSdkVersion(apiVersion);
    return contextCallback;
}

int32_t UserAuthService::CheckAuthPermissionAndParam(int32_t authType, const int32_t &callerType,
    const std::string &callerName, AuthTrustLevel authTrustLevel)
{
    if (!IpcCommon::CheckPermission(*this, ACCESS_BIOMETRIC_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }
    if (callerType == Security::AccessToken::TOKEN_HAP && (!IpcCommon::CheckForegroundApplication(callerName))) {
        IAM_LOGE("failed to check foreground application");
        return CHECK_PERMISSION_FAILED;
    }
    if (authType == PIN) {
        IAM_LOGE("authType not support");
        return TYPE_NOT_SUPPORT;
    }
    if (!CheckAuthTrustLevel(authTrustLevel, authType)) {
        IAM_LOGE("authTrustLevel is not in correct range");
        return TRUST_LEVEL_NOT_SUPPORT;
    }
    return SUCCESS;
}

int32_t UserAuthService::StartAuth(int32_t apiVersion, Authentication::AuthenticationPara &para,
    std::shared_ptr<ContextCallback> &contextCallback, uint64_t &contextId)
{
    IAM_LOGI("start");
    contextId = StartAuthContext(apiVersion, para, contextCallback, true);
    if (contextId == BAD_CONTEXT_ID) {
        IAM_LOGE("StartAuthContext fail");
        return GENERAL_ERROR;
    }
    return SUCCESS;
}

int32_t UserAuthService::Auth(int32_t apiVersion, const IpcAuthParamInner &ipcAuthParamInner,
    const sptr<IIamCallback> &userAuthCallback, uint64_t &contextId)
{
    IAM_LOGI("start");
    auto contextCallback = GetAuthContextCallback(apiVersion, ipcAuthParamInner.challenge,
        static_cast<AuthType>(ipcAuthParamInner.authType),
        static_cast<AuthTrustLevel>(ipcAuthParamInner.authTrustLevel), userAuthCallback);
    if (contextCallback == nullptr) {
        IAM_LOGE("contextCallback is nullptr");
        return GENERAL_ERROR;
    }
    Authentication::AuthenticationPara para = {};
    if ((!IpcCommon::GetCallerName(*this, para.callerName, para.callerType))) {
        IAM_LOGE("get bundle name fail");
        return NotifyAuthFail(contextCallback, GENERAL_ERROR, "UserAuthService Auth GetCallerName fail");
    }
    contextCallback->SetTraceCallerName(para.callerName);
    contextCallback->SetTraceCallerType(para.callerType);
    int32_t checkRet = CheckAuthPermissionAndParam(static_cast<AuthType>(ipcAuthParamInner.authType), para.callerType,
        para.callerName, static_cast<AuthTrustLevel>(ipcAuthParamInner.authTrustLevel));
    if (checkRet != SUCCESS) {
        IAM_LOGE("check auth permission and param fail");
        return NotifyAuthFail(contextCallback, checkRet, "UserAuthService Auth CheckAuthPermissionAndParam fail");
    }
    if (!ipcAuthParamInner.tokenRedemptionSchedules.empty()) {
        IAM_LOGE("tokenRedemptionSchedules is not supported by legacy auth");
        return NotifyAuthFail(contextCallback, INVALID_PARAMETERS,
            "UserAuthService Auth tokenRedemptionSchedules not supported");
    }
    int32_t userId = INVALID_USER_ID;
    if (IpcCommon::GetCallingUserId(*this, userId) != SUCCESS) {
        IAM_LOGE("get callingUserId failed");
        return NotifyAuthFail(contextCallback, GENERAL_ERROR, "UserAuthService Auth GetCallingUserId fail");
    }
    contextCallback->SetTraceUserId(userId);
    para.tokenId = IpcCommon::GetAccessTokenId(*this);
    para.userId = userId;
    para.authType = static_cast<AuthType>(ipcAuthParamInner.authType);
    para.atl = static_cast<AuthTrustLevel>(ipcAuthParamInner.authTrustLevel);
    para.challenge = std::move(ipcAuthParamInner.challenge);
    para.endAfterFirstFail = true;
    para.sdkVersion = apiVersion;
    para.authIntent = AuthIntent::DEFAULT;
    para.isOsAccountVerified = IpcCommon::IsOsAccountVerified(userId);
    return StartAuth(apiVersion, para, contextCallback, contextId);
}

uint64_t UserAuthService::StartAuthContext(int32_t apiVersion, Authentication::AuthenticationPara para,
    const std::shared_ptr<ContextCallback> &contextCallback, bool needSubscribeAppState)
{
    HILOG_COMM_INFO("auth service start context: useId: %{public}d, authType: %{public}d,"
        " atl: %{public}d, callerName: %{public}s, authIntent: %{public}d, isOsAccountVerified: %{public}d",
        para.userId, para.authType, para.atl, para.callerName.c_str(), para.authIntent, para.isOsAccountVerified);
    Attributes extraInfo;
    Common::IamScopeGuard failGuard([&contextCallback, &extraInfo]() {
        contextCallback->SetTraceAuthFinishReason("UserAuthService Auth schedule context fail");
        contextCallback->OnResult(GENERAL_ERROR, extraInfo);
    });
    auto context = ContextFactory::CreateSimpleAuthContext(para, needSubscribeAppState, true, contextCallback);
    IF_FALSE_LOGE_AND_RETURN_VAL(context != nullptr, BAD_CONTEXT_ID);
    contextCallback->SetTraceRequestContextId(context->GetContextId());
    contextCallback->SetTraceAuthContextId(context->GetContextId());
    contextCallback->SetCleaner(ContextPool::Cleaner(context));

    bool ret = ContextPool::Instance().Schedule(context);
    IF_FALSE_LOGE_AND_RETURN_VAL(ret, BAD_CONTEXT_ID);
    failGuard.Cancel();
    return context->GetContextId();
}

uint64_t UserAuthService::StartRemoteAuthInvokerContext(AuthParamInner authParam,
    RemoteAuthInvokerContextParam &param, const std::shared_ptr<ContextCallback> &contextCallback)
{
    Attributes extraInfo;
    Common::IamScopeGuard failGuard([&contextCallback, &extraInfo]() {
        contextCallback->SetTraceAuthFinishReason(
            "UserAuthService StartRemoteAuthInvokerContext schedule context fail");
        contextCallback->OnResult(GENERAL_ERROR, extraInfo);
    });
    std::shared_ptr<Context> context =
        ContextFactory::CreateRemoteAuthInvokerContext(authParam, param, contextCallback);
    IF_FALSE_LOGE_AND_RETURN_VAL(context != nullptr, BAD_CONTEXT_ID);
    contextCallback->SetCleaner(ContextPool::Cleaner(context));
    contextCallback->SetTraceRequestContextId(context->GetContextId());
    contextCallback->SetTraceAuthContextId(context->GetContextId());

    bool ret = ContextPool::Instance().Schedule(context);
    IF_FALSE_LOGE_AND_RETURN_VAL(ret, BAD_CONTEXT_ID);
    failGuard.Cancel();
    return context->GetContextId();
}

uint64_t UserAuthService::StartLocalRemoteAuthContext(Authentication::AuthenticationPara para,
    LocalRemoteAuthContextParam &localRemoteAuthContextParam, const std::shared_ptr<ContextCallback> &contextCallback)
{
    Attributes extraInfo;
    Common::IamScopeGuard failGuard([&contextCallback, &extraInfo]() {
        contextCallback->SetTraceAuthFinishReason("UserAuthService StartLocalRemoteAuthContext schedule context fail");
        contextCallback->OnResult(GENERAL_ERROR, extraInfo);
    });
    std::shared_ptr<Context> context = ContextFactory::CreateLocalRemoteAuthContext(para, localRemoteAuthContextParam,
        true, contextCallback);
    IF_FALSE_LOGE_AND_RETURN_VAL(context != nullptr, BAD_CONTEXT_ID);
    contextCallback->SetCleaner(ContextPool::Cleaner(context));
    contextCallback->SetTraceRequestContextId(context->GetContextId());
    contextCallback->SetTraceAuthContextId(context->GetContextId());

    bool ret = ContextPool::Instance().Schedule(context);
    IF_FALSE_LOGE_AND_RETURN_VAL(ret, BAD_CONTEXT_ID);
    failGuard.Cancel();
    return context->GetContextId();
}

int32_t UserAuthService::CheckAuthPermissionAndParam(AuthType authType, AuthTrustLevel authTrustLevel,
    const std::shared_ptr<ContextCallback> &contextCallback)
{
    if (!CheckAuthTrustLevel(authTrustLevel, authType)) {
        IAM_LOGE("authTrustLevel is not in correct range");
        return NotifyAuthFail(contextCallback, TRUST_LEVEL_NOT_SUPPORT,
            "UserAuthService AuthUser CheckAuthTrustLevel fail");
    }
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return NotifyAuthFail(contextCallback, CHECK_PERMISSION_FAILED,
            "UserAuthService AuthUser CheckPermission fail");
    }
    return SUCCESS;
}

int32_t UserAuthService::CheckSystemOnlyAuthParam(const IpcAuthParamInner &ipcAuthParamInner, bool hasRemoteAuthParam)
{
    bool isSudoNativeRootCaller = ipcAuthParamInner.authIntent == AuthIntent::SUDO_PIN_AUTH &&
        IpcCommon::IsCallingNativeRoot();
    bool hasSystemOnlyField = ipcAuthParamInner.hasAdditionalInfo ||
        !ipcAuthParamInner.tokenRedemptionSchedules.empty() ||
        ipcAuthParamInner.authIntent >= AuthIntent::QUESTION_AUTH || !ipcAuthParamInner.credentialIdList.empty() ||
        hasRemoteAuthParam;
    if (hasSystemOnlyField && !IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER) && !isSudoNativeRootCaller) {
        IAM_LOGE("system-only auth param rejected: not system caller nor sudo native root, "
            "hasAdditionalInfo:%{public}d, redemptionScheduleCount:%{public}zu, "
            "authIntent:%{public}d, credentialIdCount:%{public}zu, hasRemoteAuthParam:%{public}d",
            ipcAuthParamInner.hasAdditionalInfo,
            ipcAuthParamInner.tokenRedemptionSchedules.size(), ipcAuthParamInner.authIntent,
            ipcAuthParamInner.credentialIdList.size(), hasRemoteAuthParam);
        return CHECK_SYSTEM_APP_FAILED;
    }
    return SUCCESS;
}

int32_t UserAuthService::CheckAuthUserParam(const IpcAuthParamInner &ipcAuthParamInner,
    const AuthParamInner &authParam, const std::optional<RemoteAuthParam> &remoteAuthParam,
    const std::shared_ptr<ContextCallback> &contextCallback, Attributes &extraInfo)
{
    int32_t checkRet = CheckSystemOnlyAuthParam(ipcAuthParamInner, remoteAuthParam.has_value());
    if (checkRet != SUCCESS) {
        IAM_LOGE("CheckSystemOnlyAuthParam fail");
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthUser CheckSystemOnlyAuthParam fail");
        contextCallback->OnResult(checkRet, extraInfo);
        return checkRet;
    }
    if (authParam.additionalInfo.has_value() &&
        UserAuthHelper::GetUtf8CharCount(authParam.additionalInfo.value()) > static_cast<size_t>(ADDITIONAL_INFO_MAX)) {
        IAM_LOGE("additionalInfo is longer than ADDITIONAL_INFO_MAX");
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthUser additionalInfo too long");
        contextCallback->OnResult(INVALID_PARAMETERS, extraInfo);
        return INVALID_PARAMETERS;
    }
    checkRet = CheckTokenRedemptionScheduleConstraints(authParam, remoteAuthParam, contextCallback, extraInfo);
    if (checkRet != SUCCESS) {
        return checkRet;
    }
    if (!authParam.authTypes.empty()) {
        IAM_LOGE("authTypes must be empty for system user auth, typeCount:%{public}zu", authParam.authTypes.size());
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthUser authTypes not empty");
        contextCallback->OnResult(INVALID_PARAMETERS, extraInfo);
        return INVALID_PARAMETERS;
    }
    return SUCCESS;
}

int32_t UserAuthService::StartAuthUser(AuthParamInner &authParam, std::optional<RemoteAuthParam> &remoteAuthParam,
    Authentication::AuthenticationPara &para, std::shared_ptr<ContextCallback> &contextCallback, uint64_t &contextId)
{
    Attributes extraInfo;
    if (!remoteAuthParam.has_value()) {
        bool needSubscribeAppState = !IpcCommon::CheckPermission(*this, USER_AUTH_FROM_BACKGROUND);
        contextId = StartAuthContext(INNER_API_VERSION_10000, para, contextCallback, needSubscribeAppState);
        if (contextId == BAD_CONTEXT_ID) {
            IAM_LOGE("StartAuthContext fail");
            return GENERAL_ERROR;
        }
        return SUCCESS;
    }

    ResultCode failReason = GENERAL_ERROR;
    contextId = AuthRemoteUser(authParam, para, remoteAuthParam.value(), contextCallback, failReason);
    if (contextId == BAD_CONTEXT_ID) {
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthRemoteUser fail");
        contextCallback->OnResult(failReason, extraInfo);
        return failReason;
    }

    IAM_LOGI("success");
    return SUCCESS;
}

int32_t UserAuthService::AuthUser(const IpcAuthParamInner &ipcAuthParamInner,
    const IpcRemoteAuthParam &ipcRemoteAuthParam, const sptr<IIamCallback> &userAuthCallback,
    uint64_t &contextId)
{
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    contextId = BAD_CONTEXT_ID;
    Attributes extraInfo;
    auto contextCallback = GetAuthContextCallback(INNER_API_VERSION_10000, ipcAuthParamInner.challenge,
        static_cast<AuthType>(ipcAuthParamInner.authType),
        static_cast<AuthTrustLevel>(ipcAuthParamInner.authTrustLevel), userAuthCallback);
    if (contextCallback == nullptr) {
        IAM_LOGE("contextCallback is nullptr");
        return GENERAL_ERROR;
    }
    contextCallback->SetTraceIsRemoteAuth(ipcRemoteAuthParam.isHasRemoteAuthParam);
    contextCallback->SetTraceUserId(ipcAuthParamInner.userId);
    contextCallback->SetTraceAuthIntent(ipcAuthParamInner.authIntent);
    if (ipcAuthParamInner.tokenRedemptionSchedules.size() > MAX_REDEMPTION_SCHEDULE_COUNT) {
        std::string errorDesc;
        int32_t checkRet = UserAuthHelper::CheckRedemptionScheduleCount(
            ipcAuthParamInner.tokenRedemptionSchedules.size(), errorDesc);
        contextCallback->SetTraceAuthFinishReason(
            "UserAuthService AuthUser tokenRedemptionSchedules count exceed");
        contextCallback->OnResult(checkRet, extraInfo);
        return checkRet;
    }
    AuthParamInner authParam = {};
    std::optional<RemoteAuthParam> remoteAuthParam = std::nullopt;
    InitAuthParam(ipcAuthParamInner, authParam);
    InitRemoteAuthParam(ipcRemoteAuthParam, remoteAuthParam);
    IAM_LOGI("start, %{public}s", GetAuthParamStr(authParam, remoteAuthParam).c_str());
    if (!authParam.tokenRedemptionSchedules.empty()) {
        contextCallback->SetTraceRedemptionSchedules(authParam.tokenRedemptionSchedules);
    }
    int32_t checkRet = CheckAuthUserParam(ipcAuthParamInner, authParam, remoteAuthParam, contextCallback, extraInfo);
    if (checkRet != SUCCESS) {
        return checkRet;
    }
    Authentication::AuthenticationPara para = {};
    checkRet = FillAuthenticationPara(authParam, para, contextCallback, extraInfo);
    if (checkRet != SUCCESS) {
        return checkRet;
    }
    if (authParam.authIntent == AuthIntent::SUDO_PIN_AUTH) {
        return StartSudoAuthUser(authParam, remoteAuthParam, para, contextCallback, contextId);
    }
    return StartAuthUser(authParam, remoteAuthParam, para, contextCallback, contextId);
}

int32_t UserAuthService::FillAuthenticationPara(const AuthParamInner &authParam,
    Authentication::AuthenticationPara &para, const std::shared_ptr<ContextCallback> &contextCallback,
    Attributes &extraInfo)
{
    if ((!IpcCommon::GetCallerName(*this, para.callerName, para.callerType))) {
        IAM_LOGE("get caller name fail");
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthUser GetCallerName fail");
        contextCallback->OnResult(GENERAL_ERROR, extraInfo);
        return GENERAL_ERROR;
    }
    contextCallback->SetTraceCallerName(para.callerName);
    contextCallback->SetTraceCallerType(para.callerType);
    int32_t checkRet = CheckAuthPermissionAndParam(authParam.authType, authParam.authTrustLevel, contextCallback);
    if (checkRet != SUCCESS) {
        return checkRet;
    }
    para.tokenId = IpcCommon::GetAccessTokenId(*this);
    if (authParam.userId == INVALID_USER_ID) {
        para.userId = INVALID_USER_ID;
        if (IpcCommon::GetCallingUserId(*this, para.userId) != SUCCESS) {
            IAM_LOGE("get callingUserId fail");
            contextCallback->SetTraceAuthFinishReason("UserAuthService AuthUser GetCallingUserId fail");
            contextCallback->OnResult(GENERAL_ERROR, extraInfo);
            return GENERAL_ERROR;
        }
    } else {
        para.userId = authParam.userId;
    }
    para.authType = authParam.authType;
    para.atl = authParam.authTrustLevel;
    para.challenge = authParam.challenge;
    para.endAfterFirstFail = false;
    para.sdkVersion = INNER_API_VERSION_10000;
    para.authIntent = authParam.authIntent;
    para.skipLockedBiometricAuth = authParam.skipLockedBiometricAuth;
    para.credentialIdList = authParam.credentialIdList;
    para.isOsAccountVerified = IpcCommon::IsOsAccountVerified(para.userId);
    para.tokenRedemptionSchedules = authParam.tokenRedemptionSchedules;
    para.additionalInfo = authParam.additionalInfo.value_or("");
    return SUCCESS;
}

int32_t UserAuthService::StartSudoAuthUser(const AuthParamInner &authParam,
    const std::optional<RemoteAuthParam> &remoteAuthParam, const Authentication::AuthenticationPara &para,
    const std::shared_ptr<ContextCallback> &contextCallback, uint64_t &contextId)
{
    Attributes extraInfo;
    if (!IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER) && !IpcCommon::IsCallingNativeRoot()) {
        IAM_LOGE("sudo auth is only allowed for system app or SA caller, callerType:%{public}d",
            IpcCommon::GetDirectCallerType(*this));
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthUser sudo caller check fail");
        contextCallback->OnResult(CHECK_PERMISSION_FAILED, extraInfo);
        return CHECK_PERMISSION_FAILED;
    }
    int32_t sudoCheckRet = CheckSudoAuthParam(authParam, remoteAuthParam);
    if (sudoCheckRet != SUCCESS) {
        IAM_LOGE("check sudo auth param fail");
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthUser CheckSudoAuthParam fail");
        contextCallback->OnResult(sudoCheckRet, extraInfo);
        return sudoCheckRet;
    }
    contextId = StartSudoAuthContext(authParam, para, contextCallback);
    return contextId == BAD_CONTEXT_ID ? GENERAL_ERROR : SUCCESS;
}

int32_t UserAuthService::CheckSudoAuthParam(const AuthParamInner &authParam,
    const std::optional<RemoteAuthParam> &remoteAuthParam)
{
    if (remoteAuthParam.has_value()) {
        IAM_LOGE("sudo auth does not accept remote param");
        return INVALID_PARAMETERS;
    }
    if (authParam.authType != AuthType::PIN) {
        IAM_LOGE("sudo auth only supports pin, authType: %{public}d", static_cast<int32_t>(authParam.authType));
        return INVALID_PARAMETERS;
    }
    if (!authParam.additionalInfo.has_value() || authParam.additionalInfo->empty()) {
        IAM_LOGE("sudo additionalInfo is empty");
        return INVALID_PARAMETERS;
    }
    if (authParam.reuseUnlockResult.isReuse) {
        IAM_LOGE("sudo auth does not accept reuseUnlockResult");
        return INVALID_PARAMETERS;
    }
    return SUCCESS;
}

ContextFactory::SudoAuthContextPara UserAuthService::BuildSudoContextPara(const AuthParamInner &authParam,
    const Authentication::AuthenticationPara &para)
{
    ContextFactory::SudoAuthContextPara sudoPara = {};
    sudoPara.userId = para.userId;
    sudoPara.tokenId = para.tokenId;
    sudoPara.sdkVersion = para.sdkVersion;
    sudoPara.callerType = para.callerType;
    sudoPara.callerName = para.callerName;
    sudoPara.challenge = para.challenge;
    sudoPara.atl = para.atl;
    sudoPara.additionalInfo = authParam.additionalInfo.value_or("");
    sudoPara.isOsAccountVerified = para.isOsAccountVerified;
    sudoPara.needSubscribeAppState = !IpcCommon::CheckPermission(*this, USER_AUTH_FROM_BACKGROUND);
    return sudoPara;
}

uint64_t UserAuthService::StartSudoAuthContext(const AuthParamInner &authParam,
    const Authentication::AuthenticationPara &para, const std::shared_ptr<ContextCallback> &contextCallback)
{
    IAM_LOGI("start sudo auth context, userId: %{public}d, atl: %{public}d", para.userId, para.atl);
    auto sudoPara = BuildSudoContextPara(authParam, para);
    auto context = ContextFactory::CreateSudoAuthContext(sudoPara, contextCallback);
    Attributes extraInfo;
    Common::IamScopeGuard failGuard([&contextCallback, &extraInfo]() {
        contextCallback->SetTraceAuthFinishReason("UserAuthService StartSudoAuthContext schedule context fail");
        contextCallback->OnResult(GENERAL_ERROR, extraInfo);
    });
    IF_FALSE_LOGE_AND_RETURN_VAL(context != nullptr, BAD_CONTEXT_ID);
    contextCallback->SetTraceRequestContextId(context->GetContextId());
    contextCallback->SetTraceAuthContextId(context->GetContextId());
    contextCallback->SetCleaner(ContextPool::Cleaner(context));

    bool ret = ContextPool::Instance().Schedule(context);
    IF_FALSE_LOGE_AND_RETURN_VAL(ret, BAD_CONTEXT_ID);
    failGuard.Cancel();
    return context->GetContextId();
}

int32_t UserAuthService::DoPrepareRemoteAuth(const std::string &networkId)
{
    IAM_LOGI("start");

    std::string udid;
    bool getUdidRet = DeviceManagerUtil::GetInstance().GetUdidByNetworkId(networkId, udid);
    IF_FALSE_LOGE_AND_RETURN_VAL(getUdidRet, GENERAL_ERROR);

    int32_t ret = GetUserAuthEngine().PrepareRemoteAuth(udid);
    if (ret == DEVICE_CAPABILITY_NOT_SUPPORT || ret == REMOTE_DEVICE_CONNECTION_FAIL) {
        IAM_LOGE("prepare remote auth failed, ret: %{public}d", ret);
        return ret;
    }
    IF_FALSE_LOGE_AND_RETURN_VAL(ret == SUCCESS, GENERAL_ERROR);

    IAM_LOGI("success");
    return SUCCESS;
}

int32_t UserAuthService::PrepareRemoteAuthInner(const std::string &networkId,
    const sptr<IIamCallback> &callback)
{
    if (networkId.empty()) {
        IAM_LOGE("networkId is empty");
        return INVALID_PARAMETERS;
    }

    if (callback == nullptr) {
        IAM_LOGE("callback is nullptr");
        return INVALID_PARAMETERS;
    }

    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }

    auto handler = ThreadHandler::GetSingleThreadInstance();
    IF_FALSE_LOGE_AND_RETURN_VAL(handler != nullptr, GENERAL_ERROR);

    handler->PostTask([networkId, callback]() {
        Attributes attr;

        auto service = UserAuthService::GetInstance();
        if (service == nullptr) {
            IAM_LOGE("service is nullptr");
            callback->OnResult(GENERAL_ERROR, attr.Serialize());
            return;
        }

        int32_t ret = service->DoPrepareRemoteAuth(networkId);
        if (ret != SUCCESS) {
            IAM_LOGE("failed to prepare remote auth");
        }

        callback->OnResult(ret, attr.Serialize());
    });

    return SUCCESS;
}

int32_t UserAuthService::PrepareRemoteAuth(const std::string &networkId,
    const sptr<IIamCallback> &callback)
{
    IAM_LOGI("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    if (callback == nullptr) {
        IAM_LOGE("callback is nullptr");
        return INVALID_PARAMETERS;
    }

    int32_t ret = PrepareRemoteAuthInner(networkId, callback);
    if (ret != SUCCESS) {
        IAM_LOGE("failed to prepare remote auth");
        Attributes attr;
        callback->OnResult(ret, attr.Serialize());
    }

    IAM_LOGI("end");
    return SUCCESS;
}

bool UserAuthService::ProcessAuthParamForRemoteAuth(AuthParamInner &authParam, Authentication::AuthenticationPara &para,
    RemoteAuthParam &remoteAuthParam, std::string &localNetworkId)
{
    if (para.authType != PIN) {
        IAM_LOGE("remote auth only support pin auth");
        return false;
    }

    bool completeRet = CompleteRemoteAuthParam(remoteAuthParam, localNetworkId);
    if (!completeRet) {
        IAM_LOGE("failed to complete remote auth param");
        return false;
    }

    if (remoteAuthParam.collectorTokenId.has_value()) {
        para.collectorTokenId = remoteAuthParam.collectorTokenId.value();
    } else {
        para.collectorTokenId = para.tokenId;
    }

    return true;
}

uint64_t UserAuthService::AuthRemoteUser(AuthParamInner &authParam, Authentication::AuthenticationPara &para,
    RemoteAuthParam &remoteAuthParam, const std::shared_ptr<ContextCallback> &contextCallback, ResultCode &failReason)
{
    IAM_LOGI("start");

    std::string localNetworkId;
    if (!DeviceManagerUtil::GetInstance().GetLocalDeviceNetWorkId(localNetworkId)) {
        IAM_LOGE("failed to get local network id");
        failReason = GENERAL_ERROR;
        return BAD_CONTEXT_ID;
    }

    if (!ProcessAuthParamForRemoteAuth(authParam, para, remoteAuthParam, localNetworkId)) {
        IAM_LOGE("failed to check remote auth param");
        failReason = INVALID_PARAMETERS;
        return BAD_CONTEXT_ID;
    }

    failReason = GENERAL_ERROR;

    if (remoteAuthParam.verifierNetworkId.value() == localNetworkId &&
        remoteAuthParam.collectorNetworkId.value() == localNetworkId) {
        IAM_LOGI("verifierNetworkId and collectorNetworkId are both local, start local remote auth");
        LocalRemoteAuthContextParam localRemoteAuthContextParam = {};
        localRemoteAuthContextParam.collectorNetworkId = remoteAuthParam.collectorNetworkId.value();
        return StartLocalRemoteAuthContext(para, localRemoteAuthContextParam, contextCallback);
    }

    if (remoteAuthParam.collectorNetworkId.value() == localNetworkId) {
        RemoteAuthInvokerContextParam remoteAuthInvokerContextParam = {};
        remoteAuthInvokerContextParam.verifierNetworkId = remoteAuthParam.verifierNetworkId.value();
        remoteAuthInvokerContextParam.collectorNetworkId = remoteAuthParam.collectorNetworkId.value();
        remoteAuthInvokerContextParam.tokenId = para.tokenId;
        remoteAuthInvokerContextParam.collectorTokenId = para.collectorTokenId;
        remoteAuthInvokerContextParam.callerName = para.callerName;
        remoteAuthInvokerContextParam.callerType = para.callerType;
        IAM_LOGI("start remote auth invoker context");
        return StartRemoteAuthInvokerContext(authParam, remoteAuthInvokerContextParam, contextCallback);
    }

    RemoteAuthContextParam remoteAuthContextParam = {};
    remoteAuthContextParam.authType = authParam.authType;
    remoteAuthContextParam.collectorNetworkId = remoteAuthParam.collectorNetworkId.value();
    remoteAuthContextParam.executorInfoMsg = {};
    int32_t dummyLastError = 0;
    IAM_LOGI("start remote auth context");
    return RemoteAuthService::GetInstance().StartRemoteAuthContext(
        para, remoteAuthContextParam, contextCallback, dummyLastError);
}

int32_t UserAuthService::Identify(const std::vector<uint8_t> &challenge, int32_t authType,
    const sptr<IIamCallback> &userAuthCallback, uint64_t &contextId)
{
    IAM_LOGI("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    contextId = BAD_CONTEXT_ID;
    if (userAuthCallback == nullptr) {
        IAM_LOGE("callback is nullptr");
        return INVALID_PARAMETERS;
    }
    Attributes extraInfo;
    auto contextCallback = ContextCallback::NewInstance(userAuthCallback, TRACE_IDENTIFY);
    if (contextCallback == nullptr) {
        IAM_LOGE("failed to construct context callback");
        userAuthCallback->OnResult(GENERAL_ERROR, extraInfo.Serialize());
        return GENERAL_ERROR;
    }
    contextCallback->SetSystemApiCaller(IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER) ||
        IpcCommon::IsCallingNativeRoot());
    if (static_cast<AuthType>(authType) == PIN) {
        IAM_LOGE("type not support %{public}d", authType);
        return NotifyAuthFail(contextCallback, TYPE_NOT_SUPPORT, "UserAuthService Identify IsAuthTypeEnable fail");
    }
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        contextCallback->SetTraceAuthFinishReason("UserAuthService Identify CheckPermission fail");
        contextCallback->OnResult(CHECK_PERMISSION_FAILED, extraInfo);
        return CHECK_PERMISSION_FAILED;
    }

    Identification::IdentificationPara para = {};
    para.tokenId = IpcCommon::GetAccessTokenId(*this);
    para.authType = static_cast<AuthType>(authType);
    para.challenge = std::move(challenge);
    auto context = ContextFactory::CreateIdentifyContext(para, contextCallback);
    contextCallback->SetCleaner(ContextPool::Cleaner(context));
    if (!ContextPool::Instance().Schedule(context)) {
        IAM_LOGE("failed to schedule context");
        contextCallback->SetTraceAuthFinishReason("UserAuthService Identify schedule context fail");
        contextCallback->OnResult(GENERAL_ERROR, extraInfo);
        return GENERAL_ERROR;
    }

    contextId = context->GetContextId();
    return SUCCESS;
}

int32_t UserAuthService::CancelAuthOrIdentify(uint64_t contextId, int32_t cancelReason)
{
    IAM_LOGD("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    bool checkRet = !IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION) &&
        !IpcCommon::CheckPermission(*this, ACCESS_BIOMETRIC_PERMISSION);
    if (checkRet) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }
    auto context = ContextPool::Instance().Select(contextId).lock();
    if (context == nullptr) {
        IAM_LOGE("context not exist");
        return INVALID_CONTEXT_ID;
    }

    if (context->GetTokenId() != IpcCommon::GetAccessTokenId(*this)) {
        IAM_LOGE("failed to check tokenId");
        return CHECK_PERMISSION_FAILED;
    }

    if (cancelReason == CancelReason::MODAL_CREATE_ERROR || cancelReason == CancelReason::MODAL_RUN_ERROR) {
        IAM_LOGE("widget modal fault");
        UserIam::UserAuth::ReportSystemFault(Common::GetNowTimeString(), "AuthWidget");
    }

    ContextPool::Instance().Cancel(contextId);

    return SUCCESS;
}

int32_t UserAuthService::GetVersion(int32_t &version)
{
    IAM_LOGI("start");
    version = MINIMUM_VERSION;
    bool checkRet = !IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION) &&
        !IpcCommon::CheckPermission(*this, ACCESS_BIOMETRIC_PERMISSION);
    if (checkRet) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }
    version = CURRENT_VERSION;
    return SUCCESS;
}

int32_t UserAuthService::CheckAuthWidgetType(const std::vector<AuthType> &authType)
{
    if (authType.empty() || (authType.size() > MAX_AUTH_TYPE_SIZE)) {
        IAM_LOGE("invalid authType size:%{public}zu", authType.size());
        return INVALID_PARAMETERS;
    }
    const std::set<AuthType> WIDGET_AUTH_TYPE_VALID_SET = {AuthType::PIN, AuthType::FACE, AuthType::FINGERPRINT,
        AuthType::PRIVATE_PIN, AuthType::COMPANION_DEVICE};
    for (const auto &iter : authType) {
        if (WIDGET_AUTH_TYPE_VALID_SET.find(iter) == WIDGET_AUTH_TYPE_VALID_SET.end()) {
            IAM_LOGE("authType check fail:%{public}d", static_cast<int32_t>(iter));
            return TYPE_NOT_SUPPORT;
        }
    }
    std::set<AuthType> typeChecker(authType.begin(), authType.end());
    if (typeChecker.size() != authType.size()) {
        IAM_LOGE("duplicate auth type");
        return INVALID_PARAMETERS;
    }
    bool hasPin = false;
    bool hasPrivatePin = false;
    bool hasCompanionDevice = false;
    for (const auto &iter : authType) {
        if (iter == AuthType::PIN) {
            hasPin = true;
        } else if (iter == AuthType::PRIVATE_PIN) {
            hasPrivatePin = true;
        } else if (iter == AuthType::COMPANION_DEVICE) {
            hasCompanionDevice = true;
        }
    }
    if (hasPin && hasPrivatePin) {
        IAM_LOGE("pin and private pin not support");
        return INVALID_PARAMETERS;
    }
    if (hasCompanionDevice && (authType.size() != 1)) {
        IAM_LOGE("CompanionDevice cannot combine with other auth type, typeCount:%{public}zu", authType.size());
        return INVALID_PARAMETERS;
    }
    return SUCCESS;
}

bool UserAuthService::CheckAuthTypeOnly(
    const std::vector<AuthType> &checkedTypes, const std::set<AuthType> &onlyContainTypes)
{
    return std::all_of(checkedTypes.begin(), checkedTypes.end(), [&onlyContainTypes](AuthType type) {
        return onlyContainTypes.find(type) != onlyContainTypes.end();
        });
}

bool UserAuthService::CheckPrivatePinEnroll(const std::vector<AuthType> &authType, std::vector<AuthType> &validType)
{
    bool hasPrivatePin = false;
    for (auto &iter : authType) {
        if (iter == AuthType::PRIVATE_PIN) {
            hasPrivatePin = true;
            break;
        }
    }
    if (!hasPrivatePin) {
        return true;
    }
    const size_t sizeTwo = 2;
    bool hasFace = false;
    bool hasFinger = false;
    for (const auto &iter : validType) {
        if (iter == AuthType::FACE) {
            hasFace = true;
        } else if (iter == AuthType::FINGERPRINT) {
            hasFinger = true;
        }
    }
    if (validType.size() == sizeTwo && hasFace && hasFinger) {
        return false;
    }
    return true;
}

bool UserAuthService::CheckAuthWidgetInnerPermission(const ContextFactory::AuthWidgetContextPara &para)
{
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check ACCESS_USER_AUTH_INTERNAL_PERMISSION permission");
        return false;
    }
    return true;
}

bool UserAuthService::CheckAuthWidgetNorthPermission(const ContextFactory::AuthWidgetContextPara &para,
    bool isUserIdSpecified)
{
    if (IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGI("north widget auth with ACCESS_USER_AUTH_INTERNAL_PERMISSION");
        return true;
    }
    if (!IpcCommon::CheckPermission(*this, ACCESS_BIOMETRIC_PERMISSION)) {
        IAM_LOGE("failed to check ACCESS_BIOMETRIC_PERMISSION permission");
        return false;
    }
    bool isSystemApp = IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER);
    bool hasPrivatePin = false;
    for (auto &iter : para.authTypeList) {
        if (iter == AuthType::PRIVATE_PIN) {
            hasPrivatePin = true;
            break;
        }
    }
    if (hasPrivatePin && !isSystemApp) {
        IAM_LOGE("failed to check private pin permission");
        return false;
    }
    int32_t userId = INVALID_USER_ID;
    if (IpcCommon::GetCallingUserId(*this, userId) != SUCCESS) {
        IAM_LOGE("failed to get callingUserId");
        return false;
    }
    if (isUserIdSpecified && !isSystemApp) {
        IAM_LOGE("isUserIdSpecified without systemApp");
        return false;
    }
    if (para.userId != userId && para.userId != 0 && !isSystemApp) {
        IAM_LOGE("bad match userId :%{public}d, :%{public}d", para.userId, userId);
        return false;
    }
    if (para.isBackgroundApplication && (!IpcCommon::CheckPermission(*this, USER_AUTH_FROM_BACKGROUND))) {
        IAM_LOGE("failed to check USER_AUTH_FROM_BACKGROUND permission");
        return false;
    }
    return true;
}

int32_t UserAuthService::CheckAuthWidgetParam(const ContextFactory::AuthWidgetContextPara &para)
{
    if (para.widgetParam.navigationButtonText.empty()) {
        static const size_t authTypeTwo = 2;
        if ((para.authTypeList.size() == authTypeTwo) &&
            CheckAuthTypeOnly(para.authTypeList, {AuthType::FACE, AuthType::FINGERPRINT})) {
            IAM_LOGE("only face+finger not support");
            return INVALID_PARAMETERS;
        }
    }
    const size_t buttonTextMax = 60;
    if (UserAuthHelper::GetUtf8CharCount(para.widgetParam.navigationButtonText) > buttonTextMax) {
        IAM_LOGE("navigation button text is invalid");
        return INVALID_PARAMETERS;
    }
    if (para.widgetParam.title.empty() || UserAuthHelper::GetUtf8CharCount(para.widgetParam.title) > TITLE_MAX) {
        IAM_LOGE("title is invalid");
        return INVALID_PARAMETERS;
    }
    return SUCCESS;
}

int32_t UserAuthService::CheckAuthPermissionAndParam(const ContextFactory::AuthWidgetContextPara &para,
    bool isUserIdSpecified)
{
    if (para.credentialIdList.size() > MAX_USER_CREDENTIAL_SIZE) {
        IAM_LOGE("bad credentialIdList size:%{public}zu", para.credentialIdList.size());
        return INVALID_PARAMETERS;
    }
    int32_t checkRet = CheckWindowMode(para.widgetParam);
    if (checkRet != SUCCESS) {
        IAM_LOGE("CheckWindowMode failed");
        return checkRet;
    }
    bool permissionRet = false;
    if (para.sdkVersion >= INNER_API_VERSION_10000) {
        permissionRet = CheckAuthWidgetInnerPermission(para);
    } else {
        permissionRet = CheckAuthWidgetNorthPermission(para, isUserIdSpecified);
    }
    if (!permissionRet) {
        IAM_LOGE("CheckCallerPermission failed");
        return CHECK_PERMISSION_FAILED;
    }
    int32_t ret = CheckAuthWidgetType(para.authTypeList);
    if (ret != SUCCESS) {
        IAM_LOGE("CheckAuthWidgetType fail.");
        return ret;
    }
    if (!CheckAuthTrustLevel(para.atl, para.authTypeList)) {
        IAM_LOGE("authTrustLevel is not in correct range");
        return ResultCode::TRUST_LEVEL_NOT_SUPPORT;
    }

    return CheckAuthWidgetParam(para);
}

int32_t UserAuthService::CheckWindowMode(const WidgetParamInner &widgetParam)
{
    if (!IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER) &&
        (widgetParam.windowMode == WindowModeType::NONE_INTERRUPTION_DIALOG_BOX)) {
        IAM_LOGE("the caller is not a system application.");
        return CHECK_SYSTEM_APP_FAILED;
    }
    if (!IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER) &&
        (widgetParam.windowMode != WindowModeType::UNKNOWN_WINDOW_MODE)) {
        IAM_LOGE("normal app can't set window mode.");
        return INVALID_PARAMETERS;
    }
    return SUCCESS;
}

uint64_t UserAuthService::StartWidgetContext(const std::shared_ptr<ContextCallback> &contextCallback,
    ContextFactory::AuthWidgetContextPara &para, const sptr<IModalCallback> &modalCallback)
{
    HILOG_COMM_INFO("auth service start context useId: %{public}d, authType: %{public}d,"
        " atl: %{public}d, callerName: %{public}s, isBackgroundApplication %{public}d",
        para.userId, para.authTypeList[0], para.atl, para.callerName.c_str(), para.isBackgroundApplication);
    Attributes extraInfo;
    para.isOsAccountVerified = IpcCommon::IsOsAccountVerified(para.userId);
    if (para.widgetParam.windowMode == WindowModeType::UNKNOWN_WINDOW_MODE) {
        para.widgetParam.windowMode = WindowModeType::DIALOG_BOX;
    }
    sptr<IRemoteAuthCallback> remoteAuthCallback = nullptr;
    if (para.remoteTokenId.has_value()) {
        remoteAuthCallback =
            RemoteAuthCallbackManager::GetInstance().GetRemoteAuthCallback(para.remoteTokenId.value());
        if (remoteAuthCallback == nullptr) {
            IAM_LOGE("get remoteAuthCallback failed");
            contextCallback->SetTraceAuthFinishReason("UserAuthService GetRemoteAuthCallback fail");
            contextCallback->OnResult(ResultCode::GENERAL_ERROR, extraInfo);
            return BAD_CONTEXT_ID;
        }
        std::string callerName =
            RemoteAuthCallbackManager::GetInstance().GetRemoteAuthCallerName(para.remoteTokenId.value());
        if (!callerName.empty()) {
            para.remoteCallerName = callerName;
        }
    }

    Common::IamScopeGuard failGuard([&contextCallback, &extraInfo]() {
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthWidget schedule context fail");
        contextCallback->OnResult(ResultCode::GENERAL_ERROR, extraInfo);
    });
    auto context = ContextFactory::CreateWidgetContext(para, true, contextCallback, modalCallback, remoteAuthCallback);
    IF_FALSE_LOGE_AND_RETURN_VAL(context != nullptr, BAD_CONTEXT_ID);
    contextCallback->SetTraceRequestContextId(context->GetContextId());

    bool ret = ContextPool::Instance().Schedule(context);
    IF_FALSE_LOGE_AND_RETURN_VAL(ret, BAD_CONTEXT_ID);
    failGuard.Cancel();
    return context->GetContextId();
}

int32_t UserAuthService::CheckSkipLockedBiometricAuth(ContextFactory::AuthWidgetContextPara &para,
    std::vector<AuthType> &validType)
{
    if (validType.empty()) {
        IAM_LOGE("validType size is 0");
        return TYPE_NOT_SUPPORT;
    }
    for (auto iter = validType.begin(); iter != validType.end();) {
        AuthType type = *iter;
        ContextFactory::AuthProfile profile = {};
        int32_t ret = AuthWidgetHelper::GetUserAuthProfile(para.userId, type, profile,
            para.credentialIdList);
        if (ret != SUCCESS && ret != NOT_ENROLLED) {
            IAM_LOGE("get user auth profile failed, ret:%{public}d", ret);
            iter = validType.erase(iter);
            continue;
        }
        para.authProfileMap[type] = profile;
        if (para.skipLockedBiometricAuth && profile.remainTimes == 0 && type != AuthType::PIN &&
            type != AuthType::PRIVATE_PIN) {
            iter = validType.erase(iter);
            para.authProfileMap.erase(type);
        } else {
            ++iter;
        }
    }
    if (!para.widgetParam.navigationButtonText.empty()) {
        if (validType.empty()) {
            IAM_LOGE("validType size:%{public}zu, return cancel from widget", validType.size());
            return CANCELED_FROM_WIDGET;
        }
    }

    if (validType.empty()) {
        IAM_LOGE("validType is null, return lock");
        return LOCKED;
    }
    return SUCCESS;
}

std::vector<AuthType> UserAuthService::GetAuthTypesFromCredentialIds(const ContextFactory::AuthWidgetContextPara &para)
{
    if (para.credentialIdList.empty()) {
        return para.authTypeList;
    }

    auto credList = para.credentialIdList;
    std::sort(credList.begin(), credList.end());
    credList.erase(std::unique(credList.begin(), credList.end()), credList.end());

    std::vector<AuthType> authTypeList = {};
    for (auto credId : credList) {
        std::shared_ptr<CredentialInfoInterface> credInfo;
        int32_t ret = UserIdmDatabase::Instance().GetCredentialInfoById(credId, credInfo);
        if (ret != SUCCESS) {
            IAM_LOGE("GetCredentialInfoById failed, %{public}d", ret);
            continue;
        }
        authTypeList.push_back(credInfo->GetAuthType());
    }
    return authTypeList;
}

void UserAuthService::FilterFaceNotAvailable(ContextFactory::AuthWidgetContextPara &para,
    std::vector<AuthType> &validType)
{
    if (validType.size() == 1) {
        return;
    }
    auto faceIter = para.authProfileMap.find(AuthType::FACE);
    if (faceIter != para.authProfileMap.end() && faceIter->second.cameraStatus == CameraStatus::CAMERA_NOT_AVAILABLE) {
        validType.erase(std::remove(validType.begin(), validType.end(), AuthType::FACE), validType.end());
        para.authProfileMap.erase(AuthType::FACE);
    }
}

int32_t UserAuthService::CheckValidSolution(ContextFactory::AuthWidgetContextPara &para,
    std::vector<AuthType> &validType)
{
    std::vector<AuthType> authTypes = GetAuthTypesFromCredentialIds(para);
    int32_t ret = AuthWidgetHelper::CheckValidSolution(
        para.userId, authTypes, para.atl, validType);
    if (ret != SUCCESS) {
        IAM_LOGE("CheckValidSolution fail %{public}d", ret);
        return ret;
    }
    if (!para.widgetParam.navigationButtonText.empty() &&
        !CheckAuthTypeOnly(validType, {AuthType::FACE, AuthType::FINGERPRINT})) {
        IAM_LOGE("navigationButtonText check fail, validType.size:%{public}zu", validType.size());
        return INVALID_PARAMETERS;
    }
    if (para.widgetParam.windowMode == FULLSCREEN &&
        (CheckAuthTypeOnly(validType, {AuthType::FACE, AuthType::FINGERPRINT}))) {
        IAM_LOGE("Single fingerprint or single face does not support full screen");
        return INVALID_PARAMETERS;
    }
    if (!CheckPrivatePinEnroll(para.authTypeList, validType)) {
        IAM_LOGE("check privatePin enroll error");
        return INVALID_PARAMETERS;
    }
    if (!IpcCommon::IsOsAccountVerified(para.userId)) {
        IAM_LOGI("auth userId: %{public}u, biometric authentication has been filtered.", para.userId);
        validType.erase(std::remove_if(validType.begin(), validType.end(), [](AuthType authType) {
            return authType != AuthType::PIN && authType != AuthType::PRIVATE_PIN &&
                authType != AuthType::ENTERPRISE_ACCOUNT;
            }), validType.end());
    }
    return CheckSkipLockedBiometricAuth(para, validType);
}

int32_t UserAuthService::InitAuthWidgetContextPara(const IpcAuthParamInner &ipcAuthParam,
    const IpcWidgetParamInner &ipcWidgetParam,
    ContextFactory::AuthWidgetContextPara &para, ReuseUnlockResult &reuseUnlockResult)
{
    para.tokenId = IpcCommon::GetAccessTokenId(*this);
    static_cast<void>(IpcCommon::GetCallerName(*this, para.callerName, para.callerType));
    static_cast<void>(IpcCommon::GetCallingAppID(*this, para.callingAppID, para.callingAppIdentifier));

    para.authTypeList.resize(ipcAuthParam.authTypes.size());
    std::transform(ipcAuthParam.authTypes.begin(), ipcAuthParam.authTypes.end(),
        para.authTypeList.begin(), [](int32_t authType) {
        return static_cast<AuthType>(authType);
    });
    para.atl = static_cast<AuthTrustLevel>(ipcAuthParam.authTrustLevel);
    para.challenge = ipcAuthParam.challenge;
    para.skipLockedBiometricAuth = ipcAuthParam.skipLockedBiometricAuth;
    para.credentialIdList = ipcAuthParam.credentialIdList;
    para.authIntent = static_cast<AuthIntent>(ipcAuthParam.authIntent);
    if (ipcAuthParam.isHasRemoteTokenId) {
        para.remoteTokenId = ipcAuthParam.remoteTokenId;
    }
    para.widgetParam.title = ipcWidgetParam.title;
    para.widgetParam.navigationButtonText = ipcWidgetParam.navigationButtonText;
    para.widgetParam.windowMode = static_cast<WindowModeType>(ipcWidgetParam.windowMode);
    para.widgetParam.hasContext = ipcWidgetParam.hasContext;

    reuseUnlockResult.isReuse = ipcAuthParam.reuseUnlockResult.isReuse;
    reuseUnlockResult.reuseMode = static_cast<ReuseMode>(ipcAuthParam.reuseUnlockResult.reuseMode);
    reuseUnlockResult.reuseDuration = ipcAuthParam.reuseUnlockResult.reuseDuration;

    if (para.sdkVersion < INNER_API_VERSION_10000 && para.callerType == Security::AccessToken::TOKEN_HAP &&
        (!IpcCommon::CheckForegroundApplication(para.callerName))) {
        IAM_LOGI("caller is treated as background, bundleName:%{public}s, sdkVersion:%{public}d",
            para.callerName.c_str(), para.sdkVersion);
        para.isBackgroundApplication = true;
    }

    if (IpcCommon::CheckPermission(*this, ENTERPRISE_MANAGE_SECURITY)) {
        IAM_LOGI("caller has enterprise manage security permission");
        para.callerPermissions |= ENG_CALLER_PERM_ENTERPRISE_MANAGE_SECURITY;
    }

    if (ipcAuthParam.isUserIdSpecified) {
        para.userId = ipcAuthParam.userId;
    } else {
        if (IpcCommon::GetCallingUserId(*this, para.userId) != SUCCESS) {
            IAM_LOGE("get callingUserId failed");
            return GENERAL_ERROR;
        }
    }
    return SUCCESS;
}

void UserAuthService::SetAuthWidgetContextTrace(const ContextFactory::AuthWidgetContextPara &para,
    const ReuseUnlockResult &reuseUnlockResult, const std::shared_ptr<ContextCallback> &contextCallback)
{
    contextCallback->SetTraceUserId(para.userId);
    contextCallback->SetTraceCallerName(para.callerName);
    contextCallback->SetTraceCallerType(para.callerType);
    contextCallback->SetTraceSdkVersion(para.sdkVersion);
    contextCallback->SetTraceAuthTrustLevel(para.atl);
    uint32_t authWidgetType = 0;
    for (const auto authType : para.authTypeList) {
        authWidgetType |= static_cast<uint32_t>(authType);
    }
    static const uint32_t bitWindowMode = 0x40000000;
    if (para.widgetParam.windowMode == FULLSCREEN) {
        authWidgetType |= bitWindowMode;
    }
    static const uint32_t bitNavigation = 0x80000000;
    if (!para.widgetParam.navigationButtonText.empty()) {
        authWidgetType |= bitNavigation;
    }
    IAM_LOGI("SetTraceAuthWidgetType %{public}08x", authWidgetType);
    contextCallback->SetTraceAuthWidgetType(authWidgetType);
    uint32_t traceReuseMode = 0;
    uint64_t traceReuseDuration = 0;
    if (reuseUnlockResult.isReuse) {
        traceReuseMode = reuseUnlockResult.reuseMode;
        traceReuseDuration = reuseUnlockResult.reuseDuration;
    }
    contextCallback->SetTraceReuseUnlockResultMode(traceReuseMode);
    contextCallback->SetTraceReuseUnlockResultDuration(traceReuseDuration);
    contextCallback->SetTraceIsBackgroundApplication(para.isBackgroundApplication);
}

int32_t UserAuthService::ProcessPinExpired(int32_t ret, std::vector<AuthType> &validType,
    ContextFactory::AuthWidgetContextPara &para)
{
    if (ret != PIN_EXPIRED) {
        return SUCCESS;
    }
    para.isPinExpired = true;
    bool hasPrivatePin = false;
    for (auto &iter : para.authTypeList) {
        if (iter == AuthType::PRIVATE_PIN) {
            hasPrivatePin = true;
            break;
        }
    }
    AuthType pinType = AuthType::PIN;
    if (hasPrivatePin) {
        validType.clear();
        validType.emplace_back(AuthType::PRIVATE_PIN);
        pinType = AuthType::PRIVATE_PIN;
    } else {
        validType.emplace_back(AuthType::PIN);
    }
    if (para.authProfileMap.find(pinType) != para.authProfileMap.end()) {
        return SUCCESS;
    }
    ContextFactory::AuthProfile profile = {};
    int32_t queryRet = AuthWidgetHelper::GetUserAuthProfile(para.userId, pinType, profile,
        para.credentialIdList);
    if (queryRet != SUCCESS && queryRet != NOT_ENROLLED) {
        IAM_LOGE("ProcessPinExpired get user auth profile failed, pinType:%{public}d, ret:%{public}d",
            static_cast<int32_t>(pinType), queryRet);
        return GENERAL_ERROR;
    }
    para.authProfileMap[pinType] = profile;
    return SUCCESS;
}

int32_t UserAuthService::StartAuthWidget(ContextFactory::AuthWidgetContextPara &para,
    std::shared_ptr<ContextCallback> &contextCallback, const sptr<IModalCallback> &modalCallback,
    uint64_t &contextId)
{
    IAM_LOGI("start");
    Attributes extraInfo;
    std::vector<AuthType> validType;
    int32_t checkRet = CheckValidSolution(para, validType);
    if (checkRet != SUCCESS && checkRet != PIN_EXPIRED) {
        IAM_LOGE("check valid solution failed");
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthWidget CheckValidSolution fail");
        contextCallback->OnResult(checkRet, extraInfo);
        return checkRet;
    }
    int32_t pinExpiredRet = ProcessPinExpired(checkRet, validType, para);
    if (pinExpiredRet != SUCCESS) {
        IAM_LOGE("process pin expired failed");
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthWidget ProcessPinExpired fail");
        contextCallback->OnResult(pinExpiredRet, extraInfo);
        return pinExpiredRet;
    }
    FilterFaceNotAvailable(para, validType);
    para.authTypeList = std::move(validType);

    contextId = StartWidgetContext(contextCallback, para, modalCallback);
    if (contextId == BAD_CONTEXT_ID) {
        IAM_LOGE("StartWidgetContext fail");
        return GENERAL_ERROR;
    }
    return SUCCESS;
}

int32_t UserAuthService::AuthWidget(int32_t apiVersion, const IpcAuthParamInner &ipcAuthParam,
    const IpcWidgetParamInner &ipcWidgetParam, const sptr<IIamCallback> &userAuthCallback,
    const sptr<IModalCallback> &modalCallback, uint64_t &contextId)
{
    IAM_LOGI("start %{public}d authTrustLevel:%{public}u", apiVersion, ipcAuthParam.authTrustLevel);
    IF_FALSE_LOGE_AND_RETURN_VAL(userAuthCallback != nullptr, INVALID_PARAMETERS);
    Attributes extraInfo = {};
    auto contextCallback = ContextCallback::NewInstance(userAuthCallback, TRACE_AUTH_USER_BEHAVIOR);
    if (contextCallback == nullptr) {
        IAM_LOGE("failed to construct context callback");
        userAuthCallback->OnResult(ResultCode::GENERAL_ERROR, extraInfo.Serialize());
        return GENERAL_ERROR;
    }
    contextCallback->SetSystemApiCaller(IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER) ||
        IpcCommon::IsCallingNativeRoot());
    contextCallback->SetTraceAuthIntent(ipcAuthParam.authIntent);

    ContextFactory::AuthWidgetContextPara para = {};
    para.sdkVersion = apiVersion;
    ReuseUnlockResult reuseUnlockResult = {};
    int32_t checkRet = InitAuthWidgetContextPara(ipcAuthParam, ipcWidgetParam, para, reuseUnlockResult);
    SetAuthWidgetContextTrace(para, reuseUnlockResult, contextCallback);
    if (checkRet != SUCCESS) {
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthWidget InitAuthWidgetContextPara fail");
        contextCallback->OnResult(checkRet, extraInfo);
        return checkRet;
    }

    checkRet = CheckSystemOnlyAuthParam(ipcAuthParam);
    if (checkRet != SUCCESS) {
        IAM_LOGE("CheckSystemOnlyAuthParam fail");
        return NotifyAuthFail(contextCallback, checkRet, "UserAuthService AuthWidget CheckSystemOnlyAuthParam fail");
    }
    if (!ipcAuthParam.tokenRedemptionSchedules.empty()) {
        IAM_LOGE("tokenRedemptionSchedules is not supported by widget auth");
        return NotifyAuthFail(contextCallback, INVALID_PARAMETERS,
            "UserAuthService AuthWidget tokenRedemptionSchedules not supported");
    }

    checkRet = CheckAuthPermissionAndParam(para, ipcAuthParam.isUserIdSpecified);
    if (checkRet != SUCCESS) {
        IAM_LOGE("check permission and auth widget param failed");
        return NotifyAuthFail(contextCallback, checkRet, "UserAuthService AuthWidget CheckAuthPermissionAndParam fail");
    }

    if (AuthWidgetHelper::CheckReuseUnlockResult(para, reuseUnlockResult, extraInfo) == SUCCESS) {
        IAM_LOGE("check reuse unlock result success");
        contextCallback->SetTraceAuthFinishReason("UserAuthService AuthWidget CheckReuseUnlockResult success");
        contextCallback->OnResult(SUCCESS, extraInfo);
        contextId = REUSE_AUTH_RESULT_CONTEXT_ID;
        return SUCCESS;
    }

    return StartAuthWidget(para, contextCallback, modalCallback, contextId);
}

int32_t UserAuthService::Notice(int32_t noticeType, const std::string &eventData)
{
    IAM_LOGD("start");
    if (!IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER)) {
        IAM_LOGE("the caller is not a system application");
        return ResultCode::CHECK_SYSTEM_APP_FAILED;
    }

    if (!IpcCommon::CheckPermission(*this, SUPPORT_USER_AUTH)) {
        IAM_LOGE("failed to check permission");
        return ResultCode::CHECK_PERMISSION_FAILED;
    }
    return WidgetClient::GetInstance().OnNotice(static_cast<NoticeType>(noticeType), eventData);
}

int32_t UserAuthService::RegisterWidgetCallback(int32_t version, const sptr<IWidgetCallback> &widgetCallback)
{
    if (!IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER)) {
        IAM_LOGE("the caller is not a system application");
        return ResultCode::CHECK_SYSTEM_APP_FAILED;
    }

    if (!IpcCommon::CheckPermission(*this, SUPPORT_USER_AUTH)) {
        IAM_LOGE("CheckPermission failed, no permission");
        return ResultCode::CHECK_PERMISSION_FAILED;
    }

    uint32_t tokenId = IpcCommon::GetTokenId(*this);
    IAM_LOGE("RegisterWidgetCallback tokenId %{public}s", GET_MASKED_STRING(tokenId).c_str());

    int32_t curVersion = std::stoi(NOTICE_VERSION_STR);
    if (version != curVersion) {
        return ResultCode::INVALID_PARAMETERS;
    }
    if (widgetCallback == nullptr) {
        IAM_LOGE("callback is nullptr");
        return ResultCode::INVALID_PARAMETERS;
    }
    WidgetClient::GetInstance().SetWidgetCallback(widgetCallback);
    WidgetClient::GetInstance().SetAuthTokenId(tokenId);
    return ResultCode::SUCCESS;
}

int32_t UserAuthService::GetEnrolledStateImpl(int32_t apiVersion, int32_t authType,
    IpcEnrolledState &ipcEnrolledState)
{
    IAM_LOGD("start");
    if (!IpcCommon::CheckPermission(*this, ACCESS_BIOMETRIC_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }

    if (apiVersion < API_VERSION_12) {
        IAM_LOGE("failed to check apiVersion");
        return TYPE_NOT_SUPPORT;
    }

    int32_t userId = INVALID_USER_ID;
    if (IpcCommon::GetCallingUserId(*this, userId) != SUCCESS) {
        IAM_LOGE("failed to get callingUserId");
        return GENERAL_ERROR;
    }

    EngEnrolledState hdiEnrolledState = {};
    int32_t result = GetUserAuthEngine().GetEnrolledState(userId, static_cast<AuthType>(authType), hdiEnrolledState);
    if (result == NOT_ENROLLED) {
        IAM_LOGI("credential is not enrolled, userId:%{public}d authType:%{public}d", userId, authType);
        return result;
    }
    if (result != SUCCESS) {
        IAM_LOGE("failed to get enrolled state,userId:%{public}d authType:%{public}d", userId, authType);
        return result;
    }
    ipcEnrolledState.credentialCount = hdiEnrolledState.credentialCount;
    ipcEnrolledState.credentialDigest = hdiEnrolledState.credentialDigest;
    if (apiVersion < INNER_API_VERSION_10000) {
        ipcEnrolledState.credentialDigest = hdiEnrolledState.credentialDigest & UINT16_MAX;
    }
    return SUCCESS;
}

int32_t UserAuthService::GetEnrolledState(int32_t apiVersion, int32_t authType,
    IpcEnrolledState &ipcEnrolledState, int32_t &funcResult)
{
    IAM_LOGI("start");
    funcResult = GetEnrolledStateImpl(apiVersion, authType, ipcEnrolledState);
    return SUCCESS;
}

int32_t UserAuthService::GetAuthLockState(int32_t authType,
    const sptr<IGetExecutorPropertyCallback> &getExecutorPropertyCallback)
{
    IAM_LOGD("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    IF_FALSE_LOGE_AND_RETURN_VAL(getExecutorPropertyCallback != nullptr, INVALID_PARAMETERS);
    Attributes values;
    if (!IpcCommon::CheckPermission(*this, ACCESS_BIOMETRIC_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        getExecutorPropertyCallback->OnGetExecutorPropertyResult(CHECK_PERMISSION_FAILED, values.Serialize());
        return SUCCESS;
    }

    int32_t userId = INVALID_USER_ID;
    if (IpcCommon::GetCallingUserId(*this, userId) != SUCCESS) {
        IAM_LOGE("failed to get callingUserId");
        getExecutorPropertyCallback->OnGetExecutorPropertyResult(GENERAL_ERROR, values.Serialize());
        return SUCCESS;
    }

    std::vector<Attributes::AttributeKey> attrKeys;
    attrKeys.push_back(Attributes::ATTR_REMAIN_TIMES);
    attrKeys.push_back(Attributes::ATTR_FREEZING_TIME);

    return GetPropertyHelper(userId, AuthType(authType), attrKeys, getExecutorPropertyCallback);
}

int32_t UserAuthService::RegistUserAuthSuccessEventListener(const sptr<IEventListenerCallback> &listener)
{
    IAM_LOGI("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    IF_FALSE_LOGE_AND_RETURN_VAL(listener != nullptr, INVALID_PARAMETERS);

    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }

    int32_t result = AuthEventListenerManager::GetInstance().RegistEventListener(listener);
    if (result != SUCCESS) {
        IAM_LOGE("failed to regist auth event listener");
        return result;
    }

    return SUCCESS;
}

int32_t UserAuthService::UnRegistUserAuthSuccessEventListener(const sptr<IEventListenerCallback> &listener)
{
    IAM_LOGI("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    IF_FALSE_LOGE_AND_RETURN_VAL(listener != nullptr, INVALID_PARAMETERS);

    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }

    int32_t result = AuthEventListenerManager::GetInstance().UnRegistEventListener(listener);
    if (result != SUCCESS) {
        IAM_LOGE("failed to unregist auth event listener");
        return result;
    }

    return SUCCESS;
}

int32_t UserAuthService::CheckUserRecognitionCapability(int32_t &checkResult)
{
    IAM_LOGI("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        checkResult = CHECK_PERMISSION_FAILED;
        return SUCCESS;
    }
    if ((GetUserAuthEngine().GetCapability() & EngineCapability::SUPPORT_USER_RECOGNITION) == 0) {
        IAM_LOGI("user recognition is not supported on this device");
        checkResult = DEVICE_CAPABILITY_NOT_SUPPORT;
        return SUCCESS;
    }
    checkResult = SUCCESS;
    return SUCCESS;
}

int32_t UserAuthService::GetUserRecognitionResult(IpcUserRecognitionResult &result, int32_t &funcResult)
{
    IAM_LOGI("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        funcResult = CHECK_PERMISSION_FAILED;
        return SUCCESS;
    }
    if ((GetUserAuthEngine().GetCapability() & EngineCapability::SUPPORT_USER_RECOGNITION) == 0) {
        IAM_LOGI("user recognition is not supported on this device");
        funcResult = DEVICE_CAPABILITY_NOT_SUPPORT;
        return SUCCESS;
    }
    result = GetUserRecognitionStateManager().GetCachedUserRecognitionResult();
    funcResult = SUCCESS;
    return SUCCESS;
}

int32_t UserAuthService::RegisterUserRecognitionEventListener(const sptr<IUserRecognitionCallback> &listener)
{
    IAM_LOGI("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    IF_FALSE_LOGE_AND_RETURN_VAL(listener != nullptr, INVALID_PARAMETERS);
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }
    if ((GetUserAuthEngine().GetCapability() & EngineCapability::SUPPORT_USER_RECOGNITION) == 0) {
        IAM_LOGI("user recognition is not supported on this device");
        return DEVICE_CAPABILITY_NOT_SUPPORT;
    }

    int32_t result = GetUserRecognitionStateManager().RegisterListener(listener);
    if (result != SUCCESS) {
        IAM_LOGE("failed to register user recognition listener");
        return result;
    }

    return SUCCESS;
}

int32_t UserAuthService::UnregisterUserRecognitionEventListener(const sptr<IUserRecognitionCallback> &listener)
{
    IAM_LOGI("start");
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    IF_FALSE_LOGE_AND_RETURN_VAL(listener != nullptr, INVALID_PARAMETERS);
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_PASSIVE_RECOGNITION_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        return CHECK_PERMISSION_FAILED;
    }
    if ((GetUserAuthEngine().GetCapability() & EngineCapability::SUPPORT_USER_RECOGNITION) == 0) {
        IAM_LOGI("user recognition is not supported on this device");
        return DEVICE_CAPABILITY_NOT_SUPPORT;
    }

    int32_t result = GetUserRecognitionStateManager().UnregisterListener(listener);
    if (result != SUCCESS) {
        IAM_LOGE("failed to unregister user recognition listener");
        return result;
    }

    return SUCCESS;
}

bool UserAuthService::CompleteRemoteAuthParam(RemoteAuthParam &remoteAuthParam, const std::string &localNetworkId)
{
    IAM_LOGI("start");
    if (remoteAuthParam.verifierNetworkId.has_value() &&
        remoteAuthParam.verifierNetworkId->size() != NETWORK_ID_LENGTH) {
        IAM_LOGE("invalid verifierNetworkId size");
        return false;
    }

    if (remoteAuthParam.collectorNetworkId.has_value() &&
        remoteAuthParam.collectorNetworkId->size() != NETWORK_ID_LENGTH) {
        IAM_LOGE("invalid collectorNetworkId size");
        return false;
    }

    if (!remoteAuthParam.verifierNetworkId.has_value() && !remoteAuthParam.collectorNetworkId.has_value()) {
        IAM_LOGE("both verifierNetworkId and collectorNetworkId are not set");
        return false;
    }

    if (!remoteAuthParam.verifierNetworkId.has_value()) {
        IAM_LOGI("verifierNetworkId not set, use local networkId as verifierNetworkId");
        remoteAuthParam.verifierNetworkId = localNetworkId;
    }

    if (!remoteAuthParam.collectorNetworkId.has_value()) {
        IAM_LOGI("collectorNetworkId not set, use local networkId as collectorNetworkId");
        remoteAuthParam.collectorNetworkId = localNetworkId;
    }

    if (remoteAuthParam.verifierNetworkId.value() != localNetworkId &&
        remoteAuthParam.collectorNetworkId.value() != localNetworkId) {
        IAM_LOGE("both verifierNetworkId and collectorNetworkId are not local networkId");
        return false;
    }

    if (remoteAuthParam.verifierNetworkId.value() == remoteAuthParam.collectorNetworkId.value() &&
        remoteAuthParam.verifierNetworkId.value() != localNetworkId) {
        IAM_LOGE("verifierNetworkId and collectorNetworkId are the same and not local networkId");
        return false;
    }

    if (remoteAuthParam.collectorNetworkId.value() != localNetworkId && !remoteAuthParam.collectorTokenId.has_value()) {
        IAM_LOGE("collectorNetworkId is not local networkId, collectorTokenId not set");
        return false;
    }

    if (remoteAuthParam.collectorNetworkId.value() == localNetworkId && !remoteAuthParam.collectorTokenId.has_value()) {
        IAM_LOGI("collectorNetworkId is local networkId, update collectorTokenId with caller token id");
        remoteAuthParam.collectorTokenId = IpcCommon::GetAccessTokenId(*this);
    }

    IAM_LOGI("success");
    return true;
}

int32_t UserAuthService::RegisterRemoteAuthCallback(const sptr<IRemoteAuthCallback> &remoteAuthCallback)
{
    IF_FALSE_LOGE_AND_RETURN_VAL(remoteAuthCallback != nullptr, INVALID_PARAMETERS);
    if (!IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER)) {
        IAM_LOGE("the caller is not a system application");
        return CHECK_SYSTEM_APP_FAILED;
    }

    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("CheckPermission failed, no permission");
        return CHECK_PERMISSION_FAILED;
    }

    uint32_t tokenId = IpcCommon::GetAccessTokenId(*this);
    std::string callerName;
    int32_t callerType;
    if ((!IpcCommon::GetCallerName(*this, callerName, callerType))) {
        IAM_LOGE("get bundle name fail");
        return GENERAL_ERROR;
    }

    return RemoteAuthCallbackManager::GetInstance().AddRemoteAuthCallback(tokenId, remoteAuthCallback);
}

int32_t UserAuthService::UnregisterRemoteAuthCallback()
{
    if (!IpcCommon::CheckPermission(*this, IS_SYSTEM_CALLER)) {
        IAM_LOGE("the caller is not a system application");
        return CHECK_SYSTEM_APP_FAILED;
    }

    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("CheckPermission failed, no permission");
        return CHECK_PERMISSION_FAILED;
    }

    uint32_t tokenId = IpcCommon::GetAccessTokenId(*this);
    RemoteAuthCallbackManager::GetInstance().DelRemoteAuthCallback(tokenId);
    return SUCCESS;
}

int32_t UserAuthService::NotifyEnterpriseAccountAuthSuccess(int32_t userId, const std::string &callerName,
    int32_t callerType, int32_t &funcResult)
{
    IAM_LOGI("start, userId:%{public}d, callerName:%{public}s, callerType:%{public}d", userId,
        callerName.c_str(), callerType);
    Common::XCollieHelper xcollie(__FUNCTION__, Common::API_CALL_TIMEOUT);
    if (!IpcCommon::CheckPermission(*this, ACCESS_USER_AUTH_INTERNAL_PERMISSION)) {
        IAM_LOGE("failed to check permission");
        funcResult = CHECK_PERMISSION_FAILED;
        return SUCCESS;
    }
    uint32_t tokenId = IpcCommon::GetTokenId(*this);
    std::string processName;
    int32_t processType = 0;
    if (!IpcCommon::GetCallerNameByTokenId(tokenId, processName, processType)) {
        IAM_LOGE("failed to get caller process info");
        funcResult = CHECK_PERMISSION_FAILED;
        return SUCCESS;
    }
    int32_t checkRet = GetUserAuthEngine().CheckEnterpriseAccountAuthCaller(GetCallingUid(), processName);
    if (checkRet != SUCCESS) {
        IAM_LOGE("check caller failed, ret:%{public}d", checkRet);
        funcResult = checkRet;
        return SUCCESS;
    }

    AuthSuccessEventInfo eventInfo = {callerName, callerType, false};
    AuthEventListenerManager::GetInstance().OnNotifyAuthSuccessEvent(userId,
        AuthType::ENTERPRISE_ACCOUNT, eventInfo);
    funcResult = SUCCESS;
    IAM_LOGI("notify end, userId:%{public}d, result:%{public}d", userId, funcResult);
    return SUCCESS;
}

void UserAuthService::InitAuthParam(const IpcAuthParamInner &ipcAuthParam, AuthParamInner &authParam)
{
    authParam.userId = ipcAuthParam.userId;
    authParam.isUserIdSpecified = ipcAuthParam.isUserIdSpecified || ipcAuthParam.userId != INVALID_USER_ID;
    authParam.challenge = ipcAuthParam.challenge;
    authParam.authType = static_cast<AuthType>(ipcAuthParam.authType);
    authParam.authTypes.resize(ipcAuthParam.authTypes.size());
    std::transform(ipcAuthParam.authTypes.begin(), ipcAuthParam.authTypes.end(),
        authParam.authTypes.begin(), [](int32_t authType) {
        return static_cast<AuthType>(authType);
    });
    authParam.authTrustLevel = static_cast<AuthTrustLevel>(ipcAuthParam.authTrustLevel);
    authParam.authIntent = static_cast<AuthIntent>(ipcAuthParam.authIntent);
    authParam.skipLockedBiometricAuth = ipcAuthParam.skipLockedBiometricAuth;
    authParam.credentialIdList = ipcAuthParam.credentialIdList;
    authParam.reuseUnlockResult.isReuse = ipcAuthParam.reuseUnlockResult.isReuse;
    authParam.reuseUnlockResult.reuseMode = static_cast<ReuseMode>(ipcAuthParam.reuseUnlockResult.reuseMode);
    authParam.reuseUnlockResult.reuseDuration = ipcAuthParam.reuseUnlockResult.reuseDuration;
    if (ipcAuthParam.isHasRemoteTokenId) {
        authParam.remoteTokenId = ipcAuthParam.remoteTokenId;
    }
    if (ipcAuthParam.hasAdditionalInfo) {
        authParam.additionalInfo = ipcAuthParam.additionalInfo;
    }
    authParam.tokenRedemptionSchedules.reserve(ipcAuthParam.tokenRedemptionSchedules.size());
    for (const IpcRedemptionSchedule &ipcSchedule : ipcAuthParam.tokenRedemptionSchedules) {
        authParam.tokenRedemptionSchedules.push_back(IpcToRedemptionSchedule(ipcSchedule));
    }
}

void UserAuthService::InitRemoteAuthParam(const IpcRemoteAuthParam &ipcRemoteAuthParam,
    std::optional<RemoteAuthParam> &remoteAuthParam)
{
    if (ipcRemoteAuthParam.isHasRemoteAuthParam) {
        remoteAuthParam = RemoteAuthParam{};
        remoteAuthParam->verifierNetworkId = std::nullopt;
        remoteAuthParam->collectorNetworkId = std::nullopt;
        remoteAuthParam->collectorTokenId = std::nullopt;
        if (ipcRemoteAuthParam.isHasVerifierNetworkId) {
            remoteAuthParam->verifierNetworkId = ipcRemoteAuthParam.verifierNetworkId;
        }
        if (ipcRemoteAuthParam.isHasCollectorNetworkId) {
            remoteAuthParam->collectorNetworkId = ipcRemoteAuthParam.collectorNetworkId;
        }
        if (ipcRemoteAuthParam.isHasCollectorTokenId) {
            remoteAuthParam->collectorTokenId = ipcRemoteAuthParam.collectorTokenId;
        }
    }
}

int32_t UserAuthService::CallbackEnter(uint32_t code)
{
    IAM_LOGI("start, code:%{public}u", code);
    IpcCommon::ReportInterfaceCall(*this, code, "UserAuthService");
    return SUCCESS;
}

int32_t UserAuthService::CallbackExit([[maybe_unused]] uint32_t code, [[maybe_unused]] int32_t result)
{
    IAM_LOGI("leave, code:%{public}u, result:%{public}d", code, result);
    return SUCCESS;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
