/*
 * Copyright (c) 2023-2024 Huawei Device Co., Ltd.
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
#include "widget_context.h"

#include <algorithm>
#include <atomic>
#include "bool_wrapper.h"
#include "double_wrapper.h"
#include "int_wrapper.h"
#include "refbase.h"

#include "ability_connection.h"
#include "ability_connect_callback.h"
#include "accesstoken_kit.h"
#include "auth_widget_helper.h"
#include "context_admission_policy.h"
#include "context_pool.h"
#include "context_death_recipient.h"
#include "hisysevent_adapter.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_framework_stages.h"
#include "iam_logger.h"
#include "iam_para2str.h"
#include "iam_ptr.h"
#include "iam_scope_guard.h"
#include "iam_time.h"
#include "parameters.h"
#include "relative_timer.h"
#include "resource_node_pool.h"
#include "resource_node_utils.h"
#include "schedule_node.h"
#include "schedule_node_callback.h"
#include "set_widget_param_callback_service.h"
#include "string_wrapper.h"
#include "system_ability_definition.h"
#include "user_auth_engine.h"
#include "want_params_wrapper.h"
#include "widget_schedule_node_impl.h"
#include "widget_context_callback_impl.h"
#include "widget_client.h"
#include <sys/stat.h>
#ifdef SCENE_BOARD_ENABLE
#include "display_manager_lite.h"
#else
#include "display_manager.h"
#endif

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_WIDGET_CONTEXT

namespace OHOS {
namespace UserIam {
namespace UserAuth {
constexpr int32_t DEFAULT_VALUE = -1;
const std::string UI_EXTENSION_TYPE_SET = "sysDialog/userAuth";
const uint32_t SYSDIALOG_ZORDER_DEFAULT = 1;
const uint32_t SYSDIALOG_ZORDER_UPPER = 2;
const uint32_t SYSDIALOG_FOCUS_STATE_ENABLE = 1;
const uint32_t ORIENTATION_LANDSCAPE = 1;
const uint32_t ORIENTATION_PORTRAIT_INVERTED = 2;
const uint32_t ORIENTATION_LANDSCAPE_INVERTED = 3;
const std::string TO_PORTRAIT = "90";
const std::string TO_INVERTED = "180";
const std::string TO_PORTRAIT_INVERTED = "270";
const std::string SUPPORT_FOLLOW_CALLER_UI = "const.useriam.authWidget.supportFollowCallerUi";
#ifndef ENABLE_TEST
static constexpr uint32_t TERMINATE_TIMER_LEN_MS = 3000;
#else
static constexpr uint32_t TERMINATE_TIMER_LEN_MS = 1000;
#endif

std::atomic_uint32_t WidgetContext::faceAlgoCallerSeq_ = 0;

WidgetContext::WidgetContext(uint64_t contextId, const ContextFactory::AuthWidgetContextPara &para,
    bool isPrimaryContext, std::shared_ptr<ContextCallback> callback, const sptr<IModalCallback> &modalCallback,
    const sptr<IRemoteAuthCallback> &remoteAuthCallback)
    : contextId_(contextId), description_("UserAuthWidget"), callerCallback_(callback),
    isPrimaryContext_(isPrimaryContext), latestError_(ResultCode::GENERAL_ERROR), para_(para),
    schedule_(nullptr), modalCallback_(modalCallback), remoteAuthCallback_(remoteAuthCallback),
    connection_(nullptr)
{
    callback->SetTraceIsWidgetAuth(true);
    AddDeathRecipient(callerCallback_, contextId_);
    if (!para.isBackgroundApplication) {
        ContextAppStateObserverManager::GetInstance().SubscribeAppState(contextId_, callerCallback_);
    }
    LoadConfigJsonBuffer(jsonBuf_);
}

WidgetContext::~WidgetContext()
{
    IAM_LOGD("release WidgetContext");
    StopOnTerminateTimer();
    RemoveDeathRecipient(callerCallback_);
    ContextAppStateObserverManager::GetInstance().UnSubscribeAppState(contextId_);
    UninitFaceAlgo();
}

bool WidgetContext::AdvancePhaseLocked(Phase next)
{
    if (next <= phase_) {
        IAM_LOGD("%{public}s keep phase %{public}d, ignore %{public}d", description_.c_str(),
            static_cast<int32_t>(phase_), static_cast<int32_t>(next));
        return false;
    }
    IAM_LOGI("widget context: ****%{public}hx phase %{public}d -> %{public}d",
        static_cast<uint16_t>(contextId_), static_cast<int32_t>(phase_), static_cast<int32_t>(next));
    phase_ = next;
    return true;
}

bool WidgetContext::Start()
{
    IAM_LOGD("%{public}s start", description_.c_str());
    {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (phase_ != Phase::NOT_STARTED) {
            if (phase_ >= Phase::STOPPING) {
                // stop already took the seat: absorb the stale start instead of reporting a start failure
                IAM_LOGI("%{public}s start absorbed, phase: %{public}d", description_.c_str(),
                    static_cast<int32_t>(phase_));
                return true;
            }
            SetLatestError(ResultCode::GENERAL_ERROR);
            IAM_LOGI("%{public}s cannot start again, phase: %{public}d", description_.c_str(),
                static_cast<int32_t>(phase_));
            return false;
        }
        Mark(StageId::S_CONTEXT_START);
        if (!AdvancePhaseLocked(Phase::RUNNING)) {
            return false;
        }
    }
    return OnStart();
}

void WidgetContext::OnStartFailed(int32_t errorCode)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    IAM_LOGE("%{public}s start fail, errorCode:%{public}d", description_.c_str(), errorCode);
    if (!AdvancePhaseLocked(Phase::RESULT_DELIVERED)) {
        return;
    }
    DeliverResultLocked("WidgetContext start context fail", errorCode, Attributes {});
    EndLocked();
}

bool WidgetContext::Stop()
{
    IAM_LOGI("%{public}s start", description_.c_str());
    Mark(StageId::S_CANCEL);
    bool stoppedBeforeStart = false;
    {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (phase_ == Phase::NOT_STARTED) {
            stoppedBeforeStart = AdvancePhaseLocked(Phase::STOPPING);
        }
    }
    if (stoppedBeforeStart) {
        OnStartFailed(ResultCode::CANCELED);
        return true;
    }
    return OnStop();
}

bool WidgetContext::CanStart(const std::vector<std::weak_ptr<Context>> &predecessors) const
{
    return ContextAdmissionPolicy::CanStart(*this, predecessors);
}

bool WidgetContext::IsPrimaryContext() const
{
    return isPrimaryContext_;
}

PreemptDecision WidgetContext::GetPreemptDecision(const Context &newRequest) const
{
    if (ContextAdmissionPolicy::YieldsToSceneboardPin(*this, newRequest)) {
        return PreemptDecision::STOP_NOW;
    }
    if (newRequest.GetContextType() != WIDGET_AUTH_CONTEXT) {
        return PreemptDecision::KEEP_RUNNING;
    }
    IAM_LOGI("widget session ****%{public}hx superseded by newer widget session ****%{public}hx",
        static_cast<uint16_t>(GetContextId()),
        static_cast<uint16_t>(newRequest.GetContextId()));
    return PreemptDecision::STOP_NOW;
}

uint64_t WidgetContext::GetContextId() const
{
    return contextId_;
}

ContextType WidgetContext::GetContextType() const
{
    return WIDGET_AUTH_CONTEXT;
}

std::shared_ptr<ScheduleNode> WidgetContext::GetScheduleNode(uint64_t scheduleId) const
{
    return nullptr;
}

uint32_t WidgetContext::GetTokenId() const
{
    return para_.tokenId;
}

int32_t WidgetContext::GetUserId() const
{
    return para_.userId;
}

int32_t WidgetContext::GetAuthType() const
{
    return INVALID_AUTH_TYPE;
}

std::vector<int32_t> WidgetContext::GetAuthTypeList() const
{
    return std::vector<int32_t>(para_.authTypeList.begin(), para_.authTypeList.end());
}

std::string WidgetContext::GetCallerName() const
{
    return para_.callerName;
}

int32_t WidgetContext::GetLatestError() const
{
    return latestError_;
}

void WidgetContext::SetLatestError(int32_t error)
{
    if (error != ResultCode::SUCCESS) {
        latestError_ = error;
    }
}

bool WidgetContext::BuildSchedule()
{
    schedule_ = WidgetScheduleNodeImpl::Create(shared_from_this());
    IF_FALSE_LOGE_AND_RETURN_VAL(schedule_ != nullptr, false);
    return true;
}

std::shared_ptr<ContextCallback> WidgetContext::GetAuthContextCallback(AuthType authType,
    AuthTrustLevel authTrustLevel, sptr<IIamCallback> &iamCallback)
{
    auto widgetCallback = ContextCallback::NewInstance(iamCallback, TRACE_AUTH_USER_SECURITY);
    if (widgetCallback == nullptr) {
        IAM_LOGE("failed to construct context callback");
        return nullptr;
    }
    // Must stay true: the widget UI reads remainTimes/freezingTime from this in-process payload,
    // so a third-party flag would break the lockout UI. App-facing strip is on callerCallback_.
    widgetCallback->SetSystemApiCaller(true);
    widgetCallback->SetTraceCallerName(para_.callerName);
    widgetCallback->SetTraceCallerType(para_.callerType);
    widgetCallback->SetTraceRequestContextId(contextId_);
    widgetCallback->SetTraceAuthTrustLevel(authTrustLevel);
    widgetCallback->SetTraceAuthType(authType);
    widgetCallback->SetTraceAuthIntent(para_.authIntent);
    return widgetCallback;
}

Authentication::AuthenticationPara WidgetContext::BuildAuthenticationPara(const std::vector<uint8_t> &challenge,
    AuthType authType, AuthTrustLevel authTrustLevel, bool endAfterFirstFail, AuthIntent authIntent,
    uint32_t tokenId) const
{
    Authentication::AuthenticationPara para = {};
    para.tokenId = tokenId;
    para.userId = para_.userId;
    para.authType = authType;
    para.atl = authTrustLevel;
    para.challenge = challenge;
    para.endAfterFirstFail = endAfterFirstFail;
    para.callerName = para_.callerName;
    para.callerType = para_.callerType;
    para.sdkVersion = para_.sdkVersion;
    para.authIntent = authIntent;
    para.skipLockedBiometricAuth = para_.skipLockedBiometricAuth;
    para.tokenRedemptionSchedules = para_.tokenRedemptionSchedules;
    para.isOsAccountVerified = para_.isOsAccountVerified;
    para.credentialIdList = para_.credentialIdList;
    para.title = para_.widgetParam.title;
    para.authScene = AuthScene::AUTH_SCENE_WIDGET_AUTH_NO_DISTURB;
    para.callerPermissions = para_.callerPermissions;
    return para;
}

void WidgetContext::ReportChildError(const std::shared_ptr<ContextCallback> &widgetCallback,
    const sptr<IIamCallback> &iamCallback, const std::string &reason)
{
    Attributes extraInfo;
    if (widgetCallback != nullptr) {
        widgetCallback->SetTraceAuthFinishReason(reason);
        widgetCallback->OnResult(ResultCode::GENERAL_ERROR, extraInfo);
    } else if (iamCallback != nullptr) {
        iamCallback->OnResult(ResultCode::GENERAL_ERROR, extraInfo.Serialize());
    } else {
        OnChildTerminated();
    }
}

std::shared_ptr<Context> WidgetContext::BuildTask(const std::vector<uint8_t> &challenge,
    AuthType authType, AuthTrustLevel authTrustLevel, bool endAfterFirstFail, AuthIntent authIntent)
{
    sptr<IIamCallback> iamCallback = nullptr;
    std::shared_ptr<ContextCallback> widgetCallback = nullptr;
    std::string reason;
    Common::IamScopeGuard failGuard([&]() {
        ReportChildError(widgetCallback, iamCallback, reason);
    });
    IF_FALSE_LOGE_AND_RETURN_VAL(callerCallback_ != nullptr, nullptr);
    uint32_t tokenId = WidgetClient::GetInstance().GetAuthTokenId();
    IAM_LOGI("Real userId: %{public}d, Real tokenId: %{public}s", para_.userId,
        GET_MASKED_STRING(tokenId).c_str());
    iamCallback = new (std::nothrow) WidgetContextCallbackImpl(weak_from_this(), static_cast<int32_t>(authType));
    IF_FALSE_LOGE_AND_RETURN_VAL(iamCallback != nullptr, nullptr);
    widgetCallback = GetAuthContextCallback(authType, authTrustLevel, iamCallback);
    if (widgetCallback == nullptr) {
        IAM_LOGE("widgetCallback is null");
        reason = "WidgetContext BuildTask create callback fail";
        return nullptr;
    }

    auto para = BuildAuthenticationPara(challenge, authType, authTrustLevel, endAfterFirstFail, authIntent, tokenId);
    auto context = ContextFactory::CreateSimpleAuthContext(para, !para_.isBackgroundApplication, false,
        widgetCallback);
    if (context == nullptr) {
        IAM_LOGE("create simple auth context fail");
        reason = "WidgetContext BuildTask create context fail";
        return nullptr;
    }
    widgetCallback->SetTraceAuthContextId(context->GetContextId());
    widgetCallback->SetCleaner(ContextPool::Cleaner(context));
    if (!ContextPool::Instance().Schedule(context)) {
        IAM_LOGE("failed to schedule context");
        reason = "WidgetContext BuildTask schedule context fail";
        return nullptr;
    }
    failGuard.Cancel();
    return context;
}

bool WidgetContext::OnStart()
{
    IAM_LOGI("%{public}s start", description_.c_str());
    if (!RefreshAuthProfiles()) {
        IAM_LOGE("refresh auth profiles fail");
        SetLatestError(ResultCode::GENERAL_ERROR);
        return false;
    }
    if (!BuildSchedule()) {
        IAM_LOGE("failed to create widget schedule");
        return false;
    }
    IF_FALSE_LOGE_AND_RETURN_VAL(schedule_ != nullptr, false);
    isDirectAuth_ = IsSingleCompanionDeviceAuth();
    WidgetClient::GetInstance().SetWidgetParam(para_.widgetParam);
    WidgetClient::GetInstance().SetAuthTypeList(para_.authTypeList);
    WidgetClient::GetInstance().SetWidgetSchedule(GetContextId(), schedule_);
    WidgetClient::GetInstance().SetChallenge(para_.challenge);
    WidgetClient::GetInstance().SetCallingBundleName(GetCallingBundleName());
    InitSessionProfiles();
    if (isDirectAuth_) {
        IAM_LOGI("direct auth mode, skip widget UI, authTypeList size: %{public}zu",
            para_.authTypeList.size());
        schedule_->StartAuthList(para_.authTypeList, false, AuthIntent::DEFAULT);
        if (!schedule_->StartDirectAuth()) {
            IAM_LOGE("StartDirectAuth failed");
            return false;
        }
    } else if (remoteAuthCallback_) {
        if (!schedule_->GetRemoteAuthParam()) {
            IAM_LOGE("GetRemoteAuthParam failed");
            return false;
        }
    } else {
        IAM_LOGI("widget auth mode, launch widget UI");
        EnterWait(StageId::S_BEGIN_SCHEDULE_START);
        bool ret = schedule_->StartSchedule();
        ExitWait(StageId::S_BEGIN_SCHEDULE_END);
        if (!ret) {
            IAM_LOGE("StartSchedule failed");
            return false;
        }
    }
    IAM_LOGI("WidgetContext start success.");
    return true;
}

void WidgetContext::OnResult(int32_t resultCode, const std::shared_ptr<Attributes> &scheduleResultAttr)
{
    IAM_LOGI("%{public}s receive result code %{public}d", description_.c_str(), resultCode);
}

bool WidgetContext::OnStop()
{
    IAM_LOGI("%{public}s start", description_.c_str());
    End(ResultCode::CANCELED);
    WidgetClient::GetInstance().ClearSchedule(contextId_);
    return true;
}

void WidgetContext::OnChildAuthResult(int32_t resultCode, int32_t authType, const Attributes &finalResult)
{
    HILOG_COMM_INFO("widget context: ****%{public}hx recv task result: %{public}d, authType: %{public}d",
        static_cast<uint16_t>(contextId_), resultCode, authType);
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    Common::IamScopeGuard childDoneGuard([this]() { OnChildTerminated(); });
    if (phase_ == Phase::RELEASED) {
        return;
    }
    int32_t remainTimes = -1;
    int32_t freezingTime = -1;
    if (!finalResult.GetInt32Value(Attributes::ATTR_REMAIN_TIMES, remainTimes)) {
        IAM_LOGI("get remainTimes failed.");
    }
    if (!finalResult.GetInt32Value(Attributes::ATTR_FREEZING_TIME, freezingTime)) {
        IAM_LOGI("get freezingTime failed.");
    }
    AuthType authTypeTmp = static_cast<AuthType>(authType);
    WidgetClient::GetInstance().ReportWidgetResult(resultCode, authTypeTmp, freezingTime, remainTimes,
        para_.skipLockedBiometricAuth, contextId_, para_.challenge);
    IF_FALSE_LOGE_AND_RETURN(callerCallback_ != nullptr);
    callerCallback_->SetTraceAuthType(authTypeTmp);
    IAM_LOGD("call schedule:");
    ProcAuthResult(resultCode, authTypeTmp, freezingTime, finalResult);
}

void WidgetContext::OnChildAuthTip(int32_t tipType, int32_t authType, const Attributes &extraInfo)
{
    HILOG_COMM_INFO("widget context: ****%{public}hx recv tip: %{public}d, authType: %{public}d",
        static_cast<uint16_t>(contextId_), tipType, authType);
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    std::vector<uint8_t> tipInfo;
    bool getTipInfoRet = extraInfo.GetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, tipInfo);
    IF_FALSE_LOGE_AND_RETURN(getTipInfoRet);
    WidgetClient::GetInstance().ReportWidgetTip(tipType, static_cast<AuthType>(authType), tipInfo,
        para_.skipLockedBiometricAuth, contextId_);
    ProcAuthTipInfo(tipType, static_cast<AuthType>(authType), tipInfo);
}

// WidgetScheduleNodeCallback
bool WidgetContext::LaunchWidget()
{
    IAM_LOGI("launch widget");
    {
        std::lock_guard<std::recursive_mutex> lock(mutex_);
        if (phase_ >= Phase::STOPPING) {
            IAM_LOGE("widget context: ****%{public}hx stopping, skip launch",
                static_cast<uint16_t>(contextId_));
            return false;
        }
    }
    WidgetRotatePara widgetRotatePara;
    widgetRotatePara.isReload = false;
    widgetRotatePara.needRotate = 0;
    if (std::find(para_.authTypeList.begin(), para_.authTypeList.end(), AuthType::FACE) !=
        para_.authTypeList.end()) {
        InitFaceAlgo();
    }
    if (!ConnectExtension(widgetRotatePara)) {
        HILOG_COMM_ERROR("widget context: ****%{public}hx, failed to launch widget.",
            static_cast<uint16_t>(contextId_));
        return false;
    }
    return true;
}

void WidgetContext::InitFaceAlgo()
{
    const std::string FACE_ALGO_CALLER_PREFIX = "widget_";
    const std::string FACE_ALGO_OP_INIT = "init";
    faceAlgoCaller_ = FACE_ALGO_CALLER_PREFIX + std::to_string(faceAlgoCallerSeq_++);
    IAM_LOGI("init face algo start, caller: %{public}s", faceAlgoCaller_.c_str());
    SendFaceAlgoCommand(FACE_ALGO_OP_INIT);
}

void WidgetContext::UninitFaceAlgo()
{
    const std::string FACE_ALGO_OP_UNINIT = "uninit";
    IAM_LOGI("uninit face algo start, caller: %{public}s", faceAlgoCaller_.c_str());
    SendFaceAlgoCommand(FACE_ALGO_OP_UNINIT);
}

void WidgetContext::SendFaceAlgoCommand(const std::string &operation)
{
    std::vector<std::weak_ptr<ResourceNode>> authTypeNodes;
    ResourceNodePool::Instance().GetResourceNodeByTypeAndRole(
        AuthType::FACE, ExecutorRole::ALL_IN_ONE, authTypeNodes);
    if (authTypeNodes.empty()) {
        IAM_LOGE("face executor resource node not found");
        return;
    }
    auto resourceNode = authTypeNodes[0].lock();
    if (resourceNode == nullptr) {
        IAM_LOGE("face resourceNode is nullptr");
        return;
    }
    std::string extraInfoStr = "{\"operation\":\"" + operation + "\",\"caller\":\"" + faceAlgoCaller_ + "\"}";
    std::vector<uint8_t> extraInfo(extraInfoStr.begin(), extraInfoStr.end());
    ResourceNodeUtils::SendMsgToExecutor(resourceNode->GetExecutorIndex(), PROPERTY_INIT_ALGORITHM, extraInfo);
}

void WidgetContext::ExecuteAuthList(const std::set<AuthType> &authTypeList, bool endAfterFirstFail,
    AuthIntent authIntent)
{
    IAM_LOGI("execute auth list, size: %{public}zu", authTypeList.size());
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (phase_ >= Phase::STOPPING) {
        IAM_LOGI("widget context: ****%{public}hx already stopping, skip execute auth list, phase: %{public}d",
            static_cast<uint16_t>(contextId_), static_cast<int32_t>(phase_));
        return;
    }
    for (auto &authType : authTypeList) {
        activeChildCount_++;
        auto task = BuildTask(para_.challenge, authType, para_.atl, endAfterFirstFail, authIntent);
        if (task == nullptr) {
            IAM_LOGE("failed to create task, authType: %{public}s", AuthType2Str(authType).c_str());
            continue;
        }
        if (authType == FACE) {
            faceReload_ = 1;
            IAM_LOGI("faceReload_: %{public}d", faceReload_);
        }
        TaskInfo taskInfo {
            .authType = authType,
            .taskId = task->GetContextId()
        };
        runTaskInfoList_.push_back(taskInfo);
    }
}

void WidgetContext::EndAuthAsCancel()
{
    IAM_LOGI("end auth as cancel");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (latestError_ == COMPLEXITY_CHECK_FAILED) {
        IAM_LOGE("complexity check failed");
        return End(TRUST_LEVEL_NOT_SUPPORT);
    }
    if (connection_ != nullptr && connection_->GetOnResultEnd()) {
        HILOG_COMM_ERROR("widget context: ****%{public}hx send result end", static_cast<uint16_t>(contextId_));
        return;
    }
    // report CANCELED to App
    End(ResultCode::CANCELED);
}

void WidgetContext::EndAuthAsNaviPin()
{
    IAM_LOGI("end auth as navi pin");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    // report CANCELED_FROM_WIDGET to App
    End(ResultCode::CANCELED_FROM_WIDGET);
}

void WidgetContext::EndAuthAsWidgetParaInvalid()
{
    IAM_LOGI("end auth as widget para invalid");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    End(ResultCode::INVALID_PARAMETERS);
}

void WidgetContext::AuthWidgetReloadInit()
{
    IAM_LOGI("auth widget reload init");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!DisconnectExtension()) {
        HILOG_COMM_ERROR("widget context: ****%{public}hx failed to release launch widget",
            static_cast<uint16_t>(contextId_));
    }
}

bool WidgetContext::AuthWidgetReload(uint32_t orientation, uint32_t needRotate, uint32_t alreadyLoad,
    AuthType &rotateAuthType)
{
    IAM_LOGI("auth widget reload");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    WidgetRotatePara widgetRotatePara;
    widgetRotatePara.isReload = true;
    widgetRotatePara.orientation = orientation;
    widgetRotatePara.needRotate = needRotate;
    widgetRotatePara.alreadyLoad = alreadyLoad;
    widgetRotatePara.rotateAuthType = rotateAuthType;
    if (alreadyLoad) {
        widgetAlreadyLoad_ = 1;
    }
    if (!IsValidRotate(widgetRotatePara)) {
        IAM_LOGE("check rotate failed");
        return false;
    }
    if (!ConnectExtension(widgetRotatePara)) {
        HILOG_COMM_ERROR("widget context: ****%{public}hx failed to reload widget",
            static_cast<uint16_t>(contextId_));
        return false;
    }
    return true;
}

bool WidgetContext::IsValidRotate(const WidgetRotatePara &widgetRotatePara)
{
    IAM_LOGI("check rotate, needRotate: %{public}u, orientation: %{public}u", widgetRotatePara.needRotate,
        widgetRotatePara.orientation);
    if (widgetRotatePara.needRotate) {
        IAM_LOGI("check rotate, widgetAlreadyLoad_: %{public}u", widgetAlreadyLoad_);
        if (widgetRotatePara.orientation == ORIENTATION_PORTRAIT_INVERTED && !widgetAlreadyLoad_) {
            IAM_LOGI("only support first");
            return true;
        }
    }
    return true;
}

void WidgetContext::StopAuthList(const std::vector<AuthType> &authTypeList)
{
    IAM_LOGI("stop auth list");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    for (auto &authType : authTypeList) {
        auto it = std::find_if(runTaskInfoList_.begin(),
            runTaskInfoList_.end(), [authType] (const TaskInfo &taskInfo) {
            return (taskInfo.authType == authType);
        });
        if (it == runTaskInfoList_.end()) {
            continue;
        }
        uint64_t taskId = it->taskId;
        runTaskInfoList_.erase(it);
        IAM_LOGI("stop task, authType: %{public}d", static_cast<int32_t>(authType));
        ContextPool::Instance().Cancel(taskId);
    }
}

void WidgetContext::OnAuthSuccess(AuthType authType)
{
    IAM_LOGI("success auth. authType:%{public}d", static_cast<int32_t>(authType));
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    // report success to App
    if (latestError_ == ResultCode::COMPLEXITY_CHECK_FAILED) {
        IAM_LOGE("complexity check failed");
        End(TRUST_LEVEL_NOT_SUPPORT);
        return;
    }
    End(ResultCode::SUCCESS);
}

void WidgetContext::OnAuthFail(AuthType authType)
{
    IAM_LOGI("fail auth. authType:%{public}d", static_cast<int32_t>(authType));
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    End(static_cast<ResultCode>(GetLatestError()));
}

int32_t WidgetContext::ConnectExtensionAbility(const AAFwk::Want &want, const std::string commandStr)
{
    HILOG_COMM_INFO("widget context: ****%{public}hx ConnectExtensionAbility start",
        static_cast<uint16_t>(contextId_));
    if (connection_ != nullptr) {
        IAM_LOGE("invalid connection_");
        return ERR_INVALID_OPERATION;
    }
    connection_ = sptr<UIExtensionAbilityConnection>(new (std::nothrow)
        UIExtensionAbilityConnection(commandStr, GetContextId()));
    if (connection_ == nullptr) {
        IAM_LOGE("new connection error.");
        return ERR_NO_MEMORY;
    }

    std::string identity = IPCSkeleton::ResetCallingIdentity();
    auto ret = AAFwk::ExtensionManagerClient::GetInstance().ConnectServiceExtensionAbility(want, connection_, nullptr,
        DEFAULT_VALUE);
    IPCSkeleton::SetCallingIdentity(identity);
    IAM_LOGI("ConnectExtensionAbility errCode=%{public}d", ret);
    return ret;
}

bool WidgetContext::IsInFollowCallerList()
{
    IAM_LOGI("enter");
    std::vector<std::string> supportCallerUiList;
    GetAlwaysSupportFollowCallerUi(jsonBuf_, supportCallerUiList);
    for (auto it = supportCallerUiList.begin(); it != supportCallerUiList.end(); ++it) {
        if (para_.remoteCallerName == *it) {
            return true;
        }
    }
#ifdef SCENE_BOARD_ENABLE
    auto foldStatus = Rosen::DisplayManagerLite::GetInstance().GetFoldStatus();
#else
    auto foldStatus = Rosen::DisplayManager::GetInstance().GetFoldStatus();
#endif
    IAM_LOGI("FoldStatus is %{public}d.", foldStatus);
    if (foldStatus != Rosen::FoldStatus::FOLDED) {
        return false;
    }

    std::string productName = OHOS::system::GetParameter("const.build.product", "");
    IAM_LOGI("productName is %{public}s.", productName.c_str());

    std::vector<std::string> processName;
    if (!GetFollowCallerList(jsonBuf_, processName)) {
        IAM_LOGE("GetFollowCallerList error");
        return false;
    }
    for (auto it = processName.begin(); it != processName.end(); ++it) {
        if (productName + "-" == *it) {
            return true;
        }
    }
    return false;
}

bool WidgetContext::IsSupportFollowCallerUi()
{
    bool isSupportFollowCallerUi = OHOS::system::GetParameter(SUPPORT_FOLLOW_CALLER_UI, "false") == "true";
    IAM_LOGI("is support follow caller UI: %{public}d", isSupportFollowCallerUi);
    return isSupportFollowCallerUi || IsInFollowCallerList();
}

void WidgetContext::SetSysDialogZOrder(WidgetCmdParameters &widgetCmdParameters)
{
    IAM_LOGI("enter");
    std::vector<std::string> processName;
    auto &appStateObserverMgr = ContextAppStateObserverManager::GetInstance();
    if (appStateObserverMgr.IsScreenLocked()) {
        IAM_LOGI("the screen is currently locked, set zOrder");
        widgetCmdParameters.sysDialogZOrder = SYSDIALOG_ZORDER_UPPER;
    }
    if (!GetProcessName(jsonBuf_, processName)) {
        IAM_LOGE("getProcessName error");
        return;
    }
    for (auto it = processName.begin(); it != processName.end(); ++it) {
        if ((para_.callerName == *it) && (para_.callerType == Security::AccessToken::TOKEN_NATIVE)) {
            IAM_LOGI("is on shutdown screen, set zOrder");
            widgetCmdParameters.useriamCmdData.callingProcessName = para_.callerName;
            widgetCmdParameters.sysDialogZOrder = SYSDIALOG_ZORDER_UPPER;
            break;
        }
    }
}

bool WidgetContext::IsWidgetLaunchAllowed() const
{
    auto &appStateObserverMgr = ContextAppStateObserverManager::GetInstance();
    if (!appStateObserverMgr.IsScreenLocked()) {
        return true;
    }
    EngCallerAuthInfo info {
        .callerName = para_.callerName,
        .callerType = para_.callerType,
        .appIdentifier = para_.callingAppIdentifier
    };
    bool allow = GetUserAuthEngine().IsWidgetCallerAllowedOnLockScreen(info);
    IAM_LOGI("widget lock-screen launch allowed=%{public}d, caller %{public}s", allow, para_.callerName.c_str());
    return allow;
}

bool WidgetContext::RefreshAuthProfiles()
{
    for (auto &authType : para_.authTypeList) {
        ContextFactory::AuthProfile profile;
        int32_t ret = AuthWidgetHelper::GetUserAuthProfile(para_.userId, authType, profile,
            para_.credentialIdList);
        if (ret != SUCCESS && ret != ResultCode::NOT_ENROLLED) {
            IAM_LOGE("get user authType:%{public}d profile failed, ret: %{public}d",
                static_cast<int32_t>(authType), ret);
            return false;
        }
        para_.authProfileMap[authType] = profile;
    }
    return true;
}

bool WidgetContext::ConnectExtension(const WidgetRotatePara &widgetRotatePara)
{
    IAM_LOGI("connect extension start");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (widgetRotatePara.isReload && !RefreshAuthProfiles()) {
        return false;
    }

    if (IsSingleFaceOrFingerPrintAuth() && para_.skipLockedBiometricAuth &&
        para_.authProfileMap[para_.authTypeList[0]].remainTimes == 0) {
        End(ResultCode::LOCKED);
        return true;
    }

    if (!IsWidgetLaunchAllowed()) {
        IAM_LOGI("widget launch canceled: caller not allowed on lock screen");
        End(ResultCode::CANCELED);
        return true;
    }

    std::string commandData = BuildStartCommand(widgetRotatePara);
    IAM_LOGI("start command: %{public}s", commandData.c_str());
    if (commandData.size() == 0) {
        return false;
    }

    IAM_LOGI("has context: %{public}d", para_.widgetParam.hasContext);
    if (para_.widgetParam.hasContext && IsSupportFollowCallerUi()) {
        // As modal application
        // No need do anything, caller death has process; only process timeout for widget.
        useModalApplication_ = true;
        if (modalCallback_ != nullptr) {
            modalCallback_->SendCommand(contextId_, commandData);
        }
        return true;
    }
    // Default as modal system
    AAFwk::Want want;
    std::string bundleName = "com.ohos.systemui";
    std::string abilityName = "com.ohos.systemui.dialog";
    ProcessElementName(bundleName, abilityName);
    want.SetElementName(bundleName, abilityName);
    auto ret = ConnectExtensionAbility(want, commandData);
    if (ret != ERR_OK) {
        UserIam::UserAuth::ReportSystemFault(Common::GetNowTimeString(), "userauthservice");
        HILOG_COMM_ERROR("widget context: ****%{public}hx ConnectExtensionAbility failed, ret: %{public}d",
            static_cast<uint16_t>(contextId_), ret);
        return false;
    }
    return true;
}

void WidgetContext::ProcessElementName(std::string &bundleName, std::string &abilityName)
{
    if (!GetSceneboardBundleName(jsonBuf_, bundleName)) {
        IAM_LOGI("GetSceneboardBundleName error");
    }
    if (!GetSceneboardAbilityName(jsonBuf_, abilityName)) {
        IAM_LOGI("GetSceneboardAbilityName error");
    }
}

bool WidgetContext::DisconnectExtension()
{
    IAM_LOGI("has context: %{public}d", para_.widgetParam.hasContext);
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if ((para_.widgetParam.hasContext && IsSupportFollowCallerUi()) || useModalApplication_) {
        // As modal application release.
        if (schedule_ != nullptr) {
            schedule_->StopSchedule();
        }
        if (modalCallback_ != nullptr) {
            std::string cmdData = "";
            modalCallback_->SendCommand(contextId_, cmdData);
        }
        return true;
    }
    // Default as modal system release.
    if (schedule_ != nullptr) {
        schedule_->StopSchedule();
    }
    if (connection_ == nullptr) {
        IAM_LOGE("invalid connection handle");
        return false;
    }
    connection_->ReleaseUIExtensionComponent();
    ErrCode ret = AAFwk::ExtensionManagerClient::GetInstance().DisconnectAbility(connection_);
    connection_ = nullptr;
    if (ret != ERR_OK) {
        HILOG_COMM_ERROR("widget context: ****%{public}hx disconnect extension ability failed ret: %{public}d.",
            static_cast<uint16_t>(contextId_), ret);
        return false;
    }
    return true;
}

bool WidgetContext::HandleAuthSuccessResult(Attributes &attr)
{
    if (!attr.SetInt32Value(Attributes::ATTR_AUTH_TYPE, authResultInfo_.authType)) {
        IAM_LOGE("set auth type failed.");
        callerCallback_->SetTraceAuthFinishReason("WidgetContext End set authType fail");
        goto EXIT;
    }
    if (authResultInfo_.token.size() > 0) {
        if (!attr.SetUint8ArrayValue(Attributes::ATTR_SIGNATURE, authResultInfo_.token)) {
            IAM_LOGE("set signature token failed.");
            callerCallback_->SetTraceAuthFinishReason("WidgetContext End set token fail");
            goto EXIT;
        }
    }
    IAM_LOGI("in End, token size: %{public}zu.", authResultInfo_.token.size());
    if (!attr.SetUint64Value(Attributes::ATTR_CREDENTIAL_DIGEST, authResultInfo_.credentialDigest)) {
        IAM_LOGE("set credential digest failed.");
        callerCallback_->SetTraceAuthFinishReason("WidgetContext End set credentialDigest fail");
        goto EXIT;
    }
    if (!attr.SetUint16Value(Attributes::ATTR_CREDENTIAL_COUNT, authResultInfo_.credentialCount)) {
        IAM_LOGE("set credential count failed.");
        callerCallback_->SetTraceAuthFinishReason("WidgetContext End set credentialCount fail");
        goto EXIT;
    }
    if (!attr.SetInt32Value(Attributes::ATTR_USER_ID, authResultInfo_.resultUserId)) {
        IAM_LOGE("set user id failed.");
        callerCallback_->SetTraceAuthFinishReason("WidgetContext End set userId fail");
        goto EXIT;
    }
    return true;

EXIT:
    (void)AdvancePhaseLocked(Phase::RESULT_DELIVERED);
    DeliverResultLocked("", ResultCode::GENERAL_ERROR, attr);
    return false;
}

void WidgetContext::End(const ResultCode &resultCode)
{
    HILOG_COMM_INFO("widget context: ****%{public}hx in End, resultCode: %{public}d",
        static_cast<uint16_t>(contextId_), static_cast<int32_t>(resultCode));
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!AdvancePhaseLocked(Phase::STOPPING)) {
        IAM_LOGI("widget context: ****%{public}hx already ended, phase: %{public}d, ignore resultCode %{public}d",
            static_cast<uint16_t>(contextId_), static_cast<int32_t>(phase_), static_cast<int32_t>(resultCode));
        return;
    }
    if (resultCode == ResultCode::CANCELED) {
        Mark(StageId::S_CANCEL);
    }
    StopAllRunTask(resultCode);
    DeliverEndLocked(resultCode);
    TryEndLocked();
}

void WidgetContext::DeliverEndLocked(const ResultCode &resultCode)
{
    IF_FALSE_LOGE_AND_RETURN(callerCallback_ != nullptr);
    if (!AdvancePhaseLocked(Phase::RESULT_DELIVERED)) {
        return;
    }
    Attributes attr;
    if (resultCode == ResultCode::SUCCESS || authResultInfo_.token.size() != 0) {
        if (!HandleAuthSuccessResult(attr)) {
            StartOnTerminateTimer();
            ContextAppStateObserverManager::GetInstance().UnSubscribeAppState(contextId_);
            return;
        }
    }
    DeliverResultLocked("", resultCode, attr);
    if (connection_ != nullptr) {
        connection_->setIsNormalEnd(true);
    } else {
        IAM_LOGE("invalid connection handle");
    }
    StartOnTerminateTimer();
    ContextAppStateObserverManager::GetInstance().UnSubscribeAppState(contextId_);
}

void WidgetContext::DeliverResultLocked(const std::string &reason, int32_t resultCode, const Attributes &attr)
{
    if (callerCallback_ != nullptr) {
        if (!reason.empty()) {
            callerCallback_->SetTraceAuthFinishReason(reason);
        }
        callerCallback_->OnResult(resultCode, attr);
    }
    if (remoteAuthCallback_ != nullptr) {
        remoteAuthCallback_->OnRemoteAuthResult(para_.challenge, resultCode, attr.Serialize());
    }
}

void WidgetContext::OnChildTerminated()
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (activeChildCount_ > 0) {
        activeChildCount_--;
    }
    if (activeChildCount_ != 0) {
        return;
    }
    TryEndLocked();
}

void WidgetContext::TryEndLocked()
{
    if (phase_ == Phase::RELEASED || !scheduleReleased_) {
        return;
    }
    if (activeChildCount_ > 0 && phase_ < Phase::RESULT_DELIVERED) {
        IAM_LOGI("widget context: ****%{public}hx defers release, active children: %{public}u",
            static_cast<uint16_t>(contextId_), activeChildCount_);
        StartOnTerminateTimer();
        return;
    }
    IAM_LOGI("widget context: ****%{public}hx settled, delete", static_cast<uint16_t>(contextId_));
    EndLocked();
}

void WidgetContext::StopAllRunTask(const ResultCode &resultCode)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    auto taskInfoList = std::move(runTaskInfoList_);
    for (auto &taskInfo : taskInfoList) {
        IAM_LOGD("stop task");
        ContextPool::Instance().Cancel(taskInfo.taskId);
    }
    if (resultCode != ResultCode::SUCCESS) {
        IAM_LOGI("Try to disconnect extension");
        if (!DisconnectExtension()) {
            IAM_LOGE("failed to release launch widget.");
        }
    }
}

void WidgetContext::InitSessionProfiles()
{
    auto pinIt = para_.authProfileMap.find(AuthType::PIN);
    if (pinIt == para_.authProfileMap.end()) {
        pinIt = para_.authProfileMap.find(AuthType::PRIVATE_PIN);
    }
    if (pinIt != para_.authProfileMap.end()) {
        WidgetClient::GetInstance().SetPinSubType(static_cast<PinSubType>(pinIt->second.pinSubType));
    }
    auto fingerIt = para_.authProfileMap.find(AuthType::FINGERPRINT);
    if (fingerIt != para_.authProfileMap.end()) {
        WidgetClient::GetInstance().SetSensorInfo(fingerIt->second.sensorInfo);
    }
}

void WidgetContext::BuildStartPinSubType(WidgetCmdParameters &widgetCmdParameters)
{
    auto it = para_.authProfileMap.find(AuthType::PIN);
    if (it == para_.authProfileMap.end()) {
        it = para_.authProfileMap.find(AuthType::PRIVATE_PIN);
    }
    if (it != para_.authProfileMap.end()) {
        widgetCmdParameters.useriamCmdData.pinSubType = PinSubType2Str(static_cast<PinSubType>(it->second.pinSubType));
    }
}

std::string WidgetContext::BuildStartCommand(const WidgetRotatePara &widgetRotatePara)
{
    WidgetCmdParameters widgetCmdParameters;
    widgetCmdParameters.uiExtensionType = UI_EXTENSION_TYPE_SET;
    widgetCmdParameters.useriamCmdData.widgetContextId = GetContextId();
    widgetCmdParameters.useriamCmdData.widgetContextIdStr = std::to_string(GetContextId());
    widgetCmdParameters.useriamCmdData.title = para_.widgetParam.title;
    widgetCmdParameters.useriamCmdData.windowModeType = WinModeType2Str(para_.widgetParam.windowMode);
    widgetCmdParameters.useriamCmdData.navigationButtonText = para_.widgetParam.navigationButtonText;
    BuildStartPinSubType(widgetCmdParameters);
    widgetCmdParameters.sysDialogZOrder = SYSDIALOG_ZORDER_DEFAULT;
    widgetCmdParameters.focusState = SYSDIALOG_FOCUS_STATE_ENABLE;
    SetSysDialogZOrder(widgetCmdParameters);
    std::vector<std::string> typeList;
    for (auto &item : para_.authProfileMap) {
        auto &at = item.first;
        auto &profile = item.second;
        typeList.push_back(AuthType2Str(at));
        WidgetCommand::Cmd cmd {
            .event = CMD_NOTIFY_AUTH_START,
            .version = NOTICE_VERSION_STR,
            .type = AuthType2Str(at)
        };
        if (at == AuthType::FINGERPRINT && !profile.sensorInfo.empty()) {
            cmd.sensorInfo = profile.sensorInfo;
        }
        if (para_.isPinExpired) {
            cmd.result = PIN_EXPIRED;
        }
        cmd.remainAttempts = profile.remainTimes;
        cmd.lockoutDuration = profile.freezingTime;
        WidgetCommand::ExtraInfo extraInfo = {};
        if (remoteAuthCallback_) {
            extraInfo.callingBundleName = para_.remoteCallerName;
            extraInfo.challenge = para_.challenge;
        } else {
            extraInfo.callingBundleName = GetCallingBundleName();
            extraInfo.challenge = para_.challenge;
        }
        cmd.extraInfo = extraInfo;
        widgetCmdParameters.useriamCmdData.cmdList.push_back(cmd);
    }
    widgetCmdParameters.useriamCmdData.typeList = typeList;
    widgetCmdParameters.useriamCmdData.callingAppID = para_.callingAppID;
    widgetCmdParameters.useriamCmdData.userId = para_.userId;
    widgetCmdParameters.useriamCmdData.skipLockedBiometricAuth = para_.skipLockedBiometricAuth;
    ProcessRotatePara(widgetCmdParameters, widgetRotatePara);
    return ProcessCmdData(widgetCmdParameters);
}

std::string WidgetContext::ProcessCmdData(WidgetCmdParameters &widgetCmdParameters)
{
    std::string cmdData;
    try {
        nlohmann::json root = widgetCmdParameters;
        cmdData = root.dump();
    } catch (const nlohmann::json::exception &e) {
        cmdData = "";
        IAM_LOGE("cmd is invalid json, error: %{public}s", e.what());
    }
    return cmdData;
}

void WidgetContext::ProcessRotatePara(WidgetCmdParameters &widgetCmdParameters,
    const WidgetRotatePara &widgetRotatePara)
{
    if (widgetRotatePara.isReload) {
        widgetCmdParameters.useriamCmdData.isReload = 1;
        if (widgetRotatePara.rotateAuthType == FACE) {
            widgetCmdParameters.useriamCmdData.isReload = faceReload_;
        }
        widgetCmdParameters.useriamCmdData.rotateAuthType = AuthType2Str(widgetRotatePara.rotateAuthType);
    }
    IAM_LOGI("needRotate: %{public}u, orientation: %{public}u", widgetRotatePara.needRotate,
        widgetRotatePara.orientation);
    if (widgetRotatePara.needRotate) {
        if (widgetRotatePara.orientation == ORIENTATION_LANDSCAPE) {
            widgetCmdParameters.uiExtNodeAngle = TO_PORTRAIT;
        }
        if (widgetRotatePara.orientation == ORIENTATION_PORTRAIT_INVERTED) {
            widgetCmdParameters.uiExtNodeAngle = TO_INVERTED;
        }
        if (widgetRotatePara.orientation == ORIENTATION_LANDSCAPE_INVERTED) {
            widgetCmdParameters.uiExtNodeAngle = TO_PORTRAIT_INVERTED;
        }
    }
}

std::string WidgetContext::GetCallingBundleName()
{
    if (para_.callerType == Security::AccessToken::TOKEN_HAP) {
        return para_.callerName;
    }
    return "";
}

bool WidgetContext::IsSingleFaceOrFingerPrintAuth()
{
    if (!para_.widgetParam.navigationButtonText.empty()) {
        return false;
    }
    if (para_.authTypeList.size() == 1 && (para_.authTypeList[0] == FACE || para_.authTypeList[0] == FINGERPRINT)) {
        return true;
    }
    return false;
}

bool WidgetContext::IsNavigationAuth()
{
    if (para_.widgetParam.navigationButtonText.empty()) {
        return false;
    }
    return true;
}

bool WidgetContext::IsSingleCompanionDeviceAuth() const
{
    if (para_.authTypeList.size() != 1) {
        return false;
    }
    return para_.authTypeList[0] == AuthType::COMPANION_DEVICE;
}

void WidgetContext::OnScheduleAuthTip(int32_t authType, int32_t tipCode)
{
    HILOG_COMM_INFO("widget context: ****%{public}hx authType:%{public}d, tipCode:%{public}d",
        static_cast<uint16_t>(contextId_), authType, tipCode);
    Attributes attr;
    bool setTipInfoRet = attr.SetInt32Value(Attributes::ATTR_TIP_INFO, tipCode);
    if (!setTipInfoRet) {
        IAM_LOGE("set tipInfo fail");
        return;
    }

    IF_FALSE_LOGE_AND_RETURN(callerCallback_ != nullptr);
    if (tipCode == USER_AUTH_TIP_AUTH_SUCC) {
        Mark(StageId::S_ON_TIP_AUTH_SUCC);
    }

    callerCallback_->OnAcquireInfo(ALL_IN_ONE, authType, attr.Serialize());
}

void WidgetContext::OnScheduleAuthResult(int32_t resultCode, int32_t authType, const std::vector<uint8_t> &token)
{
    if (resultCode != ResultCode::SUCCESS) {
        return End(static_cast<ResultCode>(resultCode));
    }
    authResultInfo_.token = std::move(token);
    authResultInfo_.authType = static_cast<AuthType>(authType);
    authResultInfo_.resultUserId = para_.userId;

    EngEnrolledState enrolledState = {};
    resultCode = GetUserAuthEngine().GetEnrolledState(para_.userId, authType, enrolledState);
    if (resultCode != SUCCESS) {
        IAM_LOGE("GetEnrolledState fail, %{public}d", resultCode);
        return End(static_cast<ResultCode>(resultCode));
    }

    callerCallback_->SetTraceAuthType(authType);
    authResultInfo_.credentialCount = enrolledState.credentialCount;
    authResultInfo_.credentialDigest = enrolledState.credentialDigest & UINT16_MAX;
    End(static_cast<ResultCode>(resultCode));
}

UserAuthTipCode WidgetContext::GetAuthTipCode(int32_t authResult, int32_t freezingTime)
{
    UserAuthTipCode tipCode = TIP_CODE_FAIL;
    if (authResult == ResultCode::TIMEOUT) {
        tipCode = TIP_CODE_TIMEOUT;
    } else if (authResult == ResultCode::LOCKED) {
        if (freezingTime == INT32_MAX) {
            tipCode = TIP_CODE_PERMANENTLY_LOCKED;
        } else {
            tipCode = TIP_CODE_TEMPORARILY_LOCKED;
        }
    } else if (freezingTime > 0) {
        tipCode = TIP_CODE_COMPARE_FAIL_WITH_FROZEN;
    } else {
        tipCode = TIP_CODE_FAIL;
    }
    return tipCode;
}

void WidgetContext::ProcAuthResult(int32_t resultCode, AuthType authType, int32_t freezingTime,
    const Attributes &finalResult)
{
    HILOG_COMM_INFO("widget context: ****%{public}hx proc recv task result: %{public}d, authType: %{public}d",
        static_cast<uint16_t>(contextId_), resultCode, authType);
    IF_FALSE_LOGE_AND_RETURN(schedule_ != nullptr);
    if (resultCode == ResultCode::SUCCESS || resultCode == ResultCode::COMPLEXITY_CHECK_FAILED) {
        finalResult.GetUint8ArrayValue(Attributes::ATTR_SIGNATURE, authResultInfo_.token);
        finalResult.GetUint64Value(Attributes::ATTR_CREDENTIAL_DIGEST, authResultInfo_.credentialDigest);
        finalResult.GetUint16Value(Attributes::ATTR_CREDENTIAL_COUNT, authResultInfo_.credentialCount);
        authResultInfo_.authType = authType;
        authResultInfo_.resultUserId = para_.userId;
        IAM_LOGD("widget token size: %{public}zu.", authResultInfo_.token.size());
        if (resultCode != ResultCode::SUCCESS) {
            SetLatestError(resultCode);
        }
        schedule_->NotifyAuthSuccess(authType);
        if (isDirectAuth_) {
            schedule_->ClearSchedule();
        }
    } else {
        SetLatestError(resultCode);
        if (isDirectAuth_) {
            schedule_->NotifyAuthFail(authType);
            schedule_->ClearSchedule();
            return;
        }
        if (resultCode != ResultCode::CANCELED) {
            OnScheduleAuthTip(authType, GetAuthTipCode(resultCode, freezingTime));
        }
        if (para_.skipLockedBiometricAuth && freezingTime > 0) {
            if (IsSingleFaceOrFingerPrintAuth()) {
                SetLatestError(ResultCode::LOCKED);
                schedule_->NotifyAuthFail(authType);
            } else if (IsNavigationAuth()) {
                schedule_->NaviPinAuth();
            } else {
                schedule_->StopAuthList({authType});
            }
        } else {
            schedule_->StopAuthList({authType});
        }
    }
}

void WidgetContext::ProcAuthTipInfo(int32_t tip, AuthType authType, const std::vector<uint8_t> &extraInfo)
{
    IAM_LOGI("authType:%{public}d, tip:%{public}d", authType, tip);
    IF_FALSE_LOGE_AND_RETURN(schedule_ != nullptr);
    IF_FALSE_LOGE_AND_RETURN(callerCallback_ != nullptr);
    int32_t resultCode = ResultCode::GENERAL_ERROR;
    int32_t freezingTime = -1;
    int32_t ret = callerCallback_->ParseAuthTipInfo(tip, extraInfo, resultCode, freezingTime);
    if (ret != ResultCode::SUCCESS) {
        IAM_LOGE("ParseAuthTipInfo fail");
        return;
    }
    if (resultCode == ResultCode::SUCCESS) {
        return;
    }
    if (resultCode != ResultCode::CANCELED) {
        OnScheduleAuthTip(authType, GetAuthTipCode(resultCode, freezingTime));
    }
    if (para_.skipLockedBiometricAuth && freezingTime > 0) {
        if (IsSingleFaceOrFingerPrintAuth()) {
            SetLatestError(ResultCode::LOCKED);
            schedule_->NotifyAuthFail(authType);
        } else if (IsNavigationAuth()) {
            schedule_->NaviPinAuth();
        }
    }
}

void WidgetContext::StartOnTerminateTimer()
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (onTerminateTimerId_ != 0) {
        IAM_LOGI("onTerminateTimer is already start");
        return;
    }
    uint64_t contextId = GetContextId();
    IAM_LOGI("onTerminateTimer start, context ****%{public}hx", static_cast<uint16_t>(contextId));
    onTerminateTimerId_ = RelativeTimer::GetInstance().Register(
        [weakSelf = weak_from_this(), contextId] {
            auto self = weakSelf.lock();
            if (self == nullptr) {
                IAM_LOGE("onTerminateTimer, context is released");
                return;
            }
            self->OnTerminateTimerTimeOut(contextId);
        },
        TERMINATE_TIMER_LEN_MS);
}

void WidgetContext::StopOnTerminateTimer()
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (onTerminateTimerId_ == 0) {
        IAM_LOGI("onTerminateTimer is already stop");
        return;
    }

    RelativeTimer::GetInstance().Unregister(onTerminateTimerId_);
    onTerminateTimerId_ = 0;
}

void WidgetContext::OnTerminateTimerTimeOut(uint64_t contextId)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (phase_ == Phase::RELEASED) {
        return;
    }
    onTerminateTimerId_ = 0;
    IAM_LOGE("widget cleanup timed out, context ****%{public}hx", static_cast<uint16_t>(contextId));
    UserIam::UserAuth::ReportSystemFault(Common::GetNowTimeString(), "AuthWidget");
    activeChildCount_ = 0;
    EndLocked();
}

void WidgetContext::EndLocked()
{
    bool reportWithoutResult = phase_ < Phase::RESULT_DELIVERED && callerCallback_ != nullptr;
    if (!AdvancePhaseLocked(Phase::RELEASED)) {
        return;
    }
    IAM_LOGI("widget context: ****%{public}hx released", static_cast<uint16_t>(GetContextId()));
    StopOnTerminateTimer();
    WidgetClient::GetInstance().ClearSchedule(GetContextId());
    if (reportWithoutResult) {
        IAM_LOGE("widget context: ****%{public}hx released without result, report CANCELED",
            static_cast<uint16_t>(contextId_));
        ReportSystemFault(Common::GetNowTimeString(), "AuthWidget");
        DeliverResultLocked("WidgetContext release without result", ResultCode::CANCELED, Attributes {});
    }
    ContextPool::Instance().Delete(GetContextId());
}

void WidgetContext::ClearSchedule()
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    IAM_LOGI("widget context: ****%{public}hx clear schedule", static_cast<uint16_t>(contextId_));
    if (phase_ == Phase::RELEASED) {
        return;
    }
    scheduleReleased_ = true;
    TryEndLocked();
}

bool WidgetContext::GetRemoteAuthParam()
{
    IAM_LOGI("start");
    if (remoteAuthCallback_ == nullptr) {
        IAM_LOGE("remoteAuthCallback_ is nullptr");
        return false;
    }
    sptr<ISetWidgetParamCallback> setResultCallback =
        new (std::nothrow) SetWidgetParamCallbackService(contextId_);
    if (setResultCallback == nullptr) {
        IAM_LOGE("setResultCallback is nullptr");
        return false;
    }
    remoteAuthCallback_->OnGetRemoteAuthWidgetParam(para_.challenge, setResultCallback);
    return true;
}

void WidgetContext::SetRemoteAuthParam(const WidgetParamInner &widgetParam, const sptr<IModalCallback> &modalCallback)
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    para_.widgetParam = widgetParam;
    modalCallback_ = modalCallback;
    IF_FALSE_LOGE_AND_RETURN(schedule_ != nullptr);
    if (!schedule_->StartSchedule()) {
        IAM_LOGE("StartSchedule failed");
        return;
    }
}

void WidgetContext::Mark(StageId id)
{
    IF_FALSE_LOGE_AND_RETURN(callerCallback_);
    callerCallback_->Mark(id);
}

void WidgetContext::EnterWait(StageId id)
{
    IF_FALSE_LOGE_AND_RETURN(callerCallback_);
    callerCallback_->EnterWait(id);
}

void WidgetContext::ExitWait(StageId id)
{
    IF_FALSE_LOGE_AND_RETURN(callerCallback_);
    callerCallback_->ExitWait(id);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
