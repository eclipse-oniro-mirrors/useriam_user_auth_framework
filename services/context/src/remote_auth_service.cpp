/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "remote_auth_service.h"

#include <memory>

#include "iam_check.h"
#include "iam_defines.h"
#include "iam_logger.h"
#include "iam_para2str.h"
#include "iam_ptr.h"
#include "iam_scope_guard.h"
#include "ipc_common.h"

#include "context_factory.h"
#include "context_pool.h"
#include "device_manager_util.h"
#include "iam_singleton.h"
#include "remote_executor_stub.h"
#include "remote_iam_callback.h"
#include "remote_msg_util.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_REMOTE_AUTH_SERVICE

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class RemoteAuthServiceImpl : public RemoteAuthService,
    public IamSingleton<RemoteAuthServiceImpl, RemoteAuthService> {
    DECLARE_IAM_SINGLETON(RemoteAuthServiceImpl, RemoteAuthService);
public:
    using IamSingleton<RemoteAuthServiceImpl, RemoteAuthService>::GetInstance;
#ifdef ENABLE_TEST
    using IamSingleton<RemoteAuthServiceImpl, RemoteAuthService>::ResetInstance;
#endif
    bool Start() override;
    void OnMessage(const std::string &connectionName, const std::string &srcEndPoint,
        const std::shared_ptr<Attributes> &request, std::shared_ptr<Attributes> &reply) override;

    int32_t ProcStartRemoteAuthRequest(const std::string &connectionName, const std::shared_ptr<Attributes> &request,
        std::shared_ptr<Attributes> &reply) override;
    int32_t ProcQueryExecutorInfoRequest(const std::shared_ptr<Attributes> &request,
        std::shared_ptr<Attributes> &reply) override;
    int32_t ProcBeginExecuteRequest(const std::shared_ptr<Attributes> &request,
        std::shared_ptr<Attributes> &reply) override;
    int32_t ProcEndExecuteRequest(const std::shared_ptr<Attributes> &request,
        std::shared_ptr<Attributes> &reply) override;
    
    uint64_t StartRemoteAuthContext(Authentication::AuthenticationPara para,
        RemoteAuthContextParam remoteAuthContextParam,
        const std::shared_ptr<ContextCallback> &contextCallback, int &lastError) override;

private:
    std::shared_ptr<ContextCallback> GetRemoteAuthContextCallback(std::string connectionName,
        Authentication::AuthenticationPara para);
    std::recursive_mutex mutex_;
    std::map<uint64_t, std::shared_ptr<RemoteExecutorStub>> scheduleId2executorStub_;
};

class RemoteAuthServiceImplConnectionListener : public ConnectionListener {
public:
    RemoteAuthServiceImplConnectionListener() = default;
    ~RemoteAuthServiceImplConnectionListener() override = default;

    void OnMessage(const std::string &connectionName, const std::string &srcEndPoint,
        const std::shared_ptr<Attributes> &request, std::shared_ptr<Attributes> &reply) override
    {
        IF_FALSE_LOGE_AND_RETURN(request != nullptr);
        IF_FALSE_LOGE_AND_RETURN(reply != nullptr);

        IAM_LOGI("connectionName: %{public}s, srcEndPoint: %{public}s", connectionName.c_str(), srcEndPoint.c_str());

        RemoteAuthService::GetInstance().OnMessage(connectionName, srcEndPoint, request, reply);
    }

    void OnConnectStatus(const std::string &connectionName, ConnectStatus connectStatus) override
    {
    }
};

IMPLEMENT_IAM_SINGLETON(RemoteAuthServiceImpl, RemoteAuthService);

RemoteAuthServiceImpl::RemoteAuthServiceImpl() = default;
RemoteAuthService::~RemoteAuthService() = default;

RemoteAuthServiceImpl::~RemoteAuthServiceImpl() = default;

bool RemoteAuthServiceImpl::Start()
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    IAM_LOGI("start");

    static auto callback = Common::MakeShared<RemoteAuthServiceImplConnectionListener>();
    IF_FALSE_LOGE_AND_RETURN_VAL(callback != nullptr, false);
    ResultCode registerResult = RemoteConnectionManager::GetInstance().RegisterConnectionListener(
        REMOTE_SERVICE_ENDPOINT_NAME, callback);
    IF_FALSE_LOGE_AND_RETURN_VAL(registerResult == SUCCESS, false);
    IAM_LOGI("success");
    return true;
}

void RemoteAuthServiceImpl::OnMessage(const std::string &connectionName, const std::string &srcEndPoint,
    const std::shared_ptr<Attributes> &request, std::shared_ptr<Attributes> &reply)
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> lock(mutex_);

    IF_FALSE_LOGE_AND_RETURN(request != nullptr);
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr);

    int32_t msgType;
    bool getMsgTypeRet = request->GetInt32Value(Attributes::ATTR_MSG_TYPE, msgType);
    IF_FALSE_LOGE_AND_RETURN(getMsgTypeRet);

    IAM_LOGI("msgType is %{public}d", msgType);
    int32_t resultCode = ResultCode::GENERAL_ERROR;
    switch (msgType) {
        case START_REMOTE_AUTH:
            resultCode = ProcStartRemoteAuthRequest(connectionName, request, reply);
            break;
        case QUERY_EXECUTOR_INFO:
            resultCode = ProcQueryExecutorInfoRequest(request, reply);
            break;
        case BEGIN_EXECUTE:
            resultCode = ProcBeginExecuteRequest(request, reply);
            break;
        case END_EXECUTE:
            resultCode = ProcEndExecuteRequest(request, reply);
            break;
        case KEEP_ALIVE:
            resultCode = SUCCESS;
            break;
        default:
            IAM_LOGE("unsupported request type: %{public}d", msgType);
            break;
    }

    bool setResultCodeRet = reply->SetInt32Value(Attributes::ATTR_RESULT_CODE, resultCode);
    IF_FALSE_LOGE_AND_RETURN(setResultCodeRet);

    IAM_LOGI("success, msg result %{public}d", resultCode);
}

uint64_t RemoteAuthServiceImpl::StartRemoteAuthContext(Authentication::AuthenticationPara para,
    RemoteAuthContextParam remoteAuthContextParam, const std::shared_ptr<ContextCallback> &contextCallback,
    int &lastError)
{
    IAM_LOGI("start");
    IF_FALSE_LOGE_AND_RETURN_VAL(contextCallback != nullptr, BAD_CONTEXT_ID);
    Attributes extraInfo;
    std::shared_ptr<Context> context = ContextFactory::CreateRemoteAuthContext(para, remoteAuthContextParam,
        true, contextCallback);
    Common::IamScopeGuard failGuard([&contextCallback, &extraInfo]() {
        contextCallback->SetTraceAuthFinishReason("RemoteAuthServiceImpl StartRemoteAuthContext schedule context fail");
        contextCallback->OnResult(GENERAL_ERROR, extraInfo);
    });
    IF_FALSE_LOGE_AND_RETURN_VAL(context != nullptr, BAD_CONTEXT_ID);
    contextCallback->SetCleaner(ContextPool::Cleaner(context));
    contextCallback->SetTraceRequestContextId(context->GetContextId());
    contextCallback->SetTraceAuthContextId(context->GetContextId());

    bool ret = ContextPool::Instance().Schedule(context);
    if (!ret) {
        IAM_LOGE("failed to schedule context");
        lastError = context->GetLatestError();
        return BAD_CONTEXT_ID;
    }
    failGuard.Cancel();
    lastError = SUCCESS;
    IAM_LOGI("success");
    return context->GetContextId();
}

std::shared_ptr<ContextCallback> RemoteAuthServiceImpl::GetRemoteAuthContextCallback(std::string connectionName,
    Authentication::AuthenticationPara para)
{
    sptr<IIamCallback> callback(new RemoteIamCallback(connectionName));
    IF_FALSE_LOGE_AND_RETURN_VAL(callback != nullptr, nullptr);

    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    IF_FALSE_LOGE_AND_RETURN_VAL(contextCallback != nullptr, nullptr);
    // Verifier-side bridge to the peer device's SA; the peer re-gates at its own client boundary.
    contextCallback->SetSystemApiCaller(true);
    contextCallback->SetTraceUserId(para.userId);
    contextCallback->SetTraceAuthWidgetType(para.authType);
    contextCallback->SetTraceAuthType(para.authType);
    contextCallback->SetTraceAuthTrustLevel(para.atl);
    contextCallback->SetTraceSdkVersion(para.sdkVersion);
    contextCallback->SetTraceCallerName(para.callerName);
    contextCallback->SetTraceCallerType(para.callerType);
    return contextCallback;
}

int32_t RemoteAuthServiceImpl::ProcStartRemoteAuthRequest(const std::string &connectionName,
    const std::shared_ptr<Attributes> &request, std::shared_ptr<Attributes> &reply)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    IAM_LOGI("start");
    AuthParamInner authParam = {};
    bool getAuthParamRet = RemoteMsgUtil::DecodeAuthParam(*request, authParam);
    IF_FALSE_LOGE_AND_RETURN_VAL(getAuthParamRet, GENERAL_ERROR);

    if (authParam.userId == INVALID_USER_ID) {
        std::optional<int32_t> activeUserId;
        IF_FALSE_LOGE_AND_RETURN_VAL(IpcCommon::GetActiveUserId(activeUserId) == SUCCESS, GENERAL_ERROR);
        authParam.userId = activeUserId.value();
        IAM_LOGI("remote auth with invalid userId, use active userId %{public}d", authParam.userId);
    }

    std::string collectorNetworkId;
    bool getCollectorNetworkIdRet = request->GetStringValue(Attributes::ATTR_COLLECTOR_NETWORK_ID, collectorNetworkId);
    IF_FALSE_LOGE_AND_RETURN_VAL(getCollectorNetworkIdRet, GENERAL_ERROR);

    uint32_t collectorTokenId;
    bool getCollectorTokenIdRet = request->GetUint32Value(Attributes::ATTR_COLLECTOR_TOKEN_ID, collectorTokenId);
    IF_FALSE_LOGE_AND_RETURN_VAL(getCollectorTokenIdRet, GENERAL_ERROR);

    Authentication::AuthenticationPara para = {};
    para.userId = authParam.userId;
    para.authType = authParam.authType;
    para.atl = authParam.authTrustLevel;
    para.collectorTokenId = collectorTokenId;
    para.challenge = authParam.challenge;
    para.sdkVersion = INNER_API_VERSION_10000;

    bool getCallerNameRet = request->GetStringValue(Attributes::ATTR_CALLER_NAME, para.callerName);
    IF_FALSE_LOGE_AND_RETURN_VAL(getCallerNameRet, GENERAL_ERROR);
    bool getCallerTypeRet = request->GetInt32Value(Attributes::ATTR_CALLER_TYPE, para.callerType);
    IF_FALSE_LOGE_AND_RETURN_VAL(getCallerTypeRet, GENERAL_ERROR);

    RemoteAuthContextParam remoteAuthContextParam;
    remoteAuthContextParam.authType = authParam.authType;
    remoteAuthContextParam.connectionName = connectionName;
    remoteAuthContextParam.collectorNetworkId = collectorNetworkId;
    remoteAuthContextParam.executorInfoMsg = request->Serialize();

    auto contextCallback = GetRemoteAuthContextCallback(connectionName, para);
    IF_FALSE_LOGE_AND_RETURN_VAL(contextCallback != nullptr, GENERAL_ERROR);

    int32_t lastError = GENERAL_ERROR;
    auto contextId = StartRemoteAuthContext(para, remoteAuthContextParam, contextCallback, lastError);
    IF_FALSE_LOGE_AND_RETURN_VAL(contextId != BAD_CONTEXT_ID, lastError);

    bool setContextIdRet = reply->SetUint64Value(Attributes::ATTR_CONTEXT_ID, contextId);
    IF_FALSE_LOGE_AND_RETURN_VAL(setContextIdRet, GENERAL_ERROR);

    IAM_LOGI("success");
    return SUCCESS;
}

int32_t RemoteAuthServiceImpl::ProcQueryExecutorInfoRequest(const std::shared_ptr<Attributes> &request,
    std::shared_ptr<Attributes> &reply)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    IAM_LOGI("start");

    std::vector<int32_t> authTypes;
    bool getAuthTypesRet = request->GetInt32ArrayValue(Attributes::ATTR_AUTH_TYPES, authTypes);
    IF_FALSE_LOGE_AND_RETURN_VAL(getAuthTypesRet, GENERAL_ERROR);

    int32_t executorRole;
    bool getExecutorRoleRet = request->GetInt32Value(Attributes::ATTR_EXECUTOR_ROLE, executorRole);
    IF_FALSE_LOGE_AND_RETURN_VAL(getExecutorRoleRet, GENERAL_ERROR);

    std::string srcUdid;
    bool getSrcUdidRet = request->GetStringValue(Attributes::ATTR_MSG_SRC_UDID, srcUdid);
    IF_FALSE_LOGE_AND_RETURN_VAL(getSrcUdidRet, GENERAL_ERROR);

    ResultCode getQueryExecutorInfoRet = RemoteMsgUtil::GetQueryExecutorInfoReply(authTypes, executorRole,
        srcUdid, *reply);
    IF_FALSE_LOGE_AND_RETURN_VAL(getQueryExecutorInfoRet == SUCCESS, getQueryExecutorInfoRet);

    IAM_LOGI("success");
    return SUCCESS;
}

int32_t RemoteAuthServiceImpl::ProcBeginExecuteRequest(const std::shared_ptr<Attributes> &request,
    std::shared_ptr<Attributes> &reply)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    IAM_LOGI("start");

    std::shared_ptr<RemoteExecutorStub> executorStub = Common::MakeShared<RemoteExecutorStub>();
    IF_FALSE_LOGE_AND_RETURN_VAL(executorStub != nullptr, GENERAL_ERROR);

    RemoteExecuteTrace traceInfo;
    traceInfo.operationResult = executorStub->ProcBeginExecuteRequest(*request, traceInfo);
    ReportRemoteExecuteProc(traceInfo);
    IF_FALSE_LOGE_AND_RETURN_VAL(traceInfo.operationResult == SUCCESS, GENERAL_ERROR);

    scheduleId2executorStub_.emplace(traceInfo.scheduleId, executorStub);
    IAM_LOGI("scheduleId %{public}s begin execute success", GET_MASKED_STRING(traceInfo.scheduleId).c_str());
    return SUCCESS;
}

int32_t RemoteAuthServiceImpl::ProcEndExecuteRequest(const std::shared_ptr<Attributes> &request,
    std::shared_ptr<Attributes> &reply)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    IAM_LOGI("start");

    uint64_t scheduleId;
    bool getScheduleIdRet = request->GetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId);
    IF_FALSE_LOGE_AND_RETURN_VAL(getScheduleIdRet, GENERAL_ERROR);

    auto it = scheduleId2executorStub_.find(scheduleId);
    IF_FALSE_LOGE_AND_RETURN_VAL(it != scheduleId2executorStub_.end(), GENERAL_ERROR);
    scheduleId2executorStub_.erase(it);
    IAM_LOGI("scheduleId %{public}s end execute success", GET_MASKED_STRING(scheduleId).c_str());
    return SUCCESS;
}

RemoteAuthService &RemoteAuthService::GetInstance()
{
    return RemoteAuthServiceImpl::GetInstance();
}

#ifdef ENABLE_TEST
void RemoteAuthService::ResetInstance()
{
    RemoteAuthServiceImpl::ResetInstance();
}
#endif
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
