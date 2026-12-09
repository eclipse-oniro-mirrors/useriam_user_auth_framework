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

// Cases for RemoteAuthService (the verifier-device service): every Proc*

#define LOG_FILE_ID LOG_FILE_REMOTE_AUTH_SERVICE

#include "remote_auth_service.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "attributes.h"

#include "../common/remote_connect_fuzz_helper.h"
#include "authentication.h"
#include "co_auth_client_defines.h"
#include "co_auth_service.h"
#include "context_callback_impl.h"
#include "context_pool.h"
#include "device_manager_util.h"
#include "dummy_iam_callback_interface.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_executor/iam_executor_framework_types.h"
#include "iam_fuzz_test.h"
#include "iam_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "mock_executor_callback_fuzz.h"
#include "mock_ipc_common.h"
#include "parcel.h"
#include "remote_auth_context.h"
#include "remote_message.h"
#include "remote_msg_util.h"
#include "schedule_holder_context.h"
#include "user_auth_common_defines.h"

#define LOG_TAG "USER_AUTH_SA"

using namespace std;
using namespace OHOS::UserIam::Common;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

constexpr size_t SIGNED_REPLY_LEN = 8;
constexpr size_t SCHEDULE_DATA_MIN_LEN = 8;
constexpr int32_t START_ARM_SDK_VERSION = 12;
// START_REMOTE_AUTH request shapes: 0 complete, 1..5 drop one piece each
constexpr uint32_t START_SHAPE_NO_NETWORK_ID = 2;
constexpr uint32_t START_SHAPE_NO_TOKEN_ID = 3;
constexpr uint32_t START_SHAPE_NO_CALLER_NAME = 4;
constexpr uint32_t START_SHAPE_NO_CALLER_TYPE = 5;
constexpr uint32_t START_SHAPE_INVALID_USER = 6;
constexpr uint32_t START_SHAPE_LAST = 6;
// QUERY_EXECUTOR_INFO request shapes: one broken field per shape
constexpr uint32_t QUERY_SHAPE_TWO_TYPES = 2;
constexpr uint32_t QUERY_SHAPE_NO_ROLE = 3;
constexpr uint32_t QUERY_SHAPE_NO_SRC_UDID = 4;
constexpr uint32_t QUERY_SHAPE_NO_TYPES = 5;
constexpr uint32_t QUERY_SHAPE_ALL_IN_ONE = 6;
constexpr uint32_t QUERY_SHAPE_COUNT = 7;
// BEGIN_EXECUTE request shapes: one required key dropped per shape
constexpr uint32_t BEGIN_SHAPE_NO_CONN_NAME = 2;
constexpr uint32_t BEGIN_SHAPE_NO_SRC_UDID = 3;
constexpr uint32_t BEGIN_SHAPE_NO_SCHEDULE_DATA = 4;
constexpr uint32_t BEGIN_SHAPE_LAST = 4;

// Proc* handlers register endpoint listeners keyed by the connection name:
// a fresh name per request keeps each registration path reachable.
std::string NextServiceConnName(const std::string &prefix)
{
    static uint32_t seq = 0;
    return prefix + std::to_string(++seq);
}

// Pool for the query/execute flows: ALL_IN_ONE for PIN and FACE, a local
void RegisterServiceExecutors(Parcel &parcel)
{
    sptr<CoAuthService> service = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL);
    const std::string localUdid = LocalFuzzUdid();
    const int32_t allInOneTypes[] = {PIN, FACE};
    for (int32_t authType : allInOneTypes) {
        IpcExecutorRegisterInfo info = {};
        info.authType = authType;
        info.executorRole = ALL_IN_ONE;
        info.executorSensorHint = 1;
        info.executorMatcher = parcel.ReadUint32() % 2U;
        info.esl = static_cast<int32_t>(ESL1);
        info.deviceUdid = localUdid;
        uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
        sptr<IExecutorCallback> callback =
            sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
        (void)service->ExecutorRegister(info, callback, executorIndex);
    }
    const int32_t roles[] = {COLLECTOR, VERIFIER, COLLECTOR};
    for (int32_t role : roles) {
        IpcExecutorRegisterInfo info = {};
        info.authType = role == COLLECTOR ? FINGERPRINT : FACE;
        info.executorRole = role;
        info.executorSensorHint = 1;
        info.executorMatcher = parcel.ReadUint32() % 2U;
        info.esl = static_cast<int32_t>(ESL1);
        info.deviceUdid = role == COLLECTOR && info.authType == FACE ? "foreignudid123456" : localUdid;
        uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
        sptr<IExecutorCallback> callback =
            sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
        (void)service->ExecutorRegister(info, callback, executorIndex);
    }
    DrainPendingTasks();
}

// START_REMOTE_AUTH request; shape 0 is complete (with an executor reply so
// the scheduled RemoteAuthContext decodes one), 1..5 drop one required piece
// each and 6 uses INVALID_USER_ID for the active-user fallback.
std::shared_ptr<Attributes> MakeStartRemoteAuth(Parcel &parcel, const std::string &conn, uint32_t shape)
{
    auto request = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN_VAL(request != nullptr, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, START_REMOTE_AUTH);
    AuthParamInner authParam = {};
    authParam.userId = shape == START_SHAPE_INVALID_USER ? INVALID_USER_ID : MAIN_USER_ID;
    authParam.authType = static_cast<AuthType>(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    authParam.authTrustLevel = static_cast<AuthTrustLevel>(ATL1);
    authParam.challenge.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    if (shape != 1) { // 1: no auth param -> DecodeAuthParam failure arm
        (void)RemoteMsgUtil::EncodeAuthParam(authParam, *request);
    }
    if (shape != START_SHAPE_NO_NETWORK_ID) {
        request->SetStringValue(Attributes::ATTR_COLLECTOR_NETWORK_ID, "fuzznetworkid");
    }
    if (shape != START_SHAPE_NO_TOKEN_ID) {
        request->SetUint32Value(Attributes::ATTR_COLLECTOR_TOKEN_ID, parcel.ReadUint32());
    }
    if (shape != START_SHAPE_NO_CALLER_NAME) {
        request->SetStringValue(Attributes::ATTR_CALLER_NAME, "com.test.sample");
    }
    if (shape != START_SHAPE_NO_CALLER_TYPE) {
        request->SetInt32Value(Attributes::ATTR_CALLER_TYPE, static_cast<int32_t>(TRACE_AUTH_USER_BEHAVIOR));
    }
    if (shape == 0) {
        ExecutorInfo info = {};
        info.authType = authParam.authType;
        info.executorRole = COLLECTOR;
        info.executorSensorHint = 1;
        info.esl = ESL1;
        info.deviceUdid = LocalFuzzUdid();
        (void)RemoteMsgUtil::EncodeQueryExecutorInfoReply({info}, std::vector<uint8_t>(SIGNED_REPLY_LEN, 1), *request);
    }
    return request;
}

// Direct StartRemoteAuthContext arms plus the pool-full Schedule failure.
void RunStartContextArms(Parcel &parcel, RemoteAuthService &service)
{
    Authentication::AuthenticationPara para = {};
    para.userId = MAIN_USER_ID;
    para.authType = FACE;
    para.atl = static_cast<AuthTrustLevel>(ATL1);
    para.callerName = "com.test.sample";
    para.sdkVersion = START_ARM_SDK_VERSION;
    RemoteAuthContextParam remoteParam = {};
    remoteParam.authType = FACE;
    remoteParam.connectionName = NextServiceConnName("sacconn");
    remoteParam.collectorNetworkId = "fuzznetworkid";
    int lastError = 0;
    (void)service.StartRemoteAuthContext(para, remoteParam, nullptr, lastError); // null callback arm
    if (parcel.ReadBool()) {
        IpcCommon::SetSkipActiveUserIdCallerFlag(true); // active-user lookup failure arm
    }
    auto contextCallback = Common::MakeShared<ContextCallbackImpl>(
        new (std::nothrow) DummyIamCallbackInterface(), static_cast<OperationType>(TRACE_AUTH_USER_BEHAVIOR));
    IF_FALSE_LOGE_AND_RETURN(contextCallback != nullptr);
    (void)service.StartRemoteAuthContext(para, remoteParam, contextCallback, lastError);
    for (uint32_t i = 0; i <= 101U; ++i) {
        remoteParam.connectionName = NextServiceConnName("fillconn");
        (void)service.StartRemoteAuthContext(para, remoteParam, contextCallback, lastError);
    }
    DrainPendingTasks();
}

void FuzzRemoteServiceStartAuth(Parcel &parcel)
{
    IAM_LOGI("begin");
    RegisterServiceExecutors(parcel);
    RemoteAuthService &service = RemoteAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service.Start());
    auto reply = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr);
    // every shape once per dispatch: each missing-field arm of the decode
    // ladder and the INVALID_USER_ID active-user fallback stay deterministic
    for (uint32_t shape = 0; shape <= START_SHAPE_LAST; ++shape) {
        const std::string conn = NextServiceConnName("saconn");
        auto request = MakeStartRemoteAuth(parcel, conn, shape);
        IF_FALSE_LOGE_AND_RETURN(request != nullptr);
        (void)service.ProcStartRemoteAuthRequest(conn, request, reply);
        auto onMsgReply = Common::MakeShared<Attributes>();
        IF_FALSE_LOGE_AND_RETURN(onMsgReply != nullptr);
        service.OnMessage(conn, "fuzzsrc", request, onMsgReply); // START_REMOTE_AUTH switch arm
    }
    RunStartContextArms(parcel, service);
    IAM_LOGI("end");
}

// QUERY_EXECUTOR_INFO request; shapes 1..5 drop or break one field each
std::shared_ptr<Attributes> MakeQueryExecutorInfo(Parcel &parcel, uint32_t shape)
{
    auto request = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN_VAL(request != nullptr, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, QUERY_EXECUTOR_INFO);
    std::vector<int32_t> authTypes;
    if (shape != 1 && shape != QUERY_SHAPE_TWO_TYPES && shape != QUERY_SHAPE_NO_TYPES) {
        authTypes.push_back(REMOTE_AUTH_TYPES[parcel.ReadUint32() % 3U]);
    }
    if (shape == QUERY_SHAPE_TWO_TYPES) {
        authTypes.push_back(FACE);
        authTypes.push_back(FINGERPRINT);
    }
    if (!authTypes.empty()) {
        request->SetInt32ArrayValue(Attributes::ATTR_AUTH_TYPES, authTypes);
    }
    if (shape != QUERY_SHAPE_NO_ROLE) {
        request->SetInt32Value(Attributes::ATTR_EXECUTOR_ROLE,
            shape == QUERY_SHAPE_ALL_IN_ONE ? static_cast<int32_t>(ALL_IN_ONE) : static_cast<int32_t>(COLLECTOR));
    }
    if (shape != QUERY_SHAPE_NO_SRC_UDID) {
        request->SetStringValue(Attributes::ATTR_MSG_SRC_UDID, LocalFuzzUdid());
    }
    return request;
}

void FuzzRemoteServiceQuery(Parcel &parcel)
{
    IAM_LOGI("begin");
    RegisterServiceExecutors(parcel);
    RemoteAuthService &service = RemoteAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service.Start());
    auto reply = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr);
    auto keepAlive = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(keepAlive != nullptr);
    keepAlive->SetInt32Value(Attributes::ATTR_MSG_TYPE, KEEP_ALIVE);
    service.OnMessage("qconn", "fuzzsrc", keepAlive, reply); // KEEP_ALIVE switch arm
    auto unknown = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(unknown != nullptr);
    unknown->SetInt32Value(Attributes::ATTR_MSG_TYPE, SEND_REMOTE_AUTH_TIP);
    service.OnMessage("qconn", "fuzzsrc", unknown, reply); // unsupported switch arm
    auto noType = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(noType != nullptr);
    service.OnMessage("qconn", "fuzzsrc", noType, reply); // missing ATTR_MSG_TYPE arm
    std::shared_ptr<Attributes> nullMsg;
    service.OnMessage("qconn", "fuzzsrc", nullMsg, reply); // null request arm (OnMessage guards it)
    service.OnMessage("qconn", "fuzzsrc", keepAlive, nullMsg);
    // direct Proc* calls take a non-null request: only OnMessage guards it
    for (uint32_t shape = 0; shape < QUERY_SHAPE_COUNT; ++shape) {
        auto queryReply = Common::MakeShared<Attributes>();
        IF_FALSE_LOGE_AND_RETURN(queryReply != nullptr);
        auto query = MakeQueryExecutorInfo(parcel, shape);
        IF_FALSE_LOGE_AND_RETURN(query != nullptr);
        (void)service.ProcQueryExecutorInfoRequest(query, queryReply);
        service.OnMessage("qconn", "fuzzsrc", query, queryReply); // QUERY_EXECUTOR_INFO switch arm
    }
    DrainPendingTasks();
    IAM_LOGI("end");
}

// BEGIN_EXECUTE request; shapes 1..4 drop one required key each for the
// getter failure arms of the stub's ProcBeginExecuteRequest; shape 0 is the
// complete request the service stores its stub under.
std::shared_ptr<Attributes> MakeBeginExecute(Parcel &parcel, const std::string &conn, uint32_t shape,
    uint64_t scheduleId)
{
    auto request = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN_VAL(request != nullptr, nullptr);
    request->SetInt32Value(Attributes::ATTR_MSG_TYPE, BEGIN_EXECUTE);
    if (shape != 1) {
        request->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId);
    }
    if (shape != BEGIN_SHAPE_NO_CONN_NAME) {
        request->SetStringValue(Attributes::ATTR_CONNECTION_NAME, conn);
    }
    if (shape != BEGIN_SHAPE_NO_SRC_UDID) {
        request->SetStringValue(Attributes::ATTR_MSG_SRC_UDID, LocalFuzzUdid());
    }
    if (shape != BEGIN_SHAPE_NO_SCHEDULE_DATA) {
        std::vector<uint8_t> scheduleData(SCHEDULE_DATA_MIN_LEN + parcel.ReadUint32() % 24U, parcel.ReadUint8());
        request->SetUint8ArrayValue(Attributes::ATTR_SCHEDULE_DATA, scheduleData);
    }
    return request;
}

void FuzzRemoteServiceBeginEnd(Parcel &parcel)
{
    IAM_LOGI("begin");
    RegisterServiceExecutors(parcel);
    RemoteAuthService &service = RemoteAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service.Start());
    auto reply = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(reply != nullptr);
    const uint64_t scheduleId = 1 + parcel.ReadUint64() % 5U;
    const std::string conn = NextServiceConnName("beconn");
    for (uint32_t shape = 1; shape <= BEGIN_SHAPE_LAST; ++shape) {
        auto partial = MakeBeginExecute(parcel, conn + std::to_string(shape), shape, scheduleId);
        IF_FALSE_LOGE_AND_RETURN(partial != nullptr);
        (void)service.ProcBeginExecuteRequest(partial, reply);
    }
    auto full = MakeBeginExecute(parcel, conn, 0, scheduleId);
    IF_FALSE_LOGE_AND_RETURN(full != nullptr);
    (void)service.ProcBeginExecuteRequest(full, reply);
    auto onMsgReply = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(onMsgReply != nullptr);
    // BEGIN_EXECUTE switch arm; the same connection name also takes the
    // stub's listener-already-registered arm
    service.OnMessage(conn, "fuzzsrc", full, onMsgReply);
    DrainPendingTasks();
    // a holder context for the remote schedule lands in the pool: the
    // schedule id the stub registered under is the mock engine's counter
    auto holderNode = ContextPool::Instance().SelectScheduleNodeByScheduleId(1);
    IAM_LOGI("holder lookup hit: %{public}d", holderNode != nullptr);
    auto endReply = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(endReply != nullptr);
    auto endMissing = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(endMissing != nullptr);
    endMissing->SetInt32Value(Attributes::ATTR_MSG_TYPE, END_EXECUTE);
    (void)service.ProcEndExecuteRequest(endMissing, endReply); // missing schedule id arm
    auto endUnknown = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(endUnknown != nullptr);
    endUnknown->SetInt32Value(Attributes::ATTR_MSG_TYPE, END_EXECUTE);
    endUnknown->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId + 100U);
    (void)service.ProcEndExecuteRequest(endUnknown, endReply); // unknown-id arm
    auto endHit = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(endHit != nullptr);
    endHit->SetInt32Value(Attributes::ATTR_MSG_TYPE, END_EXECUTE);
    endHit->SetUint64Value(Attributes::ATTR_SCHEDULE_ID, scheduleId);
    (void)service.ProcEndExecuteRequest(endHit, endReply); // stored-stub erase arm
    service.OnMessage(conn, "fuzzsrc", endHit, endReply); // END_EXECUTE switch arm
    DrainPendingTasks();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzRemoteServiceStartAuth);
IAM_FUZZ_REGISTER(FuzzRemoteServiceQuery);
IAM_FUZZ_REGISTER(FuzzRemoteServiceBeginEnd);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
