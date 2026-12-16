/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "mock_iuser_auth_engine.h"

#include <algorithm>

#include "fuzz_env.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {

namespace {
constexpr auto ABANDON_SHAPE_MAX = 9U;
constexpr auto ACQUIRE_CB_CHANCE_DEN = 4;
constexpr auto ACQUIRE_MSG_BYTE_LEN = 16;
constexpr auto AUTH_TOKEN_BYTE_LEN = 64;
constexpr auto AUTH_TOKEN_BYTE_LEN_32 = 32;
constexpr auto AVAILABLE_CHECK_CHANCE_DEN = 5;
constexpr auto AVAILABLE_CHECK_CHANCE_NUM = 4;
constexpr auto DELETE_SHAPE_MAX = 18U;
constexpr auto EMPTY_SCHEDULE_MODULO = 5U;
constexpr auto EXECUTOR_MSG_BYTE_LEN = 32;
constexpr auto EXECUTOR_PUB_KEY_LEN = 32;
constexpr auto FIXED_REMAIN_ATTEMPTS = 5;
constexpr auto MAX_ENROLLED_INFOS = 3;
constexpr auto MAX_EXECUTOR_TEMPLATE_IDS = 2;
constexpr auto MOCK_SUCCESS_PCT = 80;
constexpr auto MOCK_SUCCESS_PCT_HIGH = 85;
constexpr auto MOCK_SUCCESS_PCT_LOW = 75;
constexpr auto PIN_EXPIRED_CHANCE_DEN = 100;
constexpr auto PIN_EXPIRED_CHANCE_NUM = 15;
constexpr auto PIN_EXPIRED_PERIOD_DEFAULT = 30;
constexpr auto PIN_EXPIRED_PERIOD_MAX = 100;
constexpr auto PUBLIC_KEY_CHANCE_DEN = 2;
constexpr auto REUSE_PASS_CHANCE_DEN = 10;
constexpr auto REUSE_PASS_CHANCE_NUM = 3;
constexpr auto ROLE_TUPLE_INDEX = 2;
constexpr auto ROOT_SECRET_BYTE_LEN = 32;
constexpr auto SHAPE_MODULO = 20U;
constexpr auto SIGNED_EXECUTOR_INFO_LEN = 64;
constexpr auto VALID_TYPES_CHANCE_DEN = 10;
constexpr auto VALID_TYPES_CHANCE_NUM = 8;
} // namespace
namespace {
using Common::FuzzEnv;

constexpr size_t MAX_MOCK_EXECUTORS = 16;
constexpr int32_t AUTH_MODE = AUTH;      // ScheduleMode::AUTH
constexpr int32_t IDENTIFY_MODE = IDENTIFY; // ScheduleMode::IDENTIFY
} // namespace

MockIUserAuthEngine &MockIUserAuthEngine::Instance()
{
    static MockIUserAuthEngine engine;
    return engine;
}

void MockIUserAuthEngine::Reset()
{
    executors_.clear();
    statusCallback_ = nullptr;
    messageCallback_ = nullptr;
    nextExecutorIndex_ = 1;
    nextScheduleId_ = 1;
    fixedAuthResult_ = false;
}

void MockIUserAuthEngine::FireStatusCallback(bool running)
{
    if (statusCallback_ != nullptr) {
        statusCallback_(running);
    }
}

void MockIUserAuthEngine::FireMessageCallback(uint64_t scheduleId, int32_t destRole,
    const std::vector<uint8_t> &msg)
{
    if (messageCallback_ != nullptr) {
        (void)messageCallback_->OnMessage(scheduleId, destRole, msg);
    }
}

int32_t MockIUserAuthEngine::SimpleResult(uint32_t successPct)
{
    return FuzzEnv::Current().ConsumeResultCode(successPct);
}

bool MockIUserAuthEngine::SelectExecutorIndexes(int32_t authType, bool typeMatched,
    std::vector<uint64_t> &indexes)
{
    indexes.clear();
    uint64_t allInOne = 0;
    uint64_t collector = 0;
    uint64_t verifier = 0;
    for (const auto &entry : executors_) {
        bool match = typeMatched ? (std::get<1>(entry) == authType) : true;
        if (!match) {
            continue;
        }
        uint64_t index = std::get<0>(entry);
        int32_t role = std::get<ROLE_TUPLE_INDEX>(entry);
        if (role == ALL_IN_ONE && allInOne == 0) {
            allInOne = index;
        }
        if (role == COLLECTOR && collector == 0) {
            collector = index;
        }
        if (role == VERIFIER && verifier == 0) {
            verifier = index;
        }
    }
    if (allInOne != 0) {
        indexes.push_back(allInOne);
        return true;
    }
    if (collector != 0 && verifier != 0) {
        indexes.push_back(collector);
        indexes.push_back(verifier);
        return true;
    }
    if (typeMatched && !executors_.empty()) {
        return SelectExecutorIndexes(authType, false, indexes);
    }
    return false;
}

void MockIUserAuthEngine::FillOneSchedule(int32_t authType, int32_t scheduleMode, EngScheduleInfo &info)
{
    constexpr auto maxTemplateCount = 2;
    FuzzEnv &env = FuzzEnv::Current();
    info = {};
    info.scheduleId = nextScheduleId_++;
    info.authType = authType;
    info.scheduleMode = scheduleMode;
    info.executorMatcher = env.ConsumeUint32();
    // 1..2 template ids: SimpleAuthContext::GetPropertyTemplateIds and
    // ScheduleNodeImpl::GetScheduleAttribute need a non-empty list
    uint32_t templateCount = env.ConsumeInRange<uint32_t>(1, maxTemplateCount, 1);
    for (uint32_t i = 0; i < templateCount; ++i) {
        info.templateIds.push_back(env.ConsumeUint64(1));
    }
    std::vector<uint64_t> indexes;
    if (!SelectExecutorIndexes(authType, true, indexes)) {
        // unregistered index: ScheduleNodeHelper::ScheduleInfoToExecutors fails
        info.executorIndexes.push_back(env.ConsumeUint64(1));
        info.executorMessages.push_back(env.ConsumeBytes(EXECUTOR_MSG_BYTE_LEN));
        return;
    }
    for (size_t i = 0; i < indexes.size(); ++i) {
        info.executorIndexes.push_back(indexes[i]);
        info.executorMessages.push_back(env.ConsumeBytes(EXECUTOR_MSG_BYTE_LEN));
    }
}

int32_t MockIUserAuthEngine::FillAuthScheduleInfos(int32_t authType, std::vector<EngScheduleInfo> &scheduleInfos)
{
    constexpr auto emptyListShapeMax = 18;
    constexpr auto oneInfoShapeMax = 16;
    constexpr auto validScheduleShapeMax = 13;
    FuzzEnv &env = FuzzEnv::Current();
    uint32_t shape = env.ConsumeUint8() % SHAPE_MODULO;
    if (shape < oneInfoShapeMax) { // 65% one valid + 15% one invalid schedule
        EngScheduleInfo info;
        if (shape < validScheduleShapeMax) {
            FillOneSchedule(authType, AUTH_MODE, info);
        } else {
            info = {};
            info.scheduleId = nextScheduleId_++;
            info.authType = authType;
            info.scheduleMode = AUTH_MODE;
            info.executorIndexes.push_back(env.ConsumeUint64(1));
            info.executorMessages.push_back(env.ConsumeBytes(EXECUTOR_MSG_BYTE_LEN));
            if (env.ConsumeBool(false)) {
                info.executorIndexes.push_back(env.ConsumeUint64(1)); // size mismatch vs messages
            }
        }
        scheduleInfos.push_back(info);
        return SUCCESS;
    }
    if (shape < emptyListShapeMax) { // 10%: empty list hits the infos.empty() arm
        return SUCCESS;
    }
    EngScheduleInfo first; // 10%: two entries hits the size != 1 arm
    FillOneSchedule(authType, AUTH_MODE, first);
    scheduleInfos.push_back(first);
    EngScheduleInfo second;
    FillOneSchedule(authType, AUTH_MODE, second);
    scheduleInfos.push_back(second);
    return SUCCESS;
}

void MockIUserAuthEngine::FillSendMsg(std::vector<EngExecutorSendMsg> &msgs)
{
    constexpr auto sendMsgChanceDen = 5;
    constexpr auto sendMsgChanceNum = 2;
    FuzzEnv &env = FuzzEnv::Current();
    // ~40%: a registered executorIndex in the result drives
    // SimpleAuthContext::SendAuthExecutorMsg
    if (!env.ConsumeChance(sendMsgChanceNum, sendMsgChanceDen, false)) {
        return;
    }
    std::vector<uint64_t> indexes;
    if (!SelectExecutorIndexes(env.ConsumeInt32(FACE), false, indexes) || indexes.empty()) {
        return;
    }
    EngExecutorSendMsg sendMsg;
    sendMsg.executorIndex = indexes.front();
    sendMsg.commandId = env.ConsumeInt32(0);
    sendMsg.msg = env.ConsumeBytes(EXECUTOR_MSG_BYTE_LEN);
    msgs.push_back(sendMsg);
}

void MockIUserAuthEngine::FillAuthResult(EngAuthResultInfo &info)
{
    constexpr auto remoteAuthMsgByteLen = 32;
    constexpr auto tokenFillChanceDen = 2;
    constexpr auto trustLevelChanceDen = 2;
    FuzzEnv &env = FuzzEnv::Current();
    info = {};
    info.result = env.PickOne<int32_t>({SUCCESS, FAIL, LOCKED, CANCELED, TIMEOUT, GENERAL_ERROR}, SUCCESS);
    if (env.ConsumeChance(1, trustLevelChanceDen, true)) {
        info.authTrustLevel = env.PickOne<uint32_t>({ATL1, ATL2, ATL3, ATL4}, ATL1);
    }
    info.lockoutDuration = env.ConsumeInt32(0);
    info.remainAttempts = env.ConsumeInt32(0);
    info.userId = env.ConsumeInt32(MAIN_USER_ID);
    info.credentialId = env.ConsumeUint64(1);
    info.pinExpiredInfo = env.ConsumeInt64(0);
    info.reEnrollFlag = env.ConsumeBool(false);
    if (info.result == SUCCESS || env.ConsumeChance(1, tokenFillChanceDen, true)) {
        info.token = env.ConsumeBytes(AUTH_TOKEN_BYTE_LEN);
        if (info.token.empty() && info.result == SUCCESS) {
            info.token.push_back(1); // SUCCESS without a token is a dead end downstream
        }
    }
    info.rootSecret = env.ConsumeBytes(ROOT_SECRET_BYTE_LEN);
    info.remoteAuthResultMsg = env.ConsumeBytes(remoteAuthMsgByteLen);
    FillSendMsg(info.msgs);
}

void MockIUserAuthEngine::FillEnrolledState(EngEnrolledState &enrolledState)
{
    FuzzEnv &env = FuzzEnv::Current();
    enrolledState.credentialDigest = env.ConsumeUint64(1);
    enrolledState.credentialCount = env.ConsumeUint16(1);
}

void MockIUserAuthEngine::FillCredentialInfo(EngCredentialInfo &info, int32_t authType)
{
    FuzzEnv &env = FuzzEnv::Current();
    info = {};
    std::vector<uint64_t> indexes;
    if (!SelectExecutorIndexes(authType, true, indexes)) {
        (void)SelectExecutorIndexes(authType, false, indexes);
    }
    if (!indexes.empty()) {
        info.executorIndex = indexes.front();
    }
    info.credentialId = env.ConsumeUint64(1);
    info.templateId = env.ConsumeUint64(1);
    info.authType = authType;
    info.executorMatcher = env.ConsumeUint32();
    info.executorSensorHint = env.ConsumeUint32(1);
    // PRIVATE_PIN splits the two arms of GetPropertyTemplateIds (question vs
    // non-question sub type); the other types keep the wider mix
    info.authSubType = (authType == PRIVATE_PIN)
        ? env.PickOne<int32_t>({PIN_QUESTION, PIN_SIX}, PIN_SIX)
        : env.PickOne<int32_t>({PIN_SIX, PIN_NUMBER, PIN_MIXED, PIN_FOUR, PIN_QUESTION}, PIN_SIX);
    info.isAbandoned = env.ConsumeBool(false);
    info.validityPeriod = env.ConsumeInt64(0);
}

void MockIUserAuthEngine::FillDeletedInfos(std::vector<EngCredentialInfo> &infos)
{
    constexpr auto maxDeletedInfoCount = 2;
    FuzzEnv &env = FuzzEnv::Current();
    uint32_t count = env.ConsumeInRange<uint32_t>(1, maxDeletedInfoCount, 1);
    for (uint32_t i = 0; i < count; ++i) {
        EngCredentialInfo info;
        int32_t authType = env.PickOne<int32_t>({PIN, FACE, FINGERPRINT, PRIVATE_PIN}, PIN);
        FillCredentialInfo(info, authType);
        infos.push_back(info);
    }
}

void MockIUserAuthEngine::FillEnrollResultInfo(EngEnrollResultInfo &info)
{
    FuzzEnv &env = FuzzEnv::Current();
    info = {};
    info.credentialId = env.ConsumeUint64(1);
    FillCredentialInfo(info.oldInfo, env.PickOne<int32_t>({PIN, FACE, FINGERPRINT}, PIN));
    info.rootSecret = env.ConsumeBytes(ROOT_SECRET_BYTE_LEN);
    if (info.rootSecret.empty()) {
        info.rootSecret.push_back(1); // empty secret is a dead end downstream
    }
    info.oldRootSecret = env.ConsumeBytes(ROOT_SECRET_BYTE_LEN);
    info.authToken = env.ConsumeBytes(AUTH_TOKEN_BYTE_LEN);
    if (info.authToken.empty()) {
        info.authToken.push_back(1);
    }
}

void MockIUserAuthEngine::FillLaunchServiceInfos(std::vector<EngLaunchServiceFlatInfo> &infos)
{
    constexpr auto additionalInfoMaxLen = 16;
    constexpr auto appIdentifierMaxLen = 16;
    constexpr auto maxAppIndex = 8;
    constexpr auto maxFuzzUid = 20000;
    constexpr auto maxLaunchServiceInfos = 2;
    constexpr auto moduleNameMaxLen = 16;
    constexpr auto ownerBundleNameMaxLen = 16;
    constexpr auto serviceNameMaxLen = 16;
    FuzzEnv &env = FuzzEnv::Current();
    uint32_t count = env.ConsumeInRange<uint32_t>(0, maxLaunchServiceInfos, 1);
    for (uint32_t i = 0; i < count; ++i) {
        EngLaunchServiceFlatInfo info = {};
        info.uid = env.ConsumeInRange<int32_t>(1, maxFuzzUid, MAIN_USER_ID);
        info.serviceKey.serviceName = env.ConsumeString(serviceNameMaxLen);
        info.serviceKey.moduleName = env.ConsumeString(moduleNameMaxLen);
        info.bundleInfo.ownerBundleName = env.ConsumeString(ownerBundleNameMaxLen);
        info.bundleInfo.appIndex = env.ConsumeInRange<int32_t>(0, maxAppIndex, 0);
        info.bundleInfo.appIdentifier = env.ConsumeString(appIdentifierMaxLen);
        info.serviceInfo.serviceType = env.PickOne<EngLaunchServiceType>(
            {EngLaunchServiceType::NORMAL_AGENT, EngLaunchServiceType::PRIVILEGED_DAEMON},
            EngLaunchServiceType::NORMAL_AGENT);
        info.serviceInfo.additionalInfo = env.ConsumeString(additionalInfoMaxLen);
        info.activeState = env.PickOne<EngLaunchServiceState>(
            {EngLaunchServiceState::AGENT_ACTIVE, EngLaunchServiceState::DAEMON_ACTIVE},
            EngLaunchServiceState::AGENT_ACTIVE);
        info.isForbidden = env.ConsumeBool(false);
        infos.push_back(info);
    }
}

int32_t MockIUserAuthEngine::Init(const std::string &deviceUdid)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::AddExecutor(const CoAuthInterface::ExecutorRegisterInfo &info, uint64_t &index,
    std::vector<uint8_t> &publicKey, std::vector<uint64_t> &templateIds)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT_HIGH);
    if (ret != SUCCESS) {
        return ret;
    }
    if (executors_.size() >= MAX_MOCK_EXECUTORS) {
        return SUCCESS;
    }
    index = nextExecutorIndex_++;
    executors_.emplace_back(index, static_cast<int32_t>(info.authType), static_cast<int32_t>(info.executorRole),
        info.executorMatcher);
    if (env.ConsumeChance(1, PUBLIC_KEY_CHANCE_DEN, true)) {
        publicKey = env.ConsumeBytes(EXECUTOR_PUB_KEY_LEN);
    }
    uint32_t count = env.ConsumeInRange<uint32_t>(0, MAX_EXECUTOR_TEMPLATE_IDS, 0);
    for (uint32_t i = 0; i < count; ++i) {
        templateIds.push_back(env.ConsumeUint64(1));
    }
    return SUCCESS;
}

int32_t MockIUserAuthEngine::DeleteExecutor(uint64_t index)
{
    // unmatched on purpose: the pool entry is gone either way, so keep the
    // executor bookkeeping consistent even when disarmed
    executors_.erase(std::remove_if(executors_.begin(), executors_.end(),
        [index](const std::tuple<uint64_t, int32_t, int32_t, uint32_t> &entry) {
            return std::get<0>(entry) == index;
        }),
        executors_.end());
    return FuzzEnv::Current().ConsumeResultCode(MOCK_SUCCESS_PCT_HIGH);
}

int32_t MockIUserAuthEngine::OpenSession(int32_t userId, std::vector<uint8_t> &challenge)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT_HIGH);
    if (ret != SUCCESS) {
        return ret;
    }
    challenge = env.ConsumeBytes(MAX_CHALLENG_LEN);
    if (challenge.empty()) {
        challenge.assign(MAX_CHALLENG_LEN, env.ConsumeUint8(1));
    }
    return SUCCESS;
}

int32_t MockIUserAuthEngine::CloseSession(int32_t userId)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::BeginEnrollment(const std::vector<uint8_t> &authToken, const EngEnrollParam &param,
    EngScheduleInfo &info)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillOneSchedule(param.authType, AUTH_MODE, info);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::UpdateEnrollmentResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
    EngEnrollResultInfo &info)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillEnrollResultInfo(info);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::CancelEnrollment(int32_t userId)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::BeginAuthentication(uint64_t contextId, const EngAuthParam &param,
    std::vector<EngScheduleInfo> &scheduleInfos)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    return FillAuthScheduleInfos(param.authType, scheduleInfos);
}

int32_t MockIUserAuthEngine::UpdateAuthenticationResult(uint64_t contextId, const std::vector<uint8_t> &scheduleResult,
    EngAuthResultInfo &info, EngEnrolledState &enrolledState, AcquireInfoCallback &acquireInfoCallback)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    if (acquireInfoCallback != nullptr && env.ConsumeChance(1, ACQUIRE_CB_CHANCE_DEN, false)) {
        acquireInfoCallback(SCHEDULER, env.ConsumeInt32(0), env.ConsumeBytes(ACQUIRE_MSG_BYTE_LEN));
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    FillAuthResult(info);
    FillEnrolledState(enrolledState);
    return ret;
}

int32_t MockIUserAuthEngine::CancelAuthentication(uint64_t contextId)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::GetCredential(int32_t userId, int32_t authType, std::vector<EngCredentialInfo> &infos)
{
    constexpr auto maxCredentialInfos = 2;
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    uint32_t count = env.ConsumeInRange<uint32_t>(1, maxCredentialInfos, 1);
    for (uint32_t i = 0; i < count; ++i) {
        EngCredentialInfo info;
        FillCredentialInfo(info, authType);
        infos.push_back(info);
    }
    return SUCCESS;
}

int32_t MockIUserAuthEngine::DeleteCredential(int32_t userId, uint64_t credentialId,
    const std::vector<uint8_t> &authToken, EngCredentialOperateResult &operateResult)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    operateResult = {};
    // 45% abandon (DeleteImpl::StartSchedule -> DeleteContext runs a schedule),
    // 45% plain delete, 10% pin update: the split keeps the whole
    // DelCredential -> DeleteContext chain as likely as the terminal delete
    uint32_t shape = env.ConsumeUint8() % SHAPE_MODULO;
    if (shape < ABANDON_SHAPE_MAX) {
        operateResult.operateType = CREDENTIAL_ABANDON;
    } else if (shape < DELETE_SHAPE_MAX) {
        operateResult.operateType = CREDENTIAL_DELETE;
    } else {
        operateResult.operateType = PIN_UPDATE;
    }
    FillOneSchedule(env.PickOne<int32_t>({PIN, FACE, FINGERPRINT}, PIN), AUTH_MODE,
        operateResult.scheduleInfo);
    FillDeletedInfos(operateResult.credentialInfos);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::GetAvailableStatus(int32_t userId, int32_t authType, uint32_t authTrustLevel,
    int32_t &checkResult)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    checkResult = env.ConsumeResultCode(MOCK_SUCCESS_PCT_LOW);
    if (env.ConsumeChance(AVAILABLE_CHECK_CHANCE_NUM, AVAILABLE_CHECK_CHANCE_DEN, true)) {
        return SUCCESS;
    }
    return env.ConsumeResultCode(0);
}

int32_t MockIUserAuthEngine::GetUserInfo(int32_t userId, uint64_t &secureUid, int32_t &pinSubType,
    std::vector<EnrolledInfo> &infos)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    secureUid = env.ConsumeUint64(1);
    pinSubType = env.PickOne<int32_t>({PIN_SIX, PIN_NUMBER, PIN_MIXED, PIN_FOUR}, PIN_SIX);
    uint32_t count = env.ConsumeInRange<uint32_t>(0, MAX_ENROLLED_INFOS, 1);
    for (uint32_t i = 0; i < count; ++i) {
        EnrolledInfo enrolled = {};
        enrolled.authType = env.PickOne<AuthType>({PIN, FACE, FINGERPRINT}, PIN);
        enrolled.enrolledId = env.ConsumeUint64(1);
        infos.push_back(enrolled);
    }
    return SUCCESS;
}

int32_t MockIUserAuthEngine::DeleteUser(int32_t userId, const std::vector<uint8_t> &authToken,
    std::vector<EngCredentialInfo> &deletedInfos, std::vector<uint8_t> &rootSecret)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillDeletedInfos(deletedInfos);
    rootSecret = env.ConsumeBytes(ROOT_SECRET_BYTE_LEN);
    if (rootSecret.empty()) {
        rootSecret.push_back(1);
    }
    return SUCCESS;
}

int32_t MockIUserAuthEngine::EnforceDeleteUser(int32_t userId, std::vector<EngCredentialInfo> &deletedInfos)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillDeletedInfos(deletedInfos);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::GetAllExtUserInfo(std::vector<EngExtUserInfo> &userInfos)
{
    constexpr auto MAX_ENROLLED_INFOS_2 = 2;
    constexpr auto maxExtUserInfos = 2;
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    uint32_t count = env.ConsumeInRange<uint32_t>(1, maxExtUserInfos, 1);
    for (uint32_t i = 0; i < count; ++i) {
        EngExtUserInfo info = {};
        info.userId = env.ConsumeInt32(MAIN_USER_ID);
        info.userInfo.secureUid = env.ConsumeUint64(1);
        info.userInfo.pinSubType = env.PickOne<int32_t>({PIN_SIX, PIN_NUMBER, PIN_MIXED}, PIN_SIX);
        uint32_t enrolledCount = env.ConsumeInRange<uint32_t>(0, MAX_ENROLLED_INFOS_2, 1);
        for (uint32_t j = 0; j < enrolledCount; ++j) {
            EnrolledInfo enrolled = {};
            enrolled.authType = env.PickOne<AuthType>({PIN, FACE, FINGERPRINT}, PIN);
            enrolled.enrolledId = env.ConsumeUint64(1);
            info.userInfo.enrolledInfos.push_back(enrolled);
        }
        userInfos.push_back(info);
    }
    return SUCCESS;
}

int32_t MockIUserAuthEngine::GetCredentialById(uint64_t credentialId, EngCredentialInfo &info)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillCredentialInfo(info, env.PickOne<int32_t>({PIN, FACE, FINGERPRINT}, PIN));
    info.credentialId = credentialId;
    return SUCCESS;
}

int32_t MockIUserAuthEngine::ClearUnavailableCredential(const std::vector<int32_t> &userIds,
    std::vector<EngCredentialInfo> &infos)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillDeletedInfos(infos);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::DeleteSubProfile(int32_t userId, int32_t subProfileId,
    std::vector<EngCredentialInfo> &deletedInfos)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillDeletedInfos(deletedInfos);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::UpdateAbandonResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
    std::vector<EngCredentialInfo> &infos)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillDeletedInfos(infos);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::BeginIdentification(uint64_t contextId, int32_t authType,
    const std::vector<uint8_t> &challenge, uint32_t executorSensorHint, EngScheduleInfo &scheduleInfo)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT_LOW);
    if (ret != SUCCESS) {
        return ret;
    }
    if (env.ConsumeUint8() % EMPTY_SCHEDULE_MODULO == 0) {
        return SUCCESS; // empty scheduleInfo arm
    }
    FillOneSchedule(authType, IDENTIFY_MODE, scheduleInfo);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::UpdateIdentificationResult(uint64_t contextId,
    const std::vector<uint8_t> &scheduleResult, EngIdentifyResultInfo &info)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    info = {};
    info.result = env.PickOne<int32_t>({SUCCESS, FAIL, LOCKED, CANCELED, TIMEOUT}, SUCCESS);
    info.userId = env.ConsumeInt32(MAIN_USER_ID);
    info.token = env.ConsumeBytes(AUTH_TOKEN_BYTE_LEN);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::CancelIdentification(uint64_t contextId)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::BeginEnrollmentExt(const std::vector<uint8_t> &authToken, const EngEnrollParamExt &param,
    EngScheduleInfo &info)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillOneSchedule(param.authType, AUTH_MODE, info);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::BeginAuthenticationExt(uint64_t contextId, EngAuthParamExt &param,
    std::vector<EngScheduleInfo> &scheduleInfos, AcquireInfoCallback &acquireInfoCallback)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    if (acquireInfoCallback != nullptr && env.ConsumeChance(1, ACQUIRE_CB_CHANCE_DEN, false)) {
        acquireInfoCallback(SCHEDULER, env.ConsumeInt32(0), env.ConsumeBytes(ACQUIRE_MSG_BYTE_LEN));
    }
    return FillAuthScheduleInfos(param.authType, scheduleInfos);
}

int32_t MockIUserAuthEngine::SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::GetSignedExecutorInfo(const std::vector<int32_t> &authTypes, int32_t executorRole,
    const std::string &remoteUdid, std::vector<uint8_t> &signedExecutorInfo)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    signedExecutorInfo = env.ConsumeBytes(SIGNED_EXECUTOR_INFO_LEN);
    if (signedExecutorInfo.empty()) {
        signedExecutorInfo.push_back(1); // empty signature is rejected downstream
    }
    return SUCCESS;
}

int32_t MockIUserAuthEngine::PrepareRemoteAuth(const std::string &remoteUdid)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::GetEnrolledState(int32_t userId, int32_t authType, EngEnrolledState &enrolledState)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillEnrolledState(enrolledState);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::SetGlobalConfigParam(const EngGlobalConfigParam &param)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::SetUserConfigParam(const EngGlobalConfigParam &param)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::GetUserConfigParam(int32_t userId, int32_t authType, int32_t type,
    EngGlobalConfigValue &value)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    // occasional negative period exercises the validation arm on the caller
    value.pinExpiredPeriod = env.ConsumeBool(false)
                                 ? -static_cast<int64_t>(env.ConsumeInRange<uint32_t>(1, PIN_EXPIRED_PERIOD_MAX, 1))
                                 : static_cast<int64_t>(env.ConsumeUint64(PIN_EXPIRED_PERIOD_DEFAULT));
    return SUCCESS;
}

int32_t MockIUserAuthEngine::VerifyAuthToken(int32_t userId, const std::vector<uint8_t> &tokenIn,
    uint64_t allowableDuration, EngUserAuthTokenPlain &tokenPlainOut, EngUserAuthTokenExtraInfo &extraInfoOut)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT_LOW);
    if (ret != SUCCESS) {
        return ret;
    }
    tokenPlainOut = {};
    tokenPlainOut.version = env.ConsumeUint32(1);
    tokenPlainOut.userId = env.ConsumeInt32(MAIN_USER_ID);
    tokenPlainOut.challenge = env.ConsumeBytes(MAX_CHALLENG_LEN);
    tokenPlainOut.timeInterval = env.ConsumeUint64();
    tokenPlainOut.authTrustLevel = env.ConsumeUint32(ATL1);
    tokenPlainOut.authType = env.ConsumeInt32(PIN);
    tokenPlainOut.authMode = env.ConsumeInt32();
    tokenPlainOut.securityLevel = env.ConsumeUint32();
    tokenPlainOut.tokenType = env.PickOne<int32_t>(
        {TOKEN_TYPE_LOCAL_AUTH, TOKEN_TYPE_LOCAL_RESIGN, TOKEN_TYPE_LOCAL_COAUTH, TOKEN_TYPE_SCHEDULED_AUTH},
        TOKEN_TYPE_LOCAL_AUTH);
    tokenPlainOut.secureUid = env.ConsumeUint64(1);
    tokenPlainOut.enrolledId = env.ConsumeUint64(1);
    tokenPlainOut.credentialId = env.ConsumeUint64(1);
    if (env.ConsumeBool(false)) {
        RedemptionSchedule schedule;
        schedule.hasStartTime = env.ConsumeBool(true);
        schedule.startTime = env.ConsumeInt64();
        schedule.windowDuration = env.ConsumeInt64();
        if (env.ConsumeBool(true)) {
            RedemptionRecurrence recurrence = {};
            recurrence.interval = env.ConsumeInt64();
            recurrence.hasEndTime = env.ConsumeBool(true);
            recurrence.endTime = env.ConsumeInt64();
            schedule.recurrence = recurrence;
        }
        tokenPlainOut.tokenRedemptionSchedules.push_back(schedule);
    }
    extraInfoOut.rootSecret = env.ConsumeBytes(ROOT_SECRET_BYTE_LEN);
    extraInfoOut.executorMsg = env.ConsumeBytes(EXECUTOR_MSG_BYTE_LEN);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::RedeemScheduledAuthToken(const EngRedeemTokenInput &input,
    std::vector<uint8_t> &authTokenOut)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT_LOW);
    if (ret != SUCCESS) {
        return ret;
    }
    authTokenOut = env.ConsumeBytes(AUTH_TOKEN_BYTE_LEN);
    if (authTokenOut.empty()) {
        authTokenOut.push_back(1);
    }
    return SUCCESS;
}

int32_t MockIUserAuthEngine::RegisterMessageCallback(const sptr<IMessageCallback> &messageCallback)
{
    messageCallback_ = messageCallback;
    return FuzzEnv::Current().ConsumeResultCode(MOCK_SUCCESS_PCT_HIGH);
}

int32_t MockIUserAuthEngine::GetValidSolution(int32_t userId, const std::vector<int32_t> &authTypes,
    uint32_t authTrustLevel, std::vector<int32_t> &validTypes)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT_HIGH);
    if (ret != SUCCESS) {
        return ret;
    }
    // ~15%: PIN_EXPIRED with validTypes = authTypes, so the AuthWidget caller
    // takes the ProcessPinExpired repair path on top of the widget schedule
    if (env.ConsumeChance(PIN_EXPIRED_CHANCE_NUM, PIN_EXPIRED_CHANCE_DEN, false)) {
        validTypes = authTypes;
        return PIN_EXPIRED;
    }
    // ~70% of successes echo the exact requested types so CheckValidSolution
    // passes and widget auth reaches StartWidgetContext; an empty validTypes
    // stays a legal answer for the rest
    if (!env.ConsumeChance(VALID_TYPES_CHANCE_NUM, VALID_TYPES_CHANCE_DEN, true)) {
        return SUCCESS;
    }
    for (int32_t authType : authTypes) {
        validTypes.push_back(authType);
        if (validTypes.size() >= MAX_AUTH_TYPE_SIZE) {
            break;
        }
    }
    return SUCCESS;
}

int32_t MockIUserAuthEngine::CheckReuseUnlockResult(const EngReuseUnlockParam &reuseParam,
    EngReuseUnlockInfo &reuseInfo)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    // mostly failing keeps the full auth/widget paths reachable as well
    if (!env.ConsumeChance(REUSE_PASS_CHANCE_NUM, REUSE_PASS_CHANCE_DEN, false)) {
        return env.PickOne<int32_t>({GENERAL_ERROR, NOT_ENROLLED}, GENERAL_ERROR);
    }
    reuseInfo = {};
    reuseInfo.authType = reuseParam.authTypes.empty() ? PIN : reuseParam.authTypes.front();
    reuseInfo.token = env.ConsumeBytes(AUTH_TOKEN_BYTE_LEN);
    if (reuseInfo.token.empty()) {
        reuseInfo.token.push_back(1);
    }
    FillEnrolledState(reuseInfo.enrolledState);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::GetLocalScheduleFromMessage(const std::string &remoteUdid,
    const std::vector<uint8_t> &message, EngScheduleInfo &scheduleInfo)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillOneSchedule(env.PickOne<int32_t>({PIN, FACE, FINGERPRINT}, PIN), AUTH_MODE, scheduleInfo);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::GetAuthResultFromMessage(const std::string &remoteUdid,
    const std::vector<uint8_t> &message, EngAuthResultInfo &authResultInfo)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (fixedAuthResult_) {
        authResultInfo = {};
        authResultInfo.result = SUCCESS;
        authResultInfo.lockoutDuration = 0;
        authResultInfo.remainAttempts = FIXED_REMAIN_ATTEMPTS;
        authResultInfo.userId = MAIN_USER_ID;
        authResultInfo.token.assign(AUTH_TOKEN_BYTE_LEN_32, 1);
        return SUCCESS;
    }
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillAuthResult(authResultInfo);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::GetLatestEnrollmentTime(int32_t userId, int32_t authType,
    uint64_t &latestEnrollmentTime)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::RegisterLaunchService(const std::vector<EngLaunchServiceRegisterInfo> &serviceList,
    std::vector<EngLaunchServiceFlatInfo> &serviceInfos)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillLaunchServiceInfos(serviceInfos);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::UnRegisterLaunchService(int32_t uid, const std::optional<EngLaunchServiceKey> &key)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::GetLaunchServiceInfo(int32_t uid, const std::optional<EngLaunchServiceKey> &key,
    std::vector<EngLaunchServiceFlatInfo> &serviceList)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillLaunchServiceInfos(serviceList);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::GetLaunchServiceList(const std::vector<int32_t> &userIds,
    std::vector<EngLaunchServiceFlatInfo> &serviceList)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    FillLaunchServiceInfos(serviceList);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::GetAppLaunchServiceType(int32_t uid, EngLaunchServiceType &serviceType)
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return SUCCESS;
    }
    int32_t ret = env.ConsumeResultCode(MOCK_SUCCESS_PCT);
    if (ret != SUCCESS) {
        return ret;
    }
    serviceType = env.PickOne<EngLaunchServiceType>(
        {EngLaunchServiceType::INVALID, EngLaunchServiceType::NORMAL_AGENT,
            EngLaunchServiceType::PRIVILEGED_DAEMON},
        EngLaunchServiceType::NORMAL_AGENT);
    return SUCCESS;
}

int32_t MockIUserAuthEngine::SetLaunchServiceState(int32_t uid, const std::vector<uint8_t> &token,
    EngLaunchServiceState activeState)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::SetDaemonAllowedlist(int32_t userId, const std::vector<std::string> &appIdentifiers,
    bool isAdd)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::SetDaemonForbiddenlist(int32_t userId, const std::vector<std::string> &appIdentifiers,
    bool isAdd)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

int32_t MockIUserAuthEngine::CheckEnterpriseAccountAuthCaller(int32_t processUid, const std::string &processName)
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

bool MockIUserAuthEngine::SetStatusCallback(const StateCallback &callback)
{
    constexpr auto MOCK_SUCCESS_PCT_4 = 4;
    constexpr auto statusCbChanceNum = 5;
    statusCallback_ = callback;
    FuzzEnv &env = FuzzEnv::Current();
    return env.HasBytes() ? env.ConsumeChance(MOCK_SUCCESS_PCT_4, statusCbChanceNum, true) : true;
}

int32_t MockIUserAuthEngine::Load()
{
    constexpr auto statusCbChanceDen = 80;
    return SimpleResult(statusCbChanceDen);
}

int32_t MockIUserAuthEngine::Unload()
{
    return SimpleResult(MOCK_SUCCESS_PCT);
}

bool MockIUserAuthEngine::IsWidgetCallerAllowedOnLockScreen(const EngCallerAuthInfo &callerInfo) const
{
    FuzzEnv &env = FuzzEnv::Current();
    return env.HasBytes() ? env.ConsumeBool(false) : false;
}

uint32_t MockIUserAuthEngine::GetCapability() const
{
    FuzzEnv &env = FuzzEnv::Current();
    if (!env.HasBytes()) {
        return 0;
    }
    return env.ConsumeBool(false) ? static_cast<uint32_t>(SUPPORT_USER_RECOGNITION) : 0U;
}

IUserAuthEngine &GetUserAuthEngine()
{
    return MockIUserAuthEngine::Instance();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
