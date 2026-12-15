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

#ifndef IAM_MOCK_IUSER_AUTH_ENGINE_H
#define IAM_MOCK_IUSER_AUTH_ENGINE_H

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

#include "user_auth_engine.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Service-side IUserAuthEngine stand-in driven by FuzzEnv (see
class MockIUserAuthEngine : public IUserAuthEngine {
public:
    static MockIUserAuthEngine &Instance();
    MockIUserAuthEngine() = default;
    ~MockIUserAuthEngine() override = default;

    // forget executors and stored callbacks, restart index/schedule counters
    void Reset();
    // Test knob: when set, GetAuthResultFromMessage answers a fixed SUCCESS
    // result (non-empty token) instead of env dice, so a caller's SUCCESS
    // decode arms run deterministically. Default off; Reset clears it.
    void SetFixedAuthResultFromMessage(bool enable)
    {
        fixedAuthResult_ = enable;
    }
    // invoke the registered status callback, if any
    void FireStatusCallback(bool running);
    // invoke the registered message callback, if any
    void FireMessageCallback(uint64_t scheduleId, int32_t destRole, const std::vector<uint8_t> &msg);

    int32_t Init(const std::string &deviceUdid) override;
    int32_t AddExecutor(const CoAuthInterface::ExecutorRegisterInfo &info, uint64_t &index,
        std::vector<uint8_t> &publicKey, std::vector<uint64_t> &templateIds) override;
    int32_t DeleteExecutor(uint64_t index) override;
    int32_t OpenSession(int32_t userId, std::vector<uint8_t> &challenge) override;
    int32_t CloseSession(int32_t userId) override;
    int32_t BeginEnrollment(const std::vector<uint8_t> &authToken, const EngEnrollParam &param,
        EngScheduleInfo &info) override;
    int32_t UpdateEnrollmentResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
        EngEnrollResultInfo &info) override;
    int32_t CancelEnrollment(int32_t userId) override;
    int32_t BeginAuthentication(uint64_t contextId, const EngAuthParam &param,
        std::vector<EngScheduleInfo> &scheduleInfos) override;
    int32_t UpdateAuthenticationResult(uint64_t contextId, const std::vector<uint8_t> &scheduleResult,
        EngAuthResultInfo &info, EngEnrolledState &enrolledState,
        AcquireInfoCallback &acquireInfoCallback) override;
    int32_t CancelAuthentication(uint64_t contextId) override;
    int32_t GetCredential(int32_t userId, int32_t authType, std::vector<EngCredentialInfo> &infos) override;
    int32_t DeleteCredential(int32_t userId, uint64_t credentialId, const std::vector<uint8_t> &authToken,
        EngCredentialOperateResult &operateResult) override;
    int32_t GetAvailableStatus(int32_t userId, int32_t authType, uint32_t authTrustLevel,
        int32_t &checkResult) override;
    int32_t GetUserInfo(int32_t userId, uint64_t &secureUid, int32_t &pinSubType,
        std::vector<EnrolledInfo> &infos) override;
    int32_t DeleteUser(int32_t userId, const std::vector<uint8_t> &authToken,
        std::vector<EngCredentialInfo> &deletedInfos, std::vector<uint8_t> &rootSecret) override;
    int32_t EnforceDeleteUser(int32_t userId, std::vector<EngCredentialInfo> &deletedInfos) override;
    int32_t GetAllExtUserInfo(std::vector<EngExtUserInfo> &userInfos) override;
    int32_t GetCredentialById(uint64_t credentialId, EngCredentialInfo &info) override;
    int32_t ClearUnavailableCredential(const std::vector<int32_t> &userIds,
        std::vector<EngCredentialInfo> &infos) override;
    int32_t DeleteSubProfile(int32_t userId, int32_t subProfileId,
        std::vector<EngCredentialInfo> &deletedInfos) override;
    int32_t UpdateAbandonResult(int32_t userId, const std::vector<uint8_t> &scheduleResult,
        std::vector<EngCredentialInfo> &infos) override;
    int32_t BeginIdentification(uint64_t contextId, int32_t authType, const std::vector<uint8_t> &challenge,
        uint32_t executorSensorHint, EngScheduleInfo &scheduleInfo) override;
    int32_t UpdateIdentificationResult(uint64_t contextId, const std::vector<uint8_t> &scheduleResult,
        EngIdentifyResultInfo &info) override;
    int32_t CancelIdentification(uint64_t contextId) override;
    int32_t BeginEnrollmentExt(const std::vector<uint8_t> &authToken, const EngEnrollParamExt &param,
        EngScheduleInfo &info) override;
    int32_t BeginAuthenticationExt(uint64_t contextId, EngAuthParamExt &param,
        std::vector<EngScheduleInfo> &scheduleInfos, AcquireInfoCallback &acquireInfoCallback) override;
    int32_t SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg) override;
    int32_t GetSignedExecutorInfo(const std::vector<int32_t> &authTypes, int32_t executorRole,
        const std::string &remoteUdid, std::vector<uint8_t> &signedExecutorInfo) override;
    int32_t PrepareRemoteAuth(const std::string &remoteUdid) override;
    int32_t GetEnrolledState(int32_t userId, int32_t authType, EngEnrolledState &enrolledState) override;
    int32_t SetGlobalConfigParam(const EngGlobalConfigParam &param) override;
    int32_t SetUserConfigParam(const EngGlobalConfigParam &param) override;
    int32_t GetUserConfigParam(int32_t userId, int32_t authType, int32_t type,
        EngGlobalConfigValue &value) override;
    int32_t VerifyAuthToken(int32_t userId, const std::vector<uint8_t> &tokenIn, uint64_t allowableDuration,
        EngUserAuthTokenPlain &tokenPlainOut, EngUserAuthTokenExtraInfo &extraInfoOut) override;
    int32_t RedeemScheduledAuthToken(const EngRedeemTokenInput &input,
        std::vector<uint8_t> &authTokenOut) override;
    int32_t RegisterMessageCallback(const sptr<IMessageCallback> &messageCallback) override;
    int32_t GetValidSolution(int32_t userId, const std::vector<int32_t> &authTypes, uint32_t authTrustLevel,
        std::vector<int32_t> &validTypes) override;
    int32_t CheckReuseUnlockResult(const EngReuseUnlockParam &reuseParam, EngReuseUnlockInfo &reuseInfo) override;
    int32_t GetLocalScheduleFromMessage(const std::string &remoteUdid, const std::vector<uint8_t> &message,
        EngScheduleInfo &scheduleInfo) override;
    int32_t GetAuthResultFromMessage(const std::string &remoteUdid, const std::vector<uint8_t> &message,
        EngAuthResultInfo &authResultInfo) override;
    int32_t GetLatestEnrollmentTime(int32_t userId, int32_t authType, uint64_t &latestEnrollmentTime) override;
    int32_t RegisterLaunchService(const std::vector<EngLaunchServiceRegisterInfo> &serviceList,
        std::vector<EngLaunchServiceFlatInfo> &serviceInfos) override;
    int32_t UnRegisterLaunchService(int32_t uid, const std::optional<EngLaunchServiceKey> &key) override;
    int32_t GetLaunchServiceInfo(int32_t uid, const std::optional<EngLaunchServiceKey> &key,
        std::vector<EngLaunchServiceFlatInfo> &serviceList) override;
    int32_t GetLaunchServiceList(const std::vector<int32_t> &userIds,
        std::vector<EngLaunchServiceFlatInfo> &serviceList) override;
    int32_t GetAppLaunchServiceType(int32_t uid, EngLaunchServiceType &serviceType) override;
    int32_t SetLaunchServiceState(int32_t uid, const std::vector<uint8_t> &token,
        EngLaunchServiceState activeState) override;
    int32_t SetDaemonAllowedlist(int32_t userId, const std::vector<std::string> &appIdentifiers,
        bool isAdd) override;
    int32_t SetDaemonForbiddenlist(int32_t userId, const std::vector<std::string> &appIdentifiers,
        bool isAdd) override;
    int32_t CheckEnterpriseAccountAuthCaller(int32_t processUid, const std::string &processName) override;
    bool SetStatusCallback(const StateCallback &callback) override;
    int32_t Load() override;
    int32_t Unload() override;
    bool IsWidgetCallerAllowedOnLockScreen(const EngCallerAuthInfo &callerInfo) const override;
    uint32_t GetCapability() const override;

private:
    // ResultCode biased toward success by successPct percent; SUCCESS disarmed.
    int32_t SimpleResult(uint32_t successPct);
    // registered executor indexes for authType: type-matched ALL_IN_ONE or
    // (COLLECTOR, VERIFIER) pair first, then any role; empty when none left
    bool SelectExecutorIndexes(int32_t authType, bool typeMatched, std::vector<uint64_t> &indexes);
    // one schedule referencing registered executors; falls back to an
    // unregistered index so the parse-failure arm stays reachable
    void FillOneSchedule(int32_t authType, int32_t scheduleMode, EngScheduleInfo &info);
    // valid / invalid / empty / double schedule shapes of Begin(Auth)entication
    int32_t FillAuthScheduleInfos(int32_t authType, std::vector<EngScheduleInfo> &scheduleInfos);
    void FillSendMsg(std::vector<EngExecutorSendMsg> &msgs);
    void FillAuthResult(EngAuthResultInfo &info);
    void FillEnrolledState(EngEnrolledState &enrolledState);
    void FillCredentialInfo(EngCredentialInfo &info, int32_t authType);
    // 1..2 credential infos whose executorIndex prefers a registered executor
    void FillDeletedInfos(std::vector<EngCredentialInfo> &infos);
    // EnrollResultInfo with credentialId, oldInfo, root/oldRoot secrets, token
    void FillEnrollResultInfo(EngEnrollResultInfo &info);
    // 0..2 flat launch-service infos under a fixed uid
    void FillLaunchServiceInfos(std::vector<EngLaunchServiceFlatInfo> &infos);

    // (index, authType, role, matcher) of executors this engine accepted
    std::vector<std::tuple<uint64_t, int32_t, int32_t, uint32_t>> executors_;
    StateCallback statusCallback_;
    sptr<IMessageCallback> messageCallback_;
    uint64_t nextExecutorIndex_ {1};
    uint64_t nextScheduleId_ {1};
    bool fixedAuthResult_ {false};
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_MOCK_IUSER_AUTH_ENGINE_H
