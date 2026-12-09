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


#include "context_appstate_observer.h"
#include "os_accounts_manager.h"
#include "dummy_resource_node.h"
#include "resource_node_pool.h"
#include "mock_os_account_manager.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "risk_event_manager.h"
#include "screenlock_manager.h"
#include "screenlock_status_listener.h"
#include "strong_auth_status_manager.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_RISK_EVENT_MANAGER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
void FuzzRiskEventManagerMain(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t mainUserId = MAIN_USER_ID;
    int32_t invalidUserId = -1;
    Attributes attributes;
    std::vector<uint8_t> extraInfo;
    RiskEventManager::GetInstance().SetRiskEventPropertyForAuthType(mainUserId,
        AuthType::FACE, RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH);
    RiskEventManager::GetInstance().SetRiskEventPropertyForAuthType(invalidUserId,
        AuthType::FACE, RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH);
    RiskEventManager::GetInstance().SetRiskEventPropertyForAuthType(mainUserId,
        AuthType::PIN, RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH);
    RiskEventManager::GetInstance().SetAttributes(mainUserId, AuthType::FACE,
        RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH, attributes);
    RiskEventManager::GetInstance().SetAttributes(invalidUserId, AuthType::FACE,
        RiskEventManager::EventType::SCREENLOCK_STRONG_AUTH, attributes);
    RiskEventManager::GetInstance().SetAttributes(mainUserId, AuthType::FACE,
        RiskEventManager::EventType::UNKNOWN, attributes);
    RiskEventManager::GetInstance().GetStrongAuthExtraInfo(mainUserId,
        AuthType::FACE, extraInfo);
    IAM_LOGI("end");
}

void FuzzGetTemplateIdList(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t mainUserId = MAIN_USER_ID;
    int32_t invalidUserId = -1;
    std::vector<uint64_t> templateIds;
    RiskEventManager::GetInstance().GetTemplateIdList(mainUserId, AuthType::FACE,
        templateIds);
    RiskEventManager::GetInstance().GetTemplateIdList(invalidUserId, AuthType::FACE,
        templateIds);
    RiskEventManager::GetInstance().GetTemplateIdList(mainUserId, AuthType::PIN,
        templateIds);
    RiskEventManager::GetInstance().GetTemplateIdList(invalidUserId, AuthType::PIN,
        templateIds);
    IAM_LOGI("end");
}

void FuzzHandleStrongAuthEvent(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t mainUserId = MAIN_USER_ID;
    int32_t invalidUserId = -1;
    std::vector<int32_t> userIdList;
    RiskEventManager::GetInstance().HandleStrongAuthEvent(mainUserId);
    RiskEventManager::GetInstance().HandleStrongAuthEvent(invalidUserId);
    RiskEventManager::GetInstance().SyncRiskEvents();
    RiskEventManager::GetInstance().OnScreenLock();
    IAM_LOGI("end");
}

int32_t GetFuzzStrongAuthReason(Parcel &parcel)
{
    static constexpr int32_t reasonList[] = {
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::NONE),
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::AFTER_BOOT),
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::AFTER_TIMEOUT),
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::ACTIVE_REQUEST),
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::DPM_RESTRICT),
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::SECURITY_ENHANCEMENT),
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::AFTER_CREDENTIAL_CHANGED),
    };
    uint32_t index = parcel.ReadUint32() % (sizeof(reasonList) / sizeof(reasonList[0]));
    return reasonList[index];
}

void FuzzStrongAuthStatusManager(Parcel &parcel)
{
    IAM_LOGI("begin");
    int32_t mainUserId = MAIN_USER_ID;
    int32_t invalidUserId = -1;
    ScreenLock::ScreenLockManager::SetStrongAuthReason(GetFuzzStrongAuthReason(parcel));
    ScreenLock::ScreenLockManager::SetScreenLocked(parcel.ReadBool());
    ScreenLock::ScreenLockManager::SetRegisterStrongAuthResult(parcel.ReadInt32());
    ScreenLock::ScreenLockManager::SetUnRegisterStrongAuthResult(parcel.ReadInt32());
    StrongAuthStatusManager::Instance().RegisterStrongAuthListener();
    StrongAuthStatusManager::Instance().RegisterStrongAuthListener();
    StrongAuthStatusManager::Instance().SyncStrongAuthStatusForAllAccounts();
    StrongAuthStatusManager::Instance().UnRegisterStrongAuthListener();
    StrongAuthStatusManager::Instance().UnRegisterStrongAuthListener();
    StrongAuthStatusManager::Instance().StartSubscribe();
    StrongAuthStatusManager::Instance().StartSubscribe();
    ContextAppStateObserverManager::GetInstance().IsScreenLocked();
    StrongAuthStatusManager::Instance().IsScreenLockStrongAuth(mainUserId);
    StrongAuthStatusManager::Instance().IsScreenLockStrongAuth(invalidUserId);
    IAM_LOGI("end");
}

void FuzzOsAccountsManager(Parcel &parcel)
{
    IAM_LOGI("begin");
    OsAccountsManager::Instance().StartSubscribe();
    OsAccountsManager::Instance().StartSubscribe();
    OsAccountsManager::Instance().OnOsAccountSaAdd();
    OsAccountsManager::Instance().OnOsAccountSaAdd();
    OsAccountsManager::Instance().OnOsAccountSaRemove();
    OsAccountsManager::Instance().OnOsAccountSaRemove();
    IAM_LOGI("end");
}

// Sync with a real pooled node: the armed account stand-in gives SyncRiskEvents
// a user to walk, and the matching ALL_IN_ONE node in the pool lets
// SetRiskEventPropertyForAuthType pass the empty-list arm into the property
// loop, in both the not-strong-auth and strong-auth screenlock states.
void FuzzRiskEventSyncWithNodes(Parcel &parcel)
{
    IAM_LOGI("begin");
    ResourceNodePool &pool = ResourceNodePool::Instance();
    auto node = Common::MakeShared<DummyResourceNode>(AuthType::FACE, ExecutorRole::ALL_IN_ONE);
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    (void)pool.Insert(node);
    ArmOsAccountQueryAllCreated(true, MAIN_USER_ID);
    ScreenLock::ScreenLockManager::SetScreenLocked(false);
    ScreenLock::ScreenLockManager::SetStrongAuthReason(
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::NONE));
    RiskEventManager::GetInstance().SyncRiskEvents(); // walk account, not strong auth arm
    ScreenLock::ScreenLockManager::SetScreenLocked(true);
    ScreenLock::ScreenLockManager::SetStrongAuthReason(
        static_cast<int32_t>(ScreenLock::StrongAuthReasonFlags::SECURITY_ENHANCEMENT));
    RiskEventManager::GetInstance().SyncRiskEvents(); // strong auth: property walk over the pooled node
    DrainPendingTasks();
    ClearMockOsAccount();
    pool.DeleteAll();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}

} // namespace

IAM_FUZZ_REGISTER(FuzzRiskEventManagerMain);
IAM_FUZZ_REGISTER(FuzzGetTemplateIdList);
IAM_FUZZ_REGISTER(FuzzHandleStrongAuthEvent);
IAM_FUZZ_REGISTER(FuzzStrongAuthStatusManager);
IAM_FUZZ_REGISTER(FuzzOsAccountsManager);
IAM_FUZZ_REGISTER(FuzzRiskEventSyncWithNodes);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
