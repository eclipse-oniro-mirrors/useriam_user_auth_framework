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

// Branch-driven cases for services/ipc/src/user_auth_service_token.cpp (class
// UserAuthService): token and global-config guard ladders.

#define LOG_FILE_ID LOG_FILE_USER_AUTH_SERVICE

#include "user_auth_service.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "attributes.h"
#include "auth_common.h"
#include "co_auth_service.h"
#include "dummy_launch_service_callback.h"
#include "dummy_launch_service_list_callback.h"
#include "dummy_iam_callback_interface.h"
#include "dummy_verify_token_callback.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iexecutor_callback.h"
#include "user_auth_service_fuzzer.h"
#include "iremote_auth_callback.h"
#include "mock_executor_callback_fuzz.h"
#include "mock_iuser_auth_engine.h"
#include "mock_ipc_common.h"
#include "parcel.h"
#include "service_fuzz_state.h"
#include "system_ability_definition.h"
#include "user_auth_common_defines.h"
#include "user_idm_service.h"
#include "user_launch_service_client_defines.h"
#include "widget_client.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {


// A token of the requested size: 0 (rejected), 1..MAX_AUTH_TOKEN_LEN (accepted)
// or MAX_AUTH_TOKEN_LEN + 1 (rejected), so both outcomes of
// UserAuthHelper::CheckAuthTokenParam are taken.
std::vector<uint8_t> MakeToken(Parcel &parcel)
{
    uint32_t size = parcel.ReadUint32() % (MAX_AUTH_TOKEN_LEN + 2);
    return std::vector<uint8_t>(size, static_cast<uint8_t>(parcel.ReadUint8()));
}

void FuzzVerifyAuthTokenLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    std::vector<uint8_t> tokenIn = MakeToken(parcel);
    uint64_t allowableDuration = parcel.ReadUint64();
    sptr<IVerifyTokenCallback> callback = new DummyVerifyTokenCallback();
    // null callback -> INVALID_PARAMETERS, before any permission lookup
    (void)service.VerifyAuthToken(tokenIn, allowableDuration, nullptr);
    for (auto which : {FuzzPermissionSet::NONE, FuzzPermissionSet::USER_ACCESS_MANAGER_ONLY,
             FuzzPermissionSet::USER_ACCESS_MANAGER_AND_SYSTEM_APP}) {
        GrantPermissionSet(which);
        (void)service.VerifyAuthToken(tokenIn, allowableDuration, callback);
    }
    IAM_LOGI("end");
}

void FuzzRedeemScheduledAuthTokenLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    std::vector<uint8_t> challenge;
    Common::FillFuzzUint8Vector(parcel, challenge);
    // A challenge longer than MAX_CHALLENG_LEN is rejected by CheckChallengeParam.
    uint32_t extra = parcel.ReadUint32() % (MAX_CHALLENG_LEN + 2);
    challenge.resize(challenge.size() + extra, 0);
    std::vector<uint8_t> scheduledAuthToken = MakeToken(parcel);
    sptr<IVerifyTokenCallback> callback = new DummyVerifyTokenCallback();
    (void)service.RedeemScheduledAuthToken(challenge, scheduledAuthToken, nullptr);
    for (auto which : {FuzzPermissionSet::NONE, FuzzPermissionSet::USER_ACCESS_MANAGER_ONLY,
             FuzzPermissionSet::USER_ACCESS_MANAGER_AND_SYSTEM_APP}) {
        GrantPermissionSet(which);
        (void)service.RedeemScheduledAuthToken(challenge, scheduledAuthToken, callback);
    }
    IAM_LOGI("end");
}

// Fill only the fields QueryReusableAuthResult reads before it reaches the
// engine: the redemption schedules (must be empty to pass) and the auth parameters
// that InitAuthParam copies, whose trust level and types are then validated.
void FillQueryParams(Parcel &parcel, IpcAuthParamInner &inner)
{
    uint32_t redemptionScheduleCount = parcel.ReadUint32() % 3;
    for (uint32_t i = 0; i < redemptionScheduleCount; ++i) {
        inner.tokenRedemptionSchedules.push_back(IpcRedemptionSchedule {});
    }
    inner.userId = parcel.ReadInt32();
    inner.isUserIdSpecified = parcel.ReadBool();
    inner.authTrustLevel = parcel.ReadUint32();
    uint32_t typeCount = parcel.ReadUint32() % 4;
    for (uint32_t i = 0; i < typeCount; ++i) {
        inner.authTypes.push_back(parcel.ReadInt32());
    }
    Common::FillFuzzUint8Vector(parcel, inner.challenge);
    Common::FillFuzzString(parcel, inner.additionalInfo);
    inner.hasAdditionalInfo = !inner.additionalInfo.empty();
}

void FuzzQueryReusableAuthResultLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    IpcAuthParamInner inner;
    FillQueryParams(parcel, inner);
    std::vector<uint8_t> token;
    for (auto which : {FuzzPermissionSet::USER_AUTH_INTERNAL_ONLY,
             FuzzPermissionSet::USER_AUTH_INTERNAL_AND_SYSTEM_APP}) {
        GrantPermissionSet(which);
        (void)service.QueryReusableAuthResult(inner, token);
    }
    IAM_LOGI("end");
}

// Same ladder with parameters known to be valid (ATL1, PIN), so the run gets
// past every validation and reaches AuthWidgetHelper::QueryReusableAuthResult.
void FuzzQueryReusableAuthResultValid(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    IpcAuthParamInner inner;
    inner.userId = parcel.ReadInt32();
    inner.authTrustLevel = AuthTrustLevel::ATL1;
    inner.authTypes.push_back(AuthType::PIN);
    Common::FillFuzzUint8Vector(parcel, inner.challenge);
    std::vector<uint8_t> token;
    GrantPermissionSet(FuzzPermissionSet::USER_AUTH_INTERNAL_AND_SYSTEM_APP);
    (void)service.QueryReusableAuthResult(inner, token);
    IAM_LOGI("end");
}

// ---- services/ipc/src/user_auth_service_global_config.cpp ------------------
//
// CheckParam, FillGlobalConfigValue and GetUserConfigParamInner each switch on
// GlobalConfigType and then validate the value; every arm is selected by the
// (type, authTypes, value) triple, all of which come from the parcel.

// One row per arm of the three switches plus their validation guards:
//   type, authTypes, pinAlgoType, disablePinDeletion
struct GlobalConfigRow {
    int32_t type;
    std::vector<int32_t> authTypes;
    uint32_t pinAlgoType;
    uint32_t disablePinDeletion;
};

const GlobalConfigRow GLOBAL_CONFIG_ROWS[] = {
    {GlobalConfigType::PIN_EXPIRED_PERIOD, {PIN}, PinEncrypAlgoType::AES_GCM, PinDisableDeletion::UNSET},
    {GlobalConfigType::PIN_EXPIRED_PERIOD, {FACE}, PinEncrypAlgoType::AES_GCM, PinDisableDeletion::UNSET},
    {GlobalConfigType::PIN_EXPIRED_PERIOD, {PIN, FACE}, PinEncrypAlgoType::AES_GCM, PinDisableDeletion::UNSET},
    {GlobalConfigType::ENABLE_STATUS, {PIN}, PinEncrypAlgoType::AES_GCM, PinDisableDeletion::UNSET},
    {GlobalConfigType::PIN_ALGO_TYPE, {PIN}, PinEncrypAlgoType::SM4, PinDisableDeletion::UNSET},
    {GlobalConfigType::PIN_ALGO_TYPE, {PIN}, 9, PinDisableDeletion::UNSET},
    {GlobalConfigType::DISABLE_PIN_DELETION, {PIN}, PinEncrypAlgoType::AES_GCM, PinDisableDeletion::ENABLE},
    {GlobalConfigType::DISABLE_PIN_DELETION, {PIN}, PinEncrypAlgoType::AES_GCM, PinDisableDeletion::DISABLE},
    {GlobalConfigType::DISABLE_PIN_DELETION, {PIN}, PinEncrypAlgoType::AES_GCM, 7},
    {GlobalConfigType::ENABLE_STATUS, {}, PinEncrypAlgoType::AES_GCM, PinDisableDeletion::UNSET},
    {99, {PIN}, PinEncrypAlgoType::AES_GCM, PinDisableDeletion::UNSET},
};

void FillGlobalConfigParam(Parcel &parcel, IpcGlobalConfigParam &param)
{
    const GlobalConfigRow &row = GLOBAL_CONFIG_ROWS[parcel.ReadUint32() %
        (sizeof(GLOBAL_CONFIG_ROWS) / sizeof(GLOBAL_CONFIG_ROWS[0]))];
    param = {};
    param.type = row.type;
    param.authTypes = row.authTypes;
    param.value.pinAlgoType = row.pinAlgoType;
    param.value.disablePinDeletion = row.disablePinDeletion;
    param.value.pinExpiredPeriod = parcel.ReadUint64();
    param.value.enableStatus = parcel.ReadBool();
    uint32_t userCount = parcel.ReadUint32() % (MAX_USER + 2);
    for (uint32_t i = 0; i < userCount; ++i) {
        param.userIds.push_back(parcel.ReadInt32());
    }
}

// SetGlobalConfigParam: permission guard, then the whole CheckParam +
// FillGlobalConfigValue ladder through the parcel-selected row.
void FuzzSetGlobalConfigParamLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    IpcGlobalConfigParam param;
    FillGlobalConfigParam(parcel, param);
    IpcCommon::DeleteAllPermission();
    (void)service.SetGlobalConfigParam(param);
    IpcCommon::AddPermission(ACCESS_USER_AUTH_INTERNAL_PERMISSION);
    IpcCommon::AddPermission(ENTERPRISE_DEVICE_MGR);
    (void)service.SetGlobalConfigParam(param);
    IAM_LOGI("end");
}

// SetUserConfigParam: system-caller and permission guards, the "userIds size
// must be 1" guard, IsUserIdValid (0 is always valid; the mock answers every
// other id), then the same validation ladder.
void FuzzSetUserConfigParamLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    IpcGlobalConfigParam param;
    FillGlobalConfigParam(parcel, param);
    int32_t userId = parcel.ReadInt32();
    IpcCommon::DeleteAllPermission();
    (void)service.SetUserConfigParam(param);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    (void)service.SetUserConfigParam(param);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    (void)service.SetUserConfigParam(param);
    param.userIds.clear();
    param.userIds.push_back(userId);
    (void)service.SetUserConfigParam(param);
    param.userIds.clear();
    param.userIds.push_back(0);
    (void)service.SetUserConfigParam(param);
    IAM_LOGI("end");
}

// GetUserConfigParam: caller guards, IsUserIdValid, then the switch in
void FuzzGetUserConfigParamLadder(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    int32_t userId = parcel.ReadInt32();
    int32_t authType = parcel.ReadInt32();
    int32_t funcResult = GENERAL_ERROR;
    IpcGlobalConfigValue value = {};
    IpcCommon::DeleteAllPermission();
    (void)service.GetUserConfigParam(userId, authType, GlobalConfigType::PIN_EXPIRED_PERIOD, value, funcResult);
    IpcCommon::AddPermission(IS_SYSTEM_CALLER);
    (void)service.GetUserConfigParam(userId, authType, GlobalConfigType::PIN_EXPIRED_PERIOD, value, funcResult);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    const int32_t types[] = {GlobalConfigType::PIN_EXPIRED_PERIOD, GlobalConfigType::DISABLE_PIN_DELETION,
        GlobalConfigType::ENABLE_STATUS, 0};
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); ++i) {
        (void)service.GetUserConfigParam(0, authType, types[i], value, funcResult);
    }
    IAM_LOGI("end");
}

// ---- services/ipc/src/user_launch_service.cpp (still class UserAuthService) --
// The public entry points run their guards and then post the work onto the
// serial thread, so each case drains pending tasks before asserting.

void FillLaunchServiceRegisterInfo(Parcel &parcel, IpcLaunchServiceRegisterInfo &info)
{
    info = {};
    info.uid = parcel.ReadInt32();
    Common::FillFuzzString(parcel, info.serviceKey.serviceName);
    Common::FillFuzzString(parcel, info.serviceKey.moduleName);
    Common::FillFuzzString(parcel, info.bundleInfo.ownerBundleName);
    info.bundleInfo.appIndex = parcel.ReadInt32();
    Common::FillFuzzString(parcel, info.bundleInfo.appIdentifier);
    info.serviceInfo.serviceType = parcel.ReadInt32();
    Common::FillFuzzString(parcel, info.serviceInfo.additionalInfo);
}

// (hasKey, serviceName, moduleName) combinations of the key guard shared by
// UnRegisterLaunchServiceInner and GetLaunchServiceInfoInner:
//   no key / key with an empty name / key with an empty module / a full key.
const bool KEY_TABLE[][3] = {
    {false, false, false},
    {true, false, true},
    {true, true, false},
    {true, true, true},
};

std::optional<IpcLaunchServiceKey> MakeLaunchServiceKey(Parcel &parcel)
{
    const bool *row = KEY_TABLE[parcel.ReadUint32() % (sizeof(KEY_TABLE) / sizeof(KEY_TABLE[0]))];
    if (!row[0]) {
        return std::nullopt;
    }
    IpcLaunchServiceKey key = {};
    key.serviceName = row[1] ? "svc" : "";
    constexpr size_t keyModuleCol = 2;
    key.moduleName = row[keyModuleCol] ? "mod" : "";
    return key;
}

// RegisterLaunchServiceInner: the empty-list guard, the list conversion loop,
// and the two branches around the engine result.
void FuzzRegisterLaunchServiceInner(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    std::vector<IpcLaunchServiceRegisterInfo> serviceList;
    uint32_t count = parcel.ReadUint32() % 4;
    for (uint32_t i = 0; i < count; ++i) {
        IpcLaunchServiceRegisterInfo info;
        FillLaunchServiceRegisterInfo(parcel, info);
        serviceList.push_back(info);
    }
    std::vector<IpcLaunchServiceFlatInfo> serviceInfos;
    (void)service.RegisterLaunchServiceInner(serviceList, serviceInfos);
    IAM_LOGI("end");
}

void FuzzUnRegisterLaunchServiceInner(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    int32_t uid = parcel.ReadInt32();
    (void)service.UnRegisterLaunchServiceInner(uid, MakeLaunchServiceKey(parcel));
    IAM_LOGI("end");
}

void FuzzGetLaunchServiceInfoInner(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    int32_t uid = parcel.ReadInt32();
    std::vector<IpcLaunchServiceFlatInfo> serviceList;
    (void)service.GetLaunchServiceInfoInner(uid, MakeLaunchServiceKey(parcel), serviceList);
    IAM_LOGI("end");
}

// GetLaunchServiceListInner: a given userId, no userId (asks IpcCommon for the
// list), and the "list is empty" early return.
void FuzzGetLaunchServiceListInner(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    std::vector<IpcLaunchServiceFlatInfo> serviceList;
    int32_t userId = parcel.ReadInt32();
    (void)service.GetLaunchServiceListInner(std::nullopt, serviceList);
    (void)service.GetLaunchServiceListInner(userId, serviceList);
    IAM_LOGI("end");
}

// The public entry points: null-callback guard and permission guard of all four.
void FuzzLaunchServiceEntryGuards(Parcel &parcel)
{
    IAM_LOGI("start");
    static UserAuthService &service = *UserAuthService::GetInstance();
    int32_t uid = parcel.ReadInt32();
    bool hasKey = parcel.ReadBool();
    IpcLaunchServiceKey key = {};
    Common::FillFuzzString(parcel, key.serviceName);
    Common::FillFuzzString(parcel, key.moduleName);
    sptr<ILaunchServiceListCallback> listCallback = new DummyLaunchServiceListCallback();
    sptr<ILaunchServiceCallback> callback = new DummyLaunchServiceCallback();
    std::vector<IpcLaunchServiceRegisterInfo> serviceList;
    IpcCommon::DeleteAllPermission();
    (void)service.RegisterLaunchService(serviceList, nullptr);
    (void)service.RegisterLaunchService(serviceList, listCallback);
    (void)service.UnRegisterLaunchService(uid, hasKey, key, nullptr);
    (void)service.UnRegisterLaunchService(uid, hasKey, key, callback);
    (void)service.GetLaunchServiceInfo(uid, hasKey, key, nullptr);
    (void)service.GetLaunchServiceInfo(uid, hasKey, key, listCallback);
    (void)service.GetLaunchServiceList(hasKey, uid, nullptr);
    (void)service.GetLaunchServiceList(hasKey, uid, listCallback);
    IpcCommon::AddPermission(USE_USER_ACCESS_MANAGER);
    (void)service.RegisterLaunchService(serviceList, listCallback);
    (void)service.UnRegisterLaunchService(uid, hasKey, key, callback);
    (void)service.GetLaunchServiceInfo(uid, hasKey, key, listCallback);
    (void)service.GetLaunchServiceList(hasKey, uid, listCallback);
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzVerifyAuthTokenLadder);
IAM_FUZZ_REGISTER(FuzzRedeemScheduledAuthTokenLadder);
IAM_FUZZ_REGISTER(FuzzQueryReusableAuthResultLadder);
IAM_FUZZ_REGISTER(FuzzQueryReusableAuthResultValid);
IAM_FUZZ_REGISTER(FuzzSetGlobalConfigParamLadder);
IAM_FUZZ_REGISTER(FuzzSetUserConfigParamLadder);
IAM_FUZZ_REGISTER(FuzzGetUserConfigParamLadder);
IAM_FUZZ_REGISTER(FuzzRegisterLaunchServiceInner);
IAM_FUZZ_REGISTER(FuzzUnRegisterLaunchServiceInner);
IAM_FUZZ_REGISTER(FuzzGetLaunchServiceInfoInner);
IAM_FUZZ_REGISTER(FuzzGetLaunchServiceListInner);
IAM_FUZZ_REGISTER(FuzzLaunchServiceEntryGuards);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
