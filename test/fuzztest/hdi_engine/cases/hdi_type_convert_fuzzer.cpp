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


#define LOG_FILE_ID LOG_FILE_HDI_WRAPPER

#include "hdi_type_convert.h"

#include <cstdint>
#include <string>
#include <vector>

#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "parcel.h"

#include "hdf_base.h"
#include "hdi_type_aliases.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// ---- helpers: fill HDI types from Parcel ------------------------------------

void FillExecutorSendMsg(Parcel &parcel,
    HdiExecutorSendMsg &msg)
{
    msg.executorIndex = parcel.ReadUint64();
    msg.commandId = parcel.ReadInt32();
    Common::FillFuzzUint8Vector(parcel, msg.msg);
}

void FillEnrolledInfo(Parcel &parcel,
    HdiEnrolledInfo &info)
{
    info.authType = parcel.ReadInt32();
    info.enrolledId = parcel.ReadUint64();
}

void FillEnrolledState(Parcel &parcel,
    HdiEnrolledState &state)
{
    state.credentialDigest = parcel.ReadUint64();
    state.credentialCount = parcel.ReadUint16();
}

void FillAuthParamBase(Parcel &parcel,
    HdiAuthParamBase &base)
{
    base.userId = parcel.ReadInt32();
    base.authTrustLevel = parcel.ReadUint32();
    base.executorSensorHint = parcel.ReadUint32();
    Common::FillFuzzUint8Vector(parcel, base.challenge);
    Common::FillFuzzString(parcel, base.callerName);
    base.callerType = parcel.ReadInt32();
    base.apiVersion = parcel.ReadInt32();
}

// ---- individual fuzz functions ---------------------------------------------

void FuzzHdfCodeToResult(Parcel &parcel)
{
    IAM_LOGI("start");
    int32_t hdfCode = parcel.ReadInt32();
    (void)HdfCodeToResult(hdfCode);
    IAM_LOGI("end");
}

void FuzzExecutorRegisterInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiExecutorRegisterInfo hdi;
    hdi.authType = parcel.ReadInt32();
    hdi.executorRole = parcel.ReadInt32();
    hdi.executorSensorHint = parcel.ReadUint32();
    hdi.executorMatcher = parcel.ReadUint32();
    hdi.esl = parcel.ReadInt32();
    hdi.maxTemplateAcl = parcel.ReadUint64();
    Common::FillFuzzUint8Vector(parcel, hdi.publicKey);
    Common::FillFuzzString(parcel, hdi.deviceUdid);
    Common::FillFuzzUint8Vector(parcel, hdi.signedRemoteExecutorInfo);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzExecutorSendMsg(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiExecutorSendMsg hdi;
    FillExecutorSendMsg(parcel, hdi);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzAuthResultInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiAuthResultInfo hdi;
    hdi.result = parcel.ReadInt32();
    hdi.lockoutDuration = parcel.ReadInt32();
    hdi.remainAttempts = parcel.ReadInt32();
    {
        uint32_t count = parcel.ReadUint32() % 8;
        for (uint32_t i = 0; i < count; i++) {
            HdiExecutorSendMsg msg;
            FillExecutorSendMsg(parcel, msg);
            hdi.msgs.push_back(msg);
        }
    }
    Common::FillFuzzUint8Vector(parcel, hdi.token);
    Common::FillFuzzUint8Vector(parcel, hdi.rootSecret);
    hdi.userId = parcel.ReadInt32();
    hdi.credentialId = parcel.ReadUint64();
    hdi.pinExpiredInfo = parcel.ReadInt64();
    Common::FillFuzzUint8Vector(parcel, hdi.remoteAuthResultMsg);
    hdi.reEnrollFlag = parcel.ReadBool();
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzIdentifyResultInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiIdentifyResultInfo hdi;
    hdi.result = parcel.ReadInt32();
    hdi.userId = parcel.ReadInt32();
    Common::FillFuzzUint8Vector(parcel, hdi.token);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzCredentialInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiCredentialInfo hdi;
    hdi.credentialId = parcel.ReadUint64();
    hdi.executorIndex = parcel.ReadUint64();
    hdi.templateId = parcel.ReadUint64();
    hdi.authType = parcel.ReadInt32();
    hdi.executorMatcher = parcel.ReadUint32();
    hdi.executorSensorHint = parcel.ReadUint32();
    hdi.authSubType = parcel.ReadInt32();
    hdi.isAbandoned = parcel.ReadBool();
    hdi.validityPeriod = parcel.ReadInt64();
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzEnrolledInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiEnrolledInfo hdi;
    FillEnrolledInfo(parcel, hdi);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzEnrollResultInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiEnrollResultInfo hdi;
    hdi.credentialId = parcel.ReadUint64();
    {
        HdiCredentialInfo oldInfo;
        oldInfo.credentialId = parcel.ReadUint64();
        oldInfo.executorIndex = parcel.ReadUint64();
        oldInfo.templateId = parcel.ReadUint64();
        oldInfo.authType = parcel.ReadInt32();
        oldInfo.executorMatcher = parcel.ReadUint32();
        oldInfo.executorSensorHint = parcel.ReadUint32();
        oldInfo.authSubType = parcel.ReadInt32();
        oldInfo.isAbandoned = parcel.ReadBool();
        oldInfo.validityPeriod = parcel.ReadInt64();
        hdi.oldInfo = oldInfo;
    }
    Common::FillFuzzUint8Vector(parcel, hdi.rootSecret);
    Common::FillFuzzUint8Vector(parcel, hdi.oldRootSecret);
    Common::FillFuzzUint8Vector(parcel, hdi.authToken);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzScheduleInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiScheduleInfo hdi;
    hdi.scheduleId = parcel.ReadUint64();
    Common::FillFuzzUint64Vector(parcel, hdi.templateIds);
    hdi.authType = parcel.ReadInt32();
    hdi.executorMatcher = parcel.ReadUint32();
    hdi.scheduleMode = parcel.ReadInt32();
    Common::FillFuzzUint64Vector(parcel, hdi.executorIndexes);
    {
        uint32_t count = parcel.ReadUint32() % 8;
        for (uint32_t i = 0; i < count; i++) {
            std::vector<uint8_t> msg;
            Common::FillFuzzUint8Vector(parcel, msg);
            hdi.executorMessages.push_back(msg);
        }
    }
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzUserInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiUserInfo hdi;
    hdi.secureUid = parcel.ReadUint64();
    hdi.pinSubType = parcel.ReadInt32();
    {
        uint32_t count = parcel.ReadUint32() % 8;
        for (uint32_t i = 0; i < count; i++) {
            HdiEnrolledInfo info;
            FillEnrolledInfo(parcel, info);
            hdi.enrolledInfos.push_back(info);
        }
    }
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzExtUserInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiExtUserInfo hdi;
    hdi.userId = parcel.ReadInt32();
    {
        HdiUserInfo userInfo;
        userInfo.secureUid = parcel.ReadUint64();
        userInfo.pinSubType = parcel.ReadInt32();
        uint32_t count = parcel.ReadUint32() % 8;
        for (uint32_t i = 0; i < count; i++) {
            HdiEnrolledInfo info;
            FillEnrolledInfo(parcel, info);
            userInfo.enrolledInfos.push_back(info);
        }
        hdi.userInfo = userInfo;
    }
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzAuthParamBase(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiAuthParamBase hdi;
    FillAuthParamBase(parcel, hdi);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzAuthParam(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiAuthParam hdi;
    FillAuthParamBase(parcel, hdi.baseParam);
    hdi.authType = parcel.ReadInt32();
    hdi.authIntent = parcel.ReadInt32();
    hdi.isOsAccountVerified = parcel.ReadBool();
    Common::FillFuzzString(parcel, hdi.collectorUdid);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzReuseUnlockParam(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiReuseUnlockParam hdi;
    FillAuthParamBase(parcel, hdi.baseParam);
    {
        uint32_t count = parcel.ReadUint32() % 8;
        for (uint32_t i = 0; i < count; i++) {
            hdi.authTypes.push_back(parcel.ReadInt32());
        }
    }
    hdi.reuseUnlockResultDuration = parcel.ReadUint64();
    hdi.reuseUnlockResultMode = parcel.ReadInt32();
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzEnrollParam(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiEnrollParam hdi;
    hdi.authType = parcel.ReadInt32();
    hdi.executorSensorHint = parcel.ReadUint32();
    Common::FillFuzzString(parcel, hdi.callerName);
    hdi.callerType = parcel.ReadInt32();
    hdi.apiVersion = parcel.ReadInt32();
    hdi.userId = parcel.ReadInt32();
    hdi.userType = parcel.ReadInt32();
    hdi.authSubType = parcel.ReadInt32();
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzEnrolledState(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiEnrolledState hdi;
    FillEnrolledState(parcel, hdi);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzReuseUnlockInfo(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiReuseUnlockInfo hdi;
    hdi.authType = parcel.ReadInt32();
    Common::FillFuzzUint8Vector(parcel, hdi.token);
    FillEnrolledState(parcel, hdi.enrolledState);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzGlobalConfigParam(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiGlobalConfigParam hdi;
    hdi.type = parcel.ReadInt32();
    hdi.value.pinExpiredPeriod = parcel.ReadInt64();
    {
        uint32_t count = parcel.ReadUint32() % 8;
        for (uint32_t i = 0; i < count; i++) {
            hdi.userIds.push_back(parcel.ReadInt32());
        }
    }
    {
        uint32_t count = parcel.ReadUint32() % 8;
        for (uint32_t i = 0; i < count; i++) {
            hdi.authTypes.push_back(parcel.ReadInt32());
        }
    }
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzUserAuthTokenPlain(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiUserAuthTokenPlain hdi;
    hdi.version = parcel.ReadUint32();
    hdi.userId = parcel.ReadInt32();
    Common::FillFuzzUint8Vector(parcel, hdi.challenge);
    hdi.timeInterval = parcel.ReadUint64();
    hdi.authTrustLevel = parcel.ReadUint32();
    hdi.authType = parcel.ReadInt32();
    hdi.authMode = parcel.ReadInt32();
    hdi.securityLevel = parcel.ReadUint32();
    hdi.tokenType = parcel.ReadInt32();
    hdi.secureUid = parcel.ReadUint64();
    hdi.enrolledId = parcel.ReadUint64();
    hdi.credentialId = parcel.ReadUint64();
    Common::FillFuzzString(parcel, hdi.collectorUdid);
    Common::FillFuzzString(parcel, hdi.verifierUdid);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzCredentialOperateResult(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiCredentialOperateResult hdi;
    hdi.operateType = static_cast<HdiCredentialOperateType>(
        parcel.ReadInt32());
    {
        HdiScheduleInfo schedule;
        schedule.scheduleId = parcel.ReadUint64();
        Common::FillFuzzUint64Vector(parcel, schedule.templateIds);
        schedule.authType = parcel.ReadInt32();
        schedule.executorMatcher = parcel.ReadUint32();
        schedule.scheduleMode = parcel.ReadInt32();
        Common::FillFuzzUint64Vector(parcel, schedule.executorIndexes);
        {
            uint32_t count = parcel.ReadUint32() % 4;
            for (uint32_t i = 0; i < count; i++) {
                std::vector<uint8_t> msg;
                Common::FillFuzzUint8Vector(parcel, msg);
                schedule.executorMessages.push_back(msg);
            }
        }
        hdi.scheduleInfo = schedule;
    }
    {
        uint32_t count = parcel.ReadUint32() % 8;
        for (uint32_t i = 0; i < count; i++) {
            HdiCredentialInfo ci;
            ci.credentialId = parcel.ReadUint64();
            ci.executorIndex = parcel.ReadUint64();
            ci.templateId = parcel.ReadUint64();
            ci.authType = parcel.ReadInt32();
            ci.executorMatcher = parcel.ReadUint32();
            ci.executorSensorHint = parcel.ReadUint32();
            ci.authSubType = parcel.ReadInt32();
            ci.isAbandoned = parcel.ReadBool();
            ci.validityPeriod = parcel.ReadInt64();
            hdi.credentialInfos.push_back(ci);
        }
    }
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzAuthParamExt(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiAuthParamExt hdi;
    FillAuthParamBase(parcel, hdi.baseParam);
    hdi.authType = parcel.ReadInt32();
    hdi.authIntent = parcel.ReadInt32();
    hdi.isOsAccountVerified = parcel.ReadBool();
    Common::FillFuzzString(parcel, hdi.collectorUdid);
    Common::FillFuzzUint64Vector(parcel, hdi.credentialIdList);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

void FuzzEnrollParamExt(Parcel &parcel)
{
    IAM_LOGI("start");
    HdiEnrollParamExt hdi;
    hdi.authType = parcel.ReadInt32();
    hdi.executorSensorHint = parcel.ReadUint32();
    Common::FillFuzzString(parcel, hdi.callerName);
    hdi.callerType = parcel.ReadInt32();
    hdi.apiVersion = parcel.ReadInt32();
    hdi.userId = parcel.ReadInt32();
    hdi.userType = parcel.ReadInt32();
    hdi.authSubType = parcel.ReadInt32();
    Common::FillFuzzString(parcel, hdi.additionalInfo);
    auto eng = HdiToEng(hdi);
    (void)EngToHdi(eng);
    IAM_LOGI("end");
}

// ---- dispatch table ---------------------------------------------------------

IAM_FUZZ_REGISTER(FuzzHdfCodeToResult);
IAM_FUZZ_REGISTER(FuzzExecutorRegisterInfo);
IAM_FUZZ_REGISTER(FuzzExecutorSendMsg);
IAM_FUZZ_REGISTER(FuzzAuthResultInfo);
IAM_FUZZ_REGISTER(FuzzIdentifyResultInfo);
IAM_FUZZ_REGISTER(FuzzCredentialInfo);
IAM_FUZZ_REGISTER(FuzzEnrolledInfo);
IAM_FUZZ_REGISTER(FuzzEnrollResultInfo);
IAM_FUZZ_REGISTER(FuzzScheduleInfo);
IAM_FUZZ_REGISTER(FuzzUserInfo);
IAM_FUZZ_REGISTER(FuzzExtUserInfo);
IAM_FUZZ_REGISTER(FuzzAuthParamBase);
IAM_FUZZ_REGISTER(FuzzAuthParam);
IAM_FUZZ_REGISTER(FuzzReuseUnlockParam);
IAM_FUZZ_REGISTER(FuzzEnrollParam);
IAM_FUZZ_REGISTER(FuzzEnrolledState);
IAM_FUZZ_REGISTER(FuzzReuseUnlockInfo);
IAM_FUZZ_REGISTER(FuzzGlobalConfigParam);
IAM_FUZZ_REGISTER(FuzzUserAuthTokenPlain);
IAM_FUZZ_REGISTER(FuzzCredentialOperateResult);
IAM_FUZZ_REGISTER(FuzzAuthParamExt);
IAM_FUZZ_REGISTER(FuzzEnrollParamExt);
}

namespace {

// One entry per arm of HdfCodeToResult: the non-negative guard, the five named
// HDF errors, and a negative code that is none of them (the default arm).
const int32_t HDF_CODE_TABLE[] = {
    HDF_SUCCESS,           // 0: non-negative, returned as is
    HDF_FAILURE,           // -1: default arm -> GENERAL_ERROR
    HDF_ERR_NOT_SUPPORT,   // -2
    HDF_ERR_INVALID_PARAM, // -3
    HDF_ERR_TIMEOUT,       // -7
    HDF_ERR_DEVICE_BUSY,   // -16
    HDF_ERR_NOPERM,        // -19
    INT32_MIN + 1,         // negative and unnamed: default arm
    1,                     // positive, returned as is
};

// Walk the whole table in one dispatch so every arm is hit on the first run.
void FuzzHdfCodeToResultTable(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    for (size_t i = 0; i < sizeof(HDF_CODE_TABLE) / sizeof(HDF_CODE_TABLE[0]); ++i) {
        (void)HdfCodeToResult(HDF_CODE_TABLE[i]);
    }
    IAM_LOGI("end");
}

// Sweep a parcel-sized window of codes around a parcel-chosen base so the
// table's boundary and out-of-range arms both run.
void FuzzHdfCodeToResultSweep(Parcel &parcel)
{
    IAM_LOGI("start");
    uint32_t span = parcel.ReadUint32() % 64;
    int32_t base = parcel.ReadInt32();
    for (uint32_t i = 0; i <= span; ++i) {
        (void)HdfCodeToResult(static_cast<int32_t>(static_cast<uint32_t>(base) - i));
        (void)HdfCodeToResult(static_cast<int32_t>(static_cast<uint32_t>(base) + i));
    }
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzHdfCodeToResultTable);
IAM_FUZZ_REGISTER(FuzzHdfCodeToResultSweep);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
