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

// Branch-driven cases for services/core/src/credential_updated_manager.cpp.

#define LOG_FILE_ID LOG_FILE_CREDENTIAL_UPDATED_MANAGER

#include "credential_updated_manager.h"

#include <cstdint>

#include "deletion.h"
#include "enrollment.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// Deletion arms: non-PIN takes the cred-change notify, PIN skips it; both
// publish and persist the system-parameter event.
void FuzzCredUpdatedDeleted(Parcel &parcel)
{
    IAM_LOGI("start");
    CredentialUpdatedManager &manager = CredentialUpdatedManager::GetInstance();
    Deletion::DeleteParam deleteParam = {};
    deleteParam.userId = MAIN_USER_ID;
    deleteParam.credentialId = parcel.ReadUint64();
    deleteParam.tokenId = parcel.ReadUint32();
    deleteParam.callerName = "com.test.credupd";
    deleteParam.callerType = 1;
    manager.ProcessCredentialDeleted(deleteParam, parcel.ReadUint64(), AuthType::FACE); // non-PIN notify arm
    manager.ProcessCredentialDeleted(deleteParam, parcel.ReadUint64(), AuthType::PIN); // PIN skip arm
    manager.ProcessCredentialDeleted(deleteParam, parcel.ReadUint64(), AuthType::FINGERPRINT);
    manager.ProcessUserDeleted(MAIN_USER_ID); // whole-user deletion event
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Enrollment arms: add / update for non-PIN, PIN update cache short-circuit
// and the plain PIN add fall-through.
void FuzzCredUpdatedEnrolled(Parcel &parcel)
{
    IAM_LOGI("start");
    CredentialUpdatedManager &manager = CredentialUpdatedManager::GetInstance();
    Enrollment::EnrollmentPara enrollParam = {};
    enrollParam.userId = MAIN_USER_ID;
    enrollParam.callerName = "com.test.credupd";
    enrollParam.callerType = 1;
    EngEnrollResultInfo resultInfo = {};
    resultInfo.credentialId = parcel.ReadUint64();
    resultInfo.oldInfo.credentialId = parcel.ReadUint64();
    enrollParam.authType = AuthType::FACE;
    manager.ProcessCredentialEnrolled(enrollParam, resultInfo, false, parcel.ReadUint64()); // non-PIN add arm
    manager.ProcessCredentialEnrolled(enrollParam, resultInfo, true, parcel.ReadUint64()); // non-PIN update arm
    enrollParam.authType = AuthType::PIN;
    manager.ProcessCredentialEnrolled(enrollParam, resultInfo, true, parcel.ReadUint64()); // PIN update cache arm
    manager.ProcessCredentialEnrolled(enrollParam, resultInfo, false, parcel.ReadUint64()); // PIN add arm
    DrainPendingTasks();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzCredUpdatedDeleted);
IAM_FUZZ_REGISTER(FuzzCredUpdatedEnrolled);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
