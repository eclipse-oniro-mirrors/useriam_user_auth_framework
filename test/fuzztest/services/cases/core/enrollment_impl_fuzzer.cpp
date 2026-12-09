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

// Branch-driven cases for services/core/src/enrollment_impl.cpp. Update() is

#define LOG_FILE_ID LOG_FILE_ENROLLMENT_IMPL

#include "enrollment_impl.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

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

// Update in both isUpdate shapes; the engine stand-in answers SUCCESS with a
// zeroed result on the bare seed, so the enroll shape resolves the sec user
// and the update shape takes the old-credential arm.
void FuzzEnrollmentImplUpdate(Parcel &parcel)
{
    IAM_LOGI("start");
    Enrollment::EnrollmentPara para = {};
    para.userId = MAIN_USER_ID;
    para.authType = parcel.ReadBool() ? AuthType::FACE : AuthType::FINGERPRINT;
    EnrollmentImpl enrollment(para);
    enrollment.SetIsUpdate(false); // enroll shape: sec user lookup arm
    uint64_t credentialId = parcel.ReadUint64();
    std::shared_ptr<CredentialInfoInterface> info;
    std::shared_ptr<UpdatePinParamInterface> pinInfo;
    std::optional<uint64_t> secUserId;
    (void)enrollment.Update({parcel.ReadUint8()}, credentialId, info, pinInfo, secUserId);
    enrollment.SetIsUpdate(true); // update shape: old-credential arm
    credentialId = parcel.ReadUint64();
    info = nullptr;
    pinInfo = nullptr;
    secUserId.reset();
    (void)enrollment.Update({parcel.ReadUint8()}, credentialId, info, pinInfo, secUserId);
    (void)enrollment.Cancel();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzEnrollmentImplUpdate);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
