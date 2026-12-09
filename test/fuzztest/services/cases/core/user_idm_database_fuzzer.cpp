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

// Branch-driven cases for services/core/src/user_idm_database_impl.cpp. Every
// case drives query or deletion through the UserIdmDatabase interface.

#define LOG_FILE_ID LOG_FILE_USER_IDM_DATABASE_IMPL

#include "user_idm_database.h"

#include <cstdint>
#include <memory>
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
constexpr int32_t FAKE_OTHER_USER_ID = 200;
constexpr uint32_t AUTH_TOKEN_MODULO = 8U;

void FuzzUserIdmDatabaseQuery(Parcel &parcel)
{
    IAM_LOGI("start");
    UserIdmDatabase &database = UserIdmDatabase::Instance();
    int32_t userId = parcel.ReadBool() ? MAIN_USER_ID : 200;
    std::shared_ptr<SecureUserInfoInterface> secUserInfo;
    (void)database.GetSecUserInfo(userId, secUserInfo);
    std::vector<std::shared_ptr<CredentialInfoInterface>> credInfos;
    (void)database.GetCredentialInfo(userId, AuthType::PIN, credInfos);
    (void)database.GetCredentialInfo(userId, AuthType::FACE, credInfos);
    std::shared_ptr<CredentialInfoInterface> credInfoById;
    (void)database.GetCredentialInfoById(parcel.ReadUint64(), credInfoById);
    (void)database.ClearUnavailableCredential(userId, credInfos);
    std::vector<std::shared_ptr<UserInfoInterface>> userInfos;
    (void)database.GetAllExtUserInfo(userInfos);
    uint64_t latestEnrollmentTime = 0;
    (void)database.GetLatestEnrollmentTime(userId, AuthType::FINGERPRINT, latestEnrollmentTime);
    IAM_LOGI("end");
}

void FuzzUserIdmDatabaseDelete(Parcel &parcel)
{
    IAM_LOGI("start");
    UserIdmDatabase &database = UserIdmDatabase::Instance();
    int32_t userId = parcel.ReadBool() ? MAIN_USER_ID : 200;
    std::vector<uint8_t> authToken(parcel.ReadUint32() % AUTH_TOKEN_MODULO, parcel.ReadUint8());
    std::vector<std::shared_ptr<CredentialInfoInterface>> credInfos;
    std::vector<uint8_t> rootSecret;
    (void)database.DeleteUser(userId, authToken, credInfos, rootSecret);
    (void)database.DeleteUserEnforce(userId, credInfos);
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzUserIdmDatabaseQuery);
IAM_FUZZ_REGISTER(FuzzUserIdmDatabaseDelete);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
