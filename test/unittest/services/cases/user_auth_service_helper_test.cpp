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

#include "user_auth_service_helper.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "mock_credential_info.h"
#include "mock_user_idm_database.h"
#include "user_auth_client_defines.h"
#include "user_auth_common_defines.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Redirects UserIdmDatabase::Instance() to a mock for the test scope and restores the
// real singleton on destruction (same guard shape as user_idm_service_restore_test.cpp).
class UserIdmDatabaseInstanceGuard {
public:
    explicit UserIdmDatabaseInstanceGuard(UserIdmDatabase &db)
    {
        UserIdmDatabase::SetInstanceForTesting(&db);
    }

    ~UserIdmDatabaseInstanceGuard()
    {
        UserIdmDatabase::ResetInstanceForTesting();
    }
};

std::shared_ptr<MockCredentialInfo> MakeCredentialInfo(uint64_t templateId)
{
    auto info = Common::MakeShared<MockCredentialInfo>();
    if (info != nullptr) {
        ON_CALL(*info, GetTemplateId()).WillByDefault(Return(templateId));
    }
    return info;
}

// Aggregates whose scalar members have no default initialiser are zero-initialised by {}.
AuthParamInner MakeAuthParam()
{
    AuthParamInner param {};
    constexpr int32_t testUserId = 100;
    param.userId = testUserId;
    param.authType = AuthType::PIN;
    param.authIntent = AuthIntent::UNLOCK;
    param.authTrustLevel = AuthTrustLevel::ATL1;
    return param;
}
} // namespace

class UserAuthServiceHelperTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    // Held by value like the other services tests: MockUserIdmDatabase has no virtual
    // destructor, so make_shared on it trips -Wdelete-non-abstract-non-virtual-dtor.
    MockUserIdmDatabase mockDatabase_;
};

HWTEST_F(UserAuthServiceHelperTest, GetTemplatesByAuthTypeDatabaseFailureReturnsGeneralError, TestSize.Level0)
{
    UserIdmDatabaseInstanceGuard guard(mockDatabase_);
    // a stale value proves the early-return path does not touch the output
    std::vector<uint64_t> templateIds = {99};
    EXPECT_CALL(mockDatabase_, GetCredentialInfo(_, _, _)).WillOnce(Return(ResultCode::GENERAL_ERROR));

    EXPECT_EQ(GetTemplatesByAuthType(100, AuthType::PIN, templateIds), ResultCode::GENERAL_ERROR);
    EXPECT_TRUE(templateIds.empty());
}

HWTEST_F(UserAuthServiceHelperTest, GetTemplatesByAuthTypeNoCredentialReturnsSuccess, TestSize.Level0)
{
    UserIdmDatabaseInstanceGuard guard(mockDatabase_);
    std::vector<uint64_t> templateIds = {99};
    EXPECT_CALL(mockDatabase_, GetCredentialInfo(_, _, _)).WillOnce(
        DoAll(SetArgReferee<2>(std::vector<std::shared_ptr<CredentialInfoInterface>> {}), Return(ResultCode::SUCCESS)));

    EXPECT_EQ(GetTemplatesByAuthType(100, AuthType::FACE, templateIds), ResultCode::SUCCESS);
    EXPECT_TRUE(templateIds.empty());
}

HWTEST_F(UserAuthServiceHelperTest, GetTemplatesByAuthTypeCollectsTemplateIds, TestSize.Level0)
{
    UserIdmDatabaseInstanceGuard guard(mockDatabase_);
    std::vector<std::shared_ptr<CredentialInfoInterface>> credentialInfos = {
        MakeCredentialInfo(11),
        MakeCredentialInfo(22),
    };
    std::vector<uint64_t> templateIds;
    EXPECT_CALL(mockDatabase_, GetCredentialInfo(_, _, _)).WillOnce(
        DoAll(SetArgReferee<2>(credentialInfos), Return(ResultCode::SUCCESS)));

    EXPECT_EQ(GetTemplatesByAuthType(100, AuthType::FINGERPRINT, templateIds), ResultCode::SUCCESS);
    ASSERT_EQ(templateIds.size(), 2U);
    EXPECT_EQ(templateIds[0], 11U);
    EXPECT_EQ(templateIds[1], 22U);
}

HWTEST_F(UserAuthServiceHelperTest, GetTemplatesByAuthTypeSkipsNullCredentialInfo, TestSize.Level0)
{
    UserIdmDatabaseInstanceGuard guard(mockDatabase_);
    // a null entry in the list is skipped rather than dereferenced
    std::vector<std::shared_ptr<CredentialInfoInterface>> credentialInfos = {
        nullptr,
        MakeCredentialInfo(33),
        nullptr,
    };
    std::vector<uint64_t> templateIds;
    EXPECT_CALL(mockDatabase_, GetCredentialInfo(_, _, _)).WillOnce(
        DoAll(SetArgReferee<2>(credentialInfos), Return(ResultCode::SUCCESS)));

    EXPECT_EQ(GetTemplatesByAuthType(100, AuthType::PIN, templateIds), ResultCode::SUCCESS);
    ASSERT_EQ(templateIds.size(), 1U);
    EXPECT_EQ(templateIds[0], 33U);
}

HWTEST_F(UserAuthServiceHelperTest, GetAuthParamStrWithoutRemoteAuth, TestSize.Level0)
{
    AuthParamInner authParam = MakeAuthParam();
    std::optional<RemoteAuthParam> remoteAuthParam;
    std::string result;

    EXPECT_NO_THROW(result = GetAuthParamStr(authParam, remoteAuthParam));
    EXPECT_NE(result.find("userId:100"), std::string::npos);
    EXPECT_EQ(result.find("isRemoteAuth:true"), std::string::npos);
}

HWTEST_F(UserAuthServiceHelperTest, GetAuthParamStrWithRemoteAuthMasksLongTokenId, TestSize.Level0)
{
    AuthParamInner authParam = MakeAuthParam();
    RemoteAuthParam remote;
    remote.verifierNetworkId = "abcdef network";
    remote.collectorNetworkId = "0123456789";
    // more than two digits: masked to first digit + "****" + last digit
    remote.collectorTokenId = 12345U;
    std::optional<RemoteAuthParam> remoteAuthParam = remote;
    std::string result;

    EXPECT_NO_THROW(result = GetAuthParamStr(authParam, remoteAuthParam));
    EXPECT_NE(result.find("isRemoteAuth:true"), std::string::npos);
    EXPECT_NE(result.find("verifierNetworkId:abcd****"), std::string::npos);
    EXPECT_NE(result.find("collectorNetworkId:0123****"), std::string::npos);
    EXPECT_NE(result.find("collectorTokenId:1****5"), std::string::npos);
    EXPECT_EQ(result.find("12345"), std::string::npos);
}

HWTEST_F(UserAuthServiceHelperTest, GetAuthParamStrWithRemoteAuthShortTokenIdIsEmpty, TestSize.Level0)
{
    AuthParamInner authParam = MakeAuthParam();
    RemoteAuthParam remote;
    // no network ids: value_or("") yields the empty string
    // token id of a single digit: too short to mask, printed as empty
    remote.collectorTokenId = 7U;
    std::optional<RemoteAuthParam> remoteAuthParam = remote;
    std::string result;

    EXPECT_NO_THROW(result = GetAuthParamStr(authParam, remoteAuthParam));
    EXPECT_NE(result.find("isRemoteAuth:true"), std::string::npos);
    EXPECT_NE(result.find("collectorTokenId:"), std::string::npos);
    EXPECT_NE(result.find("verifierNetworkId:****"), std::string::npos);
    EXPECT_EQ(result.find("collectorTokenId:7"), std::string::npos);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
