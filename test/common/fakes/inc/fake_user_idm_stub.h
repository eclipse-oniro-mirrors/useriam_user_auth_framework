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


#ifndef OHOS_USERIAM_USERAUTH_FAKE_USER_IDM_STUB_H
#define OHOS_USERIAM_USERAUTH_FAKE_USER_IDM_STUB_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "fuzz_env.h"
#include "user_idm_stub.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {

namespace {
constexpr auto CREDENTIAL_LIST_MAX_SIZE = 2;
} // namespace

// Fake implementation of the IUserIdm interface chain: reply codes and
// payload sizes are steered per case to walk the client-side error arms.
class FakeUserIdmStub : public UserIdmStub {
public:
    // Codes outside any interface enum, used only to steer the
    // CallbackEnter/CallbackExit failure sides.
    static constexpr uint32_t ENTER_FAIL_CODE = 0x1F000001U;
    static constexpr uint32_t EXIT_FAIL_CODE = 0x1F000002U;

    int32_t CallbackEnter(uint32_t code) override
    {
        return code == ENTER_FAIL_CODE ? -1 : ERR_NONE;
    }

    int32_t CallbackExit(uint32_t code, int32_t result) override
    {
        (void)result;
        return code == EXIT_FAIL_CODE ? -1 : ERR_NONE;
    }

    ErrCode OpenSession(int32_t userId, std::vector<uint8_t>& challenge) override
    {
        (void)userId;
        FillOutputVector(challenge);
        return NextErrCode();
    }

    ErrCode CloseSession(int32_t userId) override
    {
        (void)userId;
        return NextErrCode();
    }

    ErrCode GetCredentialInfo(
        int32_t userId,
        int32_t authType,
        const sptr<IIdmGetCredInfoCallback>& idmGetCredInfoCallback,
        int32_t& funcResult) override
    {
        (void)userId;
        (void)authType;
        (void)idmGetCredInfoCallback;
        funcResult = {};
        return NextErrCode();
    }

    ErrCode GetSecInfo(int32_t userId, const sptr<IIdmGetSecureUserInfoCallback>& IdmGetSecureUserInfoCallback) override
    {
        (void)userId;
        (void)IdmGetSecureUserInfoCallback;
        return NextErrCode();
    }

    ErrCode AddCredential(
        int32_t userId,
        const IpcCredentialPara& ipcCredentialPara,
        const sptr<IIamCallback>& idmCallback,
        bool isUpdate) override
    {
        (void)userId;
        (void)ipcCredentialPara;
        (void)idmCallback;
        (void)isUpdate;
        return NextErrCode();
    }

    ErrCode UpdateCredential(
        int32_t userId,
        const IpcCredentialPara& ipcCredentialPara,
        const sptr<IIamCallback>& idmCallback) override
    {
        (void)userId;
        (void)ipcCredentialPara;
        (void)idmCallback;
        return NextErrCode();
    }

    ErrCode Cancel(int32_t userId) override
    {
        (void)userId;
        return NextErrCode();
    }

    ErrCode EnforceDelUser(int32_t userId, const sptr<IIamCallback>& idmCallback) override
    {
        (void)userId;
        (void)idmCallback;
        return NextErrCode();
    }

    ErrCode DelUser(
        int32_t userId,
        const std::vector<uint8_t>& authToken,
        const sptr<IIamCallback>& idmCallback) override
    {
        (void)userId;
        (void)authToken;
        (void)idmCallback;
        return NextErrCode();
    }

    ErrCode DelCredential(
        int32_t userId,
        uint64_t credentialId,
        const std::vector<uint8_t>& authToken,
        const sptr<IIamCallback>& idmCallback) override
    {
        (void)userId;
        (void)credentialId;
        (void)authToken;
        (void)idmCallback;
        return NextErrCode();
    }

    ErrCode ClearRedundancyCredential(const sptr<IIamCallback>& idmCallback) override
    {
        (void)idmCallback;
        return NextErrCode();
    }

    ErrCode RegistCredChangeEventListener(const sptr<IEventListenerCallback>& listener) override
    {
        (void)listener;
        return NextErrCode();
    }

    ErrCode UnRegistCredChangeEventListener(const sptr<IEventListenerCallback>& listener) override
    {
        (void)listener;
        return NextErrCode();
    }

    ErrCode GetCredentialInfoSync(
        int32_t userId,
        int32_t authType,
        std::vector<IpcCredentialInfo>& credentialInfoList) override
    {
        (void)userId;
        (void)authType;
        // env-sized list (0..2 default entries) so the per-item reply-write
        // loop runs; disarmed keeps the empty list.
        auto& env = Common::FuzzEnv::Current();
        if (env.HasBytes()) {
            credentialInfoList.assign(static_cast<size_t>(env.ConsumeInRange<uint32_t>(0, CREDENTIAL_LIST_MAX_SIZE, 0)),
                IpcCredentialInfo{});
        } else {
            credentialInfoList = {};
        }
        return NextErrCode();
    }

    ErrCode DeleteSubProfile(int32_t userId, int32_t subProfileId, const sptr<IIamCallback>& idmCallback) override
    {
        (void)userId;
        (void)subProfileId;
        (void)idmCallback;
        return NextErrCode();
    }

    ErrCode GetLatestEnrollmentTime(int32_t userId, int32_t authType, uint64_t& latestEnrollmentTime) override
    {
        (void)userId;
        (void)authType;
        latestEnrollmentTime = {};
        return NextErrCode();
    }

private:
    static constexpr size_t kOverLimit = 102401U;

    // Env bytes pick the output size: 1/2 keeps the over-limit vector (its
    static void FillOutputVector(std::vector<uint8_t>& v)
    {
        constexpr auto SMALL_OUTPUT_CHANCE_DEN = 2;
        constexpr auto SMALL_OUTPUT_MAX_ITEMS = 2;
        auto& env = Common::FuzzEnv::Current();
        if (env.HasBytes() && env.ConsumeChance(1, SMALL_OUTPUT_CHANCE_DEN)) {
            v.assign(static_cast<size_t>(env.ConsumeInRange<uint32_t>(0, SMALL_OUTPUT_MAX_ITEMS, 0)), 0U);
            return;
        }
        v.assign(kOverLimit, 0U);
    }

    bool flip_ = true;

    // With env bytes the result code comes from the fuzz stream (biased
    // toward success so the output-writing arms dominate); disarmed keeps the
    // alternating SUCCEEDED / failed sweep.
    ErrCode NextErrCode()
    {
        constexpr auto ERR_CODE_SUCCESS_PCT = 75;
        auto& env = Common::FuzzEnv::Current();
        if (env.HasBytes()) {
            return env.ConsumeResultCode(ERR_CODE_SUCCESS_PCT);
        }
        flip_ = !flip_;
        return flip_ ? 0 : -1;
    }
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // OHOS_USERIAM_USERAUTH_FAKE_USER_IDM_STUB_H
