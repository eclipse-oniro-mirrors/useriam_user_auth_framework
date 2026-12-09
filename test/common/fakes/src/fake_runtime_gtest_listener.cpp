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

#include <gtest/gtest.h>

#include "fake_runtime_resetter.h"
#include "iam_common_defines.h"
#include "mock_os_account_manager.h"
#include "mock_user_auth_engine.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// iam_services_test is built with CFI, but the googletest it links is not
#define IAM_FAKE_NO_CFI __attribute__((no_sanitize("cfi", "vptr")))

// Resets the deterministic runtime and the service singletons once before and
// once after every case. If a suite ever genuinely needs to share singleton
// state across its cases, add an opt-out switch here when that need arises.
class FakeRuntimeGtestListener : public ::testing::EmptyTestEventListener {
public:
    IAM_FAKE_NO_CFI
    void OnTestStart(const ::testing::TestInfo &) override
    {
        FakeRuntimeResetter::ResetState(true);
        // Mirror the emulator, where the os-account service is online: the
        // account queries answer with the default local user.
        ArmOsAccountQueryActiveIds(true, MAIN_USER_ID);
        ArmOsAccountQueryAllCreated(true, MAIN_USER_ID);
        ArmOsAccountSubscribe(true);
    }

    IAM_FAKE_NO_CFI
    void OnTestEnd(const ::testing::TestInfo &) override
    {
        FakeRuntimeResetter::ResetState(true);
        // Wipe the engine-mock holder last: the reset above may re-enter
        // GetUserAuthEngine() and recreate it.
        MockUserAuthEngine::Holder::ResetInstance();
    }

    // Final sweep before the process exits: drop whatever the last case left
    IAM_FAKE_NO_CFI
    void OnTestProgramEnd(const ::testing::UnitTest &) override
    {
        FakeRuntimeResetter::ResetState(true);
    }
};

struct FakeRuntimeGtestListenerRegistrar {
    IAM_FAKE_NO_CFI
    FakeRuntimeGtestListenerRegistrar()
    {
        ::testing::UnitTest::GetInstance()->listeners().Append(new FakeRuntimeGtestListener());
    }
};

const FakeRuntimeGtestListenerRegistrar FAKE_RUNTIME_GTEST_LISTENER_REGISTRAR;
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
