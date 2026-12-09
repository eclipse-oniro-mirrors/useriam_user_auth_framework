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

#include "fake_parameter.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Test binaries are built with CFI while the googletest they link is not
// instrumented, so the vptr checks against testing::* objects are skipped in
// this file (same remedy as fake_runtime_gtest_listener.cpp).
#define IAM_FAKE_NO_CFI __attribute__((no_sanitize("cfi", "vptr")))

// Clears the fake system parameter table and its watchers once before and once
class FakeParameterGtestListener : public ::testing::EmptyTestEventListener {
public:
    IAM_FAKE_NO_CFI
    void OnTestStart(const ::testing::TestInfo &) override
    {
        FakeParameterReset();
    }

    IAM_FAKE_NO_CFI
    void OnTestEnd(const ::testing::TestInfo &) override
    {
        FakeParameterReset();
    }
};

struct FakeParameterGtestListenerRegistrar {
    IAM_FAKE_NO_CFI
    FakeParameterGtestListenerRegistrar()
    {
        ::testing::UnitTest::GetInstance()->listeners().Append(new FakeParameterGtestListener());
    }
};

const FakeParameterGtestListenerRegistrar FAKE_PARAMETER_GTEST_LISTENER_REGISTRAR;
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
