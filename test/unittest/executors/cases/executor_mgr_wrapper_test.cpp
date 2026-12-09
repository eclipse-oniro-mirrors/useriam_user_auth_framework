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

// Covers frameworks/native/executors/src/framework/executor_mgr_wrapper.cpp.

#include "gtest/gtest.h"

#include <cstdint>
#include <memory>
#include <vector>

#include "co_auth_client_callback.h"
#include "executor.h"
#include "executor_mgr_wrapper.h"
#include "framework_executor_callback.h"
#include "iam_common_defines.h"
#include "iam_ptr.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::UserIam;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t TEST_SENSOR_HINT = 3;
constexpr uint64_t TEST_FAKE_EXECUTOR_INDEX = 10;
std::shared_ptr<ExecutorRegisterCallback> MakeCallback()
{
    // The wrapper only forwards the callback; the register request never
    // leaves the process here, so it is never invoked.
    return MakeShared<FrameworkExecutorCallback>(std::weak_ptr<Executor>());
}
}

class ExecutorMgrWrapperTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }
    static void TearDownTestCase()
    {
    }
    void SetUp()
    {
    }
    void TearDown()
    {
    }
};

HWTEST_F(ExecutorMgrWrapperTest, Register_NullCallbackReturnsInvalidIndex, TestSize.Level0)
{
    auto wrapper = Common::MakeShared<ExecutorMgrWrapper>();
    ASSERT_NE(wrapper, nullptr);
    ExecutorInfo info = {};
    EXPECT_EQ(wrapper->Register(info, nullptr), INVALID_EXECUTOR_INDEX);
}

HWTEST_F(ExecutorMgrWrapperTest, Register_NoServiceReturnsInvalidIndex, TestSize.Level0)
{
    auto wrapper = Common::MakeShared<ExecutorMgrWrapper>();
    ASSERT_NE(wrapper, nullptr);
    ExecutorInfo info = {};
    info.authType = FACE;
    info.executorRole = ALL_IN_ONE;
    info.executorSensorHint = TEST_SENSOR_HINT;
    // no samgr in this binary -> CoAuthClient has no proxy -> nothing is registered
    EXPECT_EQ(wrapper->Register(info, MakeCallback()), INVALID_EXECUTOR_INDEX);
}

HWTEST_F(ExecutorMgrWrapperTest, Unregister_NoServiceIsTolerated, TestSize.Level0)
{
    auto wrapper = Common::MakeShared<ExecutorMgrWrapper>();
    ASSERT_NE(wrapper, nullptr);
    EXPECT_NO_THROW(wrapper->Unregister(TEST_FAKE_EXECUTOR_INDEX));
    EXPECT_NO_THROW(wrapper->Unregister(INVALID_EXECUTOR_INDEX));
}

HWTEST_F(ExecutorMgrWrapperTest, Register_ThenUnregisterDoesNotThrow, TestSize.Level0)
{
    auto wrapper = Common::MakeShared<ExecutorMgrWrapper>();
    ASSERT_NE(wrapper, nullptr);
    ExecutorInfo info = {};
    info.publicKey = {1, 2, 3};
    uint64_t index = 0;
    EXPECT_NO_THROW(index = wrapper->Register(info, MakeCallback()));
    EXPECT_EQ(index, INVALID_EXECUTOR_INDEX);
    EXPECT_NO_THROW(wrapper->Unregister(index));
}
} // namespace UserIam
} // namespace UserAuth
} // namespace OHOS
