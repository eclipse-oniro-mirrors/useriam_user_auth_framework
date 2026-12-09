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

// Covers frameworks/native/executors/src/listener/framework_ready_listener.cpp:

#include "gtest/gtest.h"

#include <cstdint>
#include <cstring>
#include <memory>
#include <string>

#include "framework_ready_listener.h"
#include "iam_ptr.h"
#include "system_param_manager.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::UserIam;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
struct Counters {
    uint32_t ready = 0;
    uint32_t down = 0;
};

std::shared_ptr<FrameworkReadyListener> MakeListener(Counters &counters)
{
    return MakeShared<FrameworkReadyListener>(
        [&counters]() { counters.ready++; },
        [&counters]() { counters.down++; });
}
} // namespace

class FrameworkReadyListenerTest : public testing::Test {
public:
    static void SetUpTestCase() {}
    static void TearDownTestCase() {}
    void SetUp()
    {
        // EnsureRegisterExecutors arms the retry timer that reads the
        // bootevent parameter; pin it to the closed state so no case depends
        // on the host value.
        SystemParamManager::GetInstance().SetParam(FWK_READY_KEY, FALSE_STR);
    }
    void TearDown() {}
};

HWTEST_F(FrameworkReadyListenerTest, EnsureRegisterExecutors_KeepsSingleTimer, TestSize.Level0)
{
    Counters counters;
    auto listener = MakeListener(counters);
    EXPECT_FALSE(listener->checkFwkReadyTimerId_.has_value());
    listener->EnsureRegisterExecutors();
    ASSERT_TRUE(listener->checkFwkReadyTimerId_.has_value());
    auto firstTimerId = listener->checkFwkReadyTimerId_;
    // a second call must keep the existing timer
    listener->EnsureRegisterExecutors();
    EXPECT_EQ(listener->checkFwkReadyTimerId_, firstTimerId);
    listener->StopTimer();
    EXPECT_FALSE(listener->checkFwkReadyTimerId_.has_value());
}

HWTEST_F(FrameworkReadyListenerTest, StopTimer_WithoutTimer_IsSafe, TestSize.Level0)
{
    Counters counters;
    auto listener = MakeListener(counters);
    EXPECT_FALSE(listener->checkFwkReadyTimerId_.has_value());
    EXPECT_NO_THROW(listener->StopTimer());
    EXPECT_FALSE(listener->checkFwkReadyTimerId_.has_value());
}

HWTEST_F(FrameworkReadyListenerTest, Destructor_UnsubscribesRegisteredWatchers, TestSize.Level0)
{
    Counters counters;
    {
        auto listener = MakeListener(counters);
        listener->Subscribe();
        listener->EnsureRegisterExecutors();
        EXPECT_TRUE(listener->checkFwkReadyTimerId_.has_value());
        EXPECT_NO_THROW(listener.reset());
    }
    EXPECT_EQ(counters.ready, 0U);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
