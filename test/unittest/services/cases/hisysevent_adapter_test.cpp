/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

#include "hisysevent_adapter_test.h"

#include "hisysevent_adapter.h"

#include <cinttypes>

#include "hisysevent.h"
#include "iam_para2str.h"
#include "iam_time.h"
#include <cstdint>
#include <string>
#include <gtest/gtest.h>

namespace OHOS {
namespace UserIam {
namespace UserAuth {

constexpr uint64_t TEST_TRACE_SCHEDULE_ID = 123;
constexpr int32_t TEST_TRACE_EXECUTOR_TYPE = 1;
constexpr int32_t TEST_TRACE_CHANGE_TYPE = 2;
constexpr int32_t TEST_TRACE_USER_ID = 100;
constexpr int32_t TEST_TRACE_REASON = 1;

using namespace testing;
using namespace testing::ext;

void HiSysEventAdapterTest::SetUpTestCase()
{
}

void HiSysEventAdapterTest::TearDownTestCase()
{
}

void HiSysEventAdapterTest::SetUp()
{
}

void HiSysEventAdapterTest::TearDown()
{
}

HWTEST_F(HiSysEventAdapterTest, ReportRemoteExecuteProcTest001, TestSize.Level3)
{
    RemoteExecuteTrace trace = {};
    EXPECT_NO_THROW(ReportRemoteExecuteProc(trace));
}

HWTEST_F(HiSysEventAdapterTest, ReportSaLoadEngineFailureTest001, TestSize.Level3)
{
    SaLoadEngineFailureTrace trace = {};
    EXPECT_NO_THROW(ReportSaLoadEngineFailure(trace));
}

HWTEST_F(HiSysEventAdapterTest, ReportIsCredentialEnrolledMismatchTest001, TestSize.Level3)
{
    IsCredentialEnrolledMismatchTrace trace = {};
    EXPECT_NO_THROW(ReportIsCredentialEnrolledMismatch(trace));
}

HWTEST_F(HiSysEventAdapterTest, ReportUserRecognitionStateChangeTest001, TestSize.Level3)
{
    UserRecognitionStateChangeTrace trace = {};
    trace.extraInfo = "recentTransitions:0,1,0";
    EXPECT_NO_THROW(ReportUserRecognitionStateChange(trace));
}

HWTEST_F(HiSysEventAdapterTest, ReportSecurityTemplateChangeWritesEvent, TestSize.Level0)
{
    TemplateChangeTrace trace = {};
    trace.scheduleId = TEST_TRACE_SCHEDULE_ID;
    trace.executorType = TEST_TRACE_EXECUTOR_TYPE;
    trace.changeType = TEST_TRACE_CHANGE_TYPE;
    trace.reason = "unit_test";
    EXPECT_NO_THROW(ReportSecurityTemplateChange(trace));
}

HWTEST_F(HiSysEventAdapterTest, ReportScreenLockStrongAuthWritesEvent, TestSize.Level0)
{
    ScreenLockStrongAuthTrace trace = {};
    trace.userId = TEST_TRACE_USER_ID;
    trace.strongAuthReason = TEST_TRACE_REASON;
    EXPECT_NO_THROW(ReportScreenLockStrongAuth(trace));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
