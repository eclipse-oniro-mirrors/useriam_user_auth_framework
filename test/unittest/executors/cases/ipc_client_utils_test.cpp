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

// The real ipc_client_utils.cpp is compiled into this binary as part of the
// shared client source list. The access_token token symbols it uses are
// replaced by mock_token_setproc.cpp here, so that the first caller token
// declaration made before the ipc call can be observed.

#include "gtest/gtest.h"

#include <chrono>
#include <functional>
#include <future>
#include <thread>

#include "iam_common_defines.h"
#include "ipc_client_utils.h"
#include "mock_token_setproc.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

namespace {
constexpr uint64_t FIRST_CALLER_TOKEN_ID = 0x12345678;
} // namespace

class IpcClientUtilsTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
        MockTokenSetProc::Reset();
    }

    void TearDown() override
    {
        MockTokenSetProc::Reset();
    }
};

// 没有首个调用方 token 时不声明进程级 token，调用切换到独立线程执行
HWTEST_F(IpcClientUtilsTest, RunOnResidentSyncWithoutFirstCallerToken, TestSize.Level0)
{
    std::thread::id runThreadId;
    std::thread::id callerThreadId = std::this_thread::get_id();
    int32_t ret = IpcClientUtils::RunOnResidentSync(
        [&runThreadId]() {
            runThreadId = std::this_thread::get_id();
            return SUCCESS;
        },
        1);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_NE(runThreadId, callerThreadId);
    // 没有首个调用方 token，不会声明进程级 token
    EXPECT_EQ(MockTokenSetProc::GetSetCount(), 0U);
    EXPECT_EQ(MockTokenSetProc::GetValue(), 0U);
    EXPECT_EQ(MockTokenSetProc::GetLastWrittenValue(), 0U);
}

// 有首个调用方 token 时，发起 IPC 前声明进程级 token，调用结束后不再回写
HWTEST_F(IpcClientUtilsTest, RunOnResidentSyncWithFirstCallerToken, TestSize.Level0)
{
    MockTokenSetProc::SetValue(FIRST_CALLER_TOKEN_ID);

    uint64_t lastWrittenInCall = 0;
    uint32_t setCountInCall = 0;
    int32_t ret = IpcClientUtils::RunOnResidentSync(
        [&lastWrittenInCall, &setCountInCall]() {
            lastWrittenInCall = MockTokenSetProc::GetLastWrittenValue();
            setCountInCall = MockTokenSetProc::GetSetCount();
            return SUCCESS;
        },
        1);
    EXPECT_EQ(ret, SUCCESS);
    // 发起 IPC 前已经声明了首个调用方 token，且只声明一次
    EXPECT_EQ(setCountInCall, 1U);
    EXPECT_EQ(lastWrittenInCall, FIRST_CALLER_TOKEN_ID);
    // 调用结束后没有再次回写进程级 token
    EXPECT_EQ(MockTokenSetProc::GetSetCount(), 1U);
}

// 声明首个调用方 token 失败时，调用依旧执行，且不写入任何值
HWTEST_F(IpcClientUtilsTest, RunOnResidentSyncWithFirstCallerTokenSetFailed, TestSize.Level0)
{
    MockTokenSetProc::SetValue(FIRST_CALLER_TOKEN_ID);
    MockTokenSetProc::SetFailFlag(true);

    uint32_t setCountInCall = 0;
    int32_t ret = IpcClientUtils::RunOnResidentSync(
        [&setCountInCall]() {
            setCountInCall = MockTokenSetProc::GetSetCount();
            return SUCCESS;
        },
        1);
    EXPECT_EQ(ret, SUCCESS);
    // 只尝试声明一次，且声明失败时没有写入任何值
    EXPECT_EQ(setCountInCall, 1U);
    EXPECT_EQ(MockTokenSetProc::GetSetCount(), 1U);
    EXPECT_EQ(MockTokenSetProc::GetLastWrittenValue(), 0U);
}

// 同步等待超时时返回 TIMEOUT，工作线程仍声明了首个调用方 token
HWTEST_F(IpcClientUtilsTest, RunOnResidentSyncTimeout, TestSize.Level0)
{
    MockTokenSetProc::SetValue(FIRST_CALLER_TOKEN_ID);

    std::promise<void> workerDone;
    auto workerDoneFuture = workerDone.get_future();
    int32_t ret = IpcClientUtils::RunOnResidentSync(
        [&workerDone]() {
            std::this_thread::sleep_for(std::chrono::seconds(2));
            workerDone.set_value();
            return SUCCESS;
        },
        1);
    EXPECT_EQ(ret, TIMEOUT);
    // 等待工作线程结束，避免与用例收尾的复位竞争
    workerDoneFuture.wait();
    EXPECT_EQ(MockTokenSetProc::GetSetCount(), 1U);
    EXPECT_EQ(MockTokenSetProc::GetLastWrittenValue(), FIRST_CALLER_TOKEN_ID);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
