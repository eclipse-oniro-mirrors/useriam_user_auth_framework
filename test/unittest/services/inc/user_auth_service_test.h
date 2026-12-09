/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#ifndef IAM_USER_AUTH_SERVICE_TEST_H
#define IAM_USER_AUTH_SERVICE_TEST_H

#include <condition_variable>
#include <mutex>

#include <gtest/gtest.h>

#include "iam_common_defines.h"
#include "fake_thread_handler.h"
#include "mock_ipc_common.h"
#include "mock_user_auth_callback.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {

// Counts down and wakes Wait() once every expected callback has arrived.
// Drains the fake serial task queue before waiting: under the fake handler
// the producer sits in the FIFO and the cv wait would otherwise deadlock.
class SimpleSync {
public:
    explicit SimpleSync(int32_t count = 1) : count_(count) {}

    void Wait()
    {
        DrainPendingTasks();
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [this] { return count_ <= 0; });
    }

    void Notify()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        count_--;
        if (count_ <= 0) {
            cv_.notify_one();
        }
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    int32_t count_;
};

// Adds one permission for the scope and wipes the whole table on exit.
class ScopedPermission {
public:
    explicit ScopedPermission(Permission perm)
    {
        IpcCommon::AddPermission(perm);
    }
    ~ScopedPermission()
    {
        IpcCommon::DeleteAllPermission();
    }
};
class UserAuthServiceTest : public testing::Test {
public:
    static void SetUpTestCase();

    static void TearDownTestCase();

    void SetUp() override;

    void TearDown() override;
};

// Arms a two-callback expectation that notifies `sync` on each result.
inline void SetupPropertyCallbackWithTwoSyncs(sptr<MockGetExecutorPropertyCallback> &testCallback, SimpleSync &sync)
{
    testCallback = sptr<MockGetExecutorPropertyCallback>(new (std::nothrow) MockGetExecutorPropertyCallback());
    EXPECT_NE(testCallback, nullptr);
    constexpr int32_t expectedSyncCount = 2;
    EXPECT_CALL(*testCallback, OnGetExecutorPropertyResult(testing::_, testing::_))
        .Times(expectedSyncCount)
        .WillRepeatedly([&sync](int32_t result, const std::vector<uint8_t> &extraInfo) {
            sync.Notify();
            return SUCCESS;
        });
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_USER_AUTH_SERVICE_TEST_H