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

#include "callback_death_recipient.h"

#include <atomic>
#include <cstdint>
#include <memory>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "thread_handler.h"

#include "mock_remote_object.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class CallbackDeathRecipientTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
    }

    void TearDown() override
    {
    }
};

HWTEST_F(CallbackDeathRecipientTest, RegisterRefusesNullRemoteObject, TestSize.Level0)
{
    sptr<IRemoteObject> nullRemote = nullptr;
    auto recipient = CallbackDeathRecipient::Register(nullRemote, []() {});
    EXPECT_EQ(recipient, nullptr);
}

HWTEST_F(CallbackDeathRecipientTest, RegisterRefusesNullCallback, TestSize.Level0)
{
    sptr<IRemoteObject> remote = new (std::nothrow) MockRemoteObject();
    ASSERT_NE(remote, nullptr);
    CallbackDeathRecipient::DeathCallback nullCallback = nullptr;
    auto recipient = CallbackDeathRecipient::Register(remote, std::move(nullCallback));
    EXPECT_EQ(recipient, nullptr);
}

HWTEST_F(CallbackDeathRecipientTest, RegisterFailsWhenAddDeathRecipientFails, TestSize.Level0)
{
    auto remote = sptr<MockRemoteObject>(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(remote, nullptr);
    EXPECT_CALL(*remote, AddDeathRecipient(_)).Times(Exactly(1)).WillOnce(Return(false));
    auto recipient = CallbackDeathRecipient::Register(remote, []() {});
    EXPECT_EQ(recipient, nullptr);
}

HWTEST_F(CallbackDeathRecipientTest, OnRemoteDiedRunsCallbackOnResidentThread, TestSize.Level0)
{
    auto remote = sptr<MockRemoteObject>(new (std::nothrow) MockRemoteObject());
    ASSERT_NE(remote, nullptr);
    EXPECT_CALL(*remote, AddDeathRecipient(_)).Times(Exactly(1)).WillOnce(Return(true));
    std::atomic<int32_t> fired(0);
    auto recipient = CallbackDeathRecipient::Register(remote, [&fired]() { fired++; });
    ASSERT_NE(recipient, nullptr);

    wptr<IRemoteObject> diedRemote = remote;
    recipient->OnRemoteDied(diedRemote);
    // the cleanup is posted to the resident thread: synchronize on it instead of waiting
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    handler->EnsureTask([]() {});
    EXPECT_EQ(fired.load(), 1);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
