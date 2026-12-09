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

#include "context_death_recipient.h"

#include <cstdint>
#include <memory>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include "iam_ptr.h"
#include "mock_context.h"

using namespace testing;
using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {
class ContextDeathRecipientTest : public testing::Test {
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

// Concrete holder: ContextDeathRecipientManager is meant to be a base member
// (BaseContext derives from it); a tiny subclass lets it be driven on its own.
class DeathRecipientManagerHolder : public ContextDeathRecipientManager {
public:
    void Add(std::shared_ptr<ContextCallback> &callback, uint64_t contextId)
    {
        AddDeathRecipient(callback, contextId);
    }

    void Remove(std::shared_ptr<ContextCallback> &callback)
    {
        RemoveDeathRecipient(callback);
    }

    bool HasRecipient() const
    {
        return deathRecipient_ != nullptr;
    }
};

HWTEST_F(ContextDeathRecipientTest, ContextDeathRecipientAddAndRemoveWithNullCallback, TestSize.Level0)
{
    DeathRecipientManagerHolder holder;
    std::shared_ptr<ContextCallback> callback = nullptr;
    // null callback: both guards return before touching any remote object
    EXPECT_NO_THROW(holder.Add(callback, 1));
    EXPECT_FALSE(holder.HasRecipient());
    EXPECT_NO_THROW(holder.Remove(callback));
    EXPECT_FALSE(holder.HasRecipient());
}

HWTEST_F(ContextDeathRecipientTest, ContextDeathRecipientAddWithNullIamCallback, TestSize.Level0)
{
    DeathRecipientManagerHolder holder;
    constexpr uint64_t testContextId = 2;
    auto mockCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(mockCallback, nullptr);
    // default GetIamCallback() returns nullptr -> "callback_ is nullptr" branch
    std::shared_ptr<ContextCallback> callback = mockCallback;
    EXPECT_NO_THROW(holder.Add(callback, testContextId));
    EXPECT_FALSE(holder.HasRecipient());
}

HWTEST_F(ContextDeathRecipientTest, ContextDeathRecipientRemoveWithoutRecipient, TestSize.Level0)
{
    DeathRecipientManagerHolder holder;
    auto mockCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(mockCallback, nullptr);
    // deathRecipient_ is null: Remove returns at its first guard
    std::shared_ptr<ContextCallback> callback = mockCallback;
    EXPECT_NO_THROW(holder.Remove(callback));
    EXPECT_FALSE(holder.HasRecipient());
}

HWTEST_F(ContextDeathRecipientTest, ContextDeathRecipientRemoveWithNullIamCallback, TestSize.Level0)
{
    DeathRecipientManagerHolder holder;
    constexpr uint64_t recipientContextId = 2;
    // install the recipient slot directly so Remove reaches the
    // GetIamCallback() == nullptr guard instead of the empty-slot guard
    holder.deathRecipient_ = new (std::nothrow) ContextDeathRecipient(recipientContextId);
    ASSERT_TRUE(holder.HasRecipient());
    auto mockCallback = Common::MakeShared<MockContextCallback>();
    ASSERT_NE(mockCallback, nullptr);
    // default GetIamCallback() returns nullptr
    std::shared_ptr<ContextCallback> callback = mockCallback;
    EXPECT_NO_THROW(holder.Remove(callback));
    // the early return leaves the recipient installed and unremoved
    EXPECT_TRUE(holder.HasRecipient());
}

HWTEST_F(ContextDeathRecipientTest, ContextDeathRecipientOnRemoteDiedWithNullRemote, TestSize.Level0)
{
    const uint64_t contextId = 7;
    ContextDeathRecipient recipient(contextId);
    // null remote: returns before reaching ContextPool, nothing is cancelled
    wptr<IRemoteObject> remote = nullptr;
    EXPECT_NO_THROW(recipient.OnRemoteDied(remote));
}
// The non-null branch of OnRemoteDied calls ContextPool::Cancel, which records the id in
// the singleton's cancelRequestedIds_ and posts to the thread handler; it is not driven
// here because that would leak state into later tests (ContextPool has no reset API).
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
