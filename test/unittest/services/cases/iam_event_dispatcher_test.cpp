/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "iam_event_dispatcher_test.h"

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <thread>
#include <vector>

#include "attributes.h"
#include "fake_thread_handler.h"
#include "iam_event_dispatcher.h"
#include <cstdint>
#include <gtest/gtest.h>
#include "iam_ptr.h"
#include "thread_handler.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

namespace {
constexpr EventId EVT_A = EVENT_AUTH_INITIATED;
constexpr EventId EVT_B = EVENT_AUTH_RESULT;

IamEventData MakeData(int32_t value)
{
    auto data = std::make_shared<Attributes>();
    (void)data->SetInt32Value(Attributes::ATTR_RESULT_CODE, value);
    return data;
}
} // namespace

void IamEventDispatcherTest::SetUpTestCase()
{
}

void IamEventDispatcherTest::TearDownTestCase()
{
}

void IamEventDispatcherTest::SetUp()
{
    SetIamEventDispatcher(CreateIamEventDispatcher());
}

void IamEventDispatcherTest::TearDown()
{
    ClearPendingTasks();
    SetIamEventDispatcher(nullptr);
}

// Post routes by event id; the same Attributes instance is shared with the handler.
HWTEST_F(IamEventDispatcherTest, PostRoutesByEventId, TestSize.Level3)
{
    auto &dispatcher = GetIamEventDispatcher();
    std::promise<void> done;
    auto future = done.get_future();
    auto data = MakeData(7);
    auto sub = dispatcher.Subscribe(EVT_A, [&done, &data](const IamEventData &event) {
        EXPECT_EQ(event.get(), data.get()); // shared, not copied
        done.set_value();
    });
    ASSERT_NE(sub, nullptr);
    dispatcher.Post(EVT_A, data);
    DrainPendingTasks();
    EXPECT_EQ(future.wait_for(std::chrono::seconds(0)), std::future_status::ready);
}

// An event id nobody subscribed to is not delivered.
HWTEST_F(IamEventDispatcherTest, UnsubscribedEventIdNotDelivered, TestSize.Level3)
{
    auto &dispatcher = GetIamEventDispatcher();
    std::atomic<int> hits(0);
    auto sub = dispatcher.Subscribe(EVT_A, [&hits](const IamEventData &) { hits++; });
    ASSERT_NE(sub, nullptr);
    dispatcher.Post(EVT_B, MakeData(1)); // different id
    DrainPendingTasks();
    EXPECT_EQ(hits.load(), 0);
}

// Dropping the last reference to the handle unregisters the handler.
HWTEST_F(IamEventDispatcherTest, DropHandleUnsubscribes, TestSize.Level3)
{
    auto &dispatcher = GetIamEventDispatcher();
    std::atomic<int> hits(0);
    {
        auto sub = dispatcher.Subscribe(EVT_A, [&hits](const IamEventData &) { hits++; });
        ASSERT_NE(sub, nullptr);
    } // handle dropped -> unsubscribed
    dispatcher.Post(EVT_A, MakeData(1));
    DrainPendingTasks();
    EXPECT_EQ(hits.load(), 0);
}

// Explicit Unsubscribe is idempotent and stops further delivery.
HWTEST_F(IamEventDispatcherTest, UnsubscribeIsIdempotent, TestSize.Level3)
{
    auto &dispatcher = GetIamEventDispatcher();
    std::atomic<int> hits(0);
    auto sub = dispatcher.Subscribe(EVT_A, [&hits](const IamEventData &) { hits++; });
    ASSERT_NE(sub, nullptr);
    sub->Unsubscribe();
    sub->Unsubscribe(); // idempotent
    dispatcher.Post(EVT_A, MakeData(1));
    DrainPendingTasks();
    EXPECT_EQ(hits.load(), 0);
}

// Multiple subscribers to the same id all receive the event.
HWTEST_F(IamEventDispatcherTest, MultipleSubscribersReceive, TestSize.Level3)
{
    auto &dispatcher = GetIamEventDispatcher();
    std::atomic<int> hits(0);
    auto sub1 = dispatcher.Subscribe(EVT_A, [&hits](const IamEventData &) { hits++; });
    auto sub2 = dispatcher.Subscribe(EVT_A, [&hits](const IamEventData &) { hits++; });
    ASSERT_NE(sub1, nullptr);
    ASSERT_NE(sub2, nullptr);
    dispatcher.Post(EVT_A, MakeData(1));
    DrainPendingTasks();
    EXPECT_EQ(hits.load(), 2);
}

// Mutating the live subscriber map from within a handler does not crash and does not drop the
// other handler that was captured in the Post-time snapshot.
HWTEST_F(IamEventDispatcherTest, MutateSubscribersDuringDispatch, TestSize.Level3)
{
    auto &dispatcher = GetIamEventDispatcher();
    std::atomic<int> hits(0);
    auto sub2 = dispatcher.Subscribe(EVT_A, [&hits](const IamEventData &) { hits++; });
    ASSERT_NE(sub2, nullptr);
    // sub2 outlives dispatch; capture a raw pointer so the unique_ptr keeps sole ownership.
    Subscription *raw2 = sub2.get();
    auto sub1 = dispatcher.Subscribe(EVT_A, [raw2, &hits](const IamEventData &) {
        raw2->Unsubscribe(); // mutate live map during dispatch
        hits++;
    });
    ASSERT_NE(sub1, nullptr);
    EXPECT_NO_THROW(dispatcher.Post(EVT_A, MakeData(1)));
    DrainPendingTasks(); // both handlers were in the snapshot
    EXPECT_EQ(hits.load(), 2);
}

// A null handler is rejected with a null handle.
HWTEST_F(IamEventDispatcherTest, NullHandlerRejected, TestSize.Level3)
{
    auto &dispatcher = GetIamEventDispatcher();
    auto sub = dispatcher.Subscribe(EVT_A, nullptr);
    EXPECT_EQ(sub, nullptr);
}

// Concurrent Post calls from many threads are safe and every event is delivered.
HWTEST_F(IamEventDispatcherTest, ConcurrentPostIsSafe, TestSize.Level3)
{
    auto &dispatcher = GetIamEventDispatcher();
    std::atomic<int> hits(0);
    auto sub = dispatcher.Subscribe(EVT_A, [&hits](const IamEventData &) { hits++; });
    ASSERT_NE(sub, nullptr);
    constexpr int N = 50;
    std::vector<std::thread> threads;
    threads.reserve(N);
    for (int i = 0; i < N; ++i) {
        threads.emplace_back([&dispatcher]() { dispatcher.Post(EVT_A, MakeData(1)); });
    }
    for (auto &t : threads) {
        t.join();
    }
    DrainPendingTasks();
    EXPECT_EQ(hits.load(), N);
}
namespace {
void DrainSerialThread()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    ASSERT_NE(handler, nullptr);
    handler->EnsureTask([]() {});
}
} // namespace

class IamEventDispatcherScenariosTest : public IamEventDispatcherTest {
public:
    void SetUp() override
    {
        IamEventDispatcherTest::SetUp();
        dispatcher_ = CreateIamEventDispatcher();
        ASSERT_NE(dispatcher_, nullptr);
    }

    void TearDown() override
    {
        DrainSerialThread();
        dispatcher_ = nullptr;
        IamEventDispatcherTest::TearDown();
    }

    std::shared_ptr<IamEventDispatcher> dispatcher_ = nullptr;
};

HWTEST_F(IamEventDispatcherScenariosTest, PostWithoutSubscriberIsDropped, TestSize.Level0)
{
    // no subscriber for this event: the post is a no-op and nothing throws
    auto data = Common::MakeShared<Attributes>();
    ASSERT_NE(data, nullptr);
    EXPECT_NO_THROW(dispatcher_->Post(EVENT_AUTH_INITIATED, data));
}

HWTEST_F(IamEventDispatcherScenariosTest, SubscribeAndPostDeliversCallbackOnce, TestSize.Level0)
{
    std::atomic<int32_t> fired(0);
    IamEventCallback callback = [&fired](const IamEventData &) { fired++; };
    auto subscription = dispatcher_->Subscribe(EVENT_AUTH_RESULT, callback);
    ASSERT_NE(subscription, nullptr);

    auto data = Common::MakeShared<Attributes>();
    ASSERT_NE(data, nullptr);
    dispatcher_->Post(EVENT_AUTH_RESULT, data);
    DrainSerialThread();
    EXPECT_EQ(fired.load(), 1);

    // unsubscribed: later posts are dropped
    subscription->Unsubscribe();
    dispatcher_->Post(EVENT_AUTH_RESULT, data);
    DrainSerialThread();
    EXPECT_EQ(fired.load(), 1);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
