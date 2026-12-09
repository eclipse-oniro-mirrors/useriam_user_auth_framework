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

// Branch-driven cases for services/base/src/iam_event_dispatcher.cpp. A fresh
// dispatcher is created per case; subscribe / post / unsubscribe arms run in a
// fixed order on empty input, the parcel only flips which event id is used.

#define LOG_FILE_ID LOG_FILE_IAM_EVENT_DISPATCHER

#include "iam_event_dispatcher.h"

#include <cstdint>
#include <memory>

#include "attributes.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "parcel.h"
#include "subscription.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// Subscribe arms: null callback rejected, valid callbacks kept, and a dropped
// handle unsubscribes through the cleanup lambda.
void FuzzDispatcherSubscribe(Parcel &parcel)
{
    IAM_LOGI("start");
    auto dispatcher = CreateIamEventDispatcher();
    IF_FALSE_LOGE_AND_RETURN(dispatcher != nullptr);
    EventId eventId = parcel.ReadBool() ? EVENT_AUTH_INITIATED : EVENT_AUTH_RESULT;
    std::unique_ptr<Subscription> nullSub = dispatcher->Subscribe(eventId, nullptr);
    std::unique_ptr<Subscription> stable = dispatcher->Subscribe(eventId,
        [](const IamEventData &eventData) { static_cast<void>(eventData); });
    IF_FALSE_LOGE_AND_RETURN(stable != nullptr);
    IF_FALSE_LOGE_AND_RETURN(nullSub == nullptr);
    {
        std::unique_ptr<Subscription> dropped = dispatcher->Subscribe(eventId,
            [](const IamEventData &eventData) { static_cast<void>(eventData); });
        IF_FALSE_LOGE_AND_RETURN(dropped != nullptr);
    } // handle destroyed: cleanup lambda unsubscribes
    dispatcher->Subscribe(EVENT_AUTH_RESULT, [](const IamEventData &eventData) { static_cast<void>(eventData); });
    DrainPendingTasks();
    stable.reset(); // second unsubscribe path through the same cleanup lambda
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Post arms: no subscriber, one subscriber, several subscribers, null payload,
// then subscriber gone again.
void FuzzDispatcherPost(Parcel &parcel)
{
    IAM_LOGI("start");
    auto dispatcher = CreateIamEventDispatcher();
    IF_FALSE_LOGE_AND_RETURN(dispatcher != nullptr);
    EventId eventId = parcel.ReadBool() ? EVENT_AUTH_INITIATED : EVENT_AUTH_RESULT;
    IamEventData nullData;
    dispatcher->Post(eventId, nullData); // null payload, no subscriber
    std::shared_ptr<Attributes> data = std::make_shared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN(data != nullptr);
    dispatcher->Post(eventId, data); // payload, still no subscriber
    std::unique_ptr<Subscription> sub = dispatcher->Subscribe(eventId,
        [](const IamEventData &eventData) { static_cast<void>(eventData); });
    IF_FALSE_LOGE_AND_RETURN(sub != nullptr);
    std::unique_ptr<Subscription> other = dispatcher->Subscribe(EVENT_AUTH_INITIATED,
        [](const IamEventData &eventData) { static_cast<void>(eventData); });
    IF_FALSE_LOGE_AND_RETURN(other != nullptr);
    dispatcher->Post(eventId, data); // delivered to one subscriber
    dispatcher->Post(EVENT_AUTH_INITIATED, data); // delivered to the other
    DrainPendingTasks();
    sub.reset();
    other.reset();
    dispatcher->Post(eventId, data); // subscriber gone again
    DrainPendingTasks();
    IAM_LOGI("end");
}
// Singleton creation arm plus the stale-subscription arm: a subscription
// whose dispatcher dies first observes the expired weak self in its cleanup.
void FuzzDispatcherSingleton(Parcel &parcel)
{
    IAM_LOGI("start");
    SetIamEventDispatcher(nullptr);
    (void)GetIamEventDispatcher(); // lazy creation arm on the process singleton
    std::unique_ptr<Subscription> stale;
    {
        auto temp = CreateIamEventDispatcher();
        IF_FALSE_LOGE_AND_RETURN(temp != nullptr);
        stale = temp->Subscribe(EVENT_AUTH_RESULT,
            [](const IamEventData &eventData) { static_cast<void>(eventData); });
        IF_FALSE_LOGE_AND_RETURN(stale != nullptr);
    } // dispatcher destroyed while the subscription handle is still held
    stale.reset(); // cleanup lambda: weak self expired arm
    DrainPendingTasks();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzDispatcherSubscribe);
IAM_FUZZ_REGISTER(FuzzDispatcherPost);
IAM_FUZZ_REGISTER(FuzzDispatcherSingleton);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
