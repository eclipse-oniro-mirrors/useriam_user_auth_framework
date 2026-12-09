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

#include "mock_common_event_manager.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "common_event_manager.h"
#include "common_event_subscriber.h"

#include "fuzz_env.h"
#include "immortal_storage.h"
#include "iam_logger.h"
#include "want.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_SCREENLOCK_STATUS_LISTENER

namespace OHOS {
namespace EventFwk {
namespace {
using UserIam::Common::FuzzEnv;

constexpr size_t MAX_STORED_SUBSCRIBERS = 32;

std::mutex &GetSubscribersMutex()
{
    return OHOS::UserIam::UserAuth::Immortal<std::mutex>();
}

std::vector<std::shared_ptr<CommonEventSubscriber>> &GetSubscribers()
{
    return OHOS::UserIam::UserAuth::Immortal<std::vector<std::shared_ptr<CommonEventSubscriber>>>();
}

// ~15% failure when the input has env bytes; success when disarmed so a short
// seed keeps the plain dummy behavior.
bool MaybeSubscribeFail()
{
    constexpr auto subscribeFailChanceDen = 20;
    constexpr auto subscribeFailChanceNum = 3;
    FuzzEnv &env = FuzzEnv::Current();
    return env.HasBytes() && env.ConsumeChance(subscribeFailChanceNum, subscribeFailChanceDen);
}

void StoreSubscriber(const std::shared_ptr<CommonEventSubscriber> &subscriber)
{
    if (subscriber == nullptr) {
        return;
    }
    std::lock_guard<std::mutex> lock(GetSubscribersMutex());
    auto &subscribers = GetSubscribers();
    if (subscribers.size() >= MAX_STORED_SUBSCRIBERS) {
        subscribers.erase(subscribers.begin());
    }
    subscribers.push_back(subscriber);
}

void RemoveSubscriber(const std::shared_ptr<CommonEventSubscriber> &subscriber)
{
    std::lock_guard<std::mutex> lock(GetSubscribersMutex());
    auto &subscribers = GetSubscribers();
    for (auto it = subscribers.begin(); it != subscribers.end(); ++it) {
        if (*it == subscriber) {
            subscribers.erase(it);
            break;
        }
    }
}
} // namespace

bool CommonEventManager::PublishCommonEvent(const CommonEventData &data)
{
    IAM_LOGI("start.");
    return !MaybeSubscribeFail();
}

bool CommonEventManager::SubscribeCommonEvent(const std::shared_ptr<CommonEventSubscriber> &subscriber)
{
    IAM_LOGI("start.");
    if (MaybeSubscribeFail()) {
        IAM_LOGE("subscribe fail by fuzz input");
        return false;
    }
    StoreSubscriber(subscriber);
    return true;
}

int32_t CommonEventManager::NewSubscribeCommonEvent(const std::shared_ptr<CommonEventSubscriber> &subscriber)
{
    IAM_LOGI("start.");
    if (MaybeSubscribeFail()) {
        IAM_LOGE("new subscribe fail by fuzz input");
        return -1;
    }
    StoreSubscriber(subscriber);
    return 0;
}

bool CommonEventManager::UnSubscribeCommonEvent(const std::shared_ptr<CommonEventSubscriber> &subscriber)
{
    IAM_LOGI("start.");
    RemoveSubscriber(subscriber);
    return !MaybeSubscribeFail();
}

int32_t CommonEventManager::NewUnSubscribeCommonEvent(const std::shared_ptr<CommonEventSubscriber> &subscriber)
{
    IAM_LOGI("start.");
    RemoveSubscriber(subscriber);
    return MaybeSubscribeFail() ? -1 : 0;
}
} // namespace EventFwk

namespace UserIam {
namespace UserAuth {
void FireCommonEvent(const std::string &action, int32_t code)
{
    AAFwk::Want want;
    want.SetAction(action);
    want.SetParam("userId", code);
    EventFwk::CommonEventData data(want);
    data.SetCode(code);
    std::vector<std::shared_ptr<EventFwk::CommonEventSubscriber>> subscribers;
    {
        std::lock_guard<std::mutex> lock(EventFwk::GetSubscribersMutex());
        subscribers = EventFwk::GetSubscribers();
    }
    for (const auto &subscriber : subscribers) {
        if (subscriber != nullptr) {
            subscriber->OnReceiveEvent(data);
        }
    }
}

void ClearMockCommonEvents()
{
    std::lock_guard<std::mutex> lock(EventFwk::GetSubscribersMutex());
    EventFwk::GetSubscribers().clear();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
