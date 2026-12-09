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

#ifndef IAM_DUMMY_MESSAGE_CALLBACK_H
#define IAM_DUMMY_MESSAGE_CALLBACK_H

#include <cstdint>
#include <vector>

#include "user_auth_engine.h"

// Dummy IMessageCallback: records nothing and
// runs nothing. Its only job is to hand HdiMessageCallbackBridge a live delegate
// whose OnMessage return code the case picks, so both the SUCCESS and the
// failure branch of the bridge are reachable without a real executor.

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class DummyMessageCallback : public IMessageCallback {
public:
    // resultCode is what OnMessage hands back; scheduleId / destRole / msg are dropped.
    explicit DummyMessageCallback(int32_t resultCode) : resultCode_(resultCode)
    {
    }

    ~DummyMessageCallback() override = default;

    int32_t OnMessage(uint64_t scheduleId, int32_t destRole, const std::vector<uint8_t> &msg) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(destRole);
        static_cast<void>(msg);
        return resultCode_;
    }

private:
    int32_t resultCode_;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_DUMMY_MESSAGE_CALLBACK_H
