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


#ifndef OHOS_USERIAM_USERAUTH_FAKE_EVENT_LISTENER_CALLBACK_STUB_H
#define OHOS_USERIAM_USERAUTH_FAKE_EVENT_LISTENER_CALLBACK_STUB_H

#include <cstdint>

#include "event_listener_callback_stub.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {

// Fake implementation of the IEventListenerCallback interface chain: lets the fuzz
class FakeEventListenerCallbackStub : public EventListenerCallbackStub {
public:
    // Codes outside any interface enum, used only to steer the
    // CallbackEnter/CallbackExit failure sides.
    static constexpr uint32_t ENTER_FAIL_CODE = 0x1F000001U;
    static constexpr uint32_t EXIT_FAIL_CODE = 0x1F000002U;

    int32_t CallbackEnter(uint32_t code) override
    {
        return code == ENTER_FAIL_CODE ? -1 : ERR_NONE;
    }

    int32_t CallbackExit(uint32_t code, int32_t result) override
    {
        (void)result;
        return code == EXIT_FAIL_CODE ? -1 : ERR_NONE;
    }

    ErrCode OnNotifyAuthSuccessEvent(
        int32_t userId,
        int32_t authType,
        const IpcAuthSuccessEventInfo& eventType) override
    {
        (void)userId;
        (void)authType;
        (void)eventType;
        return NextErrCode();
    }

    ErrCode OnNotifyCredChangeEvent(
        int32_t userId,
        int32_t authType,
        int32_t eventType,
        const IpcCredChangeEventInfo& changeInfo) override
    {
        (void)userId;
        (void)authType;
        (void)eventType;
        (void)changeInfo;
        return NextErrCode();
    }

private:
    bool flip_ = true;

    ErrCode NextErrCode()
    {
        flip_ = !flip_;
        return flip_ ? 0 : -1;  // alternate SUCCEEDED / failed
    }
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // OHOS_USERIAM_USERAUTH_FAKE_EVENT_LISTENER_CALLBACK_STUB_H
