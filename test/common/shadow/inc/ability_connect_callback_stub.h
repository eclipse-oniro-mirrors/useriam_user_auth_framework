/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agree to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Shadow of ability_runtime's ability_connect_callback_stub.h: the stub base
// is header-only so test binaries stop referencing
// libability_connect_callback_stub. The IAbilityConnection interface keeps
// coming from the real SDK header.

#ifndef TEST_COMMON_SHADOW_ABILITY_CONNECT_CALLBACK_STUB_H
#define TEST_COMMON_SHADOW_ABILITY_CONNECT_CALLBACK_STUB_H

#include <iremote_stub.h>

#include "ability_connect_callback_interface.h"

namespace OHOS {
namespace AAFwk {
class AbilityConnectionStub : public IRemoteStub<IAbilityConnection> {
public:
    AbilityConnectionStub() = default;
    ~AbilityConnectionStub() override = default;

    // No test drives this stub over real IPC; report an unknown-trans error
    // like the real dispatcher does for an unhandled code.
    int OnRemoteRequest(uint32_t code, OHOS::MessageParcel &data, OHOS::MessageParcel &reply,
        OHOS::MessageOption &option) override
    {
        (void)code;
        (void)data;
        (void)reply;
        (void)option;
        return -1;
    }
};
} // namespace AAFwk
} // namespace OHOS

#endif // TEST_COMMON_SHADOW_ABILITY_CONNECT_CALLBACK_STUB_H
