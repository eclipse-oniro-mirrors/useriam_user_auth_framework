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

// Link-time stand-in for the samgr status-change stub base: no test drives the
// samgr IPC dispatch, so the stub only needs local definitions to stop the
// test binaries from referencing libsamgr_proxy.

#include "system_ability_status_change_stub.h"

namespace OHOS {
constexpr int32_t SAMGR_STUB_UNHANDLED_CODE = -1;

SystemAbilityStatusChangeStub::SystemAbilityStatusChangeStub() {}

int32_t SystemAbilityStatusChangeStub::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    (void)code;
    (void)data;
    (void)reply;
    (void)option;
    return SAMGR_STUB_UNHANDLED_CODE;
}
} // namespace OHOS
