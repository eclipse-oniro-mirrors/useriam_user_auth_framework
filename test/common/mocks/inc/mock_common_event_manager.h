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

#ifndef IAM_MOCK_COMMON_EVENT_MANAGER_H
#define IAM_MOCK_COMMON_EVENT_MANAGER_H

#include <cstdint>
#include <string>

// Link-time replacement for test/fuzztest/dummy/dummy_common_event_manager.cpp
namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Deliver one CommonEventData (Want action = action, Want "userId" param and
// event code = code) to every stored subscriber, driving e.g.
// ScreenlockStatusListener::OnReceiveEvent.
void FireCommonEvent(const std::string &action, int32_t code);
// Drop every stored subscriber (per-case teardown).
void ClearMockCommonEvents();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_MOCK_COMMON_EVENT_MANAGER_H
