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

#ifndef IAM_FAKE_THREAD_HANDLER_H
#define IAM_FAKE_THREAD_HANDLER_H

// Deterministic ThreadHandler/ThreadHandlerManager replacement compiled into

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Run queued tasks one by one until the queue is empty (capped, see the .cpp).
void DrainPendingTasks();
// Drop every queued task without running it.
void ClearPendingTasks();
// True while at least one task is queued (executed or not).
bool HasPendingTasks();
// Destroy every named handler created during a case (including any temporary
void ResetFakeThreadHandlers();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_FAKE_THREAD_HANDLER_H
