/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the
 * "http://www.apache.org/licenses/LICENSE-2.0");
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef IAM_FAKE_RELATIVE_TIMER_H
#define IAM_FAKE_RELATIVE_TIMER_H

// Deterministic RelativeTimer implementation (see fake_relative_timer.cpp)

#include <cstdint>

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Drop every stored timer callback without running it.
void ClearAllTimers();
// Reset timers and the fake clock to zero, so one case cannot leak timer
// state into later cases.
void ResetRelativeTimerForFuzz();
// Set the fake clock to an absolute value (in ms). Stored deadlines stay as
// they are; stale entries can be dropped with ClearAllTimers().
void SetFakeClockMs(uint64_t nowMs);
// Move the fake clock forward (in ms) without firing anything.
void AdvanceFakeClockMs(uint64_t deltaMs);
// Current fake clock value (in ms).
uint64_t GetFakeClockMs();
// Fire every timer whose deadline the fake clock has passed. Periodic timers
bool DrainExpiredTimers();
// Fire every stored timer once, whether or not its deadline has passed.
// Periodic timers are rescheduled. Returns true when at least one fired.
// Capped, see the .cpp.
bool FireAllTimers();
// Alias of ResetRelativeTimerForFuzz() for non-fuzz (UT) call sites.
void ResetFakeRelativeTimer();
// True while at least one timer entry is stored (fired or not).
bool HasPendingTimers();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_FAKE_RELATIVE_TIMER_H
