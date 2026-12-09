/*
 * Copyright (C) 2022 Huawei Device Co., Ltd.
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

#include "relative_timer_test.h"

#include "fake_relative_timer.h"
#include "relative_timer.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
constexpr uint32_t TEST_LONG_DELAY_MS = 100000;
using namespace testing;
using namespace testing::ext;

void RelativeTimerTest::SetUpTestCase()
{
}

void RelativeTimerTest::TearDownTestCase()
{
}

void RelativeTimerTest::SetUp()
{
    ResetRelativeTimerForFuzz();
}

void RelativeTimerTest::TearDown()
{
    ResetRelativeTimerForFuzz();
}

HWTEST_F(RelativeTimerTest, RelativeTimerOneShotFiresOnceAtDeadline, TestSize.Level0)
{
    auto &timer = RelativeTimer::GetInstance();
    int fired = 0;
    (void)timer.Register([&fired]() { fired++; }, 10);
    DrainExpiredTimers();
    EXPECT_EQ(fired, 0);
    AdvanceFakeClockMs(10);
    DrainExpiredTimers();
    EXPECT_EQ(fired, 1);
    AdvanceFakeClockMs(100);
    DrainExpiredTimers();
    EXPECT_EQ(fired, 1);
}

HWTEST_F(RelativeTimerTest, RelativeTimerPeriodicRefiresPerInterval, TestSize.Level0)
{
    auto &timer = RelativeTimer::GetInstance();
    int fired = 0;
    (void)timer.Register([&fired]() { fired++; }, 10, false);
    AdvanceFakeClockMs(30);
    DrainExpiredTimers();
    EXPECT_EQ(fired, 3);
}

HWTEST_F(RelativeTimerTest, RelativeTimerUnregisterCancels, TestSize.Level0)
{
    auto &timer = RelativeTimer::GetInstance();
    int fired = 0;
    uint32_t timerId = timer.Register([&fired]() { fired++; }, 10);
    timer.Unregister(timerId);
    AdvanceFakeClockMs(100);
    DrainExpiredTimers();
    EXPECT_EQ(fired, 0);
}

HWTEST_F(RelativeTimerTest, RelativeTimerFireAllIgnoresDeadline, TestSize.Level0)
{
    auto &timer = RelativeTimer::GetInstance();
    int fired = 0;
    (void)timer.Register([&fired]() { fired++; }, TEST_LONG_DELAY_MS);
    FireAllTimers();
    EXPECT_EQ(fired, 1);
}

HWTEST_F(RelativeTimerTest, RelativeTimerFakeClockMoves, TestSize.Level0)
{
    EXPECT_EQ(GetFakeClockMs(), 0U);
    AdvanceFakeClockMs(5);
    AdvanceFakeClockMs(7);
    EXPECT_EQ(GetFakeClockMs(), 12U);
    SetFakeClockMs(100);
    EXPECT_EQ(GetFakeClockMs(), 100U);
}

HWTEST_F(RelativeTimerTest, RelativeTimerSiblingUnregisterDuringCallback, TestSize.Level0)
{
    auto &timer = RelativeTimer::GetInstance();
    int firedA = 0;
    int firedB = 0;
    uint32_t bId = 0;
    (void)timer.Register([&timer, &firedA, &bId]() {
        firedA++;
        timer.Unregister(bId);
    }, 10);
    bId = timer.Register([&firedB]() { firedB++; }, 10);
    AdvanceFakeClockMs(10);
    EXPECT_TRUE(DrainExpiredTimers());
    EXPECT_EQ(firedA, 1);
    EXPECT_EQ(firedB, 0);

    int firedA2 = 0;
    int firedC = 0;
    uint32_t cId = 0;
    (void)timer.Register([&timer, &firedA2, &cId]() {
        firedA2++;
        timer.Unregister(cId);
    }, 10);
    cId = timer.Register([&firedC]() { firedC++; }, 50);
    AdvanceFakeClockMs(10);
    EXPECT_TRUE(DrainExpiredTimers());
    EXPECT_EQ(firedA2, 1);
    EXPECT_EQ(firedC, 0);
    AdvanceFakeClockMs(100);
    EXPECT_FALSE(DrainExpiredTimers());
    EXPECT_EQ(firedC, 0);
}

HWTEST_F(RelativeTimerTest, RelativeTimerPeriodicSelfUnregisterDuringCallback, TestSize.Level0)
{
    auto &timer = RelativeTimer::GetInstance();
    int fired = 0;
    uint32_t selfId = 0;
    selfId = timer.Register([&timer, &fired, &selfId]() {
        fired++;
        timer.Unregister(selfId);
    }, 10, false);
    AdvanceFakeClockMs(10);
    EXPECT_TRUE(DrainExpiredTimers());
    EXPECT_EQ(fired, 1);
    EXPECT_FALSE(HasPendingTimers());
    AdvanceFakeClockMs(30);
    EXPECT_FALSE(DrainExpiredTimers());
    EXPECT_EQ(fired, 1);
}

HWTEST_F(RelativeTimerTest, RelativeTimerFireAllPeriodicFiresOnce, TestSize.Level0)
{
    auto &timer = RelativeTimer::GetInstance();
    int fired = 0;
    (void)timer.Register([&fired]() { fired++; }, 10, false);
    EXPECT_TRUE(FireAllTimers());
    EXPECT_EQ(fired, 1);
    EXPECT_TRUE(HasPendingTimers());
    AdvanceFakeClockMs(20);
    EXPECT_TRUE(DrainExpiredTimers());
    EXPECT_EQ(fired, 2);
}

HWTEST_F(RelativeTimerTest, RelativeTimerDrainReturnValueWithFutureTimer, TestSize.Level0)
{
    auto &timer = RelativeTimer::GetInstance();
    int firedA = 0;
    int firedB = 0;
    (void)timer.Register([&firedA]() { firedA++; }, 10);
    (void)timer.Register([&firedB]() { firedB++; }, 50);
    AdvanceFakeClockMs(10);
    EXPECT_TRUE(DrainExpiredTimers());
    EXPECT_EQ(firedA, 1);
    EXPECT_EQ(firedB, 0);
    EXPECT_TRUE(HasPendingTimers());
    EXPECT_FALSE(DrainExpiredTimers());
    EXPECT_EQ(firedA, 1);
    EXPECT_EQ(firedB, 0);
    EXPECT_TRUE(HasPendingTimers());
    AdvanceFakeClockMs(40);
    EXPECT_TRUE(DrainExpiredTimers());
    EXPECT_EQ(firedA, 1);
    EXPECT_EQ(firedB, 1);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
