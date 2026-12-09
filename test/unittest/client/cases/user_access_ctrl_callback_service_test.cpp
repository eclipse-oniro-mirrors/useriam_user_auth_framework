/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <vector>

#include "attributes.h"
#include "callback_manager.h"
#include "iam_common_defines.h"
#include "fake_verify_token_callback.h"
#include "iam_ptr.h"
#include "user_access_ctrl_callback_service.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;

namespace {
std::vector<uint8_t> SerializeUint8Value(uint8_t value)
{
    Attributes attributes;
    attributes.SetUint8Value(Attributes::ATTR_ROOT, value);
    return attributes.Serialize();
}
} // namespace

HWTEST(VerifyTokenCallbackServiceTest, OnVerifyTokenResultWithoutCallbackFails, TestSize.Level0)
{
    auto service = Common::MakeShared<VerifyTokenCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnVerifyTokenResult(SUCCESS, SerializeUint8Value(1)), GENERAL_ERROR);
}

HWTEST(VerifyTokenCallbackServiceTest, OnVerifyTokenResultIsForwardedWithExtraInfo, TestSize.Level0)
{
    auto callback = std::make_shared<FakeVerifyTokenCallback>();
    auto service = Common::MakeShared<VerifyTokenCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnVerifyTokenResult(SUCCESS, SerializeUint8Value(7)), SUCCESS);
    EXPECT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastResult, SUCCESS);
    uint8_t value = 0;
    EXPECT_TRUE(callback->lastExtraInfo.GetUint8Value(Attributes::ATTR_ROOT, value));
    EXPECT_EQ(value, 7);
}

HWTEST(VerifyTokenCallbackServiceTest, OnVerifyTokenResultAcceptsMalformedExtraInfo, TestSize.Level0)
{
    auto callback = std::make_shared<FakeVerifyTokenCallback>();
    auto service = Common::MakeShared<VerifyTokenCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->OnVerifyTokenResult(GENERAL_ERROR, {0x01, 0x02, 0x03}), SUCCESS);
    EXPECT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastResult, GENERAL_ERROR);
    uint8_t value = 0;
    EXPECT_FALSE(callback->lastExtraInfo.GetUint8Value(Attributes::ATTR_ROOT, value));
}

HWTEST(VerifyTokenCallbackServiceTest, CallbackEnterAndExitSucceed, TestSize.Level0)
{
    auto service = Common::MakeShared<VerifyTokenCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->CallbackEnter(1), SUCCESS);
    EXPECT_EQ(service->CallbackExit(1, SUCCESS), SUCCESS);
}

HWTEST(VerifyTokenCallbackServiceTest, ServiceDeathWithoutCallbackIsIgnored, TestSize.Level0)
{
    auto service = Common::MakeShared<VerifyTokenCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);

    // The death dispatch must still run and clear registered actions while a
    // null-callback service is among them.
    int32_t probeCount = 0;
    CallbackManager::CallbackAction probe = [&probeCount]() {
        ++probeCount;
    };
    CallbackManager::GetInstance().AddCallback(reinterpret_cast<uintptr_t>(&probeCount), probe);
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(probeCount, 1);
    EXPECT_EQ(service->OnVerifyTokenResult(SUCCESS, SerializeUint8Value(1)), GENERAL_ERROR);
}

HWTEST(VerifyTokenCallbackServiceTest, ServiceDeathReportsGeneralError, TestSize.Level0)
{
    auto callback = std::make_shared<FakeVerifyTokenCallback>();
    auto service = Common::MakeShared<VerifyTokenCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(callback->callCount, 1);
    EXPECT_EQ(callback->lastResult, GENERAL_ERROR);
    EXPECT_TRUE(callback->lastExtraInfo.GetKeys().empty());
}

HWTEST(VerifyTokenCallbackServiceTest, DestructorRemovesDeathCallback, TestSize.Level0)
{
    auto callback = std::make_shared<FakeVerifyTokenCallback>();
    {
        auto service = Common::MakeShared<VerifyTokenCallbackService>(callback);
        ASSERT_NE(service, nullptr);
    }
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(callback->callCount, 0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
