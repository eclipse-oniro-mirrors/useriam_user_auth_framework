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
#include <string>

#include "callback_manager.h"
#include "iam_common_defines.h"
#include "fake_user_auth_modal_callback.h"
#include "iam_ptr.h"
#include "modal_callback_service.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;

HWTEST(ModalCallbackServiceTest, SendCommandWithoutCallbackFails, TestSize.Level0)
{
    auto service = Common::MakeShared<ModalCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->SendCommand(100, "cmd"), GENERAL_ERROR);
}

HWTEST(ModalCallbackServiceTest, SendCommandIsForwardedToCallback, TestSize.Level0)
{
    auto callback = std::make_shared<FakeUserAuthModalCallback>();
    auto service = Common::MakeShared<ModalCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->SendCommand(100, "cmd"), SUCCESS);
    EXPECT_EQ(callback->sendCommandCount, 1);
    EXPECT_EQ(callback->lastContextId, 100u);
    EXPECT_EQ(callback->lastCmdData, std::string("cmd"));
}

HWTEST(ModalCallbackServiceTest, CallbackEnterAndExitSucceed, TestSize.Level0)
{
    auto service = Common::MakeShared<ModalCallbackService>(nullptr);
    ASSERT_NE(service, nullptr);
    EXPECT_EQ(service->CallbackEnter(1), SUCCESS);
    EXPECT_EQ(service->CallbackExit(1, SUCCESS), SUCCESS);
}

HWTEST(ModalCallbackServiceTest, ServiceDeathWithoutCallbackIsIgnored, TestSize.Level0)
{
    auto service = Common::MakeShared<ModalCallbackService>(nullptr);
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
    EXPECT_EQ(service->SendCommand(1, "cmd"), GENERAL_ERROR);
}

HWTEST(ModalCallbackServiceTest, ServiceDeathSendsDefaultCommand, TestSize.Level0)
{
    auto callback = std::make_shared<FakeUserAuthModalCallback>();
    auto service = Common::MakeShared<ModalCallbackService>(callback);
    ASSERT_NE(service, nullptr);
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(callback->sendCommandCount, 1);
    EXPECT_EQ(callback->lastContextId, 0u);
    EXPECT_TRUE(callback->lastCmdData.empty());
}

HWTEST(ModalCallbackServiceTest, DestructorRemovesDeathCallback, TestSize.Level0)
{
    auto callback = std::make_shared<FakeUserAuthModalCallback>();
    {
        auto service = Common::MakeShared<ModalCallbackService>(callback);
        ASSERT_NE(service, nullptr);
    }
    CallbackManager::GetInstance().OnServiceDeath();
    EXPECT_EQ(callback->sendCommandCount, 0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
