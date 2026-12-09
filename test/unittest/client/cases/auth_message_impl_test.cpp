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

#include "auth_message_impl.h"
#include "co_auth_client_defines.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;

HWTEST(AuthMessageImplTest, AsKeepsMessageBytes, TestSize.Level0)
{
    const std::vector<uint8_t> msgData = {0x01, 0x02, 0x03, 0x00, 0xFF};
    std::shared_ptr<AuthMessage> msg = AuthMessage::As(msgData);
    ASSERT_NE(msg, nullptr);
    EXPECT_EQ(AuthMessageImpl::GetMsgBuffer(msg), msgData);
}

HWTEST(AuthMessageImplTest, GetMsgBufferOfNullMessageIsEmpty, TestSize.Level0)
{
    std::shared_ptr<AuthMessage> nullMsg = nullptr;
    EXPECT_TRUE(AuthMessageImpl::GetMsgBuffer(nullMsg).empty());
}

HWTEST(AuthMessageImplTest, AsKeepsEmptyMessage, TestSize.Level0)
{
    std::shared_ptr<AuthMessage> msg = AuthMessage::As(std::vector<uint8_t>());
    ASSERT_NE(msg, nullptr);
    EXPECT_TRUE(AuthMessageImpl::GetMsgBuffer(msg).empty());
}

HWTEST(AuthMessageImplTest, TwoMessagesDoNotShareBuffer, TestSize.Level0)
{
    std::shared_ptr<AuthMessage> first = AuthMessage::As(std::vector<uint8_t>({0x0A}));
    std::shared_ptr<AuthMessage> second = AuthMessage::As(std::vector<uint8_t>({0x0B}));
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    EXPECT_EQ(AuthMessageImpl::GetMsgBuffer(first), std::vector<uint8_t>({0x0A}));
    EXPECT_EQ(AuthMessageImpl::GetMsgBuffer(second), std::vector<uint8_t>({0x0B}));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
