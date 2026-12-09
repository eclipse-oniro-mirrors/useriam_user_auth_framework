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

#include "socket_factory.h"

#include <cstdint>
#include <memory>
#include <string>

#include <gtest/gtest.h>

#include "soft_bus_client_socket.h"
#include "soft_bus_server_socket.h"

using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {
constexpr int32_t TEST_SOCKET_ID_A = 7;
constexpr int32_t TEST_SOCKET_ID_B = 9;
constexpr int32_t TEST_SOCKET_ID_C = 10;
constexpr int32_t TEST_SOCKET_ID_D = 12;
class SocketFactoryTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }

    static void TearDownTestCase()
    {
    }

    void SetUp() override
    {
    }

    void TearDown() override
    {
    }
};

HWTEST_F(SocketFactoryTest, CreateClientSocketCarriesSocketIdNameAndNetworkId, TestSize.Level0)
{
    const int32_t socketId = TEST_SOCKET_ID_A;
    const std::string connectionName = "conn-a";
    const std::string networkId = "net-a";

    std::shared_ptr<BaseSocket> socket;
    EXPECT_NO_THROW(socket = SocketFactory::CreateClientSocket(socketId, connectionName, networkId));
    ASSERT_NE(socket, nullptr);
    EXPECT_EQ(socket->GetSocketId(), socketId);
    EXPECT_EQ(socket->GetConnectionName(), connectionName);
    EXPECT_EQ(socket->GetNetworkId(), networkId);
}

HWTEST_F(SocketFactoryTest, CreateClientSocketWithEmptyStringsKeepsThemEmpty, TestSize.Level0)
{
    std::shared_ptr<BaseSocket> socket;
    EXPECT_NO_THROW(socket = SocketFactory::CreateClientSocket(0, "", ""));
    ASSERT_NE(socket, nullptr);
    EXPECT_EQ(socket->GetSocketId(), 0);
    EXPECT_TRUE(socket->GetConnectionName().empty());
    EXPECT_TRUE(socket->GetNetworkId().empty());
}

HWTEST_F(SocketFactoryTest, CreateServerSocketCarriesSocketId, TestSize.Level0)
{
    const int32_t socketId = TEST_SOCKET_ID_B;

    std::shared_ptr<BaseSocket> socket;
    EXPECT_NO_THROW(socket = SocketFactory::CreateServerSocket(socketId));
    ASSERT_NE(socket, nullptr);
    EXPECT_EQ(socket->GetSocketId(), socketId);
}

HWTEST_F(SocketFactoryTest, CreateServerSocketHasNoConnectionNameOrNetworkId, TestSize.Level0)
{
    const int32_t socketId = TEST_SOCKET_ID_C;

    auto socket = SocketFactory::CreateServerSocket(socketId);
    ASSERT_NE(socket, nullptr);
    // ServerSocket has nothing bound yet, so both identifiers are empty
    EXPECT_TRUE(socket->GetConnectionName().empty());
    EXPECT_TRUE(socket->GetNetworkId().empty());
}

HWTEST_F(SocketFactoryTest, ClientAndServerSocketDifferInWhatTheyEchoBack, TestSize.Level0)
{
    // Same socket id through both factories: the client echoes the identifiers it was
    // given, the server reports none. Subtyping is told apart by behaviour, because
    // this target is built with -fno-rtti and dynamic_pointer_cast is unavailable.
    const int32_t socketId = TEST_SOCKET_ID_D;
    const std::string name = "name-a";
    const std::string network = "net-b";
    auto client = SocketFactory::CreateClientSocket(socketId, name, network);
    auto server = SocketFactory::CreateServerSocket(socketId);
    ASSERT_NE(client, nullptr);
    ASSERT_NE(server, nullptr);

    EXPECT_EQ(client->GetSocketId(), server->GetSocketId());
    EXPECT_EQ(client->GetConnectionName(), name);
    EXPECT_NE(server->GetConnectionName(), name);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
