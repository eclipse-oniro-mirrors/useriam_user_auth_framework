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

#include "soft_bus_message.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "attributes.h"
#include "iam_check.h"
#include "iam_ptr.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_SOFT_BUS_MESSAGE

using namespace testing::ext;
namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t TEST_MESSAGE_SEQ = 5;
constexpr uint32_t WIRE_MESSAGE_SEQ = 77;
constexpr uint32_t WIRE_MESSAGE_VERSION = 3;

std::shared_ptr<SoftBusMessage> MakeMessage(const std::shared_ptr<Attributes> &attributes = nullptr)
{
    return Common::MakeShared<SoftBusMessage>(TEST_MESSAGE_SEQ, "test-connection", "test-src", "test-dest",
        attributes);
}

// A complete wire message: every key ParseMessage reads is present.
std::shared_ptr<Attributes> MakeCompleteAttributes()
{
    auto attributes = Common::MakeShared<Attributes>();
    IF_FALSE_LOGE_AND_RETURN_VAL(attributes != nullptr, nullptr);
    attributes->SetUint32Value(Attributes::ATTR_MSG_SEQ_NUM, WIRE_MESSAGE_SEQ);
    attributes->SetBoolValue(Attributes::ATTR_MSG_ACK, true);
    attributes->SetStringValue(Attributes::ATTR_MSG_SRC_END_POINT, "wire-src");
    attributes->SetStringValue(Attributes::ATTR_MSG_DEST_END_POINT, "wire-dest");
    attributes->SetStringValue(Attributes::ATTR_CONNECTION_NAME, "wire-connection");
    attributes->SetUint32Value(Attributes::ATTR_MSG_VERSION, WIRE_MESSAGE_VERSION);
    return attributes;
}

// Wire bytes of `attributes`; empty vector when it cannot be built.
std::vector<uint8_t> Serialize(const std::shared_ptr<Attributes> &attributes)
{
    return attributes != nullptr ? attributes->Serialize() : std::vector<uint8_t> {};
}

// Removes one key and returns the wire bytes of what is left.
std::vector<uint8_t> WireBytesWithout(Attributes::AttributeKey missingKey)
{
    auto attributes = MakeCompleteAttributes();
    if (attributes != nullptr) {
        attributes->EraseValue(missingKey);
    }
    return Serialize(attributes);
}

// Parses `wire` with a fresh message and hands the result back, so the calling TEST
// body owns the assertion. Returns the parsed attributes (nullptr on failure).
std::shared_ptr<Attributes> ParseWire(const std::vector<uint8_t> &wire)
{
    auto message = MakeMessage();
    IF_FALSE_LOGE_AND_RETURN_VAL(message != nullptr, nullptr);
    return message->ParseMessage(wire.data(), static_cast<uint32_t>(wire.size()));
}
} // namespace

class SoftBusMessageTest : public testing::Test {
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

HWTEST_F(SoftBusMessageTest, ConstructorInitialisesAllFields, TestSize.Level0)
{
    auto attributes = Common::MakeShared<Attributes>();
    ASSERT_NE(attributes, nullptr);
    auto message = MakeMessage(attributes);
    ASSERT_NE(message, nullptr);
    EXPECT_EQ(message->GetMessageSeq(), TEST_MESSAGE_SEQ);
    EXPECT_EQ(message->GetMessageVersion(), 0U);
    EXPECT_EQ(message->GetAckFlag(), 0U);
    EXPECT_EQ(message->GetConnectionName(), "test-connection");
    EXPECT_EQ(message->GetSrcEndPoint(), "test-src");
    EXPECT_EQ(message->GetDestEndPoint(), "test-dest");
    EXPECT_EQ(message->GetAttributes(), attributes);
}

HWTEST_F(SoftBusMessageTest, CreateMessageWithNullAttributesReturnsNull, TestSize.Level0)
{
    auto message = MakeMessage(nullptr);
    ASSERT_NE(message, nullptr);
    EXPECT_EQ(message->CreateMessage(false), nullptr);
    EXPECT_EQ(message->CreateMessage(true), nullptr);
}

HWTEST_F(SoftBusMessageTest, CreateMessageCarriesHeaderAndAckFlag, TestSize.Level0)
{
    auto message = MakeMessage(Common::MakeShared<Attributes>());
    ASSERT_NE(message, nullptr);
    // Getting the local udid goes through the real GetDevUdid; when it fails the message is
    // legitimately null, so only the success shape is asserted.
    std::shared_ptr<Attributes> created;
    ASSERT_NO_THROW(created = message->CreateMessage(false));
    ASSERT_NE(created, nullptr);
    uint32_t seq = 0;
    uint32_t version = 1;
    bool ack = true;
    std::string src;
    std::string dest;
    std::string connection;
    EXPECT_TRUE(created->GetUint32Value(Attributes::ATTR_MSG_SEQ_NUM, seq));
    EXPECT_EQ(seq, TEST_MESSAGE_SEQ);
    EXPECT_TRUE(created->GetUint32Value(Attributes::ATTR_MSG_VERSION, version));
    EXPECT_EQ(version, DEFAULT_MESSAGE_VERSION);
    EXPECT_TRUE(created->GetBoolValue(Attributes::ATTR_MSG_ACK, ack));
    EXPECT_FALSE(ack);
    EXPECT_TRUE(created->GetStringValue(Attributes::ATTR_MSG_SRC_END_POINT, src));
    EXPECT_EQ(src, "test-src");
    EXPECT_TRUE(created->GetStringValue(Attributes::ATTR_MSG_DEST_END_POINT, dest));
    EXPECT_EQ(dest, "test-dest");
    EXPECT_TRUE(created->GetStringValue(Attributes::ATTR_CONNECTION_NAME, connection));
    EXPECT_EQ(connection, "test-connection");
}

HWTEST_F(SoftBusMessageTest, CreateMessageWithAckSetsAckTrue, TestSize.Level0)
{
    auto message = MakeMessage(Common::MakeShared<Attributes>());
    ASSERT_NE(message, nullptr);
    std::shared_ptr<Attributes> created;
    ASSERT_NO_THROW(created = message->CreateMessage(true));
    ASSERT_NE(created, nullptr);
    bool ack = false;
    EXPECT_TRUE(created->GetBoolValue(Attributes::ATTR_MSG_ACK, ack));
    EXPECT_TRUE(ack);
}

HWTEST_F(SoftBusMessageTest, CreateMessageKeepsPayloadAttributes, TestSize.Level0)
{
    auto payload = Common::MakeShared<Attributes>();
    ASSERT_NE(payload, nullptr);
    constexpr int32_t payloadType = 42;
    ASSERT_TRUE(payload->SetInt32Value(Attributes::ATTR_MSG_TYPE, payloadType));
    auto message = MakeMessage(payload);
    ASSERT_NE(message, nullptr);
    std::shared_ptr<Attributes> created;
    ASSERT_NO_THROW(created = message->CreateMessage(false));
    ASSERT_NE(created, nullptr);
    // the original payload is copied, so the caller's attributes stay untouched
    int32_t type = 0;
    EXPECT_TRUE(created->GetInt32Value(Attributes::ATTR_MSG_TYPE, type));
    EXPECT_EQ(type, payloadType);
    uint32_t payloadSeq = 0;
    EXPECT_FALSE(payload->GetUint32Value(Attributes::ATTR_MSG_SEQ_NUM, payloadSeq));
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithNullBufferReturnsNull, TestSize.Level0)
{
    constexpr uint32_t nonzeroBufferSize = 10;
    auto message = MakeMessage();
    ASSERT_NE(message, nullptr);
    EXPECT_EQ(message->ParseMessage(nullptr, nonzeroBufferSize), nullptr);
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithZeroLengthReturnsNull, TestSize.Level0)
{
    auto message = MakeMessage();
    ASSERT_NE(message, nullptr);
    const uint8_t buffer[] = {1, 2, 3};
    EXPECT_EQ(message->ParseMessage(buffer, 0), nullptr);
}

HWTEST_F(SoftBusMessageTest, ParseMessageReadsEveryHeaderField, TestSize.Level0)
{
    auto message = MakeMessage();
    ASSERT_NE(message, nullptr);
    const auto wire = Serialize(MakeCompleteAttributes());
    ASSERT_FALSE(wire.empty());

    auto parsed = message->ParseMessage(wire.data(), static_cast<uint32_t>(wire.size()));
    ASSERT_NE(parsed, nullptr);
    EXPECT_EQ(message->GetMessageSeq(), WIRE_MESSAGE_SEQ);
    EXPECT_EQ(message->GetMessageVersion(), WIRE_MESSAGE_VERSION);
    EXPECT_EQ(message->GetAckFlag(), 1U);
    EXPECT_EQ(message->GetSrcEndPoint(), "wire-src");
    EXPECT_EQ(message->GetDestEndPoint(), "wire-dest");
    EXPECT_EQ(message->GetConnectionName(), "wire-connection");
    EXPECT_EQ(message->GetAttributes(), parsed);
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithoutSeqNumFails, TestSize.Level0)
{
    const auto wire = WireBytesWithout(Attributes::ATTR_MSG_SEQ_NUM);
    ASSERT_FALSE(wire.empty());
    EXPECT_EQ(ParseWire(wire), nullptr);
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithoutAckFails, TestSize.Level0)
{
    const auto wire = WireBytesWithout(Attributes::ATTR_MSG_ACK);
    ASSERT_FALSE(wire.empty());
    EXPECT_EQ(ParseWire(wire), nullptr);
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithoutSrcEndPointFails, TestSize.Level0)
{
    const auto wire = WireBytesWithout(Attributes::ATTR_MSG_SRC_END_POINT);
    ASSERT_FALSE(wire.empty());
    EXPECT_EQ(ParseWire(wire), nullptr);
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithoutDestEndPointFails, TestSize.Level0)
{
    const auto wire = WireBytesWithout(Attributes::ATTR_MSG_DEST_END_POINT);
    ASSERT_FALSE(wire.empty());
    EXPECT_EQ(ParseWire(wire), nullptr);
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithoutConnectionNameFails, TestSize.Level0)
{
    const auto wire = WireBytesWithout(Attributes::ATTR_CONNECTION_NAME);
    ASSERT_FALSE(wire.empty());
    EXPECT_EQ(ParseWire(wire), nullptr);
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithoutVersionFails, TestSize.Level0)
{
    const auto wire = WireBytesWithout(Attributes::ATTR_MSG_VERSION);
    ASSERT_FALSE(wire.empty());
    EXPECT_EQ(ParseWire(wire), nullptr);
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithEmptyAttributesFails, TestSize.Level0)
{
    // valid bytes, but none of the required header keys are present
    const auto wire = Serialize(Common::MakeShared<Attributes>());
    EXPECT_EQ(ParseWire(wire), nullptr);
}

HWTEST_F(SoftBusMessageTest, ParseMessageWithGarbageBytesFails, TestSize.Level0)
{
    const std::vector<uint8_t> garbage = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
    auto message = MakeMessage();
    ASSERT_NE(message, nullptr);
    // must not throw or crash on undecodable input
    EXPECT_NO_THROW(static_cast<void>(message->ParseMessage(garbage.data(),
        static_cast<uint32_t>(garbage.size()))));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
