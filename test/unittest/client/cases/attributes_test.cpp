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
#include <string>
#include <utility>
#include <vector>

#include "attributes.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing::ext;

namespace {
using AttributeKey = Attributes::AttributeKey;
// Mirrors MAX_ATTR_COUNT of Attributes::Impl: the 513th distinct key is rejected.
constexpr uint32_t MAX_ATTR_COUNT = 512;
// Mirrors MAX_ATTR_LENGTH of Attributes::Impl: bytes allowed for one value.
constexpr uint32_t MAX_ATTR_LENGTH = 81920;
constexpr uint32_t KEY_BASE = 200000;
constexpr uint32_t UINT32_BYTES = 4;

AttributeKey NewKey(uint32_t index)
{
    return static_cast<AttributeKey>(KEY_BASE + index);
}

// An Attributes whose impl_ was moved away: every operation must fail on it.
Attributes MakeMovedFrom()
{
    Attributes source;
    Attributes keeper(std::move(source));
    EXPECT_TRUE(keeper.Serialize().empty());
    return source;
}

Attributes MakeFullAttributes()
{
    Attributes attributes;
    for (uint32_t i = 0; i <= MAX_ATTR_COUNT; ++i) {
        attributes.SetUint32Value(NewKey(i), i);
    }
    return attributes;
}

void AppendUint32(std::vector<uint8_t> &raw, uint32_t value)
{
    constexpr uint32_t bitsPerByte = 8;
    for (uint32_t byte = 0; byte < UINT32_BYTES; ++byte) {
        raw.push_back(static_cast<uint8_t>(value >> (bitsPerByte * byte)));
    }
}

// Appends one serialized attribute: type, length and value, little endian.
void AppendRawAttribute(std::vector<uint8_t> &raw, uint32_t type, const std::vector<uint8_t> &value)
{
    AppendUint32(raw, type);
    AppendUint32(raw, static_cast<uint32_t>(value.size()));
    raw.insert(raw.end(), value.begin(), value.end());
}

// Appends a serialized attribute header whose length does not match the payload.
void AppendRawHeader(std::vector<uint8_t> &raw, uint32_t type, uint32_t claimedLength)
{
    AppendUint32(raw, type);
    AppendUint32(raw, claimedLength);
}
} // namespace

HWTEST(AttributesTest, MovedFromAttributesRejectScalarSetters, TestSize.Level0)
{
    Attributes movedFrom = MakeMovedFrom();
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    EXPECT_FALSE(movedFrom.SetBoolValue(key, true));
    EXPECT_FALSE(movedFrom.SetUint64Value(key, 1));
    EXPECT_FALSE(movedFrom.SetUint32Value(key, 1));
    EXPECT_FALSE(movedFrom.SetUint16Value(key, 1));
    EXPECT_FALSE(movedFrom.SetUint8Value(key, 1));
    EXPECT_FALSE(movedFrom.SetInt32Value(key, 1));
    EXPECT_FALSE(movedFrom.SetInt64Value(key, 1));
}

HWTEST(AttributesTest, MovedFromAttributesRejectContainerSetters, TestSize.Level0)
{
    Attributes movedFrom = MakeMovedFrom();
    Attributes valid;
    std::vector<Attributes> array;
    array.push_back(Attributes());
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    EXPECT_FALSE(movedFrom.SetStringValue(key, "value"));
    EXPECT_FALSE(movedFrom.SetUint64ArrayValue(key, {1}));
    EXPECT_FALSE(movedFrom.SetUint32ArrayValue(key, {1}));
    EXPECT_FALSE(movedFrom.SetUint16ArrayValue(key, {1}));
    EXPECT_FALSE(movedFrom.SetUint8ArrayValue(key, {1}));
    EXPECT_FALSE(movedFrom.SetBoolArrayValue(key, {true}));
    EXPECT_FALSE(movedFrom.SetInt32ArrayValue(key, {1}));
    EXPECT_FALSE(movedFrom.SetAttributesValue(key, valid));
    EXPECT_FALSE(movedFrom.SetAttributesArrayValue(key, array));
}

HWTEST(AttributesTest, MovedFromAttributesRejectScalarGetters, TestSize.Level0)
{
    Attributes movedFrom = MakeMovedFrom();
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    bool boolValue = false;
    uint64_t uint64Value = 0;
    uint32_t uint32Value = 0;
    uint16_t uint16Value = 0;
    uint8_t uint8Value = 0;
    int32_t int32Value = 0;
    int64_t int64Value = 0;
    EXPECT_FALSE(movedFrom.GetBoolValue(key, boolValue));
    EXPECT_FALSE(movedFrom.GetUint64Value(key, uint64Value));
    EXPECT_FALSE(movedFrom.GetUint32Value(key, uint32Value));
    EXPECT_FALSE(movedFrom.GetUint16Value(key, uint16Value));
    EXPECT_FALSE(movedFrom.GetUint8Value(key, uint8Value));
    EXPECT_FALSE(movedFrom.GetInt32Value(key, int32Value));
    EXPECT_FALSE(movedFrom.GetInt64Value(key, int64Value));
}

HWTEST(AttributesTest, MovedFromAttributesRejectContainerGetters, TestSize.Level0)
{
    Attributes movedFrom = MakeMovedFrom();
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    std::string stringValue;
    std::vector<uint64_t> uint64Array;
    std::vector<uint32_t> uint32Array;
    std::vector<uint16_t> uint16Array;
    std::vector<uint8_t> uint8Array;
    std::vector<int32_t> int32Array;
    std::vector<Attributes> attributesArray;
    Attributes nested;
    EXPECT_FALSE(movedFrom.GetStringValue(key, stringValue));
    EXPECT_FALSE(movedFrom.GetUint64ArrayValue(key, uint64Array));
    EXPECT_FALSE(movedFrom.GetUint32ArrayValue(key, uint32Array));
    EXPECT_FALSE(movedFrom.GetUint16ArrayValue(key, uint16Array));
    EXPECT_FALSE(movedFrom.GetUint8ArrayValue(key, uint8Array));
    std::vector<bool> boolArray;
    EXPECT_FALSE(movedFrom.GetBoolArrayValue(key, boolArray));
    EXPECT_FALSE(movedFrom.GetInt32ArrayValue(key, int32Array));
    EXPECT_FALSE(movedFrom.GetAttributesValue(key, nested));
    EXPECT_FALSE(movedFrom.GetAttributesArrayValue(key, attributesArray));
}

HWTEST(AttributesTest, MovedFromAttributesReportNoState, TestSize.Level0)
{
    Attributes movedFrom = MakeMovedFrom();
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    EXPECT_FALSE(movedFrom.HasAttribute(key));
    EXPECT_FALSE(movedFrom.EraseValue(key));
    EXPECT_TRUE(movedFrom.GetKeys().empty());
    EXPECT_TRUE(movedFrom.Serialize().empty());
}

HWTEST(AttributesTest, MoveAssignmentEmptiesTheSource, TestSize.Level0)
{
    Attributes source;
    ASSERT_TRUE(source.SetUint32Value(Attributes::ATTR_RESULT_CODE, 1));
    Attributes target;
    target = std::move(source);
    EXPECT_TRUE(source.Serialize().empty());
    EXPECT_FALSE(source.HasAttribute(Attributes::ATTR_RESULT_CODE));
    EXPECT_EQ(target.GetKeys().size(), 1u);
    EXPECT_TRUE(target.HasAttribute(Attributes::ATTR_RESULT_CODE));
}

HWTEST(AttributesTest, FullAttributesRejectScalarSetters, TestSize.Level0)
{
    Attributes full = MakeFullAttributes();
    const AttributeKey absentKey = NewKey(MAX_ATTR_COUNT + 1);
    EXPECT_EQ(full.GetKeys().size(), MAX_ATTR_COUNT + 1);
    EXPECT_FALSE(full.SetBoolValue(absentKey, true));
    EXPECT_FALSE(full.SetUint64Value(absentKey, 1));
    EXPECT_FALSE(full.SetUint32Value(absentKey, 1));
    EXPECT_FALSE(full.SetUint16Value(absentKey, 1));
    EXPECT_FALSE(full.SetUint8Value(absentKey, 1));
    EXPECT_FALSE(full.SetInt32Value(absentKey, 1));
    EXPECT_FALSE(full.SetInt64Value(absentKey, 1));
}

HWTEST(AttributesTest, FullAttributesRejectContainerSetters, TestSize.Level0)
{
    Attributes full = MakeFullAttributes();
    Attributes valid;
    const AttributeKey absentKey = NewKey(MAX_ATTR_COUNT + 1);
    EXPECT_FALSE(full.SetStringValue(absentKey, "value"));
    EXPECT_FALSE(full.SetUint64ArrayValue(absentKey, {1}));
    EXPECT_FALSE(full.SetUint32ArrayValue(absentKey, {1}));
    EXPECT_FALSE(full.SetUint16ArrayValue(absentKey, {1}));
    EXPECT_FALSE(full.SetUint8ArrayValue(absentKey, {1}));
    EXPECT_FALSE(full.SetBoolArrayValue(absentKey, {true}));
    EXPECT_FALSE(full.SetInt32ArrayValue(absentKey, {1}));
    EXPECT_FALSE(full.SetAttributesValue(absentKey, valid));
    EXPECT_EQ(full.GetKeys().size(), MAX_ATTR_COUNT + 1);
}

HWTEST(AttributesTest, AttributesBelowTheLimitStillAcceptOneMoreKey, TestSize.Level0)
{
    Attributes attributes;
    for (uint32_t i = 0; i < MAX_ATTR_COUNT; ++i) {
        ASSERT_TRUE(attributes.SetUint32Value(NewKey(i), i));
    }
    EXPECT_TRUE(attributes.SetUint32Value(NewKey(MAX_ATTR_COUNT), MAX_ATTR_COUNT));
    EXPECT_EQ(attributes.GetKeys().size(), MAX_ATTR_COUNT + 1);
    EXPECT_FALSE(attributes.SetStringValue(NewKey(MAX_ATTR_COUNT + 1), "value"));
    EXPECT_FALSE(attributes.HasAttribute(NewKey(MAX_ATTR_COUNT + 1)));
}

HWTEST(AttributesTest, Int64ValueIsNotOverwritten, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    ASSERT_TRUE(attributes.SetInt64Value(key, 11));
    EXPECT_FALSE(attributes.SetInt64Value(key, 22));
    int64_t value = 0;
    ASSERT_TRUE(attributes.GetInt64Value(key, value));
    EXPECT_EQ(value, 11);
}

HWTEST(AttributesTest, Int64ValueIsAcceptedAgainAfterErase, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    ASSERT_TRUE(attributes.SetInt64Value(key, 11));
    ASSERT_TRUE(attributes.EraseValue(key));
    EXPECT_TRUE(attributes.SetInt64Value(key, 22));
    int64_t value = 0;
    ASSERT_TRUE(attributes.GetInt64Value(key, value));
    EXPECT_EQ(value, 22);
}

HWTEST(AttributesTest, RawWithTruncatedHeaderIsRejected, TestSize.Level0)
{
    const std::vector<uint8_t> raw = {0x01, 0x00, 0x00, 0x00, 0x04};
    Attributes attributes(raw);
    EXPECT_TRUE(attributes.GetKeys().empty());
    EXPECT_FALSE(attributes.HasAttribute(static_cast<AttributeKey>(1)));
}

HWTEST(AttributesTest, RawWithOnlyOneByteIsRejected, TestSize.Level0)
{
    const std::vector<uint8_t> raw = {0x01};
    Attributes attributes(raw);
    EXPECT_TRUE(attributes.Serialize().empty());
}

HWTEST(AttributesTest, RawWithValueLongerThanLimitIsRejected, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    AppendRawHeader(raw, 1, MAX_ATTR_LENGTH + 1);
    Attributes attributes(raw);
    EXPECT_TRUE(attributes.Serialize().empty());
}

HWTEST(AttributesTest, RawWithExactLimitLengthAndNoPayloadIsRejected, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    AppendRawHeader(raw, 1, MAX_ATTR_LENGTH);
    Attributes attributes(raw);
    EXPECT_TRUE(attributes.Serialize().empty());
}

HWTEST(AttributesTest, RawWithLengthBeyondPayloadIsRejected, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    AppendRawHeader(raw, 1, 100);
    raw.push_back(0x01);
    Attributes attributes(raw);
    EXPECT_TRUE(attributes.Serialize().empty());
}

HWTEST(AttributesTest, RawWithDuplicateKeysIsRejectedAsAWhole, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    AppendRawAttribute(raw, 1, {0x0A});
    AppendRawAttribute(raw, 2, {0x0B});
    AppendRawAttribute(raw, 1, {0x0C});
    Attributes attributes(raw);
    EXPECT_TRUE(attributes.Serialize().empty());
    EXPECT_FALSE(attributes.HasAttribute(static_cast<AttributeKey>(2)));
}

HWTEST(AttributesTest, RawWithBrokenSecondAttributeIsRejectedAsAWhole, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    AppendRawAttribute(raw, 1, {0x0A});
    raw.push_back(0x02);
    Attributes attributes(raw);
    EXPECT_TRUE(attributes.Serialize().empty());
    EXPECT_FALSE(attributes.HasAttribute(static_cast<AttributeKey>(1)));
}

HWTEST(AttributesTest, RawWithTooManyAttributesIsRejected, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    for (uint32_t i = 0; i <= MAX_ATTR_COUNT; ++i) {
        AppendRawAttribute(raw, i, {0x01});
    }
    Attributes attributes(raw);
    EXPECT_TRUE(attributes.Serialize().empty());
}

HWTEST(AttributesTest, RawAtTheAttributeLimitIsAccepted, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    for (uint32_t i = 0; i < MAX_ATTR_COUNT; ++i) {
        AppendRawAttribute(raw, i, {0x01});
    }
    Attributes attributes(raw);
    EXPECT_EQ(attributes.GetKeys().size(), MAX_ATTR_COUNT);
    EXPECT_EQ(attributes.Serialize(), raw);
}

HWTEST(AttributesTest, RawWithEmptyValueIsKeptAsEmptyByteArray, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    AppendRawAttribute(raw, 1, {});
    Attributes attributes(raw);
    std::vector<uint8_t> value = {0x01};
    std::string stringValue;
    EXPECT_TRUE(attributes.HasAttribute(static_cast<AttributeKey>(1)));
    EXPECT_TRUE(attributes.GetUint8ArrayValue(static_cast<AttributeKey>(1), value));
    EXPECT_TRUE(value.empty());
    EXPECT_FALSE(attributes.GetStringValue(static_cast<AttributeKey>(1), stringValue));
}

HWTEST(AttributesTest, StringValueWithoutTerminatorIsRejected, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    AppendRawAttribute(raw, 1, {'a', 'b', 'c'});
    Attributes attributes(raw);
    std::string stringValue = "untouched";
    EXPECT_FALSE(attributes.GetStringValue(static_cast<AttributeKey>(1), stringValue));
}

// A terminator that is not the last byte does not end the string: everything but
// the last byte is kept, embedded zeros included.
HWTEST(AttributesTest, StringValueWithEmbeddedZeroKeepsIt, TestSize.Level0)
{
    std::vector<uint8_t> raw;
    AppendRawAttribute(raw, 1, {'a', 'b', 0x00, 'c', 0x00});
    Attributes attributes(raw);
    std::string stringValue;
    ASSERT_TRUE(attributes.GetStringValue(static_cast<AttributeKey>(1), stringValue));
    EXPECT_EQ(stringValue, std::string("ab\0c", 4));
}

HWTEST(AttributesTest, ScalarGettersRejectValueOfWrongSize, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    ASSERT_TRUE(attributes.SetUint8ArrayValue(key, {0x01, 0x02, 0x03}));
    uint64_t uint64Value = 0;
    uint32_t uint32Value = 0;
    uint16_t uint16Value = 0;
    int32_t int32Value = 0;
    int64_t int64Value = 0;
    EXPECT_FALSE(attributes.GetUint64Value(key, uint64Value));
    EXPECT_FALSE(attributes.GetUint32Value(key, uint32Value));
    EXPECT_FALSE(attributes.GetUint16Value(key, uint16Value));
    EXPECT_FALSE(attributes.GetInt32Value(key, int32Value));
    EXPECT_FALSE(attributes.GetInt64Value(key, int64Value));
}

HWTEST(AttributesTest, BoolValueDistinguishesOneFromEverythingElse, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    bool value = false;
    ASSERT_TRUE(attributes.SetUint8Value(key, 2));
    ASSERT_TRUE(attributes.GetBoolValue(key, value));
    EXPECT_FALSE(value);
    ASSERT_TRUE(attributes.SetUint8Value(key, 1));
    ASSERT_TRUE(attributes.GetBoolValue(key, value));
    EXPECT_TRUE(value);
}

HWTEST(AttributesTest, ArrayGettersRejectValueOfWrongSize, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    ASSERT_TRUE(attributes.SetUint8ArrayValue(key, {0x01, 0x02, 0x03}));
    std::vector<uint64_t> uint64Array;
    std::vector<uint32_t> uint32Array;
    std::vector<uint16_t> uint16Array;
    std::vector<int32_t> int32Array;
    EXPECT_FALSE(attributes.GetUint64ArrayValue(key, uint64Array));
    EXPECT_FALSE(attributes.GetUint32ArrayValue(key, uint32Array));
    EXPECT_FALSE(attributes.GetUint16ArrayValue(key, uint16Array));
    EXPECT_FALSE(attributes.GetInt32ArrayValue(key, int32Array));
}

HWTEST(AttributesTest, Uint16ArrayGetterAcceptsEvenLength, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    ASSERT_TRUE(attributes.SetUint8ArrayValue(key, {0x01, 0x02, 0x03, 0x04}));
    std::vector<uint16_t> uint16Array;
    ASSERT_TRUE(attributes.GetUint16ArrayValue(key, uint16Array));
    EXPECT_EQ(uint16Array.size(), 2u);
}

HWTEST(AttributesTest, SetAttributesValueRejectsEmptyAttributes, TestSize.Level0)
{
    Attributes attributes;
    Attributes empty;
    EXPECT_FALSE(attributes.SetAttributesValue(Attributes::ATTR_RESULT_CODE, empty));
    EXPECT_FALSE(attributes.HasAttribute(Attributes::ATTR_RESULT_CODE));
}

HWTEST(AttributesTest, SetAttributesValueRejectsMovedFromAttributes, TestSize.Level0)
{
    Attributes attributes;
    Attributes movedFrom = MakeMovedFrom();
    EXPECT_FALSE(attributes.SetAttributesValue(Attributes::ATTR_RESULT_CODE, movedFrom));
}

HWTEST(AttributesTest, SetAttributesValueOnFullAttributesIsRejected, TestSize.Level0)
{
    Attributes full = MakeFullAttributes();
    Attributes nested;
    ASSERT_TRUE(nested.SetUint32Value(Attributes::ATTR_RESULT_CODE, 1));
    EXPECT_FALSE(full.SetAttributesValue(NewKey(MAX_ATTR_COUNT + 1), nested));
}

HWTEST(AttributesTest, GetAttributesValueOfEmptyValueGivesEmptyAttributes, TestSize.Level0)
{
    Attributes attributes;
    Attributes nested;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    ASSERT_TRUE(attributes.SetUint8ArrayValue(key, {}));
    ASSERT_TRUE(attributes.GetAttributesValue(key, nested));
    EXPECT_TRUE(nested.GetKeys().empty());
}

HWTEST(AttributesTest, GetAttributesValueRejectsMovedFromTarget, TestSize.Level0)
{
    Attributes attributes;
    Attributes nested;
    Attributes movedFrom = MakeMovedFrom();
    ASSERT_TRUE(nested.SetUint32Value(Attributes::ATTR_RESULT_CODE, 1));
    ASSERT_TRUE(attributes.SetAttributesValue(Attributes::ATTR_RESULT_CODE, nested));
    EXPECT_FALSE(attributes.GetAttributesValue(Attributes::ATTR_RESULT_CODE, movedFrom));
}

HWTEST(AttributesTest, SetAttributesArrayValueRejectsMovedFromItem, TestSize.Level0)
{
    Attributes attributes;
    std::vector<Attributes> array;
    array.push_back(Attributes());
    array.push_back(MakeMovedFrom());
    EXPECT_FALSE(attributes.SetAttributesArrayValue(Attributes::ATTR_RESULT_CODE, array));
}

HWTEST(AttributesTest, AttributesArrayRoundTripKeepsEveryElement, TestSize.Level0)
{
    Attributes attributes;
    Attributes first;
    Attributes second;
    ASSERT_TRUE(first.SetUint32Value(Attributes::ATTR_RESULT_CODE, 1));
    ASSERT_TRUE(second.SetUint32Value(Attributes::ATTR_RESULT_CODE, 2));
    std::vector<Attributes> array;
    array.push_back(std::move(first));
    array.push_back(std::move(second));
    ASSERT_TRUE(attributes.SetAttributesArrayValue(Attributes::ATTR_RESULT_CODE, array));
    std::vector<Attributes> decoded;
    ASSERT_TRUE(attributes.GetAttributesArrayValue(Attributes::ATTR_RESULT_CODE, decoded));
    ASSERT_EQ(decoded.size(), 2u);
    uint32_t firstValue = 0;
    uint32_t secondValue = 0;
    ASSERT_TRUE(decoded[0].GetUint32Value(Attributes::ATTR_RESULT_CODE, firstValue));
    ASSERT_TRUE(decoded[1].GetUint32Value(Attributes::ATTR_RESULT_CODE, secondValue));
    EXPECT_EQ(firstValue, 1u);
    EXPECT_EQ(secondValue, 2u);
}

HWTEST(AttributesTest, GetAttributesArrayValueRejectsMissingAndShortPayload, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    std::vector<Attributes> decoded;
    EXPECT_FALSE(attributes.GetAttributesArrayValue(key, decoded));
    ASSERT_TRUE(attributes.SetUint8ArrayValue(key, {0x01, 0x02, 0x03}));
    EXPECT_FALSE(attributes.GetAttributesArrayValue(key, decoded));
}

HWTEST(AttributesTest, GetAttributesArrayValueRejectsLengthBeyondPayload, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    std::vector<uint8_t> payload;
    AppendUint32(payload, 100);
    payload.push_back(0x01);
    payload.push_back(0x02);
    ASSERT_TRUE(attributes.SetUint8ArrayValue(key, payload));
    std::vector<Attributes> decoded;
    EXPECT_FALSE(attributes.GetAttributesArrayValue(key, decoded));
}

HWTEST(AttributesTest, GetAttributesArrayValueAcceptsPayloadOfEmptyElements, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    std::vector<uint8_t> payload;
    AppendUint32(payload, 0);
    AppendUint32(payload, 0);
    ASSERT_TRUE(attributes.SetUint8ArrayValue(key, payload));
    std::vector<Attributes> decoded;
    ASSERT_TRUE(attributes.GetAttributesArrayValue(key, decoded));
    ASSERT_EQ(decoded.size(), 2u);
    EXPECT_TRUE(decoded[0].GetKeys().empty());
    EXPECT_TRUE(decoded[1].GetKeys().empty());
}

HWTEST(AttributesTest, OversizedUint8ArrayAndUint16ArrayAreRejected, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    const std::vector<uint8_t> bigBytes(MAX_ATTR_LENGTH + 1, 0x01);
    const std::vector<uint16_t> bigWords((MAX_ATTR_LENGTH / 2) + 1, 0x01);
    EXPECT_FALSE(attributes.SetUint8ArrayValue(key, bigBytes));
    EXPECT_FALSE(attributes.SetUint16ArrayValue(key, bigWords));
    EXPECT_FALSE(attributes.HasAttribute(key));
}

HWTEST(AttributesTest, ValueExactlyAtTheLimitIsAccepted, TestSize.Level0)
{
    Attributes attributes;
    const AttributeKey key = Attributes::ATTR_RESULT_CODE;
    const std::vector<uint8_t> limitBytes(MAX_ATTR_LENGTH, 0x01);
    std::vector<uint8_t> decoded;
    EXPECT_TRUE(attributes.SetUint8ArrayValue(key, limitBytes));
    ASSERT_TRUE(attributes.GetUint8ArrayValue(key, decoded));
    EXPECT_EQ(decoded.size(), limitBytes.size());
    EXPECT_FALSE(attributes.SetStringValue(key, std::string(MAX_ATTR_LENGTH, 'a') + "b"));
    EXPECT_TRUE(attributes.SetStringValue(key, std::string(MAX_ATTR_LENGTH - 1, 'a')));
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
