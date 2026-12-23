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

// Attributes class fuzz cases ported from the standalone attributes_fuzzer
// contribution into the shared service-side dispatcher.

#define LOG_FILE_ID LOG_FILE_ATTRIBUTES

#include "attributes.h"

#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_ATTRIBUTES"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
using namespace std;
using namespace OHOS::UserIam::Common;

// Test configuration constants
constexpr uint32_t MAX_OP_TYPE = 10;
constexpr uint32_t MAX_ARRAY_SIZE = 10;
constexpr uint32_t MAX_ATTR_COUNT_LIMIT = 50;
constexpr uint32_t MAX_SERIALIZE_ATTR_COUNT = 100;
constexpr uint32_t VALUE_TYPE_COUNT = 5;
constexpr uint32_t BITS_PER_BYTE = 8;
constexpr uint32_t UINT32_BIT_WIDTH = 32;

// Operation type constants for FuzzAttributesMultipleOperations switch statement
constexpr uint32_t OP_TYPE_SET_BOOL = 0;
constexpr uint32_t OP_TYPE_SET_UINT64 = 1;
constexpr uint32_t OP_TYPE_SET_STRING = 2;
constexpr uint32_t OP_TYPE_SET_UINT8_ARRAY = 3;
constexpr uint32_t OP_TYPE_HAS_ATTRIBUTE = 4;
constexpr uint32_t OP_TYPE_GET_KEYS = 5;
constexpr uint32_t OP_TYPE_SERIALIZE = 6;
constexpr uint32_t OP_TYPE_SET_INT32 = 7;
constexpr uint32_t OP_TYPE_SET_UINT32 = 8;
constexpr uint32_t OP_TYPE_CHECK_ATTRIBUTE = 9;

// Value type constants for FuzzAttributesSerialize switch statement
constexpr uint32_t VALUE_TYPE_BOOL = 0;
constexpr uint32_t VALUE_TYPE_UINT64 = 1;
constexpr uint32_t VALUE_TYPE_UINT32 = 2;
constexpr uint32_t VALUE_TYPE_INT32 = 3;
constexpr uint32_t VALUE_TYPE_STRING = 4;

void FuzzAttributesSetGetBoolValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    bool value = parcel.ReadBool();

    bool setResult = attributes.SetBoolValue(key, value);
    if (setResult) {
        bool getValue = false;
        bool getResult = attributes.GetBoolValue(key, getValue);
        IAM_LOGI("SetGetBoolValue: set=%{public}d, get=%{public}d, value=%{public}d", setResult, getResult, getValue);
    }
}

void FuzzAttributesSetGetUint64Value(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    uint64_t value = parcel.ReadUint64();

    bool setResult = attributes.SetUint64Value(key, value);
    if (setResult) {
        uint64_t getValue = 0;
        bool getResult = attributes.GetUint64Value(key, getValue);
        IAM_LOGI("SetGetUint64Value: set=%{public}d, get=%{public}d, value=%{public}" PRIu64, setResult, getResult,
            getValue);
    }
}

void FuzzAttributesSetGetUint32Value(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    uint32_t value = parcel.ReadUint32();

    bool setResult = attributes.SetUint32Value(key, value);
    if (setResult) {
        uint32_t getValue = 0;
        bool getResult = attributes.GetUint32Value(key, getValue);
        IAM_LOGI("SetGetUint32Value: set=%{public}d, get=%{public}d, value=%{public}u", setResult, getResult, getValue);
    }
}

void FuzzAttributesSetGetUint16Value(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    uint16_t value = parcel.ReadUint16();

    bool setResult = attributes.SetUint16Value(key, value);
    if (setResult) {
        uint16_t getValue = 0;
        bool getResult = attributes.GetUint16Value(key, getValue);
        IAM_LOGI("SetGetUint16Value: set=%{public}d, get=%{public}d, value=%{public}u", setResult, getResult, getValue);
    }
}

void FuzzAttributesSetGetUint8Value(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    uint8_t value = parcel.ReadUint8();

    bool setResult = attributes.SetUint8Value(key, value);
    if (setResult) {
        uint8_t getValue = 0;
        bool getResult = attributes.GetUint8Value(key, getValue);
        IAM_LOGI("SetGetUint8Value: set=%{public}d, get=%{public}d, value=%{public}u", setResult, getResult, getValue);
    }
}

void FuzzAttributesSetGetInt32Value(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    int32_t value = parcel.ReadInt32();

    bool setResult = attributes.SetInt32Value(key, value);
    if (setResult) {
        int32_t getValue = 0;
        bool getResult = attributes.GetInt32Value(key, getValue);
        IAM_LOGI("SetGetInt32Value: set=%{public}d, get=%{public}d, value=%{public}d", setResult, getResult, getValue);
    }
}

void FuzzAttributesSetGetInt64Value(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    int64_t value = parcel.ReadInt64();

    bool setResult = attributes.SetInt64Value(key, value);
    if (setResult) {
        int64_t getValue = 0;
        bool getResult = attributes.GetInt64Value(key, getValue);
        IAM_LOGI("SetGetInt64Value: set=%{public}d, get=%{public}d, value=%{public}" PRId64, setResult, getResult,
            getValue);
    }
}

void FuzzAttributesSetGetStringValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    string value;
    FillFuzzString(parcel, value);

    bool setResult = attributes.SetStringValue(key, value);
    if (setResult) {
        string getValue;
        bool getResult = attributes.GetStringValue(key, getValue);
        IAM_LOGI("SetGetStringValue: set=%{public}d, get=%{public}d, value=%{public}s", setResult, getResult,
            getValue.c_str());
    }
}

void FuzzAttributesSetGetUint64ArrayValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    vector<uint64_t> value;
    FillFuzzUint64Vector(parcel, value);

    bool setResult = attributes.SetUint64ArrayValue(key, value);
    if (setResult) {
        vector<uint64_t> getValue;
        bool getResult = attributes.GetUint64ArrayValue(key, getValue);
        IAM_LOGI("SetGetUint64ArrayValue: set=%{public}d, get=%{public}d, size=%{public}zu", setResult, getResult,
            getValue.size());
    }
}

void FuzzAttributesSetGetUint32ArrayValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    vector<uint32_t> value;
    FillFuzzUint32Vector(parcel, value);

    bool setResult = attributes.SetUint32ArrayValue(key, value);
    if (setResult) {
        vector<uint32_t> getValue;
        bool getResult = attributes.GetUint32ArrayValue(key, getValue);
        IAM_LOGI("SetGetUint32ArrayValue: set=%{public}d, get=%{public}d, size=%{public}zu", setResult, getResult,
            getValue.size());
    }
}

void FuzzAttributesSetGetInt32ArrayValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());

    vector<uint32_t> tempValue;
    FillFuzzUint32Vector(parcel, tempValue);
    vector<int32_t> value(tempValue.size());
    for (size_t i = 0; i < tempValue.size(); i++) {
        value[i] = static_cast<int32_t>(tempValue[i]);
    }

    bool setResult = attributes.SetInt32ArrayValue(key, value);
    if (setResult) {
        vector<int32_t> getValue;
        bool getResult = attributes.GetInt32ArrayValue(key, getValue);
        IAM_LOGI("SetGetInt32ArrayValue: set=%{public}d, get=%{public}d, size=%{public}zu", setResult, getResult,
            getValue.size());
    }
}

void FuzzAttributesSetGetUint16ArrayValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    vector<uint16_t> value;
    uint32_t size = parcel.ReadUint32() % MAX_ARRAY_SIZE;
    for (uint32_t i = 0; i < size; i++) {
        value.push_back(parcel.ReadUint16());
    }

    bool setResult = attributes.SetUint16ArrayValue(key, value);
    if (setResult) {
        vector<uint16_t> getValue;
        bool getResult = attributes.GetUint16ArrayValue(key, getValue);
        IAM_LOGI("SetGetUint16ArrayValue: set=%{public}d, get=%{public}d, size=%{public}zu", setResult, getResult,
            getValue.size());
    }
}

void FuzzAttributesSetGetUint8ArrayValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    vector<uint8_t> value;
    FillFuzzUint8Vector(parcel, value);

    bool setResult = attributes.SetUint8ArrayValue(key, value);
    if (setResult) {
        vector<uint8_t> getValue;
        bool getResult = attributes.GetUint8ArrayValue(key, getValue);
        IAM_LOGI("SetGetUint8ArrayValue: set=%{public}d, get=%{public}d, size=%{public}zu", setResult, getResult,
            getValue.size());
    }
}

void FuzzAttributesSetGetBoolArrayValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    vector<uint8_t> rawValue;
    FillFuzzUint8Vector(parcel, rawValue);
    vector<bool> value(rawValue.size());
    for (size_t i = 0; i < rawValue.size(); i++) {
        value[i] = (rawValue[i] != 0);
    }

    bool setResult = attributes.SetBoolArrayValue(key, value);
    if (setResult) {
        vector<bool> getValue;
        bool getResult = attributes.GetBoolArrayValue(key, getValue);
        IAM_LOGI("SetGetBoolArrayValue: set=%{public}d, get=%{public}d, size=%{public}zu", setResult, getResult,
            getValue.size());
    }
}

void FuzzAttributesSerialize(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;

    uint32_t numAttrs = parcel.ReadUint32() % MAX_SERIALIZE_ATTR_COUNT;
    for (uint32_t i = 0; i < numAttrs; i++) {
        Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
        uint32_t valueType = parcel.ReadUint32() % VALUE_TYPE_COUNT;

        switch (valueType) {
            case VALUE_TYPE_BOOL:
                attributes.SetBoolValue(key, parcel.ReadBool());
                break;
            case VALUE_TYPE_UINT64:
                attributes.SetUint64Value(key, parcel.ReadUint64());
                break;
            case VALUE_TYPE_UINT32:
                attributes.SetUint32Value(key, parcel.ReadUint32());
                break;
            case VALUE_TYPE_INT32:
                attributes.SetInt32Value(key, parcel.ReadInt32());
                break;
            case VALUE_TYPE_STRING: {
                string strValue;
                FillFuzzString(parcel, strValue);
                attributes.SetStringValue(key, strValue);
                break;
            }
            default: {
                // Default case: use a simple bool value to ensure coverage
                attributes.SetBoolValue(key, parcel.ReadBool());
                IAM_LOGI("Default: set bool value for key=%{public}u", key);
                break;
            }
        }
    }

    vector<uint8_t> serialized = attributes.Serialize();
    IAM_LOGI("Serialize: size=%{public}zu", serialized.size());

    if (!serialized.empty()) {
        Attributes deserialized(serialized);
        vector<Attributes::AttributeKey> keys = deserialized.GetKeys();
        IAM_LOGI("Deserialize: keyCount=%{public}zu", keys.size());
    }
}

void FuzzAttributesHasAttribute(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;

    uint32_t numAttrs = parcel.ReadUint32() % MAX_ATTR_COUNT_LIMIT;
    vector<Attributes::AttributeKey> setKeys;

    for (uint32_t i = 0; i < numAttrs; i++) {
        Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
        setKeys.push_back(key);
        attributes.SetUint64Value(key, parcel.ReadUint64());
    }

    for (const auto &key : setKeys) {
        bool hasAttr = attributes.HasAttribute(key);
        IAM_LOGI("HasAttribute: key=%{public}u, has=%{public}d", key, hasAttr);
    }

    Attributes::AttributeKey randomKey = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
    bool hasRandom = attributes.HasAttribute(randomKey);
    IAM_LOGI("HasAttribute random: key=%{public}u, has=%{public}d", randomKey, hasRandom);
}

void FuzzAttributesConstructor(Parcel &parcel)
{
    IAM_LOGI("start");

    vector<uint8_t> rawData;
    FillFuzzUint8Vector(parcel, rawData);

    Attributes attributes(rawData);
    vector<Attributes::AttributeKey> keys = attributes.GetKeys();
    IAM_LOGI("Constructor from raw: keyCount=%{public}zu", keys.size());

    for (const auto &key : keys) {
        uint64_t value = 0;
        if (attributes.GetUint64Value(key, value)) {
            IAM_LOGI("Key=%{public}u, Value=%{public}" PRIu64, key, value);
        }
    }
}

void FuzzAttributesMoveConstructor(Parcel &parcel)
{
    IAM_LOGI("start");

    Attributes source;
    uint32_t numAttrs = parcel.ReadUint32() % MAX_ATTR_COUNT_LIMIT;
    for (uint32_t i = 0; i < numAttrs; i++) {
        Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
        source.SetUint64Value(key, parcel.ReadUint64());
    }

    Attributes destination(std::move(source));
    vector<Attributes::AttributeKey> keys = destination.GetKeys();
    IAM_LOGI("Move constructor: keyCount=%{public}zu", keys.size());
}

void FuzzAttributesMoveAssignment(Parcel &parcel)
{
    IAM_LOGI("start");

    Attributes source;
    uint32_t numAttrs = parcel.ReadUint32() % MAX_ATTR_COUNT_LIMIT;
    for (uint32_t i = 0; i < numAttrs; i++) {
        Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());
        source.SetUint64Value(key, parcel.ReadUint64());
    }

    Attributes dest(std::move(source));
    vector<Attributes::AttributeKey> keys = dest.GetKeys();
    IAM_LOGI("Move assignment: keyCount=%{public}zu", keys.size());
}

// Helper functions for FuzzAttributesMultipleOperations
namespace {
void HandleOpSetBool(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    bool value = parcel.ReadBool();
    bool result = attributes.SetBoolValue(key, value);
    IAM_LOGI("SetBool: key=%{public}u, result=%{public}d", key, result);
}

void HandleOpSetUint64(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    uint64_t value = parcel.ReadUint64();
    bool result = attributes.SetUint64Value(key, value);
    IAM_LOGI("SetUint64: key=%{public}u, result=%{public}d", key, result);
}

void HandleOpSetString(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    string str;
    FillFuzzString(parcel, str);
    bool result = attributes.SetStringValue(key, str);
    IAM_LOGI("SetString: key=%{public}u, result=%{public}d", key, result);
}

void HandleOpSetUint8Array(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    vector<uint8_t> vec;
    FillFuzzUint8Vector(parcel, vec);
    bool result = attributes.SetUint8ArrayValue(key, vec);
    IAM_LOGI("SetUint8Array: key=%{public}u, result=%{public}d", key, result);
}

void HandleOpHasAttribute(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    bool has = attributes.HasAttribute(key);
    IAM_LOGI("HasAttribute: key=%{public}u, has=%{public}d", key, has);
}

void HandleOpGetKeys(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    vector<Attributes::AttributeKey> keys = attributes.GetKeys();
    IAM_LOGI("GetKeys: count=%{public}zu", keys.size());
}

void HandleOpSerialize(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    vector<uint8_t> serialized = attributes.Serialize();
    IAM_LOGI("Serialize: size=%{public}zu", serialized.size());
}

void HandleOpSetInt32(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    int32_t value = parcel.ReadInt32();
    bool result = attributes.SetInt32Value(key, value);
    IAM_LOGI("SetInt32: key=%{public}u, result=%{public}d", key, result);
}

void HandleOpSetUint32(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    uint32_t value = parcel.ReadUint32();
    bool result = attributes.SetUint32Value(key, value);
    IAM_LOGI("SetUint32: key=%{public}u, result=%{public}d", key, result);
}

void HandleOpCheckAttribute(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    bool has = attributes.HasAttribute(key);
    IAM_LOGI("CheckAttribute: key=%{public}u, has=%{public}d", key, has);
}

void HandleOpDefault(Parcel &parcel, Attributes &attributes, Attributes::AttributeKey key)
{
    bool has = attributes.HasAttribute(key);
    IAM_LOGI("Default: key=%{public}u, has=%{public}d", key, has);
}
} // namespace

void FuzzAttributesMultipleOperations(Parcel &parcel)
{
    IAM_LOGI("start");

    Attributes attributes;
    uint32_t opType = parcel.ReadUint32() % MAX_OP_TYPE;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());

    switch (opType) {
        case OP_TYPE_SET_BOOL:
            HandleOpSetBool(parcel, attributes, key);
            break;
        case OP_TYPE_SET_UINT64:
            HandleOpSetUint64(parcel, attributes, key);
            break;
        case OP_TYPE_SET_STRING:
            HandleOpSetString(parcel, attributes, key);
            break;
        case OP_TYPE_SET_UINT8_ARRAY:
            HandleOpSetUint8Array(parcel, attributes, key);
            break;
        case OP_TYPE_HAS_ATTRIBUTE:
            HandleOpHasAttribute(parcel, attributes, key);
            break;
        case OP_TYPE_GET_KEYS:
            HandleOpGetKeys(parcel, attributes, key);
            break;
        case OP_TYPE_SERIALIZE:
            HandleOpSerialize(parcel, attributes, key);
            break;
        case OP_TYPE_SET_INT32:
            HandleOpSetInt32(parcel, attributes, key);
            break;
        case OP_TYPE_SET_UINT32:
            HandleOpSetUint32(parcel, attributes, key);
            break;
        case OP_TYPE_CHECK_ATTRIBUTE:
            HandleOpCheckAttribute(parcel, attributes, key);
            break;
        default:
            HandleOpDefault(parcel, attributes, key);
            break;
    }

    vector<uint8_t> finalSerialized = attributes.Serialize();
    IAM_LOGI("Final serialize: size=%{public}zu", finalSerialized.size());
}

void FuzzAttributesSetGetAttributesValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());

    // Create a nested Attributes value
    auto nestedAttr = make_unique<Attributes>();
    nestedAttr->SetUint64Value(Attributes::ATTR_SESSION_ID, parcel.ReadUint64());
    nestedAttr->SetUint32Value(Attributes::ATTR_SCHEDULE_VERSION, parcel.ReadUint32());
    nestedAttr->SetBoolValue(Attributes::ATTR_MSG_ACK, parcel.ReadBool());

    // Test SetAttributesValue
    bool setResult = attributes.SetAttributesValue(key, *nestedAttr);
    if (setResult) {
        // Test GetAttributesValue - create empty Attributes to receive the value
        Attributes getValue;
        bool getResult = attributes.GetAttributesValue(key, getValue);
        if (getResult) {
            uint64_t sessionId = 0;
            getValue.GetUint64Value(Attributes::ATTR_SESSION_ID, sessionId);
            IAM_LOGI("SetGetAttributesValue: set=%{public}d, get=%{public}d, sessionId=%{public}" PRIu64, setResult,
                getResult, sessionId);
        }
    }
}

void FuzzAttributesSetGetAttributesArrayValue(Parcel &parcel)
{
    IAM_LOGI("start");
    Attributes attributes;
    Attributes::AttributeKey key = static_cast<Attributes::AttributeKey>(parcel.ReadUint32());

    // Create an array of nested Attributes using unique_ptr to avoid copy constructor
    vector<std::unique_ptr<Attributes>> arrayPtrs;
    uint32_t arraySize = parcel.ReadUint32() % MAX_ARRAY_SIZE;

    for (uint32_t i = 0; i < arraySize; i++) {
        auto item = make_unique<Attributes>();
        item->SetUint64Value(Attributes::ATTR_TEMPLATE_ID, parcel.ReadUint64());
        item->SetUint32Value(Attributes::ATTR_PROPERTY_MODE, parcel.ReadUint32());
        item->SetInt32Value(Attributes::ATTR_TIP_INFO, parcel.ReadInt32());
        arrayPtrs.push_back(move(item));
    }

    // Serialize each attribute and store as byte array
    vector<uint8_t> serializedData;
    for (auto &ptr : arrayPtrs) {
        vector<uint8_t> itemData = ptr->Serialize();
        uint32_t itemLen = static_cast<uint32_t>(itemData.size());

        // Write length prefix (uint32_t = 4 bytes, split into 4 uint8_t)
        for (uint32_t shift = 0; shift < UINT32_BIT_WIDTH; shift += BITS_PER_BYTE) {
            serializedData.push_back(static_cast<uint8_t>((itemLen >> shift) & 0xFF));
        }

        // Write data
        serializedData.insert(serializedData.end(), itemData.begin(), itemData.end());
    }

    // Test SetUint8ArrayValue with serialized data
    bool setResult = attributes.SetUint8ArrayValue(key, serializedData);
    if (setResult) {
        // Test GetUint8ArrayValue
        vector<uint8_t> getValue;
        bool getResult = attributes.GetUint8ArrayValue(key, getValue);
        if (getResult) {
            IAM_LOGI("SetGetAttributesArray: set=%{public}d, get=%{public}d, dataSize=%{public}zu", setResult,
                getResult, getValue.size());
        }
    }
}

void FuzzAttributesImplMoveOperations(Parcel &parcel)
{
    IAM_LOGI("start");

    // Test move constructor
    Attributes source;
    source.SetUint64Value(Attributes::ATTR_SESSION_ID, parcel.ReadUint64());
    source.SetStringValue(Attributes::ATTR_CALLER_NAME, "test_caller");

    // Move constructor
    Attributes moved(std::move(source));
    vector<Attributes::AttributeKey> keys = moved.GetKeys();
    IAM_LOGI("Move constructor: keyCount=%{public}zu", keys.size());

    // Test move assignment
    Attributes dest(std::move(moved));
    keys = dest.GetKeys();
    IAM_LOGI("Move assignment: keyCount=%{public}zu", keys.size());
}
} // namespace

IAM_FUZZ_REGISTER(FuzzAttributesSetGetBoolValue);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetUint64Value);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetUint32Value);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetUint16Value);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetUint8Value);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetInt32Value);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetInt64Value);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetStringValue);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetUint64ArrayValue);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetUint32ArrayValue);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetInt32ArrayValue);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetUint16ArrayValue);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetUint8ArrayValue);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetBoolArrayValue);
IAM_FUZZ_REGISTER(FuzzAttributesSerialize);
IAM_FUZZ_REGISTER(FuzzAttributesHasAttribute);
IAM_FUZZ_REGISTER(FuzzAttributesConstructor);
IAM_FUZZ_REGISTER(FuzzAttributesMoveConstructor);
IAM_FUZZ_REGISTER(FuzzAttributesMoveAssignment);
IAM_FUZZ_REGISTER(FuzzAttributesMultipleOperations);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetAttributesValue);
IAM_FUZZ_REGISTER(FuzzAttributesSetGetAttributesArrayValue);
IAM_FUZZ_REGISTER(FuzzAttributesImplMoveOperations);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
