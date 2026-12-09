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

// Branch-driven cases for services/context/src/widget_json.cpp.

#define LOG_FILE_ID LOG_FILE_WIDGET_JSON

#include "widget_json.h"

#include <cstdint>
#include <string>
#include <vector>

#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "nlohmann/json.hpp"
#include "parcel.h"
#include "user_auth_client_defines.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

using nlohmann::json;

// Every AuthType enumerator plus two values that are not enumerators (3, the
// gap between FACE and FINGERPRINT, and a negative), so each `case` of
// AuthType2Str and the `default` arm are all taken in one dispatch.
const AuthType AUTH_TYPE_TABLE[] = {
    AuthType::ALL,
    AuthType::PIN,
    AuthType::FACE,
    AuthType::FINGERPRINT,
    AuthType::RECOVERY_KEY,
    AuthType::PRIVATE_PIN,
    AuthType::TUI_PIN,
    AuthType::COMPANION_DEVICE,
    AuthType::CUSTOM_AUTH,
    AuthType::ENTERPRISE_ACCOUNT,
    AuthType::INVALID_AUTH_TYPE,
    static_cast<AuthType>(3),
    static_cast<AuthType>(-7),
};

// The exact strings Str2AuthType recognises, the two that fall through to its
// final `else`, and an empty one.
const char *g_authTypeStringTable[] = {
    "all",
    "pin",
    "face",
    "fingerprint",
    "privatePin",
    "companionDevice",
    "enterpriseAccount",
    "recoveryKey",
    "tuiPin",
    "customAuth",
    "notAnAuthType",
    "",
};

void FuzzAuthTypeConversion(Parcel &parcel)
{
    IAM_LOGI("start");
    for (size_t i = 0; i < sizeof(AUTH_TYPE_TABLE) / sizeof(AUTH_TYPE_TABLE[0]); ++i) {
        (void)AuthType2Str(AUTH_TYPE_TABLE[i]);
    }
    for (size_t i = 0; i < sizeof(g_authTypeStringTable) / sizeof(g_authTypeStringTable[0]); ++i) {
        (void)Str2AuthType(g_authTypeStringTable[i]);
    }
    // Data-driven tail: a parcel string through the ladder, and the result back
    // through the switch, so the two functions are also crossed by fuzz input.
    std::string parcelString;
    Common::FillFuzzString(parcel, parcelString);
    (void)AuthType2Str(Str2AuthType(parcelString));
    IAM_LOGI("end");
}

// Every WindowModeType enumerator: three are `case` labels, UNKNOWN_WINDOW_MODE
// is not and therefore reaches `default`.
const WindowModeType WINDOW_MODE_TABLE[] = {
    WindowModeType::DIALOG_BOX,
    WindowModeType::FULLSCREEN,
    WindowModeType::NONE_INTERRUPTION_DIALOG_BOX,
    WindowModeType::UNKNOWN_WINDOW_MODE,
    static_cast<WindowModeType>(99),
};

// Every PinSubType enumerator (PIN_MAX included, it has its own `case`) and a
// value outside the enum for `default`.
const PinSubType PIN_SUB_TYPE_TABLE[] = {
    PinSubType::DEFAULT_PIN_SUB_TYPE,
    PinSubType::PIN_SIX,
    PinSubType::PIN_NUMBER,
    PinSubType::PIN_MIXED,
    PinSubType::PIN_FOUR,
    PinSubType::PIN_PATTERN,
    PinSubType::PIN_QUESTION,
    PinSubType::PIN_MAX,
    static_cast<PinSubType>(12345),
};

void FuzzWindowModeAndPinSubTypeConversion(Parcel &parcel)
{
    IAM_LOGI("start");
    for (size_t i = 0; i < sizeof(WINDOW_MODE_TABLE) / sizeof(WINDOW_MODE_TABLE[0]); ++i) {
        (void)WinModeType2Str(WINDOW_MODE_TABLE[i]);
    }
    for (size_t i = 0; i < sizeof(PIN_SUB_TYPE_TABLE) / sizeof(PIN_SUB_TYPE_TABLE[0]); ++i) {
        (void)PinSubType2Str(PIN_SUB_TYPE_TABLE[i]);
    }
    (void)WinModeType2Str(static_cast<WindowModeType>(parcel.ReadInt32()));
    (void)PinSubType2Str(static_cast<PinSubType>(parcel.ReadInt32()));
    IAM_LOGI("end");
}

// WidgetNotice::AuthTypeList maps Str2AuthType over typeList: mix recognised
// and unrecognised strings and let the parcel pick the count.
void FuzzWidgetNoticeAuthTypeList(Parcel &parcel)
{
    IAM_LOGI("start");
    WidgetNotice notice;
    uint32_t count = parcel.ReadUint32() % 16;
    for (uint32_t i = 0; i < count; ++i) {
        std::string type;
        Common::FillFuzzString(parcel, type);
        notice.typeList.push_back(type);
    }
    notice.typeList.push_back(g_authTypeStringTable[parcel.ReadUint32() %
        (sizeof(g_authTypeStringTable) / sizeof(g_authTypeStringTable[0]))]);
    (void)notice.AuthTypeList();
    IAM_LOGI("end");
}

// Each top-level from_json guard, one JSON document per arm: the key absent,
// the key present with the right type, and the key present with a wrong type.
// Built from initialiser lists (never parsed), so building them cannot throw.
void FuzzWidgetNoticeFromJson(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<json> docs = {
        json::object(),
        json({{"widgetContextId", 7}, {"event", "onNotice"}, {"orientation", 1}, {"needRotate", 0},
            {"alreadyLoad", 1}, {"version", "v1"}, {"resultCode", 0}}),
        // right keys, wrong types: every `is_*` guard must reject them
        json({{"widgetContextId", "notANumber"}, {"event", 3}, {"orientation", "x"}, {"needRotate", nullptr},
            {"alreadyLoad", json::array()}, {"version", 12}, {"resultCode", "0"}}),
        // payload missing / not an object / an object without type
        json({{"payload", 1}}),
        json({{"payload", json::object()}}),
        // payload.type too long (exceeds MAX_AUTH_TYPE_SIZE) / not an array /
        // an array holding a non-string / a valid string array
        json({{"payload", json({{"type", std::vector<std::string>(MAX_AUTH_TYPE_SIZE + 1, "pin")}})}}),
        json({{"payload", json({{"type", "pin"}})}}),
        json({{"payload", json({{"type", json::array({1, 2})}})}}),
        json({{"payload", json({{"type", json::array({"pin", "face"})}})}}),
        // payload optional fields with right / wrong types
        json({{"payload", json({{"endAfterFirstFail", true}, {"authIntent", 1}, {"tipCode", 2}})}}),
        json({{"payload", json({{"endAfterFirstFail", "yes"}, {"authIntent", "one"}, {"tipCode", nullptr}})}}),
        // resultCode as a negative number and as a non-number
        json({{"resultCode", -5}}),
        json({{"resultCode", true}}),
    };
    const uint32_t pick = parcel.ReadUint32() % docs.size();
    WidgetNotice notice;
    try {
        notice = docs[pick].get<WidgetNotice>();
    } catch (const json::exception &e) {
        IAM_LOGE("widget notice from_json threw: %{public}s", e.what());
    }
    IAM_LOGI("end");
}

// The authToken loop in from_json does get<uint8_t>() on every member value:
// in-range numbers convert, out-of-range numbers and non-numbers throw.
void FuzzWidgetNoticeAuthToken(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<uint8_t> raw;
    Common::FillFuzzUint8Vector(parcel, raw);
    json token = json::object();
    for (size_t i = 0; i < raw.size(); ++i) {
        token[std::to_string(i)] = raw[i];
    }
    json doc = json({{"authToken", token}});
    WidgetNotice notice;
    try {
        notice = doc.get<WidgetNotice>();
    } catch (const json::exception &e) {
        IAM_LOGE("auth token from_json threw: %{public}s", e.what());
    }
    // Out-of-range and wrongly typed members: these throw, which is exactly
    // the path a caller has to survive.
    json bad = json({{"authToken", json({{"a", 300}, {"b", -1}, {"c", "x"}})}});
    try {
        notice = bad.get<WidgetNotice>();
    } catch (const json::exception &e) {
        IAM_LOGE("bad auth token from_json threw: %{public}s", e.what());
    }
    IAM_LOGI("end");
}

// to_json(WidgetNotice) and to_json(WidgetCommand / WidgetCmdParameters): the
// fuzz-filled structs run through the command and notice converters.
void FuzzWidgetCommandToJson(Parcel &parcel)
{
    IAM_LOGI("start");
    WidgetCommand command;
    Common::FillFuzzString(parcel, command.title);
    Common::FillFuzzString(parcel, command.pinSubType);
    Common::FillFuzzString(parcel, command.windowModeType);
    Common::FillFuzzString(parcel, command.navigationButtonText);
    Common::FillFuzzString(parcel, command.callingAppID);
    Common::FillFuzzString(parcel, command.callingProcessName);
    Common::FillFuzzString(parcel, command.widgetContextIdStr);
    uint32_t count = parcel.ReadUint32() % 8;
    for (uint32_t i = 0; i < count; ++i) {
        WidgetCommand::Cmd cmd;
        cmd.event = (parcel.ReadBool() ? CMD_NOTIFY_AUTH_RESULT : CMD_NOTIFY_AUTH_TIP);
        Common::FillFuzzString(parcel, cmd.version);
        cmd.result = parcel.ReadInt32();
        cmd.lockoutDuration = parcel.ReadInt32();
        cmd.remainAttempts = parcel.ReadInt32();
        cmd.tipType = parcel.ReadInt32();
        Common::FillFuzzString(parcel, cmd.sensorInfo);
        Common::FillFuzzString(parcel, cmd.extraInfo.callingBundleName);
        Common::FillFuzzUint8Vector(parcel, cmd.extraInfo.challenge);
        command.cmdList.push_back(cmd);
    }
    try {
        json jsonCommand;
        to_json(jsonCommand, command);
        (void)jsonCommand.dump();
    } catch (const json::exception &e) {
        IAM_LOGE("widget command to_json threw: %{public}s", e.what());
    }
    IAM_LOGI("end");
}

void FuzzWidgetCmdParametersToJson(Parcel &parcel)
{
    IAM_LOGI("start");
    WidgetCmdParameters params;
    Common::FillFuzzString(parcel, params.uiExtensionType);
    Common::FillFuzzString(parcel, params.uiExtNodeAngle);
    params.sysDialogZOrder = parcel.ReadUint32();
    params.focusState = parcel.ReadUint32();
    WidgetCommand::Cmd cmd;
    cmd.event = (parcel.ReadBool() ? CMD_NOTIFY_AUTH_RESULT : CMD_NOTIFY_AUTH_TIP);
    cmd.result = parcel.ReadInt32();
    cmd.lockoutDuration = parcel.ReadInt32();
    cmd.remainAttempts = parcel.ReadInt32();
    cmd.tipType = parcel.ReadInt32();
    Common::FillFuzzString(parcel, cmd.sensorInfo);
    Common::FillFuzzUint8Vector(parcel, cmd.tipInfo);
    Common::FillFuzzUint8Vector(parcel, cmd.extraInfo.challenge);
    params.useriamCmdData.cmdList.push_back(cmd);
    Common::FillFuzzString(parcel, params.useriamCmdData.pinSubType);
    Common::FillFuzzString(parcel, params.useriamCmdData.windowModeType);
    try {
        json jsonParams;
        to_json(jsonParams, params);
        (void)jsonParams.dump();
    } catch (const json::exception &e) {
        IAM_LOGE("widget cmd parameters to_json threw: %{public}s", e.what());
    }
    IAM_LOGI("end");
}

// The four public config getters all go through GetStringArrayFromJson /
void FuzzWidgetJsonConfigGetters(Parcel &parcel)
{
    IAM_LOGI("start");
    std::vector<json> docs = {
        json(),
        json::object(),
        json::array(),
        json({1, 2, 3}),
        json({json({{"other", json::array({"a"})}})}),
        json({json({{"show_with_level_2_window", "notAnArray"}})}),
        json({json({{"show_with_level_2_window", json::array({"a", "b"})}})}),
        // a present array whose elements are not strings: get<vector<string>> throws
        json({json({{"show_with_level_2_window", json::array({1, 2})}})}),
        json({json({{"follow_caller_window_when_folded", json::array({"x"})}})}),
        json({json({{"always_support_follow_caller_ui", json::array({"y"})}})}),
        json({json({{"sceneboard_bundle_name", "com.sceneboard"}})}),
        json({json({{"sceneboard_ability_name", "SceneBoardAbility"}})}),
        json({json({{"sceneboard_bundle_name", 7}})}),
    };
    const uint32_t pick = parcel.ReadUint32() % docs.size();
    std::vector<std::string> names;
    std::string name;
    try {
        (void)GetProcessName(docs[pick], names);
        (void)GetFollowCallerList(docs[pick], names);
        (void)GetAlwaysSupportFollowCallerUi(docs[pick], names);
        (void)GetSceneboardBundleName(docs[pick], name);
        (void)GetSceneboardAbilityName(docs[pick], name);
    } catch (const json::exception &e) {
        IAM_LOGE("config getter threw: %{public}s", e.what());
    }
    IAM_LOGI("end");
}

// Round-trip the notice: fill a struct from the parcel, serialise it with
// to_json, then feed that document back through from_json.
void FuzzWidgetNoticeRoundTrip(Parcel &parcel)
{
    IAM_LOGI("start");
    WidgetNotice notice;
    notice.widgetContextId = parcel.ReadUint64();
    Common::FillFuzzString(parcel, notice.event);
    notice.orientation = parcel.ReadUint32();
    notice.needRotate = parcel.ReadUint32();
    notice.alreadyLoad = parcel.ReadUint32();
    Common::FillFuzzString(parcel, notice.version);
    notice.endAfterFirstFail = parcel.ReadBool();
    notice.authIntent = static_cast<AuthIntent>(parcel.ReadInt32());
    notice.tipCode = parcel.ReadInt32();
    notice.resultCode = parcel.ReadInt32();
    std::string type;
    Common::FillFuzzString(parcel, type);
    notice.typeList.push_back(type);
    try {
        json jsonNotice;
        to_json(jsonNotice, notice);
        WidgetNotice parsed = jsonNotice.get<WidgetNotice>();
        (void)parsed;
        (void)jsonNotice.dump();
    } catch (const json::exception &e) {
        IAM_LOGE("widget notice round trip threw: %{public}s", e.what());
    }
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzAuthTypeConversion);
IAM_FUZZ_REGISTER(FuzzWindowModeAndPinSubTypeConversion);
IAM_FUZZ_REGISTER(FuzzWidgetNoticeAuthTypeList);
IAM_FUZZ_REGISTER(FuzzWidgetNoticeFromJson);
IAM_FUZZ_REGISTER(FuzzWidgetNoticeAuthToken);
IAM_FUZZ_REGISTER(FuzzWidgetCommandToJson);
IAM_FUZZ_REGISTER(FuzzWidgetCmdParametersToJson);
IAM_FUZZ_REGISTER(FuzzWidgetJsonConfigGetters);
IAM_FUZZ_REGISTER(FuzzWidgetNoticeRoundTrip);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
