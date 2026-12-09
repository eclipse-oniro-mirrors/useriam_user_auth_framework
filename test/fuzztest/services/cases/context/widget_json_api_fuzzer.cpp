/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

#include "fuzz_registry.h"
#include "parcel.h"
#include "nlohmann/json.hpp"

#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_common_defines.h"
#include "user_auth_common_defines.h"
#include "widget_json.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_UNKNOWN

#undef private

using namespace std;
using namespace OHOS::UserIam::Common;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t AUTH_TYPE_MAX = 10;
constexpr uint32_t WINDOW_MODE_TYPE_MAX = 5;
constexpr uint32_t AUTH_INTENTION_MAX = 5;
constexpr uint32_t PIN_SUB_TYPE_MAX = 70000;
constexpr uint32_t TYPE_LIST_MAX = 10;
constexpr uint32_t CMD_LIST_MAX = 5;

void FuzzStr2AuthType(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::string authTypeStr;
    FillFuzzString(parcel, authTypeStr);
    Str2AuthType(authTypeStr);
    
    Str2AuthType("pin");
    Str2AuthType("face");
    Str2AuthType("fingerprint");
    Str2AuthType("all");
    Str2AuthType("privatePin");
    Str2AuthType("unknown");
    Str2AuthType("");
    IAM_LOGI("end");
}

void FuzzAuthType2Str(Parcel &parcel)
{
    IAM_LOGI("begin");
    AuthType authType = static_cast<AuthType>(parcel.ReadInt32() % AUTH_TYPE_MAX);
    AuthType2Str(authType);
    
    AuthType2Str(AuthType::ALL);
    AuthType2Str(AuthType::PIN);
    AuthType2Str(AuthType::FACE);
    AuthType2Str(AuthType::FINGERPRINT);
    AuthType2Str(AuthType::PRIVATE_PIN);
    IAM_LOGI("end");
}

void FuzzWinModeType2Str(Parcel &parcel)
{
    IAM_LOGI("begin");
    WindowModeType winModeType = static_cast<WindowModeType>(parcel.ReadInt32() % WINDOW_MODE_TYPE_MAX);
    WinModeType2Str(winModeType);
    
    WinModeType2Str(WindowModeType::DIALOG_BOX);
    WinModeType2Str(WindowModeType::FULLSCREEN);
    IAM_LOGI("end");
}

void FuzzPinSubType2Str(Parcel &parcel)
{
    IAM_LOGI("begin");
    PinSubType pinSubType = static_cast<PinSubType>(parcel.ReadInt32() % PIN_SUB_TYPE_MAX);
    PinSubType2Str(pinSubType);
    
    PinSubType2Str(PinSubType::PIN_SIX);
    PinSubType2Str(PinSubType::PIN_NUMBER);
    PinSubType2Str(PinSubType::PIN_MIXED);
    PinSubType2Str(PinSubType::PIN_FOUR);
    PinSubType2Str(PinSubType::PIN_PATTERN);
    PinSubType2Str(PinSubType::PIN_MAX);
    IAM_LOGI("end");
}

void FuzzWidgetNoticeToJson(Parcel &parcel)
{
    IAM_LOGI("begin");
    WidgetNotice notice;
    notice.widgetContextId = parcel.ReadUint64();
    FillFuzzString(parcel, notice.event);
    notice.orientation = parcel.ReadUint32();
    notice.needRotate = parcel.ReadUint32();
    notice.alreadyLoad = parcel.ReadUint32();
    FillFuzzString(parcel, notice.version);
    notice.endAfterFirstFail = parcel.ReadBool();
    notice.authIntent = static_cast<AuthIntent>(parcel.ReadInt32() % AUTH_INTENTION_MAX);
    notice.tipCode = parcel.ReadInt32();
    
    uint32_t typeListLen = parcel.ReadUint32() % TYPE_LIST_MAX;
    for (uint32_t i = 0; i < typeListLen; i++) {
        std::string typeStr;
        FillFuzzString(parcel, typeStr);
        notice.typeList.push_back(typeStr);
    }
    
    nlohmann::json jsonNotice;
    to_json(jsonNotice, notice);
    
    notice.AuthTypeList();
    IAM_LOGI("end");
}

void FuzzWidgetNoticeFromJson(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::string jsonStr;
    FillFuzzString(parcel, jsonStr);
    
    if (nlohmann::json::accept(jsonStr)) {
        try {
            nlohmann::json jsonNotice = nlohmann::json::parse(jsonStr);
            WidgetNotice notice;
            from_json(jsonNotice, notice);
            notice.AuthTypeList();
        } catch (...) {
            // Ignore JSON parsing exceptions for fuzz testing
        }
    }
    
    nlohmann::json validJson;
    validJson["widgetContextId"] = parcel.ReadUint64();
    validJson["event"] = "test_event";
    validJson["orientation"] = parcel.ReadUint32();
    validJson["needRotate"] = parcel.ReadUint32();
    validJson["alreadyLoad"] = parcel.ReadUint32();
    validJson["version"] = "1.0";
    validJson["type"] = {"pin", "face"};
    validJson["endAfterFirstFail"] = parcel.ReadBool();
    validJson["authIntent"] = parcel.ReadInt32() % AUTH_INTENTION_MAX;
    validJson["tipCode"] = parcel.ReadInt32();
    
    WidgetNotice notice;
    from_json(validJson, notice);
    notice.AuthTypeList();
    IAM_LOGI("end");
}

void FuzzWidgetCommandToJson(Parcel &parcel)
{
    IAM_LOGI("begin");
    WidgetCommand command;
    command.widgetContextId = parcel.ReadUint64();
    FillFuzzString(parcel, command.title);
    FillFuzzString(parcel, command.pinSubType);
    FillFuzzString(parcel, command.windowModeType);
    FillFuzzString(parcel, command.navigationButtonText);
    command.isReload = parcel.ReadInt32();
    FillFuzzString(parcel, command.rotateAuthType);
    FillFuzzString(parcel, command.callingAppID);
    FillFuzzString(parcel, command.callingProcessName);
    FillFuzzString(parcel, command.widgetContextIdStr);
    command.userId = parcel.ReadInt32();
    command.skipLockedBiometricAuth = parcel.ReadBool();
    
    uint32_t typeListLen = parcel.ReadUint32() % CMD_LIST_MAX;
    for (uint32_t i = 0; i < typeListLen; i++) {
        std::string typeStr;
        FillFuzzString(parcel, typeStr);
        command.typeList.push_back(typeStr);
    }
    
    uint32_t cmdListLen = parcel.ReadUint32() % CMD_LIST_MAX;
    for (uint32_t i = 0; i < cmdListLen; i++) {
        WidgetCommand::Cmd cmd;
        FillFuzzString(parcel, cmd.event);
        FillFuzzString(parcel, cmd.version);
        FillFuzzString(parcel, cmd.type);
        cmd.result = parcel.ReadInt32();
        cmd.lockoutDuration = parcel.ReadInt32();
        cmd.remainAttempts = parcel.ReadInt32();
        FillFuzzString(parcel, cmd.sensorInfo);
        cmd.tipType = parcel.ReadInt32();
        FillFuzzUint8Vector(parcel, cmd.tipInfo);
        FillFuzzString(parcel, cmd.extraInfo.callingBundleName);
        FillFuzzUint8Vector(parcel, cmd.extraInfo.challenge);
        command.cmdList.push_back(cmd);
    }
    
    nlohmann::json jsonCommand;
    to_json(jsonCommand, command);
    IAM_LOGI("end");
}

void FuzzWidgetCmdParametersToJson(Parcel &parcel)
{
    IAM_LOGI("begin");
    WidgetCmdParameters widgetCmdParams;
    FillFuzzString(parcel, widgetCmdParams.uiExtensionType);
    FillFuzzString(parcel, widgetCmdParams.uiExtNodeAngle);
    widgetCmdParams.sysDialogZOrder = parcel.ReadUint32();
    widgetCmdParams.focusState = parcel.ReadUint32();
    
    widgetCmdParams.useriamCmdData.widgetContextId = parcel.ReadUint64();
    FillFuzzString(parcel, widgetCmdParams.useriamCmdData.title);
    widgetCmdParams.useriamCmdData.userId = parcel.ReadInt32();
    
    nlohmann::json jsonWidgetCmdParams;
    to_json(jsonWidgetCmdParams, widgetCmdParams);
    IAM_LOGI("end");
}

void FuzzLoadConfigJsonBuffer(Parcel &parcel)
{
    IAM_LOGI("begin");
    nlohmann::json jsonBuf;
    LoadConfigJsonBuffer(jsonBuf);
    
    std::vector<std::string> processNames;
    GetProcessName(jsonBuf, processNames);
    
    std::vector<std::string> followCallerList;
    GetFollowCallerList(jsonBuf, followCallerList);
    
    std::string sceneboardBundleName;
    GetSceneboardBundleName(jsonBuf, sceneboardBundleName);
    
    std::string sceneboardAbilityName;
    GetSceneboardAbilityName(jsonBuf, sceneboardAbilityName);
    IAM_LOGI("end");
}

void FuzzWidgetNoticeAuthTypeList(Parcel &parcel)
{
    IAM_LOGI("begin");
    WidgetNotice notice;
    notice.typeList = {"pin"};
    notice.AuthTypeList();
    
    notice.typeList = {"face"};
    notice.AuthTypeList();
    
    notice.typeList = {"fingerprint"};
    notice.AuthTypeList();
    
    notice.typeList = {"pin", "face", "fingerprint"};
    notice.AuthTypeList();
    
    notice.typeList = {"all"};
    notice.AuthTypeList();
    
    notice.typeList = {"privatePin"};
    notice.AuthTypeList();
    
    notice.typeList = {"unknown", "invalid"};
    notice.AuthTypeList();
    
    notice.typeList.clear();
    notice.AuthTypeList();
    IAM_LOGI("end");
}

void FuzzWidgetCommandWithSpecialValues(Parcel &parcel)
{
    IAM_LOGI("begin");
    WidgetCommand command;
    command.widgetContextId = 0;
    command.title = "";
    command.pinSubType = "";
    command.windowModeType = "";
    command.navigationButtonText = "";
    
    WidgetCommand::Cmd cmd;
    cmd.event = "CMD_NOTIFY_AUTH_START";
    cmd.lockoutDuration = -1;
    cmd.remainAttempts = -1;
    cmd.result = -1;
    command.cmdList.push_back(cmd);
    
    nlohmann::json jsonCommand;
    to_json(jsonCommand, command);
    
    cmd.event = "CMD_NOTIFY_AUTH_RESULT";
    cmd.result = 0;
    command.cmdList.clear();
    command.cmdList.push_back(cmd);
    to_json(jsonCommand, command);
    
    cmd.event = "CMD_NOTIFY_AUTH_TIP";
    cmd.tipType = 1;
    cmd.tipInfo = {0x01, 0x02, 0x03};
    command.cmdList.clear();
    command.cmdList.push_back(cmd);
    to_json(jsonCommand, command);
    IAM_LOGI("end");
}

void FuzzMalformedJsonParsing(Parcel &parcel)
{
    IAM_LOGI("begin");
    std::vector<std::string> malformedJsons = {
        "",
        "{}",
        "[]",
        "{\"widgetContextId\": }",
        "{\"widgetContextId\": \"invalid\"}",
        "{\"type\": [1, 2, 3]}",
        "{\"type\": null}",
        "{ incomplete json",
        "{\"nested\": {\"deep\": {\"value\": 123}}}",
        "{\"array\": [[], [], []]}",
        "{\"unicode\": \"\\u0000\\u001f\"}",
        "{\"large_number\": 99999999999999999999}",
        "{\"negative\": -999999999999}",
    };
    
    for (const auto &jsonStr : malformedJsons) {
        if (nlohmann::json::accept(jsonStr)) {
            try {
                nlohmann::json jsonNotice = nlohmann::json::parse(jsonStr);
                WidgetNotice notice;
                from_json(jsonNotice, notice);
            } catch (...) {
                // Ignore JSON parsing exceptions for fuzz testing
            }
        }
    }
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzStr2AuthType);
IAM_FUZZ_REGISTER(FuzzAuthType2Str);
IAM_FUZZ_REGISTER(FuzzWinModeType2Str);
IAM_FUZZ_REGISTER(FuzzPinSubType2Str);
IAM_FUZZ_REGISTER(FuzzWidgetNoticeToJson);
IAM_FUZZ_REGISTER(FuzzWidgetNoticeFromJson);
IAM_FUZZ_REGISTER(FuzzWidgetCommandToJson);
IAM_FUZZ_REGISTER(FuzzWidgetCmdParametersToJson);
IAM_FUZZ_REGISTER(FuzzLoadConfigJsonBuffer);
IAM_FUZZ_REGISTER(FuzzWidgetNoticeAuthTypeList);
IAM_FUZZ_REGISTER(FuzzWidgetCommandWithSpecialValues);
IAM_FUZZ_REGISTER(FuzzMalformedJsonParsing);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
