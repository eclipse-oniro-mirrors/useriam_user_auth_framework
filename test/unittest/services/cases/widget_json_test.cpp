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

#include "widget_json.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <array>
#include <cstdint>
#include <string>
#include <vector>
#include "iam_common_defines.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;
using nlohmann::json;

namespace {
class WidgetJsonTest : public testing::Test {
public:
    static void SetUpTestCase() {};
    static void TearDownTestCase() {};
    void SetUp() override {}
    void TearDown() override {}
};

// a number standing in for a value whose protocol type is string
constexpr uint32_t WRONG_TYPE_NUMBER = 123;

HWTEST_F(WidgetJsonTest, Str2AuthTypeRoundTrip, TestSize.Level0)
{
    EXPECT_EQ(Str2AuthType("pin"), AuthType::PIN);
    EXPECT_EQ(Str2AuthType("face"), AuthType::FACE);
    EXPECT_EQ(Str2AuthType("fingerprint"), AuthType::FINGERPRINT);
    EXPECT_EQ(Str2AuthType("all"), AuthType::ALL);
    EXPECT_EQ(Str2AuthType("privatePin"), AuthType::PRIVATE_PIN);
    EXPECT_EQ(Str2AuthType("UNKNOWN_VALUE"), AuthType::INVALID_AUTH_TYPE);
    EXPECT_EQ(AuthType2Str(Str2AuthType("pin")), std::string("pin"));
    EXPECT_EQ(AuthType2Str(Str2AuthType("face")), std::string("face"));
    EXPECT_EQ(AuthType2Str(Str2AuthType("fingerprint")), std::string("fingerprint"));
    EXPECT_EQ(AuthType2Str(Str2AuthType("all")), std::string("all"));
}

HWTEST_F(WidgetJsonTest, WinModeAndPinSubType2Str, TestSize.Level0)
{
    EXPECT_FALSE(WinModeType2Str(WindowModeType::FULLSCREEN).empty());
    EXPECT_FALSE(WinModeType2Str(WindowModeType::DIALOG_BOX).empty());
    EXPECT_FALSE(WinModeType2Str(WindowModeType::NONE_INTERRUPTION_DIALOG_BOX).empty());
    EXPECT_FALSE(PinSubType2Str(PinSubType::PIN_SIX).empty());
    EXPECT_FALSE(PinSubType2Str(PinSubType::PIN_NUMBER).empty());
    EXPECT_FALSE(PinSubType2Str(PinSubType::PIN_MIXED).empty());
}

HWTEST_F(WidgetJsonTest, WidgetNoticeToJson, TestSize.Level0)
{
    WidgetNotice notice;
    notice.event = "auth";
    notice.version = "v1";
    notice.typeList = {"pin", "face"};
    EXPECT_EQ(notice.AuthTypeList(), std::vector<AuthType>({AuthType::PIN, AuthType::FACE}));
    notice.endAfterFirstFail = true;
    json jsonNotice = notice;
    EXPECT_TRUE(jsonNotice.is_object());
    EXPECT_FALSE(jsonNotice.empty());
    EXPECT_EQ(jsonNotice["event"], std::string("auth"));
    EXPECT_EQ(jsonNotice["version"], std::string("v1"));
    // the type list and the end flag travel inside the payload object
    EXPECT_EQ(jsonNotice["payload"]["type"], std::vector<std::string>({"pin", "face"}));
    EXPECT_EQ(jsonNotice["payload"]["endAfterFirstFail"], true);
}

HWTEST_F(WidgetJsonTest, WidgetNoticeFromJson_Full, TestSize.Level0)
{
    constexpr uint64_t testWidgetContextId = 123;
    json jsonNotice = {
        {"widgetContextId", testWidgetContextId},
        {"event", "auth"},
        {"orientation", 1},
        {"needRotate", 1},
        {"alreadyLoad", 0},
        {"version", "v2"},
        {"resultCode", 0},
        {"payload", {
            {"type", std::vector<std::string>{"pin", "face"}},
        }},
    };
    WidgetNotice notice;
    EXPECT_NO_THROW(from_json(jsonNotice, notice));
    EXPECT_EQ(notice.event, std::string("auth"));
    EXPECT_EQ(notice.version, std::string("v2"));
    EXPECT_EQ(notice.widgetContextId, testWidgetContextId);
    EXPECT_EQ(notice.needRotate, 1U);
    EXPECT_EQ(notice.alreadyLoad, 0U);
    EXPECT_EQ(notice.typeList, std::vector<std::string>({"pin", "face"}));
}

HWTEST_F(WidgetJsonTest, WidgetNoticeFromJson_EmptyAndBadTypes, TestSize.Level0)
{
    json empty = json::object();
    WidgetNotice notice;
    EXPECT_NO_THROW(from_json(empty, notice));

    json badTypes = {
        {"widgetContextId", "not-a-number"},
        {"event", WRONG_TYPE_NUMBER},
        {"version", WRONG_TYPE_NUMBER},
        {"resultCode", "bad"},
    };
    EXPECT_NO_THROW(from_json(badTypes, notice));
}

HWTEST_F(WidgetJsonTest, LoadConfigJsonBuffer_BoardConfig, TestSize.Level0)
{
    json jsonBuf;
    EXPECT_NO_THROW(LoadConfigJsonBuffer(jsonBuf));
    std::vector<std::string> names;
    std::string name;
    bool b1 = false;
    bool b2 = false;
    bool b3 = false;
    bool b4 = false;
    EXPECT_NO_THROW(b1 = GetProcessName(jsonBuf, names));
    EXPECT_NO_THROW(b2 = GetFollowCallerList(jsonBuf, names));
    EXPECT_NO_THROW(b3 = GetSceneboardBundleName(jsonBuf, name));
    EXPECT_NO_THROW(b4 = GetAlwaysSupportFollowCallerUi(jsonBuf, names));
    (void)b1; (void)b2; (void)b3; (void)b4;
}

HWTEST_F(WidgetJsonTest, GetHelpers_OnHandcraftedJson, TestSize.Level0)
{
    // board config helpers parse an array of objects keyed by snake_case keys
    json jsonBuf = json::array({
        json({{"show_with_level_2_window", std::vector<std::string>{"com.demo.app"}},
            {"follow_caller_window_when_folded", std::vector<std::string>{"com.follow.app"}},
            {"sceneboard_bundle_name", "com.sceneboard"},
            {"sceneboard_ability_name", "MainAbility"},
            {"always_support_follow_caller_ui", std::vector<std::string>{"com.always.ui"}}}),
    });
    std::vector<std::string> names;
    std::string name;
    EXPECT_TRUE(GetProcessName(jsonBuf, names));
    EXPECT_EQ(names, std::vector<std::string>({"com.demo.app"}));
    EXPECT_TRUE(GetFollowCallerList(jsonBuf, names));
    EXPECT_EQ(names, std::vector<std::string>({"com.follow.app"}));
    EXPECT_TRUE(GetSceneboardBundleName(jsonBuf, name));
    EXPECT_EQ(name, "com.sceneboard");
    EXPECT_TRUE(GetSceneboardAbilityName(jsonBuf, name));
    EXPECT_EQ(name, "MainAbility");
    EXPECT_TRUE(GetAlwaysSupportFollowCallerUi(jsonBuf, names));
    EXPECT_EQ(names, std::vector<std::string>({"com.always.ui"}));

    // wrong-typed values make the helpers report failure
    json wrongTypes = {
        {"processName", json::array({WRONG_TYPE_NUMBER})},
        {"sceneboard_bundle_name", WRONG_TYPE_NUMBER},
    };
    EXPECT_FALSE(GetProcessName(wrongTypes, names));
    EXPECT_FALSE(GetSceneboardBundleName(wrongTypes, name));

    json emptyBuf = json::object();
    EXPECT_FALSE(GetProcessName(emptyBuf, names));
    EXPECT_FALSE(GetFollowCallerList(emptyBuf, names));
    EXPECT_FALSE(GetSceneboardBundleName(emptyBuf, name));
    EXPECT_FALSE(GetSceneboardAbilityName(emptyBuf, name));
    EXPECT_FALSE(GetAlwaysSupportFollowCallerUi(emptyBuf, names));
}
} // namespace

HWTEST_F(WidgetJsonTest, GetProcessNameRejectsMalformedJson, TestSize.Level0)
{
    std::vector<std::string> processName;
    // null json is refused
    nlohmann::json nullJson = nlohmann::json(nullptr);
    EXPECT_FALSE(GetProcessName(nullJson, processName));
    // a non-array json is refused
    nlohmann::json objectJson = nlohmann::json({{"other", 1}});
    EXPECT_FALSE(GetProcessName(objectJson, processName));
    // array elements that are not objects are refused
    nlohmann::json arrayOfScalars = nlohmann::json::array({0, 1});
    EXPECT_FALSE(GetProcessName(arrayOfScalars, processName));
    // an object without the key and an object with a non-array value both yield empty results
    nlohmann::json noKey = nlohmann::json::array({nlohmann::json({{"other", 1}})});
    EXPECT_TRUE(GetProcessName(noKey, processName));
    EXPECT_TRUE(processName.empty());
    // the key carrying an array of strings is accepted
    nlohmann::json withKey = nlohmann::json::array(
        {nlohmann::json({{"show_with_level_2_window", std::vector<std::string>{"bundle.a", "bundle.b"}}})});
    EXPECT_TRUE(GetProcessName(withKey, processName));
    EXPECT_EQ(processName, std::vector<std::string>({"bundle.a", "bundle.b"}));
}

HWTEST_F(WidgetJsonTest, GetFollowCallerAndAlwaysSupportParseArrays, TestSize.Level0)
{
    std::vector<std::string> callerList;
    nlohmann::json callerJson = nlohmann::json::array(
        {nlohmann::json({{"follow_caller_window_when_folded", std::vector<std::string>{"caller.x"}}})});
    EXPECT_TRUE(GetFollowCallerList(callerJson, callerList));
    EXPECT_EQ(callerList, std::vector<std::string>({"caller.x"}));

    // a folded-entry object whose value is not an array leaves the list untouched
    nlohmann::json badFolded = nlohmann::json::array(
        {nlohmann::json({{"follow_caller_window_when_folded", std::string("not-an-array")}})});
    std::vector<std::string> untouched = {"keep.me"};
    std::vector<std::string> work = untouched;
    EXPECT_TRUE(GetFollowCallerList(badFolded, work));
    EXPECT_EQ(work, untouched);

    std::vector<std::string> alwaysList;
    nlohmann::json alwaysJson = nlohmann::json::array(
        {nlohmann::json({{"always_support_follow_caller_ui", std::vector<std::string>{"ui.y"}}})});
    EXPECT_TRUE(GetAlwaysSupportFollowCallerUi(alwaysJson, alwaysList));
    EXPECT_EQ(alwaysList, std::vector<std::string>({"ui.y"}));
}

HWTEST_F(WidgetJsonTest, GetSceneboardNamesValidateJsonShape, TestSize.Level0)
{
    std::string name;
    // null json fails
    nlohmann::json nullJson = nlohmann::json(nullptr);
    EXPECT_FALSE(GetSceneboardBundleName(nullJson, name));
    // array elements that are not objects fail
    nlohmann::json arrayOfScalars = nlohmann::json::array({1});
    EXPECT_FALSE(GetSceneboardBundleName(arrayOfScalars, name));
    // an object without the key falls through to the error return
    nlohmann::json noKey = nlohmann::json::array({nlohmann::json({{"other", "x"}})});
    EXPECT_FALSE(GetSceneboardBundleName(noKey, name));
    // a non-string value fails
    nlohmann::json notAString = nlohmann::json::array({nlohmann::json({{"sceneboard_bundle_name", 0}})});
    EXPECT_FALSE(GetSceneboardBundleName(notAString, name));
    // a string value succeeds
    nlohmann::json good = nlohmann::json::array(
        {nlohmann::json({{"sceneboard_bundle_name", std::string("com.sceneboard")}})});
    EXPECT_TRUE(GetSceneboardBundleName(good, name));
    EXPECT_EQ(name, "com.sceneboard");

    // same shape rules for the ability name
    std::string ability;
    EXPECT_FALSE(GetSceneboardAbilityName(nullJson, ability));
    nlohmann::json goodAbility = nlohmann::json::array(
        {nlohmann::json({{"sceneboard_ability_name", std::string("Ability")}})});
    EXPECT_TRUE(GetSceneboardAbilityName(goodAbility, ability));
    EXPECT_EQ(ability, "Ability");
}

HWTEST_F(WidgetJsonTest, FromJsonParsesFullNotice, TestSize.Level0)
{
    constexpr uint64_t testWidgetContextId = 42;
    constexpr int32_t testTipCode = 9;
    constexpr std::array<uint8_t, 3> AUTH_TOKEN_BYTES = {1, 2, 3};
    nlohmann::json tokenJson = nlohmann::json::object();
    for (size_t i = 0; i < AUTH_TOKEN_BYTES.size(); ++i) {
        tokenJson[std::to_string(i)] = AUTH_TOKEN_BYTES[i];
    }
    nlohmann::json noticeJson = {
        {"widgetContextId", testWidgetContextId},
        {"event", "auth"},
        {"orientation", 1},
        {"needRotate", 0},
        {"alreadyLoad", 1},
        {"version", "v1"},
        {"resultCode", 1},
        // authToken is an object keyed by byte index
        {"authToken", tokenJson},
        {"payload", {
            {"type", std::vector<std::string>{"pin", "face"}},
            {"endAfterFirstFail", true},
            {"authIntent", 1},
            {"tipCode", testTipCode},
        }},
    };
    WidgetNotice notice;
    from_json(noticeJson, notice);
    EXPECT_EQ(notice.widgetContextId, testWidgetContextId);
    EXPECT_EQ(notice.event, "auth");
    EXPECT_EQ(notice.orientation, 1U);
    EXPECT_EQ(notice.needRotate, 0U);
    EXPECT_EQ(notice.alreadyLoad, 1U);
    EXPECT_EQ(notice.version, "v1");
    EXPECT_EQ(notice.typeList, std::vector<std::string>({"pin", "face"}));
    EXPECT_TRUE(notice.endAfterFirstFail);
    EXPECT_EQ(notice.authIntent, AuthIntent::UNLOCK);
    EXPECT_EQ(notice.tipCode, testTipCode);
    EXPECT_EQ(notice.resultCode, 1);
    EXPECT_EQ(notice.authToken, std::vector<uint8_t>(AUTH_TOKEN_BYTES.begin(), AUTH_TOKEN_BYTES.end()));
}

HWTEST_F(WidgetJsonTest, FromJsonDropsOversizedTypeList, TestSize.Level0)
{
    // more than MAX_AUTH_TYPE_SIZE entries makes the whole type list dropped
    std::vector<std::string> tooMany = {"pin", "face", "fingerprint", "pin", "face", "fingerprint", "pin", "face",
        "fingerprint"};
    nlohmann::json noticeJson = {
        {"payload", {{"type", tooMany}}},
    };
    WidgetNotice notice;
    from_json(noticeJson, notice);
    EXPECT_TRUE(notice.typeList.empty());

    // a payload that is not an object is ignored entirely
    nlohmann::json badPayload = {{"payload", std::vector<std::string>{"x"}}};
    WidgetNotice notice2;
    from_json(badPayload, notice2);
    EXPECT_TRUE(notice2.typeList.empty());
}

HWTEST_F(WidgetJsonTest, LoadConfigJsonBufferNeverThrows, TestSize.Level0)
{
    // with or without an installed auth_widget config the load must not throw and must
    // leave a valid (non-discarded) json buffer behind
    nlohmann::json jsonBuf;
    EXPECT_NO_THROW(LoadConfigJsonBuffer(jsonBuf));
    EXPECT_FALSE(jsonBuf.is_discarded());
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
