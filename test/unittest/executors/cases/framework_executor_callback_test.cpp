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

// Covers frameworks/native/executors/src/framework/framework_executor_callback.cpp:

#include "gtest/gtest.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "attributes.h"
#include "executor.h"
#include "framework_executor_callback.h"
#include "iam_common_defines.h"
#include "iam_ptr.h"

#include "mock_record_executor_messenger.h"
#include "mock_record_executor_mgr_wrapper.h"
#include "mock_record_iauth_executor_hdi.h"

using namespace testing;
using namespace testing::ext;
using namespace OHOS::UserIam;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t TEST_INVALID_MODE = 100;
constexpr uint32_t TEST_SENSOR_HINT = 10;
constexpr uint64_t TEST_SCHEDULE_ID = 456;
constexpr uint64_t TEST_TEMPLATE_ID = 123;
constexpr uint32_t TEST_TOKEN_ID = 1;
constexpr int32_t TEST_USER_ID = 100;
constexpr uint32_t TEST_UINT32_VALUE = 42;
constexpr int32_t TEST_INT32_VALUE = 7;
const std::vector<uint8_t> TEST_EXTRA_INFO = {4, 5, 6};
const std::string TEST_STRING_VALUE = "test-test";

int32_t GeneralError()
{
    return static_cast<int32_t>(ResultCode::GENERAL_ERROR);
}

int32_t Success()
{
    return static_cast<int32_t>(ResultCode::SUCCESS);
}

// Executor on the fakes plus the callback under test. The executor is kept in
// the rig so a test can drop it to reach the "executor has been released"
// branches, or disconnect it to reach the "hdi is null" branches.
struct CallbackRig {
    std::shared_ptr<MockRecordExecutorMgrWrapper> mgrWrapper;
    std::shared_ptr<MockRecordIAuthExecutorHdi> hdi;
    std::shared_ptr<Executor> executor;
    std::shared_ptr<FrameworkExecutorCallback> callback;
};

CallbackRig MakeRig(AuthType authType, ExecutorRole role = ALL_IN_ONE)
{
    CallbackRig rig;
    rig.mgrWrapper = MakeShared<MockRecordExecutorMgrWrapper>();
    rig.hdi = MakeShared<MockRecordIAuthExecutorHdi>();
    // Must be installed before the Executor is built: its constructor reads
    // authType / executorRole once and caches them.
    ExecutorInfo info = {};
    info.authType = authType;
    info.executorRole = role;
    info.executorSensorHint = TEST_SENSOR_HINT;
    rig.hdi->SetExecutorInfo(info);
    rig.executor = MakeShared<Executor>(rig.mgrWrapper, rig.hdi, 1);
    rig.callback = MakeShared<FrameworkExecutorCallback>(rig.executor);
    return rig;
}

void SetUint32(Attributes &attrs, Attributes::AttributeKey key, uint32_t value)
{
    EXPECT_TRUE(attrs.SetUint32Value(key, value));
}

void SetUint64Array(Attributes &attrs, Attributes::AttributeKey key, const std::vector<uint64_t> &value)
{
    EXPECT_TRUE(attrs.SetUint64ArrayValue(key, value));
}

void SetUint32Array(Attributes &attrs, Attributes::AttributeKey key, const std::vector<uint32_t> &value)
{
    EXPECT_TRUE(attrs.SetUint32ArrayValue(key, value));
}

void SetUint8Array(Attributes &attrs, Attributes::AttributeKey key, const std::vector<uint8_t> &value)
{
    EXPECT_TRUE(attrs.SetUint8ArrayValue(key, value));
}

void SetInt32(Attributes &attrs, Attributes::AttributeKey key, int32_t value)
{
    EXPECT_TRUE(attrs.SetInt32Value(key, value));
}

void SetString(Attributes &attrs, Attributes::AttributeKey key, const std::string &value)
{
    EXPECT_TRUE(attrs.SetStringValue(key, value));
}

Attributes MakePropertyMode(uint32_t mode)
{
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_PROPERTY_MODE, mode);
    return attrs;
}

Attributes MakeGetConditions(const std::vector<uint32_t> &keys)
{
    Attributes attrs = MakePropertyMode(PROPERTY_MODE_GET);
    SetUint64Array(attrs, Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID});
    SetUint32Array(attrs, Attributes::ATTR_KEY_LIST, keys);
    return attrs;
}

// Every attribute AuthCommand::SendRequest reads before it calls the hdi.
Attributes MakeAuthAttributes()
{
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, AUTH);
    SetUint64Array(attrs, Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID});
    SetUint32(attrs, Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID);
    attrs.SetBoolValue(Attributes::ATTR_END_AFTER_FIRST_FAIL, false);
    SetUint8Array(attrs, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    SetInt32(attrs, Attributes::ATTR_AUTH_INTENTION, 1);
    SetInt32(attrs, Attributes::ATTR_USER_ID, TEST_USER_ID);
    return attrs;
}
} // namespace

class FrameworkExecutorCallbackTest : public testing::Test {
public:
    static void SetUpTestCase()
    {
    }
    static void TearDownTestCase()
    {
    }
    void SetUp()
    {
    }
    void TearDown()
    {
    }
};

// ---- OnBeginExecute: command dispatch ----

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_NoScheduleModeFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes attrs;
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_UnsupportedCommandFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, TEST_INVALID_MODE);
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ENROLL), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_EnrollMissingTokenIdFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, ENROLL);
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ENROLL), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_EnrollReachesHdi, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, ENROLL);
    SetUint32(attrs, Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID);
    SetUint8Array(attrs, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    SetInt32(attrs, Attributes::ATTR_USER_ID, TEST_USER_ID);
    SetString(attrs, Attributes::ATTR_ADDITIONAL_INFO, TEST_STRING_VALUE);
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), Success());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ENROLL), 1U);
    EXPECT_EQ(rig.hdi->GetLastEnrollParam().additionalInfo, TEST_STRING_VALUE);
    EXPECT_EQ(rig.hdi->GetLastEnrollParam().userId, TEST_USER_ID);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_EnrollHdiFailPropagates, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.hdi->SetResult(MockRecordIAuthExecutorHdi::CALL_ENROLL, ResultCode::INVALID_PARAMETERS);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, ENROLL);
    SetUint32(attrs, Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID);
    SetUint8Array(attrs, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    SetInt32(attrs, Attributes::ATTR_USER_ID, TEST_USER_ID);
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs),
        static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_IdentifyMissingTokenIdFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, IDENTIFY);
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_IDENTIFY), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_AbandonEmptyTemplateListFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, ABANDON);
    SetUint32(attrs, Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID);
    SetUint8Array(attrs, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    SetInt32(attrs, Attributes::ATTR_USER_ID, TEST_USER_ID);
    SetUint64Array(attrs, Attributes::ATTR_TEMPLATE_ID_LIST, {});
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ABANDON), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_AbandonReachesHdi, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, ABANDON);
    SetUint32(attrs, Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID);
    SetUint8Array(attrs, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    SetInt32(attrs, Attributes::ATTR_USER_ID, TEST_USER_ID);
    SetUint64Array(attrs, Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID});
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), Success());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ABANDON), 1U);
    EXPECT_EQ(rig.hdi->GetLastDeleteParam().templateId, TEST_TEMPLATE_ID);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_AuthCollectorRoleUsesCollect, TestSize.Level0)
{
    auto rig = MakeRig(FACE, COLLECTOR);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, AUTH);
    SetUint32(attrs, Attributes::ATTR_COLLECTOR_TOKEN_ID, TEST_TOKEN_ID);
    SetUint8Array(attrs, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), Success());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_COLLECT), 1U);
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_AuthCollectorMissingTokenIdFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE, COLLECTOR);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, AUTH);
    SetUint8Array(attrs, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_COLLECT), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_AuthExecutorReleasedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor.reset();
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, AUTH);
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_AuthHdiDisconnectedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes attrs = MakeAuthAttributes();
    rig.executor->OnHdiDisconnect();
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_AUTHENTICATE), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnBeginExecute_AuthWithoutOptionalAttrsUsesDefaults, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes attrs;
    SetUint32(attrs, Attributes::ATTR_SCHEDULE_MODE, AUTH);
    SetUint64Array(attrs, Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID});
    SetUint32(attrs, Attributes::ATTR_ACCESS_TOKEN_ID, TEST_TOKEN_ID);
    attrs.SetBoolValue(Attributes::ATTR_END_AFTER_FIRST_FAIL, false);
    SetUint8Array(attrs, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    SetInt32(attrs, Attributes::ATTR_AUTH_INTENTION, 1);
    SetInt32(attrs, Attributes::ATTR_USER_ID, TEST_USER_ID);
    // no ATTR_AUTH_SCENE, no ATTR_WIDGET_TITLE: both "not found" branches
    EXPECT_EQ(rig.callback->OnBeginExecute(TEST_SCHEDULE_ID, TEST_EXTRA_INFO, attrs), Success());
    AuthenticateParam param = rig.hdi->GetLastAuthenticateParam();
    EXPECT_EQ(static_cast<int32_t>(param.authScene), static_cast<int32_t>(AUTH_SCENE_DEFAULT));
    EXPECT_TRUE(param.title.empty());
    EXPECT_EQ(param.tokenId, TEST_TOKEN_ID);
    EXPECT_EQ(param.templateIdList, std::vector<uint64_t>({TEST_TEMPLATE_ID}));
}

// ---- OnEndExecute / cancel ----

HWTEST_F(FrameworkExecutorCallbackTest, OnEndExecute_ExecutorReleasedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor.reset();
    Attributes attrs;
    EXPECT_EQ(rig.callback->OnEndExecute(TEST_SCHEDULE_ID, attrs), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnEndExecute_PropagatesHdiResult, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.hdi->SetResult(MockRecordIAuthExecutorHdi::CALL_CANCEL, ResultCode::INVALID_PARAMETERS);
    Attributes attrs;
    EXPECT_EQ(rig.callback->OnEndExecute(TEST_SCHEDULE_ID, attrs),
        static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
    EXPECT_EQ(rig.hdi->GetLastScheduleId(), TEST_SCHEDULE_ID);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnEndExecute_HdiDisconnectedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor->OnHdiDisconnect();
    Attributes attrs;
    EXPECT_EQ(rig.callback->OnEndExecute(TEST_SCHEDULE_ID, attrs), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_CANCEL), 0U);
}

// ---- OnMessengerReady ----

HWTEST_F(FrameworkExecutorCallbackTest, OnMessengerReady_ExecutorReleasedNoHdiCall, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor.reset();
    EXPECT_NO_THROW(rig.callback->OnMessengerReady(nullptr, TEST_EXTRA_INFO, {TEST_TEMPLATE_ID}));
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ON_REGISTER_FINISH), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnMessengerReady_ForwardsArgsToHdi, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    auto messenger = MakeShared<MockRecordExecutorMessenger>();
    EXPECT_NO_THROW(rig.callback->OnMessengerReady(messenger, TEST_EXTRA_INFO, {TEST_TEMPLATE_ID}));
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ON_REGISTER_FINISH), 1U);
    EXPECT_EQ(rig.hdi->GetLastTemplateIdList(), std::vector<uint64_t>({TEST_TEMPLATE_ID}));
    EXPECT_EQ(rig.hdi->GetLastPublicKey(), TEST_EXTRA_INFO);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnMessengerReady_HdiDisconnectedNoHdiCall, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor->OnHdiDisconnect();
    EXPECT_NO_THROW(rig.callback->OnMessengerReady(nullptr, TEST_EXTRA_INFO, {TEST_TEMPLATE_ID}));
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_ON_REGISTER_FINISH), 0U);
}

// ---- OnSetProperty ----

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_NoPropertyModeFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes properties;
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_DeleteMissingTemplateIdFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_DEL);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_DELETE), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_DeleteNonPinIgnoresAbandonFlag, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_DEL);
    EXPECT_TRUE(properties.SetUint64Value(Attributes::ATTR_TEMPLATE_ID, TEST_TEMPLATE_ID));
    EXPECT_TRUE(properties.SetBoolValue(Attributes::ATTR_ABANDON_FLAG, true));
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), Success());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_DELETE), 1U);
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_DELETE_EXT), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_DeletePinWithFlagUsesDeleteExt, TestSize.Level0)
{
    auto rig = MakeRig(PIN);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_DEL);
    EXPECT_TRUE(properties.SetUint64Value(Attributes::ATTR_TEMPLATE_ID, TEST_TEMPLATE_ID));
    EXPECT_TRUE(properties.SetBoolValue(Attributes::ATTR_ABANDON_FLAG, false));
    EXPECT_TRUE(properties.SetStringValue(Attributes::ATTR_TEMPLATE_CHANGE_REASON, TEST_STRING_VALUE));
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), Success());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_DELETE_EXT), 1U);
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_DELETE), 0U);
    // DeleteExt receives attr.Serialize(): one entry = key(4) + length(4) + uint32 value(4)
    constexpr size_t serializedUint32Entry = 3 * sizeof(uint32_t);
    EXPECT_EQ(rig.hdi->GetLastExtraInfo().size(), serializedUint32Entry);
}

// A set abandon flag must be forwarded as HAL_ATTR_ABANDON_FLAG = 1.
HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_DeletePinWithFlagSet_SendsAbandonFlagOne, TestSize.Level0)
{
    auto rig = MakeRig(PIN);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_DEL);
    EXPECT_TRUE(properties.SetUint64Value(Attributes::ATTR_TEMPLATE_ID, TEST_TEMPLATE_ID));
    EXPECT_TRUE(properties.SetBoolValue(Attributes::ATTR_ABANDON_FLAG, true));
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), Success());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_DELETE_EXT), 1U);
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_DELETE), 0U);
    constexpr size_t serializedUint32Entry = 3 * sizeof(uint32_t);
    ASSERT_EQ(rig.hdi->GetLastExtraInfo().size(), serializedUint32Entry);
    // the serialized entry carries the uint32 value 1
    const auto &extraInfo = rig.hdi->GetLastExtraInfo();
    uint32_t abandonFlag = extraInfo[8] | (extraInfo[9] << 8) | (extraInfo[10] << 16) |
        (static_cast<uint32_t>(extraInfo[11]) << 24);
    EXPECT_EQ(abandonFlag, 1U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_DeletePinWithoutFlagUsesDelete, TestSize.Level0)
{
    auto rig = MakeRig(PIN);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_DEL);
    EXPECT_TRUE(properties.SetUint64Value(Attributes::ATTR_TEMPLATE_ID, TEST_TEMPLATE_ID));
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), Success());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_DELETE), 1U);
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_DELETE_EXT), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_DeleteHdiFailPropagates, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.hdi->SetResult(MockRecordIAuthExecutorHdi::CALL_DELETE, ResultCode::INVALID_PARAMETERS);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_DEL);
    EXPECT_TRUE(properties.SetUint64Value(Attributes::ATTR_TEMPLATE_ID, TEST_TEMPLATE_ID));
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results),
        static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_DeleteExecutorReleasedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor.reset();
    Attributes properties = MakePropertyMode(PROPERTY_MODE_DEL);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_CachedTemplatesMissingListFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_SET_CACHED_TEMPLATES);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_SET_CACHED_TEMPLATES), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_CachedTemplatesForwardsList, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.hdi->SetResult(MockRecordIAuthExecutorHdi::CALL_SET_CACHED_TEMPLATES, ResultCode::INVALID_PARAMETERS);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_SET_CACHED_TEMPLATES);
    SetUint64Array(properties, Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID});
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results),
        static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
    EXPECT_EQ(rig.hdi->GetLastTemplateIdList(), std::vector<uint64_t>({TEST_TEMPLATE_ID}));
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_CachedTemplatesExecutorReleasedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor.reset();
    Attributes properties = MakePropertyMode(PROPERTY_MODE_SET_CACHED_TEMPLATES);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_NotifyReadyMissingScheduleIdFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_NOTIFY_COLLECTOR_READY);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_NOTIFY_COLLECTOR_READY), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_NotifyReadyForwardsScheduleId, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_NOTIFY_COLLECTOR_READY);
    EXPECT_TRUE(properties.SetUint64Value(Attributes::ATTR_SCHEDULE_ID, TEST_SCHEDULE_ID));
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), Success());
    EXPECT_EQ(rig.hdi->GetLastScheduleId(), TEST_SCHEDULE_ID);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_NotifyReadyExecutorReleasedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor.reset();
    Attributes properties = MakePropertyMode(PROPERTY_MODE_NOTIFY_COLLECTOR_READY);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), GeneralError());
}

// The "else" arm of OnSetPropertyInner routes to a CustomCommand, which needs
// ATTR_EXTRA_INFO and then reports through its executor callback.
HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_CustomMissingExtraInfoFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_FREEZE);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_SEND_COMMAND), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_CustomCopiesExtraInfoToResults, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.hdi->SetSendCommandSyncReply(true, TEST_EXTRA_INFO);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_FREEZE);
    SetUint8Array(properties, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), Success());
    EXPECT_EQ(rig.hdi->GetLastCommandId(), PROPERTY_MODE_FREEZE);
    std::vector<uint8_t> outExtraInfo;
    EXPECT_TRUE(results.GetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, outExtraInfo));
    EXPECT_EQ(outExtraInfo, TEST_EXTRA_INFO);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_CustomEmptyReplyLeavesResultsEmpty, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.hdi->SetSendCommandSyncReply(true, {});
    Attributes properties = MakePropertyMode(PROPERTY_MODE_FREEZE);
    SetUint8Array(properties, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), Success());
    std::vector<uint8_t> outExtraInfo;
    EXPECT_FALSE(results.GetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, outExtraInfo));
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_CustomHdiFailPropagates, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.hdi->SetResult(MockRecordIAuthExecutorHdi::CALL_SEND_COMMAND, ResultCode::INVALID_PARAMETERS);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_FREEZE);
    SetUint8Array(properties, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results),
        static_cast<int32_t>(ResultCode::INVALID_PARAMETERS));
    std::vector<uint8_t> outExtraInfo;
    EXPECT_FALSE(results.GetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, outExtraInfo));
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_CustomNoReplyTimesOut, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    // hdi accepts the command but never answers: GetResult hits its wait limit
    Attributes properties = MakePropertyMode(PROPERTY_MODE_FREEZE);
    SetUint8Array(properties, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), static_cast<int32_t>(ResultCode::TIMEOUT));
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSetProperty_CustomHdiDisconnectedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes properties = MakePropertyMode(PROPERTY_MODE_FREEZE);
    SetUint8Array(properties, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    rig.executor->OnHdiDisconnect();
    Attributes results;
    EXPECT_EQ(rig.callback->OnSetProperty(properties, results), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_SEND_COMMAND), 0U);
}

// ---- OnSendData ----

HWTEST_F(FrameworkExecutorCallbackTest, OnSendData_MissingSrcRoleFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes data;
    EXPECT_EQ(rig.callback->OnSendData(TEST_SCHEDULE_ID, data), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSendData_MissingExtraInfoFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes data;
    SetInt32(data, Attributes::ATTR_SRC_ROLE, SCHEDULER);
    EXPECT_EQ(rig.callback->OnSendData(TEST_SCHEDULE_ID, data), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSendData_ExecutorReleasedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes data;
    SetInt32(data, Attributes::ATTR_SRC_ROLE, SCHEDULER);
    SetUint8Array(data, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    rig.executor.reset();
    EXPECT_EQ(rig.callback->OnSendData(TEST_SCHEDULE_ID, data), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSendData_HdiDisconnectedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes data;
    SetInt32(data, Attributes::ATTR_SRC_ROLE, SCHEDULER);
    SetUint8Array(data, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    rig.executor->OnHdiDisconnect();
    EXPECT_EQ(rig.callback->OnSendData(TEST_SCHEDULE_ID, data), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnSendData_ForwardsToHdi, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes data;
    SetInt32(data, Attributes::ATTR_SRC_ROLE, SCHEDULER);
    SetUint8Array(data, Attributes::ATTR_EXTRA_INFO, TEST_EXTRA_INFO);
    EXPECT_EQ(rig.callback->OnSendData(TEST_SCHEDULE_ID, data), Success());
    EXPECT_EQ(rig.hdi->GetLastScheduleId(), TEST_SCHEDULE_ID);
    EXPECT_EQ(rig.hdi->GetLastSrcRole(), SCHEDULER);
    EXPECT_EQ(rig.hdi->GetLastExtraInfo(), TEST_EXTRA_INFO);
}

// ---- OnGetProperty ----

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_WrongModeFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes conditions = MakePropertyMode(PROPERTY_MODE_DEL);
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_NoModeFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes conditions;
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_ExecutorReleasedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor.reset();
    Attributes conditions = MakeGetConditions({Attributes::ATTR_PIN_SUB_TYPE});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_MissingTemplateIdListFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes conditions = MakePropertyMode(PROPERTY_MODE_GET);
    SetUint32Array(conditions, Attributes::ATTR_KEY_LIST, {Attributes::ATTR_PIN_SUB_TYPE});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_GET_PROPERTY), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_MissingKeyListFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes conditions = MakePropertyMode(PROPERTY_MODE_GET);
    SetUint64Array(conditions, Attributes::ATTR_TEMPLATE_ID_LIST, {TEST_TEMPLATE_ID});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_GET_PROPERTY), 0U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_HdiFailBecomesGeneralError, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.hdi->SetResult(MockRecordIAuthExecutorHdi::CALL_GET_PROPERTY, ResultCode::INVALID_PARAMETERS);
    Attributes conditions = MakeGetConditions({Attributes::ATTR_PIN_SUB_TYPE});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), GeneralError());
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_UnknownKeyFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Attributes conditions = MakeGetConditions({Attributes::ATTR_USER_ID});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_GET_PROPERTY), 1U);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_HdiDisconnectedFail, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    rig.executor->OnHdiDisconnect();
    Attributes conditions = MakeGetConditions({Attributes::ATTR_PIN_SUB_TYPE});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), GeneralError());
    EXPECT_EQ(rig.hdi->GetCallCount(MockRecordIAuthExecutorHdi::CALL_GET_PROPERTY), 0U);
}

// The four fillers executor_unit_test.cpp never asks for.
HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_FillsEnrollProgressAndSensorInfo, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Property property = {};
    property.enrollmentProgress = "50%";
    property.sensorInfo = "test-sensor";
    rig.hdi->SetProperty(property);
    Attributes conditions = MakeGetConditions({Attributes::ATTR_ENROLL_PROGRESS, Attributes::ATTR_SENSOR_INFO});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), Success());
    std::string progress;
    EXPECT_TRUE(values.GetStringValue(Attributes::ATTR_ENROLL_PROGRESS, progress));
    EXPECT_EQ(progress, std::string("50%"));
    std::string sensorInfo;
    EXPECT_TRUE(values.GetStringValue(Attributes::ATTR_SENSOR_INFO, sensorInfo));
    EXPECT_EQ(sensorInfo, std::string("test-sensor"));
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_FillsNextFailLockoutDuration, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Property property = {};
    property.nextFailLockoutDuration = TEST_INT32_VALUE;
    rig.hdi->SetProperty(property);
    Attributes conditions = MakeGetConditions({Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), Success());
    int32_t duration = 0;
    EXPECT_TRUE(values.GetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION, duration));
    EXPECT_EQ(duration, TEST_INT32_VALUE);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_FillsCameraStatus, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Property property = {};
    property.cameraStatus = TEST_UINT32_VALUE;
    rig.hdi->SetProperty(property);
    Attributes conditions = MakeGetConditions({Attributes::ATTR_CAMERA_STATUS});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), Success());
    uint32_t cameraStatus = 0;
    EXPECT_TRUE(values.GetUint32Value(Attributes::ATTR_CAMERA_STATUS, cameraStatus));
    EXPECT_EQ(cameraStatus, TEST_UINT32_VALUE);
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_CredentialLengthZeroIsSkipped, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Property property = {};
    property.credentialLength = 0;
    rig.hdi->SetProperty(property);
    Attributes conditions = MakeGetConditions({Attributes::ATTR_CREDENTIAL_LENGTH});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), Success());
    uint32_t length = 1;
    EXPECT_FALSE(values.GetUint32Value(Attributes::ATTR_CREDENTIAL_LENGTH, length));
}

HWTEST_F(FrameworkExecutorCallbackTest, OnGetProperty_CredentialLengthNonZeroIsFilled, TestSize.Level0)
{
    auto rig = MakeRig(FACE);
    Property property = {};
    property.credentialLength = TEST_UINT32_VALUE;
    rig.hdi->SetProperty(property);
    Attributes conditions = MakeGetConditions({Attributes::ATTR_CREDENTIAL_LENGTH});
    Attributes values;
    EXPECT_EQ(rig.callback->OnGetProperty(conditions, values), Success());
    uint32_t length = 0;
    EXPECT_TRUE(values.GetUint32Value(Attributes::ATTR_CREDENTIAL_LENGTH, length));
    EXPECT_EQ(length, TEST_UINT32_VALUE);
}
} // namespace UserIam
} // namespace UserAuth
} // namespace OHOS
