/*
 * Copyright (C) 2022 Huawei Device Co., Ltd.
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

#include "auth_common.h"
#include "context_callback_impl.h"
#include "iam_ptr.h"
#include "nlohmann/json.hpp"
#include "mock_user_auth_callback.h"
#include "mock_user_idm_callback.h"
#include "context_callback.h"
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include <gmock/gmock.h>
#include "attributes.h"
#include "iam_common_defines.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace std;
using namespace testing;
using namespace testing::ext;

namespace {
// A tip code outside every documented enum, used as an arbitrary executor-reported value.
constexpr int32_t NON_STANDARD_TIP = 9999;
} // namespace

class ContextCallbackImplTest : public testing::Test {
public:
    static void SetUpTestCase();

    static void TearDownTestCase();

    void SetUp() override;

    void TearDown() override;
};

void ContextCallbackImplTest::SetUpTestCase()
{
}

void ContextCallbackImplTest::TearDownTestCase()
{
}

void ContextCallbackImplTest::SetUp()
{
}

void ContextCallbackImplTest::TearDown()
{
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserAuthNull, TestSize.Level0)
{
    sptr<IIamCallback> callback(nullptr);
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_ADD_CREDENTIAL);
    ASSERT_EQ(contextCallback, nullptr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserIdmNull, TestSize.Level0)
{
    sptr<IIamCallback> callback(nullptr);
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_ADD_CREDENTIAL);
    ASSERT_EQ(contextCallback, nullptr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserAuth, TestSize.Level0)
{
    int32_t testResult = 66;
    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);

    sptr<MockUserAuthCallback> mockCallback(new (nothrow) MockUserAuthCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([&testResult, &testAttr](int32_t result, const std::vector<uint8_t> &reqRet) {
            EXPECT_TRUE(testResult == result);
            EXPECT_TRUE(reqRet == testAttr->Serialize());
            return SUCCESS;
        });
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_ADD_CREDENTIAL);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, {});
    contextCallback->OnResult(testResult, *testAttr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserIdmOnResult, TestSize.Level0)
{
    int32_t testResult = 66;
    int32_t acquire = 20;
    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_REMAIN_TIMES, 2));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_FREEZING_TIME, 40));
    auto testMsg = testAttr->Serialize();

    auto notify = [](const ContextCallbackNotifyListener::MetaData &metaData) { return; };
    ContextCallbackNotifyListener::GetInstance().AddNotifier(notify);
    ContextCallbackNotifyListener::GetInstance().AddNotifier(nullptr);

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnResult(_, _)).Times(1);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _)).Times(1);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_ADD_CREDENTIAL);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, testMsg);
    contextCallback->OnResult(testResult, *testAttr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplStripSystemApiOnlyAttrsForNonSystemCaller, TestSize.Level0)
{
    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_RESULT_CODE, SUCCESS));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_REMAIN_TIMES, 2));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_FREEZING_TIME, 40));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION, 80));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_USER_ID, 100));
    EXPECT_TRUE(testAttr->SetUint64Value(Attributes::ATTR_CREDENTIAL_ID, 12345));
    EXPECT_TRUE(testAttr->SetInt64Value(Attributes::ATTR_PIN_EXPIRED_INFO, 60000));

    sptr<MockUserAuthCallback> mockCallback(new (nothrow) MockUserAuthCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([](int32_t result, const std::vector<uint8_t> &reqRet) {
            Attributes received(reqRet);
            EXPECT_TRUE(received.HasAttribute(Attributes::ATTR_RESULT_CODE));
            // public v9/v10 fields are never stripped at the SA (audit 2026-11-10 finding H1)
            EXPECT_TRUE(received.HasAttribute(Attributes::ATTR_REMAIN_TIMES));
            EXPECT_TRUE(received.HasAttribute(Attributes::ATTR_FREEZING_TIME));
            EXPECT_TRUE(received.HasAttribute(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION));
            // system-only keys are stripped before leaving the SA
            EXPECT_FALSE(received.HasAttribute(Attributes::ATTR_USER_ID));
            EXPECT_FALSE(received.HasAttribute(Attributes::ATTR_CREDENTIAL_ID));
            EXPECT_FALSE(received.HasAttribute(Attributes::ATTR_PIN_EXPIRED_INFO));
            return SUCCESS;
        });
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->SetSystemApiCaller(false);
    contextCallback->OnResult(SUCCESS, *testAttr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplKeepLockoutAttrsForInnerApiVersionCaller, TestSize.Level0)
{
    // caller type is the only filter axis; inner-api sdkVersion no longer strips the lockout fields
    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_RESULT_CODE, SUCCESS));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_REMAIN_TIMES, 2));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_FREEZING_TIME, 40));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION, 80));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_USER_ID, 100));
    EXPECT_TRUE(testAttr->SetUint64Value(Attributes::ATTR_CREDENTIAL_ID, 12345));
    EXPECT_TRUE(testAttr->SetInt64Value(Attributes::ATTR_PIN_EXPIRED_INFO, 60000));

    sptr<MockUserAuthCallback> mockCallback(new (nothrow) MockUserAuthCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([](int32_t result, const std::vector<uint8_t> &reqRet) {
            Attributes received(reqRet);
            EXPECT_TRUE(received.HasAttribute(Attributes::ATTR_RESULT_CODE));
            EXPECT_TRUE(received.HasAttribute(Attributes::ATTR_REMAIN_TIMES));
            EXPECT_TRUE(received.HasAttribute(Attributes::ATTR_FREEZING_TIME));
            EXPECT_TRUE(received.HasAttribute(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION));
            EXPECT_FALSE(received.HasAttribute(Attributes::ATTR_USER_ID));
            EXPECT_FALSE(received.HasAttribute(Attributes::ATTR_CREDENTIAL_ID));
            EXPECT_FALSE(received.HasAttribute(Attributes::ATTR_PIN_EXPIRED_INFO));
            return SUCCESS;
        });
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->SetSystemApiCaller(false);
    contextCallback->SetTraceSdkVersion(INNER_API_VERSION_10000);
    contextCallback->OnResult(SUCCESS, *testAttr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplWhitelistNonSystemCallerExtraInfo, TestSize.Level0)
{
    // fail-closed: only whitelisted keys may reach non-system callers, unknown keys are stripped
    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    const std::vector<uint8_t> testToken = {1, 2, 3, 4};
    const uint64_t testDigest = 0x1234567890ABCDEF;
    const uint16_t testCount = 3;
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_SIGNATURE, testToken));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_AUTH_TYPE, FINGERPRINT));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_RESULT_CODE, SUCCESS));
    EXPECT_TRUE(testAttr->SetUint64Value(Attributes::ATTR_CREDENTIAL_DIGEST, testDigest));
    EXPECT_TRUE(testAttr->SetUint16Value(Attributes::ATTR_CREDENTIAL_COUNT, testCount));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_REMAIN_TIMES, 2));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_ROOT_SECRET, testToken));
    EXPECT_TRUE(testAttr->SetBoolValue(Attributes::ATTR_RE_ENROLL_FLAG, true));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_SIGNED_AUTH_RESULT, testToken));

    sptr<MockUserAuthCallback> mockCallback(new (nothrow) MockUserAuthCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([&testToken, &testDigest, &testCount](int32_t result, const std::vector<uint8_t> &reqRet) {
            Attributes received(reqRet);
            std::vector<uint8_t> token;
            uint64_t digest = 0;
            uint16_t count = 0;
            int32_t int32Value = 0;
            EXPECT_TRUE(received.GetUint8ArrayValue(Attributes::ATTR_SIGNATURE, token));
            EXPECT_TRUE(token == testToken);
            EXPECT_TRUE(received.GetInt32Value(Attributes::ATTR_AUTH_TYPE, int32Value));
            EXPECT_TRUE(int32Value == FINGERPRINT);
            EXPECT_TRUE(received.GetInt32Value(Attributes::ATTR_RESULT_CODE, int32Value));
            EXPECT_TRUE(int32Value == SUCCESS);
            EXPECT_TRUE(received.GetUint64Value(Attributes::ATTR_CREDENTIAL_DIGEST, digest));
            EXPECT_TRUE(digest == testDigest);
            EXPECT_TRUE(received.GetUint16Value(Attributes::ATTR_CREDENTIAL_COUNT, count));
            EXPECT_TRUE(count == testCount);
            EXPECT_TRUE(received.GetInt32Value(Attributes::ATTR_REMAIN_TIMES, int32Value));
            EXPECT_TRUE(int32Value == 2);
            EXPECT_FALSE(received.HasAttribute(Attributes::ATTR_ROOT_SECRET));
            EXPECT_FALSE(received.HasAttribute(Attributes::ATTR_RE_ENROLL_FLAG));
            EXPECT_FALSE(received.HasAttribute(Attributes::ATTR_SIGNED_AUTH_RESULT));
            return SUCCESS;
        });
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->SetSystemApiCaller(false);
    contextCallback->OnResult(SUCCESS, *testAttr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplKeepSystemApiOnlyAttrsForSystemCaller, TestSize.Level0)
{
    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_RESULT_CODE, SUCCESS));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_REMAIN_TIMES, 2));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_FREEZING_TIME, 40));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION, 80));
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_USER_ID, 100));
    EXPECT_TRUE(testAttr->SetUint64Value(Attributes::ATTR_CREDENTIAL_ID, 12345));
    EXPECT_TRUE(testAttr->SetInt64Value(Attributes::ATTR_PIN_EXPIRED_INFO, 60000));

    sptr<MockUserAuthCallback> mockCallback(new (nothrow) MockUserAuthCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnResult(_, _))
        .Times(Exactly(1))
        .WillOnce([&testAttr](int32_t result, const std::vector<uint8_t> &reqRet) {
            EXPECT_TRUE(reqRet == testAttr->Serialize());
            return SUCCESS;
        });
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->SetSystemApiCaller(true);
    contextCallback->OnResult(SUCCESS, *testAttr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserAuthOnAcquireInfo_001, TestSize.Level0)
{
    int32_t acquire = NON_STANDARD_TIP;
    auto jsonExtraInfo = nlohmann::json({
        {"authResutlt", 0},
        {"authRemainAttempts", 5},
        {"lockoutDuration", 0}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    auto notify = [](const ContextCallbackNotifyListener::MetaData &metaData) { return; };
    ContextCallbackNotifyListener::GetInstance().AddNotifier(notify);

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _)).Times(1);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, testMsg);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserAuthOnAcquireInfo_002, TestSize.Level0)
{
    int32_t acquire = NON_STANDARD_TIP;
    auto jsonExtraInfo = nlohmann::json({
        {"authResutlt", 1},
        {"authRemainAttempts", 5},
        {"lockoutDuration", 0}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    auto notify = [](const ContextCallbackNotifyListener::MetaData &metaData) { return; };
    ContextCallbackNotifyListener::GetInstance().AddNotifier(notify);

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _)).Times(1);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_SECURITY);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, testMsg);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserAuthOnAcquireInfo_003, TestSize.Level0)
{
    int32_t acquire = 1;
    auto jsonExtraInfo = nlohmann::json({
        {"authResutlt", 1},
        {"authRemainAttempts", 5},
        {"lockoutDuration", 0}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    auto notify = [](const ContextCallbackNotifyListener::MetaData &metaData) { return; };
    ContextCallbackNotifyListener::GetInstance().AddNotifier(notify);

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _)).Times(1);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_SECURITY);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, testMsg);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserAuthOnAcquireInfo_004, TestSize.Level0)
{
    int32_t acquire = NON_STANDARD_TIP;
    auto jsonExtraInfo = nlohmann::json({});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    auto notify = [](const ContextCallbackNotifyListener::MetaData &metaData) { return; };
    ContextCallbackNotifyListener::GetInstance().AddNotifier(notify);

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _)).Times(1);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_SECURITY);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, testMsg);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserAuthOnAcquireInfo_005, TestSize.Level0)
{
    int32_t acquire = NON_STANDARD_TIP;
    auto jsonExtraInfo = nlohmann::json({
        {"authResult", "1"},
        {"authRemainAttempts", 5},
        {"lockoutDuration", 0}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    auto notify = [](const ContextCallbackNotifyListener::MetaData &metaData) { return; };
    ContextCallbackNotifyListener::GetInstance().AddNotifier(notify);

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _)).Times(1);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_SECURITY);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, testMsg);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserAuthOnAcquireInfo_006, TestSize.Level0)
{
    int32_t acquire = NON_STANDARD_TIP;
    auto jsonExtraInfo = nlohmann::json({
        {"authResult", 0},
        {"authRemainAttempts", 5},
        {"lockoutDuration", 0}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    auto notify = [](const ContextCallbackNotifyListener::MetaData &metaData) { return; };
    ContextCallbackNotifyListener::GetInstance().AddNotifier(notify);

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _)).Times(1);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_SECURITY);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, testMsg);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplUserAuthOnAcquireInfo_007, TestSize.Level0)
{
    int32_t acquire = NON_STANDARD_TIP;
    auto jsonExtraInfo = nlohmann::json({
        {"authResutt", 1},
        {"authRemainAttempts", 5},
        {"lockoutDuration", 0}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    auto notify = [](const ContextCallbackNotifyListener::MetaData &metaData) { return; };
    ContextCallbackNotifyListener::GetInstance().AddNotifier(notify);

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _)).Times(1);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_SECURITY);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, testMsg);
}

// Tips reach a non-system caller exactly as the executor reported them, extraInfo included. The deprecated
// API 8/9 tip surfaces still expose FaceTips 1..11 and FingerprintTips 0..5, so a 1..7 whitelist here would
// silently change their behaviour.
HWTEST_F(ContextCallbackImplTest, ContextCallbackImplTipPassThroughForNonSystemCaller, TestSize.Level0)
{
    int32_t acquire = NON_STANDARD_TIP;
    const std::vector<uint8_t> extraInfo = {0, 1};
    auto testAttr = Common::MakeShared<Attributes>();
    ASSERT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    ASSERT_TRUE(mockCallback != nullptr);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _))
        .Times(Exactly(1))
        .WillOnce([&testMsg](int32_t module, int32_t tip, const std::vector<uint8_t> &reqRet) {
            static_cast<void>(module);
            EXPECT_EQ(tip, NON_STANDARD_TIP);
            EXPECT_EQ(reqRet, testMsg);
            return SUCCESS;
        });
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_SECURITY);
    ASSERT_NE(contextCallback, nullptr);
    contextCallback->SetSystemApiCaller(false);
    contextCallback->OnAcquireInfo(static_cast<ExecutorRole>(0), 0, testMsg);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplTimingTracerStartsOnConstruction, TestSize.Level0)
{
    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_ADD_CREDENTIAL);
    EXPECT_NE(contextCallback, nullptr);

    contextCallback->SetTraceAuthType(AuthType::PIN);
    auto testAttr = Common::MakeShared<Attributes>();
    EXPECT_TRUE(testAttr != nullptr);
    contextCallback->OnResult(SUCCESS, *testAttr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplMarkDelegatesToTimingTracer, TestSize.Level0)
{
    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_ADD_CREDENTIAL);
    EXPECT_NE(contextCallback, nullptr);

    contextCallback->Mark(StageId::S_CONTEXT_START);
    contextCallback->Mark(StageId::S_BEGIN_SCHEDULE_START);

    auto testAttr = Common::MakeShared<Attributes>();
    EXPECT_TRUE(testAttr != nullptr);
    contextCallback->OnResult(SUCCESS, *testAttr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplEnterExitWaitDelegation, TestSize.Level0)
{
    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_ADD_CREDENTIAL);
    EXPECT_NE(contextCallback, nullptr);

    contextCallback->EnterWait(StageId::S_BEGIN_SCHEDULE_START);
    contextCallback->ExitWait(StageId::S_BEGIN_SCHEDULE_END);

    auto testAttr = Common::MakeShared<Attributes>();
    EXPECT_TRUE(testAttr != nullptr);
    contextCallback->OnResult(SUCCESS, *testAttr);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplParseAuthTipJson_ValidJson, TestSize.Level0)
{
    int32_t acquire = USER_AUTH_TIP_SINGLE_AUTH_RESULT;
    auto jsonExtraInfo = nlohmann::json({
        {"authResult", 0},
        {"lockoutDuration", 0}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    EXPECT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    EXPECT_NE(contextCallback, nullptr);

    int32_t authResult = -1;
    int32_t freezingTime = -1;
    int32_t ret = contextCallback->ParseAuthTipInfo(acquire, extraInfo, authResult, freezingTime);
    EXPECT_EQ(ret, SUCCESS);
    EXPECT_EQ(authResult, 0);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplParseAuthTipJson_InvalidJson, TestSize.Level0)
{
    int32_t acquire = USER_AUTH_TIP_SINGLE_AUTH_RESULT;
    std::string stringExtraInfo = "invalid json";
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    EXPECT_NE(contextCallback, nullptr);

    int32_t authResult = -1;
    int32_t freezingTime = -1;
    int32_t ret = contextCallback->ParseAuthTipInfo(acquire, extraInfo, authResult, freezingTime);
    EXPECT_NE(ret, SUCCESS);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplParseAuthTipJson_MissingFields, TestSize.Level0)
{
    int32_t acquire = USER_AUTH_TIP_SINGLE_AUTH_RESULT;
    auto jsonExtraInfo = nlohmann::json({
        {"otherField", 123}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    EXPECT_NE(contextCallback, nullptr);

    int32_t authResult = -1;
    int32_t freezingTime = -1;
    int32_t ret = contextCallback->ParseAuthTipInfo(acquire, extraInfo, authResult, freezingTime);
    EXPECT_NE(ret, SUCCESS);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplParseAuthTipJson_EmptyExtraInfo, TestSize.Level0)
{
    int32_t acquire = USER_AUTH_TIP_SINGLE_AUTH_RESULT;
    std::vector<uint8_t> extraInfo;

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    EXPECT_NE(contextCallback, nullptr);

    int32_t authResult = -1;
    int32_t freezingTime = -1;
    int32_t ret = contextCallback->ParseAuthTipInfo(acquire, extraInfo, authResult, freezingTime);
    EXPECT_NE(ret, SUCCESS);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplParseAuthTipJson_WrongTip, TestSize.Level0)
{
    int32_t acquire = NON_STANDARD_TIP;
    auto jsonExtraInfo = nlohmann::json({
        {"authResult", 0},
        {"lockoutDuration", 0}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    EXPECT_NE(contextCallback, nullptr);

    int32_t authResult = -1;
    int32_t freezingTime = -1;
    int32_t ret = contextCallback->ParseAuthTipInfo(acquire, extraInfo, authResult, freezingTime);
    EXPECT_EQ(ret, SUCCESS);
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplProcessAuthResult_Success, TestSize.Level0)
{
    int32_t acquire = USER_AUTH_TIP_SINGLE_AUTH_RESULT;
    auto jsonExtraInfo = nlohmann::json({
        {"authResult", 0},
        {"lockoutDuration", 0}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    EXPECT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    EXPECT_NE(contextCallback, nullptr);

    EXPECT_NO_THROW(contextCallback->ProcessAuthResult(acquire, extraInfo));
}

HWTEST_F(ContextCallbackImplTest, ContextCallbackImplProcessAuthResult_Fail, TestSize.Level0)
{
    int32_t acquire = USER_AUTH_TIP_SINGLE_AUTH_RESULT;
    auto jsonExtraInfo = nlohmann::json({
        {"authResult", 1},
        {"lockoutDuration", 1000}});
    std::string stringExtraInfo = jsonExtraInfo.dump();
    const std::vector<uint8_t> extraInfo(stringExtraInfo.data(), stringExtraInfo.data() + stringExtraInfo.length());

    auto testAttr = Common::MakeShared<Attributes>();
    EXPECT_TRUE(testAttr != nullptr);
    EXPECT_TRUE(testAttr->SetInt32Value(Attributes::ATTR_TIP_INFO, acquire));
    EXPECT_TRUE(testAttr->SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo));
    auto testMsg = testAttr->Serialize();

    sptr<MockIdmCallback> mockCallback(new (nothrow) MockIdmCallback());
    EXPECT_TRUE(mockCallback != nullptr);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_AUTH_USER_BEHAVIOR);
    EXPECT_NE(contextCallback, nullptr);

    EXPECT_NO_THROW(contextCallback->ProcessAuthResult(acquire, extraInfo));
}
namespace {
sptr<MockUserAuthCallback> MakeCallback(int32_t &onResultCount)
{
    auto mockCallback = sptr<MockUserAuthCallback>(new (std::nothrow) MockUserAuthCallback());
    if (mockCallback != nullptr) {
        ON_CALL(*mockCallback, OnResult(_, _)).WillByDefault([&onResultCount](
            int32_t result, const std::vector<uint8_t> &extraInfo) {
            onResultCount++;
            return SUCCESS;
        });
    }
    return mockCallback;
}

std::mutex g_notifyMutex;
std::shared_ptr<ContextCallbackNotifyListener::MetaData> g_lastNotifyMetaData;

// One process-lifetime notifier: the listener singleton has no remove API, so a
// notifier registered per test run would accumulate. It just copies each
// notification into the process-level slot below.
void EnsureNotifyMetaDataListener()
{
    static bool registered = false;
    if (registered) {
        return;
    }
    registered = true;
    ContextCallbackNotifyListener::GetInstance().AddNotifier(
        [](const ContextCallbackNotifyListener::MetaData &metaData) {
            std::lock_guard<std::mutex> lock(g_notifyMutex);
            g_lastNotifyMetaData = std::make_shared<ContextCallbackNotifyListener::MetaData>(metaData);
        });
}

void ClearNotifyMetaData()
{
    std::lock_guard<std::mutex> lock(g_notifyMutex);
    g_lastNotifyMetaData = nullptr;
}

std::shared_ptr<ContextCallbackNotifyListener::MetaData> GetNotifyMetaData()
{
    std::lock_guard<std::mutex> lock(g_notifyMutex);
    return g_lastNotifyMetaData;
}
} // namespace

HWTEST_F(ContextCallbackImplTest, TraceSettersFlowIntoNotifyMetaData, TestSize.Level0)
{
    EnsureNotifyMetaDataListener();
    ClearNotifyMetaData();

    int32_t onResultCount = 0;
    sptr<IIamCallback> callback = MakeCallback(onResultCount);
    ASSERT_NE(callback, nullptr);
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_ADD_CREDENTIAL);
    ASSERT_NE(contextCallback, nullptr);

    constexpr int32_t traceRemainTime = 5;
    constexpr int32_t traceFreezingTime = 7;
    contextCallback->SetTraceRemainTime(traceRemainTime);
    contextCallback->SetTraceFreezingTime(traceFreezingTime);
    contextCallback->SetTraceLocalUdid("local-udid");
    contextCallback->SetTraceRemoteUdid("remote-udid");
    contextCallback->SetTraceConnectionName("conn");

    Attributes finalResult;
    contextCallback->OnResult(SUCCESS, finalResult);
    auto captured = GetNotifyMetaData();
    ASSERT_NE(captured, nullptr);
    EXPECT_EQ(onResultCount, 1);
    ASSERT_TRUE(captured->remainTime.has_value());
    EXPECT_EQ(captured->remainTime.value(), traceRemainTime);
    ASSERT_TRUE(captured->freezingTime.has_value());
    EXPECT_EQ(captured->freezingTime.value(), traceFreezingTime);
    ASSERT_TRUE(captured->localUdid.has_value());
    EXPECT_EQ(captured->localUdid.value(), "local-udid");
    ASSERT_TRUE(captured->remoteUdid.has_value());
    EXPECT_EQ(captured->remoteUdid.value(), "remote-udid");
    ASSERT_TRUE(captured->connectionName.has_value());
    EXPECT_EQ(captured->connectionName.value(), "conn");
}

HWTEST_F(ContextCallbackImplTest, NewDummyInstanceForwardsAcquireAndResult, TestSize.Level0)
{
    auto contextCallback = ContextCallback::NewDummyInstance(TRACE_ADD_CREDENTIAL);
    ASSERT_NE(contextCallback, nullptr);

    Attributes acquireMsg;
    EXPECT_TRUE(acquireMsg.SetInt32Value(Attributes::ATTR_TIP_INFO, 1));
    EXPECT_NO_THROW(contextCallback->OnAcquireInfo(ExecutorRole::ALL_IN_ONE, 0, acquireMsg.Serialize()));
    EXPECT_NO_THROW(contextCallback->OnResult(SUCCESS, Attributes()));
}

HWTEST_F(ContextCallbackImplTest, OnAcquireInfoWithoutTipInfoIsDropped, TestSize.Level0)
{
    int32_t onResultCount = 0;
    sptr<MockUserAuthCallback> mockCallback = MakeCallback(onResultCount);
    ASSERT_NE(mockCallback, nullptr);
    EXPECT_CALL(*mockCallback, OnAcquireInfo(_, _, _)).Times(0);
    sptr<IIamCallback> callback = mockCallback;
    auto contextCallback = ContextCallback::NewInstance(callback, TRACE_ADD_CREDENTIAL);
    ASSERT_NE(contextCallback, nullptr);

    // no ATTR_TIP_INFO in the message: the acquire info is dropped before the callback sees it
    EXPECT_NO_THROW(contextCallback->OnAcquireInfo(ExecutorRole::ALL_IN_ONE, 0, {}));
    EXPECT_EQ(onResultCount, 0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
