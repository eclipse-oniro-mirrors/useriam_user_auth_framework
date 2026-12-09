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
#include <gmock/gmock.h>
#include <memory>
#include <new>
#include <vector>

#include "event_listener_callback_service.h"
#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "mock_ipc_client_utils.h"
#include "mock_remote_object.h"
#include "mock_user_auth_client_callback.h"
#include "mock_user_idm_client_callback.h"
#include <string>
#include "auth_common.h"
#include "system_ability_definition.h"
#include "system_ability_status_change_stub.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;

namespace {
constexpr int32_t SEND_ERROR = 12345;
using RequestCounter = std::shared_ptr<int32_t>;

// What the fake remote answers to the dispatcher request.
struct RemoteBehaviour {
    // first int32 written to the reply: what the service returns for the (un)registration
    int32_t replyCode = SUCCESS;
    // what SendRequest itself returns; not NO_ERROR models a failed transaction
    int32_t sendResult = OHOS::NO_ERROR;
};

sptr<MockRemoteObject> MakeRemoteObject(const RemoteBehaviour &behaviour, const RequestCounter &requestCount)
{
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ON_CALL(*obj, IsProxyObject()).WillByDefault(Return(true));
    ON_CALL(*obj, SendRequest(_, _, _, _))
        .WillByDefault([behaviour, requestCount](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            (void)code;
            (void)data;
            (void)option;
            ++(*requestCount);
            if (behaviour.sendResult != OHOS::NO_ERROR) {
                return behaviour.sendResult;
            }
            reply.WriteInt32(behaviour.replyCode);
            return OHOS::NO_ERROR;
        });
    return obj;
}
} // namespace

class EventListenerCallbackManagerTest : public testing::Test {
protected:
    void SetUp() override
    {
        IpcClientUtils::ResetObj();
        ClearAllListeners();
    }

    void TearDown() override
    {
        IpcClientUtils::ResetObj();
        ClearAllListeners();
    }

    // The managers are singletons: nothing a test registered may survive it.
    static void ClearAllListeners()
    {
        EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance().eventListenerMap_.clear();
        EventListenerCallbackManager<CredChangeEventListener>::GetInstance().eventListenerMap_.clear();
    }
};

HWTEST_F(EventListenerCallbackManagerTest, RegisterListenerWithNullListenerFails, TestSize.Level0)
{
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({AuthType::PIN}, nullptr), INVALID_PARAMETERS);
    EXPECT_EQ(manager.UnRegisterListener(nullptr), INVALID_PARAMETERS);
    EXPECT_FALSE(manager.IsExistEventListener());
}

HWTEST_F(EventListenerCallbackManagerTest, RegisterListenerWithoutRemoteFails, TestSize.Level0)
{
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({AuthType::PIN}, listener), GENERAL_ERROR);
    EXPECT_FALSE(manager.IsExistEventListener());
    EXPECT_TRUE(manager.GetEventListenerSet(AuthType::PIN).empty());
}

HWTEST_F(EventListenerCallbackManagerTest, RegisterListenerWhenSendRequestFails, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, SEND_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({AuthType::PIN}, listener), SEND_ERROR);
    EXPECT_EQ(*requestCount, 1);
    EXPECT_FALSE(manager.IsExistEventListener());
}

HWTEST_F(EventListenerCallbackManagerTest, RegisterListenerWhenServiceRejects, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({INVALID_PARAMETERS, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({AuthType::PIN}, listener), INVALID_PARAMETERS);
    EXPECT_FALSE(manager.IsExistEventListener());
}

HWTEST_F(EventListenerCallbackManagerTest, RegisterListenerAddsListenerForEveryAuthType, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({AuthType::PIN, AuthType::FACE}, listener), SUCCESS);
    EXPECT_EQ(*requestCount, 1);
    EXPECT_TRUE(manager.IsExistEventListener());
    EXPECT_EQ(manager.GetEventListenerSet(AuthType::PIN).count(listener), 1u);
    EXPECT_EQ(manager.GetEventListenerSet(AuthType::FACE).count(listener), 1u);
    EXPECT_TRUE(manager.GetEventListenerSet(AuthType::FINGERPRINT).empty());
}

HWTEST_F(EventListenerCallbackManagerTest, RegisterSecondListenerSkipsDispatcher, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto first = Common::MakeShared<MockAuthSuccessEventListener>();
    auto second = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    ASSERT_EQ(manager.RegisterListener({AuthType::PIN}, first), SUCCESS);
    EXPECT_EQ(manager.RegisterListener({AuthType::FACE}, second), SUCCESS);
    EXPECT_EQ(*requestCount, 1);
    EXPECT_EQ(manager.GetEventListenerSet(AuthType::FACE).count(second), 1u);
    EXPECT_TRUE(manager.GetEventListenerSet(AuthType::FACE).count(first) == 0u);
}

HWTEST_F(EventListenerCallbackManagerTest, RegisterSameListenerTwiceKeepsOneEntry, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    ASSERT_EQ(manager.RegisterListener({AuthType::PIN}, listener), SUCCESS);
    EXPECT_EQ(manager.RegisterListener({AuthType::PIN}, listener), SUCCESS);
    EXPECT_EQ(manager.GetEventListenerSet(AuthType::PIN).size(), 1u);
}

HWTEST_F(EventListenerCallbackManagerTest, RegisterListenerWithoutAuthTypesKeepsNoListener, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({}, listener), SUCCESS);
    EXPECT_EQ(*requestCount, 1);
    EXPECT_FALSE(manager.IsExistEventListener());
    EXPECT_TRUE(manager.GetEventListenerSet(AuthType::PIN).empty());
}

HWTEST_F(EventListenerCallbackManagerTest, RegisterListenerWithEmptyAuthTypesWhenSendRequestFails, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, SEND_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({}, listener), SEND_ERROR);
    EXPECT_FALSE(manager.IsExistEventListener());
}

HWTEST_F(EventListenerCallbackManagerTest, UnRegisterListenerWithoutRemoteFailsAfterClearingListener, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    ASSERT_EQ(manager.RegisterListener({AuthType::PIN}, listener), SUCCESS);
    IpcClientUtils::ResetObj();
    EXPECT_EQ(manager.UnRegisterListener(listener), GENERAL_ERROR);
    EXPECT_FALSE(manager.IsExistEventListener());
    EXPECT_TRUE(manager.GetEventListenerSet(AuthType::PIN).empty());
}

HWTEST_F(EventListenerCallbackManagerTest, UnRegisterListenerWhenSendRequestFails, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, SEND_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    ASSERT_EQ(manager.RegisterListener({AuthType::PIN}, listener), SEND_ERROR);
    EXPECT_EQ(manager.UnRegisterListener(listener), SEND_ERROR);
    EXPECT_EQ(*requestCount, 2);
    EXPECT_FALSE(manager.IsExistEventListener());
}

HWTEST_F(EventListenerCallbackManagerTest, UnRegisterListenerWhenServiceRejects, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({GENERAL_ERROR, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    EXPECT_EQ(manager.UnRegisterListener(listener), GENERAL_ERROR);
    EXPECT_EQ(*requestCount, 1);
}

HWTEST_F(EventListenerCallbackManagerTest, UnRegisterListenerWhileOthersRemainSkipsDispatcher, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto first = Common::MakeShared<MockAuthSuccessEventListener>();
    auto second = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    ASSERT_EQ(manager.RegisterListener({AuthType::PIN}, first), SUCCESS);
    ASSERT_EQ(manager.RegisterListener({AuthType::FACE}, second), SUCCESS);
    EXPECT_EQ(manager.UnRegisterListener(first), SUCCESS);
    EXPECT_EQ(*requestCount, 1);
    EXPECT_TRUE(manager.IsExistEventListener());
    EXPECT_EQ(manager.GetEventListenerSet(AuthType::FACE).count(second), 1u);
    EXPECT_TRUE(manager.GetEventListenerSet(AuthType::PIN).empty());
}

HWTEST_F(EventListenerCallbackManagerTest, UnRegisterListenerKeepsOtherListenerOfSameAuthType, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto first = Common::MakeShared<MockAuthSuccessEventListener>();
    auto second = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    ASSERT_EQ(manager.RegisterListener({AuthType::PIN}, first), SUCCESS);
    ASSERT_EQ(manager.RegisterListener({AuthType::PIN}, second), SUCCESS);
    EXPECT_EQ(manager.UnRegisterListener(first), SUCCESS);
    EXPECT_EQ(manager.GetEventListenerSet(AuthType::PIN).size(), 1u);
    EXPECT_EQ(manager.GetEventListenerSet(AuthType::PIN).count(second), 1u);
}

HWTEST_F(EventListenerCallbackManagerTest, UnRegisterLastListenerRemovesAuthTypeEntry, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    ASSERT_EQ(manager.RegisterListener({AuthType::PIN}, listener), SUCCESS);
    ASSERT_EQ(manager.UnRegisterListener(listener), SUCCESS);
    ASSERT_EQ(manager.RegisterListener({AuthType::PIN}, listener), SUCCESS);
    EXPECT_EQ(*requestCount, 3);
    EXPECT_EQ(manager.GetEventListenerSet(AuthType::PIN).count(listener), 1u);
}

HWTEST_F(EventListenerCallbackManagerTest, GetEventListenerSetOfUnknownAuthTypeIsEmpty, TestSize.Level0)
{
    auto &manager = EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance();
    EXPECT_TRUE(manager.GetEventListenerSet(AuthType::FACE).empty());
}

HWTEST_F(EventListenerCallbackManagerTest, CredChangeListenerRegisterAndUnregisterSucceed, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockCredChangeEventListener>();
    auto &manager = EventListenerCallbackManager<CredChangeEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({AuthType::PIN}, listener), SUCCESS);
    EXPECT_TRUE(manager.IsExistEventListener());
    EXPECT_EQ(manager.GetEventListenerSet(AuthType::PIN).count(listener), 1u);
    EXPECT_EQ(manager.UnRegisterListener(listener), SUCCESS);
    EXPECT_EQ(*requestCount, 2);
    EXPECT_FALSE(manager.IsExistEventListener());
}

HWTEST_F(EventListenerCallbackManagerTest, CredChangeListenerRegisterWhenServiceRejects, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({GENERAL_ERROR, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockCredChangeEventListener>();
    auto &manager = EventListenerCallbackManager<CredChangeEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({AuthType::PIN}, listener), GENERAL_ERROR);
    EXPECT_FALSE(manager.IsExistEventListener());
}

HWTEST_F(EventListenerCallbackManagerTest, CredChangeListenerUnregisterWhenServiceRejects, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({INVALID_PARAMETERS, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockCredChangeEventListener>();
    auto &manager = EventListenerCallbackManager<CredChangeEventListener>::GetInstance();
    EXPECT_EQ(manager.UnRegisterListener(listener), INVALID_PARAMETERS);
    EXPECT_EQ(*requestCount, 1);
}

HWTEST_F(EventListenerCallbackManagerTest, CredChangeListenerRegisterWhenSendRequestFails, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, SEND_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockCredChangeEventListener>();
    auto &manager = EventListenerCallbackManager<CredChangeEventListener>::GetInstance();
    EXPECT_EQ(manager.RegisterListener({AuthType::PIN}, listener), SEND_ERROR);
    EXPECT_EQ(manager.UnRegisterListener(listener), SEND_ERROR);
    EXPECT_FALSE(manager.IsExistEventListener());
}

HWTEST_F(EventListenerCallbackManagerTest, ManagersOfDifferentListenerKindsAreIndependent, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    ASSERT_EQ(EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance().RegisterListener(
        {AuthType::PIN}, listener), SUCCESS);
    EXPECT_TRUE(EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance().IsExistEventListener());
    EXPECT_FALSE(EventListenerCallbackManager<CredChangeEventListener>::GetInstance().IsExistEventListener());
}

// Mirrors the file-local listener template in event_listener_callback_manager.cpp
// (same external symbols), so the SA add/remove handling can be driven directly.
template<typename T>
class IamServiceListener : public SystemAbilityStatusChangeStub {
public:
    void OnAddSystemAbility(int32_t systemAbilityId, const std::string &deviceId) override;
    void OnRemoveSystemAbility(int32_t systemAbilityId, const std::string &deviceId) override;
    IamServiceListener() = default;
    ~IamServiceListener() override = default;
};

namespace {
constexpr int32_t USER_AUTH_SA_ID = SUBSYS_USERIAM_SYS_ABILITY_USERAUTH;
constexpr int32_t USER_IDM_SA_ID = SUBSYS_USERIAM_SYS_ABILITY_USERIDM;

sptr<MockRemoteObject> MakeRejectingRemoteObject(int32_t replyCode)
{
    sptr<MockRemoteObject> obj(new (std::nothrow) MockRemoteObject());
    ON_CALL(*obj, IsProxyObject()).WillByDefault(Return(true));
    ON_CALL(*obj, SendRequest(_, _, _, _))
        .WillByDefault([replyCode](uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option) {
            (void)code;
            (void)data;
            (void)option;
            reply.WriteInt32(replyCode);
            return OHOS::NO_ERROR;
        });
    return obj;
}
} // namespace

HWTEST_F(EventListenerCallbackManagerTest, AuthSuccessListenerIgnoresForeignSaAndEmptyState, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    IamServiceListener<AuthSuccessEventListener> listener;
    listener.OnAddSystemAbility(USER_AUTH_SA_ID + 1, "device");
    listener.OnRemoveSystemAbility(USER_AUTH_SA_ID + 1, "device");

    // Right SA id but no listener registered: add/remove short-circuit.
    listener.OnAddSystemAbility(USER_AUTH_SA_ID, "device");
    listener.OnRemoveSystemAbility(USER_AUTH_SA_ID, "device");
    EXPECT_EQ(*requestCount, 0);
}

HWTEST_F(EventListenerCallbackManagerTest, CredSuccessListenerIgnoresForeignSaAndEmptyState, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));
    IamServiceListener<CredChangeEventListener> listener;
    listener.OnAddSystemAbility(USER_IDM_SA_ID + 1, "device");
    listener.OnRemoveSystemAbility(USER_IDM_SA_ID + 1, "device");
    listener.OnAddSystemAbility(USER_IDM_SA_ID, "device");
    listener.OnRemoveSystemAbility(USER_IDM_SA_ID, "device");
    EXPECT_EQ(*requestCount, 0);
}

HWTEST_F(EventListenerCallbackManagerTest, AuthSuccessListenerRedistributesOnServiceAdd, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));

    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    ASSERT_NE(listener, nullptr);
    EXPECT_EQ(EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance().RegisterListener(
        {AuthType::PIN}, listener), SUCCESS);
    ASSERT_EQ(*requestCount, 1);

    IamServiceListener<AuthSuccessEventListener> saListener;
    const int32_t countBeforeRedistribute = *requestCount;
    saListener.OnAddSystemAbility(USER_AUTH_SA_ID, "device");
    EXPECT_EQ(*requestCount, countBeforeRedistribute + 1);
    saListener.OnRemoveSystemAbility(USER_AUTH_SA_ID, "device");
    EXPECT_EQ(*requestCount, countBeforeRedistribute + 1);
}

HWTEST_F(EventListenerCallbackManagerTest, CredSuccessListenerRedistributesOnServiceAdd, TestSize.Level0)
{
    auto requestCount = std::make_shared<int32_t>(0);
    IpcClientUtils::SetObj(MakeRemoteObject({SUCCESS, OHOS::NO_ERROR}, requestCount));

    auto listener = Common::MakeShared<MockCredChangeEventListener>();
    ASSERT_NE(listener, nullptr);
    EXPECT_EQ(EventListenerCallbackManager<CredChangeEventListener>::GetInstance().RegisterListener(
        {AuthType::PIN}, listener), SUCCESS);
    ASSERT_EQ(*requestCount, 1);

    IamServiceListener<CredChangeEventListener> saListener;
    const int32_t countBeforeRedistribute = *requestCount;
    saListener.OnAddSystemAbility(USER_IDM_SA_ID, "device");
    EXPECT_EQ(*requestCount, countBeforeRedistribute + 1);
    saListener.OnRemoveSystemAbility(USER_IDM_SA_ID, "device");
    EXPECT_EQ(*requestCount, countBeforeRedistribute + 1);
}

HWTEST_F(EventListenerCallbackManagerTest, ListenerDispatcherPropagatesServiceReject, TestSize.Level0)
{
    auto obj = MakeRejectingRemoteObject(GENERAL_ERROR);
    IpcClientUtils::SetObj(obj);

    auto listener = Common::MakeShared<MockAuthSuccessEventListener>();
    ASSERT_NE(listener, nullptr);
    EXPECT_EQ(EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance().RegisterListener(
        {AuthType::PIN}, listener), GENERAL_ERROR);
    EXPECT_EQ(EventListenerCallbackManager<AuthSuccessEventListener>::GetInstance().UnRegisterListener(listener),
        GENERAL_ERROR);

    auto credListener = Common::MakeShared<MockCredChangeEventListener>();
    ASSERT_NE(credListener, nullptr);
    EXPECT_EQ(EventListenerCallbackManager<CredChangeEventListener>::GetInstance().RegisterListener(
        {AuthType::PIN}, credListener), GENERAL_ERROR);
    EXPECT_EQ(EventListenerCallbackManager<CredChangeEventListener>::GetInstance().UnRegisterListener(credListener),
        GENERAL_ERROR);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
