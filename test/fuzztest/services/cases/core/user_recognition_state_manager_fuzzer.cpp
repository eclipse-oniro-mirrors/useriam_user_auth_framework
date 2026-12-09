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

// Branch-driven cases for services/core/src/user_recognition_state_manager.cpp.

#define LOG_FILE_ID LOG_FILE_USER_RECOGNITION_STATE_MANAGER

#include "user_recognition_state_manager.h"

#include <cstdint>
#include <memory>

#include "fake_auth_proxy_object.h"
#include "fake_thread_handler.h"
#include "fake_user_recognition_callback_stub.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "parcel.h"
#include "user_auth_client_defines.h"
#include "user_recognition_callback_stub.h"
#include "user_recognition_state_manager_impl.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

using Status = UserRecognitionStatus;

// Base for the local listeners below: the generated stub leaves the
// interface method and the enter / exit hooks pure, so the cases answer them
// directly.
class FuzzRecognitionStubBase : public UserRecognitionCallbackStub {
public:
    int32_t CallbackEnter(uint32_t code) override
    {
        static_cast<void>(code);
        return ERR_NONE;
    }

    int32_t CallbackExit(uint32_t code, int32_t result) override
    {
        static_cast<void>(code);
        static_cast<void>(result);
        return ERR_NONE;
    }

    ErrCode OnUserRecognitionEvent(const IpcUserRecognitionResult &result) override
    {
        static_cast<void>(result);
        return SUCCESS;
    }
};

// Listener whose AsObject returns null: drives the "obj is nullptr" arm of
// RegisterListener / UnregisterListener.
class FuzzNullObjectListener : public FuzzRecognitionStubBase {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

// Listener backed by a proxy object: registration takes the IsProxyObject()
// arm and a real CallbackDeathRecipient is created for it.
class FuzzProxyListener : public FuzzRecognitionStubBase {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return proxy_;
    }

private:
    sptr<IRemoteObject> proxy_ {sptr<IRemoteObject>(new (std::nothrow) FakeAuthProxyObject())};
};

IpcUserRecognitionResult MakeResult(UserRecognitionStatus status, int32_t userId, const std::string &info,
    bool hasAtl, uint32_t atl)
{
    IpcUserRecognitionResult result {};
    result.status = static_cast<int32_t>(status);
    result.userId = userId;
    result.userInfo = info;
    result.hasAuthTrustLevel = hasAtl;
    result.authTrustLevel = atl;
    return result;
}

// Register arms: null listener, null remote object, plain local listener
// registered twice (duplicate arm) and then unregistered, plus unregister of a
// never-registered listener.
void FuzzRecognitionRegister(Parcel &parcel)
{
    IAM_LOGI("start");
    auto manager = CreateUserRecognitionStateManager();
    IF_FALSE_LOGE_AND_RETURN(manager != nullptr);
    sptr<IUserRecognitionCallback> nullListener(nullptr);
    (void)manager->RegisterListener(nullListener);
    sptr<IUserRecognitionCallback> nullObjListener(new (std::nothrow) FuzzNullObjectListener());
    IF_FALSE_LOGE_AND_RETURN(nullObjListener != nullptr);
    (void)manager->RegisterListener(nullObjListener);
    sptr<IUserRecognitionCallback> localListener(new (std::nothrow) FakeUserRecognitionCallbackStub());
    IF_FALSE_LOGE_AND_RETURN(localListener != nullptr);
    (void)manager->RegisterListener(localListener);
    (void)manager->RegisterListener(localListener); // duplicate arm
    sptr<IUserRecognitionCallback> proxyListener(new (std::nothrow) FuzzProxyListener());
    IF_FALSE_LOGE_AND_RETURN(proxyListener != nullptr);
    (void)manager->RegisterListener(proxyListener);
    (void)manager->UnregisterListener(nullListener);
    (void)manager->UnregisterListener(localListener); // registered, no death recipient arm
    (void)manager->UnregisterListener(proxyListener); // registered + death recipient arm
    (void)manager->UnregisterListener(localListener); // unknown-listener arm
    (void)parcel.ReadBool();
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Event fan-out: register one local listener, then push both the raw event
// (direct OnUserRecognitionEvent) and a cached-result sync through the queue.
void FuzzRecognitionEvent(Parcel &parcel)
{
    IAM_LOGI("start");
    auto manager = CreateUserRecognitionStateManager();
    IF_FALSE_LOGE_AND_RETURN(manager != nullptr);
    sptr<IUserRecognitionCallback> listener(new (std::nothrow) FakeUserRecognitionCallbackStub());
    IF_FALSE_LOGE_AND_RETURN(listener != nullptr);
    (void)manager->RegisterListener(listener);
    auto result = MakeResult(Status::MATCH, MAIN_USER_ID, "fuzz", parcel.ReadBool(), ATL1);
    manager->OnUserRecognitionEvent(result);
    manager->OnUserRecognitionEvent(result);
    DrainPendingTasks();
    (void)manager->UnregisterListener(listener);
    DrainPendingTasks();
    IAM_LOGI("end");
}

// SetUserRecognitionResult: every IsSameRecognitionResult short-circuit
// position gets a pair that differs exactly there, plus the duplicate-drop and
// the MATCH / non-MATCH normalization arms.
void FuzzRecognitionSetResult(Parcel &parcel)
{
    IAM_LOGI("start");
    auto manager = CreateUserRecognitionStateManager();
    IF_FALSE_LOGE_AND_RETURN(manager != nullptr);
    int32_t userId = MAIN_USER_ID + parcel.ReadUint32() % 2U;
    // differs from the empty cache at the status position
    manager->SetUserRecognitionResult(MakeResult(Status::MATCH, userId, "u1", true, 1U), "set");
    // exact duplicate: all five comparisons true, duplicate-drop arm
    manager->SetUserRecognitionResult(MakeResult(Status::MATCH, userId, "u1", true, 1U), "dup");
    // differs only at the authTrustLevel position
    manager->SetUserRecognitionResult(MakeResult(Status::MATCH, userId, "u1", true, 2U), "atl");
    // differs only at the hasAuthTrustLevel position
    manager->SetUserRecognitionResult(MakeResult(Status::MATCH, userId, "u1", false, 2U), "flag");
    // differs only at the userInfo position
    manager->SetUserRecognitionResult(MakeResult(Status::MATCH, userId, "u2", true, 2U), "info");
    // differs only at the userId position
    manager->SetUserRecognitionResult(MakeResult(Status::MATCH, userId + 1, "u2", true, 2U), "user");
    // differs at the status position; non-MATCH clears trust level fields
    manager->SetUserRecognitionResult(MakeResult(Status::MISMATCH, userId + 1, "u2", true, 2U), "status");
    // MATCH after a non-MATCH cache: hasAuthTrustLevel kept false arm
    manager->SetUserRecognitionResult(MakeResult(Status::MATCH, userId + 1, "u2", false, 2U), "back");
    (void)manager->GetCachedUserRecognitionResult();
    DrainPendingTasks();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzRecognitionRegister);
IAM_FUZZ_REGISTER(FuzzRecognitionEvent);
IAM_FUZZ_REGISTER(FuzzRecognitionSetResult);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
