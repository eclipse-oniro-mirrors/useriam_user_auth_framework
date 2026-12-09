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

#include <cstdint>
#include <limits>
#include <vector>

#include <message_option.h>
#include <message_parcel.h>
#include <parcel.h>
#include <refbase.h>

#include "executor_callback_proxy.h"
#include "fake_executor_messenger_stub.h"
#include "fake_remote_object.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iexecutor_messenger.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr int32_t REQUEST_SHAPE_COUNT = 5;
// Drives every ExecutorCallbackProxy method through its failure sides: a

// Messenger used only as a marshalling argument: it never sends anything,
// and AsObject() returning null fails the proxy's WriteRemoteObject side.
class NullObjectMessenger final : public IExecutorMessenger {
public:
    ~NullObjectMessenger() override = default;

    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }

    ErrCode SendData(uint64_t scheduleId, int32_t dstRole, const std::vector<uint8_t> &msg) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(dstRole);
        static_cast<void>(msg);
        return ERR_NONE;
    }

    ErrCode Finish(uint64_t scheduleId, int32_t resultCode, const std::vector<uint8_t> &finalResult) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(resultCode);
        static_cast<void>(finalResult);
        return ERR_NONE;
    }
};

constexpr uint64_t SCHEDULE_ID = 0x1234567890ABCDEFULL;
constexpr int32_t SEND_FAIL_RESULT = -1;
constexpr int32_t REPLY_FAIL_ERRCODE = -2;

void FuzzExecutorCallbackProxyFailurePaths(Parcel &parcel)
{
    std::vector<uint8_t> payload;
    Common::FillFuzzUint8Vector(parcel, payload);

    sptr<IExecutorMessenger> messenger = new (std::nothrow) FakeExecutorMessengerStub();
    sptr<IExecutorMessenger> nullObjectMessenger = new (std::nothrow) NullObjectMessenger();
    sptr<IRemoteObject> nullRemote(nullptr);
    sptr<ExecutorCallbackProxy> nullRemoteProxy = new (std::nothrow) ExecutorCallbackProxy(nullRemote);
    sptr<FakeRemoteObject> remote = new (std::nothrow) FakeRemoteObject();
    if (remote == nullptr || nullRemoteProxy == nullptr || nullObjectMessenger == nullptr) {
        return;
    }
    sptr<ExecutorCallbackProxy> proxy = new (std::nothrow) ExecutorCallbackProxy(remote);
    if (proxy == nullptr) {
        return;
    }

    std::vector<uint64_t> templateIdList;
    for (uint8_t byte : payload) {
        templateIdList.push_back(byte);
    }

    constexpr int32_t replyErrCodeRound = 2;
    constexpr int32_t replyExtraInt32Round = 3;
    constexpr int32_t extraInt32ProbeValue = 2;
    for (int32_t round = 0; round < REQUEST_SHAPE_COUNT; ++round) {
        FakeRemoteObject::ResetAll();
        sptr<ExecutorCallbackProxy> current = proxy;
        std::vector<uint8_t> values;
        if (round == 0) {
            current = nullRemoteProxy;
        } else if (round == 1) {
            FakeRemoteObject::sendRequestResult = SEND_FAIL_RESULT;
        } else if (round == replyErrCodeRound) {
            FakeRemoteObject::replyErrCode = REPLY_FAIL_ERRCODE;
        } else if (round == replyExtraInt32Round) {
            FakeRemoteObject::writeReplyExtraInt32 = true;
            FakeRemoteObject::replyExtraInt32 = std::numeric_limits<int32_t>::max();
        } else {
            FakeRemoteObject::writeReplyExtraInt32 = true;
            FakeRemoteObject::replyExtraInt32 = extraInt32ProbeValue;
        }

        (void)current->OnMessengerReady(messenger, payload, templateIdList);
        (void)current->OnBeginExecute(SCHEDULE_ID, payload, payload);
        (void)current->OnEndExecute(SCHEDULE_ID, payload);
        (void)current->OnSetProperty(payload, values);
        (void)current->OnGetProperty(payload, values);
        (void)current->OnSendData(SCHEDULE_ID, payload);
    }

    // OnMessengerReady's own argument failure sides.
    FakeRemoteObject::ResetAll();
    (void)proxy->OnMessengerReady(nullptr, payload, templateIdList);
    (void)proxy->OnMessengerReady(nullObjectMessenger, payload, templateIdList);
}

IAM_FUZZ_REGISTER(FuzzExecutorCallbackProxyFailurePaths);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
