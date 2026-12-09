/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef IAM_MOCK_EXECUTOR_CALLBACK_H
#define IAM_MOCK_EXECUTOR_CALLBACK_H

#include <cstdint>
#include <vector>

#include "attributes.h"
#include "executor_messenger_service.h"
#include "fuzz_env.h"
#include "iexecutor_callback.h"
#include "iam_common_defines.h"
#include "thread_handler.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {

namespace {
constexpr auto BEGIN_EXEC_OK_DEN = 20;
constexpr auto BEGIN_EXEC_OK_NUM = 17;
constexpr auto EXECUTE_MODE_MAX = 9;
constexpr auto EXEC_REPLY_SUCCESS_PCT = 80;
constexpr auto FREEZING_TIME_MAX = 60;
constexpr auto POSTED_MODE_MAX = 5;
constexpr auto SEND_ONLY_MODE_VALUE = 8;
constexpr auto SYNC_FINISH_MODE_MAX = 7;
} // namespace
// Executor-side IExecutorCallback stand-in for the registered-executor paths of
class MockExecutorCallback : public IExecutorCallback {
public:
    ~MockExecutorCallback() override = default;

    int32_t OnMessengerReady(const sptr<IExecutorMessenger> &messenger, const std::vector<uint8_t> &publicKey,
        const std::vector<uint64_t> &templateIdList) override
    {
        messenger_ = messenger;
        return SUCCESS;
    }

    int32_t OnBeginExecute(uint64_t scheduleId, const std::vector<uint8_t> &publicKey,
        const std::vector<uint8_t> &command) override
    {
        Common::FuzzEnv &env = Common::FuzzEnv::Current();
        if (!env.HasBytes()) {
            return SUCCESS;
        }
        sptr<IExecutorMessenger> messenger = PickMessenger();
        if (messenger == nullptr) {
            return GENERAL_ERROR;
        }
        if (!env.ConsumeChance(BEGIN_EXEC_OK_NUM, BEGIN_EXEC_OK_DEN, true)) { // started-failed arms on the caller side
            return env.ConsumeResultCode(0);
        }
        return BeginExecuteModes(env, scheduleId, messenger);
    }

    int32_t OnEndExecute(uint64_t scheduleId, const std::vector<uint8_t> &command) override
    {
        return Common::FuzzEnv::Current().ConsumeResultCode(EXEC_REPLY_SUCCESS_PCT);
    }

    int32_t OnSetProperty(const std::vector<uint8_t> &properties, std::vector<uint8_t> &values) override
    {
        return Common::FuzzEnv::Current().ConsumeResultCode(EXEC_REPLY_SUCCESS_PCT);
    }

    int32_t OnSendData(uint64_t scheduleId, const std::vector<uint8_t> &extraInfo) override
    {
        return Common::FuzzEnv::Current().ConsumeResultCode(EXEC_REPLY_SUCCESS_PCT);
    }

    int32_t OnGetProperty(const std::vector<uint8_t> &condition, std::vector<uint8_t> &values) override
    {
        constexpr auto PROPERTY_REPLY_SUCCESS_PCT = 85;
        Common::FuzzEnv &env = Common::FuzzEnv::Current();
        if (!env.HasBytes()) {
            return SUCCESS;
        }
        int32_t ret = env.ConsumeResultCode(PROPERTY_REPLY_SUCCESS_PCT);
        if (ret != SUCCESS) {
            return ret;
        }
        values = FillPropertyValues(env);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }

private:
    sptr<IExecutorMessenger> PickMessenger()
    {
        return messenger_ != nullptr ? messenger_ : sptr<IExecutorMessenger>(ExecutorMessengerService::GetInstance());
    }

    static int32_t BeginExecuteModes(Common::FuzzEnv &env, uint64_t scheduleId,
        const sptr<IExecutorMessenger> &messenger)
    {
        uint8_t mode = env.ConsumeInRange<uint8_t>(0, EXECUTE_MODE_MAX, 0);
        if (mode <= POSTED_MODE_MAX || mode == SEND_ONLY_MODE_VALUE) { // 60% posted send+finish, 10% posted send only
            PostExecutorTask(scheduleId, messenger, mode <= POSTED_MODE_MAX);
            return SUCCESS;
        }
        if (mode <= SYNC_FINISH_MODE_MAX) { // 20% synchronous Finish from inside OnBeginExecute
            FinishWithAttrs(scheduleId, messenger);
            return SUCCESS;
        }
        return SUCCESS; // 10% silent: schedule stays running for Cancel/timeout
    }

    static void PostExecutorTask(uint64_t scheduleId, const sptr<IExecutorMessenger> &messenger, bool finishToo)
    {
        auto handler = ThreadHandler::GetSingleThreadInstance();
        if (handler == nullptr) {
            return;
        }
        // runs when the case drains; FuzzEnv is armed then, and a leftover
        // task surviving into teardown sees only the disarmed default answers
        handler->PostTask([scheduleId, messenger, finishToo]() {
            SendRoleData(scheduleId, messenger);
            if (finishToo) {
                FinishWithAttrs(scheduleId, messenger);
            }
        });
    }

    static void SendRoleData(uint64_t scheduleId, const sptr<IExecutorMessenger> &messenger)
    {
        constexpr auto EXTRA_INFO_BLOB_SIZE = 16;
        constexpr auto ROLE_SEND_CHANCE_DEN = 5;
        constexpr auto ROLE_SEND_CHANCE_NUM = 4;
        Common::FuzzEnv &env = Common::FuzzEnv::Current();
        if (!env.ConsumeChance(ROLE_SEND_CHANCE_NUM, ROLE_SEND_CHANCE_DEN, true)) {
            return;
        }
        Attributes attrs;
        if (env.ConsumeBool(true)) {
            attrs.SetInt32Value(Attributes::ATTR_TIP_INFO, env.ConsumeInt32());
        } else {
            attrs.SetInt32Value(Attributes::ATTR_SRC_ROLE,
                env.PickOne<int32_t>({COLLECTOR, VERIFIER, SCHEDULER}, COLLECTOR));
            attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, env.ConsumeBytes(EXTRA_INFO_BLOB_SIZE));
        }
        int32_t dstRole = env.PickOne<int32_t>({SCHEDULER, COLLECTOR, VERIFIER}, SCHEDULER);
        (void)messenger->SendData(scheduleId, dstRole, attrs.Serialize());
    }

    static void FinishWithAttrs(uint64_t scheduleId, const sptr<IExecutorMessenger> &messenger)
    {
        constexpr auto FALLBACK_RESULT_SIZE = 8;
        constexpr auto FINISH_REMAIN_TIMES_MAX = 5;
        constexpr auto FINISH_SUCCESS_PCT = 70;
        constexpr auto SCHEDULE_RESULT_BLOB_SIZE = 16;
        Common::FuzzEnv &env = Common::FuzzEnv::Current();
        Attributes attrs;
        // the schedule result parser needs a non-empty ATTR_RESULT blob, and a
        // ~70% SUCCESS / 30% failure mix drives both arms of the result ladder
        std::vector<uint8_t> scheduleResult = env.ConsumeBytes(SCHEDULE_RESULT_BLOB_SIZE);
        if (scheduleResult.empty()) {
            scheduleResult.assign(FALLBACK_RESULT_SIZE, 1);
        }
        attrs.SetUint8ArrayValue(Attributes::ATTR_RESULT, scheduleResult);
        attrs.SetInt32Value(Attributes::ATTR_REMAIN_TIMES, env.ConsumeInRange<int32_t>(0, FINISH_REMAIN_TIMES_MAX, 0));
        attrs.SetInt32Value(Attributes::ATTR_FREEZING_TIME, env.ConsumeInRange<int32_t>(0, FREEZING_TIME_MAX, 0));
        (void)messenger->Finish(scheduleId, env.ConsumeResultCode(FINISH_SUCCESS_PCT), attrs.Serialize());
    }

    static std::vector<uint8_t> FillPropertyValues(Common::FuzzEnv &env)
    {
        constexpr auto ATTR_FILL_CHANCE_DEN = 10;
        constexpr auto ATTR_FILL_CHANCE_NUM = 9;
        constexpr auto LOCKOUT_MAX = 60;
        constexpr auto REMAIN_TIMES_DEFAULT = 5;
        constexpr auto REMAIN_TIMES_MAX = 20;
        constexpr auto SENSOR_INFO_STR_LEN = 8;
        Attributes out;
        if (env.ConsumeChance(ATTR_FILL_CHANCE_NUM, ATTR_FILL_CHANCE_DEN, true)) {
            out.SetInt32Value(Attributes::ATTR_REMAIN_TIMES,
                env.ConsumeInRange<int32_t>(0, REMAIN_TIMES_MAX, REMAIN_TIMES_DEFAULT));
        }
        if (env.ConsumeChance(ATTR_FILL_CHANCE_NUM, ATTR_FILL_CHANCE_DEN, true)) {
            out.SetInt32Value(Attributes::ATTR_FREEZING_TIME, env.ConsumeInRange<int32_t>(0, FREEZING_TIME_MAX, 0));
        }
        if (env.ConsumeChance(ATTR_FILL_CHANCE_NUM, ATTR_FILL_CHANCE_DEN, true)) {
            out.SetInt32Value(Attributes::ATTR_PIN_SUB_TYPE,
                env.PickOne<int32_t>({PIN_SIX, PIN_NUMBER, PIN_MIXED, PIN_QUESTION}, PIN_SIX));
        }
        if (env.ConsumeChance(ATTR_FILL_CHANCE_NUM, ATTR_FILL_CHANCE_DEN, true)) {
            out.SetInt32Value(Attributes::ATTR_NEXT_FAIL_LOCKOUT_DURATION,
                env.ConsumeInRange<int32_t>(0, LOCKOUT_MAX, 0));
        }
        if (env.ConsumeChance(ATTR_FILL_CHANCE_NUM, ATTR_FILL_CHANCE_DEN, true)) {
            out.SetStringValue(Attributes::ATTR_SENSOR_INFO, env.ConsumeString(SENSOR_INFO_STR_LEN));
        }
        if (env.ConsumeChance(ATTR_FILL_CHANCE_NUM, ATTR_FILL_CHANCE_DEN, true)) {
            out.SetUint32Value(Attributes::ATTR_CAMERA_STATUS,
                env.ConsumeBool(true) ? CAMERA_AVAILABLE : CAMERA_NOT_AVAILABLE);
        }
        return out.Serialize();
    }

    sptr<IExecutorMessenger> messenger_;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_MOCK_EXECUTOR_CALLBACK_H
