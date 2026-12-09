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

#ifndef MOCK_IAUTH_EXECUTOR_HDI_H
#define MOCK_IAUTH_EXECUTOR_HDI_H

#include <cstdint>
#include <memory>
#include <mutex>
#include <vector>

#include "attributes.h"
#include "iam_executor_iauth_executor_hdi.h"
#include "iam_executor_iexecute_callback.h"
#include "parcel.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Mock for the executor fuzz binary: the case arms every answer per dispatch
class MockIAuthExecutorHdi : public IAuthExecutorHdi {
public:
    ~MockIAuthExecutorHdi() override = default;

    ResultCode GetExecutorInfo(ExecutorInfo &info) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (parcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        info.executorSensorHint = parcel_->ReadUint32();
        info.executorMatcher = parcel_->ReadUint32();
        info.maxTemplateAcl = parcel_->ReadUint32();
        info.authType = static_cast<AuthType>(parcel_->ReadInt32());
        info.executorRole = static_cast<ExecutorRole>(parcel_->ReadInt32());
        info.esl = static_cast<ExecutorSecureLevel>(parcel_->ReadInt32());
        return static_cast<ResultCode>(parcel_->ReadInt32());
    }

    ResultCode OnRegisterFinish(const std::vector<uint64_t> &templateIdList,
        const std::vector<uint8_t> &frameworkPublicKey, const std::vector<uint8_t> &extraInfo) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return ReadResult();
    }

    ResultCode Cancel(uint64_t scheduleId) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return ReadResult();
    }

    ResultCode SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return ReadResult();
    }

    ResultCode Enroll(uint64_t scheduleId, const EnrollParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        return ReplyToCallback(callbackObj);
    }

    ResultCode Authenticate(uint64_t scheduleId, const AuthenticateParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        return ReplyToCallback(callbackObj);
    }

    ResultCode Collect(uint64_t scheduleId, const CollectParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        return ReplyToCallback(callbackObj);
    }

    ResultCode Identify(uint64_t scheduleId, const IdentifyParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        return ReplyToCallback(callbackObj);
    }

    ResultCode Delete(const std::vector<uint64_t> &templateIdList) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return ReadResult();
    }

    ResultCode DeleteExt(const std::vector<uint64_t> &templateIdList, const std::vector<uint8_t> &extraInfo) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return ReadResult();
    }

    // SendCommand always answers the callback synchronously, whatever the
    ResultCode SendCommand(PropertyMode commandId, const std::vector<uint8_t> &extraInfo,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        ResultCode result = ResultCode::GENERAL_ERROR;
        std::vector<uint8_t> reply;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (parcel_ == nullptr) {
                return ResultCode::GENERAL_ERROR;
            }
            result = static_cast<ResultCode>(parcel_->ReadInt32());
            const uint32_t maxReplyLen = 64;
            uint32_t len = parcel_->ReadUint32() % maxReplyLen;
            reply.resize(len);
            const uint8_t *buffer = parcel_->ReadBuffer(len);
            if (buffer != nullptr) {
                reply.assign(buffer, buffer + len);
            }
        }
        // Always OnResult: it fulfils the command's future, so GetResult
        // never waits. An OnAcquireInfo would leave it pending.
        if (callbackObj != nullptr) {
            callbackObj->OnResult(result, reply);
        }
        return result;
    }

    ResultCode GetProperty(const std::vector<uint64_t> &templateIdList,
        const std::vector<Attributes::AttributeKey> &keys, Property &property) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (parcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        property.authSubType = parcel_->ReadUint64();
        property.lockoutDuration = parcel_->ReadInt32();
        property.remainAttempts = parcel_->ReadInt32();
        property.enrollmentProgress = parcel_->ReadString();
        property.sensorInfo = parcel_->ReadString();
        property.nextFailLockoutDuration = parcel_->ReadInt32();
        property.credentialLength = parcel_->ReadUint32();
        property.cameraStatus = parcel_->ReadUint32();
        return static_cast<ResultCode>(parcel_->ReadInt32());
    }

    ResultCode SetCachedTemplates(const std::vector<uint64_t> &templateIdList) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return ReadResult();
    }

    ResultCode NotifyCollectorReady(uint64_t scheduleId) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return ReadResult();
    }

    ResultCode Abandon(uint64_t scheduleId, const DeleteParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        return ReplyToCallback(callbackObj);
    }

    // Arm the mock with the dispatch parcel, or disarm it with nullptr.
    void SetParcel(const std::shared_ptr<Parcel> &parcel)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        parcel_ = parcel;
    }

private:
    // Reads the result code and then optionally answers the executor callback
    ResultCode ReplyToCallback(const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj)
    {
        ResultCode result = ResultCode::GENERAL_ERROR;
        bool reply = false;
        bool replyWithResult = false;
        int32_t acquire = 0;
        std::vector<uint8_t> extraInfo;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (parcel_ == nullptr) {
                return ResultCode::GENERAL_ERROR;
            }
            result = static_cast<ResultCode>(parcel_->ReadInt32());
            reply = parcel_->ReadBool();
            if (!reply) {
                return result;
            }
            replyWithResult = parcel_->ReadBool();
            acquire = parcel_->ReadInt32();
            const uint32_t maxReplyLen = 64;
            uint32_t len = parcel_->ReadUint32() % maxReplyLen;
            extraInfo.resize(len);
            const uint8_t *buffer = parcel_->ReadBuffer(len);
            if (buffer != nullptr) {
                extraInfo.assign(buffer, buffer + len);
            }
        }
        if (callbackObj != nullptr) {
            if (replyWithResult) {
                callbackObj->OnResult(result, extraInfo);
            } else {
                callbackObj->OnAcquireInfo(acquire, extraInfo);
            }
        }
        return result;
    }

    ResultCode ReadResult()
    {
        if (parcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(parcel_->ReadInt32());
    }

    std::mutex mutex_;
    std::shared_ptr<Parcel> parcel_ {nullptr};
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // MOCK_IAUTH_EXECUTOR_HDI_H
