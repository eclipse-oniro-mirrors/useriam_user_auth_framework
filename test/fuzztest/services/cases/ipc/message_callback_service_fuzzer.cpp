/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may not use this file except in compliance with the License.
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

// Branch-driven cases for services/ipc/src/message_callback_service.cpp.

#define LOG_FILE_ID LOG_FILE_MESSAGE_CALLBACK_SERVICE

#include "message_callback_service.h"

#include <cstdint>
#include <vector>

#include "context_pool.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t MSG_LEN_MODULO = 16U;
constexpr uint64_t MAX_KNOWN_ID = 3U;
constexpr size_t ROLE_COUNT = 3;

void FuzzMessageCallbackServiceOnMessage(Parcel &parcel)
{
    IAM_LOGI("start");
    sptr<MessageCallbackService> service = MessageCallbackService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(service != nullptr);
    uint64_t scheduleId = parcel.ReadUint64();
    const int32_t roles[] = {static_cast<int32_t>(COLLECTOR), static_cast<int32_t>(VERIFIER),
        static_cast<int32_t>(ALL_IN_ONE)};
    for (const int32_t role : roles) {
        std::vector<uint8_t> msg(parcel.ReadUint32() % MSG_LEN_MODULO, parcel.ReadUint8());
        (void)service->OnMessage(scheduleId, role, msg); // schedule id not in the pool
    }
    for (uint64_t knownId = 1U; knownId <= MAX_KNOWN_ID; ++knownId) {
        std::vector<uint8_t> msg = {parcel.ReadUint8()};
        (void)service->OnMessage(knownId, roles[parcel.ReadUint32() % ROLE_COUNT], msg);
    }
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzMessageCallbackServiceOnMessage);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
