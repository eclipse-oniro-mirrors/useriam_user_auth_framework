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

#ifndef DUMMY_EXECUTOR_CALLBACK_H
#define DUMMY_EXECUTOR_CALLBACK_H

#include <cstdint>
#include <string>
#include <vector>

#include "ipc_types.h"
#include "user_auth_types.h"

#include "executor_callback_stub.h"
namespace OHOS {
namespace UserIam {
namespace UserAuth {
class DummyExecutorCallback : public ExecutorCallbackStub {
public:
    ErrCode OnMessengerReady(const sptr<IExecutorMessenger> &, const std::vector<uint8_t> &,
        const std::vector<uint64_t> &) override
    {
        return ERR_NONE;
    }

    ErrCode OnBeginExecute(uint64_t, const std::vector<uint8_t> &, const std::vector<uint8_t> &) override
    {
        return ERR_NONE;
    }

    ErrCode OnEndExecute(uint64_t, const std::vector<uint8_t> &) override
    {
        return ERR_NONE;
    }

    ErrCode OnSetProperty(const std::vector<uint8_t> &, std::vector<uint8_t> &values) override
    {
        values.clear();
        return ERR_NONE;
    }

    ErrCode OnGetProperty(const std::vector<uint8_t> &, std::vector<uint8_t> &values) override
    {
        values.clear();
        return ERR_NONE;
    }

    ErrCode OnSendData(uint64_t, const std::vector<uint8_t> &) override
    {
        return ERR_NONE;
    }

    int32_t CallbackEnter(uint32_t) override
    {
        return ERR_NONE;
    }

    int32_t CallbackExit(uint32_t, int32_t) override
    {
        return ERR_NONE;
    }
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // DUMMY_EXECUTOR_CALLBACK_H
