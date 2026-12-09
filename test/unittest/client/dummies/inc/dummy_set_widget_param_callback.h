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

#ifndef DUMMY_SET_WIDGET_PARAM_CALLBACK_H
#define DUMMY_SET_WIDGET_PARAM_CALLBACK_H

#include <cstdint>
#include <string>
#include <vector>

#include "ipc_types.h"
#include "user_auth_types.h"

#include "set_widget_param_callback_stub.h"
namespace OHOS {
namespace UserIam {
namespace UserAuth {
class DummySetWidgetParamCallback : public SetWidgetParamCallbackStub {
public:
    ErrCode OnSetRemoteAuthWidgetParam(const IpcWidgetParamInner &, const sptr<IModalCallback> &) override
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

#endif // DUMMY_SET_WIDGET_PARAM_CALLBACK_H
