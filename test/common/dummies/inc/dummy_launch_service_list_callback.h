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

#ifndef IAM_DUMMY_LAUNCH_SERVICE_LIST_CALLBACK_H
#define IAM_DUMMY_LAUNCH_SERVICE_LIST_CALLBACK_H

#include <cstdint>
#include <vector>

#include "ilaunch_service_list_callback.h"

// Dummy ILaunchServiceListCallback: a
// placeholder so the service-side launch-service list paths have a live
// callback to report into. It records nothing.

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class DummyLaunchServiceListCallback : public ILaunchServiceListCallback {
public:
    ErrCode OnLaunchServiceListResult(int32_t resultCode, const std::vector<IpcLaunchServiceFlatInfo> &serviceList)
        override
    {
        static_cast<void>(resultCode);
        static_cast<void>(serviceList);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_DUMMY_LAUNCH_SERVICE_LIST_CALLBACK_H
