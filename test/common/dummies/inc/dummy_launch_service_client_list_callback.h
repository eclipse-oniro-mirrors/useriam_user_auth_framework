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

#ifndef IAM_DUMMY_LAUNCH_SERVICE_CLIENT_LIST_CALLBACK_H
#define IAM_DUMMY_LAUNCH_SERVICE_CLIENT_LIST_CALLBACK_H

#include <cstdint>
#include <vector>

#include "user_launch_service_client_callback.h"

// Dummy client-side launch-service list callback: placeholder so the
// UserLaunchServiceClient list entry points have a live callback. It records
// nothing.

namespace OHOS {
namespace UserIam {
namespace UserAuth {
class DummyLaunchServiceClientListCallback : public LaunchServiceListCallback {
public:
    void OnResult(int32_t result, const std::vector<LaunchServiceFlatInfo> &serviceList) override
    {
        static_cast<void>(result);
        static_cast<void>(serviceList);
    }
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_DUMMY_LAUNCH_SERVICE_CLIENT_LIST_CALLBACK_H
