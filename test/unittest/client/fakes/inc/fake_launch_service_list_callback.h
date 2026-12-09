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

#ifndef FAKE_LAUNCH_SERVICE_LIST_CALLBACK_H
#define FAKE_LAUNCH_SERVICE_LIST_CALLBACK_H

#include <cstdint>
#include <vector>

#include "user_launch_service_client_callback.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Fake of LaunchServiceListCallback: every result and list it receives is recorded,
// nothing is configured.
class FakeLaunchServiceListCallback final : public LaunchServiceListCallback {
public:
    void OnResult(int32_t result, const std::vector<LaunchServiceFlatInfo> &serviceList) override
    {
        lastResult = result;
        lastList = serviceList;
        ++callCount;
    }

    int32_t callCount = 0;
    int32_t lastResult = 0;
    std::vector<LaunchServiceFlatInfo> lastList;
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // FAKE_LAUNCH_SERVICE_LIST_CALLBACK_H
