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

// Link-time fake for the HDI device manager: IDeviceManager::Get() returning
// null keeps HdiEngineImpl::Load/Unload on their ENGINE_UNAVAILABLE route in
// unit tests, instead of reaching the real device manager service on the board
// (where a failed LoadDevice surfaces as a raw HDF error code).

#include "idevmgr_hdi.h"

using namespace OHOS::HDI::DeviceManager::V1_0;

::OHOS::sptr<IDeviceManager> IDeviceManager::Get()
{
    return nullptr;
}
