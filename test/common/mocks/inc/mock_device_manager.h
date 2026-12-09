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

#ifndef IAM_MOCK_DEVICE_MANAGER_H
#define IAM_MOCK_DEVICE_MANAGER_H

// Link-time replacement for test/fuzztest/dummy/dummy_device_manager.cpp in the
namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Invoke OnRemoteDied() on every DmInitCallback stored by InitDeviceManager,
// driving the device-manager-death arms of SoftBusManager / DeviceManagerUtil
// callers.
void FireDeviceManagerRemoteDied();
// Drop the stored init callbacks (per-case teardown).
void ClearMockDeviceManager();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_MOCK_DEVICE_MANAGER_H
