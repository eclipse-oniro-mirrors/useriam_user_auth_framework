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

// Branch-driven cases for services/context/src/ui_extension_ability_connection.cpp.

#define LOG_FILE_ID LOG_FILE_UI_EXTENSION_ABILITY_CONNECTION

#include "ui_extension_ability_connection.h"

#include <cstdint>

#include "ability_connect_callback_interface.h"
#include "fake_auth_proxy_object.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// Connect arms: null remote force-stops; a live proxy answers SUCCESS (remote
// stored); an armed SendRequest failure runs the release + force-stop arm.
void FuzzUiExtConnect(Parcel &parcel)
{
    IAM_LOGI("start");
    AppExecFwk::ElementName element;
    sptr<UIExtensionAbilityConnection> connection(
        new (std::nothrow) UIExtensionAbilityConnection("fuzz-cmd", parcel.ReadUint64()));
    IF_FALSE_LOGE_AND_RETURN(connection != nullptr);
    connection->OnAbilityConnectDone(element, nullptr, 0); // null remote arm
    sptr<IRemoteObject> proxy(new (std::nothrow) FakeAuthProxyObject());
    IF_FALSE_LOGE_AND_RETURN(proxy != nullptr);
    connection->OnAbilityConnectDone(element, proxy, 0); // success arm, remote stored
    ArmNextSendRequestFailure();
    connection->OnAbilityConnectDone(element, proxy, 0); // SendRequest fail arm
    connection->ReleaseUIExtensionComponent(); // release with stored remote arm
    connection->OnAbilityConnectDone(element, proxy, 0); // already-released arm
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Disconnect arms: abnormal end reports a fault, normal end does not; the
// release inner path with a null remote; GetOnResultEnd reads the flag back.
void FuzzUiExtDisconnect(Parcel &parcel)
{
    IAM_LOGI("start");
    AppExecFwk::ElementName element;
    sptr<UIExtensionAbilityConnection> connection(
        new (std::nothrow) UIExtensionAbilityConnection("fuzz-cmd", parcel.ReadUint64()));
    IF_FALSE_LOGE_AND_RETURN(connection != nullptr);
    connection->setIsNormalEnd(false);
    connection->OnAbilityDisconnectDone(element, 0); // abnormal end arm
    connection->ReleaseUIExtensionComponent(); // release with null remote arm
    connection->OnAbilityDisconnectDone(element, 0); // already-released arm
    sptr<UIExtensionAbilityConnection> normalEnd(
        new (std::nothrow) UIExtensionAbilityConnection("fuzz-cmd", parcel.ReadUint64()));
    IF_FALSE_LOGE_AND_RETURN(normalEnd != nullptr);
    normalEnd->setIsNormalEnd(true);
    (void)normalEnd->GetOnResultEnd();
    normalEnd->OnAbilityDisconnectDone(element, 0); // normal end arm
    DrainPendingTasks();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzUiExtConnect);
IAM_FUZZ_REGISTER(FuzzUiExtDisconnect);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
