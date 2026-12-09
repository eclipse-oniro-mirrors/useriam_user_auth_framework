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

#include "user_recognition_service_listener.h"

#include "iam_logger.h"
#include "system_ability_definition.h"

#include "user_auth_client_impl.h"

#define LOG_TAG "USER_AUTH_SDK"
#define LOG_FILE_ID LOG_FILE_USER_RECOGNITION_SERVICE_LISTENER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
void UserRecognitionServiceListener::OnAddSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
{
    if (systemAbilityId != SUBSYS_USERIAM_SYS_ABILITY_USERAUTH) {
        return;
    }
    IAM_LOGI("OnAddSystemAbility systemAbilityId:%{public}d added", systemAbilityId);
    UserAuthClientImpl::GetInstance().ReregisterUserRecognitionListeners();
}

void UserRecognitionServiceListener::OnRemoveSystemAbility(int32_t systemAbilityId, const std::string &deviceId)
{
    if (systemAbilityId != SUBSYS_USERIAM_SYS_ABILITY_USERAUTH) {
        return;
    }
    IAM_LOGI("OnRemoveSystemAbility systemAbilityId:%{public}d remove", systemAbilityId);
    UserAuthClientImpl::GetInstance().NotifyUserRecognitionServiceUnavailable();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
