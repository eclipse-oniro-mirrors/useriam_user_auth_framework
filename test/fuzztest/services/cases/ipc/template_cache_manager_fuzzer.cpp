/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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


#include <cinttypes>
#include <cstddef>
#include <cstdint>

#include "parcel.h"

#include "co_auth_service.h"
#include "fake_thread_handler.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iexecutor_callback.h"
#include "mock_executor_callback_fuzz.h"
#include "mock_ipc_common.h"
#include "template_cache_manager.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_TEMPLATE_CACHE_MANAGER

using namespace std;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr int32_t FAKE_OTHER_USER_ID = 200;
constexpr int32_t FAKE_MAIN_USER_ID = 100;
constexpr uint32_t USER_ID_MODULO = 1000U;

void FuzzUpdateTemplateCache(Parcel &parcel)
{
    IAM_LOGI("begin");
    AuthType authType = PIN;
    TemplateCacheManager::GetInstance().UpdateTemplateCache(authType);
    IAM_LOGI("end");
}

void FuzzProcessUserIdChange(Parcel &parcel)
{
    IAM_LOGI("begin");
    int newUserId = FAKE_OTHER_USER_ID;
    TemplateCacheManager::GetInstance().ProcessUserIdChange(newUserId);
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzUpdateTemplateCache);
IAM_FUZZ_REGISTER(FuzzProcessUserIdChange);

// ---- branch-ladder addition ---------------------------------------------------
// UpdateTemplateCache's enumerate lambda only runs when the pool holds nodes,

void ResetTemplateCacheLadder()
{
    IpcCommon::ResetAllState();
}

void FuzzUpdateTemplateCacheWithNodes(Parcel &parcel)
{
    IAM_LOGI("begin");
    sptr<CoAuthService> coAuth = CoAuthService::GetInstance();
    IF_FALSE_LOGE_AND_RETURN(coAuth != nullptr);
    IpcCommon::AddPermission(ACCESS_AUTH_RESPOOL); // ExecutorRegister's gate
    const AuthType TYPES[] = {FACE, FINGERPRINT, PIN};
    for (const AuthType authType : TYPES) {
        IpcExecutorRegisterInfo info = {};
        info.authType = authType;
        info.executorRole = ALL_IN_ONE;
        info.executorSensorHint = 1;
        info.executorMatcher = 0;
        info.esl = static_cast<int32_t>(ESL1);
        uint64_t executorIndex = INVALID_EXECUTOR_INDEX;
        sptr<IExecutorCallback> callback = sptr<IExecutorCallback>(new (std::nothrow) MockExecutorCallback());
        (void)coAuth->ExecutorRegister(info, callback, executorIndex);
    }
    DrainPendingTasks();

    TemplateCacheManager &manager = TemplateCacheManager::GetInstance();
    // the fresh singleton starts with an unset user id; bind one first or every
    // UpdateTemplateCache below stops at the invalid-user guard
    manager.ProcessUserIdChange(FAKE_MAIN_USER_ID);
    manager.UpdateTemplateCache(PIN); // not a cached type
    manager.UpdateTemplateCache(FACE); // empty db: enumerate clears cached templates
    manager.UpdateTemplateCache(FINGERPRINT);
    manager.ProcessUserIdChange(static_cast<int32_t>(parcel.ReadUint32() % USER_ID_MODULO)); // change + double update
    manager.UpdateTemplateCache(static_cast<AuthType>(parcel.ReadUint32()));
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(FuzzUpdateTemplateCacheWithNodes, ResetTemplateCacheLadder,
    ResetTemplateCacheLadder);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
