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


#include <cstddef>
#include <cstdint>

#include "co_auth_service.h"
#include "fuzz_registry.h"
#include "service_fuzz_state.h"
#include "user_auth_service.h"
#include "user_idm_service.h"

namespace {
// The service-side cases hold the three SA singletons through immortal
// storage so no case teardown can destroy them mid-run.
void KeepServiceSingletonsAlive()
{
    (void)new OHOS::sptr<OHOS::UserIam::UserAuth::CoAuthService>(
        OHOS::UserIam::UserAuth::CoAuthService::GetInstance());
    (void)new OHOS::sptr<OHOS::UserIam::UserAuth::UserAuthService>(
        OHOS::UserIam::UserAuth::UserAuthService::GetInstance());
    (void)new OHOS::sptr<OHOS::UserIam::UserAuth::UserIdmService>(
        OHOS::UserIam::UserAuth::UserIdmService::GetInstance());
}
} // namespace

/* Fuzzer entry point: dispatch into the per-domain case registry. */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const bool resetHookInstalled = []() {
        OHOS::UserIam::UserAuth::InstallServiceFuzzStateResetHook();
        KeepServiceSingletonsAlive();
        return true;
    }();
    (void)resetHookInstalled;
    // installed once on the first dispatch: whatever the last case tore down
    // must not race the process exit (see InstallSingletonThreadStopHook)
    static const bool exitHookInstalled = []() {
        OHOS::UserIam::UserAuth::InstallSingletonThreadStopHook();
        return true;
    }();
    (void)exitHookInstalled;
    OHOS::UserIam::Common::FuzzDispatcher::Dispatch(data, size);
    return 0;
}
