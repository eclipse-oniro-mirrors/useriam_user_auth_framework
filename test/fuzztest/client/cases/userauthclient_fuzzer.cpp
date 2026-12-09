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

#include "fake_auth_proxy_object.h"
#include "fuzz_registry.h"

/* Fuzzer entry point: dispatch into the per-domain case registry. The
 * post-dispatch hook only drops the fuzz-env cursor. The fake proxies' death
 * recipients and SA status listeners must SURVIVE across dispatches: the
 * client singletons subscribe their death recipients and service listeners
 * once per process, so clearing the registries here would leave the replay
 * helpers (FireAllDeathRecipients / FireClientSystemAbilityStatus) firing at
 * empty registries. Both registries are bounded and deduplicated inside the
 * fakes, and ~FakeAuthProxyObject drops entries of dead objects. */
extern "C" int32_t LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    OHOS::UserIam::Common::FuzzRegistry::SetPostDispatchHook([]() {
        OHOS::UserIam::Common::FuzzEnv::Current().Clear();
    });
    OHOS::UserIam::Common::FuzzDispatcher::Dispatch(data, size);
    return 0;
}
