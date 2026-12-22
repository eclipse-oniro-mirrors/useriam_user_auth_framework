/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef IAM_FUZZ_REGISTRY_H
#define IAM_FUZZ_REGISTRY_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

#include "fuzz_env.h"
#include "parcel.h"

namespace OHOS {
namespace UserIam {
namespace Common {

// Fuzz case registry. Each case file registers its own entry functions via
using IamFuzzFunction = std::function<void(Parcel &parcel)>;

class FuzzRegistry {
public:
    static void Register(IamFuzzFunction func)
    {
        GetRegistry().push_back(std::move(func));
    }

    static const std::vector<IamFuzzFunction> &GetAllFunctions()
    {
        return GetRegistry();
    }

    static size_t GetCount()
    {
        return GetRegistry().size();
    }

    // Optional post-dispatch hook: run by FuzzDispatcher after the case
    // function returns. Unset (default) keeps Dispatch behavior identical;
    // service-side binaries use it to reset pools/queues between cases.
    static void SetPostDispatchHook(std::function<void()> hook)
    {
        GetPostDispatchHook() = std::move(hook);
    }

    static void RunPostDispatchHook()
    {
        auto &hook = GetPostDispatchHook();
        if (hook) {
            hook();
        }
    }

private:
    static std::vector<IamFuzzFunction> &GetRegistry()
    {
        static std::vector<IamFuzzFunction> registry;
        return registry;
    }

    static std::function<void()> &GetPostDispatchHook()
    {
        static std::function<void()> postDispatchHook;
        return postDispatchHook;
    }
};

// Registration macro for case functions taking (Parcel &parcel).
#define IAM_FUZZ_REGISTER(func)                                              \
    namespace {                                                              \
    static const bool FUZZ_REGISTERED_##func =                               \
        (::OHOS::UserIam::Common::FuzzRegistry::Register(func), true);       \
    }

// Registration variant with a per-case pre-hook around a case function taking
#define IAM_FUZZ_REGISTER_WITH_SETUP(func, setup)                            \
    namespace {                                                              \
    static const bool FUZZ_REGISTERED_##func =                               \
        (::OHOS::UserIam::Common::FuzzRegistry::Register(                    \
            [](Parcel &parcel) {                                             \
                setup();                                                     \
                func(parcel);                                                \
            }),                                                              \
         true);                                                              \
    }

// Registration variant with per-case pre/post hooks around a case function
#define IAM_FUZZ_REGISTER_WITH_SETUP_TEARDOWN(func, setup, teardown)         \
    namespace {                                                              \
    static const bool FUZZ_REGISTERED_##func =                               \
        (::OHOS::UserIam::Common::FuzzRegistry::Register(                    \
            [](Parcel &parcel) {                                             \
                setup();                                                     \
                func(parcel);                                                \
                teardown();                                                  \
            }), true);                                                       \
    }

// Registration variant routed through a per-file adapter for case families
#define IAM_FUZZ_REGISTER_VIA(adapter, func)                                 \
    namespace {                                                              \
    static const bool FUZZ_REGISTERED_##func =                               \
        (::OHOS::UserIam::Common::FuzzRegistry::Register(                    \
            [](Parcel &parcel) { adapter(func, parcel); }),                  \
         true);                                                              \
    }

// Shared dispatch guard used by per-domain LLVMFuzzerTestOneInput mains.
class FuzzDispatcher {
public:
    static void Dispatch(const uint8_t *data, size_t length)
    {
        if (data == nullptr || length < sizeof(uint32_t)) {
            return;
        }
        constexpr size_t MIN_REM_FOR_ENV = 16;
        constexpr size_t MAX_ENV_BYTES = 1024;
        size_t rem = length - sizeof(uint32_t);
        size_t envLen = (rem >= MIN_REM_FOR_ENV) ? std::min<size_t>(rem / 2, MAX_ENV_BYTES) :
            ((rem >= 8) ? rem / 3 : 0);
        size_t parcelLen = length - envLen;
        Parcel parcel;
        if (!parcel.WriteBuffer(data, parcelLen)) {
            return;
        }
        parcel.RewindRead(0);
        const auto &funcs = FuzzRegistry::GetAllFunctions();
        if (funcs.empty()) {
            return;
        }
        uint32_t index = parcel.ReadUint32() % funcs.size();
        // bound around the post-dispatch hook too: it drains pending tasks
        // (which read the env) before the teardown cleanup runs disarmed
        FuzzEnv::Scope envScope(data + parcelLen, envLen);
        funcs[index](parcel);
        FuzzRegistry::RunPostDispatchHook();
    }
};
} // namespace Common
} // namespace UserIam
} // namespace OHOS

#endif // IAM_FUZZ_REGISTRY_H
