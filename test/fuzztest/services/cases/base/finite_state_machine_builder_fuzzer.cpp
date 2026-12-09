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

// Branch-driven cases for services/base/src/finite_state_machine_builder.cpp.

#define LOG_FILE_ID LOG_FILE_FINITE_STATE_MACHINE_BUILDER

#include "finite_state_machine.h"

#include <cstdint>
#include <memory>

#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr uint32_t STATE_A = 1;
constexpr uint32_t STATE_B = 2;
constexpr uint32_t EVENT_GO = 3;

void FuzzFsmBuilderInvalid(Parcel &parcel)
{
    IAM_LOGI("start");
    auto builder = FiniteStateMachine::Builder::New("fuzz-invalid", STATE_A);
    IF_FALSE_LOGE_AND_RETURN(builder != nullptr);
    (void)builder->MakeTransition(STATE_A, EVENT_GO, STATE_B); // no-action insert
    (void)builder->MakeTransition(STATE_A, EVENT_GO, STATE_A); // duplicate insert flips invalid
    (void)builder->MakeOnStateEnter(STATE_B, [](FiniteStateMachine &machine, uint32_t state) {
        static_cast<void>(machine);
        static_cast<void>(state);
    });
    (void)builder->MakeOnStateEnter(STATE_B, nullptr); // duplicate enter insert flips invalid
    std::shared_ptr<FiniteStateMachine> machine = builder->Build();
    IF_FALSE_LOGE_AND_RETURN(machine == nullptr);
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}

void FuzzFsmBuilderValid(Parcel &parcel)
{
    IAM_LOGI("start");
    auto owner = std::make_shared<int>(1);
    auto builder = FiniteStateMachine::Builder::New("fuzz-valid", STATE_A);
    IF_FALSE_LOGE_AND_RETURN(builder != nullptr);
    (void)builder->MakeTransition(STATE_A, EVENT_GO, STATE_B,
        [](FiniteStateMachine &machine, uint32_t state) {
            static_cast<void>(machine);
            static_cast<void>(state);
        });
    (void)builder->MakeOnStateEnter(STATE_B, nullptr); // null enter action kept
    (void)builder->MakeOnStateLeave(STATE_A, [](FiniteStateMachine &machine, uint32_t state) {
        static_cast<void>(machine);
        static_cast<void>(state);
    });
    if (parcel.ReadBool()) {
        (void)builder->MakeOnStateLeave(STATE_B, nullptr); // duplicate leave insert flips invalid
        std::shared_ptr<FiniteStateMachine> invalid = builder->Build();
        IF_FALSE_LOGE_AND_RETURN(invalid == nullptr);
        IAM_LOGI("end");
        return;
    }
    (void)builder->SetOwnerLifetime(owner);
    std::shared_ptr<FiniteStateMachine> machine = builder->Build();
    IF_FALSE_LOGE_AND_RETURN(machine != nullptr);
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzFsmBuilderInvalid);
IAM_FUZZ_REGISTER(FuzzFsmBuilderValid);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
