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

// Branch-driven cases for services/core/src/engine_state_manager.cpp. Null

#define LOG_FILE_ID LOG_FILE_ENGINE_STATE_MANAGER

#include "engine_state_manager.h"

#include <cstdint>

#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "mock_iuser_auth_engine.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// Null-callback arms and fresh-state registration without a trigger.
void FuzzEngineRegisterIdle(Parcel &parcel)
{
    IAM_LOGI("start");
    EngineStateManager &manager = EngineStateManager::GetInstance();
    manager.RegisterEngineReadyCallback(nullptr); // null ready callback arm
    manager.RegisterEngineUnavailableCallback(nullptr); // null stop callback arm
    manager.RegisterEngineReadyCallback([]() { IAM_LOGI("ready cb idle"); }); // no trigger: state unset
    manager.RegisterEngineUnavailableCallback([]() { IAM_LOGI("stop cb idle"); }); // no trigger: state unset
    manager.OnEngineUnavailable(); // state unset: already-unavailable early arm
    DrainPendingTasks();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}

// Full running/unavailable cycle: repeat transitions take the early arms,
// registering while running or unavailable triggers immediately.
void FuzzEngineTransitions(Parcel &parcel)
{
    IAM_LOGI("start");
    EngineStateManager &manager = EngineStateManager::GetInstance();
    manager.RegisterEngineReadyCallback([]() { IAM_LOGI("ready cb"); });
    manager.RegisterEngineUnavailableCallback([]() { IAM_LOGI("stop cb"); });
    manager.StartSubscribe();
    manager.StartSubscribe(); // idempotent arm
    MockIUserAuthEngine &engine = MockIUserAuthEngine::Instance();
    engine.FireStatusCallback(true); // OnEngineReady: ready callbacks run
    manager.RegisterEngineReadyCallback([]() { IAM_LOGI("ready cb while running"); }); // immediate trigger arm
    engine.FireStatusCallback(true); // OnEngineReady repeat: early arm
    manager.RegisterEngineUnavailableCallback([]() { IAM_LOGI("stop cb while running"); }); // no trigger arm
    engine.FireStatusCallback(false); // OnEngineUnavailable: stop callbacks run
    manager.RegisterEngineUnavailableCallback([]() { IAM_LOGI("stop cb while down"); }); // immediate trigger arm
    manager.RegisterEngineReadyCallback([]() { IAM_LOGI("ready cb while down"); }); // no trigger arm
    engine.FireStatusCallback(false); // OnEngineUnavailable repeat: early arm
    DrainPendingTasks();
    (void)parcel.ReadBool();
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzEngineRegisterIdle);
IAM_FUZZ_REGISTER(FuzzEngineTransitions);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
