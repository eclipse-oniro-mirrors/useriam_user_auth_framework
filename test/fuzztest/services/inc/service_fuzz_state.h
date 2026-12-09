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

#ifndef IAM_SERVICE_FUZZ_STATE_H
#define IAM_SERVICE_FUZZ_STATE_H

#include <string>

// Per-case state reset of the service-side fuzz binary (UserAuthServiceFuzzTest),
// installed as the FuzzRegistry post-dispatch hook so every case starts from
// drained queues and empty pools.

namespace OHOS {
namespace UserIam {
namespace UserAuth {
// Drain the dummy task queue, delete pooled contexts, clear the resource
// node pool and the IpcCommon mock state, then drop leftover tasks/timers.
void ResetServiceFuzzState();
// Install ResetServiceFuzzState as the fuzz post-dispatch hook.
void InstallServiceFuzzStateResetHook();
// Run one no-op task through the fake serial thread and wait for it.
void SyncSerialThread();
// SyncSerialThread twice: teardown tasks may re-post a follow-up event.
void DrainSingletonThread();
// Create the fd-level cases' scratch directory under /data/local/tmp, one
// level at a time (existing levels are kept).
void EnsureFuzzScratchDir();
// Path of the scratch directory itself.
std::string GetFuzzScratchDirPath();
// Full path of a file with the given name inside the scratch directory.
std::string GetFuzzScratchFilePath(const std::string &name);
// Unlink every file in the scratch directory and remove its levels again.
void RemoveFuzzScratchDir();
// Force construction of the lazy singletons the widget teardown chain races
// against, so their threads exist before any case stops them.
void InstallSingletonThreadStopHook();
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_SERVICE_FUZZ_STATE_H
