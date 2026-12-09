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

// Branch-driven cases for common/utils/system_param_manager.cpp. The fake
// parameter interception keeps every key off the real device syspara.

#define LOG_FILE_ID LOG_FILE_SYSTEM_PARAM_MANAGER

#include "system_param_manager.h"

#include <cstdint>
#include <string>

#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "parcel.h"
#include "parameter.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr size_t OVERSIZE_VALUE_LEN = 200U;
const char *FUZZ_WATCH_KEY_A = "useriam.fuzztest.watcha";
const char *FUZZ_WATCH_KEY_B = "useriam.fuzztest.watchb";
const char *FUZZ_SET_KEY = "useriam.fuzztest.set";
const char *FUZZ_TWICE_KEY = "useriam.fuzztest.twice";
const char *FUZZ_LONG_KEY = "useriam.fuzztest.long";

// Same function pointer every dispatch, so the manager's watcher list stays
// deduplicated across dispatches.
void FuzzParamWatcher(const std::string &value)
{
    IAM_LOGI("fuzz param watcher got %{public}zu bytes", value.size());
}

// Watch arms: null callback, first register, duplicate key+callback, second
// key; then the change fan-out through the fake table in both directions.
void FuzzSystemParamWatch(Parcel &parcel)
{
    IAM_LOGI("start");
    SystemParamManager &manager = SystemParamManager::GetInstance();
    manager.WatchParam(FUZZ_WATCH_KEY_A, nullptr); // null callback arm
    manager.WatchParam(FUZZ_WATCH_KEY_A, FuzzParamWatcher); // first register
    manager.WatchParam(FUZZ_WATCH_KEY_A, FuzzParamWatcher); // same key+callback arm
    manager.WatchParam(FUZZ_WATCH_KEY_B, FuzzParamWatcher); // second key, new callback entry
    (void)SetParameter(FUZZ_WATCH_KEY_A, parcel.ReadBool() ? "v1" : "v2"); // fires OnParamChg -> OnParamChange
    (void)SetParameter(FUZZ_WATCH_KEY_B, "v3");
    manager.OnParamChange("useriam.fuzztest.other", "x"); // non-matching key arm
    manager.OnParamChange(FUZZ_WATCH_KEY_A, ""); // matching key, direct call
    IAM_LOGI("end");
}

// Set / Get arms: no-change short circuit, set-twice with an unchanged first
// value, value read-back and the oversize-value default arm.
void FuzzSystemParamSet(Parcel &parcel)
{
    IAM_LOGI("start");
    SystemParamManager &manager = SystemParamManager::GetInstance();
    manager.SetParam(FUZZ_SET_KEY, parcel.ReadBool() ? "a" : "b"); // set new value
    manager.SetParam(FUZZ_SET_KEY, "a"); // second call: no-change arm
    manager.SetParamTwice(FUZZ_TWICE_KEY, "x", "y"); // fresh key: both writes
    manager.SetParamTwice(FUZZ_TWICE_KEY, "y", "z"); // current == value1: first write skipped
    std::string value = manager.GetParam(FUZZ_SET_KEY, "fallback");
    const std::string longValue(OVERSIZE_VALUE_LEN, 'L');
    (void)SetParameter(FUZZ_LONG_KEY, longValue.c_str());
    std::string defaulted = manager.GetParam(FUZZ_LONG_KEY, "default"); // oversize value -> default arm
    IAM_LOGI("fuzz read back %{public}zu / %{public}zu bytes", value.size(), defaulted.size());
    IAM_LOGI("end");
}
} // namespace

IAM_FUZZ_REGISTER(FuzzSystemParamWatch);
IAM_FUZZ_REGISTER(FuzzSystemParamSet);
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
