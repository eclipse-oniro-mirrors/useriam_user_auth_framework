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

#include "fake_parameter.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "immortal_storage.h"
#include "parameter.h"
#include "securec.h"

namespace {
// Mirrors the init return value for a null key/value: callers treat any
// negative number as a failed read/write, keep one named constant instead of
// scattering the magic number.
constexpr int PARAM_INVALID_ARG = -9;

// A watcher registered through the fake: the key prefix, the callback and the
// caller context together identify one registration.
struct FakeWatcher {
    std::string keyPrefix;
    ParameterChgPtr callback;
    void *context;
};

// All mutable fake-table state in one place so the file needs a single
// immortal instance (see Immortal).
struct FakeParameterState {
    std::mutex mutex;
    std::map<std::string, std::string> table;
    std::vector<FakeWatcher> watchers;
};

// Exit-time safety: the param callbacks may run while business statics are
FakeParameterState &FakeParameterStateHolder()
{
    return OHOS::UserIam::UserAuth::Immortal<FakeParameterState>();
}

// Copies one string into the caller buffer, rejecting an undersized buffer the
// same way init does: the terminator must fit, the return is the byte count.
int CopyStoredString(const std::string &stored, char *value, uint32_t len)
{
    if (stored.size() + 1 > len) {
        return -1;
    }
    stored.copy(value, stored.size());
    value[stored.size()] = '\0';
    return static_cast<int>(stored.size());
}

bool IsPrefixMatch(const std::string &keyPrefix, const char *key)
{
    return strncmp(key, keyPrefix.c_str(), keyPrefix.size()) == 0;
}

// Caller must hold the state mutex (invoked from SetParameter under lock).
std::vector<FakeWatcher> TakeMatchingWatchers(const char *key)
{
    auto &state = FakeParameterStateHolder();
    std::vector<FakeWatcher> matching;
    for (const auto &watcher : state.watchers) {
        if (watcher.callback != nullptr && IsPrefixMatch(watcher.keyPrefix, key)) {
            matching.push_back(watcher);
        }
    }
    return matching;
}
} // namespace

extern "C" {
int GetParameter(const char *key, const char *def, char *value, uint32_t len)
{
    if (key == nullptr || value == nullptr) {
        return PARAM_INVALID_ARG;
    }
    {
        auto &state = FakeParameterStateHolder();
        std::lock_guard<std::mutex> lock(state.mutex);
        auto it = state.table.find(key);
        if (it != state.table.end()) {
            return CopyStoredString(it->second, value, len);
        }
    }
    return def == nullptr ? PARAM_INVALID_ARG : CopyStoredString(def, value, len);
}

// Deterministic stand-in for the device udid so remote-connect lookups do not
// follow the host's system parameter.
int GetDevUdid(char *udid, int size)
{
    if (udid == nullptr || size <= 0) {
        return PARAM_INVALID_ARG;
    }
    static const char fakeUdid[] = "0123456789ABCDEF";
    size_t fakeLen = strlen(fakeUdid);
    if (fakeLen + 1 > static_cast<size_t>(size)) {
        return PARAM_INVALID_ARG;
    }
    if (memcpy_s(udid, size, fakeUdid, fakeLen) != EOK) {
        return PARAM_INVALID_ARG;
    }
    udid[fakeLen] = '\0';
    return static_cast<int>(fakeLen);
}

int SetParameter(const char *key, const char *value)
{
    if (key == nullptr || value == nullptr) {
        return PARAM_INVALID_ARG;
    }
    std::vector<FakeWatcher> matching;
    {
        auto &state = FakeParameterStateHolder();
        std::lock_guard<std::mutex> lock(state.mutex);
        auto it = state.table.find(key);
        if (it != state.table.end() && it->second == value) {
            return 0;
        }
        state.table[key] = value;
        matching = TakeMatchingWatchers(key);
    }
    for (const auto &watcher : matching) {
        watcher.callback(key, value, watcher.context);
    }
    return 0;
}

int WatchParameter(const char *keyPrefix, ParameterChgPtr callback, void *context)
{
    if (keyPrefix == nullptr) {
        return PARAM_INVALID_ARG;
    }
    auto &state = FakeParameterStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.watchers.push_back({ keyPrefix, callback, context });
    return 0;
}

int RemoveParameterWatcher(const char *keyPrefix, ParameterChgPtr callback, void *context)
{
    if (keyPrefix == nullptr) {
        return PARAM_INVALID_ARG;
    }
    auto &state = FakeParameterStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    auto &watchers = state.watchers;
    watchers.erase(std::remove_if(watchers.begin(), watchers.end(),
        [keyPrefix, callback, context](const FakeWatcher &watcher) {
            return watcher.keyPrefix == keyPrefix && watcher.callback == callback &&
                watcher.context == context;
        }),
        watchers.end());
    return 0;
}
} // extern "C"

namespace OHOS {
namespace system {
// C++ wrappers over the same fake table: widget_context reads the build
// product and the follow-caller switch through this layer.
std::string GetParameter(const std::string &key, const std::string &def)
{
    char valueBuffer[256] = { 0 };
    int ret = ::GetParameter(key.c_str(), def.c_str(), valueBuffer, sizeof(valueBuffer));
    if (ret < 0) {
        return def;
    }
    return std::string(valueBuffer, static_cast<size_t>(ret));
}

bool SetParameter(const std::string &key, const std::string &value)
{
    return ::SetParameter(key.c_str(), value.c_str()) == 0;
}
} // namespace system
} // namespace OHOS

namespace OHOS {
namespace UserIam {
namespace UserAuth {
void FakeParameterReset()
{
    auto &state = FakeParameterStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.table.clear();
    state.watchers.clear();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
