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

// Shadow of libhisysevent's hisysevent.h for test binaries: HiSysEventWrite
// records the event into a process-local table instead of writing to hiview,
// so tests can assert on DFX output without the real service.

#ifndef TEST_COMMON_SHADOW_DFX_HISYSEVENT_H
#define TEST_COMMON_SHADOW_DFX_HISYSEVENT_H

#include <cstdint>
#include <mutex>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace OHOS {
namespace HiviewDFX {
// One recorded HiSysEventWrite call: domain/event name plus the flat key/value
// pairs as passed at the call site.
struct HiSysEventRecord {
    std::string domain;
    std::string eventName;
    int32_t eventType = 0;
    std::vector<std::pair<std::string, std::string>> pairs;
};

class HiSysEvent {
public:
    // constexpr members of a struct cannot reference the struct itself while
    // it is still incomplete, so the domain value lives in a completed base.
    struct DomainName {
        const char *name;
    };

    struct Domain : DomainName {
        static constexpr DomainName USERIAM_FWK { "USERIAM_FWK" };
    };

    enum EventType {
        FAULT = 1,
        STATISTIC = 2,
        SECURITY = 3,
        BEHAVIOR = 4,
    };
};

// Test hooks over the recorded events. Records() is capped by nothing; call
// Reset() per case to keep memory bounded.
class HiSysEventRecorder {
public:
    static std::vector<HiSysEventRecord> &Records()
    {
        static std::vector<HiSysEventRecord> records;
        return records;
    }

    static void Reset()
    {
        std::lock_guard<std::mutex> lock(GetMutex());
        Records().clear();
        WriteResult() = 0;
    }

    static int32_t GetWriteResult()
    {
        std::lock_guard<std::mutex> lock(GetMutex());
        return WriteResult();
    }

    // Overrides what HiSysEventWrite returns; 0 mirrors a successful write.
    static void SetWriteResult(int32_t result)
    {
        std::lock_guard<std::mutex> lock(GetMutex());
        WriteResult() = result;
    }

    static void AppendPair(HiSysEventRecord &record) {}

    template<typename T, typename... Rest>
    static void AppendPair(HiSysEventRecord &record, const std::string &key, T value, Rest... rest)
    {
        record.pairs.emplace_back(key, ValueString(value));
        AppendPair(record, rest...);
    }

    template<typename... Types>
    static int32_t Write(const HiSysEvent::DomainName &domain, const std::string &eventName,
        HiSysEvent::EventType type, Types... keyValues)
    {
        HiSysEventRecord record;
        record.domain = domain.name;
        record.eventName = eventName;
        record.eventType = static_cast<int32_t>(type);
        AppendPair(record, keyValues...);
        std::lock_guard<std::mutex> lock(GetMutex());
        Records().push_back(std::move(record));
        return WriteResult();
    }

private:
    static std::mutex &GetMutex()
    {
        static std::mutex mutex;
        return mutex;
    }

    static int32_t &WriteResult()
    {
        static int32_t result = 0;
        return result;
    }

    template<typename T>
    static std::string ValueString(const T &value)
    {
        if constexpr (std::is_same_v<T, bool>) {
            return value ? "true" : "false";
        } else if constexpr (std::is_arithmetic_v<T>) {
            return std::to_string(value);
        } else {
            return std::string(value);
        }
    }
};
} // namespace HiviewDFX
} // namespace OHOS

#define HiSysEventWrite(domain, eventName, type, ...) \
    OHOS::HiviewDFX::HiSysEventRecorder::Write(domain, eventName, type, ##__VA_ARGS__)

#endif // TEST_COMMON_SHADOW_DFX_HISYSEVENT_H
