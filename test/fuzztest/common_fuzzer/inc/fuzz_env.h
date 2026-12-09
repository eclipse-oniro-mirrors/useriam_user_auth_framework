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

#ifndef IAM_FUZZ_ENV_H
#define IAM_FUZZ_ENV_H

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

#include "iam_common_defines.h"

namespace OHOS {
namespace UserIam {
namespace Common {

// Per-dispatch byte cursor over a reserved slice of the fuzz input, bound by
class FuzzEnv {
public:
    static constexpr uint32_t MAX_WRAPS = 64;

    // RAII binding for one dispatch; nested or leftover binds are not expected.
    class Scope {
    public:
        Scope(const uint8_t *data, size_t size)
        {
            Current().Bind(data, size);
        }

        ~Scope()
        {
            Current().Clear();
        }

        Scope(const Scope &) = delete;
        Scope &operator=(const Scope &) = delete;
        Scope(Scope &&) = delete;
        Scope &operator=(Scope &&) = delete;
    };

    static FuzzEnv &Current()
    {
        static FuzzEnv env;
        return env;
    }

    void Bind(const uint8_t *data, size_t size)
    {
        data_ = data;
        size_ = size;
        pos_ = 0;
        wrapCount_ = 0;
    }

    void Clear()
    {
        data_ = nullptr;
        size_ = 0;
        pos_ = 0;
        wrapCount_ = 0;
    }

    bool HasBytes() const
    {
        return data_ != nullptr && size_ > 0 && wrapCount_ < MAX_WRAPS;
    }

    size_t RemainingBytes() const
    {
        return pos_ < size_ ? size_ - pos_ : 0;
    }

    bool ConsumeBool(bool defaultVal = false)
    {
        return (ConsumeUint8(defaultVal ? 1 : 0) & 1U) != 0;
    }

    // true with numerator/denominator probability when armed. One byte of
    // budget whenever the denominator fits a byte (every denominator in this
    // tree is <= 100); wider denominators fall back to ConsumeUint32.
    bool ConsumeChance(uint32_t numerator, uint32_t denominator, bool defaultVal = false)
    {
        if (!HasBytes() || denominator == 0) {
            return defaultVal;
        }
        if (denominator <= UINT8_MAX + 1) {
            return (static_cast<uint32_t>(ConsumeUint8()) % denominator) < numerator;
        }
        return (ConsumeUint32() % denominator) < numerator;
    }

    uint8_t ConsumeUint8(uint8_t defaultVal = 0)
    {
        if (!HasBytes()) {
            return defaultVal;
        }
        uint8_t value = static_cast<uint8_t>(data_[pos_] ^ static_cast<uint8_t>(wrapCount_ * 0x9EU));
        ++pos_;
        if (pos_ >= size_) {
            pos_ = 0;
            ++wrapCount_;
        }
        return value;
    }

    uint16_t ConsumeUint16(uint16_t defaultVal = 0)
    {
        uint16_t low = ConsumeUint8(static_cast<uint8_t>(defaultVal & 0xFFU));
        uint16_t high = ConsumeUint8(static_cast<uint8_t>((defaultVal >> 8U) & 0xFFU));
        return static_cast<uint16_t>(low | static_cast<uint16_t>(high << 8U));
    }

    uint32_t ConsumeUint32(uint32_t defaultVal = 0)
    {
        uint32_t value = 0;
        for (size_t i = 0; i < sizeof(uint32_t); ++i) {
            value |= static_cast<uint32_t>(ConsumeUint8(static_cast<uint8_t>(
                (defaultVal >> (8U * i)) & 0xFFU))) << (8U * i);
        }
        return value;
    }

    int32_t ConsumeInt32(int32_t defaultVal = 0)
    {
        return static_cast<int32_t>(ConsumeUint32(static_cast<uint32_t>(defaultVal)));
    }

    uint64_t ConsumeUint64(uint64_t defaultVal = 0)
    {
        uint64_t value = 0;
        for (size_t i = 0; i < sizeof(uint64_t); ++i) {
            value |= static_cast<uint64_t>(ConsumeUint8(static_cast<uint8_t>(
                (defaultVal >> (8U * i)) & 0xFFU))) << (8U * i);
        }
        return value;
    }

    int64_t ConsumeInt64(int64_t defaultVal = 0)
    {
        return static_cast<int64_t>(ConsumeUint64(static_cast<uint64_t>(defaultVal)));
    }

    // Uniform in [minVal, maxVal]; minVal when the range is degenerate. The
    // arithmetic below is unsigned, so negative endpoints are treated as
    // degenerate instead of collapsing silently.
    template <typename T>
    T ConsumeInRange(T minVal, T maxVal, T defaultVal)
    {
        if (!HasBytes() || minVal < 0 || maxVal < 0 || maxVal <= minVal) {
            return minVal;
        }
        uint64_t lo = static_cast<uint64_t>(minVal);
        uint64_t hi = static_cast<uint64_t>(maxVal);
        if (hi <= lo) {
            return minVal;
        }
        uint64_t span = hi - lo + 1;
        uint64_t offset = (span <= UINT8_MAX + 1) ? (static_cast<uint64_t>(ConsumeUint8()) % span) :
            (static_cast<uint64_t>(ConsumeUint32()) % span);
        return static_cast<T>(static_cast<int64_t>(lo + offset));
    }

    template <typename T>
    T PickOne(std::initializer_list<T> choices, T defaultVal)
    {
        if (choices.size() == 0 || !HasBytes()) {
            return defaultVal;
        }
        size_t index = (choices.size() <= UINT8_MAX + 1) ? static_cast<size_t>(ConsumeUint8()) % choices.size() :
            static_cast<size_t>(ConsumeUint32()) % choices.size();
        return *(choices.begin() + static_cast<std::ptrdiff_t>(index));
    }

    // Up to maxLen pseudo-fresh bytes (hard-capped at 64); empty when disarmed.
    std::vector<uint8_t> ConsumeBytes(size_t maxLen)
    {
        std::vector<uint8_t> out;
        if (!HasBytes() || maxLen == 0) {
            return out;
        }
        size_t cap = std::min<size_t>(maxLen, 64);
        size_t len = static_cast<size_t>(ConsumeUint8()) % (cap + 1);
        out.reserve(len);
        for (size_t i = 0; i < len; ++i) {
            out.push_back(ConsumeUint8());
        }
        return out;
    }

    std::string ConsumeString(size_t maxLen)
    {
        std::vector<uint8_t> bytes = ConsumeBytes(maxLen);
        return std::string(bytes.begin(), bytes.end());
    }

    // ResultCode biased toward SUCCESS: armed, successPct% SUCCESS and else
    // one of the common failure codes; disarmed -> SUCCESS, so a stand-in
    // using this keeps the dummy's success behavior by default.
    int32_t ConsumeResultCode(uint32_t successPct = 70)
    {
        if (!HasBytes()) {
            return UserAuth::SUCCESS;
        }
        constexpr auto percentDen = 100;
        if (ConsumeChance(successPct, percentDen, true)) {
            return UserAuth::SUCCESS;
        }
        return PickOne<int32_t>({
                 UserAuth::FAIL,
                 UserAuth::GENERAL_ERROR,
                 UserAuth::CANCELED,
                 UserAuth::TIMEOUT,
                 UserAuth::TYPE_NOT_SUPPORT,
                 UserAuth::TRUST_LEVEL_NOT_SUPPORT,
                 UserAuth::BUSY,
                 UserAuth::INVALID_PARAMETERS,
                 UserAuth::LOCKED,
                 UserAuth::NOT_ENROLLED,
                 UserAuth::CHECK_PERMISSION_FAILED,
                 UserAuth::INVALID_CONTEXT_ID,
                 UserAuth::CANCELED_FROM_WIDGET,
                 UserAuth::PIN_EXPIRED,
                 UserAuth::COMPLEXITY_CHECK_FAILED,
             },
            UserAuth::GENERAL_ERROR);
    }

private:
    FuzzEnv() = default;
    ~FuzzEnv() = default;
    FuzzEnv(const FuzzEnv &) = delete;
    FuzzEnv &operator=(const FuzzEnv &) = delete;

    const uint8_t *data_ {nullptr};
    size_t size_ {0};
    size_t pos_ {0};
    uint32_t wrapCount_ {0};
};
} // namespace Common
} // namespace UserIam
} // namespace OHOS

#endif // IAM_FUZZ_ENV_H
