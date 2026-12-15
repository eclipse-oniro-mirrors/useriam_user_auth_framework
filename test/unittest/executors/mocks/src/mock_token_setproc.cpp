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

// Test-side replacement for the access_token process level first caller token:
// the real implementation talks to /dev/access_token_id, which is not available
// on the host, so the value is kept in memory and the write count and the last
// written value are recorded.

#include "mock_token_setproc.h"

#include <atomic>

namespace {
std::atomic<uint64_t> g_firstCallerTokenId {0};
std::atomic<uint32_t> g_setCount {0};
std::atomic<bool> g_setFail {false};
std::atomic<uint64_t> g_lastWrittenTokenId {0};
} // namespace

extern "C" {
uint64_t GetFirstCallerTokenID(void)
{
    return g_firstCallerTokenId.load();
}

int SetFirstCallerTokenID(uint64_t tokenID)
{
    g_setCount.fetch_add(1);
    if (g_setFail.load()) {
        return -1;
    }
    g_firstCallerTokenId.store(tokenID);
    g_lastWrittenTokenId.store(tokenID);
    return 0;
}
} // extern "C"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
void MockTokenSetProc::SetValue(uint64_t tokenId)
{
    g_firstCallerTokenId.store(tokenId);
}

uint64_t MockTokenSetProc::GetValue()
{
    return g_firstCallerTokenId.load();
}

uint32_t MockTokenSetProc::GetSetCount()
{
    return g_setCount.load();
}

uint64_t MockTokenSetProc::GetLastWrittenValue()
{
    return g_lastWrittenTokenId.load();
}

void MockTokenSetProc::SetFailFlag(bool fail)
{
    g_setFail.store(fail);
}

void MockTokenSetProc::Reset()
{
    g_firstCallerTokenId.store(0);
    g_setCount.store(0);
    g_setFail.store(false);
    g_lastWrittenTokenId.store(0);
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
