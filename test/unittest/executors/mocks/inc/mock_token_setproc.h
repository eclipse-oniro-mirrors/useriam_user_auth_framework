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

#ifndef MOCK_TOKEN_SETPROC_H
#define MOCK_TOKEN_SETPROC_H

#include <cstdint>

namespace OHOS {
namespace UserIam {
namespace UserAuth {
/**
 * @brief 进程级首个调用方 token 的内存替身。
 *
 * 真实的 access_token 实现通过 /dev/access_token_id 读写进程级 token，
 * 主机环境没有该设备节点，单测用内存值替代并记录写入次数与最近一次写入的值，
 * 以便校验首个调用方 token 的声明分支。
 */
class MockTokenSetProc {
public:
    /**
     * @brief 设置进程级首个调用方 token 的当前值
     */
    static void SetValue(uint64_t tokenId);

    /**
     * @brief 取进程级首个调用方 token 的当前值
     */
    static uint64_t GetValue();

    /**
     * @brief 取 SetFirstCallerTokenID 的调用次数
     */
    static uint32_t GetSetCount();

    /**
     * @brief 取 SetFirstCallerTokenID 最近一次写入的值，声明失败时保持原值
     */
    static uint64_t GetLastWrittenValue();

    /**
     * @brief 设置 SetFirstCallerTokenID 是否返回失败
     */
    static void SetFailFlag(bool fail);

    /**
     * @brief 复位当前值与调用次数
     */
    static void Reset();
};
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // MOCK_TOKEN_SETPROC_H
