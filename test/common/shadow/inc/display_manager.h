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

// Shadow of window_manager's display_manager.h for test binaries: the fold
// status comes from a test knob instead of the display service. The
// SCENE_BOARD_ENABLE branch (display_manager_lite.h) is not built for these
// test targets.

#ifndef TEST_COMMON_SHADOW_DISPLAY_MANAGER_H
#define TEST_COMMON_SHADOW_DISPLAY_MANAGER_H

#include <cstdint>

namespace OHOS {
namespace Rosen {
enum class FoldStatus : uint32_t {
    UNKNOWN = 0,
    EXPANDED,
    FOLDED,
    HALF_FOLDED,
};

class DisplayManager {
public:
    static DisplayManager &GetInstance()
    {
        static DisplayManager instance;
        return instance;
    }

    FoldStatus GetFoldStatus() const
    {
        return foldStatus_;
    }

    static void SetFoldStatus(FoldStatus status)
    {
        foldStatus_ = status;
    }

private:
    DisplayManager() = default;

    // UNKNOWN mirrors the test device, where no display service answers the
    // query and the fold status stays unknown.
    static inline FoldStatus foldStatus_ = FoldStatus::UNKNOWN;
};
} // namespace Rosen
} // namespace OHOS

#endif // TEST_COMMON_SHADOW_DISPLAY_MANAGER_H
