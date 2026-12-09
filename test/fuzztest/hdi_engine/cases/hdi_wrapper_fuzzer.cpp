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

#define LOG_FILE_ID LOG_FILE_HDI_WRAPPER

#include "hdi_wrapper.h"

#include <cstdint>
#include <string>
#include <vector>

#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "parcel.h"

#define LOG_TAG "USER_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// NOTE: in this target both functions are provided by the in-tree HDI dummy,
// so the wrapper resolves its entry points without the real HDF driver.

void FuzzGetHdiInstance(Parcel &parcel)
{
    IAM_LOGI("start");
    (void)HdiWrapper::GetHdiInstance();
    IAM_LOGI("end");
}

void FuzzGetHdiRemoteObjInstance(Parcel &parcel)
{
    IAM_LOGI("start");
    (void)HdiWrapper::GetHdiRemoteObjInstance();
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzGetHdiInstance);
IAM_FUZZ_REGISTER(FuzzGetHdiRemoteObjInstance);
}

} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
