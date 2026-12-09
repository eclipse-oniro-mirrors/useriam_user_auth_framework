/*
 * Copyright (C) 2022 Huawei Device Co., Ltd.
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

#include "mock_iuser_auth_interface.h"

#include "memory"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
using namespace testing;
using namespace testing::ext;
std::shared_ptr<IUserAuthInterface> HdiWrapper::GetHdiInstance()
{
    return MockIUserAuthInterface::Holder::GetInstance().Get();
}

sptr<IRemoteObject> HdiWrapper::GetHdiRemoteObjInstance()
{
    sptr<IRemoteObject> tmp(nullptr);
    return tmp;
}

MockIUserAuthInterface::Holder::Holder() = default;

MockIUserAuthInterface::Holder::~Holder() = default;

std::shared_ptr<MockIUserAuthInterface> MockIUserAuthInterface::Holder::Get()
{
    std::lock_guard<std::mutex> guard(mutex_);
    if (disabled_) {
        return nullptr;
    }
    if (!mock_) {
        mock_ = std::make_shared<MockIUserAuthInterface>();
    }
    return mock_;
}

void MockIUserAuthInterface::Holder::Reset()
{
    std::lock_guard<std::mutex> guard(mutex_);
    mock_ = nullptr;
    disabled_ = false;
}

void MockIUserAuthInterface::Holder::Set(std::shared_ptr<MockIUserAuthInterface> mock)
{
    std::lock_guard<std::mutex> guard(mutex_);
    bool cleared = (mock == nullptr);
    mock_ = std::move(mock);
    disabled_ = cleared;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
