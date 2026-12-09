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

// Link-time fake for the HDI service manager: lets executor paths that need a
// non-null IServiceManager::Get() take their success route in unit tests while
// GetService() stays empty so no real HDI driver is contacted.

#include <string>
#include <vector>

#include "iservmgr_hdi.h"

using namespace OHOS::HDI::ServiceManager::V1_0;

namespace {
constexpr int32_t SERVSTAT_STUB_UNHANDLED_CODE = -1;

class DummyHdiServiceManager : public IServiceManager {
public:
    DummyHdiServiceManager() = default;
    ~DummyHdiServiceManager() override = default;

    ::OHOS::sptr<::OHOS::IRemoteObject> GetService(const char *serviceName) override
    {
        (void)serviceName;
        return nullptr;
    }

    int32_t ListAllService(std::vector<HdiServiceInfo> &serviceInfos) override
    {
        (void)serviceInfos;
        return -1;
    }

    int32_t RegisterServiceStatusListener(::OHOS::sptr<IServStatListener> listener, uint16_t deviceClass) override
    {
        (void)listener;
        (void)deviceClass;
        return 0; // HDF_SUCCESS
    }

    int32_t UnregisterServiceStatusListener(::OHOS::sptr<IServStatListener> listener) override
    {
        (void)listener;
        return 0; // HDF_SUCCESS
    }

    int32_t ListServiceByInterfaceDesc(std::vector<std::string> &serviceNames, const char *interfaceDesc) override
    {
        (void)serviceNames;
        (void)interfaceDesc;
        return -1;
    }
};
} // namespace

::OHOS::sptr<IServiceManager> IServiceManager::Get()
{
    static ::OHOS::sptr<IServiceManager> instance = new DummyHdiServiceManager();
    return instance;
}

int ServStatListenerStub::OnRemoteRequest(uint32_t code, ::OHOS::MessageParcel &data, ::OHOS::MessageParcel &reply,
    ::OHOS::MessageOption &option)
{
    (void)code;
    (void)data;
    (void)reply;
    (void)option;
    return SERVSTAT_STUB_UNHANDLED_CODE;
}
