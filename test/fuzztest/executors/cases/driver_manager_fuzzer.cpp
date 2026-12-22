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


#include <cstdint>
#include <mutex>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "device_manager_listener.h"
#include "driver.h"
#include "driver_manager.h"
#include "framework_ready_listener.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "iam_executor_iauth_driver_hdi.h"
#include "iam_executor_iauth_executor_hdi.h"
#include "attributes.h"
#include "custom_command.h"
#include "executor.h"
#include "fake_executor_mgr_wrapper.h"
#include "fake_parameter.h"
#include "iam_common_defines.h"
#include "iam_executor_framework_types.h"
#include "mock_iauth_executor_hdi.h"
#include "mock_system_ability_listener.h"
#include "parameter.h"
#include "parcel.h"
#include "system_ability_definition.h"

#undef private

#define LOG_TAG "USER_AUTH_EXECUTOR"
#define LOG_FILE_ID LOG_FILE_DRIVER_MANAGER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
using namespace std;
using namespace OHOS::UserIam::Common;
using namespace OHOS::UserIam::UserAuth;
class DummyAuthExecutorHdi : public IAuthExecutorHdi {
public:
    DummyAuthExecutorHdi() = default;
    ~DummyAuthExecutorHdi() override = default;

    ResultCode SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode GetExecutorInfo(ExecutorInfo &executorInfo) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::SUCCESS;
        }
        executorInfo.executorSensorHint = fuzzParcel_->ReadInt32();
        executorInfo.authType = static_cast<AuthType>(fuzzParcel_->ReadInt32());
        executorInfo.executorRole = static_cast<ExecutorRole>(fuzzParcel_->ReadInt32());
        executorInfo.executorMatcher = fuzzParcel_->ReadInt32();
        executorInfo.esl = static_cast<ExecutorSecureLevel>(fuzzParcel_->ReadInt32());
        FillFuzzUint8Vector(*fuzzParcel_, executorInfo.publicKey);
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode OnRegisterFinish(const std::vector<uint64_t> &templateIdList,
        const std::vector<uint8_t> &frameworkPublicKey, const std::vector<uint8_t> &extraInfo) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Enroll(uint64_t scheduleId, const EnrollParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Authenticate(uint64_t scheduleId, const AuthenticateParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Identify(uint64_t scheduleId, const IdentifyParam &param,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Delete(const std::vector<uint64_t> &templateIdList) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode Cancel(uint64_t scheduleId) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode SendCommand(PropertyMode commandId, const std::vector<uint8_t> &extraInfo,
        const std::shared_ptr<UserAuth::IExecuteCallback> &callbackObj) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode GetProperty(const std::vector<uint64_t> &templateIdList,
        const std::vector<Attributes::AttributeKey> &keys, Property &property) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        property.authSubType = fuzzParcel_->ReadUint64();
        property.lockoutDuration = fuzzParcel_->ReadInt32();
        property.remainAttempts = fuzzParcel_->ReadInt32();
        property.enrollmentProgress = fuzzParcel_->ReadString();
        property.sensorInfo = fuzzParcel_->ReadString();
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    ResultCode SetCachedTemplates(const std::vector<uint64_t> &templateIdList) override
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return ResultCode::GENERAL_ERROR;
        }
        return static_cast<ResultCode>(fuzzParcel_->ReadInt32());
    }

    void SetParcel(const std::shared_ptr<Parcel> &parcel)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        fuzzParcel_ = parcel;
    }

private:
    std::mutex mutex_;
    std::shared_ptr<Parcel> fuzzParcel_ {nullptr};
};

auto g_executorHdi = UserIam::Common::MakeShared<DummyAuthExecutorHdi>();

class DummyAuthDriverHdi : public IAuthDriverHdi {
public:
    DummyAuthDriverHdi() = default;
    virtual ~DummyAuthDriverHdi() = default;

    void GetExecutorList(std::vector<std::shared_ptr<UserAuth::IAuthExecutorHdi>> &executorList) override
    {
        static const uint32_t maxNum = 20;
        std::lock_guard<std::mutex> lock(mutex_);
        if (fuzzParcel_ == nullptr) {
            return;
        }
        uint32_t num = fuzzParcel_->ReadUint32();
        uint32_t executorNum = num % maxNum;
        for (uint32_t i = 0; i < executorNum; i++) {
            bool isNull = fuzzParcel_->ReadBool();
            if (isNull) {
                executorList.push_back(nullptr);
                continue;
            }
            executorList.push_back(g_executorHdi);
        }
        return;
    }

    void OnHdiDisconnect() override
    {
        return;
    }

    void OnFrameworkDown() override
    {
        return;
    }

    void SetParcel(const std::shared_ptr<Parcel> &parcel)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        fuzzParcel_ = parcel;
    }

private:
    std::mutex mutex_;
    std::shared_ptr<Parcel> fuzzParcel_ {nullptr};
};

auto g_authDriverHdi = UserIam::Common::MakeShared<DummyAuthDriverHdi>();
const std::map<std::string, UserAuth::HdiConfig> GLOBAL_HDI_NAME_TO_CONFIG = {
    {"face_auth_interface_service", {1, g_authDriverHdi}}, {"pin_auth_interface_service", {2, g_authDriverHdi}}};

std::shared_ptr<Driver> CreateDriver(std::shared_ptr<Parcel> parcel)
{
    std::string serviceName = "fuzz_driver_service";
    HdiConfig config = {};
    uint32_t id = parcel->ReadUint32();
    config.id = static_cast<uint16_t>(id);
    bool useNullDriver = parcel->ReadBool();
    if (useNullDriver) {
        config.driver = nullptr;
    } else {
        config.driver = g_authDriverHdi;
    }
    return MakeShared<Driver>(serviceName, config.id, config.driver);
}

void FuzzStart(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    UserAuth::DriverManager::GetInstance().Start(GLOBAL_HDI_NAME_TO_CONFIG, true);
    IAM_LOGI("end");
}

void FuzzDriverOnHdiConnect(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto driver = CreateDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->OnHdiConnect();
    IAM_LOGI("end");
}

void FuzzDriverOnHdiDisconnect(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto driver = CreateDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->OnHdiConnect();
    driver->OnHdiDisconnect();
    IAM_LOGI("end");
}

void FuzzDriverOnFrameworkReady(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto driver = CreateDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->OnHdiConnect();
    driver->OnFrameworkReady();
    IAM_LOGI("end");
}

void FuzzDriverOnFrameworkDown(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto driver = CreateDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->OnFrameworkReady();
    driver->OnFrameworkDown();
    IAM_LOGI("end");
}

void FuzzDriverConnectThenReady(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto driver = CreateDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->OnHdiConnect();
    driver->OnFrameworkReady();
    driver->OnFrameworkDown();
    driver->OnHdiDisconnect();
    IAM_LOGI("end");
}

void FuzzDriverReadyThenConnect(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto driver = CreateDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->OnFrameworkReady();
    driver->OnHdiConnect();
    IAM_LOGI("end");
}

void FuzzDriverRepeatedCallbacks(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto driver = CreateDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->OnHdiConnect();
    driver->OnHdiConnect();
    driver->OnFrameworkReady();
    driver->OnFrameworkReady();
    driver->OnFrameworkDown();
    driver->OnFrameworkDown();
    driver->OnHdiDisconnect();
    driver->OnHdiDisconnect();
    IAM_LOGI("end");
}

void FuzzDriverInit(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto driver = CreateDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->Init();
    IAM_LOGI("end");
}

void FuzzDriverInitAndCallbacks(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto driver = CreateDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->Init();
    driver->OnHdiConnect();
    driver->OnFrameworkReady();
    driver->OnFrameworkDown();
    driver->OnHdiDisconnect();
    IAM_LOGI("end");
}

void FuzzDeviceManagerListenerSubscribe(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto listener = MakeShared<DeviceManagerListener>(
        "fuzz_service",
        []() {},
        []() {});
    if (listener == nullptr) {
        return;
    }
    listener->Subscribe();
    IAM_LOGI("end");
}

void FuzzFrameworkReadyListenerSubscribe(std::shared_ptr<Parcel> parcel)
{
    IAM_LOGI("begin");
    auto listener = std::make_shared<FrameworkReadyListener>(
        []() {},
        []() {});
    if (listener == nullptr) {
        return;
    }
    listener->Subscribe();
    listener->EnsureRegisterExecutors();
    listener->StopTimer();
    IAM_LOGI("end");
}

// Per-family adapter: cases take shared_ptr<Parcel>; hand each case a
// non-owning alias of the dispatch parcel and arm the HDI/driver mocks.
void RunDriverManagerFuzzCase(void (*func)(std::shared_ptr<Parcel>), Parcel &dispatchParcel)
{
    std::shared_ptr<Parcel> parcel(&dispatchParcel, [](Parcel *) {});
    g_executorHdi->SetParcel(parcel);
    g_authDriverHdi->SetParcel(parcel);
    func(parcel);
    g_executorHdi->SetParcel(nullptr);
    g_authDriverHdi->SetParcel(nullptr);
}

IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzStart);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDriverOnHdiConnect);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDriverOnHdiDisconnect);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDriverOnFrameworkReady);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDriverOnFrameworkDown);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDriverConnectThenReady);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDriverReadyThenConnect);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDriverRepeatedCallbacks);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDriverInit);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDriverInitAndCallbacks);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzDeviceManagerListenerSubscribe);
IAM_FUZZ_REGISTER_VIA(RunDriverManagerFuzzCase, FuzzFrameworkReadyListenerSubscribe);
} // namespace

namespace {
using namespace OHOS::UserIam::Common;

const char *COV_SERVICE_NAME = "cov_driver_service";
const char *COV_LISTENER_SERVICE_NAME = "cov_listener_service";
const char *FWK_READY_PARAM_KEY = "bootevent.useriam.fwkready";

// Driver HDI shared by the cases of this file; the adapter arms it with the
std::shared_ptr<MockIAuthExecutorHdi> g_covExecutorHdi = MakeShared<MockIAuthExecutorHdi>();

class CovAuthDriverHdi : public IAuthDriverHdi {
public:
    CovAuthDriverHdi() = default;
    ~CovAuthDriverHdi() override = default;

    void GetExecutorList(std::vector<std::shared_ptr<UserAuth::IAuthExecutorHdi>> &executorList) override
    {
        const uint32_t maxExecutorNum = 4;
        std::lock_guard<std::mutex> lock(mutex_);
        if (parcel_ == nullptr) {
            // Disarmed: one live executor, so Driver::OnHdiConnect always has
            // an executor HDI to wrap instead of the empty-list failure arm.
            executorList.push_back(g_covExecutorHdi);
            return;
        }
        uint32_t executorNum = parcel_->ReadUint32() % maxExecutorNum;
        for (uint32_t i = 0; i < executorNum; i++) {
            executorList.push_back(parcel_->ReadBool() ? nullptr : g_covExecutorHdi);
        }
    }

    void OnHdiDisconnect() override
    {
        IAM_LOGI("driver hdi disconnect");
    }

    void OnFrameworkDown() override
    {
        IAM_LOGI("driver hdi framework down");
    }

    void SetParcel(const std::shared_ptr<Parcel> &parcel)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        parcel_ = parcel;
    }

private:
    std::mutex mutex_;
    std::shared_ptr<Parcel> parcel_ {nullptr};
};

std::shared_ptr<CovAuthDriverHdi> g_covDriverHdi = MakeShared<CovAuthDriverHdi>();
std::shared_ptr<FakeExecutorMgrWrapper> g_covMgrWrapper = MakeShared<FakeExecutorMgrWrapper>();

// Driver manager config with distinct ids: valid, so Start() walks the whole
// per-driver body (create, Init, OnHdiConnect) instead of the validity error.
std::map<std::string, HdiConfig> MakeCovConfigMap(bool nullDriver)
{
    std::map<std::string, HdiConfig> config;
    HdiConfig faceConfig = {};
    HdiConfig pinConfig = {};
    constexpr auto pinDriverId = 2;
    faceConfig.id = 1;
    pinConfig.id = pinDriverId;
    faceConfig.driver = nullDriver ? nullptr : g_covDriverHdi;
    pinConfig.driver = g_covDriverHdi;
    config["cov_face_service"] = faceConfig;
    config["cov_pin_service"] = pinConfig;
    return config;
}

std::shared_ptr<Driver> CreateCovDriver(Parcel &parcel)
{
    HdiConfig config = {};
    config.id = static_cast<uint16_t>(parcel.ReadUint32());
    config.driver = parcel.ReadBool() ? nullptr : g_covDriverHdi;
    return MakeShared<Driver>(std::string(COV_SERVICE_NAME), config.id, config.driver);
}

// IDriverManager::Start (the idriver_manager.cpp forwarder) with a valid map:
// the hasHdi toggle picks between the GetService-guarded and direct
// OnHdiConnect arms of the driver body.
void FuzzDriverManagerStartValid(Parcel &parcel)
{
    IAM_LOGI("start");
    std::map<std::string, HdiConfig> config = MakeCovConfigMap(false);
    (void)IDriverManager::Start(config, parcel.ReadBool());
    IAM_LOGI("end");
}

// Both validity error arms of HdiConfigIsValid: two entries sharing one id,
// and an entry whose driver HDI is null. The empty map takes the success path
// with nothing to iterate.
void FuzzDriverManagerStartInvalid(Parcel &parcel)
{
    IAM_LOGI("start");
    std::map<std::string, HdiConfig> duplicateId;
    HdiConfig first = {};
    HdiConfig second = {};
    first.id = parcel.ReadUint32();
    second.id = first.id;
    first.driver = g_covDriverHdi;
    second.driver = g_covDriverHdi;
    duplicateId["cov_dup_a"] = first;
    duplicateId["cov_dup_b"] = second;
    (void)IDriverManager::Start(duplicateId, true);
    std::map<std::string, HdiConfig> nullDriver = MakeCovConfigMap(true);
    (void)IDriverManager::Start(nullDriver, true);
    std::map<std::string, HdiConfig> empty;
    (void)IDriverManager::Start(empty, parcel.ReadBool());
    IAM_LOGI("end");
}

// Starting twice on the same names: the second pass hits the "already added,
// skip" arm of the manager instead of creating the drivers again.
void FuzzDriverManagerStartDuplicate(Parcel &parcel)
{
    IAM_LOGI("start");
    std::map<std::string, HdiConfig> config = MakeCovConfigMap(false);
    (void)IDriverManager::Start(config, true);
    (void)IDriverManager::Start(config, parcel.ReadBool());
    IAM_LOGI("end");
}

// Drive the HDI service status listener stored by DeviceManagerListener.
void FireHdiListenerWithName(const std::shared_ptr<DeviceManagerListener> &listener, const std::string &serviceName,
    Parcel &parcel)
{
    auto hdiListener = listener->serviceStatusListener_;
    if (hdiListener == nullptr) {
        return;
    }
    HDI::ServiceManager::V1_0::ServiceStatus status;
    status.serviceName = "other_service";
    hdiListener->OnReceive(status);
    status.serviceName = serviceName;
    const uint16_t statusTable[] = {
        HDI::ServiceManager::V1_0::SERVIE_STATUS_START,
        HDI::ServiceManager::V1_0::SERVIE_STATUS_STOP,
        HDI::ServiceManager::V1_0::SERVIE_STATUS_CHANGE,
    };
    for (uint16_t statusValue : statusTable) {
        status.status = parcel.ReadBool() ? statusValue : statusTable[0];
        hdiListener->OnReceive(status);
    }
}

void FireHdiListener(const std::shared_ptr<DeviceManagerListener> &listener, Parcel &parcel)
{
    FireHdiListenerWithName(listener, std::string(COV_LISTENER_SERVICE_NAME), parcel);
}

// Fires the HDI service status listener the given driver's device manager
void FireDriverHdiListener(const std::shared_ptr<Driver> &driver, Parcel &parcel)
{
    auto listener = driver->deviceManagerListener_;
    if (listener == nullptr) {
        return;
    }
    FireHdiListenerWithName(listener, std::string(COV_SERVICE_NAME), parcel);
}

// Full driver lifecycle with the listeners' callbacks actually delivered.
void FuzzDriverLifecycleFired(Parcel &parcel)
{
    IAM_LOGI("start");
    auto driver = CreateCovDriver(parcel);
    if (driver == nullptr) {
        return;
    }
    driver->Init();
    driver->OnHdiConnect();
    FireAllSystemAbilityListeners(true);
    FireDriverHdiListener(driver, parcel);
    driver->OnHdiConnect();
    SetParameter(FWK_READY_PARAM_KEY, "true");
    driver->OnFrameworkReady();
    SetParameter(FWK_READY_PARAM_KEY, "false");
    driver->OnFrameworkDown();
    FireAllSystemAbilityListeners(false);
    driver->OnHdiDisconnect();
    IAM_LOGI("end");
}

// Both listeners standalone: Subscribe (parameter watcher + SA subscribe),
void FuzzListenersSubscribeAndFire(Parcel &parcel)
{
    IAM_LOGI("start");
    auto deviceListener = MakeShared<DeviceManagerListener>(std::string(COV_LISTENER_SERVICE_NAME),
        []() {}, []() {});
    auto nullCbListener = MakeShared<DeviceManagerListener>(std::string(COV_LISTENER_SERVICE_NAME),
        nullptr, nullptr);
    if (deviceListener == nullptr || nullCbListener == nullptr) {
        return;
    }
    deviceListener->Subscribe();
    nullCbListener->Subscribe();
    auto fwkListener = std::make_shared<FrameworkReadyListener>([]() {}, []() {});
    if (fwkListener == nullptr) {
        return;
    }
    fwkListener->Subscribe();
    fwkListener->EnsureRegisterExecutors();
    fwkListener->EnsureRegisterExecutors();
    FireAllSystemAbilityListeners(parcel.ReadBool());
    FireSystemAbilityAdd(parcel.ReadInt32());
    SetParameter(FWK_READY_PARAM_KEY, "true");
    SetParameter(FWK_READY_PARAM_KEY, "false");
    FireHdiListener(deviceListener, parcel);
    FireHdiListener(nullCbListener, parcel);
    fwkListener->StopTimer();
    IAM_LOGI("end");
}

// A process-wide framework ready listener whose retry timer is registered
std::shared_ptr<FrameworkReadyListener> &PersistentFrameworkListener()
{
    static std::shared_ptr<FrameworkReadyListener> listener =
        std::make_shared<FrameworkReadyListener>([]() {}, []() {});
    return listener;
}

// Subscribes the persistent listener and makes sure its retry timer exists,
// then toggles the fwk-ready parameter so whichever timer fire comes first
// sees a well-defined value on both sides across the fuzz run.
void FuzzFrameworkReadyTimer(Parcel &parcel)
{
    IAM_LOGI("start");
    static_cast<void>(parcel);
    auto listener = PersistentFrameworkListener();
    if (listener == nullptr) {
        return;
    }
    listener->Subscribe();
    listener->EnsureRegisterExecutors();
    SetParameter(FWK_READY_PARAM_KEY, "true");
    SetParameter(FWK_READY_PARAM_KEY, "false");
    IAM_LOGI("end");
}

// Minimal executor HDI: only the four pure virtuals are overridden, so the
// eleven default-implemented virtuals of IAuthExecutorHdi
// (iauth_executor_hdi.cpp) run their "not implemented" bodies below.
class MinExecutorHdi : public IAuthExecutorHdi {
public:
    MinExecutorHdi() = default;
    ~MinExecutorHdi() override = default;

    ResultCode GetExecutorInfo(ExecutorInfo &info) override
    {
        info.authType = AuthType::PIN;
        info.executorRole = ExecutorRole::COLLECTOR;
        return ResultCode::SUCCESS;
    }

    ResultCode OnRegisterFinish(const std::vector<uint64_t> &templateIdList,
        const std::vector<uint8_t> &frameworkPublicKey, const std::vector<uint8_t> &extraInfo) override
    {
        static_cast<void>(templateIdList);
        static_cast<void>(frameworkPublicKey);
        static_cast<void>(extraInfo);
        return ResultCode::SUCCESS;
    }

    ResultCode Cancel(uint64_t scheduleId) override
    {
        static_cast<void>(scheduleId);
        return ResultCode::SUCCESS;
    }

    ResultCode SendMessage(uint64_t scheduleId, int32_t srcRole, const std::vector<uint8_t> &msg) override
    {
        static_cast<void>(scheduleId);
        static_cast<void>(srcRole);
        static_cast<void>(msg);
        return ResultCode::SUCCESS;
    }
};

// A driver HDI that keeps the base-class default of OnFrameworkDown, so the
// default body (iam_executor_iauth_driver_hdi.h) runs once.
class DefaultFrameworkDownHdi : public IAuthDriverHdi {
public:
    DefaultFrameworkDownHdi() = default;
    ~DefaultFrameworkDownHdi() override = default;

    void GetExecutorList(std::vector<std::shared_ptr<UserAuth::IAuthExecutorHdi>> &executorList) override
    {
        static_cast<void>(executorList);
    }

    void OnHdiDisconnect() override
    {
        IAM_LOGI("default framework down hdi disconnect");
    }
};

// Every default-implemented virtual of the base executor HDI, plus its four
// pure virtuals through the minimal subclass.
void FuzzBaseExecutorHdiDefaults(Parcel &parcel)
{
    IAM_LOGI("start");
    MinExecutorHdi hdi;
    DefaultFrameworkDownHdi defaultDownHdi;
    defaultDownHdi.OnFrameworkDown();
    uint64_t scheduleId = parcel.ReadUint64();
    std::vector<uint64_t> templateIds;
    std::vector<Attributes::AttributeKey> keys;
    std::vector<uint8_t> extraInfo;
    Property property;
    EnrollParam enrollParam;
    AuthenticateParam authParam;
    CollectParam collectParam;
    IdentifyParam identifyParam;
    DeleteParam deleteParam;
    std::shared_ptr<UserAuth::IExecuteCallback> callback = nullptr;
    (void)hdi.Enroll(scheduleId, enrollParam, callback);
    (void)hdi.Authenticate(scheduleId, authParam, callback);
    (void)hdi.Collect(scheduleId, collectParam, callback);
    (void)hdi.Identify(scheduleId, identifyParam, callback);
    (void)hdi.Delete(templateIds);
    (void)hdi.DeleteExt(templateIds, extraInfo);
    (void)hdi.SendCommand(PROPERTY_MODE_GET, extraInfo, callback);
    (void)hdi.GetProperty(templateIds, keys, property);
    (void)hdi.SetCachedTemplates(templateIds);
    (void)hdi.NotifyCollectorReady(scheduleId);
    (void)hdi.Abandon(scheduleId, deleteParam, callback);
    ExecutorInfo info;
    (void)hdi.GetExecutorInfo(info);
    (void)hdi.OnRegisterFinish(templateIds, extraInfo, extraInfo);
    (void)hdi.Cancel(scheduleId);
    (void)hdi.SendMessage(scheduleId, parcel.ReadInt32(), extraInfo);
    IAM_LOGI("end");
}

// CustomCommand's inner callbacks and its full request path: the public
void FuzzCustomCommandInner(Parcel &parcel)
{
    IAM_LOGI("start");
    auto executor = MakeShared<Executor>(g_covMgrWrapper, g_covExecutorHdi, 1);
    if (executor == nullptr) {
        return;
    }
    Attributes attrs;
    attrs.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, parcel.ReadUint32());
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(parcel, extraInfo);
    attrs.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo);
    auto command = MakeShared<CustomCommand>(executor, attrs);
    if (command == nullptr) {
        return;
    }
    command->OnAcquireInfo(parcel.ReadInt32(), extraInfo);
    command->OnMessage(parcel.ReadInt32(), extraInfo);
    (void)command->StartProcess();
    (void)command->GetResult();
    IAM_LOGI("end");
}

// Adapter: reset the fake parameter table and the listener registry, arm the
// driver/executor HDIs with the dispatch parcel, run the case, then disarm
// everything so no state crosses dispatches.
void RunDriverCovFuzzCase(void (*func)(Parcel &), Parcel &dispatchParcel)
{
    std::shared_ptr<Parcel> parcel(&dispatchParcel, [](Parcel *) {});
    FakeParameterReset();
    ClearSystemAbilityListeners();
    g_covExecutorHdi->SetParcel(parcel);
    g_covDriverHdi->SetParcel(parcel);
    func(*parcel);
    ClearSystemAbilityListeners();
    g_covExecutorHdi->SetParcel(nullptr);
    g_covDriverHdi->SetParcel(nullptr);
    g_covMgrWrapper->Reset();
}

IAM_FUZZ_REGISTER_VIA(RunDriverCovFuzzCase, FuzzDriverManagerStartValid);
IAM_FUZZ_REGISTER_VIA(RunDriverCovFuzzCase, FuzzDriverManagerStartInvalid);
IAM_FUZZ_REGISTER_VIA(RunDriverCovFuzzCase, FuzzDriverManagerStartDuplicate);
IAM_FUZZ_REGISTER_VIA(RunDriverCovFuzzCase, FuzzDriverLifecycleFired);
IAM_FUZZ_REGISTER_VIA(RunDriverCovFuzzCase, FuzzListenersSubscribeAndFire);
IAM_FUZZ_REGISTER_VIA(RunDriverCovFuzzCase, FuzzFrameworkReadyTimer);
IAM_FUZZ_REGISTER_VIA(RunDriverCovFuzzCase, FuzzBaseExecutorHdiDefaults);
IAM_FUZZ_REGISTER_VIA(RunDriverCovFuzzCase, FuzzCustomCommandInner);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
