/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

#include "widget_context.h"

#include "parcel.h"

#include "attributes.h"
#include "context_callback_impl.h"
#include "context_pool.h"
#include "fuzz_registry.h"
#include "iam_fuzz_test.h"
#include "iam_logger.h"
#include "iam_common_defines.h"
#include "iam_ptr.h"
#include "dummy_iam_callback_interface.h"
#include "accesstoken_kit.h"
#include "auth_common.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "iam_check.h"
#include "imodal_callback.h"
#include "iremote_auth_callback.h"
#include "parameters.h"
#include "relative_timer.h"
#include "screenlock_manager.h"
#include "thread_handler.h"
#include "ui_extension_ability_connection.h"
#include "user_auth_common_defines.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_WIDGET_CONTEXT

#undef private

using namespace std;
using namespace OHOS::UserIam::Common;

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
constexpr int32_t WCT_SDK_VERSION = 12;
constexpr uint32_t WCT_FAKE_TOKEN_ID = 0x1234;
constexpr uint32_t WCT_TERMINATE_TIMER_MS = 1000;
constexpr uint32_t WCT_TIMER_MARGIN_MS = 10;
constexpr uint32_t ORIENTATION_PORTRAIT = 1U;
constexpr uint32_t ORIENTATION_PORTRAIT_INVERTED = 2U;
constexpr uint32_t NEED_ROTATE_YES = 1U;
constexpr uint32_t ALREADY_LOAD_NO = 0U;
constexpr uint64_t FAKE_TASK_ID = 0x99;
constexpr uint64_t FAKE_CREDENTIAL_ID = 1;
// the short freeze/lockout duration the fail and tip arms carry
constexpr int32_t WCT_FREEZE_SECS = 5;
class DummyUserAuthCallback : public IIamCallback {
public:
    ~DummyUserAuthCallback() override = default;

    int32_t OnAcquireInfo(int32_t module, int32_t acquireInfo, const std::vector<uint8_t> &extraInfo) override
    {
        IAM_LOGI("start");
        static_cast<void>(module);
        static_cast<void>(acquireInfo);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    int32_t OnResult(int32_t result, const std::vector<uint8_t> &extraInfo) override
    {
        IAM_LOGI("start");
        static_cast<void>(result);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        sptr<IRemoteObject> tmp(nullptr);
        return tmp;
    }
};

std::shared_ptr<WidgetContext> CreateWidgetContext(Parcel &parcel)
{
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    ContextFactory::AuthWidgetContextPara para;
    para.userId = parcel.ReadInt32();
    para.sdkVersion = parcel.ReadInt32();
    para.tokenId = parcel.ReadUint32();
    para.callerName = "com.test.sample";
    FillFuzzUint8Vector(parcel, para.challenge);
    para.authTypeList.push_back(static_cast<AuthType>(parcel.ReadInt32()));
    para.atl = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    FillFuzzString(parcel, para.widgetParam.navigationButtonText);
    para.callerType = parcel.ReadInt32();
    FillFuzzString(parcel, para.callingAppID);
    para.isPinExpired = parcel.ReadBool();
    para.isOsAccountVerified = parcel.ReadBool();
    para.isBackgroundApplication = parcel.ReadBool();
    auto contextCallback = MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(TRACE_AUTH_USER_BEHAVIOR));
    return Common::MakeShared<WidgetContext>(contextId, para, false, contextCallback, nullptr, nullptr);
}

void FillAttributes(Parcel &parcel, Attributes &attributes)
{
    bool fillNull = parcel.ReadBool();
    if (fillNull) {
        return;
    }

    attributes.SetUint64Value(Attributes::ATTR_TEMPLATE_ID, parcel.ReadUint64());
    attributes.SetUint64Value(Attributes::ATTR_CALLER_UID, parcel.ReadUint64());
    attributes.SetUint32Value(Attributes::ATTR_PROPERTY_MODE, parcel.ReadUint32());
    attributes.SetUint32Value(Attributes::ATTR_MSG_TYPE, parcel.ReadUint32());
    attributes.SetUint32Value(Attributes::ATTR_REMAIN_TIMES, parcel.ReadUint32());
    attributes.SetUint32Value(Attributes::ATTR_FREEZING_TIME, parcel.ReadUint32());
    attributes.SetInt32Value(Attributes::ATTR_RESULT, parcel.ReadInt32());
    std::vector<uint64_t> templateIdList;
    FillFuzzUint64Vector(parcel, templateIdList);
    attributes.SetUint64ArrayValue(Attributes::ATTR_TEMPLATE_ID_LIST, templateIdList);
    std::vector<uint8_t> extraInfo;
    FillFuzzUint8Vector(parcel, extraInfo);
    attributes.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, extraInfo);
    attributes.SetUint32Value(Attributes::ATTR_SCHEDULE_MODE, parcel.ReadUint32());
}

void InitTask(std::shared_ptr<WidgetContext> widgetContext, Parcel &parcel)
{
    IAM_LOGI("init task");
    widgetContext->BuildSchedule();
    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    AuthTrustLevel authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    bool endAfterFirstFail = parcel.ReadBool();
    AuthIntent authIntent = static_cast<AuthIntent>(parcel.ReadInt32());
    widgetContext->BuildTask(challenge, authType, authTrustLevel, endAfterFirstFail, authIntent);
}

void ReleaseTask(std::shared_ptr<WidgetContext> widgetContext)
{
    IAM_LOGI("release task");
    widgetContext->Stop();
}

void FuzzStart(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    widgetContext->Start();
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzStop(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    widgetContext->Stop();
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzBuildSchedule(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzGetAuthContextCallback(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    AuthTrustLevel authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    sptr<IIamCallback> callback(nullptr);
    callback = sptr<IIamCallback>(new (nothrow) DummyUserAuthCallback());
    widgetContext->GetAuthContextCallback(authType, authTrustLevel, callback);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzBuildTask(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    std::vector<uint8_t> challenge;
    FillFuzzUint8Vector(parcel, challenge);
    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    AuthTrustLevel authTrustLevel = static_cast<AuthTrustLevel>(parcel.ReadUint32());
    bool endAfterFirstFail = parcel.ReadBool();
    AuthIntent authIntent = static_cast<AuthIntent>(parcel.ReadInt32());
    widgetContext->BuildTask(challenge, authType, authTrustLevel, endAfterFirstFail, authIntent);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzOnStart(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    widgetContext->OnStart();
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzOnStop(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    widgetContext->OnStop();
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzAuthResult(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    int32_t resultCode = parcel.ReadInt32();
    int32_t authType = parcel.ReadInt32();
    Attributes attribute;
    FillAttributes(parcel, attribute);
    widgetContext->OnStart();
    widgetContext->OnChildAuthResult(resultCode, authType, attribute);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzAuthTipInfo(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    int32_t tipType = parcel.ReadInt32();
    int32_t authType = parcel.ReadInt32();
    Attributes attribute;
    FillAttributes(parcel, attribute);
    widgetContext->OnStart();
    widgetContext->OnChildAuthTip(tipType, authType, attribute);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzEndAuthAsCancel(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    widgetContext->OnStart();
    widgetContext->EndAuthAsCancel();
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzEndAuthAsNaviPin(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    widgetContext->OnStart();
    widgetContext->EndAuthAsNaviPin();
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzEndAuthAsWidgetParaInvalid(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    widgetContext->OnStart();
    widgetContext->EndAuthAsWidgetParaInvalid();
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzAuthWidgetReloadInit(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    widgetContext->AuthWidgetReloadInit();
    ReleaseTask(widgetContext);
    IAM_LOGI("end");
}

void FuzzAuthWidgetReload(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    uint32_t orientation = parcel.ReadUint32();
    uint32_t needRotate = parcel.ReadUint32();
    uint32_t alreadyLoad =  parcel.ReadUint32();
    AuthType rotateAuthType = static_cast<AuthType>(parcel.ReadInt32());
    widgetContext->AuthWidgetReload(orientation, needRotate, alreadyLoad, rotateAuthType);
    ReleaseTask(widgetContext);
    IAM_LOGI("end");
}

void FuzzIsValidRotate(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    WidgetContext::WidgetRotatePara widgetRotatePara;
    widgetRotatePara.isReload = parcel.ReadBool();
    widgetRotatePara.orientation = parcel.ReadUint32();
    widgetRotatePara.needRotate = parcel.ReadUint32();
    widgetRotatePara.alreadyLoad = parcel.ReadUint32();
    widgetRotatePara.rotateAuthType = static_cast<AuthType>(parcel.ReadInt32());
    widgetContext->IsValidRotate(widgetRotatePara);
    ReleaseTask(widgetContext);
    IAM_LOGI("end");
}

void FuzzStopAuthList(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    std::vector<AuthType> authTypeList;
    authTypeList.push_back(static_cast<AuthType>(parcel.ReadInt32()));
    widgetContext->StopAuthList(authTypeList);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzOnAuthSuccess(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    AuthType authType = static_cast<AuthType>(parcel.ReadInt32());
    widgetContext->OnStart();
    widgetContext->OnAuthSuccess(authType);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzConnectExtension(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    WidgetContext::WidgetRotatePara widgetRotatePara;
    widgetRotatePara.isReload = parcel.ReadBool();
    widgetRotatePara.orientation = parcel.ReadUint32();
    widgetRotatePara.needRotate = parcel.ReadUint32();
    widgetRotatePara.alreadyLoad = parcel.ReadUint32();
    widgetRotatePara.rotateAuthType = static_cast<AuthType>(parcel.ReadInt32());
    widgetContext->ConnectExtension(widgetRotatePara);
    widgetContext->DisconnectExtension();
    ReleaseTask(widgetContext);
    IAM_LOGI("end");
}

// Exercises BuildStartCommand, which serializes the widget start command JSON.
// The lock-screen launch permission is judged earlier in ConnectExtension, where
// a denied caller is short-circuited to CANCELED before the command is built.
void FuzzBuildStartCommand(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    WidgetContext::WidgetRotatePara widgetRotatePara;
    widgetRotatePara.isReload = parcel.ReadBool();
    widgetRotatePara.orientation = parcel.ReadUint32();
    widgetRotatePara.needRotate = parcel.ReadUint32();
    widgetRotatePara.alreadyLoad = parcel.ReadUint32();
    widgetRotatePara.rotateAuthType = static_cast<AuthType>(parcel.ReadInt32());
    (void)widgetContext->BuildStartCommand(widgetRotatePara);
    ReleaseTask(widgetContext);
    IAM_LOGI("end");
}

void FuzzEnd(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    widgetContext->OnStart();
    ResultCode resultCode = static_cast<ResultCode>(parcel.ReadInt32());
    widgetContext->End(resultCode);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});

    IAM_LOGI("end");
}

void FuzzStopAllRunTask(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    widgetContext->OnStart();
    ResultCode resultCode = static_cast<ResultCode>(parcel.ReadInt32());
    widgetContext->StopAllRunTask(resultCode);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzGetContextType(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);
    widgetContext->GetContextType();
    ReleaseTask(widgetContext);
    IAM_LOGI("end");
}

void FuzzGetRemoteAuthParam(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    widgetContext->OnStart();
    widgetContext->GetRemoteAuthParam();
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

void FuzzSetRemoteAuthParam(Parcel &parcel)
{
    IAM_LOGI("begin");
    auto widgetContext = CreateWidgetContext(parcel);
    if (widgetContext == nullptr) {
        return;
    }
    InitTask(widgetContext, parcel);

    widgetContext->OnStart();
    WidgetParamInner widgetParam = {};
    FillFuzzString(parcel, widgetParam.title);
    FillFuzzString(parcel, widgetParam.navigationButtonText);
    widgetParam.windowMode = static_cast<WindowModeType>(parcel.ReadInt32());
    widgetParam.hasContext = parcel.ReadBool();
    sptr<IModalCallback> modalCallback = nullptr;
    widgetContext->SetRemoteAuthParam(widgetParam, modalCallback);
    ReleaseTask(widgetContext);
    auto handler = ThreadHandler::GetSingleThreadInstance();
    handler->EnsureTask([]() {});
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzStart);
IAM_FUZZ_REGISTER(FuzzStop);
IAM_FUZZ_REGISTER(FuzzBuildSchedule);
IAM_FUZZ_REGISTER(FuzzGetAuthContextCallback);
IAM_FUZZ_REGISTER(FuzzBuildTask);
IAM_FUZZ_REGISTER(FuzzOnStart);
IAM_FUZZ_REGISTER(FuzzOnStop);
IAM_FUZZ_REGISTER(FuzzAuthResult);
IAM_FUZZ_REGISTER(FuzzAuthTipInfo);
IAM_FUZZ_REGISTER(FuzzEndAuthAsCancel);
IAM_FUZZ_REGISTER(FuzzEndAuthAsNaviPin);
IAM_FUZZ_REGISTER(FuzzEndAuthAsWidgetParaInvalid);
IAM_FUZZ_REGISTER(FuzzAuthWidgetReloadInit);
IAM_FUZZ_REGISTER(FuzzAuthWidgetReload);
IAM_FUZZ_REGISTER(FuzzIsValidRotate);
IAM_FUZZ_REGISTER(FuzzStopAuthList);
IAM_FUZZ_REGISTER(FuzzOnAuthSuccess);
IAM_FUZZ_REGISTER(FuzzConnectExtension);
IAM_FUZZ_REGISTER(FuzzBuildStartCommand);
IAM_FUZZ_REGISTER(FuzzEnd);
IAM_FUZZ_REGISTER(FuzzStopAllRunTask);
IAM_FUZZ_REGISTER(FuzzGetContextType);
IAM_FUZZ_REGISTER(FuzzGetRemoteAuthParam);
IAM_FUZZ_REGISTER(FuzzSetRemoteAuthParam);

} // namespace

namespace {
// config file shape ReadFileIntoJson would produce: an array whose single
// object carries every key GetString*FromJson looks up
const char *WIDGET_CONFIG_JSON =
    R"([{"always_support_follow_caller_ui":["callerA"],)"
    R"("follow_caller_window_when_folded":["default-"],)"
    R"("show_with_level_2_window":["com.test.sample"],)"
    R"("sceneboard_bundle_name":"com.ohos.sceneboard",)"
    R"("sceneboard_ability_name":"com.ohos.sceneboard.mainAbility"}])";
constexpr char SUPPORT_FOLLOW_CALLER_KEY[] = "const.useriam.authWidget.supportFollowCallerUi";
constexpr char PRODUCT_PARAM_KEY[] = "const.build.product";

class DummyModalCallback : public IModalCallback {
public:
    ~DummyModalCallback() override = default;

    int32_t SendCommand(uint64_t contextId, const std::string &cmdData) override
    {
        static_cast<void>(contextId);
        static_cast<void>(cmdData);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

class DummyRemoteAuthCallback : public IRemoteAuthCallback {
public:
    ~DummyRemoteAuthCallback() override = default;

    int32_t OnGetRemoteAuthWidgetParam(const std::vector<uint8_t> &challenge,
        const sptr<ISetWidgetParamCallback> &setWidgetParamCallback) override
    {
        static_cast<void>(challenge);
        static_cast<void>(setWidgetParamCallback);
        return SUCCESS;
    }

    int32_t OnRemoteAuthResult(const std::vector<uint8_t> &challenge, int32_t resultCode,
        const std::vector<uint8_t> &extraInfo) override
    {
        static_cast<void>(challenge);
        static_cast<void>(resultCode);
        static_cast<void>(extraInfo);
        return SUCCESS;
    }

    sptr<IRemoteObject> AsObject() override
    {
        return sptr<IRemoteObject>(nullptr);
    }
};

std::shared_ptr<ContextCallback> MakeContextCallback()
{
    return Common::MakeShared<ContextCallbackImpl>(new (std::nothrow) DummyIamCallbackInterface(),
        static_cast<OperationType>(TRACE_AUTH_USER_BEHAVIOR));
}

std::shared_ptr<WidgetContext> CreateWidgetContext(const std::vector<AuthType> &authTypes, bool hasContext,
    int32_t callerType, const std::string &navigation, bool skipLocked)
{
    uint64_t contextId = ContextPool::Instance().GetNewContextId();
    ContextFactory::AuthWidgetContextPara para;
    para.userId = MAIN_USER_ID;
    para.sdkVersion = WCT_SDK_VERSION;
    para.tokenId = WCT_FAKE_TOKEN_ID;
    para.callerName = "com.test.sample";
    para.callerType = callerType;
    para.atl = ATL1;
    para.authTypeList = authTypes;
    para.skipLockedBiometricAuth = skipLocked;
    para.widgetParam.title = "Verify";
    para.widgetParam.windowMode = WindowModeType::DIALOG_BOX;
    para.widgetParam.hasContext = hasContext;
    para.widgetParam.navigationButtonText = navigation;
    return Common::MakeShared<WidgetContext>(contextId, para, false, MakeContextCallback(), nullptr, nullptr);
}

std::vector<uint8_t> MakeTipInfo(int32_t authResult, int32_t lockoutDuration)
{
    std::string json = "{\"authResult\":" + std::to_string(authResult) +
        ",\"lockoutDuration\":" + std::to_string(lockoutDuration) + "}";
    return std::vector<uint8_t>(json.begin(), json.end());
}

// Follow-caller / zOrder matrix: parameter on/off crossed with the config
// json arrays (always-support hit/miss, folded-list product match, level-2
// window caller match) and native vs hap caller type.
void FuzzWidgetFollowCaller(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto ctx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    ctx->jsonBuf_ = nlohmann::json::parse(WIDGET_CONFIG_JSON, nullptr, false);
    // SetParameter hits the in-memory table only: fake_parameter.cpp intercepts syspara at link time.
    ctx->para_.remoteCallerName = "callerA";
    (void)OHOS::system::SetParameter(SUPPORT_FOLLOW_CALLER_KEY, "false");
    (void)OHOS::system::SetParameter(PRODUCT_PARAM_KEY, "default");
    bool follow = ctx->IsSupportFollowCallerUi(); // always-support list hit -> true without folding gate
    ctx->para_.remoteCallerName = "callerB";
    bool followMiss = ctx->IsSupportFollowCallerUi(); // miss -> folding gate -> product/list arms
    (void)OHOS::system::SetParameter(SUPPORT_FOLLOW_CALLER_KEY, "true");
    bool followParam = ctx->IsSupportFollowCallerUi();
    ctx->para_.callerType = Security::AccessToken::TOKEN_NATIVE;
    WidgetCmdParameters cmdParams;
    ctx->SetSysDialogZOrder(cmdParams); // level-2 window caller match + native type -> zOrder upper + caller name
    (void)follow;
    (void)followMiss;
    (void)followParam;
    ScreenLock::ScreenLockManager::SetScreenLocked(true);
    ctx->jsonBuf_ = nlohmann::json::parse("[]", nullptr, false);
    WidgetCmdParameters lockedParams;
    ctx->SetSysDialogZOrder(lockedParams); // screen locked -> zOrder upper; empty array -> level-2 loop exits
    ScreenLock::ScreenLockManager::SetScreenLocked(false);
    ctx->jsonBuf_ = nlohmann::json {};
    WidgetCmdParameters nullJsonParams;
    ctx->SetSysDialogZOrder(nullJsonParams); // null json -> getProcessName fails -> early return
    ctx->jsonBuf_ = nlohmann::json::parse(WIDGET_CONFIG_JSON, nullptr, false);
    ctx->para_.callerType = Security::AccessToken::TOKEN_HAP;
    WidgetCmdParameters hapParams;
    ctx->SetSysDialogZOrder(hapParams); // list hit but hap type -> loop falls through
    IAM_LOGI("end");
}

// Modal arm: hasContext + supportFollowCallerUi parameter routes to the
// modalCallback with or without a live schedule; DisconnectExtension walks the
// same predicate with schedule_ / modalCallback_ present and absent.
void FuzzWidgetConnectModal(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    (void)OHOS::system::SetParameter(SUPPORT_FOLLOW_CALLER_KEY, "true");
    auto ctx = CreateWidgetContext({PIN}, true, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    WidgetContext::WidgetRotatePara rotatePara;
    rotatePara.rotateAuthType = PIN;
    bool connected = ctx->ConnectExtension(rotatePara); // modal arm, modalCallback_ null
    bool disconnected = ctx->DisconnectExtension();
    ctx->modalCallback_ = sptr<IModalCallback>(new (std::nothrow) DummyModalCallback());
    bool reconnected = ctx->ConnectExtension(rotatePara); // modal arm, SendCommand reaches the dummy
    bool redone = ctx->DisconnectExtension();
    auto scheduled = CreateWidgetContext({PIN}, true, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(scheduled != nullptr);
    IF_FALSE_LOGE_AND_RETURN(scheduled->BuildSchedule());
    (void)scheduled->ConnectExtension(rotatePara); // modal arm on a context with a live schedule
    (void)scheduled->DisconnectExtension(); // schedule_->StopSchedule runs under the modal arm
    (void)connected;
    (void)disconnected;
    (void)reconnected;
    (void)redone;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// System arm: no caller UI support -> BuildStartCommand -> ConnectServiceExtensionAbility
void FuzzWidgetConnectSystem(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    (void)OHOS::system::SetParameter(SUPPORT_FOLLOW_CALLER_KEY, "false");
    auto ctx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(ctx->BuildSchedule());
    WidgetContext::WidgetRotatePara rotatePara;
    rotatePara.rotateAuthType = PIN;
    bool ok = ctx->ConnectExtension(rotatePara); // system arm, connection_ set by ConnectExtensionAbility
    bool released = ctx->DisconnectExtension(); // connection_ non-null -> ReleaseUIExtensionComponent + Disconnect
    ctx->connection_ = sptr<UIExtensionAbilityConnection>(
        new (std::nothrow) UIExtensionAbilityConnection("cmd", ctx->GetContextId()));
    ctx->useModalApplication_ = false;
    bool reReleased = ctx->DisconnectExtension();
    (void)ctx->AuthWidgetReloadInit(); // DisconnectExtension behind the reload-init wrapper
    bool launched = ctx->LaunchWidget(); // phase gate + ConnectExtension via the callback API
    ctx->EndAuthAsWidgetParaInvalid(); // End(INVALID_PARAMETERS) on a live phase ladder
    (void)ok;
    (void)released;
    (void)reReleased;
    (void)launched;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Locked/biometric gates: single-face with remainTimes 0 ends LOCKED, a
// screen-locked caller the engine rejects ends CANCELED, navigation button
// breaks the single-face predicate, and reload walks IsValidRotate.
void FuzzWidgetConnectLocked(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    (void)OHOS::system::SetParameter(SUPPORT_FOLLOW_CALLER_KEY, "false");
    auto face = CreateWidgetContext({FACE}, false, Security::AccessToken::TOKEN_HAP, "", true);
    IF_FALSE_LOGE_AND_RETURN(face != nullptr);
    ContextFactory::AuthProfile faceProfile;
    faceProfile.remainTimes = 0;
    face->para_.authProfileMap[FACE] = faceProfile;
    WidgetContext::WidgetRotatePara rotatePara;
    bool locked = face->ConnectExtension(rotatePara); // single face + skip + remainTimes 0 -> End(LOCKED)
    auto nav = CreateWidgetContext({FACE}, false, Security::AccessToken::TOKEN_HAP, "Next", true);
    IF_FALSE_LOGE_AND_RETURN(nav != nullptr);
    ContextFactory::AuthProfile navProfile;
    navProfile.remainTimes = 0;
    nav->para_.authProfileMap[FACE] = navProfile;
    (void)nav->ConnectExtension(rotatePara); // navigation set -> not single-face -> normal arm
    ScreenLock::ScreenLockManager::SetScreenLocked(true);
    auto denied = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(denied != nullptr);
    bool cancel = denied->ConnectExtension(rotatePara); // lock screen + engine deny -> End(CANCELED)
    ScreenLock::ScreenLockManager::SetScreenLocked(false);
    auto reload = CreateWidgetContext({FACE}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(reload != nullptr);
    bool rotated = reload->AuthWidgetReload(ORIENTATION_PORTRAIT_INVERTED, NEED_ROTATE_YES, ALREADY_LOAD_NO,
        rotatePara.rotateAuthType); // portrait-inverted first load
    uint32_t alreadyLoad = 1U;
    bool rotatedAgain = reload->AuthWidgetReload(ORIENTATION_PORTRAIT, NEED_ROTATE_YES, alreadyLoad,
        rotatePara.rotateAuthType);
    (void)locked;
    (void)cancel;
    (void)rotated;
    (void)rotatedAgain;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// OnChildAuthResult triage on a live schedule: success vs the fail matrix
// (direct auth, skipLocked, freezing, navigation) across PIN / FACE /
// COMPANION_DEVICE so every auth-type-specific rule stays explicit.
void FuzzWidgetAuthResultSuccess(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto pinCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(pinCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(pinCtx->BuildSchedule());
    Attributes successAttr;
    successAttr.SetUint8ArrayValue(Attributes::ATTR_SIGNATURE, {1, 2, 3});
    pinCtx->OnChildAuthResult(SUCCESS, PIN, successAttr); // success, non-direct -> NotifyAuthSuccess only
    pinCtx->OnChildAuthResult(COMPLEXITY_CHECK_FAILED, PIN, successAttr); // complexity -> SetLatestError + success arm
    pinCtx->OnChildAuthResult(FAIL, PIN, successAttr); // fail, freeze -1, no skip -> StopAuthList
    pinCtx->OnChildAuthResult(CANCELED, PIN, successAttr); // canceled -> no tip

    auto companionCtx = CreateWidgetContext({COMPANION_DEVICE}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(companionCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(companionCtx->BuildSchedule());
    companionCtx->OnChildAuthResult(SUCCESS, COMPANION_DEVICE, successAttr); // direct success -> ClearSchedule
    companionCtx->OnChildAuthResult(FAIL, COMPANION_DEVICE, successAttr); // direct fail -> NotifyAuthFail + clear
    DrainPendingTasks();
    IAM_LOGI("end");
}

void FuzzWidgetAuthResultFailMatrix(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto faceCtx = CreateWidgetContext({FACE}, false, Security::AccessToken::TOKEN_HAP, "", true);
    IF_FALSE_LOGE_AND_RETURN(faceCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(faceCtx->BuildSchedule());
    Attributes frozenAttr;
    frozenAttr.SetInt32Value(Attributes::ATTR_FREEZING_TIME, WCT_FREEZE_SECS);
    faceCtx->OnChildAuthResult(FAIL, FACE, frozenAttr); // skip + freeze -> single face -> LOCKED
    faceCtx->OnChildAuthResult(TIMEOUT, FACE, frozenAttr); // tip TIMEOUT
    Attributes foreverAttr;
    foreverAttr.SetInt32Value(Attributes::ATTR_FREEZING_TIME, INT32_MAX);
    faceCtx->OnChildAuthResult(LOCKED, FACE, foreverAttr); // permanently locked tip
    faceCtx->OnChildAuthResult(LOCKED, FACE, frozenAttr); // temporarily locked tip

    auto navCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "Next", true);
    IF_FALSE_LOGE_AND_RETURN(navCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(navCtx->BuildSchedule());
    navCtx->OnChildAuthResult(FAIL, PIN, frozenAttr); // skip + freeze + navigation -> NaviPinAuth

    auto mixCtx = CreateWidgetContext({PIN, FACE}, false, Security::AccessToken::TOKEN_HAP, "", true);
    IF_FALSE_LOGE_AND_RETURN(mixCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(mixCtx->BuildSchedule());
    mixCtx->OnChildAuthResult(FAIL, FACE, frozenAttr); // skip + freeze, multi-type -> StopAuthList
    auto noSchedule = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(noSchedule != nullptr);
    noSchedule->OnChildAuthResult(FAIL, PIN, frozenAttr); // schedule_ null -> early return
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Schedule-driven terminal: OnScheduleAuthResult fills authResultInfo_ and
// rides End -> DeliverEndLocked -> HandleAuthSuccessResult; success, failure
// and token-only shapes land in different EndLocked arms.
void FuzzWidgetScheduleResult(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto ctx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(ctx->BuildSchedule());
    ctx->OnScheduleAuthResult(SUCCESS, PIN, {1, 2, 3}); // End(SUCCESS) -> HandleAuthSuccessResult full set
    AdvanceFakeClockMs(WCT_TERMINATE_TIMER_MS + WCT_TIMER_MARGIN_MS); // test build: terminate timer is 1000ms
    (void)DrainExpiredTimers(); // onTerminate timer -> OnTerminateTimerTimeOut -> EndLocked
    DrainPendingTasks();

    auto endCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(endCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(endCtx->BuildSchedule());
    endCtx->connection_ = sptr<UIExtensionAbilityConnection>(
        new (std::nothrow) UIExtensionAbilityConnection("cmd", endCtx->GetContextId()));
    endCtx->OnScheduleAuthResult(FAIL, PIN, {}); // End(FAIL), empty token -> DeliverEndLocked skips success path
    endCtx->OnScheduleAuthResult(SUCCESS, PIN, {4, 5}); // refills token, phase already STOPPING -> End absorbed
    endCtx->ClearSchedule(); // EndLocked with RESULT_DELIVERED phase -> no CANCELED report
    DrainPendingTasks();
    IAM_LOGI("end");
}

// OnChildAuthTip -> ParseAuthTipInfo -> ProcAuthTipInfo matrix: parse
// failures, success short-circuit, locked-notify on single biometric and
// navi-pin hand-off, plus the schedule tip reporter.
void FuzzWidgetAuthTip(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto ctx = CreateWidgetContext({FACE}, false, Security::AccessToken::TOKEN_HAP, "", true);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(ctx->BuildSchedule());
    Attributes noTipAttr;
    ctx->OnChildAuthTip(USER_AUTH_TIP_SINGLE_AUTH_RESULT, FACE, noTipAttr); // no ATTR_EXTRA_INFO -> drop
    Attributes badTipAttr;
    badTipAttr.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, {'n', 'o', 't'});
    ctx->OnChildAuthTip(USER_AUTH_TIP_SINGLE_AUTH_RESULT, FACE, badTipAttr); // parse fail
    Attributes succTipAttr;
    succTipAttr.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, MakeTipInfo(SUCCESS, 0));
    ctx->OnChildAuthTip(USER_AUTH_TIP_SINGLE_AUTH_RESULT, FACE, succTipAttr); // success -> return early
    Attributes lockedTipAttr;
    lockedTipAttr.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, MakeTipInfo(FAIL, WCT_FREEZE_SECS));
    ctx->OnChildAuthTip(USER_AUTH_TIP_SINGLE_AUTH_RESULT, FACE, lockedTipAttr); // single face -> LOCKED
    Attributes frozenTipAttr;
    frozenTipAttr.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, MakeTipInfo(FAIL, -1));
    ctx->OnChildAuthTip(USER_AUTH_TIP_SINGLE_AUTH_RESULT, FACE, frozenTipAttr); // no freeze -> tip only
    ctx->OnScheduleAuthTip(FACE, USER_AUTH_TIP_AUTH_SUCC); // Mark(S_ON_TIP_AUTH_SUCC)
    ctx->OnScheduleAuthTip(FACE, TIP_CODE_FAIL); // plain tip
    DrainPendingTasks();
    IAM_LOGI("end");
}

void FuzzWidgetTipNaviArm(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto navCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "Next", true);
    IF_FALSE_LOGE_AND_RETURN(navCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(navCtx->BuildSchedule());
    Attributes lockedTipAttr;
    lockedTipAttr.SetUint8ArrayValue(Attributes::ATTR_EXTRA_INFO, MakeTipInfo(FAIL, WCT_FREEZE_SECS));
    navCtx->OnChildAuthTip(USER_AUTH_TIP_SINGLE_AUTH_RESULT, PIN, lockedTipAttr); // navigation -> NaviPinAuth
    auto noCbCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(noCbCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(noCbCtx->BuildSchedule());
    noCbCtx->callerCallback_ = nullptr;
    noCbCtx->OnScheduleAuthTip(PIN, TIP_CODE_FAIL); // callerCallback_ null -> early return
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Start ladder: fresh start, double start, stop-before-start absorb, and the
// three OnStart arms (direct auth, remote param, widget UI) driven through
// the public Start().
void FuzzWidgetStartLadder(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto companionCtx = CreateWidgetContext({COMPANION_DEVICE}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(companionCtx != nullptr);
    bool started = companionCtx->Start(); // direct auth arm: StartAuthList + StartDirectAuth + BuildTask chain
    bool restarted = companionCtx->Start(); // RUNNING -> cannot start again
    companionCtx->End(SUCCESS);
    bool absorbed = companionCtx->Start(); // >= STOPPING -> stale start absorbed
    auto stoppedCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(stoppedCtx != nullptr);
    bool stopBeforeStart = stoppedCtx->Stop(); // NOT_STARTED -> OnStartFailed(CANCELED)
    bool stopAgain = stoppedCtx->Stop();
    bool startAfterStop = stoppedCtx->Start();
    auto deniedCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(deniedCtx != nullptr);
    deniedCtx->para_.credentialIdList = {FAKE_CREDENTIAL_ID};
    bool refreshFail = deniedCtx->Start(); // profile refresh GENERAL_ERROR -> OnStart false
    (void)started;
    (void)restarted;
    (void)absorbed;
    (void)stopBeforeStart;
    (void)stopAgain;
    (void)startAfterStop;
    (void)refreshFail;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// Remote-token arm plus the BuildTask guard rails: remote callback present
// starts the param-waiting schedule, a null callback makes GetRemoteAuthParam
// fail, and a null callerCallback_ trips the BuildTask guard.
void FuzzWidgetRemoteAndBuildTask(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto remoteCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(remoteCtx != nullptr);
    remoteCtx->remoteAuthCallback_ = sptr<IRemoteAuthCallback>(new (std::nothrow) DummyRemoteAuthCallback());
    bool started = remoteCtx->Start(); // remote arm: schedule GetRemoteAuthParam -> callback answer
    auto bareCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(bareCtx != nullptr);
    bool noRemote = bareCtx->GetRemoteAuthParam(); // remoteAuthCallback_ null -> false
    auto buildCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(buildCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(buildCtx->BuildSchedule());
    buildCtx->callerCallback_ = nullptr;
    buildCtx->ExecuteAuthList({PIN}, true, AuthIntent::DEFAULT); // BuildTask guard fails -> task skipped
    WidgetContext::WidgetRotatePara rotatePara;
    (void)buildCtx->ConnectExtension(rotatePara); // system arm again, now without a caller callback
    buildCtx->callerCallback_ = MakeContextCallback();
    buildCtx->AuthWidgetReloadInit(); // DisconnectExtension behind the reload-init wrapper
    (void)started;
    (void)noRemote;
    DrainPendingTasks();
    IAM_LOGI("end");
}

// End ladder: End without start, End twice, deliver with a live connection_,
// task-list cancel through StopAllRunTask, and the ClearSchedule release with
// and without a delivered result.
void FuzzWidgetEndLadder(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto ctx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(ctx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(ctx->BuildSchedule());
    ctx->End(CANCELED); // fresh End: STOPPING -> DeliverEndLocked(CANCELED) -> EndLocked reports without result
    ctx->End(CANCELED); // already ended -> ignored
    auto taskCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(taskCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(taskCtx->BuildSchedule());
    WidgetContext::TaskInfo taskInfo;
    taskInfo.authType = PIN;
    taskInfo.taskId = FAKE_TASK_ID;
    taskCtx->runTaskInfoList_.push_back(taskInfo);
    taskCtx->StopAuthList({PIN}); // found entry -> ContextPool::Cancel
    taskCtx->StopAuthList({FACE}); // no entry -> continue
    taskCtx->connection_ = sptr<UIExtensionAbilityConnection>(
        new (std::nothrow) UIExtensionAbilityConnection("cmd", taskCtx->GetContextId()));
    taskCtx->StopAllRunTask(FAIL); // cancel + DisconnectExtension with connection_
    taskCtx->ClearSchedule(); // TryEndLocked -> EndLocked
    auto freshCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(freshCtx != nullptr);
    freshCtx->ClearSchedule(); // scheduleReleased_ without schedule_... EndLocked reports CANCELED
    DrainPendingTasks();
    IAM_LOGI("end");
}


// EndAuthAsCancel matrix (complexity-failure shortcut, on-result-end guard,
// plain cancel) plus the TryEndLocked defer arm with a live child count.
void FuzzWidgetCancelAndDefer(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto complexCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(complexCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(complexCtx->BuildSchedule());
    complexCtx->latestError_ = COMPLEXITY_CHECK_FAILED;
    complexCtx->EndAuthAsCancel(); // complexity path -> End(TRUST_LEVEL_NOT_SUPPORT)

    auto guardCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(guardCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(guardCtx->BuildSchedule());
    guardCtx->connection_ = sptr<UIExtensionAbilityConnection>(
        new (std::nothrow) UIExtensionAbilityConnection("cmd", guardCtx->GetContextId()));
    guardCtx->latestError_ = SUCCESS;
    guardCtx->EndAuthAsCancel(); // connection present, on-result-end false -> End(CANCELED)

    auto deferCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(deferCtx != nullptr);
    IF_FALSE_LOGE_AND_RETURN(deferCtx->BuildSchedule());
    deferCtx->activeChildCount_ = 1;
    deferCtx->ClearSchedule(); // scheduleReleased with an active child -> defer release + terminate timer
    AdvanceFakeClockMs(WCT_TERMINATE_TIMER_MS + WCT_TIMER_MARGIN_MS);
    (void)DrainExpiredTimers(); // timer forces activeChildCount_ 0 -> EndLocked
    DrainPendingTasks();
    IAM_LOGI("end");
}

// BuildStartCommand payload shapes: fingerprint sensor info, expired PIN
// flag, remote-caller extra info and an empty profile map; each lands in a
// different cmd field of the serialized start command.
void FuzzWidgetCommandShape(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    (void)OHOS::system::SetParameter(SUPPORT_FOLLOW_CALLER_KEY, "false");
    WidgetContext::WidgetRotatePara rotatePara;
    rotatePara.rotateAuthType = FACE;

    auto fingerCtx = CreateWidgetContext({FINGERPRINT}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(fingerCtx != nullptr);
    ContextFactory::AuthProfile fingerProfile;
    fingerProfile.sensorInfo = "fingerSensor0";
    fingerCtx->para_.authProfileMap[FINGERPRINT] = fingerProfile;
    (void)fingerCtx->BuildStartCommand(rotatePara); // sensor info rides the fingerprint cmd

    auto pinCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(pinCtx != nullptr);
    ContextFactory::AuthProfile pinProfile;
    pinCtx->para_.authProfileMap[PIN] = pinProfile;
    pinCtx->para_.isPinExpired = true;
    (void)pinCtx->BuildStartCommand(rotatePara); // expired pin flag -> PIN_EXPIRED result

    auto emptyCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(emptyCtx != nullptr);
    (void)emptyCtx->BuildStartCommand(rotatePara); // no profile map -> empty type list

    auto remoteCtx = CreateWidgetContext({PIN}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(remoteCtx != nullptr);
    ContextFactory::AuthProfile remoteProfile;
    remoteCtx->para_.authProfileMap[PIN] = remoteProfile;
    remoteCtx->para_.remoteCallerName = "remote.caller";
    remoteCtx->remoteAuthCallback_ = sptr<IRemoteAuthCallback>(new (std::nothrow) DummyRemoteAuthCallback());
    (void)remoteCtx->BuildStartCommand(rotatePara); // remote arm -> remote caller in extra info

    auto reloadFace = CreateWidgetContext({FACE}, false, Security::AccessToken::TOKEN_HAP, "", false);
    IF_FALSE_LOGE_AND_RETURN(reloadFace != nullptr);
    ContextFactory::AuthProfile faceProfile;
    reloadFace->para_.authProfileMap[FACE] = faceProfile;
    reloadFace->faceReload_ = 0;
    WidgetContext::WidgetRotatePara reloadPara;
    reloadPara.isReload = true;
    reloadPara.needRotate = NEED_ROTATE_YES;
    reloadPara.orientation = ORIENTATION_PORTRAIT;
    reloadPara.rotateAuthType = FACE;
    (void)reloadFace->BuildStartCommand(reloadPara); // face reload + landscape angle in one shape
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzWidgetFollowCaller);
IAM_FUZZ_REGISTER(FuzzWidgetConnectModal);
IAM_FUZZ_REGISTER(FuzzWidgetConnectSystem);
IAM_FUZZ_REGISTER(FuzzWidgetConnectLocked);
IAM_FUZZ_REGISTER(FuzzWidgetAuthResultSuccess);
IAM_FUZZ_REGISTER(FuzzWidgetAuthResultFailMatrix);
IAM_FUZZ_REGISTER(FuzzWidgetScheduleResult);
IAM_FUZZ_REGISTER(FuzzWidgetAuthTip);
IAM_FUZZ_REGISTER(FuzzWidgetTipNaviArm);
IAM_FUZZ_REGISTER(FuzzWidgetStartLadder);
IAM_FUZZ_REGISTER(FuzzWidgetRemoteAndBuildTask);
IAM_FUZZ_REGISTER(FuzzWidgetEndLadder);
IAM_FUZZ_REGISTER(FuzzWidgetCancelAndDefer);
IAM_FUZZ_REGISTER(FuzzWidgetCommandShape);


} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
