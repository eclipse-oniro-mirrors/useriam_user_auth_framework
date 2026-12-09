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

// Branch-driven cases for services/context/src/context_factory.cpp. Every
// Create* factory entry is driven with fuzz-filled parameters.

#define LOG_FILE_ID LOG_FILE_CONTEXT_FACTORY

#include "context_factory.h"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "attributes.h"
#include "context_callback.h"
#include "dummy_iam_callback_interface.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "parcel.h"
#include "user_auth_common_defines.h"

#define LOG_TAG "USER_AUTH_SA"

#undef private
#undef protected

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {

// the remote context factories validate network ids against this length
constexpr size_t FUZZ_NETWORK_ID_LEN = 64;

sptr<IIamCallback> MakeFactoryIamCallback()
{
    return sptr<IIamCallback>(new (std::nothrow) DummyIamCallbackInterface());
}

std::shared_ptr<ContextCallback> MakeFactoryContextCallback()
{
    return ContextCallback::NewInstance(MakeFactoryIamCallback(), TRACE_AUTH_USER_BEHAVIOR);
}

Authentication::AuthenticationPara MakeFactoryAuthPara(Parcel &parcel)
{
    Authentication::AuthenticationPara para = {};
    para.userId = parcel.ReadInt32();
    para.authType = parcel.ReadBool() ? PIN : FACE;
    para.atl = ATL1;
    para.challenge.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    para.tokenId = parcel.ReadUint32();
    para.sdkVersion = INNER_API_VERSION_10000;
    return para;
}

void FuzzCreateSimpleAndIdentifyContext(Parcel &parcel)
{
    IAM_LOGI("start");
    Authentication::AuthenticationPara authPara = MakeFactoryAuthPara(parcel);
    (void)ContextFactory::CreateSimpleAuthContext(authPara, parcel.ReadBool(), parcel.ReadBool(), nullptr);
    (void)ContextFactory::CreateSimpleAuthContext(authPara, parcel.ReadBool(), parcel.ReadBool(),
        MakeFactoryContextCallback());
    Identification::IdentificationPara identifyPara = {};
    identifyPara.authType = parcel.ReadBool() ? FACE : FINGERPRINT;
    identifyPara.tokenId = parcel.ReadUint32();
    identifyPara.challenge.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    (void)ContextFactory::CreateIdentifyContext(identifyPara, nullptr);
    (void)ContextFactory::CreateIdentifyContext(identifyPara, MakeFactoryContextCallback());
    IAM_LOGI("end");
}

void FuzzCreateEnrollAndDeleteContext(Parcel &parcel)
{
    IAM_LOGI("start");
    Enrollment::EnrollmentPara enrollPara = {};
    enrollPara.userId = parcel.ReadInt32();
    enrollPara.authType = parcel.ReadBool() ? PIN : FACE;
    enrollPara.pinType = PIN_SIX;
    enrollPara.tokenId = parcel.ReadUint32();
    enrollPara.isUpdate = parcel.ReadBool();
    enrollPara.sdkVersion = INNER_API_VERSION_10000;
    (void)ContextFactory::CreateEnrollContext(enrollPara, parcel.ReadBool(), nullptr);
    (void)ContextFactory::CreateEnrollContext(enrollPara, parcel.ReadBool(), MakeFactoryContextCallback());
    Deletion::DeleteParam deleteParam = {};
    deleteParam.userId = parcel.ReadInt32();
    deleteParam.credentialId = parcel.ReadUint64();
    deleteParam.tokenId = parcel.ReadUint32();
    deleteParam.callerType = parcel.ReadInt32();
    deleteParam.token.assign(parcel.ReadUint32() % 8U, parcel.ReadUint8());
    (void)ContextFactory::CreateDeleteContext(deleteParam, nullptr);
    (void)ContextFactory::CreateDeleteContext(deleteParam, MakeFactoryContextCallback());
    IAM_LOGI("end");
}

void FuzzCreateWidgetContext(Parcel &parcel)
{
    IAM_LOGI("start");
    ContextFactory::AuthWidgetContextPara para = {};
    para.userId = parcel.ReadInt32();
    para.authTypeList = {PIN, FACE};
    para.atl = static_cast<AuthTrustLevel>(ATL1 + parcel.ReadUint32() % 4U);
    para.widgetParam.title = "factory";
    para.widgetParam.navigationButtonText = "next";
    (void)ContextFactory::CreateWidgetContext(para, parcel.ReadBool(), nullptr, nullptr, nullptr);
    (void)ContextFactory::CreateWidgetContext(para, parcel.ReadBool(), MakeFactoryContextCallback(), nullptr,
        nullptr);
    IAM_LOGI("end");
}

void FuzzCreateSudoAndLocalRemoteContext(Parcel &parcel)
{
    IAM_LOGI("start");
    ContextFactory::SudoAuthContextPara sudoPara = {};
    sudoPara.userId = parcel.ReadInt32();
    sudoPara.atl = ATL3;
    sudoPara.additionalInfo = "{\"title\":\"factory\"}";
    sudoPara.isOsAccountVerified = parcel.ReadBool();
    sudoPara.needSubscribeAppState = parcel.ReadBool();
    (void)ContextFactory::CreateSudoAuthContext(sudoPara, nullptr);
    (void)ContextFactory::CreateSudoAuthContext(sudoPara, MakeFactoryContextCallback());
    Authentication::AuthenticationPara authPara = MakeFactoryAuthPara(parcel);
    LocalRemoteAuthContextParam localParam = {};
    localParam.collectorNetworkId = std::string(FUZZ_NETWORK_ID_LEN, static_cast<char>('a' + parcel.ReadUint8() % 8U));
    (void)ContextFactory::CreateLocalRemoteAuthContext(authPara, localParam, parcel.ReadBool(), nullptr);
    (void)ContextFactory::CreateLocalRemoteAuthContext(authPara, localParam, parcel.ReadBool(),
        MakeFactoryContextCallback());
    IAM_LOGI("end");
}

void FuzzCreateRemoteAuthInvokerContext(Parcel &parcel)
{
    IAM_LOGI("start");
    AuthParamInner authParam = {};
    authParam.userId = parcel.ReadInt32();
    authParam.authType = parcel.ReadBool() ? PIN : FACE;
    authParam.authTrustLevel = ATL1;
    RemoteAuthInvokerContextParam param = {};
    param.verifierNetworkId = std::string(FUZZ_NETWORK_ID_LEN, static_cast<char>('a' + parcel.ReadUint8() % 8U));
    param.collectorNetworkId = param.verifierNetworkId;
    param.tokenId = parcel.ReadUint32();
    param.collectorTokenId = parcel.ReadUint32();
    (void)ContextFactory::CreateRemoteAuthInvokerContext(authParam, param, nullptr);
    (void)ContextFactory::CreateRemoteAuthInvokerContext(authParam, param, MakeFactoryContextCallback());
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzCreateSimpleAndIdentifyContext);
IAM_FUZZ_REGISTER(FuzzCreateEnrollAndDeleteContext);
IAM_FUZZ_REGISTER(FuzzCreateWidgetContext);
IAM_FUZZ_REGISTER(FuzzCreateSudoAndLocalRemoteContext);
IAM_FUZZ_REGISTER(FuzzCreateRemoteAuthInvokerContext);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
