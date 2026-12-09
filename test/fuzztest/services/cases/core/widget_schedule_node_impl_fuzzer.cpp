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

// Branch-targeted cases for services/core/src/widget_schedule_node_impl.cpp

#include "widget_schedule_node_impl.h"

#include <cstdint>
#include <memory>
#include <set>
#include <vector>

#include "attributes.h"
#include "auth_common.h"
#include "fake_relative_timer.h"
#include "fake_thread_handler.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_common_defines.h"
#include "iam_logger.h"
#include "iam_ptr.h"
#include "parcel.h"
#include "user_auth_common_defines.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_WIDGET_SCHEDULE_NODE_IMPL

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Records every callback delivery; every query returns the success answer so
// the FSM keeps walking its transitions.
class RecordingWidgetScheduleCallback : public WidgetScheduleNodeCallback {
public:
    ~RecordingWidgetScheduleCallback() override = default;

    bool LaunchWidget() override
    {
        launchCount_ += 1;
        return true;
    }

    void ExecuteAuthList(const std::set<AuthType> &authTypeList, bool endAfterFirstFail,
        AuthIntent authIntent) override
    {
        lastAuthTypes_ = authTypeList;
        lastEndAfterFirstFail_ = endAfterFirstFail;
        lastAuthIntent_ = authIntent;
    }

    void EndAuthAsCancel() override
    {
        cancelCount_ += 1;
    }

    void EndAuthAsNaviPin() override
    {
        naviCount_ += 1;
    }

    void EndAuthAsWidgetParaInvalid() override
    {
        invalidCount_ += 1;
    }

    void StopAuthList(const std::vector<AuthType> &authTypeList) override
    {
        lastStopList_ = authTypeList;
    }

    void OnAuthSuccess(AuthType authType) override
    {
        successType_ = authType;
    }

    void OnAuthFail(AuthType authType) override
    {
        failType_ = authType;
    }

    bool AuthWidgetReload(uint32_t orientation, uint32_t needRotate, uint32_t alreadyLoad,
        AuthType &rotateAuthType) override
    {
        reloadOrientation_ = static_cast<int32_t>(orientation);
        reloadNeedRotate_ = static_cast<int32_t>(needRotate);
        reloadAlreadyLoad_ = static_cast<int32_t>(alreadyLoad);
        reloadAuthType_ = static_cast<int32_t>(rotateAuthType);
        return reloadResult_;
    }

    void AuthWidgetReloadInit() override
    {
        reloadInitCount_ += 1;
    }

    void OnScheduleAuthTip(int32_t authType, int32_t tipInfo) override
    {
        lastTipType_ = authType;
        lastTipCode_ = tipInfo;
    }

    void OnScheduleAuthResult(int32_t resultCode, int32_t authType,
        const std::vector<uint8_t> &token) override
    {
        lastResultCode_ = resultCode;
        lastResultAuthType_ = authType;
        lastToken_ = token;
    }

    void ClearSchedule() override
    {
        clearCount_ += 1;
    }

    bool GetRemoteAuthParam() override
    {
        remoteParamCount_ += 1;
        return remoteParamResult_;
    }

    std::set<AuthType> lastAuthTypes_;
    std::vector<AuthType> lastStopList_;
    std::vector<uint8_t> lastToken_;
    bool lastEndAfterFirstFail_ {false};
    AuthIntent lastAuthIntent_ {AuthIntent::DEFAULT};
    AuthType successType_ {ALL};
    AuthType failType_ {ALL};
    int32_t lastResultCode_ {GENERAL_ERROR};
    int32_t lastResultAuthType_ {0};
    int32_t lastTipType_ {0};
    int32_t lastTipCode_ {0};
    int32_t reloadOrientation_ {0};
    int32_t reloadNeedRotate_ {0};
    int32_t reloadAlreadyLoad_ {0};
    int32_t reloadAuthType_ {0};
    uint32_t launchCount_ {0};
    uint32_t cancelCount_ {0};
    uint32_t naviCount_ {0};
    uint32_t invalidCount_ {0};
    uint32_t reloadInitCount_ {0};
    uint32_t remoteParamCount_ {0};
    uint32_t clearCount_ {0};
    bool remoteParamResult_ {true};
    bool reloadResult_ {true};
};

void DrainScheduleEvents()
{
    DrainPendingTasks();
}

// Waiting -> auth-running -> finished on the recording callback: start,
// start-auth-list, stop-auth-list (update), success and cancel transitions.
void FuzzWidgetScheduleAuthFlow(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto callback = Common::MakeShared<RecordingWidgetScheduleCallback>();
    auto node = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    bool started = node->StartSchedule(); // INIT -> WAITING (OnStartSchedule -> LaunchWidget)
    DrainScheduleEvents();
    bool authStarted = node->StartAuthList({PIN, FACE}, true, AuthIntent::DEFAULT); // WAITING -> RUNNING
    DrainScheduleEvents();
    bool authRestarted = node->StartAuthList({FACE}, false, AuthIntent::DEFAULT); // RUNNING -> RUNNING (new type)
    DrainScheduleEvents();
    bool stoppedList = node->StopAuthList({FACE}); // RUNNING -> RUNNING via E_UPDATE_AUTH
    DrainScheduleEvents();
    bool success = node->NotifyAuthSuccess(PIN); // RUNNING -> FINISHED (OnSuccessAuth)
    DrainScheduleEvents();
    bool cancelled = node->StopSchedule(); // FINISHED has no E_CANCEL_AUTH -> kick lands nowhere
    DrainScheduleEvents();
    (void)started;
    (void)authStarted;
    (void)authRestarted;
    (void)stoppedList;
    (void)success;
    (void)cancelled;
    IAM_LOGI("end");
}

// Fail / navi / para-invalid / release arms, plus the reload round trip
// RELOAD_WAITING --E_CANCEL_AUTH--> WAITING through OnWidgetReload.
void FuzzWidgetScheduleFailAndReload(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto callback = Common::MakeShared<RecordingWidgetScheduleCallback>();
    auto failNode = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(failNode != nullptr);
    (void)failNode->StartSchedule();
    DrainScheduleEvents();
    (void)failNode->StartAuthList({FINGERPRINT}, true, AuthIntent::DEFAULT);
    DrainScheduleEvents();
    (void)failNode->NotifyAuthFail(FINGERPRINT); // RUNNING -> FINISHED via OnFailAuth
    DrainScheduleEvents();

    auto naviNode = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(naviNode != nullptr);
    (void)naviNode->StartSchedule();
    DrainScheduleEvents();
    (void)naviNode->NaviPinAuth(); // WAITING -> FINISHED via OnNaviPinAuth
    DrainScheduleEvents();

    auto invalidNode = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(invalidNode != nullptr);
    (void)invalidNode->StartSchedule();
    DrainScheduleEvents();
    (void)invalidNode->WidgetParaInvalid(); // WAITING -> FINISHED via OnWidgetParaInvalid
    DrainScheduleEvents();
    (void)invalidNode->ClearSchedule(); // FINISHED -> RELEASED via OnWidgetRelease
    DrainScheduleEvents();

    auto reloadNode = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(reloadNode != nullptr);
    AuthType rotateType = PIN;
    (void)reloadNode->StartSchedule();
    DrainScheduleEvents();
    bool reloaded = reloadNode->WidgetReload(1U, 1U, 0U, rotateType); // WAITING -> RELOAD_WAITING
    DrainScheduleEvents();
    bool reloadCancelled = reloadNode->StopSchedule(); // RELOAD_WAITING -> WAITING via OnWidgetReload
    DrainScheduleEvents();
    bool released = reloadNode->ClearSchedule(); // WAITING -> RELEASED
    DrainScheduleEvents();
    (void)reloaded;
    (void)reloadCancelled;
    (void)released;
    IAM_LOGI("end");
}

// Remote-param arm: INIT -> PARAM_WAITING, back to WAITING and then the
// complete-auth notice in both result shapes (SUCCESS / FAIL).
void FuzzWidgetScheduleRemoteAndResult(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto callback = Common::MakeShared<RecordingWidgetScheduleCallback>();
    auto node = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    bool remote = node->GetRemoteAuthParam(); // INIT -> PARAM_WAITING (OnGetRemoteAuthParam)
    DrainScheduleEvents();
    bool started = node->StartSchedule(); // PARAM_WAITING -> WAITING
    DrainScheduleEvents();
    node->OnWidgetResult(SUCCESS, PIN, {1, 2, 3}); // WAITING -> FINISHED, SUCCESS shape
    DrainScheduleEvents();

    auto failNode = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(failNode != nullptr);
    (void)failNode->StartSchedule();
    DrainScheduleEvents();
    (void)failNode->StartAuthList({FACE}, false, AuthIntent::DEFAULT);
    DrainScheduleEvents();
    failNode->OnWidgetResult(FAIL, FACE, {}); // RUNNING -> FINISHED, FAIL shape
    DrainScheduleEvents();

    auto tipNode = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(tipNode != nullptr);
    (void)tipNode->StartSchedule();
    DrainScheduleEvents();
    tipNode->OnWidgetTip({PIN, FACE}, TIP_CODE_WIDGET_LOADED); // callback tip fan-out
    DrainScheduleEvents();
    (void)tipNode->OnWidgetResult(SUCCESS, PIN, {}); // WAITING -> FINISHED again
    DrainScheduleEvents();
    (void)remote;
    (void)started;
    IAM_LOGI("end");
}

// Dead-callback arms: the node holds the callback weakly, so resetting the
// case-side shared_ptr leaves every OnXxx guard on its failure side.
void FuzzWidgetScheduleDeadCallback(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto node = WidgetScheduleNodeImpl::Create(Common::MakeShared<RecordingWidgetScheduleCallback>());
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    auto deadNode = WidgetScheduleNodeImpl::Create(nullptr); // never-had callback node
    IF_FALSE_LOGE_AND_RETURN(deadNode != nullptr);
    (void)node->StartSchedule(); // action runs, callback guard fails afterwards
    DrainScheduleEvents();
    (void)node->StartAuthList({PIN}, true, AuthIntent::DEFAULT); // WAITING -> RUNNING, guard fails
    DrainScheduleEvents();
    (void)node->StopAuthList({PIN}); // RUNNING -> RUNNING, guard fails
    DrainScheduleEvents();
    (void)node->NotifyAuthSuccess(PIN);
    DrainScheduleEvents();
    (void)node->NotifyAuthFail(PIN);
    DrainScheduleEvents();
    (void)node->NaviPinAuth();
    DrainScheduleEvents();
    (void)node->WidgetParaInvalid();
    DrainScheduleEvents();
    (void)node->GetRemoteAuthParam(); // INIT has no E_GET_REMOTE_AUTH_PARAM left -> kick fails
    DrainScheduleEvents();
    node->OnWidgetTip({PIN}, TIP_CODE_FAIL);
    DrainScheduleEvents();
    node->OnWidgetResult(FAIL, PIN, {});
    DrainScheduleEvents();
    (void)deadNode->GetRemoteAuthParam(); // INIT -> PARAM_WAITING with a null callback: guard fires
    DrainScheduleEvents();
    (void)deadNode->StartSchedule(); // callback_ empty from birth
    DrainScheduleEvents();
    (void)deadNode->StartAuthList({PIN}, true, AuthIntent::DEFAULT);
    DrainScheduleEvents();
    IAM_LOGI("end");
}

// Kick-failure arms: a node whose FSM was dropped fails every kick; direct
// result/tip pokes on a fresh node cover the recording-side branches.
void FuzzWidgetScheduleKickFail(Parcel &parcel)
{
    IAM_LOGI("begin");
    static_cast<void>(parcel);
    auto callback = Common::MakeShared<RecordingWidgetScheduleCallback>();
    auto node = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(node != nullptr);
    node->machine_ = nullptr;
    bool noMachineStart = node->StartSchedule();
    bool noMachineAuth = node->StartAuthList({PIN}, true, AuthIntent::DEFAULT);
    bool noMachineRemote = node->GetRemoteAuthParam();
    bool noMachineResult = node->NotifyAuthSuccess(PIN);
    (void)noMachineStart;
    (void)noMachineAuth;
    (void)noMachineRemote;
    (void)noMachineResult;

    auto aliveNode = WidgetScheduleNodeImpl::Create(callback);
    IF_FALSE_LOGE_AND_RETURN(aliveNode != nullptr);
    (void)aliveNode->StartAuthList({PIN, FACE}, true, AuthIntent::DEFAULT); // list set; kick from INIT lands nowhere
    AuthType rotateType = FACE;
    bool directAuth = aliveNode->StartDirectAuth(); // INIT -> RUNNING via OnStartDirectAuth (fresh types)
    DrainScheduleEvents();
    bool directAgain = aliveNode->StartDirectAuth(); // same types already running -> set unchanged
    DrainScheduleEvents();
    bool reloadFail = aliveNode->WidgetReload(3U, 0U, 1U, rotateType); // RUNNING -> RELOAD_WAITING
    DrainScheduleEvents();

    auto denyCallback = Common::MakeShared<RecordingWidgetScheduleCallback>();
    denyCallback->remoteParamResult_ = false;
    denyCallback->reloadResult_ = false;
    auto denyNode = WidgetScheduleNodeImpl::Create(denyCallback);
    IF_FALSE_LOGE_AND_RETURN(denyNode != nullptr);
    bool remoteDenied = denyNode->GetRemoteAuthParam(); // callback answers false -> failure log arm
    DrainScheduleEvents();
    (void)denyNode->StartSchedule();
    DrainScheduleEvents();
    AuthType denyRotate = FACE;
    (void)denyNode->WidgetReload(2U, 1U, 0U, denyRotate); // WAITING -> RELOAD_WAITING
    DrainScheduleEvents();
    bool reloadDenied = denyNode->StopSchedule(); // OnWidgetReload -> false -> StopSchedule follow-up
    DrainScheduleEvents();
    (void)directAuth;
    (void)directAgain;
    (void)reloadFail;
    (void)remoteDenied;
    (void)reloadDenied;
    IAM_LOGI("end");
}

IAM_FUZZ_REGISTER(FuzzWidgetScheduleAuthFlow);
IAM_FUZZ_REGISTER(FuzzWidgetScheduleFailAndReload);
IAM_FUZZ_REGISTER(FuzzWidgetScheduleRemoteAndResult);
IAM_FUZZ_REGISTER(FuzzWidgetScheduleDeadCallback);
IAM_FUZZ_REGISTER(FuzzWidgetScheduleKickFail);
} // namespace
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
