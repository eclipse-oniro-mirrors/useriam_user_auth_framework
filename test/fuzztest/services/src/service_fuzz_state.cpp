/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "service_fuzz_state.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "context.h"
#include "context_pool.h"
#include "resource_node_pool.h"

#include "extension_manager_client.h"
#include "fake_auth_proxy_object.h"
#include "fake_relative_timer.h"
#include "fake_runtime_resetter.h"
#include "fake_thread_handler.h"
#include "fuzz_env.h"
#include "fuzz_registry.h"
#include "iam_check.h"
#include "iam_logger.h"
#include "mock_common_event_manager.h"
#include "mock_iuser_auth_engine.h"
#include "mock_ipc_common.h"
#include "mock_os_account_manager.h"
#include "mock_screenlock_manager.h"
#include "mock_system_ability_listener.h"
#include "mock_system_ability_manager_client.h"
// the device-manager and socket mocks are linked only with the default
// (softbus) remote-connect stack
#include "mock_device_manager.h"
#include "mock_socket.h"
#include "thread_handler.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_USER_AUTH_SERVICE

// compiler-rt profile runtime, linked into every instrumented fuzz binary. It
// is resolved through dlsym instead of a declaration so the source never names
// the reserved identifier, and non-instrumented variants still build (null).
using ProfileWriteFn = int (*)(void);
ProfileWriteFn GetProfileWriteFn()
{
    static ProfileWriteFn fn = reinterpret_cast<ProfileWriteFn>(dlsym(RTLD_DEFAULT, "__llvm_profile_write_file"));
    return fn;
}

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// Scratch directory of the fd-level cases; /data/local/tmp itself always
// exists, the two levels below are created on demand.
constexpr const char *SCRATCH_DIR_PARENT = "/data/local/tmp/useriam_fuzz";
constexpr const char *SCRATCH_DIR = "/data/local/tmp/useriam_fuzz/restore";
// Fuzz-specific preamble before the resetter sequence. Run what the case posted
void DrainAndDisarmFuzzEnv()
{
    DrainPendingTasks();
    Common::FuzzEnv::Current().Clear();
    ContextPool &contextPool = ContextPool::Instance();
    for (const auto &weakContext : contextPool.SelectAll()) {
        auto context = weakContext.lock();
        if (context == nullptr) {
            continue;
        }
        contextPool.Delete(context->GetContextId());
    }
    DrainPendingTasks();
    ResourceNodePool::Instance().DeleteAll();
}
} // namespace

void ResetServiceFuzzState()
{
    IAM_LOGD("reset service fuzz state");
    DrainAndDisarmFuzzEnv();

    // the resetter's strict safe order: clear tasks/timers/fake clock, drop
    FakeRuntimeResetter::ResetState(true, []() {
        // process-level fake-object registries: the death recipients may hold
        // references to managers the singleton reset below destroys, and the
        // armed SA objects would leak into the next dispatch otherwise
        FakeAuthProxyObject::ClearDeathRecipients();
        ClearMockSystemAbility();
        ClearMockOsAccount();
        ClearSystemAbilityListeners();
        ClearMockCommonEvents();
        ClearMockDeviceManager();
        ClearMockSockets();
        ClearMockScreenLock();
    });

    // case-layer mock state the guard does not know about: forget the mock
    // engine's executors/callbacks and the IpcCommon mock state, after the
    // singleton reset
    MockIUserAuthEngine::Instance().Reset();
    IpcCommon::ResetAllState();
}

void InstallServiceFuzzStateResetHook()
{
    Common::FuzzRegistry::SetPostDispatchHook(ResetServiceFuzzState);
}

void SyncSerialThread()
{
    auto handler = ThreadHandler::GetSingleThreadInstance();
    IF_FALSE_LOGE_AND_RETURN(handler != nullptr);
    handler->EnsureTask([]() {});
}

void EnsureFuzzScratchDir()
{
    const char *dirs[] = {SCRATCH_DIR_PARENT, SCRATCH_DIR};
    for (const char *dir : dirs) {
        int32_t ret = mkdir(dir, S_IRWXU);
        if (ret != 0 && errno != EEXIST) {
            IAM_LOGE("mkdir %s failed, errno %d", dir, errno);
        }
    }
}

std::string GetFuzzScratchDirPath()
{
    return SCRATCH_DIR;
}

std::string GetFuzzScratchFilePath(const std::string &name)
{
    return GetFuzzScratchDirPath() + "/" + name;
}

void RemoveFuzzScratchDir()
{
    DIR *dir = opendir(SCRATCH_DIR);
    if (dir == nullptr) {
        return;
    }
    struct dirent *entry = nullptr;
    while ((entry = readdir(dir)) != nullptr) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        (void)remove(GetFuzzScratchFilePath(entry->d_name).c_str());
    }
    (void)closedir(dir);
    (void)rmdir(SCRATCH_DIR);
    (void)rmdir(SCRATCH_DIR_PARENT);
}

// Coverage-profile insurance: a guard object whose destructor writes the
// profile once more before the process exits.
struct ProfileWriteGuard {
    ~ProfileWriteGuard()
    {
        ProfileWriteFn writeProfile = GetProfileWriteFn();
        if (writeProfile != nullptr) {
            (void)writeProfile();
        }
    }
};

void InstallProfileWriteHook()
{
    static const ProfileWriteGuard guard;
    (void)guard;
}

// SyncSerialThread twice: teardown tasks may re-post a follow-up event.
void DrainSingletonThread()
{
    SyncSerialThread();
    SyncSerialThread();
}

// Exit guard installed once per fuzz process: at exit it drains the fake
struct SingletonThreadStopGuard {
    ~SingletonThreadStopGuard()
    {
        DrainSingletonThread();
        ClearAllTimers();
    }
};

void InstallSingletonThreadStopHook()
{
    // The link-time overrides below answer Connect/Disconnect without building
    // the aafwk proxy, so the harness constructs no racing lazy singleton that
    // outlives the guard; the guard only cleans up what the cases left queued.
    InstallProfileWriteHook(); // register the coverage-profile write early, so it runs first at exit
    static const SingletonThreadStopGuard guard;
    (void)guard;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

namespace OHOS {
namespace AAFwk {
namespace {
// ConsumeChance denominators for the mocked connect/disconnect failure arm
constexpr int32_t CONNECT_FAIL_CHANCE_TOTAL = 6;
}

// Link-time overrides for the three ExtensionManagerClient entries WidgetContext
// hits: the singleton stays local so the fuzz binary drops
// libextension_manager, and the two calls arm their failure rate off the env.
ExtensionManagerClient &ExtensionManagerClient::GetInstance()
{
    static ExtensionManagerClient instance;
    return instance;
}

ErrCode ExtensionManagerClient::ConnectServiceExtensionAbility(const Want &want,
    const sptr<IRemoteObject> &connect, const sptr<IRemoteObject> &callerToken, int32_t userId)
{
    static_cast<void>(want);
    static_cast<void>(connect);
    static_cast<void>(callerToken);
    static_cast<void>(userId);
    UserIam::Common::FuzzEnv &env = UserIam::Common::FuzzEnv::Current();
    if (env.HasBytes() && env.ConsumeChance(1, CONNECT_FAIL_CHANCE_TOTAL)) {
        return ERR_INVALID_VALUE;
    }
    return ERR_OK;
}

ErrCode ExtensionManagerClient::DisconnectAbility(const sptr<IRemoteObject> &connect)
{
    static_cast<void>(connect);
    UserIam::Common::FuzzEnv &env = UserIam::Common::FuzzEnv::Current();
    if (env.HasBytes() && env.ConsumeChance(1, CONNECT_FAIL_CHANCE_TOTAL)) {
        return ERR_INVALID_VALUE;
    }
    return ERR_OK;
}
} // namespace AAFwk
} // namespace OHOS
