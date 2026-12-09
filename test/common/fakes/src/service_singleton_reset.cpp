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

#include "service_singleton_reset.h"

#include "context_appstate_observer.h"
#include "context_callback.h"
#include "context_pool.h"
#include "credential_updated_manager.h"
#include "engine_state_manager.h"
#include "event_listener_manager.h"
#include "iam_event_dispatcher.h"
#include "load_mode_handler.h"
#include "os_accounts_manager.h"
#include "publish_event_adapter.h"
#include "remote_auth_callback_manager.h"
#include "remote_auth_service.h"
#include "remote_connect_manager.h"
#include "resource_node_pool.h"
#include "risk_event_manager.h"
#include "screenlock_status_listener.h"
#include "service_init_manager.h"
#include "service_unload_manager.h"
#include "strong_auth_status_manager.h"
#include "system_param_manager.h"
#include "template_cache_manager.h"
#include "user_idm_database.h"
#include "user_recognition_state_manager.h"
#include "widget_client.h"

#ifndef ENABLE_DYNAMIC_LOAD
#define RESET_TEST_REMOTE_CONNECT_AVAILABLE 1
#endif

#ifdef RESET_TEST_REMOTE_CONNECT_AVAILABLE
#include "remote_connect_listener_manager.h"
#include "soft_bus_manager.h"
#endif

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// 1. contexts & widget: the context pool may hold running contexts whose
void ResetContextsAndWidgetForTest()
{
    WidgetClient::ResetInstance();
    ContextAppStateObserverManager::ResetInstance();
    ContextPool::ResetInstance();
}

// 2. remote auth & connection: the auth service and the connection manager
void ResetRemoteAuthAndConnectionForTest()
{
    RemoteAuthService::ResetInstance();
#ifdef RESET_TEST_REMOTE_CONNECT_AVAILABLE
    SoftBusManager::ResetInstance();
    RemoteConnectListenerManager::ResetInstance();
#endif
    RemoteConnectionManager::ResetInstance();
}

// 3a. listeners: event listener registries and the screenlock subscriber.
void ResetListenersForTest()
{
    AuthEventListenerManager::ResetInstance();
    CredChangeEventListenerManager::ResetInstance();
    ScreenlockStatusListenerManager::ResetInstance();
}

// 3b. managers: account/strong-auth/risk state, remote auth callbacks and the
// engine readiness callbacks.
void ResetManagersForTest()
{
    OsAccountsManager::ResetInstance();
    StrongAuthStatusManager::ResetInstance();
    EngineStateManager::ResetInstance();
    RiskEventManager::ResetInstance();
    RemoteAuthCallbackManager::ResetInstance();
    CredentialUpdatedManager::ResetInstance();
    SetUserRecognitionStateManager(nullptr);
}

// 3c. caches & lifecycle: publish adapter cache, service init flags, template
// cache, load mode handler, the unload timer state and the param watcher
// registry.
void ResetCachesAndLifecycleForTest()
{
    PublishEventAdapter::ResetInstance();
    ServiceInitManager::ResetInstance();
    TemplateCacheManager::ResetInstance();
    LoadModeHandler::ResetInstance();
    ServiceUnloadManager::ResetInstance();
    SystemParamManager::ResetInstance();
}

// 4. resource node pool: registered executor nodes outlive the managers above.
void ResetResourceNodePoolForTest()
{
    ResourceNodePool::ResetInstance();
}

// 5. event dispatcher: swap back to the default implementation.
void ResetEventDispatcherForTest()
{
    SetIamEventDispatcher(nullptr);
}

// 6. credential database: the underlying template/credential store.
void ResetCredentialDatabaseForTest()
{
    UserIdmDatabase::ResetInstanceForTesting();
}
} // namespace

void ResetServiceSingletonsForTest()
{
    ResetContextsAndWidgetForTest();
    ResetRemoteAuthAndConnectionForTest();
    ResetListenersForTest();
    ResetManagersForTest();
    ResetCachesAndLifecycleForTest();
    ResetResourceNodePoolForTest();
    ResetEventDispatcherForTest();
    ResetCredentialDatabaseForTest();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
