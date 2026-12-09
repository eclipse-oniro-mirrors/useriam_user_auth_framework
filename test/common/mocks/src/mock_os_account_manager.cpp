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

// Link-time stand-in for the four AccountSA::OsAccountManager entry points the

#include "mock_os_account_manager.h"
#include "immortal_storage.h"

#include <cstdint>
#include <memory>
#include <vector>

#include "os_account_manager.h"
#include "os_account_info.h"
#include "os_account_subscriber.h"

namespace OHOS {
namespace AccountSA {
namespace {
constexpr int32_t FAIL_CODE = 1; // any non-ERR_OK ErrCode, like the IPC error path

bool &ActiveIdsArmed()
{
    static bool armed = false;
    return armed;
}

int32_t &ActiveIdsUserId()
{
    static int32_t userId = 0;
    return userId;
}

bool &AllCreatedArmed()
{
    static bool armed = false;
    return armed;
}

int32_t &AllCreatedUserId()
{
    static int32_t userId = 0;
    return userId;
}

bool &SubscribeArmed()
{
    static bool armed = false;
    return armed;
}

std::shared_ptr<OsAccountSubscriber> &StoredSubscriber()
{
    return OHOS::UserIam::UserAuth::Immortal<std::shared_ptr<OsAccountSubscriber>>();
}
} // namespace

ErrCode OsAccountManager::QueryActiveOsAccountIds(std::vector<int32_t> &ids)
{
    if (ActiveIdsArmed()) {
        ids.push_back(ActiveIdsUserId());
        return ERR_OK;
    }
    // Un-armed default: the historical single default account (id 0) so that
    // tests which never arm an account still see a valid active user.
    ids.push_back(0);
    return ERR_OK;
}

ErrCode OsAccountManager::QueryAllCreatedOsAccounts(std::vector<OsAccountInfo> &osAccountInfos)
{
    if (AllCreatedArmed()) {
        OsAccountInfo info;
        info.SetLocalId(AllCreatedUserId());
        osAccountInfos.push_back(info);
        return ERR_OK;
    }
    return FAIL_CODE;
}

ErrCode OsAccountManager::SubscribeOsAccount(const std::shared_ptr<OsAccountSubscriber> &subscriber)
{
    if (!SubscribeArmed()) {
        return FAIL_CODE;
    }
    StoredSubscriber() = subscriber;
    return ERR_OK;
}

ErrCode OsAccountManager::UnsubscribeOsAccount(const std::shared_ptr<OsAccountSubscriber> &subscriber)
{
    if (!SubscribeArmed()) {
        return FAIL_CODE;
    }
    if (StoredSubscriber() == subscriber) {
        StoredSubscriber().reset();
    }
    return ERR_OK;
}

// Out-of-line definitions for the subscriber/info stand-ins: they own the
// vtables of the SDK classes so the binary stops referencing
// libos_account_innerkits.
OsAccountSubscriber::OsAccountSubscriber() {}

OsAccountSubscriber::OsAccountSubscriber(const OsAccountSubscribeInfo &subscribeInfo)
{
    (void)subscribeInfo;
}

OsAccountSubscriber::~OsAccountSubscriber() {}

OsAccountSubscribeInfo::OsAccountSubscribeInfo() {}

OsAccountSubscribeInfo::~OsAccountSubscribeInfo() {}

void OsAccountSubscribeInfo::SetOsAccountSubscribeType(const OS_ACCOUNT_SUBSCRIBE_TYPE &osAccountSubscribeType)
{
    osAccountSubscribeType_ = osAccountSubscribeType;
}

bool OsAccountSubscribeInfo::Marshalling(Parcel &parcel) const
{
    (void)parcel;
    return false;
}

OsAccountInfo::OsAccountInfo() {}

int OsAccountInfo::GetLocalId() const
{
    return localId_;
}

void OsAccountInfo::SetLocalId(int localId)
{
    localId_ = localId;
}

std::string OsAccountInfo::ToString() const
{
    return "mock-os-account";
}

std::string OsAccountInfo::GetPrimeKey() const
{
    return std::to_string(localId_);
}

bool OsAccountInfo::Marshalling(Parcel &parcel) const
{
    (void)parcel;
    return false;
}

DomainAccountInfo::DomainAccountInfo() {}

bool DomainAccountInfo::Marshalling(Parcel &parcel) const
{
    (void)parcel;
    return false;
}
} // namespace AccountSA

namespace UserIam {
namespace UserAuth {
void ArmOsAccountQueryActiveIds(bool succeed, int32_t userId)
{
    AccountSA::ActiveIdsArmed() = succeed;
    AccountSA::ActiveIdsUserId() = userId;
}

void ArmOsAccountQueryAllCreated(bool succeed, int32_t userId)
{
    AccountSA::AllCreatedArmed() = succeed;
    AccountSA::AllCreatedUserId() = userId;
}

void ArmOsAccountSubscribe(bool succeed)
{
    AccountSA::SubscribeArmed() = succeed;
}

void FireOsAccountAccountsChanged(int32_t id)
{
    auto subscriber = AccountSA::StoredSubscriber();
    if (subscriber != nullptr) {
        subscriber->OnAccountsChanged(id);
    }
}

void ClearMockOsAccount()
{
    AccountSA::ActiveIdsArmed() = false;
    AccountSA::AllCreatedArmed() = false;
    AccountSA::SubscribeArmed() = false;
    AccountSA::StoredSubscriber().reset();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
