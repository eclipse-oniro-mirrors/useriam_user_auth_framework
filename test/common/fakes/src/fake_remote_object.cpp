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

#include "fake_remote_object.h"

namespace OHOS {
namespace UserIam {
namespace UserAuth {
int32_t FakeRemoteObject::sendRequestResult = 0;
int32_t FakeRemoteObject::replyErrCode = 0;
bool FakeRemoteObject::writeReplyErrCode = true;
int32_t FakeRemoteObject::replyExtraInt32 = 0;
bool FakeRemoteObject::writeReplyExtraInt32 = false;
uint32_t FakeRemoteObject::lastRequestCode = 0;
int32_t FakeRemoteObject::sendRequestCount = 0;

void FakeRemoteObject::ResetAll()
{
    sendRequestResult = 0;
    replyErrCode = 0;
    writeReplyErrCode = true;
    replyExtraInt32 = 0;
    writeReplyExtraInt32 = false;
    lastRequestCode = 0;
    sendRequestCount = 0;
}

FakeRemoteObject::FakeRemoteObject() : IRemoteObject(u"fake.userauth.remoteobject")
{}

FakeRemoteObject::~FakeRemoteObject() = default;

int32_t FakeRemoteObject::GetObjectRefCount()
{
    return 1;
}

int FakeRemoteObject::SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply, MessageOption &option)
{
    static_cast<void>(data);
    static_cast<void>(option);
    ++sendRequestCount;
    lastRequestCode = code;
    if (sendRequestResult != 0) {
        return sendRequestResult;
    }
    if (writeReplyErrCode) {
        (void)reply.WriteInt32(replyErrCode);
    }
    if (writeReplyExtraInt32) {
        (void)reply.WriteInt32(replyExtraInt32);
    }
    return 0;
}

bool FakeRemoteObject::AddDeathRecipient(const sptr<DeathRecipient> &recipient)
{
    static_cast<void>(recipient);
    return true;
}

bool FakeRemoteObject::RemoveDeathRecipient(const sptr<DeathRecipient> &recipient)
{
    static_cast<void>(recipient);
    return true;
}

int FakeRemoteObject::Dump(int fd, const std::vector<std::u16string> &args)
{
    static_cast<void>(fd);
    static_cast<void>(args);
    return 0;
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
