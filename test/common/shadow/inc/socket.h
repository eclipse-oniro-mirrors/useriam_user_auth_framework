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

// Test shadow for the dsoftbus client socket API. Mirrors the declaration
#ifndef SOCKET_H
#define SOCKET_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    DATA_TYPE_MESSAGE = 1,
    DATA_TYPE_BYTES,
    DATA_TYPE_FILE,
    DATA_TYPE_RAW_STREAM,
    DATA_TYPE_VIDEO_STREAM,
    DATA_TYPE_AUDIO_STREAM,
    DATA_TYPE_SLICE_STREAM,
    DATA_TYPE_RAW_STREAM_ENCRYPED,
    DATA_TYPE_D2D_MESSAGE = 10,
    DATA_TYPE_D2D_VOICE = 11,
    DATA_TYPE_BUTT,
} TransDataType;

typedef struct {
    char *peerNetworkId;
    int64_t serviceId;
    int64_t peerServiceId;
    TransDataType dataType;
} ServiceSocketInfo;

typedef struct {
    char *name;
    char *peerName;
    char *peerNetworkId;
    char *pkgName;
    TransDataType dataType;
} SocketInfo;

typedef struct {
    int32_t userId;
    uint64_t localTokenId;
    char *businessAccountId;
    char *extraAccessInfo;
} SocketAccessInfo;

typedef struct {
    char *name;
    char *networkId;
    char *pkgName;
    TransDataType dataType;
    char *accountId;
    void *extraData;
    uint32_t dataLen;
} PeerSocketInfo;

typedef enum {
    SHUTDOWN_REASON_UNKNOWN,
    SHUTDOWN_REASON_LOCAL,
    SHUTDOWN_REASON_PEER,
    SHUTDOWN_REASON_LNN_CHANGED,
    SHUTDOWN_REASON_CONN_CHANGED,
    SHUTDOWN_REASON_TIMEOUT,
    SHUTDOWN_REASON_SEND_FILE_ERR,
    SHUTDOWN_REASON_RECV_FILE_ERR,
    SHUTDOWN_REASON_RECV_DATA_ERR,
    SHUTDOWN_REASON_UNEXPECTED,
    SHUTDOWN_REASON_SERVICE_DIED,
    SHUTDOWN_REASON_LNN_OFFLINE,
    SHUTDOWN_REASON_LINK_DOWN,
    SHUTDOWN_REASON_USER_SWICTH,
    SHUTDOWN_REASON_PRIVILEGE_SHUTDOWN,
    SHUTDOWN_REASON_BLOCK_MODE,
    SHUTDOWN_REASON_PROFILE_DELETED,
} ShutdownReason;

typedef enum {
    QOS_TYPE_MIN_BW,
    QOS_TYPE_MAX_WAIT_TIMEOUT = 1,
    QOS_TYPE_MAX_LATENCY = 1,
    QOS_TYPE_MIN_LATENCY,
    QOS_TYPE_RTT_LEVEL,
    QOS_TYPE_MAX_BUFFER,
    QOS_TYPE_FIRST_PACKAGE,
    QOS_TYPE_MAX_IDLE_TIMEOUT,
    QOS_TYPE_TRANS_RELIABILITY,
    QOS_TYPE_TRANS_CONTINUOUS,
    QOS_TYPE_REUSE_BE,
    QOS_TYPE_TRANS_RATE_PREFERENCE,
    QOS_TYPE_BUTT,
} QosType;

typedef struct {
    QosType qos;
    int32_t value;
} QosTV;

typedef enum {
    QOS_SATISFIED,
    QOS_NOT_SATISFIED,
} QoSEvent;

typedef struct {
    int32_t type;
    int64_t value;
} TV;

typedef struct {
    int32_t frameType;
    int64_t timeStamp;
    int32_t seqNum;
    int32_t seqSubNum;
    int32_t level;
    int32_t bitMap;
    int32_t tvCount;
    TV *tvList;
} StreamFrameInfo;

typedef struct {
    char *buf;
    int bufLen;
} StreamData;

typedef enum {
    FILE_EVENT_SEND_PROCESS,
    FILE_EVENT_SEND_FINISH,
    FILE_EVENT_SEND_ERROR,
    FILE_EVENT_RECV_UPDATE_PATH,
    FILE_EVENT_RECV_START,
    FILE_EVENT_RECV_PROCESS,
    FILE_EVENT_RECV_FINISH,
    FILE_EVENT_RECV_ERROR,
    FILE_EVENT_TRANS_STATUS,
    FILE_EVENT_TRANS_LIMIT_CHANGED,
    FILE_EVENT_BUTT,
} FileEventType;

typedef struct {
    char **files;
    uint32_t fileCnt;
} FileList;

typedef struct {
    FileList completedList;
    FileList notCompletedList;
    FileList notStartedList;
} FileStatusList;

typedef enum {
    FILE_PRIORITY_TYPE_DEFAUT = 0,
    FILE_PRIORITY_TYPE_LOW,
} FilePriority;

typedef struct {
    FileEventType type;
    const char **files;
    uint32_t fileCnt;
    uint64_t bytesProcessed;
    uint64_t bytesTotal;
    const char *(*UpdateRecvPath)(void);
    FileStatusList statusList;
    int32_t errorCode;
    uint32_t rate;
    FilePriority filePriority;
    uint32_t multicastRate;
    uint64_t multicastBytesProcessed;
} FileEvent;

typedef enum {
    EVENT_TYPE_MULTIPATH,
    EVENT_TYPE_STREAM_CONNECTED,
    EVENT_TYPE_END,
} SocketEventType;

typedef struct {
    void (*OnBind)(int32_t socket, PeerSocketInfo info);
    void (*OnShutdown)(int32_t socket, ShutdownReason reason);
    void (*OnBytes)(int32_t socket, const void *data, uint32_t dataLen);
    void (*OnMessage)(int32_t socket, const void *data, uint32_t dataLen);
    void (*OnStream)(int32_t socket, const StreamData *data, const StreamData *ext, const StreamFrameInfo *param);
    void (*OnFile)(int32_t socket, FileEvent *event);
    void (*OnQos)(int32_t socket, QoSEvent eventId, const QosTV *qos, uint32_t qosCount);
    void (*OnError)(int32_t socket, int32_t errCode);
    bool (*OnNegotiate)(int32_t socket, PeerSocketInfo info);
    void (*OnBytesSent)(int32_t socket, uint32_t dataSeq, int32_t errCode);
    bool (*OnNegotiate2)(int32_t socket, PeerSocketInfo info, SocketAccessInfo *peerInfo, SocketAccessInfo *localInfo);
    void (*OnMessageSent)(int32_t socket, uint16_t dataSeq, int32_t errCode);
    void (*OnEvent)(int32_t socket, SocketEventType eventType, const void *eventData, uint32_t dataLen);
    void (*OnServiceBind)(int32_t socket, ServiceSocketInfo info);
    bool (*OnServiceNegotiate)(int32_t socket, ServiceSocketInfo info);
} ISocketListener;

int32_t ServiceSocket(ServiceSocketInfo info);
int32_t Socket(SocketInfo info);
int32_t Listen(int32_t socket, const QosTV qos[], uint32_t qosCount, const ISocketListener *listener);
int32_t Bind(int32_t socket, const QosTV qos[], uint32_t qosCount, const ISocketListener *listener);
int32_t BindAsync(int32_t socket, const QosTV qos[], uint32_t qosCount, const ISocketListener *listener);
int32_t SendBytes(int32_t socket, const void *data, uint32_t len);
int32_t SendBytesAsync(int32_t socket, uint32_t dataSeq, const void *data, uint32_t len);
int32_t SendMessage(int32_t socket, const void *data, uint32_t len);
int32_t SendMessageAsync(int32_t socket, uint16_t dataSeq, const void *data, uint32_t dataLen);
int32_t SendStream(int32_t socket, const StreamData *data, const StreamData *ext, const StreamFrameInfo *param);
int32_t SendFile(int32_t socket, const char *sFileList[], const char *dFileList[], uint32_t fileCnt);
void Shutdown(int32_t socket);
int32_t EvaluateQos(const char *peerNetworkId, TransDataType dataType, const QosTV *qos, uint32_t qosCount);
int32_t SetAccessInfo(int32_t socket, SocketAccessInfo accessInfo);

#ifdef __cplusplus
}
#endif
#endif // SOCKET_H
