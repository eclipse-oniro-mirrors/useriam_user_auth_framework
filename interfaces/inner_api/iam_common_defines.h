/*
 * Copyright (c) 2022-2023 Huawei Device Co., Ltd.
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

/**
 * @file iam_common_defines.h
 *
 * @brief Some common defines in IAM.
 * @since 3.1
 * @version 3.2
 */

#ifndef IAM_COMMON_DEFINES_H
#define IAM_COMMON_DEFINES_H

#include <cstddef>
#include <cstdint>
#include <optional>

namespace OHOS {
namespace UserIam {
namespace UserAuth {
constexpr size_t MAX_CHALLENG_LEN = 32;
constexpr size_t MAX_AUTH_TOKEN_LEN = 1024;
constexpr int32_t USER_AUTH_TIP_AUTH_SUCC = 9998;
constexpr int32_t USER_AUTH_TIP_SINGLE_AUTH_RESULT = 9999;
constexpr int INVALID_SOCKET_ID = -1;
constexpr int INVALID_USER_ID = -1;
constexpr int32_t MAIN_USER_ID = 100;
constexpr int32_t MAX_USER = 5;
const int32_t TITLE_MAX = 500;
const int32_t ADDITIONAL_INFO_MAX = 10000;
const int32_t MAX_USER_CREDENTIAL_SIZE = 100;

/**
 * @brief Defines authentication type.
 */
constexpr uint32_t MAX_AUTH_TYPE_SIZE = 8;
enum AuthType : int32_t {
    /** Default authType. */
    INVALID_AUTH_TYPE = -1,
    /** All authentication types. */
    ALL = 0,
    /** Pin authentication. */
    PIN = 1,
    /** Face authentication. */
    FACE = 2,
    /** Fingerprint authentication. */
    FINGERPRINT = 4,
    /** Recovery key authentication. */
    RECOVERY_KEY = 8,
    /** Private pin authentication. */
    PRIVATE_PIN = 16,
    /** TUI pin authentication. */
    TUI_PIN = 32,
    /** Companion device authentication. */
    COMPANION_DEVICE = 64,
    /** Custom authentication. */
    CUSTOM_AUTH = 128,
    /** Enterprise account authentication. */
    ENTERPRISE_ACCOUNT = 1024,
};

/**
 * @brief Define credential enrollment information.
 */
struct EnrolledInfo {
    /** Auth type supported by executor. */
    AuthType authType {0};
    /** Enrolled ID. */
    uint64_t enrolledId {0};
};

/**
 * @brief Defines pin auth's subtype.
 */
enum PinSubType : int32_t {
    /** Default pin sub type. */
    DEFAULT_PIN_SUB_TYPE = 0,
    /** Digit password with fixed length of six. */
    PIN_SIX = 10000,
    /** Digit password with unfixed length. */
    PIN_NUMBER = 10001,
    /** Complex password with number and alphabet. */
    PIN_MIXED = 10002,
    /** Digit password with fixed length of four*/
    PIN_FOUR = 10003,
    /** Pattern password*/
    PIN_PATTERN = 10004,
    /** Password protection question */
    PIN_QUESTION = 10005,
    /** Max pin. */
    PIN_MAX,
};

/**
 * @brief Enumerates executor roles.
 */
enum ExecutorRole : int32_t {
    /** Scheduler executor. */
    SCHEDULER = 0,
    /** The executor acts as a collector. */
    COLLECTOR = 1,
    /** The executor acts as a verifier. */
    VERIFIER = 2,
    /** The executor acts as a collector and verifier. */
    ALL_IN_ONE = 3,
};

/**
 * @brief Enumerates executor security levels.
 */
enum ExecutorSecureLevel : int32_t {
    /** Executor secure level 0. */
    ESL0 = 0,
    /** Executor secure level 1. */
    ESL1 = 1,
    /** Executor secure level 2. */
    ESL2 = 2,
    /** Executor secure level 3. */
    ESL3 = 3,
};

/**
 * @brief Authentication trust level
 */
enum AuthTrustLevel : uint32_t {
    /** Auth trust level 1. */
    ATL1 = 10000,
    /** Auth trust level 2. */
    ATL2 = 20000,
    /** Auth trust level 3. */
    ATL3 = 30000,
    /** Auth trust level 4. */
    ATL4 = 40000,
};

/**
 * @brief Schedule mode.
 */
enum ScheduleMode : int32_t {
    /** The schedule mode is enrollment. */
    ENROLL = 0,
    /** The schedule mode is authentication. */
    AUTH = 1,
    /** The schedule mode is identification. */
    IDENTIFY = 2,
    /** The schedule mode is abandon. */
    ABANDON = 4,
};

/**
 * @brief Property mode.
 */
enum PropertyMode : uint32_t {
    /** The property mode is init algorithm. */
    PROPERTY_INIT_ALGORITHM = 1,
    /** The property mode is delete. */
    PROPERTY_MODE_DEL = 2,
    /** The property mode is get. */
    PROPERTY_MODE_GET = 3,
    /** The property mode is set. */
    PROPERTY_MODE_SET = 4,
    /** The property mode is freeze. */
    PROPERTY_MODE_FREEZE = 5,
    /** The property mode is unfreeze. */
    PROPERTY_MODE_UNFREEZE = 6,
    /** The property mode is set cached templates. */
    PROPERTY_MODE_SET_CACHED_TEMPLATES = 7,
    /** The property mode is notify collector ready. */
    PROPERTY_MODE_NOTIFY_COLLECTOR_READY = 8,
    /** The property mode is risk event. */
    PROPERTY_MODE_RISK_EVENT = 9,
    /** The property mode is back up private pin. */
    PROPERTY_MODE_BACK_UP = 10,
    /** The property mode is restore private pin. */
    PROPERTY_MODE_RESTORE = 11,
};

/**
 * @brief Defines auth token type.
 */
enum AuthTokenType: int32_t {
    /** The auth token type is local auth. */
    TOKEN_TYPE_LOCAL_AUTH = 0,
    /** The auth token type is local resign. */
    TOKEN_TYPE_LOCAL_RESIGN = 1,
    /** The auth token type is local coauth. */
    TOKEN_TYPE_LOCAL_COAUTH = 2,
    /** The auth token type is scheduled auth. */
    TOKEN_TYPE_SCHEDULED_AUTH = 3,
};

/**
 * @brief The result code.
 */
enum ResultCode : int32_t {
    /** The result is success. */
    SUCCESS = 0,
    /** Compile fail. */
    FAIL = 1,
    /** The result is fail, because an unknown error occurred. */
    GENERAL_ERROR = 2,
    /** The result is fail, because the request was canceled. */
    CANCELED = 3,
    /** The result is fail ,because of time out. */
    TIMEOUT = 4,
    /** The result is fail ,because type is not support. */
    TYPE_NOT_SUPPORT = 5,
    /** The result is fail ,because trust level is not support. */
    TRUST_LEVEL_NOT_SUPPORT = 6,
    /** The result is fail, because the service was busy. */
    BUSY = 7,
    /** The result is fail, because parameters is invalid. */
    INVALID_PARAMETERS = 8,
    /** The result if fail, because the status is locked. */
    LOCKED = 9,
    /** The result is fail, because the user was not enrolled. */
    NOT_ENROLLED = 10,
    /** The result is fail, because canceled from widget. */
    CANCELED_FROM_WIDGET = 11,
    /** The result is fail, because the hardware is not supported. */
    HARDWARE_NOT_SUPPORTED = 12,
    /** The result is fail, because the pin credential is expired. */
    PIN_EXPIRED = 13,
    /** The result is fail, because the PIN_MIXED does not pass complexity check. */
    COMPLEXITY_CHECK_FAILED = 14,
    /** The result is fail, because the token integrity check failed. */
    AUTH_TOKEN_CHECK_FAILED = 15,
    /** The result is fail, because the token is expired. */
    AUTH_TOKEN_EXPIRED = 16,
    /** The result is fail, because the authentication type is inconsistent with the specified type,
        or the authentication result exceeds the reusable duration. */
    REUSE_AUTH_RESULT_FAILED = 17,
    /** The result is fail, because the credentials used by current operation are invalid. */
    NO_VALID_CREDENTIAL = 18,
    /** The result is fail, because the capability is not supported. */
    CAPABILITY_NOT_SUPPORTED = 19,
    /** The result is fail, because the pin is match history pin. */
    HISTORY_PIN_MATCH = 20,
    /** The result is fail, because the executor is already registered. */
    REPLICATE_REGISTER = 21,
    /** The result is fail, because something wrong from system. */
    SYSTEM_ERROR_CODE_BEGIN = 1000,
    /** The result is fail, because something wrong from ipc. */
    IPC_ERROR = 1001,
    /** The result is fail, because the context ID is invalid. */
    INVALID_CONTEXT_ID = 1002,
    /** The result is fail, because something wrong when read parcel. */
    READ_PARCEL_ERROR = 1003,
    /** The result is fail, because something wrong when write parcel. */
    WRITE_PARCEL_ERROR = 1004,
    /** The result is fail, because permission check is failed. */
    CHECK_PERMISSION_FAILED = 1005,
    /** The result is fail, because the auth engine is unavailable. */
    ENGINE_UNAVAILABLE = 1006,
    /** The result is fail, because the caller app is not system. */
    CHECK_SYSTEM_APP_FAILED = 1007,
    /** The result is fail, because remote device connection failed. */
    REMOTE_DEVICE_CONNECTION_FAIL = 1008,
    /** The result is fail, because device capability is not support. */
    DEVICE_CAPABILITY_NOT_SUPPORT = 1009,
    /** The result is fail, because env is not trusted. */
    NOT_TRUSTED_ENV = 1010,
    /** The result is fail, because current time is not in a redemption window. */
    AUTH_TOKEN_NOT_IN_WINDOW = 1011,
    /** The result is fail, because the credential bound to the token is invalid. */
    AUTH_TOKEN_CREDENTIAL_INVALID = 1012,
    /** The result is fail, because the redemption caller is not the one that performed the token authentication. */
    AUTH_TOKEN_CALLER_MISMATCH = 1013,
    /** The result is fail, because something wrong from vendor. */
    VENDOR_ERROR_CODE_BEGIN = 10000,
};

/**
 * @brief The auth intent.
 */
enum AuthIntent : int32_t {
    /**< The auth intention is default. */
    DEFAULT = 0,
    /**< The auth intention is unlock. */
    UNLOCK = 1,
    /**< The auth intention is silent auth. */
    SILENT_AUTH = 2,
    /**< The auth intention is question auth. */
    QUESTION_AUTH = 3,
    /**< The auth intention is abandoned pin auth. */
    ABANDONED_PIN_AUTH = 4,
    /**< The auth intention is sudo pin auth. */
    SUDO_PIN_AUTH = 5,
};

/**
 * @brief Maximum number of schedules one scheduled auth token may declare.
 */
constexpr size_t MAX_REDEMPTION_SCHEDULE_COUNT = 5;

/**
 * @brief allowableDuration sentinel for verifyAuthToken: no time limit.
 * Meaningful only at the inner client and engine boundary; the JS APIs use -1.
 */
constexpr uint64_t INFINITE_DURATION = UINT64_MAX;

/**
 * @brief Rule for recurring redemption windows. Each new window opens one interval after
 * the start of the preceding window.
 */
struct RedemptionRecurrence {
    /** Interval R between the start times of consecutive windows; must not be less than
     * 3600000 (1 hour) and, when an end time is declared, must not exceed E - S. */
    int64_t interval {0};
    /** false = windows repeat indefinitely. */
    bool hasEndTime {false};
    /** Exclusive cutoff E for redemption, local wall-clock ms; valid only when hasEndTime.
     * Must satisfy R <= E - S. */
    int64_t endTime {0};
};

/**
 * @brief One schedule declared by a scheduled auth token.
 * All times are local wall-clock milliseconds (Unix epoch milliseconds plus the local UTC
 * offset), matching the value the engine freezes when the token is issued.
 * Schedules may overlap and appear in any order. The n-th window (n = 0, 1, ...) of a
 * recurring schedule opens at A = S + n * R and closes at min(A + W, E) when an end time
 * is declared; only windows with A < E are redeemable. A non-recurring schedule opens
 * exactly one window [S, S + W).
 */
struct RedemptionSchedule {
    /** false = the first window starts when the token is issued. */
    bool hasStartTime {false};
    /** Start S of the first window, local wall-clock ms; valid only when hasStartTime and
     * must not be negative. */
    int64_t startTime {0};
    /** Duration W of each window, in [1, 600000] ms; must not exceed floor(15% of R)
     * when a recurrence is declared. */
    int64_t windowDuration {0};
    /** Nullopt = the window opens only once. */
    std::optional<RedemptionRecurrence> recurrence;
};

/**
 * @brief The auth scene.
 */
enum AuthScene : int32_t {
    /**< The auth scene is default. */
    AUTH_SCENE_DEFAULT = 0,
    /**< The auth scene is widget auth. */
    AUTH_SCENE_WIDGET_AUTH_NO_DISTURB = 1,
};

/**
 * @brief The Camera status.
 */
enum CameraStatus : uint32_t {
    /**< Camera is available. */
    CAMERA_AVAILABLE = 0,
    /**< Camera is not available. */
    CAMERA_NOT_AVAILABLE = 1,
};

constexpr uint64_t INVALID_EXECUTOR_INDEX = 0;
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
#endif // IAM_COMMON_DEFINES_H
