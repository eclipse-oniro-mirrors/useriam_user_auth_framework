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

#include "fake_thread_handler.h"

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

#include "iam_logger.h"
#include "iam_ptr.h"
#include "immortal_storage.h"
#include "thread_handler.h"
#include "thread_handler_manager.h"

#define LOG_TAG "USER_AUTH_SA"
#define LOG_FILE_ID LOG_FILE_THREAD_HANDLER_MANAGER

namespace OHOS {
namespace UserIam {
namespace UserAuth {
namespace {
// All mutable queue state in one place so the file needs a single immortal
// instance (see Immortal).
struct TaskQueueState {
    std::mutex mutex;
    std::deque<ThreadHandler::Task> queue;
    // Set while the queue is being drained, so a task that calls EnsureTask
    // runs its task inline instead of starting a nested drain loop.
    bool draining { false };
};

// One FIFO for all handlers: the fuzz runner is single-threaded, so tasks from
TaskQueueState &TaskQueueStateHolder()
{
    return Immortal<TaskQueueState>();
}

// Guard against a task that keeps re-posting itself: stop after this many
// executions, drop the rest and let the fuzz run continue.
constexpr uint32_t MAX_DRAINED_TASKS = 10000;

void EnqueueTask(const ThreadHandler::Task &task)
{
    auto &state = TaskQueueStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.queue.push_back(task);
}

// Marks the queue as draining unless a drain is already running; a false
// return means the caller runs its task inline instead.
bool TryBeginDrain()
{
    auto &state = TaskQueueStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    if (state.draining) {
        return false;
    }
    state.draining = true;
    return true;
}

// RAII reset of the draining flag, so an exception escaping a task cannot
// leave the queue wedged in "draining".
struct DrainingGuard {
    explicit DrainingGuard(TaskQueueState &state) : state(state)
    {
    }
    ~DrainingGuard()
    {
        std::lock_guard<std::mutex> lock(state.mutex);
        state.draining = false;
    }
    DrainingGuard(const DrainingGuard &) = delete;
    DrainingGuard &operator=(const DrainingGuard &) = delete;
    TaskQueueState &state;
};

// Pops the next task under the lock; false when the queue is empty.
bool PopNextTask(TaskQueueState &state, ThreadHandler::Task &task)
{
    std::lock_guard<std::mutex> lock(state.mutex);
    if (state.queue.empty()) {
        return false;
    }
    task = std::move(state.queue.front());
    state.queue.pop_front();
    return true;
}

void DrainTaskQueue()
{
    auto &state = TaskQueueStateHolder();
    DrainingGuard drainingGuard(state);
    uint32_t executed = 0;
    ThreadHandler::Task task;
    while (PopNextTask(state, task)) {
        if (task) {
            task();
        }
        ++executed;
        if (executed >= MAX_DRAINED_TASKS) {
            std::lock_guard<std::mutex> lock(state.mutex);
            if (!state.queue.empty()) {
                IAM_LOGW("drain reached cap, drop %{public}zu remaining tasks", state.queue.size());
                state.queue.clear();
            }
            break;
        }
    }
}

class FakeThreadHandler : public ThreadHandler {
public:
    FakeThreadHandler() = default;
    ~FakeThreadHandler() override = default;

    void PostTask(const Task &task, uint32_t timeoutSec) override
    {
        (void)timeoutSec;
        EnqueueTask(task);
    }

    void EnsureTask(const Task &task) override
    {
        if (!TryBeginDrain()) {
            // re-entrant call from inside a drain: run inline, the outer drain
            // keeps ownership of the queue
            if (task) {
                task();
            }
            return;
        }
        DrainTaskQueue();
        if (task) {
            task();
        }
    }

    void Suspend() override
    {
        IAM_LOGD("dummy thread handler: suspend is a no-op");
    }
};
} // namespace

void DrainPendingTasks()
{
    if (!TryBeginDrain()) {
        return;
    }
    DrainTaskQueue();
}

void ClearPendingTasks()
{
    auto &state = TaskQueueStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    state.queue.clear();
}

bool HasPendingTasks()
{
    auto &state = TaskQueueStateHolder();
    std::lock_guard<std::mutex> lock(state.mutex);
    return !state.queue.empty();
}

void ResetFakeThreadHandlers()
{
    // Stop() clears every named handler created during a case (the fake
    ThreadHandlerManager::GetInstance().Stop();
    ThreadHandlerManager::GetInstance().CreateThreadHandler(SINGLETON_THREAD_NAME);
}

std::shared_ptr<ThreadHandler> ThreadHandler::GetSingleThreadInstance()
{
    return ThreadHandlerManager::GetInstance().GetThreadHandler(SINGLETON_THREAD_NAME);
}

ThreadHandlerManager::ThreadHandlerManager()
{
    threadHandlerMap_.emplace(SINGLETON_THREAD_NAME, Common::MakeShared<FakeThreadHandler>());
}

ThreadHandlerManager::~ThreadHandlerManager()
{
    IAM_LOGD("start.");
    Stop();
}

bool ThreadHandlerManager::CreateThreadHandler(const std::string &name)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (threadHandlerMap_.find(name) != threadHandlerMap_.end()) {
        IAM_LOGE("thread handler %{public}s already exist", name.c_str());
        return false;
    }
    threadHandlerMap_.emplace(name, Common::MakeShared<FakeThreadHandler>());
    IAM_LOGI("dummy thread handler %{public}s create success", name.c_str());
    return true;
}

void ThreadHandlerManager::DestroyThreadHandler(const std::string &name)
{
    if (name == SINGLETON_THREAD_NAME) {
        IAM_LOGE("thread handler %{public}s cannot destroy", name.c_str());
        return;
    }
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (threadHandlerMap_.find(name) == threadHandlerMap_.end()) {
        IAM_LOGE("thread handler %{public}s not exist", name.c_str());
        return;
    }
    // queued tasks are unaffected: they live in the shared FIFO queue, not in
    // the handler, so deleting the handler cannot strand them
    threadHandlerMap_.erase(name);
    IAM_LOGI("dummy thread handler %{public}s destroyed", name.c_str());
}

void ThreadHandlerManager::DeleteThreadHandler(const std::string &name)
{
    if (name == SINGLETON_THREAD_NAME) {
        IAM_LOGE("thread handler %{public}s cannot delete", name.c_str());
        return;
    }
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (threadHandlerMap_.erase(name) == 0) {
        IAM_LOGE("thread handler %{public}s not exist", name.c_str());
        return;
    }
    IAM_LOGI("dummy thread handler %{public}s deleted", name.c_str());
}

std::shared_ptr<ThreadHandler> ThreadHandlerManager::GetThreadHandler(const std::string &name)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    auto it = threadHandlerMap_.find(name);
    if (it == threadHandlerMap_.end()) {
        IAM_LOGE("thread handler %{public}s not exist", name.c_str());
        return nullptr;
    }
    return it->second;
}

void ThreadHandlerManager::PostTask(const std::string &name, const std::function<void()> &task)
{
    (void)name;
    EnqueueTask(task);
}

void ThreadHandlerManager::PostTaskOnTemporaryThread(const std::string &name,
    const std::function<void()> &task)
{
    (void)name;
    EnqueueTask(task);
}

void ThreadHandlerManager::Stop()
{
    IAM_LOGI("start");
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    threadHandlerMap_.clear();
}
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS
