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

#ifndef IAM_SINGLETON_H
#define IAM_SINGLETON_H

#include <memory>
#include <mutex>
#include <utility>

namespace OHOS {
namespace UserIam {
namespace UserAuth {

template <typename Impl, typename Interface = Impl>
class IamSingleton {
#ifndef ENABLE_TEST
public:
    static Interface &GetInstance();
#else
public:
    static Interface &GetInstance()
    {
        auto &state = GetState();
        std::lock_guard<std::mutex> lock(state.mutex);
        if (state.overridePtr != nullptr) {
            return *state.overridePtr;
        }
        if (state.instance == nullptr) {
            state.instance.reset(new Impl());
        }
        return *state.instance;
    }

    static void ResetInstance()
    {
        std::unique_ptr<Impl, Deleter> old;
        auto &state = GetState();
        {
            std::lock_guard<std::mutex> lock(state.mutex);
            state.overridePtr = nullptr;
            old = std::move(state.instance);
        }
    }

    static void SetInstanceForTesting(Interface *instance)
    {
        auto &state = GetState();
        std::lock_guard<std::mutex> lock(state.mutex);
        state.overridePtr = instance;
    }

private:
    struct Deleter {
        void operator()(Impl *instance) const
        {
            delete instance;
        }
    };

    struct State {
        std::mutex mutex;
        std::unique_ptr<Impl, Deleter> instance;
        Interface *overridePtr = nullptr;
    };

    static State &GetState()
    {
        // Leaked on purpose: the state must outlive exit-time static destructors.
        static State &state = *new State();
        return state;
    }
#endif
};

#define DECLARE_IAM_SINGLETON(MyClass, ...)                                            \
private:                                                                               \
    friend class ::OHOS::UserIam::UserAuth::IamSingleton<MyClass, ##__VA_ARGS__>;      \
    MyClass();                                                                         \
    ~MyClass();                                                                        \
    MyClass(const MyClass &) = delete;                                                 \
    MyClass &operator=(const MyClass &) = delete

#ifndef ENABLE_TEST
#define IMPLEMENT_IAM_SINGLETON(MyClass, ...)                                          \
    template <>                                                                        \
    decltype(::OHOS::UserIam::UserAuth::IamSingleton<MyClass, ##__VA_ARGS__>::GetInstance()) \
    OHOS::UserIam::UserAuth::IamSingleton<MyClass, ##__VA_ARGS__>::GetInstance()       \
    {                                                                                  \
        static MyClass instance;                                                       \
        return instance;                                                               \
    }
#else
#define IMPLEMENT_IAM_SINGLETON(MyClass, ...)
#endif

// Packs a template id that contains commas into one macro argument: IAM_SINGLETON_TYPE(Foo<A, B>).
#define IAM_SINGLETON_TYPE(...) __VA_ARGS__
} // namespace UserAuth
} // namespace UserIam
} // namespace OHOS

#endif // IAM_SINGLETON_H
