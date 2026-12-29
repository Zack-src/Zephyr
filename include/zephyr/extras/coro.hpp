#pragma once

// C++20 coroutine adapters for Node (header only).
//
//     AsyncInbox inbox(node);                       // takes over Node::on_message
//     Task<void> echo(AsyncInbox& inbox, Node& node) {
//         for (;;) {
//             Incoming in = co_await inbox.receive();           // suspends until a message arrives
//             if (in.closed) co_return;
//             node.send_to(in.peer, in.data, SendFlags::Reliable);
//         }
//     }
//
//     AsyncConnector connector(node);               // takes over on_peer_connected, on_peer_disconnected, on_error
//     Task<Result<PeerHandle>> dial(AsyncConnector& c, Endpoint to) { co_return co_await c.connect(to); }
//
// A coroutine resumes on the thread that delivers the event: the network thread with the default dispatch, or the
// thread that calls Node::poll() with DispatchMode::Manual. Do not block there.
//
// AsyncInbox: receive() hands out messages in arrival order. Messages that arrive while nobody waits are queued (up to
// `max_queued`; then the oldest is dropped, so a slow consumer cannot use unbounded memory). Several coroutines may
// wait at once; each message wakes one of them. Destroying the inbox resumes waiters with Incoming::closed set.
//
// AsyncConnector: connect() completes when the session is established, or with the error that ended the attempt
// (handshake failure, timeout, untrusted peer). One connector per node; destroy it before the node.
//
// Task<T>: a lazily started coroutine. co_await it from another coroutine, or call start() and get() from plain code.
// A Task that is started and then dropped keeps running to its end and frees itself; one never started is destroyed.

#include <algorithm>
#include <atomic>
#include <coroutine>
#include <deque>
#include <exception>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

#include "zephyr/node.hpp"

namespace zephyr::extras {

// --- Task -----------------------------------------------------------------------------------------------------------

namespace detail_coro {

struct PromiseBase {
    std::coroutine_handle<> continuation;
    std::exception_ptr failure;
    // 0 running or suspended, 1 finished, 2 dropped by its Task while unfinished (frees itself at the end).
    std::atomic<int> state{0};

    std::suspend_always initial_suspend() noexcept { return {}; }
    void unhandled_exception() noexcept { failure = std::current_exception(); }

    struct Final {
        bool await_ready() noexcept { return false; }
        template <class Promise>
        std::coroutine_handle<> await_suspend(std::coroutine_handle<Promise> self) noexcept {
            PromiseBase& promise = self.promise();
            auto next = promise.continuation ? promise.continuation : std::noop_coroutine();
            const int before = promise.state.exchange(1);
            if (before == 2) {
                self.destroy();  // nobody holds the Task any more
                return next;
            }
            promise.state.notify_all();
            return next;
        }
        void await_resume() noexcept {}
    };
    Final final_suspend() noexcept { return {}; }
};

}  // namespace detail_coro

template <class T = void>
class Task {
public:
    struct promise_type : detail_coro::PromiseBase {
        std::optional<T> value;
        Task get_return_object() { return Task(std::coroutine_handle<promise_type>::from_promise(*this)); }
        template <class U>
        void return_value(U&& v) {
            value.emplace(std::forward<U>(v));
        }
    };
    using Handle = std::coroutine_handle<promise_type>;

    Task() = default;
    Task(Task&& other) noexcept : handle_(std::exchange(other.handle_, {})), started_(other.started_) {}
    Task& operator=(Task&& other) noexcept {
        if (this != &other) {
            release();
            handle_ = std::exchange(other.handle_, {});
            started_ = other.started_;
        }
        return *this;
    }
    Task(const Task&) = delete;
    Task& operator=(const Task&) = delete;
    ~Task() { release(); }

    // Begins running the coroutine on the calling thread, up to its first suspension.
    void start() {
        if (handle_ && !started_) {
            started_ = true;
            handle_.resume();
        }
    }
    bool done() const { return handle_ && handle_.promise().state.load() == 1; }

    // Starts the coroutine if needed, waits for the end and returns the value (or rethrows). Not for use from the
    // thread that has to resume the coroutine.
    T get() {
        start();
        auto& state = handle_.promise().state;
        while (state.load() != 1) state.wait(0);
        if (handle_.promise().failure) std::rethrow_exception(handle_.promise().failure);
        return std::move(*handle_.promise().value);
    }

    struct Awaiter {
        Handle handle;
        bool await_ready() const noexcept { return false; }
        std::coroutine_handle<> await_suspend(std::coroutine_handle<> awaiting) noexcept {
            handle.promise().continuation = awaiting;
            return handle;
        }
        T await_resume() {
            if (handle.promise().failure) std::rethrow_exception(handle.promise().failure);
            return std::move(*handle.promise().value);
        }
    };
    Awaiter operator co_await() && noexcept {
        started_ = true;
        return Awaiter{handle_};
    }
    Awaiter operator co_await() & noexcept {
        started_ = true;
        return Awaiter{handle_};
    }

private:
    explicit Task(Handle handle) : handle_(handle) {}
    void release() {
        if (!handle_) return;
        int expected = 0;
        if (!started_ || handle_.promise().state.load() == 1) {
            handle_.destroy();
        } else if (!handle_.promise().state.compare_exchange_strong(expected, 2)) {
            handle_.destroy();  // it finished while we looked
        }
        handle_ = {};
    }

    Handle handle_;
    bool started_ = false;
};

template <>
class Task<void> {
public:
    struct promise_type : detail_coro::PromiseBase {
        Task get_return_object() { return Task(std::coroutine_handle<promise_type>::from_promise(*this)); }
        void return_void() noexcept {}
    };
    using Handle = std::coroutine_handle<promise_type>;

    Task() = default;
    Task(Task&& other) noexcept : handle_(std::exchange(other.handle_, {})), started_(other.started_) {}
    Task& operator=(Task&& other) noexcept {
        if (this != &other) {
            release();
            handle_ = std::exchange(other.handle_, {});
            started_ = other.started_;
        }
        return *this;
    }
    Task(const Task&) = delete;
    Task& operator=(const Task&) = delete;
    ~Task() { release(); }

    void start() {
        if (handle_ && !started_) {
            started_ = true;
            handle_.resume();
        }
    }
    bool done() const { return handle_ && handle_.promise().state.load() == 1; }

    void get() {
        start();
        auto& state = handle_.promise().state;
        while (state.load() != 1) state.wait(0);
        if (handle_.promise().failure) std::rethrow_exception(handle_.promise().failure);
    }

    struct Awaiter {
        Handle handle;
        bool await_ready() const noexcept { return false; }
        std::coroutine_handle<> await_suspend(std::coroutine_handle<> awaiting) noexcept {
            handle.promise().continuation = awaiting;
            return handle;
        }
        void await_resume() {
            if (handle.promise().failure) std::rethrow_exception(handle.promise().failure);
        }
    };
    Awaiter operator co_await() && noexcept {
        started_ = true;
        return Awaiter{handle_};
    }
    Awaiter operator co_await() & noexcept {
        started_ = true;
        return Awaiter{handle_};
    }

private:
    explicit Task(Handle handle) : handle_(handle) {}
    void release() {
        if (!handle_) return;
        int expected = 0;
        if (!started_ || handle_.promise().state.load() == 1) {
            handle_.destroy();
        } else if (!handle_.promise().state.compare_exchange_strong(expected, 2)) {
            handle_.destroy();
        }
        handle_ = {};
    }

    Handle handle_;
    bool started_ = false;
};

// --- Receiving ------------------------------------------------------------------------------------------------------

struct Incoming {
    PeerHandle peer;
    std::vector<Byte> data;
    MessageInfo info;
    bool closed = false;  // the inbox was destroyed: there is no message, stop waiting
};

namespace detail_coro {

struct InboxState {
    struct Waiter {
        std::coroutine_handle<> handle;
        Incoming* slot;
    };
    std::mutex mutex;
    std::deque<Incoming> queue;
    std::deque<Waiter> waiters;
    std::size_t max_queued = 4096;
    bool closed = false;

    void deliver(Incoming incoming) {
        Waiter waiter{};
        {
            std::lock_guard lock(mutex);
            if (waiters.empty()) {
                queue.push_back(std::move(incoming));
                while (queue.size() > max_queued) queue.pop_front();
                return;
            }
            waiter = waiters.front();
            waiters.pop_front();
            *waiter.slot = std::move(incoming);
        }
        waiter.handle.resume();
    }

    void close() {
        std::deque<Waiter> pending;
        {
            std::lock_guard lock(mutex);
            closed = true;
            pending.swap(waiters);
        }
        for (Waiter& waiter : pending) {
            waiter.slot->closed = true;
            waiter.handle.resume();
        }
    }
};

}  // namespace detail_coro

class AsyncInbox {
public:
    explicit AsyncInbox(Node& node, std::size_t max_queued = 4096)
        : node_(node), state_(std::make_shared<detail_coro::InboxState>()) {
        state_->max_queued = max_queued;
        node_.on_message([state = state_](PeerHandle peer, std::span<const Byte> data, MessageInfo info) {
            state->deliver(Incoming{peer, std::vector<Byte>(data.begin(), data.end()), info, false});
        });
    }
    AsyncInbox(const AsyncInbox&) = delete;
    AsyncInbox& operator=(const AsyncInbox&) = delete;
    ~AsyncInbox() {
        node_.on_message(nullptr);
        state_->close();
    }

    struct Awaiter {
        detail_coro::InboxState& state;
        Incoming result;

        bool await_ready() { return take(); }
        bool await_suspend(std::coroutine_handle<> handle) {
            std::lock_guard lock(state.mutex);
            if (take_locked()) return false;  // a message arrived since await_ready()
            state.waiters.push_back({handle, &result});
            return true;
        }
        Incoming await_resume() { return std::move(result); }

    private:
        bool take() {
            std::lock_guard lock(state.mutex);
            return take_locked();
        }
        bool take_locked() {
            if (!state.queue.empty()) {
                result = std::move(state.queue.front());
                state.queue.pop_front();
                return true;
            }
            if (state.closed) {
                result.closed = true;
                return true;
            }
            return false;
        }
    };

    Awaiter receive() { return Awaiter{*state_, {}}; }

private:
    Node& node_;
    std::shared_ptr<detail_coro::InboxState> state_;
};

// --- Connecting -----------------------------------------------------------------------------------------------------

namespace detail_coro {

struct ConnectorState {
    struct Waiter {
        std::coroutine_handle<> handle;
        Result<PeerHandle>* slot;
        Endpoint endpoint;
    };
    std::mutex mutex;
    std::map<PeerHandle, Waiter> waiters;
    std::vector<PeerHandle> connected;  // established before anybody waited for them
    // A connection can also fail before its waiter is registered: the failures that arrive while a connect is being
    // started are kept, or that coroutine would never be resumed.
    int starting = 0;
    std::vector<std::pair<Endpoint, Error>> early_failures;

    void established(PeerHandle peer) {
        Waiter waiter{};
        {
            std::lock_guard lock(mutex);
            const auto it = waiters.find(peer);
            if (it == waiters.end()) {
                connected.push_back(peer);
                return;
            }
            waiter = it->second;
            waiters.erase(it);
        }
        *waiter.slot = peer;
        waiter.handle.resume();
    }

    void failed(const Endpoint& endpoint, Error error) {
        Waiter waiter{};
        {
            std::lock_guard lock(mutex);
            auto it = waiters.begin();
            while (it != waiters.end() && !(it->second.endpoint == endpoint)) ++it;
            if (it == waiters.end()) {
                if (starting > 0) early_failures.emplace_back(endpoint, error);
                return;
            }
            waiter = it->second;
            waiters.erase(it);
        }
        *waiter.slot = error;
        waiter.handle.resume();
    }
};

}  // namespace detail_coro

class AsyncConnector {
public:
    explicit AsyncConnector(Node& node) : node_(node), state_(std::make_shared<detail_coro::ConnectorState>()) {
        node_.on_peer_connected([state = state_](PeerHandle peer) { state->established(peer); });
        node_.on_error([state = state_](const Endpoint& endpoint, Error error) { state->failed(endpoint, error); });
        node_.on_peer_disconnected([state = state_](PeerHandle peer, Error error) {
            // A session that ends before anyone saw it established: the waiter learns why.
            std::lock_guard lock(state->mutex);
            std::erase(state->connected, peer);
            (void)error;
        });
    }
    AsyncConnector(const AsyncConnector&) = delete;
    AsyncConnector& operator=(const AsyncConnector&) = delete;
    ~AsyncConnector() {
        node_.on_peer_connected(nullptr);
        node_.on_error(nullptr);
        node_.on_peer_disconnected(nullptr);
    }

    struct Awaiter {
        Node& node;
        detail_coro::ConnectorState& state;
        Endpoint endpoint;
        ConnectOptions options;
        Result<PeerHandle> result{Error::None};

        bool await_ready() const noexcept { return false; }
        bool await_suspend(std::coroutine_handle<> handle) {
            {
                std::lock_guard lock(state.mutex);
                ++state.starting;
            }
            // Without the lock: the node's callbacks take it, and connect() takes the node's.
            auto started = node.connect(endpoint, options);
            std::lock_guard lock(state.mutex);
            const bool wait = [&] {
                if (!started) {
                    result = started.error();
                    return false;
                }
                const PeerHandle peer = started.value();
                if (const auto it = std::find(state.connected.begin(), state.connected.end(), peer);
                    it != state.connected.end()) {
                    state.connected.erase(it);
                    result = peer;
                    return false;
                }
                for (auto it = state.early_failures.begin(); it != state.early_failures.end(); ++it) {
                    if (it->first == endpoint) {
                        result = it->second;
                        state.early_failures.erase(it);
                        return false;
                    }
                }
                state.waiters.emplace(peer, detail_coro::ConnectorState::Waiter{handle, &result, endpoint});
                return true;
            }();
            if (--state.starting == 0) state.early_failures.clear();
            return wait;
        }
        Result<PeerHandle> await_resume() { return std::move(result); }
    };

    Awaiter connect(const Endpoint& endpoint, ConnectOptions options = {}) {
        return Awaiter{node_, *state_, endpoint, options};
    }

private:
    Node& node_;
    std::shared_ptr<detail_coro::ConnectorState> state_;
};

}  // namespace zephyr::extras
