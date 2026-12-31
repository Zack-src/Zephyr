#pragma once

// Light request/response on top of a Node (header only).
//
// An Rpc object does not take over Node::on_message (a node has one callback, which belongs to the application).
// Instead the application forwards each message to Rpc::handle(), which returns true when the message was an RPC
// message (request or response) and consumed it:
//
//     Rpc rpc(node);
//     rpc.add_method(1, [](PeerHandle, BufferView in) -> Result<std::vector<Byte>> { return echo(in); });
//     node.on_message([&](PeerHandle p, BufferView data, MessageInfo info) {
//         if (!rpc.handle(p, data, info)) application_message(p, data, info);
//     });
//     rpc.call(peer, 1, payload, 2s, [](Result<std::vector<Byte>> r) { ... });
//
// Calls carry an identifier and a deadline. Responses and errors arrive on the thread that delivers messages; a call
// whose deadline passed completes with Error::Timeout the next time expire() runs (every handle() and call() runs it,
// call this too from a timer for an otherwise idle node) or when call_blocking() gives up. A response for a call that
// already timed out is ignored. Messages go out reliable, on `channel`.
//
// Wire format: u8 0xD7, u8 kind (0 request, 1 response, 2 error), u32 call id, then
//   request: u16 method, payload;  response: payload;  error: u8 zephyr::Error value.

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

#include "zephyr/core/endian.hpp"
#include "zephyr/node.hpp"

namespace zephyr::extras {

class Rpc {
public:
    using Clock = std::chrono::steady_clock;
    using Response = Result<std::vector<Byte>>;
    using Completion = std::function<void(Response)>;
    using Method = std::function<Response(PeerHandle, BufferView)>;

    explicit Rpc(Node& node, std::uint8_t channel = 0) : node_(node), channel_(channel) {}
    Rpc(const Rpc&) = delete;
    Rpc& operator=(const Rpc&) = delete;
    ~Rpc() { fail_all(Error::Closed); }

    // Replaces the method registered under this number. A handler that returns an error sends that error back.
    void add_method(std::uint16_t method, Method handler) {
        std::lock_guard lock(mutex_);
        methods_[method] = std::make_shared<Method>(std::move(handler));
    }

    // Starts a call. `done` runs exactly once: with the response, with the remote error, with Error::Timeout, or with
    // the local error if the request could not be sent (then before call() returns).
    void call(PeerHandle peer, std::uint16_t method, BufferView payload, std::chrono::milliseconds timeout,
              Completion done) {
        expire();
        std::vector<Byte> message(8 + payload.size());
        message[0] = kMagic;
        message[1] = kRequest;
        store_le16(message.data() + 6, method);
        if (!payload.empty()) std::memcpy(message.data() + 8, payload.data(), payload.size());
        std::uint32_t id = 0;
        {
            std::lock_guard lock(mutex_);
            id = ++next_id_;
            pending_[id] = Pending{peer, Clock::now() + timeout, std::move(done)};
        }
        store_le32(message.data() + 2, id);
        if (auto sent = node_.send_to(peer, message, SendFlags::Reliable, channel_); !sent) complete(id, sent.error());
    }

    // Waits for the answer on the calling thread. Needs messages to be delivered by another thread (the default
    // DispatchMode::NetworkThread); with Manual dispatch, call() and poll() yourself.
    Response call_blocking(PeerHandle peer, std::uint16_t method, BufferView payload, std::chrono::milliseconds timeout) {
        struct State {
            std::mutex mutex;
            std::condition_variable ready;
            std::optional<Response> result;
        };
        auto state = std::make_shared<State>();
        call(peer, method, payload, timeout, [state](Response r) {
            std::lock_guard lock(state->mutex);
            state->result.emplace(std::move(r));
            state->ready.notify_all();
        });
        std::unique_lock lock(state->mutex);
        // The call's own deadline completes it from expire(); wait a little longer, then expire it ourselves.
        if (!state->ready.wait_for(lock, timeout + std::chrono::milliseconds(50), [&] { return state->result.has_value(); })) {
            lock.unlock();
            expire();
            lock.lock();
            if (!state->result) return Error::Timeout;
        }
        return std::move(*state->result);
    }

    // Returns true when the message is an RPC message, handled here.
    bool handle(PeerHandle peer, BufferView data, const MessageInfo& = {}) {
        if (data.size() < 6 || data[0] != kMagic) return false;
        const std::uint8_t kind = data[1];
        const std::uint32_t id = load_le32(data.data() + 2);
        if (kind == kRequest) {
            if (data.size() < 8) return true;
            serve(peer, id, load_le16(data.data() + 6), data.subspan(8));
        } else if (kind == kResponse) {
            complete(id, std::vector<Byte>(data.begin() + 6, data.end()), peer);
        } else if (kind == kError && data.size() >= 7) {
            // The byte is the peer's: a code that is not an error (0) or not one of ours must not pass for success.
            const bool known = data[6] != 0 && data[6] <= static_cast<Byte>(Error::PeerNotAllowed);
            complete(id, known ? static_cast<Error>(data[6]) : Error::ProtocolViolation, peer);
        }
        expire();
        return true;
    }

    // Completes calls whose deadline has passed.
    void expire() {
        std::vector<std::uint32_t> late;
        {
            std::lock_guard lock(mutex_);
            const auto now = Clock::now();
            for (const auto& [id, call] : pending_) {
                if (call.deadline <= now) late.push_back(id);
            }
        }
        for (const std::uint32_t id : late) complete(id, Error::Timeout);
    }

    std::size_t pending() const {
        std::lock_guard lock(mutex_);
        return pending_.size();
    }

    // Completes every call of one peer, for use when it disconnects.
    void peer_gone(PeerHandle peer, Error reason = Error::Closed) {
        std::vector<std::uint32_t> ids;
        {
            std::lock_guard lock(mutex_);
            for (const auto& [id, call] : pending_) {
                if (call.peer == peer) ids.push_back(id);
            }
        }
        for (const std::uint32_t id : ids) complete(id, reason);
    }

private:
    static constexpr Byte kMagic = 0xD7;
    static constexpr Byte kRequest = 0;
    static constexpr Byte kResponse = 1;
    static constexpr Byte kError = 2;

    struct Pending {
        PeerHandle peer;
        Clock::time_point deadline;
        Completion done;
    };

    void serve(PeerHandle peer, std::uint32_t id, std::uint16_t method, BufferView payload) {
        std::shared_ptr<Method> handler;
        {
            std::lock_guard lock(mutex_);
            const auto it = methods_.find(method);
            if (it != methods_.end()) handler = it->second;
        }
        Response result = handler ? (*handler)(peer, payload) : Response(Error::InvalidArgument);
        std::vector<Byte> reply(6);
        reply[0] = kMagic;
        store_le32(reply.data() + 2, id);
        if (result) {
            reply[1] = kResponse;
            reply.insert(reply.end(), result.value().begin(), result.value().end());
        } else {
            reply[1] = kError;
            reply.push_back(static_cast<Byte>(result.error()));
        }
        (void)node_.send_to(peer, reply, SendFlags::Reliable, channel_);
    }

    // A response only completes a call made to the same peer, so one peer cannot answer for another.
    void complete(std::uint32_t id, Response result, std::optional<PeerHandle> from = std::nullopt) {
        Completion done;
        {
            std::lock_guard lock(mutex_);
            const auto it = pending_.find(id);
            if (it == pending_.end() || (from && it->second.peer != *from)) return;
            done = std::move(it->second.done);
            pending_.erase(it);
        }
        if (done) done(std::move(result));
    }

    void fail_all(Error reason) {
        std::vector<std::uint32_t> ids;
        {
            std::lock_guard lock(mutex_);
            for (const auto& [id, call] : pending_) ids.push_back(id);
        }
        for (const std::uint32_t id : ids) complete(id, reason);
    }

    Node& node_;
    std::uint8_t channel_;
    mutable std::mutex mutex_;
    std::uint32_t next_id_ = 0;
    std::unordered_map<std::uint32_t, Pending> pending_;
    std::map<std::uint16_t, std::shared_ptr<Method>> methods_;
};

}  // namespace zephyr::extras
