#pragma once

// The node's side of the relay (roadmap F2). It registers the node's key on a relay server from its own UDP socket and
// presents each remote peer to the node as a local loopback endpoint: the node talks to 127.0.0.1:P like to any UDP peer,
// this class wraps what the node sends to P into a relay Data message for that peer's key, and unwraps what the relay
// delivers from that key and sends it to the node from P. The Zephyr handshake and all traffic therefore run end to end
// through the relay, which sees only ciphertext, and the node needs no special case for relayed peers.

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "platform/net.hpp"
#include "relay_wire.hpp"
#include "zephyr/crypto/identity.hpp"

namespace zephyr {

class RelayClient {
public:
    // `node_port`: the port of the node's UDP socket, on loopback.
    // `node_v6`: the node listens on ::1 (and not on 127.0.0.1).
    RelayClient(const Identity& identity, const Endpoint& relay, std::uint16_t node_port, bool accept_incoming,
                bool node_v6 = false);
    ~RelayClient();
    RelayClient(const RelayClient&) = delete;
    RelayClient& operator=(const RelayClient&) = delete;

    // Opens the socket, starts the thread and waits until the relay has accepted the registration.
    Result<void> start(std::chrono::milliseconds timeout);
    void stop();

    const Endpoint& relay() const noexcept { return relay_; }
    // The loopback endpoint that stands for `peer` (created on first use).
    Result<Endpoint> route(const PublicKey& peer);
    // Is `endpoint` one of the loopback endpoints made by route()?
    bool is_route(const Endpoint& endpoint) const;
    // Allow routes to be created for peers that write to us first (a node that listens through the relay).
    void accept_incoming(bool value) noexcept { accept_incoming_ = value; }

    // Routes kept at most, and how long one must have been silent to make room when they are all taken.
    void limit_routes(std::size_t most, std::chrono::milliseconds silence) {
        std::lock_guard lock(mutex_);
        max_routes_ = most;
        route_silence_ = silence;
    }

    std::uint64_t datagrams_out() const noexcept { return out_.load(); }  // node -> relay
    std::uint64_t datagrams_in() const noexcept { return in_.load(); }    // relay -> node

private:
    struct Route {
        PublicKey peer{};
        net::Socket socket;
        Endpoint local;
        std::chrono::steady_clock::time_point used = std::chrono::steady_clock::now();  // last datagram, either way
    };

    void run();
    void wake();
    void send_register();
    Route* find_route(const PublicKey& peer);
    Result<Route*> make_route(const PublicKey& peer);  // mutex_ held
    void drop_silent_routes();  // loop thread, mutex_ held
    void handle_relay(const Byte* data, std::size_t size);

    const Identity& identity_;
    Endpoint relay_;
    Endpoint node_;
    std::atomic<bool> accept_incoming_;
    net::Socket socket_;
    Endpoint wake_target_;
    std::thread thread_;
    std::atomic<bool> running_{false};
    std::atomic<std::uint64_t> out_{0};
    std::atomic<std::uint64_t> in_{0};

    mutable std::mutex mutex_;  // guards routes_
    std::condition_variable registered_cv_;
    std::vector<std::unique_ptr<Route>> routes_;
    std::size_t max_routes_ = 256;
    std::chrono::milliseconds route_silence_{60'000};  // twice the default idle timeout of a session
    bool registered_ = false;
    relay_wire::Cookie cookie_{};
    std::chrono::steady_clock::time_point next_register_{};
    std::chrono::steady_clock::time_point last_register_{};  // when a Register was last sent
};

}  // namespace zephyr
