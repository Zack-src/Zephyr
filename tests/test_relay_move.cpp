// A relayed session follows a node that changed network (roadmap F10): the relay tells the new address that it is not
// registered, and the node registers again at once instead of at its next refresh.

#include <array>
#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "platform/net.hpp"
#include "relay_client.hpp"
#include "test.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/relay.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace std::chrono_literals;

namespace {

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

NodeConfig local_config() {
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    return config;
}

net::Socket bound_socket() {
    auto opened = net::open_udp();
    if (!opened) throw ztest::Failure{"open_udp failed"};
    net::Socket socket = std::move(opened.value());
    if (!net::bind(socket, loopback(0)) || !net::set_nonblocking(socket)) throw ztest::Failure{"bind failed"};
    return socket;
}

// The network between a node and the relay. The node talks to `address()`; the relay sees the datagrams come from the
// current outside socket. move() gives the node a new outside socket: from then on the relay sees another source
// address, and what it sends to the old one goes nowhere, as after a move from Wi-Fi to 4G.
class MovingLink {
public:
    explicit MovingLink(const Endpoint& relay) : relay_(relay), inside_(bound_socket()) {
        outside_.push_back(std::make_unique<net::Socket>(bound_socket()));
        port_ = net::local_port(inside_).value();
        thread_ = std::thread([this] { run(); });
    }
    ~MovingLink() {
        running_ = false;
        thread_.join();
    }
    Endpoint address() const { return loopback(port_); }
    void move() {
        std::lock_guard lock(mutex_);
        outside_.push_back(std::make_unique<net::Socket>(bound_socket()));
    }

private:
    void run() {
        std::vector<Byte> buffer(4096);
        while (running_) {
            bool idle = true;
            Endpoint from;
            auto got = net::recv_from(inside_, buffer.data(), buffer.size(), from);
            std::lock_guard lock(mutex_);
            if (got.status == net::IoStatus::Ok && got.bytes > 0) {
                idle = false;
                node_ = from;
                has_node_ = true;
                (void)net::send_to(*outside_.back(), buffer.data(), got.bytes, relay_);
            }
            // Only the newest outside socket is alive: the old address no longer receives.
            got = net::recv_from(*outside_.back(), buffer.data(), buffer.size(), from);
            if (got.status == net::IoStatus::Ok && got.bytes > 0 && has_node_) {
                idle = false;
                (void)net::send_to(inside_, buffer.data(), got.bytes, node_);
            }
            if (idle) std::this_thread::sleep_for(200us);
        }
    }

    Endpoint relay_;
    net::Socket inside_;
    std::uint16_t port_ = 0;
    std::vector<std::unique_ptr<net::Socket>> outside_;
    Endpoint node_;
    bool has_node_ = false;
    std::mutex mutex_;
    std::atomic<bool> running_{true};
    std::thread thread_;
};

bool send_number(Node& from, PeerHandle peer, std::uint32_t n) {
    std::vector<Byte> data(8);
    store_le32(data.data(), n);
    return from.send_to(peer, data, SendFlags::Reliable).has_value();
}

}  // namespace

ZTEST(relayed_session_follows_a_node_that_changed_network_within_a_round_trip) {
    RelayService relay;
    ZCHECK(relay.start(0, "127.0.0.1"));
    MovingLink link_a(loopback(relay.port()));  // the first node reaches the relay through a link that can move

    Node a(local_config());
    Node b(local_config());
    ZCHECK(a.start());
    ZCHECK(b.start());
    std::mutex mutex;
    std::vector<std::uint32_t> at_a;
    std::vector<std::uint32_t> at_b;
    a.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        std::lock_guard lock(mutex);
        at_a.push_back(load_le32(data.data()));
    });
    b.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        std::lock_guard lock(mutex);
        at_b.push_back(load_le32(data.data()));
    });

    // B listens through the relay directly; A connects through its link.
    ZCHECK(b.relay_listen(loopback(relay.port())));
    const auto to_b = a.connect_via_relay(link_a.address(), b.public_key());
    ZCHECK(to_b);
    ZCHECK(ztest::wait_until([&] { return a.peers().size() == 1 && b.peers().size() == 1; }));
    const PeerHandle peer_b = a.peers().front();
    const PeerHandle peer_a = b.peers().front();
    ZCHECK(a.is_relayed(peer_b));
    ZCHECK(send_number(a, peer_b, 1));
    ZCHECK(send_number(b, peer_a, 2));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return at_a.size() == 1 && at_b.size() == 1;
    }));
    const auto registered_before = relay.stats().registered;

    // A changes network. Its next datagram reaches the relay from an address nobody registered.
    link_a.move();
    const auto moved_at = std::chrono::steady_clock::now();
    ZCHECK(send_number(a, peer_b, 3));
    ZCHECK(send_number(b, peer_a, 4));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return at_a.size() == 2 && at_b.size() == 2;
    }, std::chrono::seconds(6)));
    const auto took = std::chrono::steady_clock::now() - moved_at;
    // The relay refreshes registrations every 10 s: being back in a few seconds is the notice at work.
    ZCHECK(took < std::chrono::seconds(5));
    ZCHECK(relay.stats().unregistered_source >= 1u);
    ZCHECK(relay.stats().registered > registered_before);  // the new address registered for the same key
    ZCHECK(send_number(a, peer_b, 5));
    ZCHECK(send_number(b, peer_a, 6));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return at_a.size() == 3 && at_b.size() == 3;
    }));
}

// Any key registered at the relay can make a listening node open a route to it. A burst of strangers must not take all
// the routes for ever: silent ones make room for the next peer.
ZTEST(silent_relay_routes_make_room_for_new_peers) {
    RelayService relay;
    ZCHECK(relay.start(0, "127.0.0.1"));
    net::Socket node = bound_socket();  // stands for the listening node's UDP socket
    const Identity listener_key;
    RelayClient listener(listener_key, loopback(relay.port()), net::local_port(node).value(), true);
    listener.limit_routes(2, 300ms);
    ZCHECK(listener.start(3000ms));

    const auto reaches_node = [&](const Identity& key) {
        net::Socket own = bound_socket();
        RelayClient client(key, loopback(relay.port()), net::local_port(own).value(), false);
        if (!client.start(3000ms)) return false;
        const auto route = client.route(listener_key.public_key());
        if (!route) return false;
        const std::array<Byte, 4> hello{1, 2, 3, 4};
        const auto until = std::chrono::steady_clock::now() + 150ms;
        while (std::chrono::steady_clock::now() < until) {
            (void)net::send_to(own, hello.data(), hello.size(), route.value());
            std::this_thread::sleep_for(10ms);
            std::array<Byte, 64> buffer{};
            Endpoint from;
            const auto got = net::recv_from(node, buffer.data(), buffer.size(), from);
            if (got.status == net::IoStatus::Ok && got.bytes == hello.size()) {
                while (net::recv_from(node, buffer.data(), buffer.size(), from).status == net::IoStatus::Ok) {}
                return true;
            }
        }
        return false;
    };
    const std::array<Identity, 4> keys;
    ZCHECK(reaches_node(keys[0]));
    ZCHECK(reaches_node(keys[1]));
    ZCHECK(!reaches_node(keys[2]));  // both taken, and in use a moment ago
    std::this_thread::sleep_for(400ms);
    ZCHECK(reaches_node(keys[3]));
}
