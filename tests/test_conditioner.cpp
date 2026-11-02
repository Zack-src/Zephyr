// The built-in network conditioner (src/conditioner.hpp), the runtime loss switch, the NAT keep-alive and the hairpin
// test.

#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#include "conditioner.hpp"
#include "platform/net.hpp"
#include "test.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

Endpoint loopback_at(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

// A bound UDP socket on loopback.
struct Receiver {
    Receiver() {
        auto socket = net::open_udp();
        if (!socket) throw ztest::Failure{"open_udp failed"};
        udp = std::move(socket.value());
        if (!net::bind(udp, loopback_at(0)) || !net::set_nonblocking(udp)) throw ztest::Failure{"bind failed"};
        port = net::local_port(udp).value();
    }
    // Datagrams (first byte = tag) received within `window`, with the time each one took to arrive from `start`.
    struct Arrival {
        Byte tag;
        std::chrono::milliseconds after;
    };
    std::vector<Arrival> collect(Clock::time_point start, std::chrono::milliseconds window) {
        std::vector<Arrival> out;
        std::array<Byte, 2048> buffer{};
        while (Clock::now() < start + window) {
            Endpoint from;
            const auto r = net::recv_from(udp, buffer.data(), buffer.size(), from);
            if (r.status == net::IoStatus::Ok && r.bytes > 0) {
                out.push_back({buffer[0], std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start)});
            } else {
                std::this_thread::sleep_for(1ms);
            }
        }
        return out;
    }
    net::Socket udp;
    std::uint16_t port = 0;
};

struct Sender {
    Sender() {
        auto socket = net::open_udp();
        if (!socket) throw ztest::Failure{"open_udp failed"};
        udp = std::move(socket.value());
    }
    void send(detail::Conditioner& conditioner, Byte tag, std::size_t size, std::uint16_t to) {
        std::vector<Byte> bytes(size, tag);
        conditioner.submit(udp, bytes.data(), bytes.size(), loopback_at(to));
    }
    net::Socket udp;
};

}  // namespace

ZTEST(conditioner_adds_latency_and_off_means_immediate) {
    Receiver receiver;
    Sender sender;
    detail::Conditioner conditioner;
    ZCHECK(!conditioner.active());

    auto start = Clock::now();
    sender.send(conditioner, 1, 100, receiver.port);
    auto got = receiver.collect(start, 150ms);
    ZCHECK_EQ(got.size(), 1u);
    ZCHECK(got[0].after < 40ms);

    NetworkConditions conditions;
    conditions.latency = 60ms;
    conditioner.set(conditions);
    ZCHECK(conditioner.active());
    start = Clock::now();
    sender.send(conditioner, 2, 100, receiver.port);
    got = receiver.collect(start, 250ms);
    ZCHECK_EQ(got.size(), 1u);
    ZCHECK(got[0].after >= 55ms);
    ZCHECK(got[0].after < 200ms);
    conditioner.stop();
}

ZTEST(conditioner_jitter_keeps_order_and_reorder_overtakes) {
    Receiver receiver;
    Sender sender;
    detail::Conditioner conditioner;

    NetworkConditions jittery;
    jittery.latency = 20ms;
    jittery.jitter = 15ms;
    conditioner.set(jittery);
    auto start = Clock::now();
    for (Byte i = 0; i < 40; ++i) sender.send(conditioner, i, 64, receiver.port);
    auto got = receiver.collect(start, 300ms);
    ZCHECK_EQ(got.size(), 40u);
    for (std::size_t i = 0; i < got.size(); ++i) ZCHECK_EQ(got[i].tag, i);

    NetworkConditions reordering;
    reordering.reorder = 1.0;
    reordering.reorder_delay = 60ms;
    conditioner.set(reordering);
    sender.send(conditioner, 100, 64, receiver.port);  // held back 60 ms
    conditioner.set(NetworkConditions{});
    start = Clock::now();
    sender.send(conditioner, 101, 64, receiver.port);  // immediate
    got = receiver.collect(start, 200ms);
    ZCHECK_EQ(got.size(), 2u);
    ZCHECK_EQ(got[0].tag, 101);
    ZCHECK_EQ(got[1].tag, 100);
    conditioner.stop();
}

ZTEST(conditioner_duplicates_datagrams) {
    Receiver receiver;
    Sender sender;
    detail::Conditioner conditioner;
    NetworkConditions conditions;
    conditions.duplicate = 1.0;
    conditions.latency = 5ms;
    conditioner.set(conditions);
    const auto start = Clock::now();
    for (Byte i = 0; i < 10; ++i) sender.send(conditioner, i, 64, receiver.port);
    const auto got = receiver.collect(start, 250ms);
    ZCHECK_EQ(got.size(), 20u);
    conditioner.stop();
}

ZTEST(conditioner_bandwidth_cap_spaces_datagrams_and_a_full_queue_drops) {
    Receiver receiver;
    Sender sender;
    detail::Conditioner conditioner;
    NetworkConditions conditions;
    conditions.bandwidth = 100'000;  // 100 kB/s: a 1000-byte datagram takes 10 ms
    conditions.queue_bytes = 1'000'000;
    conditioner.set(conditions);
    auto start = Clock::now();
    for (Byte i = 0; i < 20; ++i) sender.send(conditioner, i, 1000, receiver.port);
    auto got = receiver.collect(start, 400ms);
    ZCHECK_EQ(got.size(), 20u);
    ZCHECK(got.back().after >= 170ms);  // 20 x 10 ms, less the timer slack
    ZCHECK(got.back().after < 330ms);
    ZCHECK_EQ(conditioner.dropped(), 0u);

    conditions.queue_bytes = 5000;  // five datagrams fit behind the one being sent
    conditioner.set(conditions);
    start = Clock::now();
    for (Byte i = 0; i < 20; ++i) sender.send(conditioner, i, 1000, receiver.port);
    got = receiver.collect(start, 300ms);
    ZCHECK(conditioner.dropped() >= 10u);
    ZCHECK(got.size() <= 10u && got.size() >= 4u);
    conditioner.stop();
}

namespace {

struct Linked {
    explicit Linked(NodeConfig config) : client(config), server(config) {
        server.on_peer_connected([this](PeerHandle peer) { to_client = peer; });
        server.on_message([this](PeerHandle, std::span<const Byte> data, MessageInfo info) {
            std::lock_guard lock(mutex);
            received.emplace_back(data.begin(), data.end());
            reliable_flags.push_back(info.reliable);
        });
        if (!server.start() || !client.start()) throw ztest::Failure{"start failed"};
        ConnectOptions options;
        options.transport = Transport::Udp;
        std::atomic<bool> connected{false};
        client.on_peer_connected([&](PeerHandle) { connected = true; });
        const auto handle = client.connect(loopback_at(server.port()), options);
        if (!handle) throw ztest::Failure{"connect failed"};
        to_server = handle.value();
        if (!ztest::wait_until([&] { return connected.load(); }, 20s)) throw ztest::Failure{"no handshake"};
    }
    ~Linked() {
        client.stop();
        server.stop();
    }
    std::size_t count() {
        std::lock_guard lock(mutex);
        return received.size();
    }
    Node client;
    Node server;
    PeerHandle to_server;
    PeerHandle to_client;
    std::mutex mutex;
    std::vector<std::vector<Byte>> received;
    std::vector<bool> reliable_flags;
};

std::vector<Byte> numbered_message(std::uint32_t value) {
    std::vector<Byte> out(200, static_cast<Byte>(value));
    store_le32(out.data(), value);
    return out;
}

}  // namespace

ZTEST(network_conditions_reliable_delivery_survives_latency_jitter_duplication_and_reordering) {
    NodeConfig config;
    config.network.latency = 10ms;
    config.network.jitter = 4ms;
    config.network.duplicate = 0.2;
    config.network.reorder = 0.15;
    config.network.reorder_delay = 25ms;
    Linked link(config);

    constexpr std::uint32_t count = 300;
    for (std::uint32_t i = 0; i < count; ++i) {
        ZCHECK(link.client.send_to(link.to_server, numbered_message(i), SendFlags::Reliable));
        if (i % 20 == 19) std::this_thread::sleep_for(5ms);
    }
    ZCHECK(ztest::wait_until([&] { return link.count() >= count; }, 30s));
    std::this_thread::sleep_for(150ms);  // a duplicated datagram must not deliver a message twice
    std::lock_guard lock(link.mutex);
    ZCHECK_EQ(link.received.size(), static_cast<std::size_t>(count));
    for (std::uint32_t i = 0; i < count; ++i) ZCHECK(link.received[i] == numbered_message(i));
}

ZTEST(network_conditions_latency_shows_in_the_round_trip) {
    NodeConfig config;
    config.network.latency = 20ms;  // on each node: 40 ms round trip
    Linked link(config);
    for (std::uint32_t i = 0; i < 50; ++i) {
        ZCHECK(link.client.send_to(link.to_server, numbered_message(i), SendFlags::Reliable));
        std::this_thread::sleep_for(10ms);
    }
    ZCHECK(ztest::wait_until([&] { return link.count() == 50; }, 10s));
    std::this_thread::sleep_for(100ms);
    const auto stats = link.client.peer_stats(link.to_server);
    ZCHECK(stats.has_value());
    ZCHECK(stats->min_rtt >= 35ms);
    ZCHECK(stats->rtt < 150ms);
}

ZTEST(network_conditions_bandwidth_cap_limits_a_reliable_transfer) {
    NodeConfig config;
    config.network.bandwidth = 500'000;  // 500 kB/s on the client's side
    config.network.latency = 5ms;
    Linked link(config);

    const std::vector<Byte> block(10'000, 0x5A);
    constexpr std::size_t blocks = 30;  // 300 kB: about 0.6 s at the cap
    const auto start = Clock::now();
    for (std::size_t i = 0; i < blocks; ++i) {
        ZCHECK(link.client.send_to(link.to_server, block, SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return link.count() == blocks; }, 30s));
    const auto took = Clock::now() - start;
    ZCHECK(took >= 450ms);
}

ZTEST(set_udp_loss_simulation_changes_the_loss_of_a_running_node) {
    Linked link(NodeConfig{});
    link.client.set_udp_loss_simulation(1.0);
    for (std::uint32_t i = 0; i < 20; ++i) ZCHECK(link.client.send_to(link.to_server, numbered_message(i)));
    std::this_thread::sleep_for(200ms);
    ZCHECK_EQ(link.count(), 0u);

    link.client.set_udp_loss_simulation(0.0);
    ZCHECK(link.client.send_to(link.to_server, numbered_message(99)));
    ZCHECK(ztest::wait_until([&] { return link.count() == 1; }));

    // The reliable path recovers from loss that starts after the session is up.
    link.client.set_udp_loss_simulation(0.3);
    for (std::uint32_t i = 0; i < 100; ++i) {
        ZCHECK(link.client.send_to(link.to_server, numbered_message(i), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return link.count() >= 101; }, 30s));
}

ZTEST(set_network_conditions_applies_while_running) {
    Linked link(NodeConfig{});
    NetworkConditions conditions;
    conditions.latency = 80ms;
    link.client.set_network_conditions(conditions);
    const auto start = Clock::now();
    ZCHECK(link.client.send_to(link.to_server, numbered_message(1)));
    ZCHECK(ztest::wait_until([&] { return link.count() == 1; }));
    ZCHECK(Clock::now() - start >= 70ms);
    link.client.set_network_conditions(NetworkConditions{});
    const auto start2 = Clock::now();
    ZCHECK(link.client.send_to(link.to_server, numbered_message(2)));
    ZCHECK(ztest::wait_until([&] { return link.count() == 2; }));
    ZCHECK(Clock::now() - start2 < 60ms);
}

ZTEST(hairpin_test_detects_whether_the_public_address_loops_back) {
    Node node;
    ZCHECK(node.start());
    // Loopback stands for a router that does hairpin NAT: the datagram comes back.
    const auto works = node.test_hairpin(loopback_at(node.port()), 1s);
    ZCHECK(works.has_value());
    ZCHECK(works.value());

    // An address that does not lead back to this socket stands for a router that drops it.
    Receiver silent;
    const auto fails = node.test_hairpin(loopback_at(silent.port), 200ms);
    ZCHECK(fails.has_value());
    ZCHECK(!fails.value());
}

ZTEST(choose_peer_endpoint_uses_the_local_address_behind_the_same_router) {
    Endpoint mine{{203, 0, 113, 7}, 40000};
    Endpoint same_router_public{{203, 0, 113, 7}, 41000};
    Endpoint other_public{{198, 51, 100, 9}, 42000};
    Endpoint peer_local{{192, 168, 1, 20}, 9000};
    ZCHECK(choose_peer_endpoint(mine, same_router_public, peer_local) == peer_local);
    ZCHECK(choose_peer_endpoint(mine, other_public, peer_local) == other_public);
    ZCHECK(choose_peer_endpoint(mine, same_router_public, Endpoint{}) == same_router_public);

    Node node;
    ZCHECK(node.start());
    const auto locals = node.local_endpoints();
    for (const Endpoint& endpoint : locals) ZCHECK_EQ(endpoint.port, node.port());
}

namespace {

void store_be16(Byte* out, std::uint16_t v) {
    out[0] = static_cast<Byte>(v >> 8);
    out[1] = static_cast<Byte>(v);
}
void store_be32(Byte* out, std::uint32_t v) {
    store_be16(out, static_cast<std::uint16_t>(v >> 16));
    store_be16(out + 2, static_cast<std::uint16_t>(v));
}
std::uint32_t load_be32(const Byte* in) {
    return (static_cast<std::uint32_t>(in[0]) << 24) | (static_cast<std::uint32_t>(in[1]) << 16) |
           (static_cast<std::uint32_t>(in[2]) << 8) | in[3];
}

// A STUN server that answers every binding request with the source address and counts them.
class FakeStun {
public:
    FakeStun() {
        auto socket = net::open_udp();
        if (!socket) throw ztest::Failure{"open_udp failed"};
        udp_ = std::move(socket.value());
        if (!net::bind(udp_, loopback_at(0)) || !net::set_nonblocking(udp_)) throw ztest::Failure{"bind failed"};
        port_ = net::local_port(udp_).value();
        thread_ = std::thread([this] {
            std::array<Byte, 512> buffer{};
            while (!stop_) {
                Endpoint from;
                const auto r = net::recv_from(udp_, buffer.data(), buffer.size(), from);
                if (r.status != net::IoStatus::Ok || r.bytes < 20) {
                    std::this_thread::sleep_for(1ms);
                    continue;
                }
                ++requests_;
                std::array<Byte, 32> reply{};
                store_be16(reply.data(), 0x0101);
                store_be16(reply.data() + 2, 12);
                std::memcpy(reply.data() + 4, buffer.data() + 4, 16);  // cookie and transaction id
                store_be16(reply.data() + 20, 0x0020);                 // XOR-MAPPED-ADDRESS
                store_be16(reply.data() + 22, 8);
                reply[25] = 0x01;
                store_be16(reply.data() + 26, static_cast<std::uint16_t>(from.port ^ 0x2112));
                store_be32(reply.data() + 28, load_be32(from.address.data()) ^ 0x2112A442u);
                net::send_to(udp_, reply.data(), reply.size(), from);
            }
        });
    }
    ~FakeStun() {
        stop_ = true;
        thread_.join();
    }
    std::uint16_t port() const { return port_; }
    int requests() const { return requests_; }

private:
    net::Socket udp_;
    std::uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> requests_{0};
    std::thread thread_;
};

}  // namespace

ZTEST(nat_keepalive_renews_the_mapping_until_a_session_starts) {
    FakeStun stun;
    NodeConfig config;
    config.nat_keepalive_interval = 100ms;
    Node node(config);
    ZCHECK(node.start());
    const auto found = node.discover_public_endpoint(loopback_at(stun.port()), 2s);
    ZCHECK(found.has_value());
    ZCHECK_EQ(stun.requests(), 1);

    ZCHECK(ztest::wait_until([&] { return stun.requests() >= 4; }, 5s));
    ZCHECK(node.stats().nat_keepalives >= 3);

    // Connecting a peer ends the keep-alive: the session's own traffic keeps the mapping open.
    Node peer;
    ZCHECK(peer.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    std::atomic<bool> connected{false};
    node.on_peer_connected([&](PeerHandle) { connected = true; });
    ZCHECK(node.connect(loopback_at(peer.port()), options).has_value());
    ZCHECK(ztest::wait_until([&] { return connected.load(); }, 10s));
    std::this_thread::sleep_for(300ms);
    const auto after = node.stats().nat_keepalives;
    std::this_thread::sleep_for(500ms);
    ZCHECK_EQ(node.stats().nat_keepalives, after);
    node.stop();
    peer.stop();
}

ZTEST(nat_keepalive_off_sends_nothing_after_the_lookup) {
    FakeStun stun;
    NodeConfig config;
    config.nat_keepalive_interval = 0ms;
    Node node(config);
    ZCHECK(node.start());
    ZCHECK(node.discover_public_endpoint(loopback_at(stun.port()), 2s).has_value());
    std::this_thread::sleep_for(400ms);
    ZCHECK_EQ(stun.requests(), 1);
    ZCHECK_EQ(node.stats().nat_keepalives, 0u);
}
