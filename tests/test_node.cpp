#include <atomic>
#include <mutex>
#include <numeric>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;

namespace {

struct Received {
    PeerHandle peer;
    std::vector<Byte> data;
    MessageInfo info;
};

class Probe {
public:
    explicit Probe(Node& node) : node_(node) {
        node.on_peer_connected([this](PeerHandle peer) {
            std::lock_guard lock(mutex_);
            connected_.push_back(peer);
        });
        node.on_peer_disconnected([this](PeerHandle, Error error) {
            std::lock_guard lock(mutex_);
            disconnects_.push_back(error);
        });
        node.on_message([this](PeerHandle peer, std::span<const Byte> data, MessageInfo info) {
            std::lock_guard lock(mutex_);
            messages_.push_back({peer, std::vector<Byte>(data.begin(), data.end()), info});
        });
        node.on_error([this](const Endpoint&, Error error) {
            std::lock_guard lock(mutex_);
            errors_.push_back(error);
        });
    }
    // The callbacks capture this: stop the network thread before the members they use are destroyed.
    ~Probe() { node_.stop(); }

    std::size_t connected() const {
        std::lock_guard lock(mutex_);
        return connected_.size();
    }
    std::size_t messages() const {
        std::lock_guard lock(mutex_);
        return messages_.size();
    }
    std::size_t errors() const {
        std::lock_guard lock(mutex_);
        return errors_.size();
    }
    std::size_t disconnects() const {
        std::lock_guard lock(mutex_);
        return disconnects_.size();
    }
    Error first_error() const {
        std::lock_guard lock(mutex_);
        return errors_.empty() ? Error::None : errors_.front();
    }
    PeerHandle first_peer() const {
        std::lock_guard lock(mutex_);
        return connected_.empty() ? PeerHandle{} : connected_.front();
    }
    Received message(std::size_t index) const {
        std::lock_guard lock(mutex_);
        return messages_.at(index);
    }

private:
    Node& node_;
    mutable std::mutex mutex_;
    std::vector<PeerHandle> connected_;
    std::vector<Error> disconnects_;
    std::vector<Received> messages_;
    std::vector<Error> errors_;
};

Endpoint loopback(const Node& node) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = node.port();
    return endpoint;
}

std::vector<Byte> pattern(std::size_t size, unsigned seed) {
    std::vector<Byte> out(size);
    for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<Byte>((i * 31 + seed) ^ (i >> 7));
    return out;
}

std::vector<Byte> bytes_of(std::uint32_t value) {
    return {static_cast<Byte>(value), static_cast<Byte>(value >> 8), static_cast<Byte>(value >> 16),
            static_cast<Byte>(value >> 24)};
}

std::uint32_t value_of(const std::vector<Byte>& bytes) {
    return bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (static_cast<std::uint32_t>(bytes[3]) << 24);
}

}  // namespace

ZTEST(tcp_exchanges_authenticated_messages) {
    Node server;
    Node client;
    Probe at_server(server);
    Probe at_client(client);
    ZCHECK(server.start());
    ZCHECK(client.start());

    const auto handle = client.connect(loopback(server));
    ZCHECK(handle);
    ZCHECK(ztest::wait_until([&] { return at_server.connected() == 1 && at_client.connected() == 1; }));

    ZCHECK(client.peer_identity(handle.value()).value() == server.public_key());
    ZCHECK(server.peer_identity(at_server.first_peer()).value() == client.public_key());

    const std::vector<Byte> hello = {'h', 'e', 'l', 'l', 'o'};
    ZCHECK(client.send_to(handle.value(), hello));
    ZCHECK(ztest::wait_until([&] { return at_server.messages() == 1; }));
    ZCHECK(at_server.message(0).data == hello);
    ZCHECK(at_server.message(0).info.transport == Transport::Tcp);
    ZCHECK(at_server.message(0).info.reliable);

    const std::vector<Byte> reply = {'w', 'o', 'r', 'l', 'd'};
    ZCHECK(server.send_to(at_server.first_peer(), reply, SendFlags::LowLatency));
    ZCHECK(ztest::wait_until([&] { return at_client.messages() == 1; }));
    ZCHECK(at_client.message(0).data == reply);
}

ZTEST(tcp_preserves_order_for_many_small_messages) {
    Node server;
    Node client;
    Probe at_server(server);
    Probe at_client(client);
    ZCHECK(server.start());
    ZCHECK(client.start());
    const auto handle = client.connect(loopback(server));
    ZCHECK(handle);
    ZCHECK(ztest::wait_until([&] { return at_client.connected() == 1; }));

    constexpr std::uint32_t count = 5000;
    for (std::uint32_t i = 0; i < count; ++i) ZCHECK(client.send_to(handle.value(), bytes_of(i)));
    ZCHECK(ztest::wait_until([&] { return at_server.messages() == count; }));
    for (std::uint32_t i = 0; i < count; ++i) ZCHECK_EQ(value_of(at_server.message(i).data), i);
}

ZTEST(tcp_compresses_large_messages_and_gathers_parts) {
    Node server;
    Node client;
    Probe at_server(server);
    Probe at_client(client);
    ZCHECK(server.start());
    ZCHECK(client.start());
    const auto handle = client.connect(loopback(server));
    ZCHECK(handle);
    ZCHECK(ztest::wait_until([&] { return at_client.connected() == 1; }));

    std::vector<Byte> big(3 * 1024 * 1024);
    for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<Byte>((i / 64) % 13);
    ZCHECK(client.send_to(handle.value(), big, SendFlags::Compress));
    ZCHECK(ztest::wait_until([&] { return at_server.messages() == 1; }));
    ZCHECK(at_server.message(0).data == big);
    ZCHECK(at_server.message(0).info.compressed);

    const auto head = pattern(1000, 1);
    const auto body = pattern(5000, 2);
    const auto tail = pattern(300, 3);
    const std::span<const Byte> parts[] = {head, body, tail};
    ZCHECK(client.send_to(handle.value(), parts, SendFlags::Compress));
    ZCHECK(ztest::wait_until([&] { return at_server.messages() == 2; }));
    std::vector<Byte> joined(head);
    joined.insert(joined.end(), body.begin(), body.end());
    joined.insert(joined.end(), tail.begin(), tail.end());
    ZCHECK(at_server.message(1).data == joined);

    std::vector<Byte> random(4096);
    random_bytes(random);
    ZCHECK(client.send_to(handle.value(), random, SendFlags::Compress));
    ZCHECK(ztest::wait_until([&] { return at_server.messages() == 3; }));
    ZCHECK(at_server.message(2).data == random);
    ZCHECK(!at_server.message(2).info.compressed);
}

ZTEST(tcp_reports_oversized_messages) {
    NodeConfig config;
    config.max_message_size = 1024;
    Node server(config);
    Node client(config);
    Probe at_client(client);
    ZCHECK(server.start());
    ZCHECK(client.start());
    const auto handle = client.connect(loopback(server));
    ZCHECK(handle);
    ZCHECK(ztest::wait_until([&] { return at_client.connected() == 1; }));

    const std::vector<Byte> too_big(2048, 1);
    ZCHECK(client.send_to(handle.value(), too_big).error() == Error::MessageTooLarge);
    ZCHECK(client.send_to(PeerHandle{PeerId{9999}}, std::span<const Byte>{}).error() == Error::PeerNotFound);
}

ZTEST(tcp_disconnect_notifies_both_sides) {
    Node server;
    Node client;
    Probe at_server(server);
    Probe at_client(client);
    ZCHECK(server.start());
    ZCHECK(client.start());
    const auto handle = client.connect(loopback(server));
    ZCHECK(handle);
    ZCHECK(ztest::wait_until([&] { return at_server.connected() == 1 && at_client.connected() == 1; }));

    client.disconnect(handle.value());
    ZCHECK(ztest::wait_until([&] { return at_server.disconnects() == 1 && at_client.disconnects() == 1; }));
    ZCHECK(client.peers().empty());
    ZCHECK(ztest::wait_until([&] { return server.peers().empty(); }));
}

ZTEST(tcp_connect_to_closed_port_reports_error) {
    Node client;
    Probe at_client(client);
    ZCHECK(client.start());

    Node scratch;
    ZCHECK(scratch.start());
    const Endpoint dead = loopback(scratch);
    scratch.stop();

    ZCHECK(client.connect(dead));
    ZCHECK(ztest::wait_until([&] { return at_client.errors() == 1; }));
    ZCHECK(at_client.first_error() == Error::ConnectFailed || at_client.first_error() == Error::Closed);
    ZCHECK_EQ(at_client.connected(), 0u);
}

ZTEST(strict_mode_rejects_unknown_peers_and_accepts_trusted_ones) {
    NodeConfig strict;
    strict.security_level = SecurityLevel::Strict;
    Node server(strict);
    Node stranger;
    Probe at_server(server);
    Probe at_stranger(stranger);
    ZCHECK(server.start());
    ZCHECK(stranger.start());

    ZCHECK(stranger.connect(loopback(server)));
    ZCHECK(ztest::wait_until([&] { return at_stranger.errors() == 1; }));
    ZCHECK_EQ(at_server.connected(), 0u);
    ZCHECK_EQ(at_stranger.connected(), 0u);

    NodeConfig trusting;
    trusting.security_level = SecurityLevel::Strict;
    trusting.trusted_peers.push_back(stranger.public_key());
    Node trusted_server(trusting);
    Probe at_trusted(trusted_server);
    ZCHECK(trusted_server.start());
    ZCHECK(stranger.connect(loopback(trusted_server)));
    ZCHECK(ztest::wait_until([&] { return at_trusted.connected() == 1 && at_stranger.connected() == 1; }));
}

ZTEST(strict_mode_defers_to_authentication_callback) {
    NodeConfig strict;
    strict.security_level = SecurityLevel::Strict;
    Node server(strict);
    Node client;
    Probe at_server(server);
    Probe at_client(client);
    std::atomic<int> asked{0};
    const PublicKey expected = client.public_key();
    server.on_authenticate([&](const PublicKey& key, const Endpoint&) {
        ++asked;
        return key == expected;
    });
    ZCHECK(server.start());
    ZCHECK(client.start());
    ZCHECK(client.connect(loopback(server)));
    ZCHECK(ztest::wait_until([&] { return at_server.connected() == 1 && at_client.connected() == 1; }));
    ZCHECK_EQ(asked.load(), 1);
}

ZTEST(pinned_server_key_mismatch_is_refused) {
    Node server;
    Node client;
    Probe at_client(client);
    ZCHECK(server.start());
    ZCHECK(client.start());

    ConnectOptions options;
    options.expected_key = Identity().public_key();
    ZCHECK(client.connect(loopback(server), options));
    ZCHECK(ztest::wait_until([&] { return at_client.errors() == 1; }));
    ZCHECK(at_client.first_error() == Error::UntrustedPeer);

    options.expected_key = server.public_key();
    ZCHECK(client.connect(loopback(server), options));
    ZCHECK(ztest::wait_until([&] { return at_client.connected() == 1; }));
}

ZTEST(persistent_identity_is_reused) {
    const Identity identity;
    NodeConfig config;
    config.identity = identity;
    Node node(config);
    ZCHECK(node.public_key() == identity.public_key());
}

ZTEST(udp_unreliable_datagrams_are_delivered_and_size_limited) {
    Node server;
    Node client;
    Probe at_server(server);
    Probe at_client(client);
    ZCHECK(server.start());
    ZCHECK(client.start());

    ConnectOptions options;
    options.transport = Transport::Udp;
    const auto handle = client.connect(loopback(server), options);
    ZCHECK(handle);
    ZCHECK(ztest::wait_until([&] { return at_server.connected() == 1 && at_client.connected() == 1; }));

    const auto payload = pattern(1000, 4);
    ZCHECK(client.send_to(handle.value(), payload));
    ZCHECK(ztest::wait_until([&] { return at_server.messages() == 1; }));
    ZCHECK(at_server.message(0).data == payload);
    ZCHECK(at_server.message(0).info.transport == Transport::Udp);
    ZCHECK(!at_server.message(0).info.reliable);

    const std::vector<Byte> huge(70 * 1024, 7);
    ZCHECK(client.send_to(handle.value(), huge).error() == Error::MessageTooLarge);

    std::vector<Byte> compressible(20000);
    for (std::size_t i = 0; i < compressible.size(); ++i) compressible[i] = static_cast<Byte>(i % 3);
    ZCHECK(client.send_to(handle.value(), compressible, SendFlags::Compress));
    ZCHECK(ztest::wait_until([&] { return at_server.messages() == 2; }));
    ZCHECK(at_server.message(1).data == compressible);

    const auto fragmented = pattern(5000, 8);
    ZCHECK(client.send_to(handle.value(), fragmented));
    ZCHECK(ztest::wait_until([&] { return at_server.messages() == 3; }));
    ZCHECK(at_server.message(2).data == fragmented);
}

ZTEST(udp_reliable_delivers_in_order_despite_loss) {
    NodeConfig lossy;
    lossy.udp_loss_simulation = 0.25;
    Node server(lossy);
    Node client(lossy);
    Probe at_server(server);
    Probe at_client(client);
    ZCHECK(server.start());
    ZCHECK(client.start());

    ConnectOptions options;
    options.transport = Transport::Udp;
    const auto handle = client.connect(loopback(server), options);
    ZCHECK(handle);
    ZCHECK(ztest::wait_until([&] { return at_server.connected() == 1 && at_client.connected() == 1; },
                             std::chrono::seconds(20)));

    constexpr std::uint32_t count = 400;
    for (std::uint32_t i = 0; i < count; ++i) {
        ZCHECK(client.send_to(handle.value(), bytes_of(i), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return at_server.messages() == count; }, std::chrono::seconds(30)));
    for (std::uint32_t i = 0; i < count; ++i) {
        ZCHECK_EQ(value_of(at_server.message(i).data), i);
        ZCHECK(at_server.message(i).info.reliable);
    }
}

ZTEST(udp_hole_punch_simultaneous_open_yields_one_session) {
    Node left;
    Node right;
    Probe at_left(left);
    Probe at_right(right);
    ZCHECK(left.start());
    ZCHECK(right.start());

    ConnectOptions options;
    options.transport = Transport::Udp;
    options.hole_punch = true;
    ZCHECK(left.connect(loopback(right), options));
    ZCHECK(right.connect(loopback(left), options));
    ZCHECK(ztest::wait_until([&] { return at_left.connected() >= 1 && at_right.connected() >= 1; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    ZCHECK_EQ(at_left.connected(), 1u);
    ZCHECK_EQ(at_right.connected(), 1u);
    ZCHECK_EQ(left.peers().size(), 1u);
    ZCHECK_EQ(right.peers().size(), 1u);

    const std::vector<Byte> ping = {1, 2, 3};
    ZCHECK(left.send_to(at_left.first_peer(), ping, SendFlags::Reliable));
    ZCHECK(right.send_to(at_right.first_peer(), ping, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return at_left.messages() == 1 && at_right.messages() == 1; }));
}

ZTEST(udp_disconnect_is_propagated) {
    Node server;
    Node client;
    Probe at_server(server);
    Probe at_client(client);
    ZCHECK(server.start());
    ZCHECK(client.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    const auto handle = client.connect(loopback(server), options);
    ZCHECK(handle);
    ZCHECK(ztest::wait_until([&] { return at_server.connected() == 1 && at_client.connected() == 1; }));

    client.disconnect(handle.value());
    ZCHECK(ztest::wait_until([&] { return at_server.disconnects() == 1; }));
}

ZTEST(broadcast_reaches_every_established_peer) {
    Node hub;
    Node a;
    Node b;
    Probe at_hub(hub);
    Probe at_a(a);
    Probe at_b(b);
    ZCHECK(hub.start());
    ZCHECK(a.start());
    ZCHECK(b.start());
    ZCHECK(a.connect(loopback(hub)));
    ZCHECK(b.connect(loopback(hub)));
    ZCHECK(ztest::wait_until([&] { return at_hub.connected() == 2; }));

    const std::vector<Byte> note = {42};
    ZCHECK_EQ(hub.broadcast(note, SendFlags::LowLatency), 2u);
    ZCHECK(ztest::wait_until([&] { return at_a.messages() == 1 && at_b.messages() == 1; }));
}

ZTEST(stop_and_restart_node) {
    Node node;
    ZCHECK(node.start());
    ZCHECK(node.start().error() == Error::AlreadyRunning);
    node.stop();
    ZCHECK(!node.running());
    ZCHECK(node.start());
    ZCHECK(node.running());
}
