#include <atomic>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <numeric>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/known_peers.hpp"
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

ZTEST(known_peers_pins_on_first_use_and_refuses_a_changed_key) {
    KnownPeers known;
    Node client;
    Probe at_client(client);
    std::atomic<int> pinned{0};
    std::atomic<int> mismatched{0};
    client.on_peer_connected([&](PeerHandle peer) {
        const auto key = client.peer_identity(peer);
        if (!key) return;
        const auto check = known.pin("game-server", *key);
        if (check == KnownPeers::Check::New) ++pinned;
        if (check == KnownPeers::Check::Mismatch) ++mismatched;
    });
    ZCHECK(client.start());

    Node first;
    ZCHECK(first.start());
    ConnectOptions udp;
    udp.transport = Transport::Udp;
    auto options = known.connect_options("game-server", udp);
    ZCHECK(!options.expected_key);  // nothing pinned yet: any key is accepted
    ZCHECK(client.connect(loopback(first), options));
    ZCHECK(ztest::wait_until([&] { return pinned.load() == 1; }));
    ZCHECK(known.find("game-server") == first.public_key());

    // Same name, another key (an impostor, or the server lost its identity): the handshake refuses it.
    Node impostor;
    ZCHECK(impostor.start());
    options = known.connect_options("game-server", udp);
    ZCHECK(options.expected_key == first.public_key());
    ZCHECK(options.transport == Transport::Udp);
    ZCHECK(client.connect(loopback(impostor), options));
    ZCHECK(ztest::wait_until([&] { return at_client.errors() == 1; }));
    ZCHECK(at_client.first_error() == Error::UntrustedPeer);
    ZCHECK_EQ(mismatched.load(), 0);  // never got as far as connecting
    ZCHECK(known.find("game-server") == first.public_key());

    // A key given in the options wins over the pin.
    ConnectOptions explicit_key = udp;
    explicit_key.expected_key = impostor.public_key();
    ZCHECK(known.connect_options("game-server", explicit_key).expected_key == impostor.public_key());
}

ZTEST(known_peers_never_replaces_a_pin_by_itself) {
    KnownPeers known;
    const PublicKey a = Identity().public_key();
    const PublicKey b = Identity().public_key();
    ZCHECK(known.check("x", a) == KnownPeers::Check::New);
    ZCHECK(known.pin("x", a) == KnownPeers::Check::New);
    ZCHECK(known.pin("x", a) == KnownPeers::Check::Match);
    ZCHECK(known.pin("x", b) == KnownPeers::Check::Mismatch);
    ZCHECK(known.find("x") == a);
    ZCHECK(known.replace("x", b));
    ZCHECK(known.check("x", b) == KnownPeers::Check::Match);
    ZCHECK(known.forget("x"));
    ZCHECK(!known.forget("x"));
    ZCHECK(!known.find("x"));

    // Names that would break the file are refused.
    ZCHECK(known.pin("", a) == KnownPeers::Check::Mismatch);
    ZCHECK(known.pin("two words", a) == KnownPeers::Check::Mismatch);
    ZCHECK(known.pin("line\nbreak", a) == KnownPeers::Check::Mismatch);
    ZCHECK(known.pin(std::string(256, 'n'), a) == KnownPeers::Check::Mismatch);
    ZCHECK(!known.replace("tab\there", a));
    ZCHECK_EQ(known.size(), static_cast<std::size_t>(0));
}

ZTEST(known_peers_file_round_trips_and_rejects_malformed_lines) {
    const auto directory = std::filesystem::temp_directory_path();
    const auto file = directory / ("zephyr_known_peers_" + to_hex(Identity().public_key()).substr(0, 16) + ".txt");
    struct Cleanup {
        std::filesystem::path path;
        ~Cleanup() {
            std::error_code error;
            std::filesystem::remove(path, error);
        }
    } cleanup{file};

    const PublicKey a = Identity().public_key();
    const PublicKey b = Identity().public_key();
    {
        KnownPeers known(file);
        ZCHECK(known.load());  // missing file: empty store
        ZCHECK_EQ(known.size(), static_cast<std::size_t>(0));
        known.pin("eu1.example.com:7777", a);
        known.pin("friend", b);
        ZCHECK(known.save());
        ZCHECK(!std::filesystem::exists(file.string() + ".tmp"));
    }
    {
        KnownPeers known(file);
        ZCHECK(known.load());
        ZCHECK_EQ(known.size(), static_cast<std::size_t>(2));
        ZCHECK(known.find("eu1.example.com:7777") == a);
        ZCHECK(known.find("friend") == b);
    }

    const auto write = [&](const std::string& text) {
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        out << text;
    };
    const std::string hex_a = to_hex(a);
    const std::string hex_b = to_hex(b);

    write("# comment\r\n\r\n   \nalpha " + hex_a + "\r\n  # indented comment\nalpha " + hex_a + "\n");
    KnownPeers known(file);
    ZCHECK(known.load());  // CRLF, blank lines, comments, a repeated identical pin
    ZCHECK_EQ(known.size(), static_cast<std::size_t>(1));

    for (const std::string& bad : {std::string("alpha\n"), "alpha " + hex_a.substr(1) + "\n", "alpha " + hex_a + " extra\n",
                                   "alpha zz" + hex_a.substr(2) + "\n", "alpha " + hex_a + "\nalpha " + hex_b + "\n"}) {
        write("ok " + hex_b + "\n" + bad);
        ZCHECK(!known.load());
        // A refused file leaves the pins in memory as they were.
        ZCHECK_EQ(known.size(), static_cast<std::size_t>(1));
        ZCHECK(known.find("alpha") == a);
    }

    KnownPeers in_memory;  // no file: load and save do nothing
    ZCHECK(in_memory.load());
    ZCHECK(in_memory.save());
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

// An application that does not call poll() fast enough: a reliable message that finds no room must not vanish while the
// session goes on as if nothing happened.
ZTEST(a_full_manual_inbox_ends_the_session_instead_of_losing_reliable_messages) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        NodeConfig slow;
        slow.dispatch = DispatchMode::Manual;
        slow.max_pending_events = 10;
        Node server(slow), client;
        std::atomic<int> received{0};
        std::atomic<int> closed_for_room{0};
        std::atomic<bool> connected{false};
        server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++received; });
        server.on_peer_disconnected([&](PeerHandle, Error e) { closed_for_room += e == Error::WouldBlock ? 1 : 0; });
        client.on_peer_connected([&](PeerHandle) { connected = true; });
        ZCHECK(server.start() && client.start());
        Endpoint to;
        to.address = {127, 0, 0, 1};
        to.port = server.port();
        ConnectOptions options;
        options.transport = transport;
        const auto peer = client.connect(to, options);
        ZCHECK(peer);
        ZCHECK(ztest::wait_until([&] { return connected.load(); }));
        const std::vector<Byte> message(32, Byte{1});
        for (int i = 0; i < 100; ++i) (void)client.send_to(peer.value(), message, SendFlags::Reliable);
        ZCHECK(ztest::wait_until([&] { return server.stats().messages_delivered >= 10 && server.peers().empty(); }));
        // The Disconnected event may reach the inbox a turn of the loop after the peer is gone.
        ZCHECK(ztest::wait_until([&] {
            (void)server.poll();
            return closed_for_room.load() == 1;
        }));
        ZCHECK(received.load() < 100);
    }
}

ZTEST(tcp_messages_carry_their_channel) {
    Node server, client;
    std::atomic<int> channel{-1};
    server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo info) { channel = info.channel; });
    ZCHECK(server.start() && client.start());
    Endpoint to;
    to.address = {127, 0, 0, 1};
    to.port = server.port();
    ConnectOptions options;
    options.transport = Transport::Tcp;
    const auto peer = client.connect(to, options);
    ZCHECK(peer);
    const std::vector<Byte> message(8, Byte{1});
    ZCHECK(ztest::wait_until([&] { return static_cast<bool>(client.send_to(peer.value(), message, SendFlags::None, 200)); }));
    ZCHECK(ztest::wait_until([&] { return channel.load() >= 0; }));
    ZCHECK_EQ(channel.load(), 200);
}

ZTEST(a_node_may_be_destroyed_by_its_own_callback) {
    Node server;
    std::atomic<bool> gone{false};
    server.on_peer_disconnected([&](PeerHandle, Error) { gone = true; });
    ZCHECK(server.start());
    auto* client = new Node();
    std::atomic<bool> destroyed{false};
    client->on_peer_connected([&, client](PeerHandle) {
        delete client;
        destroyed = true;
    });
    ZCHECK(client->start());
    Endpoint to;
    to.address = {127, 0, 0, 1};
    to.port = server.port();
    ZCHECK(client->connect(to));
    ZCHECK(ztest::wait_until([&] { return destroyed.load(); }));
    // The thread it left behind closes its sessions as stop() would.
    ZCHECK(ztest::wait_until([&] { return gone.load(); }));
}

// A program that died and came back on the same port is not made to wait for its old session to time out. It takes the
// place of that session, also when the node has no place left.
ZTEST(a_peer_that_restarted_on_the_same_port_connects_at_once) {
    NodeConfig single;
    single.max_peers = 1;
    Node server(single);
    std::atomic<int> connected{0};
    std::atomic<int> disconnected{0};
    server.on_peer_connected([&](PeerHandle) { ++connected; });
    server.on_peer_disconnected([&](PeerHandle, Error) { ++disconnected; });
    ZCHECK(server.start());
    Endpoint to;
    to.address = {127, 0, 0, 1};
    to.port = server.port();
    ConnectOptions udp;
    udp.transport = Transport::Udp;

    NodeConfig config;
    {
        Node before(config);
        ZCHECK(before.start());
        config.port = before.port();
        ZCHECK(before.connect(to, udp));
        ZCHECK(ztest::wait_until([&] { return connected.load() == 1; }));
        before.set_udp_loss_simulation(1.0);  // dies without saying so
    }
    Node after(config);
    std::atomic<bool> up{false};
    after.on_peer_connected([&](PeerHandle) { up = true; });
    ZCHECK(after.start());
    ZCHECK(after.connect(to, udp));
    ZCHECK(ztest::wait_until([&] { return up.load() && connected.load() == 2; }, std::chrono::seconds(3)));
    ZCHECK(ztest::wait_until([&] { return disconnected.load() == 1; }));
    ZCHECK_EQ(server.peers().size(), static_cast<std::size_t>(1));
}

ZTEST(a_lingering_disconnect_delivers_what_was_sent_before_it) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        Node server, client;
        std::atomic<int> received{0};
        std::atomic<bool> connected{false};
        std::atomic<bool> closed{false};
        server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++received; });
        client.on_peer_connected([&](PeerHandle) { connected = true; });
        client.on_peer_disconnected([&](PeerHandle, Error) { closed = true; });
        ZCHECK(server.start() && client.start());
        Endpoint to;
        to.address = {127, 0, 0, 1};
        to.port = server.port();
        ConnectOptions options;
        options.transport = transport;
        const auto peer = client.connect(to, options);
        ZCHECK(peer);
        ZCHECK(ztest::wait_until([&] { return connected.load(); }));
        const std::size_t size = transport == Transport::Tcp ? 1024 * 1024 : 32 * 1024;
        const int count = transport == Transport::Tcp ? 16 : 100;
        const std::vector<Byte> message(size, Byte{1});
        for (int i = 0; i < count; ++i) ZCHECK(client.send_to(peer.value(), message, SendFlags::Reliable));
        client.disconnect(peer.value(), std::chrono::seconds(10));
        ZCHECK(ztest::wait_until([&] { return received.load() == count; }));
        ZCHECK(ztest::wait_until([&] { return closed.load(); }));
    }
}

ZTEST(a_callback_that_throws_does_not_end_the_program) {
    Node server, client;
    std::atomic<int> received{0};
    server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) {
        if (++received == 1) throw std::runtime_error("first message");
    });
    std::atomic<bool> connected{false};
    client.on_peer_connected([&](PeerHandle) {
        connected = true;
        throw 42;
    });
    ZCHECK(server.start() && client.start());
    Endpoint to;
    to.address = {127, 0, 0, 1};
    to.port = server.port();
    const auto peer = client.connect(to);
    ZCHECK(peer);
    ZCHECK(ztest::wait_until([&] { return connected.load(); }));
    const std::vector<Byte> message(8, Byte{1});
    ZCHECK(client.send_to(peer.value(), message, SendFlags::Reliable));
    ZCHECK(client.send_to(peer.value(), message, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return received.load() == 2; }));
    ZCHECK_EQ(server.stats().callback_errors, static_cast<std::uint64_t>(1));
    ZCHECK_EQ(client.stats().callback_errors, static_cast<std::uint64_t>(1));

    // A policy callback that throws refuses the peer.
    Node strict;
    std::atomic<int> refused{0};
    strict.on_authenticate([](const PublicKey&, const Endpoint&) -> bool { throw std::runtime_error("policy"); });
    strict.on_error([&](const Endpoint&, Error e) { refused += e == Error::UntrustedPeer ? 1 : 0; });
    ZCHECK(strict.start());
    to.port = server.port();
    ZCHECK(strict.connect(to));
    ZCHECK(ztest::wait_until([&] { return refused.load() == 1; }));
}

// Both ends try two addresses of each other at once, as hole punching does. Each must end up on the same path: a session
// one end keeps and the other drops carries nothing.
ZTEST(two_ends_that_try_several_addresses_at_once_agree_on_one) {
    for (int round = 0; round < 40; ++round) {
        Node a, b;
        std::atomic<std::uint64_t> received{0};
        std::atomic<PeerHandle> to_b{}, to_a{};
        a.on_peer_connected([&](PeerHandle p) { to_b = p; });
        b.on_peer_connected([&](PeerHandle p) { to_a = p; });
        a.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { received += 1; });
        b.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { received += 1000; });
        ZCHECK(a.start() && b.start());
        const auto attempt = [](Node& from, Node& to) {
            // Two addresses that both reach the other node: the whole 127/8 is loopback on Linux and on Windows.
            std::array<Endpoint, 2> candidates{};
            for (std::size_t i = 0; i < candidates.size(); ++i) {
                candidates[i].address = {127, 0, 0, static_cast<Byte>(1 + i)};
                candidates[i].port = to.port();
            }
            ConnectOptions options;
            options.transport = Transport::Udp;
            options.hole_punch = true;
            options.expected_key = to.public_key();
            (void)from.connect_candidates(candidates, options);
        };
        std::thread other([&] { attempt(a, b); });
        attempt(b, a);
        other.join();
        ZCHECK(ztest::wait_until([&] { return to_a.load() != PeerHandle{} && to_b.load() != PeerHandle{}; }));
        const std::vector<Byte> message(8, Byte{1});
        ZCHECK(ztest::wait_until([&] { return static_cast<bool>(a.send_to(to_b.load(), message, SendFlags::Reliable)); },
                                 std::chrono::seconds(2)));
        ZCHECK(b.send_to(to_a.load(), message, SendFlags::Reliable));
        ZCHECK(ztest::wait_until([&] { return received.load() == 1001; }, std::chrono::seconds(3)));
    }
}
