// Protection levels: encrypted, authenticated only, and no protection at all (include/zephyr/core/types.hpp).
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;

namespace {

std::array<Byte, 32> test_key() {
    std::array<Byte, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<Byte>(i * 7 + 1);
    return key;
}

std::vector<Byte> sample(std::size_t size) {
    std::vector<Byte> out(size);
    for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<Byte>(i * 31 + 5);
    return out;
}

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

}  // namespace

ZTEST(an_authenticated_only_suite_keeps_data_readable_and_catches_every_change) {
    CipherState state;
    state.init(test_key(), CipherSuite::AuthOnly);
    ZCHECK(state.ready());
    const auto data = sample(300);
    const std::array<Byte, 12> header{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    std::vector<Byte> wire(data.size());
    std::array<Byte, kTagSize> tag{};
    state.seal(9, header, data.data(), data.size(), wire.data(), tag.data());
    ZCHECK(wire == data);  // readable on the wire

    std::vector<Byte> out(data.size());
    ZCHECK(state.open(9, header, wire.data(), wire.size(), tag.data(), out.data()));
    ZCHECK(out == data);

    ZCHECK(!state.open(10, header, wire.data(), wire.size(), tag.data(), out.data()));  // another sequence
    auto bad_header = header;
    bad_header[3] ^= 1;
    ZCHECK(!state.open(9, bad_header, wire.data(), wire.size(), tag.data(), out.data()));
    for (std::size_t i = 0; i < wire.size(); i += 37) {
        auto copy = wire;
        copy[i] ^= 0x80;
        ZCHECK(!state.open(9, header, copy.data(), copy.size(), tag.data(), out.data()));
    }
    auto bad_tag = tag;
    bad_tag[15] ^= 1;
    ZCHECK(!state.open(9, header, wire.data(), wire.size(), bad_tag.data(), out.data()));

    // Another key does not verify either.
    CipherState other;
    auto key = test_key();
    key[0] ^= 1;
    other.init(key, CipherSuite::AuthOnly);
    ZCHECK(!other.open(9, header, wire.data(), wire.size(), tag.data(), out.data()));
}

ZTEST(an_unprotected_suite_passes_data_through_and_checks_nothing) {
    CipherState state;
    state.init(test_key(), CipherSuite::None);
    const auto data = sample(100);
    std::vector<Byte> wire(data.size());
    std::array<Byte, kTagSize> tag{};
    tag.fill(0xAA);
    state.seal(1, {}, data.data(), data.size(), wire.data(), tag.data());
    ZCHECK(wire == data);
    ZCHECK(std::all_of(tag.begin(), tag.end(), [](Byte b) { return b == 0; }));
    std::vector<Byte> out(data.size());
    wire[3] ^= 1;  // nothing detects it
    ZCHECK(state.open(1, {}, wire.data(), wire.size(), tag.data(), out.data()));
    ZCHECK_EQ(out[3], static_cast<Byte>(data[3] ^ 1));
    // In place.
    std::vector<Byte> buffer = data;
    state.seal(2, {}, buffer.data(), buffer.size(), buffer.data(), tag.data());
    ZCHECK(buffer == data);
}

namespace {

struct Pair {
    Pair(NodeConfig server_config, NodeConfig client_config) : server(server_config), client(client_config) {
        server.on_message([this](PeerHandle, std::span<const Byte> data, MessageInfo) {
            std::lock_guard lock(mutex);
            received.emplace_back(data.begin(), data.end());
        });
    }
    Result<PeerHandle> open(Transport transport, Protection protection) {
        if (!server.start() || !client.start()) return Error::SocketFailure;
        ConnectOptions options;
        options.transport = transport;
        options.protection = protection;
        const auto peer = client.connect(loopback(server.port()), options);
        if (!peer) return peer;
        if (!ztest::wait_until([&] { return client.peer_identity(peer.value()).has_value() && server.peers().size() == 1; })) {
            return Error::Timeout;
        }
        return peer;
    }
    std::size_t count() {
        std::lock_guard lock(mutex);
        return received.size();
    }
    Node server;
    Node client;
    std::mutex mutex;
    std::vector<std::vector<Byte>> received;
};

NodeConfig allowing_everything() {
    NodeConfig config;
    config.allow_authenticated_only = true;
    config.allow_unprotected = true;
    return config;
}

}  // namespace

ZTEST(each_protection_level_carries_data_over_tcp_and_udp) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        for (const Protection protection : {Protection::Encrypted, Protection::Authenticated, Protection::None}) {
            Pair pair(allowing_everything(), allowing_everything());
            const auto peer = pair.open(transport, protection);
            ZCHECK(peer);
            const auto stats = pair.client.peer_stats(peer.value());
            ZCHECK(stats);
            ZCHECK(stats->protection == protection);
            const auto message = sample(900);
            for (int i = 0; i < 50; ++i) ZCHECK(pair.client.send_to(peer.value(), message, SendFlags::Reliable));
            ZCHECK(ztest::wait_until([&] { return pair.count() == 50; }));
            std::lock_guard lock(pair.mutex);
            for (const auto& got : pair.received) ZCHECK(got == message);
        }
    }
}

ZTEST(a_weaker_protection_needs_both_nodes_to_allow_it) {
    // The client cannot even ask without allowing it.
    {
        Node client;
        ZCHECK(client.start());
        ConnectOptions options;
        options.protection = Protection::None;
        ZCHECK_EQ(client.connect(loopback(9), options).error(), Error::InvalidArgument);
        options.protection = Protection::Authenticated;
        ZCHECK_EQ(client.connect(loopback(9), options).error(), Error::InvalidArgument);
    }
    // The server refuses it: the session is never established (no talking down, no fallback to encryption).
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        Pair pair(NodeConfig{}, allowing_everything());
        std::atomic<bool> failed{false};
        pair.client.on_error([&](const Endpoint&, Error) { failed = true; });
        ZCHECK(pair.server.start() && pair.client.start());
        ConnectOptions options;
        options.transport = transport;
        options.protection = Protection::None;
        const auto peer = pair.client.connect(loopback(pair.server.port()), options);
        ZCHECK(peer);
        std::this_thread::sleep_for(std::chrono::milliseconds(700));
        ZCHECK(!pair.client.peer_identity(peer.value()).has_value());
        ZCHECK_EQ(pair.server.peers().size(), static_cast<std::size_t>(0));
    }
    // The other way: a default client still reaches a permissive server, encrypted.
    Pair pair(allowing_everything(), NodeConfig{});
    const auto peer = pair.open(Transport::Udp, Protection::Encrypted);
    ZCHECK(peer);
    ZCHECK(pair.client.peer_stats(peer.value())->protection == Protection::Encrypted);
}

ZTEST(strict_security_refuses_weaker_protection_even_when_allowed) {
    NodeConfig strict = allowing_everything();
    strict.security_level = SecurityLevel::Strict;
    Node client(strict);
    ZCHECK(client.start());
    ConnectOptions options;
    options.protection = Protection::None;
    ZCHECK_EQ(client.connect(loopback(9), options).error(), Error::InvalidArgument);
}

// --- Pre-shared key --------------------------------------------------------------------------------------------------

namespace {

std::array<Byte, 32> key_of(Byte seed) {
    std::array<Byte, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<Byte>(seed + i);
    return key;
}

NodeConfig with_psk(const std::array<Byte, 32>& key) {
    NodeConfig config;
    config.pre_shared_key = key;
    return config;
}

// A connection that must not establish: nothing on the server, no identity on the client, after a while.
bool never_established(Pair& pair, Transport transport, const ConnectOptions& base = {}) {
    if (!pair.server.start() || !pair.client.start()) return false;
    ConnectOptions options = base;
    options.transport = transport;
    const auto peer = pair.client.connect(loopback(pair.server.port()), options);
    if (!peer) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(800));
    return !pair.client.peer_identity(peer.value()).has_value() && pair.server.peers().empty();
}

}  // namespace

ZTEST(a_pre_shared_key_changes_the_keys_and_both_ends_must_use_one) {
    const Identity a;
    const Identity b;
    const auto k1 = key_of(1);
    const auto k2 = key_of(2);
    const auto run = [&](const std::array<Byte, 32>* ip, const std::array<Byte, 32>* rp, SessionKeys* keys) {
        Handshake initiator(Handshake::Role::Initiator, a, supported_suites(), ip);
        Handshake responder(Handshake::Role::Responder, b, supported_suites(), rp);
        const auto init = initiator.init();
        const auto response = responder.respond(init);
        if (!response) return false;
        const auto finish = initiator.finish_initiator(response.value());
        if (!finish) return false;
        if (!responder.finish_responder(finish.value())) return false;
        *keys = initiator.keys();
        return std::equal(initiator.keys().send.begin(), initiator.keys().send.end(), responder.keys().receive.begin());
    };
    SessionKeys without{};
    SessionKeys with{};
    ZCHECK(run(nullptr, nullptr, &without));
    ZCHECK(run(&k1, &k1, &with));
    ZCHECK(without.send != with.send);  // the key is part of the derivation
    SessionKeys other{};
    ZCHECK(!run(&k1, &k2, &other));     // the ends derive different keys
    ZCHECK(!run(&k1, nullptr, &other)); // one end without a key: refused at once
    ZCHECK(!run(nullptr, &k1, &other));
}

ZTEST(nodes_with_the_same_pre_shared_key_talk_and_others_do_not) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        {
            Pair pair(with_psk(key_of(7)), with_psk(key_of(7)));
            const auto peer = pair.open(transport, Protection::Encrypted);
            ZCHECK(peer);
            const auto message = sample(500);
            ZCHECK(pair.client.send_to(peer.value(), message, SendFlags::Reliable));
            ZCHECK(ztest::wait_until([&] { return pair.count() == 1; }));
        }
        {
            Pair pair(with_psk(key_of(7)), with_psk(key_of(8)));  // a different key
            ZCHECK(never_established(pair, transport));
        }
        {
            Pair pair(with_psk(key_of(7)), NodeConfig{});  // the client has none
            ZCHECK(never_established(pair, transport));
        }
        {
            Pair pair(NodeConfig{}, with_psk(key_of(7)));  // the server has none
            ZCHECK(never_established(pair, transport));
        }
    }
}

ZTEST(a_pre_shared_key_can_be_given_to_one_connection_and_works_with_every_protection_level) {
    for (const Protection protection : {Protection::Encrypted, Protection::Authenticated, Protection::None}) {
        NodeConfig server = with_psk(key_of(3));
        server.allow_authenticated_only = true;
        server.allow_unprotected = true;
        NodeConfig client = allowing_everything();  // no node-wide key
        Pair pair(server, client);
        ZCHECK(pair.server.start() && pair.client.start());
        ConnectOptions options;
        options.transport = Transport::Udp;
        options.protection = protection;
        options.pre_shared_key = key_of(3);
        const auto peer = pair.client.connect(loopback(pair.server.port()), options);
        ZCHECK(peer);
        ZCHECK(ztest::wait_until([&] { return pair.client.peer_identity(peer.value()).has_value(); }));
        const auto message = sample(300);
        ZCHECK(pair.client.send_to(peer.value(), message, SendFlags::Reliable));
        ZCHECK(ztest::wait_until([&] { return pair.count() == 1; }));
        ZCHECK(pair.client.peer_stats(peer.value())->protection == protection);
    }
}

// --- Key policy: a key for every message ------------------------------------------------------------------------------

ZTEST(per_message_keys_seal_each_packet_with_a_key_of_its_own) {
    for (const CipherSuite suite : {CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm, CipherSuite::AuthOnly}) {
        if (!suite_available(suite)) continue;
        CipherState plain_state;
        CipherState per_message;
        plain_state.init(test_key(), suite, kRekeyShift, false);
        per_message.init(test_key(), suite, kRekeyShift, true);
        const auto data = sample(200);
        const std::array<Byte, 4> header{9, 8, 7, 6};
        std::vector<Byte> a(data.size());
        std::vector<Byte> b(data.size());
        std::array<Byte, kTagSize> tag_a{};
        std::array<Byte, kTagSize> tag_b{};
        plain_state.seal(5, header, data.data(), data.size(), a.data(), tag_a.data());
        per_message.seal(5, header, data.data(), data.size(), b.data(), tag_b.data());
        ZCHECK(tag_a != tag_b);  // not the epoch key
        std::vector<Byte> out(data.size());
        ZCHECK(per_message.open(5, header, b.data(), b.size(), tag_b.data(), out.data()));
        ZCHECK(out == data);
        ZCHECK(!plain_state.open(5, header, b.data(), b.size(), tag_b.data(), out.data()));  // the other mode's key fails
        ZCHECK(!per_message.open(6, header, b.data(), b.size(), tag_b.data(), out.data()));  // and so does another sequence
        b[10] ^= 1;
        ZCHECK(!per_message.open(5, header, b.data(), b.size(), tag_b.data(), out.data()));
    }
}

ZTEST(a_stream_can_renew_its_key_for_every_packet) {
    for (const bool per_message : {false, true}) {
        KeyPolicy policy;
        policy.shift = 0;  // every packet is an epoch
        policy.per_message = per_message;
        SendKeys tx;
        ReceiveKeys rx;
        tx.init(test_key(), CipherSuite::ChaCha20Poly1305, policy);
        rx.init(test_key(), CipherSuite::ChaCha20Poly1305, policy);
        for (int i = 0; i < 300; ++i) {
            const auto data = sample(10 + static_cast<std::size_t>(i));
            const std::array<Byte, 4> header{1, 2, 3, 4};
            const std::uint64_t sequence = tx.next_sequence(1);
            std::vector<Byte> wire(data.size());
            std::array<Byte, kTagSize> tag{};
            tx.seal(sequence, header, data.data(), data.size(), wire.data(), tag.data());
            std::vector<Byte> out(data.size());
            ZCHECK(rx.open(sequence, header, wire.data(), wire.size(), tag.data(), out.data(), true));
            ZCHECK(out == data);
        }
        ZCHECK(tx.epoch() >= 299);
    }
}

ZTEST(a_key_policy_travels_in_the_handshake_and_cannot_be_changed_on_the_way) {
    const Identity a;
    const Identity b;
    KeyPolicy policy;
    policy.per_message = true;
    policy.shift = 12;
    Handshake initiator(Handshake::Role::Initiator, a, supported_suites(), nullptr, policy);
    Handshake responder(Handshake::Role::Responder, b);
    auto init = initiator.init();
    const auto response = responder.respond(init);
    ZCHECK(response);
    ZCHECK(responder.key_policy() == policy);
    ZCHECK(initiator.finish_initiator(response.value()));

    // A different policy in the init: the two ends derive other keys and signatures, so it cannot end well.
    Handshake initiator2(Handshake::Role::Initiator, a, supported_suites(), nullptr, policy);
    Handshake responder2(Handshake::Role::Responder, b);
    auto init2 = initiator2.init();
    init2[33] = 0;  // the attacker asks for the default
    const auto response2 = responder2.respond(init2);
    ZCHECK(response2);
    ZCHECK(!initiator2.finish_initiator(response2.value()));
}

ZTEST(per_message_keys_and_fast_rekeying_work_over_tcp_and_udp) {
    struct Case {
        Transport transport;
        std::uint64_t rekey_after;
        bool per_message;
        std::uint64_t min_updates;
    };
    const Case cases[] = {
        {Transport::Tcp, 1, true, 1500},     // a new epoch key for every packet, and a key per message
        {Transport::Tcp, 0, true, 0},
        {Transport::Udp, 512, true, 2},
        {Transport::Udp, 512, false, 2},
    };
    for (const Case& c : cases) {
        NodeConfig lossy;
        lossy.udp_loss_simulation = c.transport == Transport::Udp ? 0.03 : 0.0;
        lossy.network.latency = std::chrono::microseconds(200);
        lossy.network.reorder = c.transport == Transport::Udp ? 0.03 : 0.0;
        lossy.network.reorder_delay = std::chrono::milliseconds(1);
        Pair pair(NodeConfig{}, lossy);
        ZCHECK(pair.server.start() && pair.client.start());
        ConnectOptions options;
        options.transport = c.transport;
        options.per_message_keys = c.per_message;
        options.rekey_after_packets = c.rekey_after;
        const auto peer = pair.client.connect(loopback(pair.server.port()), options);
        ZCHECK(peer);
        ZCHECK(ztest::wait_until([&] { return pair.client.peer_identity(peer.value()).has_value() && pair.server.peers().size() == 1; }));
        constexpr std::size_t kCount = 2000;
        for (std::size_t i = 0; i < kCount; ++i) {
            auto message = sample(100 + i % 700);
            message[0] = static_cast<Byte>(i);
            message[1] = static_cast<Byte>(i >> 8);
            while (true) {
                const auto r = pair.client.send_to(peer.value(), message, SendFlags::Reliable);
                if (r) break;
                ZCHECK_EQ(r.error(), Error::WouldBlock);
                std::this_thread::yield();
            }
        }
        ZCHECK(ztest::wait_until([&] { return pair.count() == kCount; }, std::chrono::seconds(30)));
        {
            std::lock_guard lock(pair.mutex);
            for (std::size_t i = 0; i < kCount; ++i) {
                auto expected = sample(100 + i % 700);
                expected[0] = static_cast<Byte>(i);
                expected[1] = static_cast<Byte>(i >> 8);
                ZCHECK(pair.received[i] == expected);
            }
        }
        ZCHECK(pair.client.stats().key_updates >= c.min_updates);
        ZCHECK_EQ(pair.server.stats().decryption_failures, static_cast<std::uint64_t>(0));
    }
}

ZTEST(a_datagram_session_cannot_renew_keys_faster_than_its_replay_window) {
    Node client;
    ZCHECK(client.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    options.rekey_after_packets = 100;  // below 512
    ZCHECK_EQ(client.connect(loopback(9), options).error(), Error::InvalidArgument);
    options.transport = Transport::Tcp;
    options.rekey_after_packets = 1;    // a stream may
    ZCHECK(client.connect(loopback(9), options));
}

// --- Rotation by time, and the fluent form --------------------------------------------------------------------------

ZTEST(the_sending_key_rotates_by_time_and_the_other_end_follows) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        for (const bool per_message : {false, true}) {
            Pair pair(NodeConfig{}, NodeConfig{});
            ZCHECK(pair.server.start() && pair.client.start());
            ConnectOptions options = Security::encrypted();
            options.transport = transport;
            options.rotate_every(std::chrono::milliseconds(40));
            if (per_message) options.key_per_message();
            const auto peer = pair.client.connect(loopback(pair.server.port()), options);
            ZCHECK(peer);
            ZCHECK(ztest::wait_until([&] { return pair.client.peer_identity(peer.value()).has_value() && pair.server.peers().size() == 1; }));
            constexpr std::size_t kRounds = 8;
            for (std::size_t round = 0; round < kRounds; ++round) {
                for (std::size_t i = 0; i < 20; ++i) {
                    auto message = sample(200 + i);
                    message[0] = static_cast<Byte>(round);
                    message[1] = static_cast<Byte>(i);
                    ZCHECK(pair.client.send_to(peer.value(), message, SendFlags::Reliable));
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(60));  // past the interval: the next burst has a new key
            }
            ZCHECK(ztest::wait_until([&] { return pair.count() == kRounds * 20; }, std::chrono::seconds(10)));
            std::lock_guard lock(pair.mutex);
            for (std::size_t n = 0; n < pair.received.size(); ++n) {
                auto expected = sample(200 + n % 20);
                expected[0] = static_cast<Byte>(n / 20);
                expected[1] = static_cast<Byte>(n % 20);
                ZCHECK(pair.received[n] == expected);
            }
            ZCHECK(pair.client.stats().key_updates >= kRounds - 1);
            ZCHECK_EQ(pair.server.stats().decryption_failures, static_cast<std::uint64_t>(0));
        }
    }
}

ZTEST(a_node_wide_rotation_interval_applies_to_what_it_sends) {
    NodeConfig server;
    server.rekey_interval = std::chrono::milliseconds(30);
    Pair pair(server, NodeConfig{});
    ZCHECK(pair.server.start() && pair.client.start());
    std::atomic<int> got{0};
    pair.client.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++got; });
    ConnectOptions options;
    options.transport = Transport::Udp;
    const auto peer = pair.client.connect(loopback(pair.server.port()), options);
    ZCHECK(peer);
    ZCHECK(ztest::wait_until([&] { return pair.server.peers().size() == 1; }));
    const PeerHandle back = pair.server.peers()[0];
    for (int round = 0; round < 5; ++round) {
        ZCHECK(pair.server.send_to(back, sample(100), SendFlags::Reliable));
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    ZCHECK(ztest::wait_until([&] { return got.load() == 5; }));
    ZCHECK(pair.server.stats().key_updates >= 4);
}

ZTEST(the_fluent_security_form_builds_the_same_options) {
    const auto key = key_of(1);
    const ConnectOptions options = Security::shared_key(key).key_per_message().rotate_every(1024).udp();
    ZCHECK(options.transport == Transport::Udp);
    ZCHECK(options.pre_shared_key == key);
    ZCHECK(options.per_message_keys);
    ZCHECK_EQ(options.rekey_after_packets, static_cast<std::uint64_t>(1024));
    ZCHECK(Security::unprotected().protection == Protection::None);
    ZCHECK(Security::authenticated().protection == Protection::Authenticated);
    ZCHECK(Security::encrypted().protection == Protection::Encrypted);
    ZCHECK_EQ(Security::encrypted().rotate_every(std::chrono::seconds(2)).rekey_interval.count(), static_cast<long long>(2000));
}
