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
        {Transport::Udp, 512, true, 1},
        {Transport::Udp, 512, false, 1},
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

// ---- Fresh key exchange inside a session ---------------------------------------------------------------------------

ZTEST(keys_of_a_fresh_exchange_open_what_the_new_sender_seals_and_nothing_older) {
    SendKeys tx;
    ReceiveKeys rx;
    const KeyPolicy policy{12, false};
    tx.init(test_key(), CipherSuite::ChaCha20Poly1305, policy);
    rx.init(test_key(), CipherSuite::ChaCha20Poly1305, policy);

    const auto data = sample(64);
    const std::array<Byte, 12> header{};
    std::vector<Byte> wire(data.size()), out(data.size());
    std::array<Byte, kTagSize> tag{};
    for (int i = 0; i < 10; ++i) {
        const auto sequence = tx.next_sequence();
        tx.seal(sequence, header, data.data(), data.size(), wire.data(), tag.data());
        ZCHECK(rx.open(sequence, header, wire.data(), wire.size(), tag.data(), out.data(), false));
    }

    // Fresh keys from a later sequence on: unrelated to the old ones, and the numbers in between are skipped.
    auto fresh = test_key();
    fresh[5] ^= 0x55;
    const std::uint64_t from = tx.counter() + 5000;
    tx.renew(fresh, from);
    const auto sequence = tx.next_sequence();
    ZCHECK_EQ(sequence, from);
    tx.seal(sequence, header, data.data(), data.size(), wire.data(), tag.data());
    ZCHECK(!rx.open(sequence, header, wire.data(), wire.size(), tag.data(), out.data(), false));  // old keys: nothing

    ReceiveKeys next;
    next.init(fresh, CipherSuite::ChaCha20Poly1305, policy, from);
    ZCHECK(next.open(sequence, header, wire.data(), wire.size(), tag.data(), out.data(), false));
    ZCHECK(out == data);
    // The ratchet goes on inside the new keys, and a receiver that starts at the announced sequence follows it.
    for (int i = 0; i < 3 * 4096; ++i) {
        const auto s = tx.next_sequence();
        tx.seal(s, header, data.data(), data.size(), wire.data(), tag.data());
        ZCHECK(next.open(s, header, wire.data(), wire.size(), tag.data(), out.data(), false));
    }

    // A counter that went past the announced sequence before the switch still works: the chain starts at the announced
    // one, and the receiver, which starts there, reaches the sender's epoch.
    SendKeys late;
    late.init(test_key(), CipherSuite::ChaCha20Poly1305, policy);
    for (int i = 0; i < 6000; ++i) late.next_sequence();
    const std::uint64_t announced = 2000;
    late.renew(fresh, announced);
    ReceiveKeys follower;
    follower.init(fresh, CipherSuite::ChaCha20Poly1305, policy, announced);
    const auto behind = late.next_sequence();
    ZCHECK_EQ(behind, 6000u);
    late.seal(behind, header, data.data(), data.size(), wire.data(), tag.data());
    ZCHECK(follower.open(behind, header, wire.data(), wire.size(), tag.data(), out.data(), false));

    // A frame reserved before the switch and sealed after it keeps the key of its own sequence.
    SendKeys old;
    old.init(test_key(), CipherSuite::ChaCha20Poly1305, policy);
    const auto before = old.next_sequence();
    old.renew(fresh, old.counter() + 10);
    old.keys_for(before).seal(before, header, data.data(), data.size(), wire.data(), tag.data());
    ReceiveKeys again;
    again.init(test_key(), CipherSuite::ChaCha20Poly1305, policy);
    ZCHECK(again.open(before, header, wire.data(), wire.size(), tag.data(), out.data(), false));
}

ZTEST(a_fresh_key_exchange_agrees_on_keys_and_only_the_right_identities_can_run_it) {
    const Identity alice, bob, mallory;
    Rekey initiator(Handshake::Role::Initiator, alice, bob.public_key(), 2);
    Rekey responder(Handshake::Role::Responder, bob, alice.public_key(), 2);
    const auto init = initiator.init();
    const auto reply = responder.respond(init);
    ZCHECK(reply);
    ZCHECK(initiator.finish(*reply));
    ZCHECK(initiator.keys().send == responder.keys().receive);
    ZCHECK(initiator.keys().receive == responder.keys().send);
    ZCHECK(initiator.keys().send != initiator.keys().receive);

    // Another exchange gives other keys.
    Rekey other(Handshake::Role::Initiator, alice, bob.public_key(), 2);
    Rekey other_responder(Handshake::Role::Responder, bob, alice.public_key(), 2);
    ZCHECK(other_responder.respond(other.init()));
    ZCHECK(other_responder.keys().receive != responder.keys().receive);

    // An init not signed by the peer's identity is refused, and so is a changed one, or a reply for another exchange.
    Rekey stranger(Handshake::Role::Initiator, mallory, bob.public_key(), 2);
    Rekey target(Handshake::Role::Responder, bob, alice.public_key(), 2);
    ZCHECK(!target.respond(stranger.init()));
    auto altered = init;
    altered[10] ^= 1;
    Rekey victim(Handshake::Role::Responder, bob, alice.public_key(), 2);
    ZCHECK(!victim.respond(altered));
    Rekey wrong_generation(Handshake::Role::Responder, bob, alice.public_key(), 3);
    ZCHECK(!wrong_generation.respond(init));
    Rekey fresh_initiator(Handshake::Role::Initiator, alice, bob.public_key(), 2);
    ZCHECK(!fresh_initiator.finish(*reply));
}

namespace {

struct Traffic {
    Traffic(Pair& pair, PeerHandle peer) : pair_(pair), peer_(peer) {}
    // Sends `count` numbered, reliable messages and returns once they are queued.
    void send(std::size_t count) {
        for (std::size_t i = 0; i < count; ++i, ++sent) {
            auto message = sample(100 + sent % 500);
            message[0] = static_cast<Byte>(sent);
            message[1] = static_cast<Byte>(sent >> 8);
            while (true) {
                const auto r = pair_.client.send_to(peer_, message, SendFlags::Reliable);
                if (r) break;
                std::this_thread::yield();
            }
        }
    }
    bool intact() {
        if (!ztest::wait_until([&] { return pair_.count() == sent; }, std::chrono::seconds(30))) return false;
        std::lock_guard lock(pair_.mutex);
        for (std::size_t i = 0; i < sent; ++i) {
            auto expected = sample(100 + i % 500);
            expected[0] = static_cast<Byte>(i);
            expected[1] = static_cast<Byte>(i >> 8);
            if (pair_.received[i] != expected) return false;
        }
        return true;
    }
    Pair& pair_;
    PeerHandle peer_;
    std::size_t sent = 0;
};

}  // namespace

ZTEST(a_session_runs_fresh_key_exchanges_while_traffic_flows) {
    struct Case {
        Transport transport;
        bool per_message;
        double loss;
        std::uint64_t rekey_after;
    };
    const Case cases[] = {
        {Transport::Tcp, false, 0.0, 0},
        {Transport::Tcp, true, 0.0, 1},       // a key per packet, and fresh exchanges on top
        {Transport::Udp, false, 0.0, 0},
        {Transport::Udp, true, 0.03, 512},    // loss and reordering: the exchange and the switch survive them
        {Transport::Udp, false, 0.05, 0},
    };
    for (const Case& c : cases) {
        NodeConfig lossy;
        lossy.udp_loss_simulation = c.loss;
        lossy.network.latency = std::chrono::microseconds(300);
        lossy.network.reorder = c.loss > 0 ? 0.03 : 0.0;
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
        const PeerHandle server_side = pair.server.peers().front();

        Traffic traffic(pair, peer.value());
        constexpr unsigned kExchanges = 6;  // more than the four generation numbers: they wrap
        for (unsigned round = 1; round <= kExchanges; ++round) {
            traffic.send(150);
            // From the connecting end on even rounds, from the other end (which asks) on odd ones.
            ZCHECK(round % 2 == 0 ? pair.client.rekey(peer.value()) : pair.server.rekey(server_side));
            traffic.send(150);
            ZCHECK(ztest::wait_until([&] { return pair.client.stats().key_exchanges == round; }, std::chrono::seconds(20)));
            ZCHECK(ztest::wait_until([&] { return pair.server.peer_stats(server_side).value().key_exchanges == round; }, std::chrono::seconds(20)));
        }
        traffic.send(300);
        ZCHECK(traffic.intact());
        ZCHECK_EQ(pair.client.peer_stats(peer.value()).value().key_exchanges, static_cast<std::uint64_t>(kExchanges));
        ZCHECK_EQ(pair.client.stats().key_exchange_failures, static_cast<std::uint64_t>(0));
        ZCHECK_EQ(pair.server.stats().key_exchange_failures, static_cast<std::uint64_t>(0));
        ZCHECK_EQ(pair.server.stats().decryption_failures, static_cast<std::uint64_t>(0));
        ZCHECK_EQ(pair.client.stats().decryption_failures, static_cast<std::uint64_t>(0));
    }
}

ZTEST(fresh_keys_every_renews_the_keys_on_a_timer_in_both_directions) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        Pair pair(NodeConfig{}, NodeConfig{});
        std::atomic<std::size_t> to_client{0};
        pair.client.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++to_client; });
        ZCHECK(pair.server.start() && pair.client.start());
        ConnectOptions options = Security::encrypted();
        options.transport = transport;
        options.fresh_keys_every(std::chrono::milliseconds(80));
        const auto peer = pair.client.connect(loopback(pair.server.port()), options);
        ZCHECK(peer);
        ZCHECK(ztest::wait_until([&] { return pair.client.peer_identity(peer.value()).has_value() && pair.server.peers().size() == 1; }));
        const PeerHandle server_side = pair.server.peers().front();
        Traffic traffic(pair, peer.value());
        std::size_t back = 0;
        const auto stop = std::chrono::steady_clock::now() + std::chrono::milliseconds(900);
        while (std::chrono::steady_clock::now() < stop) {
            traffic.send(10);
            ZCHECK(pair.server.send_to(server_side, sample(80), SendFlags::Reliable));
            ++back;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        ZCHECK(pair.client.stats().key_exchanges >= 4);
        ZCHECK(traffic.intact());
        ZCHECK(ztest::wait_until([&] { return to_client == back; }, std::chrono::seconds(10)));
        ZCHECK_EQ(pair.server.stats().decryption_failures, static_cast<std::uint64_t>(0));
        ZCHECK_EQ(pair.client.stats().decryption_failures, static_cast<std::uint64_t>(0));
    }
}

ZTEST(a_session_without_protection_has_no_keys_to_renew) {
    Pair pair(allowing_everything(), allowing_everything());
    const auto peer = pair.open(Transport::Udp, Protection::None);
    ZCHECK(peer);
    const auto result = pair.client.rekey(peer.value());
    ZCHECK(!result);
    ZCHECK_EQ(result.error(), Error::InvalidArgument);
    ZCHECK(!pair.client.rekey(PeerHandle{9999}));

    // Authenticated sessions renew their MAC keys the same way.
    Pair mac(allowing_everything(), allowing_everything());
    const auto authenticated = mac.open(Transport::Tcp, Protection::Authenticated);
    ZCHECK(authenticated);
    ZCHECK(mac.client.rekey(authenticated.value()));
    ZCHECK(ztest::wait_until([&] { return mac.client.stats().key_exchanges == 1; }, std::chrono::seconds(10)));
}

// ---- Session resumption ---------------------------------------------------------------------------------------------

namespace {

struct ResumeListener {
    std::atomic<int> connected{0};
    std::atomic<int> received{0};
    Node node;
    explicit ResumeListener(NodeConfig config) : node(std::move(config)) {
        node.on_peer_connected([this](PeerHandle) { ++connected; });
        node.on_message([this](PeerHandle, std::span<const Byte>, MessageInfo) { ++received; });
        ZCHECK(node.start());
    }
    ~ResumeListener() { node.stop(); }
};

template <class Condition>
bool resume_eventually(Condition&& condition) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
    while (!condition()) {
        if (std::chrono::steady_clock::now() > deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return true;
}

// One connection from client to port: established, a message through, then closed on both sides.
void resume_connect_once(ResumeListener& client, ResumeListener& server, std::uint16_t port, Transport transport) {
    const int connected = server.connected;
    const int client_connected = client.connected;
    const int received = server.received;
    ConnectOptions options;
    options.transport = transport;
    const auto peer = client.node.connect(loopback(port), options);
    ZCHECK(peer);
    ZCHECK(resume_eventually([&] { return client.connected > client_connected; }));
    const std::array<Byte, 3> message{1, 2, 3};
    ZCHECK(client.node.send_to(peer.value(), message, SendFlags::Reliable));
    ZCHECK(resume_eventually([&] { return server.connected > connected && server.received > received; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(150));  // the ticket follows the handshake
    client.node.disconnect(peer.value());
    ZCHECK(resume_eventually([&] { return client.node.peers().empty() && server.node.peers().empty(); }));
}

NodeConfig resumable() {
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    config.session_resumption = true;
    return config;
}

}  // namespace

ZTEST(a_ticket_opens_once_and_only_unaltered_and_in_time) {
    TicketKeeper keeper;
    TicketKeeper other;
    Handshake::Secret secret{};
    secret.fill(7);
    const Identity alice;
    const auto now = TicketKeeper::Clock::now();
    const auto ticket = keeper.issue(secret, alice.public_key(), now + std::chrono::seconds(10));

    const auto contents = keeper.read(ticket.data(), now);
    ZCHECK(contents.has_value());
    ZCHECK(contents->secret == secret);
    ZCHECK(contents->initiator == alice.public_key());
    ZCHECK(!other.read(ticket.data(), now).has_value());
    ZCHECK(!keeper.read(ticket.data(), now + std::chrono::seconds(11)).has_value());
    for (std::size_t i = 0; i < ticket.size(); ++i) {
        auto altered = ticket;
        altered[i] ^= 1;
        ZCHECK(!keeper.read(altered.data(), now).has_value());
    }
    ZCHECK(keeper.spend(*contents, now));
    ZCHECK(!keeper.spend(*contents, now));
}

ZTEST(a_resumption_needs_the_secret_and_notices_any_change) {
    Handshake::Secret secret{};
    secret.fill(9);
    Handshake::Secret wrong = secret;
    wrong[0] ^= 1;
    TicketKeeper keeper;
    const auto ticket = keeper.issue(secret, Identity().public_key(), TicketKeeper::Clock::now() + std::chrono::hours(1));
    const auto suites = supported_suites();

    Resumption client(secret, ticket, suites, {});
    Resumption server(secret);
    const auto response = server.respond(client.init(), suites);
    ZCHECK(response);
    ZCHECK(client.finish(response.value()));
    ZCHECK(client.keys().send == server.keys().receive);
    ZCHECK(client.keys().receive == server.keys().send);
    ZCHECK(client.next_secret() == server.next_secret());
    ZCHECK(client.next_secret() != secret);

    Resumption stranger(wrong);
    ZCHECK(!stranger.respond(client.init(), suites));
    for (std::size_t i = 0; i < Resumption::kInitSize; ++i) {
        auto altered = client.init();
        altered[i] ^= 1;
        Resumption again(secret);
        ZCHECK(!again.respond(altered, suites));
    }
    for (std::size_t i = 0; i < Resumption::kResponseSize; ++i) {
        Resumption victim(secret, ticket, suites, {});
        Resumption honest(secret);
        auto answer = honest.respond(victim.init(), suites);
        ZCHECK(answer);
        answer.value()[i] ^= 1;
        ZCHECK(!victim.finish(answer.value()));
    }
    // Same secret, same ticket, another run: fresh ephemeral keys give other session keys.
    Resumption client2(secret, ticket, suites, {});
    Resumption server2(secret);
    const auto response2 = server2.respond(client2.init(), suites);
    ZCHECK(response2);
    ZCHECK(client2.finish(response2.value()));
    ZCHECK(client2.keys().send != client.keys().send);
}

ZTEST(a_second_connection_resumes_and_so_does_the_third_on_both_transports) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        ResumeListener server(resumable());
        ResumeListener client(resumable());
        resume_connect_once(client, server, server.node.port(), transport);
        ZCHECK_EQ(server.node.stats().sessions_resumed, std::uint64_t{0});
        resume_connect_once(client, server, server.node.port(), transport);
        ZCHECK_EQ(server.node.stats().sessions_resumed, std::uint64_t{1});
        ZCHECK_EQ(client.node.stats().sessions_resumed, std::uint64_t{1});
        resume_connect_once(client, server, server.node.port(), transport);  // a resumed session hands out a ticket too
        ZCHECK_EQ(server.node.stats().sessions_resumed, std::uint64_t{2});
    }
}

ZTEST(nothing_is_resumed_unless_both_ends_ask_for_it) {
    NodeConfig plain;
    plain.bind_address = "127.0.0.1";
    for (const bool server_on : {false, true}) {
        ResumeListener server(server_on ? resumable() : plain);
        ResumeListener client(server_on ? plain : resumable());
        resume_connect_once(client, server, server.node.port(), Transport::Tcp);
        resume_connect_once(client, server, server.node.port(), Transport::Tcp);
        ZCHECK_EQ(server.node.stats().sessions_resumed, std::uint64_t{0});
        ZCHECK_EQ(client.node.stats().sessions_resumed, std::uint64_t{0});
    }
}

ZTEST(a_restarted_server_refuses_the_ticket_and_the_full_handshake_takes_over) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        ResumeListener client(resumable());
        auto config = resumable();
        config.identity.emplace();
        std::uint16_t port = 0;
        {
            ResumeListener server(config);
            port = server.node.port();
            resume_connect_once(client, server, port, transport);
        }
        config.port = port;
        ResumeListener restarted(config);
        resume_connect_once(client, restarted, port, transport);
        ZCHECK_EQ(restarted.node.stats().sessions_resumed, std::uint64_t{0});
        ZCHECK_EQ(client.node.stats().sessions_resumed, std::uint64_t{0});
    }
}

ZTEST(a_ticket_does_not_bring_back_a_peer_that_is_no_longer_trusted) {
    std::atomic<bool> welcome{true};
    ResumeListener server(resumable());
    server.node.on_authenticate([&](const PublicKey&, const Endpoint&) { return welcome.load(); });
    ResumeListener client(resumable());
    resume_connect_once(client, server, server.node.port(), Transport::Tcp);
    welcome = false;
    const int before = server.connected;
    ConnectOptions options;
    options.transport = Transport::Tcp;
    ZCHECK(client.node.connect(loopback(server.node.port()), options));
    ZCHECK(resume_eventually([&] { return client.node.peers().empty() && server.node.peers().empty(); }));
    ZCHECK_EQ(server.connected.load(), before);
    ZCHECK_EQ(server.node.stats().sessions_resumed, std::uint64_t{0});
}
