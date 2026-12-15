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
