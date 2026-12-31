// Relay server and Node::connect_via_relay (roadmap F2).

#include <atomic>
#include <chrono>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "platform/net.hpp"
#include "relay_wire.hpp"
#include "test.hpp"
#include "zephyr/relay.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
namespace wire = zephyr::relay_wire;
using namespace std::chrono_literals;

namespace {

using ServerClock = RelayServer::Clock;

Endpoint address(Byte last, std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {203, 0, 113, last};
    endpoint.port = port;
    return endpoint;
}

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

NodeConfig local_config() {
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    config.relay_registration_timeout = 3s;
    return config;
}

std::vector<RelayDatagram> feed(RelayServer& server, const std::vector<Byte>& packet, const Endpoint& from,
                                ServerClock::time_point now) {
    std::vector<RelayDatagram> out;
    server.handle(BufferView(packet.data(), packet.size()), from, now, out);
    return out;
}

wire::Cookie cookie_of(const RelayDatagram& challenge) {
    ZCHECK(wire::is_relay(challenge.data.data(), challenge.data.size()));
    ZCHECK(wire::kind_of(challenge.data.data()) == wire::Kind::Challenge);
    ZCHECK_EQ(challenge.data.size(), wire::kHeader + wire::kCookieSize);
    wire::Cookie cookie{};
    std::copy(challenge.data.begin() + wire::kHeader, challenge.data.end(), cookie.begin());
    return cookie;
}

// The challenge round trip, then the registration. Returns the server's answer to the second Register.
std::vector<RelayDatagram> register_client(RelayServer& server, const Identity& identity, const Endpoint& from,
                                           ServerClock::time_point now) {
    const auto first = feed(server, wire::encode_register(identity, wire::Cookie{}), from, now);
    ZCHECK_EQ(first.size(), 1u);
    ZCHECK(first[0].to == from);
    return feed(server, wire::encode_register(identity, cookie_of(first[0])), from, now);
}

bool is_kind(const RelayDatagram& datagram, wire::Kind kind) {
    return wire::is_relay(datagram.data.data(), datagram.data.size()) && wire::kind_of(datagram.data.data()) == kind;
}

}  // namespace

ZTEST(relay_server_registers_clients_and_forwards_data_between_them) {
    RelayServer server;
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    const Endpoint at_alice = address(1, 40001);
    const Endpoint at_bob = address(2, 50002);

    const auto answer_a = register_client(server, alice, at_alice, t0);
    ZCHECK_EQ(answer_a.size(), 1u);
    ZCHECK(is_kind(answer_a[0], wire::Kind::Registered));
    ZCHECK(register_client(server, bob, at_bob, t0).size() == 1);
    ZCHECK_EQ(server.clients(), 2u);

    // Alice -> Bob: the relay names the source key and keeps the size.
    const std::vector<Byte> payload = {1, 2, 3, 4, 5, 6, 7, 8};
    const auto packet = wire::encode_data(bob.public_key(), payload.data(), payload.size());
    const auto out = feed(server, packet, at_alice, t0 + 1s);
    ZCHECK_EQ(out.size(), 1u);
    ZCHECK(out[0].to == at_bob);
    ZCHECK_EQ(out[0].data.size(), packet.size());
    ZCHECK(is_kind(out[0], wire::Kind::Data));
    ZCHECK(std::equal(out[0].data.begin() + wire::kHeader, out[0].data.begin() + wire::kDataHeader,
                      alice.public_key().begin()));
    ZCHECK(std::equal(out[0].data.begin() + wire::kDataHeader, out[0].data.end(), payload.begin()));
    ZCHECK_EQ(server.stats().forwarded, 1u);
    ZCHECK_EQ(server.stats().forwarded_bytes, payload.size());

    // And back.
    const auto back = feed(server, wire::encode_data(alice.public_key(), payload.data(), payload.size()), at_bob, t0 + 2s);
    ZCHECK_EQ(back.size(), 1u);
    ZCHECK(back[0].to == at_alice);
}

ZTEST(relay_server_answers_unverified_sources_with_a_smaller_challenge_only) {
    RelayServer server;
    const Identity alice;
    const auto request = wire::encode_register(alice, wire::Cookie{});
    const auto out = feed(server, request, address(1, 1), ServerClock::now());
    ZCHECK_EQ(out.size(), 1u);
    ZCHECK(is_kind(out[0], wire::Kind::Challenge));
    ZCHECK(out[0].data.size() < request.size());
    ZCHECK_EQ(server.clients(), 0u);  // nothing was created
    ZCHECK_EQ(server.stats().challenges, 1u);
}

// A hostile relay asks the real one for a cookie under its client's key, has the client sign it, and passes the result on:
// the signature names the hostile relay's address, so the real one refuses it.
ZTEST(relay_server_refuses_a_registration_signed_for_another_relay) {
    RelayConfig config;
    config.public_addresses = {address(100, 9400), loopback(9400)};
    RelayServer server(config);
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Endpoint hostile = address(66, 9400);
    const auto challenge = feed(server, wire::encode_register(alice, wire::Cookie{}, hostile), hostile, t0);
    ZCHECK_EQ(challenge.size(), 1u);
    const auto cookie = cookie_of(challenge[0]);
    const auto relayed = wire::encode_register(alice, cookie, hostile);
    ZCHECK(feed(server, relayed, hostile, t0).empty());
    ZCHECK_EQ(server.stats().wrong_server, 1u);

    auto rewritten = relayed;  // naming the real relay instead breaks the signature
    const auto real = wire::server_bytes(config.public_addresses[0]);
    std::copy(real.begin(), real.end(), rewritten.begin() + wire::kHeader + wire::kCookieSize + wire::kKeySize);
    ZCHECK(feed(server, rewritten, hostile, t0).empty());
    ZCHECK_EQ(server.stats().bad_signature, 1u);
    ZCHECK_EQ(server.clients(), 0u);

    for (const Endpoint& own : config.public_addresses) {
        ZCHECK_EQ(feed(server, wire::encode_register(alice, cookie, own), hostile, t0).size(), 1u);
    }
    ZCHECK_EQ(server.clients(), 1u);
}

ZTEST(relay_server_refuses_forged_and_stolen_registrations) {
    RelayServer server;
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    const Identity mallory;
    const Endpoint at_alice = address(1, 40001);
    const Endpoint at_mallory = address(3, 60003);
    ZCHECK(register_client(server, alice, at_alice, t0).size() == 1);

    // Mallory obtains a valid cookie for alice's key at her own address (anyone can), then signs with her own key:
    // the signature does not match the key she claims, so nothing is registered or moved.
    const auto challenge = feed(server, wire::encode_register(alice, wire::Cookie{}), at_mallory, t0 + 1s);
    ZCHECK_EQ(challenge.size(), 1u);
    auto forged = wire::encode_register(mallory, cookie_of(challenge[0]));
    std::copy(alice.public_key().begin(), alice.public_key().end(), forged.begin() + wire::kHeader + wire::kCookieSize);
    ZCHECK(feed(server, forged, at_mallory, t0 + 1s).empty());
    ZCHECK_EQ(server.stats().bad_signature, 1u);
    ZCHECK_EQ(server.clients(), 1u);

    // Alice's traffic still goes to her own address.
    ZCHECK(register_client(server, bob, address(2, 50002), t0 + 2s).size() == 1);
    const std::vector<Byte> payload = {9};
    const auto out = feed(server, wire::encode_data(alice.public_key(), payload.data(), 1), address(2, 50002), t0 + 3s);
    ZCHECK_EQ(out.size(), 1u);
    ZCHECK(out[0].to == at_alice);
}

ZTEST(relay_server_drops_data_from_unregistered_sources_and_for_unknown_destinations) {
    RelayServer server;
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity nobody;
    const Endpoint at_alice = address(1, 40001);
    ZCHECK(register_client(server, alice, at_alice, t0).size() == 1);
    const std::vector<Byte> payload = {1, 2, 3};

    // Registered source, unknown destination.
    ZCHECK(feed(server, wire::encode_data(nobody.public_key(), payload.data(), 3), at_alice, t0 + 1s).empty());
    ZCHECK_EQ(server.stats().unknown_destination, 1u);
    // Unregistered source (a spoofed address, for instance), known destination.
    // It is told so, with a datagram smaller than the one it sent (no amplification).
    const auto spoofed_data = wire::encode_data(alice.public_key(), payload.data(), 3);
    const auto told = feed(server, spoofed_data, address(9, 9), t0 + 1s);
    ZCHECK_EQ(told.size(), 1u);
    ZCHECK(told[0].to == address(9, 9));
    ZCHECK_EQ(told[0].data.size(), wire::kHeader);
    ZCHECK(told[0].data.size() < spoofed_data.size());
    ZCHECK(wire::kind_of(told[0].data.data()) == wire::Kind::Unregistered);
    ZCHECK_EQ(server.stats().unregistered_source, 1u);
    // Malformed: no payload, payload too big, not a relay message.
    ZCHECK(feed(server, wire::encode_data(alice.public_key(), payload.data(), 0), at_alice, t0 + 1s).empty());
    const std::vector<Byte> huge(wire::kMaxPayload + 1, 7);
    ZCHECK(feed(server, wire::encode_data(alice.public_key(), huge.data(), huge.size()), at_alice, t0 + 1s).empty());
    ZCHECK(feed(server, std::vector<Byte>{'x', 'y', 'z', 0, 1, 2}, at_alice, t0 + 1s).empty());
    ZCHECK_EQ(server.stats().malformed, 3u);
    ZCHECK_EQ(server.stats().forwarded, 0u);
}

ZTEST(relay_server_expires_registrations_and_forgets_everything) {
    RelayConfig config;
    config.client_ttl = 10s;
    RelayServer server(config);
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    ZCHECK(register_client(server, alice, address(1, 1), t0).size() == 1);
    ZCHECK(register_client(server, bob, address(2, 2), t0).size() == 1);
    const std::vector<Byte> payload = {1};

    // Alice refreshes, Bob does not.
    ZCHECK(register_client(server, alice, address(1, 1), t0 + 8s).size() == 1);
    ZCHECK_EQ(server.stats().refreshed, 1u);
    server.expire(t0 + 12s);
    ZCHECK_EQ(server.clients(), 1u);
    ZCHECK_EQ(server.stats().expired, 1u);
    ZCHECK(feed(server, wire::encode_data(bob.public_key(), payload.data(), 1), address(1, 1), t0 + 13s).empty());
    // Bob's registration expired: he is told, and his data goes nowhere.
    const auto bob_told = feed(server, wire::encode_data(alice.public_key(), payload.data(), 1), address(2, 2), t0 + 13s);
    ZCHECK_EQ(bob_told.size(), 1u);
    ZCHECK(wire::kind_of(bob_told[0].data.data()) == wire::Kind::Unregistered);

    server.expire(t0 + 5min);
    ZCHECK_EQ(server.clients(), 0u);
    ZCHECK_EQ(server.state_entries(), 0u);
}

ZTEST(relay_server_follows_a_key_that_moves_and_caps_registrations) {
    RelayConfig config;
    config.max_clients_per_source = 2;
    config.max_clients = 4;
    RelayServer server(config);
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    const std::vector<Byte> payload = {5};

    // The key re-registers from a new port (NAT rebinding): the old address stops receiving.
    ZCHECK(register_client(server, alice, address(1, 1000), t0).size() == 1);
    ZCHECK(register_client(server, bob, address(2, 2000), t0).size() == 1);
    ZCHECK(register_client(server, alice, address(1, 1001), t0 + 1s).size() == 1);
    ZCHECK_EQ(server.clients(), 2u);
    const auto out = feed(server, wire::encode_data(alice.public_key(), payload.data(), 1), address(2, 2000), t0 + 2s);
    ZCHECK_EQ(out.size(), 1u);
    ZCHECK(out[0].to == address(1, 1001));

    // Per source IP address: two registered, the third is refused (no answer).
    const Identity c1;
    const Identity c2;
    ZCHECK(register_client(server, c1, address(5, 1), t0 + 3s).size() == 1);
    ZCHECK(register_client(server, c2, address(5, 2), t0 + 3s).size() == 1);
    const Identity c3;
    ZCHECK(register_client(server, c3, address(5, 3), t0 + 3s).empty());
    ZCHECK_EQ(server.stats().rejected, 1u);
    // Total cap of 4 reached.
    const Identity c4;
    ZCHECK(register_client(server, c4, address(6, 1), t0 + 3s).empty());
    ZCHECK_EQ(server.stats().rejected, 2u);
}

ZTEST(relay_server_rate_limits_each_source_address) {
    RelayConfig config;
    config.rate_per_second = 1.0;
    config.burst = 5.0;
    RelayServer server(config);
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Endpoint at_alice = address(1, 40001);
    ZCHECK(register_client(server, alice, at_alice, t0).size() == 1);  // 2 datagrams
    const std::vector<Byte> payload = {1};
    const Identity nobody;
    for (int i = 0; i < 10; ++i) {
        (void)feed(server, wire::encode_data(nobody.public_key(), payload.data(), 1), at_alice, t0);
    }
    ZCHECK(server.stats().rate_limited >= 6u);
    // Another address is not affected, and the bucket refills with time.
    ZCHECK(feed(server, wire::encode_register(alice, wire::Cookie{}), address(8, 8), t0).size() == 1);
    const auto before = server.stats().rate_limited;
    (void)feed(server, wire::encode_data(nobody.public_key(), payload.data(), 1), at_alice, t0 + 5s);
    ZCHECK_EQ(server.stats().rate_limited, before);
}

// --- Through a real relay on loopback ---------------------------------------------------------------------------------

namespace {

struct Pair {
    Node left;
    Node right;
    std::mutex mutex;
    std::vector<std::pair<int, std::vector<Byte>>> received;
    int connected = 0;

    Pair() : left(local_config()), right(local_config()) {
        for (int side = 0; side < 2; ++side) {
            Node& node = side == 0 ? left : right;
            node.on_peer_connected([this](PeerHandle) {
                std::lock_guard lock(mutex);
                ++connected;
            });
            node.on_message([this, side](PeerHandle, std::span<const Byte> data, MessageInfo) {
                std::lock_guard lock(mutex);
                received.emplace_back(side, std::vector<Byte>(data.begin(), data.end()));
            });
        }
    }
    std::size_t count(int side) {
        std::lock_guard lock(mutex);
        std::size_t n = 0;
        for (const auto& entry : received) n += entry.first == side ? 1 : 0;
        return n;
    }
};

}  // namespace

ZTEST(relay_two_nodes_connect_through_the_relay_and_exchange_encrypted_messages) {
    RelayService relay;
    ZCHECK(relay.start(0, "127.0.0.1"));
    const Endpoint server = loopback(relay.port());
    Pair pair;
    ZCHECK(pair.left.start());
    ZCHECK(pair.right.start());

    // Both sides connect at the same time, each pinning the other's key (the rendezvous server provides them).
    auto right_connects = std::async(std::launch::async, [&] {
        return pair.right.connect_via_relay(server, pair.left.public_key());
    });
    const auto mine = pair.left.connect_via_relay(server, pair.right.public_key());
    const auto theirs = right_connects.get();
    ZCHECK(mine.has_value() || mine.error() == Error::AlreadyConnected);
    ZCHECK(theirs.has_value() || theirs.error() == Error::AlreadyConnected);
    ZCHECK(ztest::wait_until([&] { return pair.left.peers().size() == 1 && pair.right.peers().size() == 1; }));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(pair.mutex);
        return pair.connected == 2;
    }));

    const auto left_peer = pair.left.peers().front();
    const auto right_peer = pair.right.peers().front();
    ZCHECK(pair.left.peer_identity(left_peer).value() == pair.right.public_key());
    ZCHECK(pair.right.peer_identity(right_peer).value() == pair.left.public_key());
    ZCHECK(pair.left.is_relayed(left_peer));
    ZCHECK(pair.right.is_relayed(right_peer));

    // Reliable and unreliable, small and fragmented, both ways.
    std::vector<Byte> big(20'000);
    for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<Byte>(i * 31 + 7);
    const std::vector<Byte> hello = {'h', 'i'};
    ZCHECK(pair.left.send_to(left_peer, hello, SendFlags::Reliable));
    ZCHECK(pair.left.send_to(left_peer, big, SendFlags::Reliable));
    ZCHECK(pair.right.send_to(right_peer, big, SendFlags::Reliable));
    ZCHECK(pair.right.send_to(right_peer, hello, SendFlags::Reliable, 3));
    ZCHECK(ztest::wait_until([&] { return pair.count(1) == 2 && pair.count(0) == 2; }));
    {
        std::lock_guard lock(pair.mutex);
        std::size_t got_big = 0;
        for (const auto& [side, data] : pair.received) {
            if (data.size() == big.size()) {
                ZCHECK(data == big);
                ++got_big;
            } else {
                ZCHECK(data == hello);
            }
        }
        ZCHECK_EQ(got_big, 2u);
    }

    // The relay forwarded the datagrams, and it saw both nodes' keys but never held a session.
    const auto stats = relay.stats();
    ZCHECK(stats.forwarded > 4u);
    ZCHECK_EQ(relay.clients(), 2u);
    ZCHECK_EQ(stats.unregistered_source, 0u);
    pair.left.stop();
    pair.right.stop();
}

ZTEST(relay_listening_node_accepts_a_peer_that_connects_through_the_relay) {
    RelayService relay;
    ZCHECK(relay.start(0, "127.0.0.1"));
    const Endpoint server = loopback(relay.port());
    Pair pair;
    ZCHECK(pair.left.start());
    ZCHECK(pair.right.start());

    ZCHECK(pair.left.relay_listen(server));  // registered, nothing else to do
    ZCHECK(pair.right.connect_via_relay(server, pair.left.public_key()).has_value());
    ZCHECK(ztest::wait_until([&] { return pair.left.peers().size() == 1 && pair.right.peers().size() == 1; }));
    ZCHECK(pair.left.is_relayed(pair.left.peers().front()));
    const std::vector<Byte> hello = {'y', 'o'};
    ZCHECK(pair.right.send_to(pair.right.peers().front(), hello, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return pair.count(0) == 1; }));
    ZCHECK(pair.left.send_to(pair.left.peers().front(), hello, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return pair.count(1) == 1; }));
    pair.left.stop();
    pair.right.stop();
}

ZTEST(relay_drops_traffic_for_keys_that_are_not_registered) {
    RelayService relay;
    ZCHECK(relay.start(0, "127.0.0.1"));
    const Endpoint server = loopback(relay.port());
    Pair pair;
    ZCHECK(pair.left.start());
    ZCHECK(pair.right.start());

    // The right node never registered: the left node's handshake reaches the relay and stops there.
    ZCHECK(pair.left.connect_via_relay(server, pair.right.public_key()).has_value());
    ZCHECK(ztest::wait_until([&] { return relay.stats().unknown_destination >= 2u; }));
    ZCHECK(pair.right.peers().empty());
    ZCHECK(pair.left.peers().empty());
    ZCHECK_EQ(relay.stats().forwarded, 0u);
    pair.left.stop();
    pair.right.stop();
}

ZTEST(relay_registration_fails_with_a_timeout_when_no_relay_answers) {
    Node node(local_config());
    ZCHECK(node.start());
    Node silent(local_config());  // a UDP port that nobody answers on
    ZCHECK(silent.start());
    NodeConfig quick = local_config();
    quick.relay_registration_timeout = 400ms;
    Node impatient(quick);
    ZCHECK(impatient.start());
    const Identity peer;
    const auto started = std::chrono::steady_clock::now();
    const auto result = impatient.connect_via_relay(loopback(silent.port()), peer.public_key());
    ZCHECK(!result.has_value());
    ZCHECK(result.error() == Error::Timeout);
    ZCHECK(std::chrono::steady_clock::now() - started < 3s);
    ZCHECK(impatient.relay_listen(loopback(silent.port())).error() == Error::Timeout);
    ZCHECK(!impatient.is_relayed(PeerHandle{12345}));
}
