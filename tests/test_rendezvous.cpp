// Rendezvous server and Node::rendezvous (roadmap F1).

#include <atomic>
#include <chrono>
#include <future>
#include <optional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "platform/net.hpp"
#include "rendezvous_wire.hpp"
#include "test.hpp"
#include "zephyr/rendezvous.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
namespace wire = zephyr::rendezvous_wire;
using namespace std::chrono_literals;

namespace {

using ServerClock = RendezvousServer::Clock;

Endpoint address(Byte last, std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {203, 0, 113, last};
    endpoint.port = port;
    return endpoint;
}

std::optional<wire::Type> type_of(const RendezvousDatagram& datagram) {
    wire::Reader in(datagram.data.data(), datagram.data.size());
    return in.header();
}

wire::Cookie cookie_of(const RendezvousDatagram& challenge) {
    wire::Reader in(challenge.data.data(), challenge.data.size());
    wire::Nonce nonce{};
    wire::Cookie cookie{};
    (void)in.header();
    ZCHECK(in.bytes(nonce) && in.bytes(cookie));
    return cookie;
}

struct Introduction {
    Endpoint peer;
    PublicKey key{};
    std::uint32_t delay_ms = 0;
    std::uint16_t probe_port = 0;
    Endpoint peer_local;
    Endpoint peer_local6;
};

Introduction introduction_of(const RendezvousDatagram& datagram) {
    wire::Reader in(datagram.data.data(), datagram.data.size());
    ZCHECK(in.header() == wire::Type::Introduce);
    wire::Nonce nonce{};
    Introduction out;
    std::uint16_t probe_port = 0;
    ZCHECK(in.bytes(nonce) && in.endpoint(out.peer) && in.bytes(out.key) && in.u32(out.delay_ms) &&
           in.u16(probe_port) && in.endpoint(out.peer_local) && in.endpoint(out.peer_local6) && in.done());
    out.probe_port = probe_port;
    return out;
}

std::vector<RendezvousDatagram> feed(RendezvousServer& server, const std::vector<Byte>& packet, const Endpoint& from,
                                     ServerClock::time_point now) {
    std::vector<RendezvousDatagram> out;
    server.handle(BufferView(packet.data(), packet.size()), from, now, out);
    return out;
}

wire::Nonce fresh_nonce() {
    wire::Nonce nonce{};
    random_bytes(nonce);
    return nonce;
}

// Runs the challenge round trip and returns the accepted registration (and the server's answer to it in `answer`).
std::vector<Byte> register_in(RendezvousServer& server, const Identity& identity, const std::string& room,
                              const Endpoint& from, ServerClock::time_point now,
                              std::vector<RendezvousDatagram>& answer) {
    const auto first = feed(server, wire::encode_register(identity, fresh_nonce(), wire::Cookie{}, room), from, now);
    ZCHECK_EQ(first.size(), 1u);
    ZCHECK(type_of(first[0]) == wire::Type::Challenge);
    ZCHECK(first[0].to == from);
    auto packet = wire::encode_register(identity, fresh_nonce(), cookie_of(first[0]), room);
    answer = feed(server, packet, from, now);
    return packet;
}

// Like register_in, naming the key the sender expects to meet.
void register_expecting(RendezvousServer& server, const Identity& identity, const std::string& room,
                        const PublicKey& expect, const Endpoint& from, ServerClock::time_point now,
                        std::vector<RendezvousDatagram>& answer) {
    const auto first =
        feed(server, wire::encode_register(identity, fresh_nonce(), wire::Cookie{}, room, expect), from, now);
    ZCHECK_EQ(first.size(), 1u);
    ZCHECK(type_of(first[0]) == wire::Type::Challenge);
    answer = feed(server, wire::encode_register(identity, fresh_nonce(), cookie_of(first[0]), room, expect), from, now);
}

Byte reject_reason(const RendezvousDatagram& datagram) {
    wire::Reader in(datagram.data.data(), datagram.data.size());
    ZCHECK(in.header() == wire::Type::Reject);
    wire::Nonce nonce{};
    Byte reason = 0;
    ZCHECK(in.bytes(nonce) && in.u8(reason) && in.done());
    return reason;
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
    return config;
}

}  // namespace

ZTEST(rendezvous_server_introduces_a_pair_then_forgets_it) {
    RendezvousServer server;
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    const Endpoint at_alice = address(1, 40001);
    const Endpoint at_bob = address(2, 50002);

    std::vector<RendezvousDatagram> answer;
    (void)register_in(server, alice, "game-42", at_alice, t0, answer);
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK(type_of(answer[0]) == wire::Type::Registered);
    ZCHECK_EQ(server.rooms(), 1u);

    (void)register_in(server, bob, "game-42", at_bob, t0 + 200ms, answer);
    // Two copies of the introduction for each side.
    ZCHECK_EQ(answer.size(), 4u);
    std::size_t to_alice = 0;
    std::size_t to_bob = 0;
    for (const auto& datagram : answer) {
        const Introduction intro = introduction_of(datagram);
        ZCHECK_EQ(intro.delay_ms, 500u);
        if (datagram.to == at_alice) {
            ++to_alice;
            ZCHECK(intro.peer == at_bob);
            ZCHECK(intro.key == bob.public_key());
        } else {
            ZCHECK(datagram.to == at_bob);
            ++to_bob;
            ZCHECK(intro.peer == at_alice);
            ZCHECK(intro.key == alice.public_key());
        }
    }
    ZCHECK_EQ(to_alice, 2u);
    ZCHECK_EQ(to_bob, 2u);
    ZCHECK_EQ(server.rooms(), 0u);
    ZCHECK_EQ(server.stats().introductions, 1u);

    // Nothing is left once the nonces' cookies and the rate-limit buckets have run out.
    server.expire(t0 + 2min);
    ZCHECK_EQ(server.state_entries(), 0u);
}

ZTEST(rendezvous_server_repeats_the_introduction_to_a_side_that_missed_it) {
    RendezvousServer server;
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    const Identity mallory;
    const Endpoint at_alice = address(1, 40001);
    const Endpoint at_bob = address(2, 50002);

    std::vector<RendezvousDatagram> answer;
    (void)register_in(server, alice, "game-42", at_alice, t0, answer);
    (void)register_in(server, bob, "game-42", at_bob, t0 + 200ms, answer);
    ZCHECK_EQ(answer.size(), 4u);  // both copies to alice are lost: she keeps registering

    // Her next registration (fresh nonce) gets the introduction again, not a new waiting room.
    (void)register_in(server, alice, "game-42", at_alice, t0 + 1200ms, answer);
    ZCHECK_EQ(answer.size(), 2u);
    for (const auto& datagram : answer) {
        ZCHECK(datagram.to == at_alice);
        const Introduction intro = introduction_of(datagram);
        ZCHECK(intro.peer == at_bob);
        ZCHECK(intro.key == bob.public_key());
        ZCHECK_EQ(intro.delay_ms, 500u);
    }
    ZCHECK_EQ(server.rooms(), 0u);
    ZCHECK_EQ(server.stats().reintroductions, 1u);

    // Someone else in the room is not introduced to alice's peer.
    (void)register_in(server, mallory, "game-42", address(3, 60003), t0 + 1300ms, answer);
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK(type_of(answer[0]) == wire::Type::Registered);
    ZCHECK_EQ(server.rooms(), 1u);

    // After the memory runs out, the same key starts a new room.
    server.expire(t0 + 40s);
    ZCHECK_EQ(server.rooms(), 0u);
    (void)register_in(server, alice, "game-42", at_alice, t0 + 41s, answer);
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK(type_of(answer[0]) == wire::Type::Registered);
    ZCHECK_EQ(server.stats().reintroductions, 1u);

    server.expire(t0 + 5min);
    ZCHECK_EQ(server.state_entries(), 0u);
}

ZTEST(rendezvous_server_can_forget_a_pair_at_once) {
    RendezvousConfig config;
    config.introduction_memory = 0ms;
    RendezvousServer server(config);
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    std::vector<RendezvousDatagram> answer;
    (void)register_in(server, alice, "r", address(1, 1111), t0, answer);
    (void)register_in(server, bob, "r", address(2, 2222), t0 + 100ms, answer);
    ZCHECK_EQ(answer.size(), 4u);
    (void)register_in(server, alice, "r", address(1, 1111), t0 + 1s, answer);
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK(type_of(answer[0]) == wire::Type::Registered);
    ZCHECK_EQ(server.stats().reintroductions, 0u);
}

ZTEST(rendezvous_server_only_introduces_keys_that_match_what_each_side_expects) {
    RendezvousServer server;
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    const Identity mallory;
    const Endpoint at_alice = address(1, 40001);
    const Endpoint at_bob = address(2, 50002);
    const Endpoint at_mallory = address(3, 60003);
    std::vector<RendezvousDatagram> answer;

    // Alice waits for Bob's key. Whoever guesses the room name first is turned away and the room goes on waiting.
    register_expecting(server, alice, "secret-ish", bob.public_key(), at_alice, t0, answer);
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK(type_of(answer[0]) == wire::Type::Registered);
    register_expecting(server, mallory, "secret-ish", alice.public_key(), at_mallory, t0 + 100ms, answer);
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK_EQ(reject_reason(answer[0]), static_cast<Byte>(wire::Reason::KeyMismatch));
    (void)register_in(server, mallory, "secret-ish", at_mallory, t0 + 200ms, answer);  // expects nobody in particular
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK_EQ(reject_reason(answer[0]), static_cast<Byte>(wire::Reason::KeyMismatch));
    ZCHECK_EQ(server.rooms(), 1u);
    ZCHECK_EQ(server.stats().introductions, 0u);
    ZCHECK_EQ(server.stats().key_mismatches, 2u);

    // Bob arrives, expecting Alice: introduced.
    register_expecting(server, bob, "secret-ish", alice.public_key(), at_bob, t0 + 300ms, answer);
    ZCHECK_EQ(answer.size(), 4u);
    ZCHECK_EQ(server.stats().introductions, 1u);
    ZCHECK_EQ(server.rooms(), 0u);

    // The other direction: the one who waits names nobody, the newcomer expects someone else.
    (void)register_in(server, alice, "other", at_alice, t0 + 20s, answer);
    register_expecting(server, bob, "other", mallory.public_key(), at_bob, t0 + 21s, answer);
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK_EQ(reject_reason(answer[0]), static_cast<Byte>(wire::Reason::KeyMismatch));
    ZCHECK_EQ(server.rooms(), 1u);
}

ZTEST(rendezvous_server_passes_each_sides_local_address_to_the_other) {
    RendezvousServer server;
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    const Endpoint at_alice = address(1, 40001);
    const Endpoint at_bob = address(1, 50002);  // the same public address: two machines behind one router
    Endpoint alice_local;
    alice_local.address = {192, 168, 1, 10};
    alice_local.port = 40001;
    Endpoint bob_local;
    bob_local.address = {192, 168, 1, 20};
    bob_local.port = 50002;

    const auto enter = [&](const Identity& who, const Endpoint& from, const Endpoint& local, ServerClock::time_point now) {
        const auto first = feed(server, wire::encode_register(who, fresh_nonce(), wire::Cookie{}, "lan", std::nullopt, local),
                                from, now);
        ZCHECK_EQ(first.size(), 1u);
        return feed(server,
                    wire::encode_register(who, fresh_nonce(), cookie_of(first[0]), "lan", std::nullopt, local), from, now);
    };
    ZCHECK_EQ(enter(alice, at_alice, alice_local, t0).size(), 1u);
    const auto answer = enter(bob, at_bob, bob_local, t0 + 100ms);
    ZCHECK_EQ(answer.size(), 4u);
    for (const auto& datagram : answer) {
        const Introduction intro = introduction_of(datagram);
        ZCHECK(intro.peer_local == (datagram.to == at_alice ? bob_local : alice_local));
    }
    // A side that missed its introduction gets the same local address again.
    const auto again = enter(alice, at_alice, alice_local, t0 + 1s);
    ZCHECK_EQ(again.size(), 2u);
    ZCHECK(introduction_of(again[0]).peer_local == bob_local);
}

ZTEST(rendezvous_server_passes_each_sides_ipv6_address_to_the_other) {
    RendezvousServer server;
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    const Endpoint at_alice = address(1, 40001);
    const Endpoint at_bob = address(2, 50002);
    Endpoint alice4;
    alice4.address = {192, 168, 1, 10};
    alice4.port = 40001;
    std::array<Byte, 16> a6{};
    a6[0] = 0x20;
    a6[1] = 0x01;
    a6[15] = 1;
    std::array<Byte, 16> b6 = a6;
    b6[15] = 2;
    const Endpoint alice6 = Endpoint::from_ipv6(a6, 40001);
    const Endpoint bob6 = Endpoint::from_ipv6(b6, 50002);

    const auto enter = [&](const Identity& who, const Endpoint& from, const Endpoint& local, const Endpoint& local6,
                           ServerClock::time_point now) {
        const auto first = feed(
            server, wire::encode_register(who, fresh_nonce(), wire::Cookie{}, "dual", std::nullopt, local, local6), from, now);
        ZCHECK_EQ(first.size(), 1u);
        return feed(server,
                    wire::encode_register(who, fresh_nonce(), cookie_of(first[0]), "dual", std::nullopt, local, local6),
                    from, now);
    };
    ZCHECK_EQ(enter(alice, at_alice, alice4, alice6, t0).size(), 1u);
    // Bob has no IPv4 local address, only an IPv6 one.
    const auto answer = enter(bob, at_bob, Endpoint{}, bob6, t0 + 100ms);
    ZCHECK_EQ(answer.size(), 4u);
    for (const auto& datagram : answer) {
        const Introduction intro = introduction_of(datagram);
        if (datagram.to == at_alice) {
            ZCHECK(intro.peer_local6 == bob6);
            ZCHECK_EQ(intro.peer_local.port, 0u);
        } else {
            ZCHECK(intro.peer_local6 == alice6);
            ZCHECK(intro.peer_local == alice4);
        }
    }
    // A side that missed its introduction gets the IPv6 address again.
    const auto again = enter(alice, at_alice, alice4, alice6, t0 + 1s);
    ZCHECK_EQ(again.size(), 2u);
    ZCHECK(introduction_of(again[0]).peer_local6 == bob6);
}

ZTEST(rendezvous_server_answers_probes_from_its_probe_port_without_amplifying) {
    RendezvousConfig config;
    config.probe_port = 9301;
    RendezvousServer server(config);
    const auto t0 = ServerClock::now();
    const Endpoint client = address(7, 41000);

    // The probe port is announced in Registered.
    std::vector<RendezvousDatagram> answer;
    (void)register_in(server, Identity{}, "probe-room", client, t0, answer);
    ZCHECK_EQ(answer.size(), 1u);
    {
        wire::Reader in(answer[0].data.data(), answer[0].data.size());
        ZCHECK(in.header() == wire::Type::Registered);
        wire::Nonce nonce{};
        Endpoint seen;
        std::uint16_t ttl = 0;
        std::uint16_t probe_port = 0;
        ZCHECK(in.bytes(nonce) && in.endpoint(seen) && in.u16(ttl) && in.u16(probe_port) && in.done());
        ZCHECK_EQ(probe_port, 9301u);
        ZCHECK(!answer[0].from_probe_port);
    }

    // A padded probe is answered from the probe port with the address it came from, and the answer is smaller.
    wire::Nonce nonce = fresh_nonce();
    wire::Writer probe(wire::Type::Probe);
    probe.bytes(nonce);
    probe.data().resize(wire::kMinProbe);
    std::vector<RendezvousDatagram> out;
    server.handle(BufferView(probe.data().data(), probe.data().size()), client, t0 + 1s, out, true);
    ZCHECK_EQ(out.size(), 1u);
    ZCHECK(out[0].from_probe_port);
    ZCHECK(out[0].to == client);
    ZCHECK(out[0].data.size() < probe.data().size());
    {
        wire::Reader in(out[0].data.data(), out[0].data.size());
        ZCHECK(in.header() == wire::Type::Observed);
        wire::Nonce echoed{};
        Endpoint seen;
        ZCHECK(in.bytes(echoed) && in.endpoint(seen) && in.done());
        ZCHECK(echoed == nonce);
        ZCHECK(seen == client);
    }
    ZCHECK_EQ(server.stats().probes, 1u);

    // A probe that is too short, a registration on the probe port and a probe on the main port get nothing.
    out.clear();
    auto shortened = probe.data();
    shortened.resize(wire::kMinProbe - 1);
    server.handle(BufferView(shortened.data(), shortened.size()), client, t0 + 2s, out, true);
    const auto registration = wire::encode_register(Identity{}, fresh_nonce(), wire::Cookie{}, "probe-room");
    server.handle(BufferView(registration.data(), registration.size()), client, t0 + 2s, out, true);
    server.handle(BufferView(probe.data().data(), probe.data().size()), client, t0 + 2s, out, false);
    ZCHECK(out.empty());
    ZCHECK_EQ(server.stats().probes, 1u);
}

ZTEST(rendezvous_server_answers_unverified_sources_with_a_smaller_challenge_only) {
    RendezvousServer server;
    const Identity alice;
    const auto request = wire::encode_register(alice, fresh_nonce(), wire::Cookie{}, "room");
    const auto out = feed(server, request, address(1, 1000), ServerClock::now());
    ZCHECK_EQ(out.size(), 1u);
    ZCHECK(type_of(out[0]) == wire::Type::Challenge);
    ZCHECK(out[0].data.size() < request.size());  // no amplification towards a spoofed source
    ZCHECK_EQ(server.rooms(), 0u);
    ZCHECK_EQ(server.stats().challenges, 1u);

    // Garbage and other message types are dropped without an answer.
    ZCHECK(feed(server, std::vector<Byte>{'Z', 'R', 'V', 1, 3, 0, 0}, address(1, 1000), ServerClock::now()).empty());
    ZCHECK(feed(server, std::vector<Byte>(40, 0x55), address(1, 1000), ServerClock::now()).empty());
    ZCHECK_EQ(server.stats().malformed, 2u);
}

ZTEST(rendezvous_server_refuses_replayed_registrations) {
    RendezvousServer server;
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;
    const Endpoint at_alice = address(1, 40001);
    const Endpoint at_bob = address(2, 50002);

    std::vector<RendezvousDatagram> answer;
    const auto alice_packet = register_in(server, alice, "lobby", at_alice, t0, answer);
    // The same datagram again (duplicated or replayed on the path): not a new registration.
    ZCHECK(feed(server, alice_packet, at_alice, t0 + 10ms).empty());
    ZCHECK_EQ(server.stats().replays, 1u);
    ZCHECK_EQ(server.stats().refreshed, 0u);

    (void)register_in(server, bob, "lobby", at_bob, t0 + 20ms, answer);
    ZCHECK_EQ(server.stats().introductions, 1u);
    ZCHECK_EQ(server.rooms(), 0u);

    // Replayed after the introduction, from the same address: refused, no room comes back.
    ZCHECK(feed(server, alice_packet, at_alice, t0 + 1s).empty());
    ZCHECK_EQ(server.rooms(), 0u);
    ZCHECK_EQ(server.stats().replays, 2u);

    // Replayed from another address (an attacker who captured it): the cookie is bound to the address.
    const auto from_elsewhere = feed(server, alice_packet, address(66, 6666), t0 + 1s);
    ZCHECK_EQ(from_elsewhere.size(), 1u);
    ZCHECK(type_of(from_elsewhere[0]) == wire::Type::Challenge);
    ZCHECK_EQ(server.rooms(), 0u);

    // Replayed once the cookie has expired (two periods): only a challenge, which the replayer cannot sign for.
    const auto late = feed(server, alice_packet, at_alice, t0 + 2min);
    ZCHECK_EQ(late.size(), 1u);
    ZCHECK(type_of(late[0]) == wire::Type::Challenge);
    ZCHECK_EQ(server.rooms(), 0u);
}

ZTEST(rendezvous_server_refuses_a_registration_signed_for_another_server) {
    RendezvousConfig config;
    config.public_addresses = {address(100, 9300)};
    RendezvousServer server(config);
    const auto now = ServerClock::now();
    const Identity alice;
    const Endpoint from = address(66, 9300);
    const auto attempt = [&](const wire::Cookie& cookie, const Endpoint& signed_for) {
        return feed(server, wire::encode_register(alice, fresh_nonce(), cookie, "room", std::nullopt, {}, {}, {}, signed_for),
                    from, now);
    };
    const auto challenge = attempt({}, from);
    ZCHECK_EQ(challenge.size(), 1u);
    const auto refused = attempt(cookie_of(challenge[0]), from);
    ZCHECK_EQ(refused.size(), 1u);
    ZCHECK_EQ(reject_reason(refused[0]), static_cast<Byte>(wire::Reason::WrongServer));
    ZCHECK_EQ(server.rooms(), 0u);
    ZCHECK_EQ(server.stats().wrong_server, 1u);
    ZCHECK_EQ(attempt(cookie_of(challenge[0]), config.public_addresses[0]).size(), 1u);
    ZCHECK_EQ(server.rooms(), 1u);
}

// The services end to end, with their address known: what a node signs is what the server expects.
ZTEST(nodes_register_at_servers_that_know_their_address) {
    std::uint16_t port = 0;
    {
        RendezvousService probe;
        ZCHECK(probe.start(0, "127.0.0.1"));
        port = probe.port();
    }
    Endpoint at;
    at.address = {127, 0, 0, 1};
    at.port = port;
    RendezvousConfig config;
    config.public_addresses = {at};
    RendezvousService server(config);
    ZCHECK(server.start(port, "127.0.0.1"));
    Node node;
    ZCHECK(node.start());
    RendezvousOptions options;
    options.timeout = std::chrono::milliseconds(700);
    ZCHECK_EQ(node.rendezvous(at, "alone", options).error(), Error::Timeout);  // waits in its room, not rejected
    ZCHECK_EQ(server.stats().registered, 1u);
    ZCHECK_EQ(server.stats().wrong_server, 0u);
}

ZTEST(rendezvous_server_refuses_a_registration_for_someone_elses_key) {
    RendezvousServer server;
    const auto t0 = ServerClock::now();
    const Identity mallory;
    const Identity victim;
    const Endpoint at_mallory = address(9, 9999);

    // Mallory claims the victim's key but can only sign with her own.
    const auto forge = [&](const wire::Cookie& cookie) {
        auto packet = wire::encode_register(mallory, fresh_nonce(), cookie, "victim-room");
        std::copy(victim.public_key().begin(), victim.public_key().end(), packet.begin() + 5 + 16 + 16);
        return packet;
    };
    const auto challenge = feed(server, forge(wire::Cookie{}), at_mallory, t0);
    ZCHECK_EQ(challenge.size(), 1u);
    ZCHECK(feed(server, forge(cookie_of(challenge[0])), at_mallory, t0).empty());
    ZCHECK_EQ(server.stats().bad_signature, 1u);
    ZCHECK_EQ(server.rooms(), 0u);
}

ZTEST(rendezvous_server_expires_rooms) {
    RendezvousConfig config;
    config.room_ttl = 5s;
    config.room_max_lifetime = 20s;
    RendezvousServer server(config);
    const auto t0 = ServerClock::now();
    const Identity alice;
    const Identity bob;

    std::vector<RendezvousDatagram> answer;
    (void)register_in(server, alice, "slow", address(1, 1), t0, answer);
    ZCHECK_EQ(server.rooms(), 1u);
    server.expire(t0 + 4s);
    ZCHECK_EQ(server.rooms(), 1u);
    server.expire(t0 + 6s);
    ZCHECK_EQ(server.rooms(), 0u);
    ZCHECK_EQ(server.stats().rooms_expired, 1u);

    // Bob comes too late: he opens a new room instead of being introduced to a peer that left.
    (void)register_in(server, bob, "slow", address(2, 2), t0 + 7s, answer);
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK(type_of(answer[0]) == wire::Type::Registered);
    ZCHECK_EQ(server.stats().introductions, 0u);

    // Refreshing keeps a room, but not past its maximum lifetime.
    for (int second = 8; second <= 26; second += 2) {
        (void)register_in(server, bob, "slow", address(2, 2), t0 + std::chrono::seconds(second), answer);
    }
    server.expire(t0 + 26s);
    ZCHECK_EQ(server.rooms(), 1u);
    server.expire(t0 + 28s);
    ZCHECK_EQ(server.rooms(), 0u);
}

ZTEST(rendezvous_server_caps_rooms_and_rate) {
    RendezvousConfig config;
    config.max_rooms = 3;
    config.max_rooms_per_source = 2;
    config.rate_per_second = 1.0;
    config.burst = 100.0;
    RendezvousServer server(config);
    const auto t0 = ServerClock::now();
    const Identity alice;

    std::vector<RendezvousDatagram> answer;
    (void)register_in(server, alice, "a", address(1, 1), t0, answer);
    (void)register_in(server, alice, "b", address(1, 2), t0, answer);
    (void)register_in(server, alice, "c", address(1, 3), t0, answer);  // same IP, third room
    ZCHECK_EQ(answer.size(), 1u);
    ZCHECK(type_of(answer[0]) == wire::Type::Reject);
    ZCHECK_EQ(server.rooms(), 2u);
    (void)register_in(server, alice, "c", address(2, 1), t0, answer);
    ZCHECK(type_of(answer[0]) == wire::Type::Registered);
    (void)register_in(server, alice, "d", address(3, 1), t0, answer);  // fourth room in total
    ZCHECK(type_of(answer[0]) == wire::Type::Reject);
    ZCHECK_EQ(server.rooms(), 3u);
    ZCHECK_EQ(server.stats().rejected, 2u);

    // Rate limit per source IP: a burst of 100, then one datagram per second.
    RendezvousConfig strict;
    strict.rate_per_second = 1.0;
    strict.burst = 5.0;
    RendezvousServer limited(strict);
    const auto request = wire::encode_register(alice, fresh_nonce(), wire::Cookie{}, "x");
    std::size_t answered = 0;
    for (int i = 0; i < 10; ++i) answered += feed(limited, request, address(7, static_cast<std::uint16_t>(i)), t0).size();
    ZCHECK_EQ(answered, 5u);
    ZCHECK_EQ(limited.stats().rate_limited, 5u);
    ZCHECK_EQ(feed(limited, request, address(8, 1), t0).size(), 1u);         // another IP is not affected
    ZCHECK_EQ(feed(limited, request, address(7, 1), t0 + 1100ms).size(), 1u);  // refilled
}

ZTEST(rendezvous_loopback_nodes_meet_and_connect) {
    RendezvousService service;
    ZCHECK(service.start(0, "127.0.0.1"));
    const Endpoint server = loopback(service.port());

    Node left(local_config());
    Node right(local_config());
    std::mutex mutex;
    std::vector<std::pair<int, std::vector<Byte>>> received;
    int connected = 0;
    for (int side = 0; side < 2; ++side) {
        Node& node = side == 0 ? left : right;
        node.on_peer_connected([&](PeerHandle) {
            std::lock_guard lock(mutex);
            ++connected;
        });
        node.on_message([&, side](PeerHandle, std::span<const Byte> data, MessageInfo) {
            std::lock_guard lock(mutex);
            received.emplace_back(side, std::vector<Byte>(data.begin(), data.end()));
        });
    }
    ZCHECK(left.start());
    ZCHECK(right.start());

    RendezvousOptions options;
    options.timeout = 10s;
    auto other = std::async(std::launch::async, [&] { return right.rendezvous(server, "loopback-room", options); });
    std::this_thread::sleep_for(100ms);  // right waits in the room first
    const auto mine = left.rendezvous(server, "loopback-room", options);
    const auto theirs = other.get();
    ZCHECK(mine);
    ZCHECK(theirs);
    ZCHECK(mine->public_endpoint == loopback(left.port()));
    ZCHECK(theirs->public_endpoint == loopback(right.port()));
    ZCHECK(mine->peer == loopback(right.port()));
    ZCHECK(theirs->peer == loopback(left.port()));
    ZCHECK(mine->peer_key == right.public_key());
    ZCHECK(theirs->peer_key == left.public_key());
    // Each side reported its address on its own network, and the server passed it on.
    if (!right.local_endpoints().empty()) {
        ZCHECK(mine->peer_local == right.local_endpoints().front());
        ZCHECK(theirs->peer_local == left.local_endpoints().front());
    }
    // No NAT on loopback: the server's second port sees the same port as its first. The side that arrived second
    // never got a Registered and probes after the introduction.
    ZCHECK(mine->symmetric_nat.has_value() && !*mine->symmetric_nat);
    ZCHECK(theirs->symmetric_nat.has_value() && !*theirs->symmetric_nat);
    ZCHECK_EQ(service.stats().probes >= 2u, true);
    ZCHECK(service.probe_port() != 0 && service.probe_port() != service.port());
    const auto apart = mine->start_at > theirs->start_at ? mine->start_at - theirs->start_at
                                                         : theirs->start_at - mine->start_at;
    ZCHECK(apart < 200ms);
    ZCHECK_EQ(service.rooms(), 0u);
    ZCHECK_EQ(service.stats().introductions, 1u);

    // Both connect at the agreed time, each pinning the key the server gave.
    const auto connect = [](Node& node, const RendezvousResult& result) {
        std::this_thread::sleep_until(result.start_at);
        ConnectOptions connect_options;
        connect_options.transport = Transport::Udp;
        connect_options.hole_punch = true;
        connect_options.expected_key = result.peer_key;
        const auto handle = node.connect(result.peer, connect_options);
        return handle.has_value() || handle.error() == Error::AlreadyConnected;
    };
    auto right_connects = std::async(std::launch::async, [&] { return connect(right, *theirs); });
    ZCHECK(connect(left, *mine));
    ZCHECK(right_connects.get());
    ZCHECK(ztest::wait_until([&] { return left.peers().size() == 1 && right.peers().size() == 1; }));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return connected == 2;
    }));
    const auto peer = left.peers().front();
    ZCHECK(left.peer_identity(peer).value() == right.public_key());
    const std::vector<Byte> hello = {'h', 'i'};
    ZCHECK(left.send_to(peer, hello, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return received.size() == 1;
    }));
    {
        std::lock_guard lock(mutex);
        ZCHECK_EQ(received[0].first, 1);
        ZCHECK(received[0].second == hello);
    }
    left.stop();
    right.stop();
}

// A rendezvous server whose second port reports another public port, as a symmetric NAT would show it.
ZTEST(rendezvous_client_reports_a_symmetric_nat) {
    const auto open = [](net::Socket& socket) {
        auto opened = net::open_udp();
        ZCHECK(opened);
        socket = std::move(opened.value());
        ZCHECK(net::bind(socket, loopback(0)));
        ZCHECK(net::set_nonblocking(socket));
        return net::local_port(socket).value();
    };
    net::Socket main_socket;
    net::Socket probe_socket;
    RendezvousConfig config;
    const std::uint16_t main_port = open(main_socket);
    config.probe_port = open(probe_socket);
    RendezvousServer server(config);
    std::atomic<bool> stop{false};
    std::thread thread([&] {
        std::vector<Byte> buffer(2048);
        std::vector<RendezvousDatagram> out;
        while (!stop.load()) {
            bool idle = true;
            Endpoint from;
            auto got = net::recv_from(main_socket, buffer.data(), buffer.size(), from);
            if (got.status == net::IoStatus::Ok) {
                idle = false;
                server.handle(BufferView(buffer.data(), got.bytes), from, ServerClock::now(), out);
            }
            got = net::recv_from(probe_socket, buffer.data(), buffer.size(), from);
            if (got.status == net::IoStatus::Ok) {
                idle = false;
                // What a symmetric NAT does: another public port for another destination.
                from.port = static_cast<std::uint16_t>(from.port + 1);
                server.handle(BufferView(buffer.data(), got.bytes), from, ServerClock::now(), out, true);
                for (auto& datagram : out) {
                    if (datagram.from_probe_port) datagram.to.port = static_cast<std::uint16_t>(datagram.to.port - 1);
                }
            }
            for (const auto& datagram : out) {
                net::Socket& via = datagram.from_probe_port ? probe_socket : main_socket;
                (void)net::send_to(via, datagram.data.data(), datagram.data.size(), datagram.to);
            }
            out.clear();
            if (idle) std::this_thread::sleep_for(1ms);
        }
    });

    Node left(local_config());
    Node right(local_config());
    ZCHECK(left.start());
    ZCHECK(right.start());
    RendezvousOptions options;
    options.timeout = 10s;
    auto other = std::async(std::launch::async, [&] { return right.rendezvous(loopback(main_port), "nat-room", options); });
    std::this_thread::sleep_for(100ms);
    const auto mine = left.rendezvous(loopback(main_port), "nat-room", options);
    const auto theirs = other.get();
    stop = true;
    thread.join();
    ZCHECK(mine);
    ZCHECK(theirs);
    ZCHECK(mine->symmetric_nat.has_value() && *mine->symmetric_nat);
    ZCHECK(theirs->symmetric_nat.has_value() && *theirs->symmetric_nat);
}

// A server without a probe port (an older deployment, or the port was taken): no verdict, but the rendezvous works.
ZTEST(rendezvous_client_gives_no_nat_verdict_without_a_probe_port) {
    RendezvousServer server;  // probe_port 0
    net::Socket socket;
    auto opened = net::open_udp();
    ZCHECK(opened);
    socket = std::move(opened.value());
    ZCHECK(net::bind(socket, loopback(0)));
    ZCHECK(net::set_nonblocking(socket));
    const std::uint16_t port = net::local_port(socket).value();
    std::atomic<bool> stop{false};
    std::thread thread([&] {
        std::vector<Byte> buffer(2048);
        std::vector<RendezvousDatagram> out;
        while (!stop.load()) {
            Endpoint from;
            const auto got = net::recv_from(socket, buffer.data(), buffer.size(), from);
            if (got.status != net::IoStatus::Ok) {
                std::this_thread::sleep_for(1ms);
                continue;
            }
            server.handle(BufferView(buffer.data(), got.bytes), from, ServerClock::now(), out);
            for (const auto& datagram : out) {
                (void)net::send_to(socket, datagram.data.data(), datagram.data.size(), datagram.to);
            }
            out.clear();
        }
    });
    Node left(local_config());
    Node right(local_config());
    ZCHECK(left.start());
    ZCHECK(right.start());
    RendezvousOptions options;
    options.timeout = 10s;
    auto other = std::async(std::launch::async, [&] { return right.rendezvous(loopback(port), "plain", options); });
    std::this_thread::sleep_for(100ms);
    const auto mine = left.rendezvous(loopback(port), "plain", options);
    const auto theirs = other.get();
    stop = true;
    thread.join();
    ZCHECK(mine);
    ZCHECK(theirs);
    ZCHECK(!mine->symmetric_nat.has_value());
    ZCHECK(!theirs->symmetric_nat.has_value());
}

ZTEST(rendezvous_node_refuses_a_room_held_by_another_key) {
    RendezvousService service;
    ZCHECK(service.start(0, "127.0.0.1"));
    const Endpoint server = loopback(service.port());
    Node squatter(local_config());
    Node friend_node(local_config());
    Node wanted(local_config());
    ZCHECK(squatter.start());
    ZCHECK(friend_node.start());
    ZCHECK(wanted.start());

    std::atomic<bool> give_up{false};
    RendezvousOptions waiting;
    waiting.timeout = 10s;
    waiting.cancelled = [&] { return give_up.load(); };
    auto held = std::async(std::launch::async, [&] { return squatter.rendezvous(server, "guessed", waiting); });
    ZCHECK(ztest::wait_until([&] { return service.rooms() == 1; }));

    // The friend asked for the wanted node's key: the squatter's room is refused, with the specific error.
    RendezvousOptions friend_options;
    friend_options.timeout = 5s;
    friend_options.expected_peer = wanted.public_key();
    ZCHECK(friend_node.rendezvous(server, "guessed", friend_options).error() == Error::RendezvousPeerMismatch);
    ZCHECK_EQ(service.stats().introductions, 0u);
    ZCHECK_EQ(service.rooms(), 1u);

    // Naming the squatter's key instead is accepted.
    friend_options.expected_peer = squatter.public_key();
    const auto met = friend_node.rendezvous(server, "guessed", friend_options);
    ZCHECK(met);
    ZCHECK(met->peer_key == squatter.public_key());
    give_up = true;
    (void)held.get();
}


// A UDP port that is bound and never answers.
struct SilentPort {
    SilentPort() {
        auto opened = net::open_udp();
        ZCHECK(opened);
        socket = std::move(opened.value());
        ZCHECK(net::bind(socket, loopback_endpoint()));
        port = net::local_port(socket).value();
    }
    static Endpoint loopback_endpoint() {
        Endpoint endpoint;
        endpoint.address = {127, 0, 0, 1};
        endpoint.port = 0;
        return endpoint;
    }
    net::Socket socket;
    std::uint16_t port = 0;
};

// connect_candidates (hairpin NAT, double NAT): several addresses of one peer, the first handshake to complete wins.
ZTEST(connect_candidates_keeps_the_address_that_answers_and_closes_the_others_quietly) {
    for (const bool dead_first : {true, false}) {
        Node target(local_config());
        ZCHECK(target.start());
        NodeConfig config = local_config();
        Node caller(config);
        std::atomic<int> errors{0};
        std::mutex mutex;
        std::vector<PeerHandle> connected;
        caller.on_error([&](const Endpoint&, Error) { ++errors; });
        caller.on_peer_connected([&](PeerHandle peer) {
            std::lock_guard lock(mutex);
            connected.push_back(peer);
        });
        ZCHECK(caller.start());

        SilentPort silent;
        std::vector<Endpoint> candidates = {loopback(silent.port), loopback(target.port())};
        if (!dead_first) std::swap(candidates[0], candidates[1]);

        ConnectOptions options;
        options.transport = Transport::Udp;
        options.expected_key = target.public_key();
        const auto first = caller.connect_candidates(candidates, options);
        ZCHECK(first);
        ZCHECK(ztest::wait_until([&] {
            std::lock_guard lock(mutex);
            return connected.size() == 1;
        }));
        ZCHECK(ztest::wait_until([&] { return caller.peers().size() == 1; }));
        const PeerHandle winner = caller.peers().front();
        ZCHECK(caller.remote_endpoint(winner).value() == loopback(target.port()));
        ZCHECK(caller.peer_identity(winner).value() == target.public_key());
        {
            std::lock_guard lock(mutex);
            ZCHECK(connected.front() == winner);
        }
        // The losing attempt ended without an error event, and the session works.
        std::this_thread::sleep_for(300ms);
        ZCHECK_EQ(errors.load(), 0);
        ZCHECK_EQ(caller.peers().size(), 1u);
        ZCHECK(caller.send_to(winner, std::vector<Byte>{1, 2, 3}, SendFlags::Reliable));
        caller.stop();
        target.stop();
    }
}

ZTEST(connect_candidates_reports_one_failure_for_the_group_and_refuses_bad_arguments) {
    NodeConfig config = local_config();
    config.handshake_timeout = 400ms;
    Node caller(config);
    std::atomic<int> errors{0};
    caller.on_error([&](const Endpoint&, Error) { ++errors; });
    ZCHECK(caller.start());
    SilentPort silent_a;
    SilentPort silent_b;
    const std::vector<Endpoint> candidates = {loopback(silent_a.port), loopback(silent_b.port)};

    ConnectOptions options;
    options.transport = Transport::Udp;
    ZCHECK(caller.connect_candidates(candidates, options));
    // Nobody answered: the group reports once, when its last attempt ends.
    ZCHECK(ztest::wait_until([&] { return errors.load() >= 1; }));
    std::this_thread::sleep_for(300ms);
    ZCHECK_EQ(errors.load(), 1);
    ZCHECK(caller.peers().empty());

    ZCHECK(caller.connect_candidates({}, options).error() == Error::InvalidArgument);
}

// The TCP half of Happy Eyeballs: one connection per address, the first handshake to complete wins.
ZTEST(tcp_connect_candidates_keep_the_address_that_answers_and_report_nothing_for_the_others) {
    for (const bool dead_first : {true, false}) {
        Node target(local_config());
        ZCHECK(target.start());
        Node caller(local_config());
        std::atomic<int> errors{0};
        std::atomic<int> disconnects{0};
        std::mutex mutex;
        std::vector<PeerHandle> connected;
        caller.on_error([&](const Endpoint&, Error) { ++errors; });
        caller.on_peer_disconnected([&](PeerHandle, Error) { ++disconnects; });
        caller.on_peer_connected([&](PeerHandle peer) {
            std::lock_guard lock(mutex);
            connected.push_back(peer);
        });
        ZCHECK(caller.start());

        SilentPort silent;  // nothing listens on this port number over TCP: the connection is refused
        std::vector<Endpoint> candidates = {loopback(silent.port), loopback(target.port())};
        if (!dead_first) std::swap(candidates[0], candidates[1]);
        ConnectOptions options;
        options.transport = Transport::Tcp;
        options.expected_key = target.public_key();
        ZCHECK(caller.connect_candidates(candidates, options));
        ZCHECK(ztest::wait_until([&] {
            std::lock_guard lock(mutex);
            return connected.size() == 1;
        }));
        std::this_thread::sleep_for(300ms);
        ZCHECK_EQ(errors.load(), 0);
        ZCHECK_EQ(disconnects.load(), 0);
        ZCHECK_EQ(caller.peers().size(), 1u);
        const PeerHandle winner = caller.peers().front();
        ZCHECK(caller.remote_endpoint(winner).value() == loopback(target.port()));
        ZCHECK(caller.send_to(winner, std::vector<Byte>{1, 2, 3}, SendFlags::Reliable));
        caller.stop();
        target.stop();
    }
}

ZTEST(tcp_connect_candidates_report_one_failure_when_every_address_refuses) {
    Node caller(local_config());
    std::atomic<int> errors{0};
    caller.on_error([&](const Endpoint&, Error) { ++errors; });
    ZCHECK(caller.start());
    SilentPort a;
    SilentPort b;
    ConnectOptions options;
    options.transport = Transport::Tcp;
    const std::vector<Endpoint> candidates = {loopback(a.port), loopback(b.port)};
    const auto started = caller.connect_candidates(candidates, options);
    if (started) {
        ZCHECK(ztest::wait_until([&] { return errors.load() >= 1; }));
        std::this_thread::sleep_for(300ms);
        ZCHECK_EQ(errors.load(), 1);
    }
    ZCHECK(caller.peers().empty());
}

ZTEST(rendezvous_peer_never_shows_up) {
    RendezvousConfig config;
    config.room_ttl = 300ms;
    RendezvousService service(config);
    ZCHECK(service.start(0, "127.0.0.1"));

    Node lonely(local_config());
    ZCHECK(lonely.start());
    RendezvousOptions options;
    options.timeout = 1200ms;
    options.retry_interval = 200ms;
    const auto started = std::chrono::steady_clock::now();
    const auto result = lonely.rendezvous(loopback(service.port()), "nobody-comes", options);
    const auto waited = std::chrono::steady_clock::now() - started;
    ZCHECK(!result);
    ZCHECK(result.error() == Error::Timeout);
    ZCHECK(waited >= 1100ms && waited < 3s);
    ZCHECK(service.stats().registered == 1u);
    ZCHECK(service.stats().refreshed >= 2u);  // the room is kept alive while the node waits

    // It stops refreshing; the room expires on the server (swept on the server's idle poll).
    ZCHECK(ztest::wait_until([&] { return service.rooms() == 0; }, 3s));
    ZCHECK_EQ(service.stats().rooms_expired, 1u);

    // Cancellation, invalid rooms, a second concurrent call, a stopped node.
    options.timeout = 10s;
    options.cancelled = [] { return true; };
    ZCHECK(lonely.rendezvous(loopback(service.port()), "x", options).error() == Error::Closed);
    ZCHECK(lonely.rendezvous(loopback(service.port()), "", {}).error() == Error::InvalidArgument);
    ZCHECK(lonely.rendezvous(loopback(service.port()), "has space", {}).error() == Error::InvalidArgument);
    ZCHECK(lonely.rendezvous(loopback(service.port()), std::string(65, 'r'), {}).error() == Error::InvalidArgument);
    lonely.stop();
    ZCHECK(lonely.rendezvous(loopback(service.port()), "x", {}).error() == Error::NotRunning);
}

ZTEST(rendezvous_node_reports_a_rejection) {
    RendezvousConfig config;
    config.max_rooms = 1;
    RendezvousService service(config);
    ZCHECK(service.start(0, "127.0.0.1"));
    Node first(local_config());
    Node second(local_config());
    ZCHECK(first.start());
    ZCHECK(second.start());

    RendezvousOptions options;
    options.timeout = 5s;
    options.retry_interval = 500ms;
    std::atomic<bool> give_up{false};
    options.cancelled = [&] { return give_up.load(); };
    auto waiting = std::async(std::launch::async, [&] { return first.rendezvous(loopback(service.port()), "one", options); });
    ZCHECK(ztest::wait_until([&] { return service.rooms() == 1; }));
    RendezvousOptions quick;
    quick.timeout = 5s;
    ZCHECK(second.rendezvous(loopback(service.port()), "two", quick).error() == Error::RendezvousRejected);
    give_up = true;
    ZCHECK(waiting.get().error() == Error::Closed);
}

ZTEST(rendezvous_server_remembers_a_bounded_number_of_nonces) {
    RendezvousConfig config;
    config.max_nonces = 3;
    RendezvousServer server(config);
    const auto t0 = ServerClock::now();
    const Identity alice;
    std::vector<RendezvousDatagram> answer;
    for (int i = 0; i < 5; ++i) (void)register_in(server, alice, "r", address(1, 1111), t0, answer);
    ZCHECK_EQ(server.stats().nonces_full, 2u);
    // Once the old ones are forgotten, there is room again.
    server.expire(t0 + 2min);
    (void)register_in(server, alice, "r", address(1, 1111), t0 + 2min, answer);
    ZCHECK_EQ(server.stats().nonces_full, 2u);
}
