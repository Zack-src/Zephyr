#pragma once

// Fuzz targets: every parser that reads bytes from the network, as functions of an arbitrary input. They are used by
//   - the libFuzzer programs of this directory (clang, -DZEPHYR_BUILD_FUZZERS=ON), for coverage-guided runs, and
//   - tests/test_fuzz.cpp, which feeds them mutations of valid inputs on every build and under the sanitizers.
// A target must never crash, hang, leak or read out of bounds, whatever it is given; it checks the invariants it can
// (a parsed frame lies inside the input) and aborts through `fuzz_fail` when one is broken.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "raw_peer.hpp"
#include "rendezvous_wire.hpp"
#include "relay_wire.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/invitation.hpp"
#include "zephyr/pipeline/frames.hpp"
#include "zephyr/pipeline/header.hpp"
#include "zephyr/relay.hpp"
#include "zephyr/rendezvous.hpp"
#include "zephyr/stun_server.hpp"
#include "zephyr/transport/endpoint.hpp"
#include "zephyr/zephyr.hpp"

namespace zephyr::fuzz {

[[noreturn]] inline void fuzz_fail(const char* what) {
    std::fprintf(stderr, "fuzz invariant broken: %s\n", what);
    std::abort();
}

inline void check(bool ok, const char* what) {
    if (!ok) fuzz_fail(what);
}

// Fixed identities and addresses: the targets are deterministic functions of their input.
inline const Identity& fixed_identity(Byte seed_byte) {
    static const Identity a = [] {
        Seed s{};
        s.fill(0x11);
        return Identity(s);
    }();
    static const Identity b = [] {
        Seed s{};
        s.fill(0x22);
        return Identity(s);
    }();
    return seed_byte == 0 ? a : b;
}

inline Endpoint fuzz_address(Byte last, std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {203, 0, 113, last};
    endpoint.port = port;
    return endpoint;
}

// --- Packet header ----------------------------------------------------------------------------------------------------

inline void header(const std::uint8_t* data, std::size_t size) {
    const auto parsed = decode_header(BufferView(data, size));
    if (!parsed) return;
    std::array<Byte, kHeaderSize> again{};
    encode_header(*parsed, again.data());
    const auto reparsed = decode_header(BufferView(again.data(), again.size()));
    check(reparsed.has_value(), "a header that parsed does not parse after encoding");
    check(reparsed->kind == parsed->kind && reparsed->flags == parsed->flags && reparsed->channel == parsed->channel &&
              reparsed->length == parsed->length && reparsed->sequence == parsed->sequence,
          "header changed through encode/decode");
}

// --- Frames of a sealed packet ----------------------------------------------------------------------------------------

inline void frames_body(const std::uint8_t* data, std::size_t size) {
    frames::Reader reader(data, size);
    std::size_t frames_read = 0;
    while (reader.next()) {
        ++frames_read;
        check(frames_read <= size, "more frames than bytes");
        if (reader.kind() == frames::Kind::Message) {
            const frames::Message& m = reader.message();
            check(m.length == 0 || (m.data >= data && m.data + m.length <= data + size), "payload outside the packet");
            check(m.count >= 1 && m.count <= frames::kMaxPieces && m.index < m.count, "piece numbers out of range");
        } else {
            const frames::Ack& ack = reader.ack();
            check(ack.count >= 1 && ack.count <= frames::kMaxAckRanges, "ack range count");
            for (std::size_t i = 0; i < ack.count; ++i) check(ack.ranges[i].low <= ack.ranges[i].high, "ack range order");
            for (std::size_t i = 1; i < ack.count; ++i) check(ack.ranges[i].high < ack.ranges[i - 1].low, "ack ranges overlap");
        }
    }
    if (reader.failed()) check(!reader.next(), "a failed reader went on");
}

// --- Handshake ----------------------------------------------------------------------------------------------------------

inline void handshake(const std::uint8_t* data, std::size_t size) {
    const BufferView input(data, size);
    {
        Handshake responder(Handshake::Role::Responder, fixed_identity(0));
        const auto response = responder.respond(input);
        if (response) {
            // A valid init: the finish message is then the next thing to read.
            (void)responder.finish_responder(input);
        }
    }
    {
        Handshake initiator(Handshake::Role::Initiator, fixed_identity(1));
        (void)initiator.init();
        const auto finish = initiator.finish_initiator(input);
        check(!finish.has_value() || initiator.keys().send != std::array<Byte, 32>{}, "keys derived from nothing");
    }
}

// --- Rendezvous -----------------------------------------------------------------------------------------------------------

inline void rendezvous(const std::uint8_t* data, std::size_t size) {
    {
        rendezvous_wire::Reader in(data, size);
        if (const auto type = in.header()) {
            switch (*type) {
                case rendezvous_wire::Type::Register: (void)rendezvous_wire::decode_register(in); break;
                default: break;
            }
        }
    }
    // The server, fed the input as a datagram, with and without the invitation requirement.
    for (const bool secured : {false, true}) {
        RendezvousConfig config;
        if (secured) config.trusted_issuers = {fixed_identity(0).public_key()};
        RendezvousServer server(config);
        std::vector<RendezvousDatagram> out;
        const auto now = RendezvousServer::Clock::now();
        server.handle(BufferView(data, size), fuzz_address(1, 4000), now, out);
        for (const auto& reply : out) check(reply.data.size() <= 1500, "a rendezvous reply larger than a datagram");
        out.clear();
        server.handle(BufferView(data, size), fuzz_address(2, 4001), now + std::chrono::seconds(1), out, true);
        server.expire(now + std::chrono::minutes(30));
    }
}

// --- Relay ----------------------------------------------------------------------------------------------------------------

inline void relay(const std::uint8_t* data, std::size_t size) {
    RelayServer server;
    std::vector<RelayDatagram> out;
    auto now = RelayServer::Clock::now();
    // A real client registered first, so that Data messages for it get further than the registration check.
    const Identity& alice = fixed_identity(0);
    const Endpoint at_alice = fuzz_address(9, 5000);
    const auto first = relay_wire::encode_register(alice, relay_wire::Cookie{});
    server.handle(BufferView(first.data(), first.size()), at_alice, now, out);
    if (!out.empty() && out[0].data.size() >= relay_wire::kHeader + relay_wire::kCookieSize) {
        relay_wire::Cookie cookie{};
        std::copy_n(out[0].data.begin() + relay_wire::kHeader, cookie.size(), cookie.begin());
        const auto second = relay_wire::encode_register(alice, cookie);
        out.clear();
        server.handle(BufferView(second.data(), second.size()), at_alice, now, out);
    }
    out.clear();
    server.handle(BufferView(data, size), fuzz_address(1, 4000), now, out);
    server.handle(BufferView(data, size), at_alice, now + std::chrono::milliseconds(10), out);
    for (const auto& reply : out) check(reply.data.size() <= relay_wire::kDataHeader + relay_wire::kMaxPayload, "relay reply size");
    server.expire(now + std::chrono::minutes(5));
}

// --- STUN -----------------------------------------------------------------------------------------------------------------

inline void stun(const std::uint8_t* data, std::size_t size) {
    StunServer server;
    const auto now = StunServer::Clock::now();
    const auto response = server.handle(BufferView(data, size), fuzz_address(3, 3478), now);
    check(response.size() <= 64, "a STUN response larger than the largest answer");
}

// --- Invitation -----------------------------------------------------------------------------------------------------------

inline void invitation(const std::uint8_t* data, std::size_t size) {
    const auto decoded = Invitation::decode(BufferView(data, size));
    if (decoded) {
        const std::vector<PublicKey> issuers = {decoded->issuer, fixed_identity(0).public_key()};
        const PublicKey peer = fixed_identity(1).public_key();
        (void)decoded->check(issuers, decoded->holder, 0, decoded->room, &peer);
        (void)decoded->check(issuers, fixed_identity(1).public_key(), 1, "x", nullptr);
        const auto again = decoded->encode();
        check(again.size() == size && std::equal(again.begin(), again.end(), data), "an invitation changed through encode");
    }
    (void)Invitation::from_hex(std::string(reinterpret_cast<const char*>(data), size));
}

// --- Endpoint text (numeric only: a name would be looked up on the network) ----------------------------------------------

inline void endpoint_text(const std::uint8_t* data, std::size_t size) {
    // Hex letters only inside brackets ([::1]:80): outside, "4044A:4" is a host name, and its lookup on the network
    // can outlast the fuzzer's timeout (seen in CI).
    bool bracketed = false;
    for (std::size_t i = 0; i < size; ++i) {
        const char c = static_cast<char>(data[i]);
        if (c == '[') bracketed = true;
        if (c == ']') bracketed = false;
        const bool hex_letter = (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        const bool numeric = (c >= '0' && c <= '9') || (hex_letter && bracketed) || c == ':' || c == '.' || c == '[' ||
                             c == ']';
        if (!numeric) return;
    }
    const std::string text(reinterpret_cast<const char*>(data), size);
    if (text.empty() || text.front() != '[') {
        // Without brackets the host goes to the resolver: only a strict dotted quad is sure to stay off the network.
        const auto colon = text.rfind(':');
        const std::string host = colon == std::string::npos ? text : text.substr(0, colon);
        std::size_t dots = 0;
        std::size_t run = 0;
        unsigned value = 0;
        for (const char c : host) {
            if (c == '.') {
                if (run == 0) return;
                ++dots;
                run = 0;
                value = 0;
            } else if (c >= '0' && c <= '9') {
                value = value * 10 + static_cast<unsigned>(c - '0');
                if (++run > 3 || value > 255) return;
            } else {
                return;
            }
        }
        if (dots != 3 || run == 0) return;
    }
    if (const auto parsed = Endpoint::parse(text)) {
        const std::string printed = parsed->to_string();
        const auto again = Endpoint::parse(printed);
        check(again.has_value() && *again == *parsed, "an endpoint changed through to_string/parse");
    }
}

#ifndef _WIN32
// What a node does with an authenticated packet: a live node (one per process) and a session opened by a raw peer.
// The input is sealed with the session keys and sent as is: byte 0 picks the packet kind and flags, the rest is the
// body (frames). The decryption always succeeds, so the node's frame reader, acknowledgements, fragment assembly and
// ordering see whatever the fuzzer builds. libFuzzer only: it needs a socket and a thread, so it is not in `targets()`.
inline void session_frames(const std::uint8_t* data, std::size_t size) {
    if (size < 1 || size > 1400) return;
    struct Live {
        Live() { check(static_cast<bool>(server.start()), "the fuzz node did not start"); }
        Node server;
        std::unique_ptr<RawPeer> peer;
        std::uint64_t sent = 0;
    };
    static Live live;
    if (!live.peer || live.server.peers().size() != 1) {
        live.peer = std::make_unique<RawPeer>(live.server.port());
        if (!live.peer->handshake()) return;
        for (int i = 0; i < 200 && live.server.peers().size() != 1; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    // The fresh key exchange messages as well: a peer may send them at any time, in any state, with any body.
    constexpr PacketKind kinds[] = {PacketKind::Ack,         PacketKind::Ping,      PacketKind::Data,        PacketKind::Data,
                                    PacketKind::RekeyRequest, PacketKind::RekeyInit, PacketKind::RekeyReply, PacketKind::RekeyCommit,
                                    PacketKind::RekeyCommitAck};
    const PacketKind kind = kinds[(data[0] & 0x0F) % (sizeof(kinds) / sizeof(kinds[0]))];
    const std::uint8_t flags = static_cast<std::uint8_t>((data[0] >> 4) & 7);
    live.peer->send_sealed(kind, flags, std::vector<Byte>(data + 1, data + size));
    if (++live.sent % 64 == 0) std::this_thread::sleep_for(std::chrono::milliseconds(2));  // let the loop keep up
    check(live.server.stats().decryption_failures == 0, "an authentic packet was counted as forged");
}
#endif

// All targets, for the smoke test.
struct Target {
    const char* name;
    void (*run)(const std::uint8_t*, std::size_t);
};

inline const std::vector<Target>& targets() {
    static const std::vector<Target> all = {
        {"header", header},         {"frames", frames_body}, {"handshake", handshake},
        {"rendezvous", rendezvous}, {"relay", relay},        {"stun", stun},
        {"invitation", invitation}, {"endpoint", endpoint_text},
    };
    return all;
}

}  // namespace zephyr::fuzz
