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
#include "platform/net.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/extras/delta.hpp"
#include "zephyr/extras/introductions.hpp"
#include "zephyr/extras/quantize.hpp"
#include "zephyr/extras/routing.hpp"
#include "zephyr/mesh.hpp"
#include "zephyr/extras/rpc.hpp"
#include "zephyr/extras/transfer.hpp"
#include "zephyr/invitation.hpp"
#include "zephyr/pipeline/compression.hpp"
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
        if (secured) config.trusted_issuers.push_back(fixed_identity(0).public_key());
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
    constexpr PacketKind kinds[] = {PacketKind::Ack,          PacketKind::Ping,          PacketKind::Data,         PacketKind::Data,
                                    PacketKind::RekeyRequest,  PacketKind::RekeyInit,     PacketKind::RekeyReply,   PacketKind::RekeyCommit,
                                    PacketKind::RekeyCommitAck, PacketKind::ClockRequest, PacketKind::ClockReply,   PacketKind::PathChallenge,
                                    PacketKind::PathResponse,  PacketKind::MtuProbe,      PacketKind::MtuReply,     PacketKind::Ticket};
    const PacketKind kind = kinds[(data[0] & 0x0F) % (sizeof(kinds) / sizeof(kinds[0]))];
    const std::uint8_t flags = static_cast<std::uint8_t>((data[0] >> 4) & 7);
    live.peer->send_sealed(kind, flags, std::vector<Byte>(data + 1, data + size));
    if (++live.sent % 64 == 0) std::this_thread::sleep_for(std::chrono::milliseconds(2));  // let the loop keep up
    check(live.server.stats().decryption_failures == 0, "an authentic packet was counted as forged");
}
#endif

// --- Extras: what the peer of a session sends to the application-level helpers -------------------------------------------

// Cuts an input into messages: a length byte, then that many bytes (the last one may be shorter).
template <class Each>
void each_message(const std::uint8_t* data, std::size_t size, Each&& each) {
    while (size > 0) {
        const std::size_t length = std::min<std::size_t>(data[0], size - 1);
        each(BufferView(data + 1, length));
        data += 1 + length;
        size -= 1 + length;
    }
}

inline void codecs(const std::uint8_t* data, std::size_t size) {
    const std::size_t half = size / 2;
    const BufferView a(data, half);
    const BufferView b(data + half, size - half);
    if (const auto decoded = extras::delta_decode(a, b, 1 << 16)) check(decoded->size() <= 1 << 16, "a delta past its limit");
    const auto round = extras::delta_decode(a, extras::delta_encode(a, b));
    check(round.has_value() && std::equal(round->begin(), round->end(), b.begin(), b.end()), "delta round trip");
    extras::SnapshotDecoder decoder(4, 1 << 16);
    each_message(data, size, [&](BufferView m) { (void)decoder.decode(m); });
    extras::BitReader bits(a);
    for (const Byte width : b) {
        const auto value = bits.read(width);
        if (!value) break;
        (void)extras::dequantize_quat(*value, width);
    }
    std::array<Byte, 4096> out;
    const auto inflated = compression::decompress(BufferView(data, size), MutableBufferView(out.data(), out.size()));
    check(!inflated || inflated.value() <= out.size(), "decompression past the output");
}

inline void helpers(const std::uint8_t* data, std::size_t size) {
    static Node node;  // not started: every answer is refused, which is one more path to survive
    const PeerHandle peer{PeerId{7}};
    extras::Rpc rpc(node);
    rpc.add_method(1, [](PeerHandle, BufferView in) -> extras::Rpc::Response { return std::vector<Byte>(in.begin(), in.end()); });
    extras::RouteMonitor routes(node);
    extras::IntroductionsConfig config;
    config.accept = [](const PublicKey&, const PublicKey&) { return true; };
    extras::Introductions introductions(node, config);
    MessageInfo info;
    each_message(data, size, [&](BufferView m) {
        for (const std::uint8_t channel : {std::uint8_t{0}, extras::RouteMonitorConfig{}.channel, config.channel}) {
            info.channel = channel;
            (void)rpc.handle(peer, m, info);
            (void)routes.handle(peer, m, info);
            (void)introductions.handle(peer, m, info);
        }
    });
}

// A peer that offers files under any name, with one file already there: it must never change, and nothing may appear
// outside the directory.
inline void transfer(const std::uint8_t* data, std::size_t size) {
    namespace fs = std::filesystem;
    static const fs::path root = [] {
        std::array<Byte, 8> random{};
        random_bytes(random);
        fs::path made = fs::temp_directory_path() / ("zephyr_fuzz_" + std::to_string(load_le64(random.data())));
        fs::create_directories(made);
        return made;
    }();
    static Node node;
    const fs::path in = root / "in";
    fs::remove_all(in);
    fs::create_directories(in);
    const fs::path kept = in / "a";
    std::ofstream(kept, std::ios::binary) << "precious";
    {
        extras::FileTransfer files(node);
        files.on_offer([&](PeerHandle, const std::string& name, std::uint64_t) -> std::optional<fs::path> {
            return in / fs::path(name).filename();
        });
        each_message(data, size, [&](BufferView m) { (void)files.handle(PeerHandle{PeerId{1}}, m); });
    }
    std::ifstream back(kept, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(back)), std::istreambuf_iterator<char>());
    check(text == "precious", "a transfer damaged an existing file");
    check(std::distance(fs::directory_iterator(root), fs::directory_iterator()) == 1, "a file outside the directory");
}

// A member of a mesh that sends what it likes: raw messages on the channels of the mesh and of its tunnels, and statements
// that are properly signed by a few members of its own invention. The mesh must never count more members than its limit.
inline void mesh(const std::uint8_t* data, std::size_t size) {
    constexpr std::size_t kMost = 6;
    struct Live {
        Live() : victim(node, [] {
            MeshConfig config;
            config.max_members = kMost;
            config.announce_interval = std::chrono::milliseconds(200);
            config.member_timeout = std::chrono::milliseconds(500);
            return config;
        }()) {
            for (int i = 0; i < 12; ++i) made_up.push_back(Identity::generate());
            victim.on_message([](const PublicKey&, std::span<const std::uint8_t>, MessageInfo) {});
            check(node.start() && rogue.start(), "the fuzz nodes did not start");
        }
        ~Live() { rogue.stop(); }
        Node node;
        Mesh victim;
        Node rogue;
        std::vector<Identity> made_up;
        PeerHandle peer;
        std::uint64_t number = 1;
        std::uint64_t sent = 0;
    };
    static Live live;
    const auto say = [&](std::span<const Byte> message, std::uint8_t channel) {
        (void)live.rogue.send_to(live.peer, message, SendFlags::Reliable, channel);
        if (++live.sent % 64 == 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    };
    // The Blake2b tag of the network named "".
    static constexpr std::array<Byte, 16> tag = {0xca, 0xe6, 0x69, 0x41, 0xd9, 0xef, 0xbd, 0x40,
                                                 0x4e, 0x4d, 0x88, 0x75, 0x8e, 0xa6, 0x76, 0x70};
    if (live.node.peers().empty() || !live.rogue.remote_endpoint(live.peer)) {
        Endpoint to;
        to.address = {127, 0, 0, 1};
        to.port = live.node.port();
        const auto peer = live.rogue.connect(to, ConnectOptions{}.udp());
        if (!peer) return;
        live.peer = peer.value();
        for (int i = 0; i < 200 && !live.rogue.peer_identity(live.peer); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        std::vector<Byte> hello(23 + 32, 0);
        hello[0] = 1;
        std::copy(tag.begin(), tag.end(), hello.begin() + 1);
        hello[17] = 100;
        hello[21] = 1;
        std::copy(live.rogue.public_key().begin(), live.rogue.public_key().end(), hello.begin() + 23);
        say(hello, 251);
    }
    each_message(data, size, [&](BufferView m) {
        if (m.size() < 2) return;
        const BufferView rest = m.subspan(1);
        if (m[0] % 4 == 0) return say(rest, 251);
        if (m[0] % 4 == 1) return say(rest, 250);
        if (m[0] % 4 == 2) return say(rest, 0);
        const Identity& who = live.made_up[rest[0] % live.made_up.size()];
        std::vector<Byte> statement(43, 0);
        std::copy(who.public_key().begin(), who.public_key().end(), statement.begin());
        store_le64(statement.data() + 32, rest.size() > 1 && rest[1] == 0xFF ? ~std::uint64_t{0} : ++live.number);
        statement[40] = rest.size() > 1 ? rest[1] & 1 : 0;
        for (std::size_t i = 2; i < rest.size(); ++i) {
            const std::size_t pick = rest[i] % (live.made_up.size() + 2);
            const PublicKey& link = pick < live.made_up.size() ? live.made_up[pick].public_key()
                                    : pick == live.made_up.size() ? live.node.public_key() : live.rogue.public_key();
            statement.insert(statement.end(), link.begin(), link.end());
        }
        store_le16(statement.data() + 41, static_cast<std::uint16_t>((statement.size() - 43) / 32));
        std::vector<Byte> signed_bytes = {'z', 'e', 'p', 'h', 'y', 'r', '9', 's', 'm', 'e', 's', 'h'};
        signed_bytes.insert(signed_bytes.end(), tag.begin(), tag.end());
        signed_bytes.insert(signed_bytes.end(), statement.begin(), statement.end());
        const Signature signature = who.sign(signed_bytes);
        std::vector<Byte> out = {2, 0, 0, 0, 0};
        out[2] = rest.size() > 1 ? rest[1] : Byte{0};  // its age, up to a minute
        out.insert(out.end(), statement.begin(), statement.end());
        out.insert(out.end(), signature.begin(), signature.end());
        say(out, 251);
        (void)live.victim.send(who.public_key(), rest);
    });
    check(live.victim.size() <= kMost, "a mesh past its limit");
}

#ifndef _WIN32
// Before any key: datagrams from an unknown address to a live node, as handshake packets with a well-formed header (or as
// they are, for the odd kinds). A new source address now and then, so attempts start over.
inline void unauthenticated(const std::uint8_t* data, std::size_t size) {
    static Node node = [] {
        NodeConfig config;
        config.allow_unprotected = true;
        config.allow_authenticated_only = true;
        config.handshake_timeout = std::chrono::milliseconds(50);
        return Node(config);
    }();
    static const bool started = static_cast<bool>(node.start());
    check(started, "the fuzz node did not start");
    static std::unique_ptr<RawPeer> peer;
    static std::uint64_t runs = 0;
    if (runs++ % 16 == 0) peer = std::make_unique<RawPeer>(node.port());
    each_message(data, size, [&](BufferView m) {
        if (m.empty()) return;
        constexpr PacketKind kinds[] = {PacketKind::HandshakeInit, PacketKind::HandshakeResponse, PacketKind::HandshakeFinish,
                                        PacketKind::ResumeInit,    PacketKind::ResumeResponse,    PacketKind::Data,
                                        PacketKind::HandshakeRetry, PacketKind::PathChallenge};
        peer->send_plain(kinds[m[0] % 8], m.subspan(1));
    });
    if (runs % 64 == 0) std::this_thread::sleep_for(std::chrono::milliseconds(2));
}

// The same as session_frames over TCP: whole messages (compressed or not), every sealed kind, and the raw stream itself.
inline void tcp_session(const std::uint8_t* data, std::size_t size) {
    struct Link {
        int fd = -1;
        Identity identity;
        SendKeys keys;
        ~Link() {
            if (fd >= 0) ::close(fd);
        }
        bool write(const std::vector<Byte>& bytes) {
            return ::send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(bytes.size());
        }
        static std::vector<Byte> framed(PacketKind kind, BufferView body) {
            std::vector<Byte> packet(kHeaderSize + body.size());
            PacketHeader header;
            header.kind = kind;
            header.length = static_cast<std::uint32_t>(body.size());
            encode_header(header, packet.data());
            std::copy(body.begin(), body.end(), packet.begin() + kHeaderSize);
            return packet;
        }
        bool open(std::uint16_t port) {
            fd = ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in to{};
            to.sin_family = AF_INET;
            to.sin_port = htons(port);
            to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (::connect(fd, reinterpret_cast<const sockaddr*>(&to), sizeof(to)) != 0) return false;
            Handshake handshake(Handshake::Role::Initiator, identity);
            if (!write(framed(PacketKind::HandshakeInit, handshake.init()))) return false;
            std::array<Byte, kHeaderSize + Handshake::kResponseSize> response{};
            if (::recv(fd, response.data(), response.size(), MSG_WAITALL) != static_cast<ssize_t>(response.size())) return false;
            const auto finish = handshake.finish_initiator(BufferView(response.data() + kHeaderSize, Handshake::kResponseSize));
            if (!finish || !write(framed(PacketKind::HandshakeFinish, finish.value()))) return false;
            keys.init(handshake.keys().send, handshake.suite(), {});
            return true;
        }
        bool send_sealed(PacketKind kind, std::uint8_t flags, BufferView body) {
            std::vector<Byte> packet(kHeaderSize + body.size() + kTagSize);
            PacketHeader header;
            header.kind = kind;
            header.flags = flags;
            header.length = static_cast<std::uint32_t>(body.size() + kTagSize);
            header.sequence = keys.next_sequence(sequence_units(header.length));
            encode_header(header, packet.data());
            Byte* sealed = packet.data() + kHeaderSize;
            keys.seal(header.sequence, BufferView(packet.data(), kHeaderSize), body.data(), body.size(), sealed,
                      sealed + body.size());
            return write(packet);
        }
    };
    static Node node;
    static const bool started = static_cast<bool>(node.start());
    check(started, "the fuzz node did not start");
    static std::unique_ptr<Link> link;
    if (link) {  // the answers are read, and a session the node ended starts over
        std::array<Byte, 4096> sink;
        ssize_t n = 0;
        while ((n = ::recv(link->fd, sink.data(), sink.size(), MSG_DONTWAIT)) > 0) {}
        if (n == 0) link.reset();
    }
    if (!link) {
        link = std::make_unique<Link>();
        if (!link->open(node.port())) {
            link.reset();
            return;
        }
    }
    bool open = true;
    each_message(data, size, [&](BufferView m) {
        if (m.empty() || !open) return;
        const Byte what = m[0];
        if (what == 0xFF) {
            open = link->write(std::vector<Byte>(m.begin() + 1, m.end()));  // not a frame of ours at all
        } else if ((what & 1) == 0) {
            open = link->send_sealed(PacketKind::Data, static_cast<std::uint8_t>((what >> 1) & 3), m.subspan(1));
        } else {
            open = link->send_sealed(static_cast<PacketKind>(1 + (what >> 1) % 23), 0, m.subspan(1));
        }
    });
    if (!open) link.reset();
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
        {"invitation", invitation}, {"endpoint", endpoint_text}, {"codecs", codecs},
        {"helpers", helpers},       {"transfer", transfer},
    };
    return all;
}

}  // namespace zephyr::fuzz
