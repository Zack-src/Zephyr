// Hardening tests that stay on loopback: counters that wrap at 2^32, and the handling of packets after decryption
// (what an authenticated but hostile peer can send).
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <random>
#include <set>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "../fuzz/raw_peer.hpp"
#include "node_impl.hpp"
#include "crypto/aes_gcm.hpp"
#include "platform/net.hpp"
#include "test.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/pipeline/frames.hpp"
#include "zephyr/pipeline/header.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace std::chrono_literals;

// --- Counters that wrap ---------------------------------------------------------------------------------------------

// The receiver remembers unordered messages above its floor in a set and advances the floor while the smallest one
// equals it. With plain `<` the smallest id after the wrap is 0, not the floor, and the floor never moves again.
ZTEST(message_counters_order_around_the_32_bit_wrap) {
    const detail::WrapLess less;
    ZCHECK(less(0xFFFFFFF0u, 5u));
    ZCHECK(!less(5u, 0xFFFFFFF0u));
    ZCHECK(!less(7u, 7u));
    ZCHECK(less(0u, 1u));

    std::set<std::uint32_t, detail::WrapLess> done{5u, 0xFFFFFFFEu, 0u, 0xFFFFFFFFu, 2u};
    std::vector<std::uint32_t> order(done.begin(), done.end());
    const std::vector<std::uint32_t> expected{0xFFFFFFFEu, 0xFFFFFFFFu, 0u, 2u, 5u};
    ZCHECK(order == expected);

    // The loop of NodeImpl::on_message, on a floor just below the wrap: ids FFFFFFFE, FFFFFFFF and 0 are consumed.
    done = {0xFFFFFFFEu, 0xFFFFFFFFu, 0u, 2u};
    std::uint32_t floor = 0xFFFFFFFEu;
    while (!done.empty() && *done.begin() == floor) {
        done.erase(done.begin());
        ++floor;
    }
    ZCHECK_EQ(floor, 1u);  // FFFFFFFE, FFFFFFFF, 0 consumed; 1 is missing, so 2 stays
    ZCHECK_EQ(done.size(), static_cast<std::size_t>(1));
}

// --- Packets after decryption -----------------------------------------------------------------------------------------

#ifndef _WIN32
namespace {

void put(std::vector<Byte>& out, const Byte* data, std::size_t size) { out.insert(out.end(), data, data + size); }

// Random but mostly well-formed frames: the reader accepts them, so they reach acks, fragment assembly, ordering and
// delivery. Occasionally a byte is damaged to reach the error paths as well.
std::vector<Byte> random_body(std::mt19937_64& rng) {
    std::vector<Byte> body;
    const int count = 1 + static_cast<int>(rng() % 4);
    for (int f = 0; f < count; ++f) {
        if (rng() % 5 == 0) {
            std::array<frames::AckRange, 3> ranges;
            std::uint64_t high = rng() % 400;
            const std::size_t n = 1 + rng() % ranges.size();
            std::size_t used = 0;
            for (; used < n; ++used) {
                const std::uint64_t width = rng() % 8;
                if (high < width) break;
                ranges[used] = {high - width, high};
                if (high - width < 4) {
                    ++used;
                    break;
                }
                high = high - width - 2 - rng() % 3;
            }
            if (used == 0) continue;
            Byte scratch[64];
            Byte* end = frames::write_ack(scratch, ranges.data(), used, rng() % 5000);
            put(body, scratch, static_cast<std::size_t>(end - scratch));
            continue;
        }
        frames::Message m;
        m.flags = static_cast<std::uint8_t>(rng() & frames::flags::kKnown);
        if (m.flags & frames::flags::kReliable) m.flags &= ~frames::flags::kSequenced;
        else m.flags &= ~frames::flags::kUnordered;
        m.flags &= ~frames::flags::kToEnd;
        m.channel = static_cast<std::uint8_t>(rng() % 4);
        m.id = static_cast<std::uint32_t>(rng() % 50);
        m.count = static_cast<std::uint16_t>(1 + rng() % 5);
        m.index = static_cast<std::uint16_t>(rng() % m.count);
        m.offset = static_cast<std::uint32_t>((rng() % 8) * 100);
        m.length = static_cast<std::uint32_t>(rng() % 120);
        Byte head[32];
        Byte* payload = frames::write_message(head, m);
        put(body, head, static_cast<std::size_t>(payload - head));
        for (std::uint32_t i = 0; i < m.length; ++i) body.push_back(static_cast<Byte>(rng()));
    }
    if (!body.empty() && rng() % 6 == 0) body[rng() % body.size()] = static_cast<Byte>(rng());
    if (rng() % 10 == 0) body.resize(rng() % (body.size() + 1));
    return body;
}

}  // namespace

ZTEST(a_session_peer_that_seals_hostile_frames_cannot_hurt_the_node) {
    Node server;
    ZCHECK(server.start());
    std::atomic<std::uint64_t> delivered{0};
    server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++delivered; });

    RawPeer peer(server.port());
    ZCHECK(peer.handshake());
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));

    std::mt19937_64 rng(2024);
    for (int i = 0; i < 6000 && server.peers().size() == 1; ++i) {
        const PacketKind kind = rng() % 8 == 0 ? PacketKind::Ack : rng() % 20 == 0 ? PacketKind::Ping : PacketKind::Data;
        const std::uint8_t flags = static_cast<std::uint8_t>(rng() % 8);
        peer.send_sealed(kind, flags, random_body(rng));
        if (i % 200 == 199) std::this_thread::sleep_for(5ms);  // let the loop keep up with the socket buffer
    }
    std::this_thread::sleep_for(200ms);

    // Everything was authentic: no packet counted as forged. Plenty of frames were well formed and reached delivery.
    ZCHECK_EQ(server.stats().decryption_failures, static_cast<std::uint64_t>(0));
    ZCHECK(delivered.load() > 0);

    // The node still serves an honest client, whether or not it kept the hostile session.
    Node client;
    std::atomic<int> got{0};
    server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        if (data.size() == 3 && data[0] == 'o' && data[1] == 'k') ++got;
    });
    ZCHECK(client.start());
    Endpoint to;
    to.address = {127, 0, 0, 1};
    to.port = server.port();
    ConnectOptions options;
    options.transport = Transport::Udp;
    const auto honest = client.connect(to, options);
    ZCHECK(honest);
    ZCHECK(ztest::wait_until([&] { return client.peer_identity(honest.value()).has_value(); }));
    const std::array<Byte, 3> hello{'o', 'k', '!'};
    ZCHECK(client.send_to(honest.value(), hello, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return got.load() == 1; }));
}

ZTEST(hostile_key_exchange_messages_cannot_hurt_a_session) {
    Node server;
    ZCHECK(server.start());
    std::atomic<std::uint64_t> delivered{0};
    server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++delivered; });
    RawPeer peer(server.port());
    ZCHECK(peer.handshake());
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));

    // Every key exchange message, at any time, with any body or none: wrong sizes, bad signatures, a commit with no
    // exchange behind it, replies nobody asked for. None of it may change the keys or crash the node.
    std::mt19937_64 rng(77);
    const PacketKind kinds[] = {PacketKind::RekeyRequest, PacketKind::RekeyInit, PacketKind::RekeyReply,
                                PacketKind::RekeyCommit, PacketKind::RekeyCommitAck};
    for (int i = 0; i < 400 && server.peers().size() == 1; ++i) {
        std::vector<Byte> body(rng() % 3 == 0 ? 0 : rng() % 140);
        for (Byte& b : body) b = static_cast<Byte>(rng());
        if (rng() % 4 == 0) body.resize(rng() % 2 == 0 ? Rekey::kInitSize : 8);
        peer.send_sealed(kinds[rng() % 5], 0, body);
        if (i % 50 == 49) std::this_thread::sleep_for(5ms);
    }
    std::this_thread::sleep_for(100ms);
    ZCHECK_EQ(server.stats().key_exchanges, static_cast<std::uint64_t>(0));
    ZCHECK_EQ(server.stats().decryption_failures, static_cast<std::uint64_t>(0));

    // The session still carries data under its keys.
    ZCHECK(server.peers().size() == 1);
    peer.send_sealed(PacketKind::Ping, 0, {});
    std::this_thread::sleep_for(50ms);
    ZCHECK(server.peers().size() == 1);
}

// A HandshakeInit whose key-policy byte decodes to a shift the key schedule cannot use (> 62) must not drive the
// responder into `1 << shift` / `sequence >> shift` with an out-of-range exponent (undefined behaviour, caught by
// UBSan). The value is clamped, so the handshake still completes and the session carries data.
ZTEST(a_hostile_key_policy_shift_is_clamped_and_the_session_works) {
    Node server;
    ZCHECK(server.start());
    std::atomic<int> got{0};
    server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        if (data.size() == 3 && data[0] == 'o') ++got;
    });

    RawPeer peer(server.port());
    KeyPolicy policy;
    policy.shift = 62;  // the initiator's own keys match the responder's clamp (both end at 62)
    ZCHECK(peer.handshake(policy, 0x7F));  // 0x7F on the wire -> decode_policy would give shift 126 without the clamp
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));

    // One reliable message, as a single MESSAGE frame, sealed under the agreed keys.
    frames::Message message;
    message.flags = frames::flags::kReliable;
    message.id = 0;
    message.length = 3;
    Byte head[32];
    Byte* payload = frames::write_message(head, message);
    std::vector<Byte> body(head, payload);
    const char* text = "ok!";
    body.insert(body.end(), text, text + 3);
    peer.send_sealed(PacketKind::Data, frames::flags::kReliable, body);

    ZCHECK(ztest::wait_until([&] { return got.load() == 1; }));
    ZCHECK_EQ(server.stats().decryption_failures, static_cast<std::uint64_t>(0));
}

// Before the session has keys, a TCP peer must not be able to make the node reserve a large receive buffer by
// announcing a huge frame length: such a frame is refused and the connection closed.
ZTEST(a_pre_handshake_tcp_peer_cannot_force_a_large_allocation) {
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    Node server(config);
    ZCHECK(server.start());

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ZCHECK(fd >= 0);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(server.port());
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ZCHECK(::connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0);

    // A valid header, kind HandshakeInit, but a length far above kHandshakeMaxBody and never followed by a body.
    PacketHeader header;
    header.kind = PacketKind::HandshakeInit;
    header.length = static_cast<std::uint32_t>(config.max_message_size);  // what the node would have allocated
    std::array<Byte, kHeaderSize> frame{};
    encode_header(header, frame.data());
    ZCHECK(::send(fd, frame.data(), frame.size(), 0) == static_cast<ssize_t>(frame.size()));

    // The node refuses it and closes: recv sees EOF (0) quickly, instead of the connection hanging open while the
    // node waits for the announced bytes.
    pollfd pf{fd, POLLIN, 0};
    const bool readable = ::poll(&pf, 1, 3000) > 0;
    ZCHECK(readable);
    char scratch[8];
    ZCHECK_EQ(::recv(fd, scratch, sizeof(scratch), 0), static_cast<ssize_t>(0));
    ::close(fd);
}

namespace {

Endpoint on_loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

void put_message(std::vector<Byte>& body, const frames::Message& message, const std::vector<Byte>& payload) {
    Byte head[32];
    const Byte* end = frames::write_message(head, message);
    put(body, head, static_cast<std::size_t>(end - head));
    put(body, payload.data(), payload.size());
}

}  // namespace

// connect() to an address that already has an inbound handshake under way must not adopt it when that handshake was
// answered on other terms: the session would come up without the pre-shared key, or in clear.
ZTEST(connect_does_not_adopt_an_inbound_handshake_that_lacks_its_key_or_protection) {
    for (const bool with_key : {true, false}) {
        NodeConfig config;
        config.allow_unprotected = true;
        Node node(config);
        std::atomic<int> connected{0};
        node.on_peer_connected([&](PeerHandle) { ++connected; });
        ZCHECK(node.start());

        RawPeer raw(node.port(), with_key ? supported_suites() : suite_bit(CipherSuite::None));
        ZCHECK(raw.begin());
        ConnectOptions options = ConnectOptions{}.udp();
        if (with_key) options = options.shared_key(std::array<Byte, 32>{1, 2, 3});
        ZCHECK(node.connect(on_loopback(raw.port()), options));
        (void)raw.finish();
        std::this_thread::sleep_for(300ms);
        ZCHECK_EQ(connected.load(), 0);
        ZCHECK(node.peers().empty());
    }
}

// The same through the simultaneous open: an init that offers less than this end asked for is not answered.
ZTEST(a_simultaneous_open_cannot_lower_the_protection_asked_for) {
    NodeConfig config;
    config.allow_unprotected = true;
    Node node(config);
    ZCHECK(node.start());
    RawPeer raw(node.port());
    ZCHECK(node.connect(on_loopback(raw.port()), ConnectOptions{}.udp().punch()));
    Identity identity;
    for (int i = 0; i < 40; ++i) {  // the smaller ephemeral key keeps the initiator role: one of these wins
        Handshake other(Handshake::Role::Initiator, identity, suite_bit(CipherSuite::None));
        raw.send_plain(PacketKind::HandshakeInit, other.init());
        std::vector<Byte> got;
        while (raw.receive(got, 10)) {
            const auto header = decode_header(got);
            ZCHECK(header && header->kind != PacketKind::HandshakeResponse);
        }
    }
}

// One init from a spoofed address must not be worth a stream of responses sent to that address.
ZTEST(a_responder_answers_an_init_once_and_does_not_repeat_by_itself) {
    Node server;
    ZCHECK(server.start());
    RawPeer peer(server.port());
    ZCHECK(peer.begin());
    std::vector<Byte> extra;
    ZCHECK(!peer.receive(extra, 1500));
    ZCHECK(peer.finish());
}

// Handshake packets are not authenticated and their source can be spoofed: neither a forged finish nor an init sent
// ahead of the real one may keep an honest peer out.
ZTEST(spoofed_handshake_packets_do_not_keep_an_honest_peer_out) {
    Node server;
    ZCHECK(server.start());
    {
        RawPeer peer(server.port());
        ZCHECK(peer.begin());
        peer.send_plain(PacketKind::HandshakeFinish, std::vector<Byte>(Handshake::kFinishSize, 7));
        std::this_thread::sleep_for(100ms);
        ZCHECK(peer.finish());
    }
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));
    {
        RawPeer peer(server.port());
        Identity other;
        Handshake spoofed(Handshake::Role::Initiator, other);
        peer.send_plain(PacketKind::HandshakeInit, spoofed.init());
        std::vector<Byte> answer;
        ZCHECK(peer.receive(answer));
        std::this_thread::sleep_for(1200ms);
        ZCHECK(peer.begin());
        ZCHECK(peer.finish());
    }
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 2; }));
}

// Spoofed inits take a bounded share of the pending handshakes: past it an address must prove that it receives, and an
// honest peer still gets in. The refusal keeps nothing and is worth less than what caused it.
ZTEST(a_flood_of_inits_from_silent_addresses_leaves_room_for_an_honest_peer) {
    for (const Transport transport : {Transport::Udp, Transport::Tcp}) {
        NodeConfig config;
        config.max_pending_handshakes = 16;
        Node server(config);
        ZCHECK(server.start());
        std::vector<std::unique_ptr<RawPeer>> flood;
        int answered = 0;
        int retried = 0;
        for (int i = 0; i < 40; ++i) {
            flood.push_back(std::make_unique<RawPeer>(server.port()));
            flood.back()->send_init();
            ZCHECK(flood.back()->receive_answer());
            flood.back()->retry_cookie() ? ++retried : ++answered;
        }
        ZCHECK_EQ(answered, 8);  // half of the places
        ZCHECK_EQ(retried, 32);
        ZCHECK_EQ(server.stats().handshake_retries, static_cast<std::uint64_t>(32));

        Node client;
        std::atomic<bool> connected{false};
        client.on_peer_connected([&](PeerHandle) { connected = true; });
        ZCHECK(client.start());
        ZCHECK(client.connect(on_loopback(server.port()), transport == Transport::Udp ? ConnectOptions{}.udp() : ConnectOptions{}));
        ZCHECK(ztest::wait_until([&] { return connected.load() && server.peers().size() == 1; }));
    }
}

ZTEST(a_handshake_cookie_is_good_for_one_address_and_one_attempt) {
    NodeConfig config;
    config.handshake_cookie_threshold = 0;
    Node server(config);
    ZCHECK(server.start());
    RawPeer peer(server.port());
    peer.send_init();
    ZCHECK(peer.receive_answer());
    const auto cookie = peer.retry_cookie();
    ZCHECK(cookie.has_value());
    peer.move();  // the same init and cookie from another address
    peer.send_init(*cookie);
    ZCHECK(peer.receive_answer());
    ZCHECK(peer.retry_cookie().has_value());
    ZCHECK(*peer.retry_cookie() != *cookie);

    RawPeer other(server.port());  // another init with somebody else's cookie
    other.send_init(*cookie);
    ZCHECK(other.receive_answer());
    ZCHECK(other.retry_cookie().has_value());
    ZCHECK(other.handshake());
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));
}

// One machine with a real address cannot hold every place either.
ZTEST(one_source_holds_a_bounded_number_of_pending_handshakes) {
    NodeConfig config;
    config.handshake_cookie_threshold = 0;
    config.max_pending_handshakes_per_source = 4;
    Node server(config);
    ZCHECK(server.start());
    std::vector<std::unique_ptr<RawPeer>> peers;
    int answered = 0;
    for (int i = 0; i < 8; ++i) {
        peers.push_back(std::make_unique<RawPeer>(server.port()));
        peers.back()->send_init();
        ZCHECK(peers.back()->receive_answer());
        const auto cookie = peers.back()->retry_cookie();
        ZCHECK(cookie.has_value());
        peers.back()->send_init(*cookie);
        if (peers.back()->receive_answer(200)) ++answered;
    }
    ZCHECK_EQ(answered, 4);
}

ZTEST(nodes_connect_and_resume_when_every_address_must_prove_itself) {
    NodeConfig config;
    config.handshake_cookie_threshold = 0;
    config.session_resumption = true;
    config.pre_shared_key.reset();
    Node server(config);
    Node client(config);
    std::atomic<int> connected{0};
    client.on_peer_connected([&](PeerHandle) { ++connected; });
    ZCHECK(server.start());
    ZCHECK(client.start());
    for (int round = 1; round <= 3; ++round) {
        const auto peer = client.connect(on_loopback(server.port()), ConnectOptions{}.udp());
        ZCHECK(peer);
        ZCHECK(ztest::wait_until([&] { return connected.load() == round && server.peers().size() == 1; }));
        std::this_thread::sleep_for(150ms);  // the ticket
        client.disconnect(peer.value());
        ZCHECK(ztest::wait_until([&] { return client.peers().empty() && server.peers().empty(); }));
    }
    ZCHECK(server.stats().handshake_retries >= 3);
}

// Anyone who can write the responder's address on a datagram could end a connect(): answers that do not come from
// somebody who saw the init are ignored.
ZTEST(forged_answers_do_not_end_a_connection_attempt) {
    Node client;
    std::atomic<int> failed{0};
    std::atomic<int> connected{0};
    client.on_error([&](const Endpoint&, Error) { ++failed; });
    client.on_peer_connected([&](PeerHandle) { ++connected; });
    ZCHECK(client.start());
    RawPeer raw(client.port());
    ZCHECK(client.connect(on_loopback(raw.port()), ConnectOptions{}.udp()));
    std::vector<Byte> init;
    ZCHECK(raw.receive(init));
    ZCHECK_EQ(init.size(), kHeaderSize + Handshake::kInitSize);

    raw.send_plain(PacketKind::HandshakeResponse, std::vector<Byte>(Handshake::kResponseSize, 1));
    raw.send_plain(PacketKind::HandshakeResponse, std::vector<Byte>(3, 1));
    raw.send_plain(PacketKind::ResumeResponse, std::vector<Byte>(1, 0));
    raw.send_plain(PacketKind::HandshakeRetry, std::vector<Byte>(Handshake::kRetrySize, 1));
    std::this_thread::sleep_for(100ms);
    ZCHECK_EQ(failed.load(), 0);

    Identity identity;
    Handshake responder(Handshake::Role::Responder, identity);
    const auto response = responder.respond(BufferView(init).subspan(kHeaderSize));
    ZCHECK(response);
    raw.send_plain(PacketKind::HandshakeResponse, response.value());
    std::vector<Byte> finish;
    do {
        ZCHECK(raw.receive(finish));
    } while (decode_header(finish).value().kind == PacketKind::HandshakeInit);  // repeated meanwhile
    ZCHECK(responder.finish_responder(BufferView(finish).subspan(kHeaderSize)));
    ZCHECK(responder.peer_identity() == client.public_key());
    ZCHECK_EQ(failed.load(), 0);
}

// Without protection every packet "opens", so a packet from an unknown address proves nothing about whose it is: it
// must not make the session follow it.
ZTEST(a_session_without_protection_does_not_follow_a_packet_from_elsewhere) {
    NodeConfig config;
    config.allow_unprotected = true;
    Node server(config);
    ZCHECK(server.start());
    RawPeer peer(server.port(), suite_bit(CipherSuite::None));
    ZCHECK(peer.handshake());
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));

    peer.move();  // stands for anybody: the packets carry nothing secret
    peer.send_sealed(PacketKind::Ping, 0, {});
    std::this_thread::sleep_for(300ms);
    ZCHECK_EQ(server.stats().path_challenges, static_cast<std::uint64_t>(0));
    ZCHECK_EQ(server.stats().migrations, static_cast<std::uint64_t>(0));
}

// One-byte pieces of large messages that never complete: what the node holds for them is bounded, and the session that
// goes past what any sender may have outstanding ends.
ZTEST(incomplete_messages_cannot_grow_the_memory_of_a_session) {
    for (const std::uint8_t extra : {std::uint8_t{0}, frames::flags::kUnordered}) {
        Node server;
        ZCHECK(server.start());
        RawPeer peer(server.port());
        ZCHECK(peer.handshake());
        ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));
        frames::Message message;
        message.flags = static_cast<std::uint8_t>(frames::flags::kReliable | frames::flags::kFragment | extra);
        message.count = static_cast<std::uint16_t>(frames::kMaxPieces);
        message.length = 1;
        for (int packet = 0; packet < 100 && !server.peers().empty(); ++packet) {
            std::vector<Byte> body;
            for (int i = 0; i < 40; ++i) {
                message.channel = static_cast<std::uint8_t>(packet);
                message.id = static_cast<std::uint32_t>(i + 1);
                put_message(body, message, {1});
            }
            peer.send_sealed(PacketKind::Data, 0, body);
            std::this_thread::sleep_for(2ms);
        }
        ZCHECK(ztest::wait_until([&] { return server.peers().empty(); }, 2s));
    }
}

// The other side of that limit: all that an honest sender may have outstanding behind one lost message is kept.
ZTEST(a_full_window_of_messages_behind_a_lost_one_is_delivered) {
    for (const std::uint8_t extra : {std::uint8_t{0}, frames::flags::kUnordered}) {
        Node server;
        std::atomic<std::uint32_t> delivered{0};
        server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++delivered; });
        ZCHECK(server.start());
        RawPeer peer(server.port());
        ZCHECK(peer.handshake());
        ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));
        frames::Message message;
        message.flags = static_cast<std::uint8_t>(frames::flags::kReliable | extra);
        message.length = 1;
        constexpr std::uint32_t total = 65536;
        std::uint32_t id = 1;
        for (int packet = 0; id < total; ++packet) {
            std::vector<Byte> body;
            for (int i = 0; i < 100 && id < total; ++i) {
                message.id = id++;
                put_message(body, message, {1});
            }
            peer.send_sealed(PacketKind::Data, 0, body);
            if (packet % 4 == 3) std::this_thread::sleep_for(2ms);
        }
        std::vector<Byte> first;
        message.id = 0;
        put_message(first, message, {1});
        peer.send_sealed(PacketKind::Data, 0, first);
        ZCHECK(ztest::wait_until([&] { return delivered.load() == total; }));
        ZCHECK_EQ(server.peers().size(), static_cast<std::size_t>(1));
    }
}

// The three timestamps of a clock reply are the peer's to choose: no value may overflow the estimate.
ZTEST(hostile_clock_replies_do_not_overflow) {
    Node server;
    ZCHECK(server.start());
    RawPeer peer(server.port());
    ZCHECK(peer.handshake());
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));
    const std::uint64_t values[] = {0, 1, 0x7FFFFFFFFFFFFFFFull, 0x8000000000000000ull, 0xFFFFFFFFFFFFFFFFull, 0x4000000000000000ull};
    for (const std::uint64_t t0 : values) {
        for (const std::uint64_t t1 : values) {
            for (const std::uint64_t t2 : values) {
                std::vector<Byte> body(24);
                store_le64(body.data(), t0);
                store_le64(body.data() + 8, t1);
                store_le64(body.data() + 16, t2);
                peer.send_sealed(PacketKind::ClockReply, 0, body);
            }
        }
        std::this_thread::sleep_for(5ms);
    }
    std::this_thread::sleep_for(50ms);
    const auto clock = server.peer_clock(server.peers().front());
    ZCHECK(clock);
    ZCHECK(!clock->synchronized);
}

// A TCP peer that asks for answers and never reads them: the send queue has a limit for them too.
ZTEST(a_tcp_peer_that_never_reads_cannot_grow_the_send_queue) {
    NodeConfig config;
    config.max_send_queue_bytes = 64 * 1024;
    Node server(config);
    ZCHECK(server.start());
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ZCHECK(fd >= 0);
    const int small = 4096;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(server.port());
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ZCHECK(::connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof(to)) == 0);

    const auto plain = [&](PacketKind kind, BufferView body) {
        std::vector<Byte> packet(kHeaderSize + body.size());
        PacketHeader header;
        header.kind = kind;
        header.length = static_cast<std::uint32_t>(body.size());
        encode_header(header, packet.data());
        std::copy(body.begin(), body.end(), packet.begin() + kHeaderSize);
        return ::send(fd, packet.data(), packet.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(packet.size());
    };
    Identity identity;
    Handshake handshake(Handshake::Role::Initiator, identity);
    ZCHECK(plain(PacketKind::HandshakeInit, handshake.init()));
    std::array<Byte, kHeaderSize + Handshake::kResponseSize> response{};
    ZCHECK(::recv(fd, response.data(), response.size(), MSG_WAITALL) == static_cast<ssize_t>(response.size()));
    const auto finish = handshake.finish_initiator(BufferView(response.data() + kHeaderSize, Handshake::kResponseSize));
    ZCHECK(finish);
    ZCHECK(plain(PacketKind::HandshakeFinish, finish.value()));
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 1; }));

    SendKeys keys;
    keys.init(handshake.keys().send, handshake.suite(), {});
    constexpr std::size_t frame = kHeaderSize + 8 + kTagSize;
    bool open = true;
    for (int batch = 0; batch < 4000 && open; ++batch) {
        std::vector<Byte> out(frame * 100);
        for (std::size_t i = 0; i < 100; ++i) {
            Byte* at = out.data() + i * frame;
            const Byte body[8] = {};
            PacketHeader header;
            header.kind = PacketKind::ClockRequest;
            header.length = 8 + kTagSize;
            header.sequence = keys.next_sequence(sequence_units(header.length));
            encode_header(header, at);
            keys.seal(header.sequence, BufferView(at, kHeaderSize), body, 8, at + kHeaderSize, at + kHeaderSize + 8);
        }
        std::size_t done = 0;
        while (open && done < out.size()) {
            const ssize_t n = ::send(fd, out.data() + done, out.size() - done, MSG_NOSIGNAL);
            if (n <= 0) open = false;
            else done += static_cast<std::size_t>(n);
        }
    }
    ZCHECK(ztest::wait_until([&] { return server.peers().empty(); }, 3s));
    ::close(fd);
}
#endif

// A simultaneous UDP open (both ends connect with hole punching at once) must keep a per-connection pre-shared key
// when one end flips to the responder role, or the handshake fails against a peer that still offers the key.
ZTEST(simultaneous_open_keeps_a_per_connection_pre_shared_key) {
    std::array<Byte, 32> psk{};
    for (std::size_t i = 0; i < psk.size(); ++i) psk[i] = static_cast<Byte>(i + 1);

    NodeConfig config;
    config.bind_address = "127.0.0.1";
    Node a(config);
    Node b(config);
    std::atomic<int> up_a{0};
    std::atomic<int> up_b{0};
    std::atomic<int> got{0};
    a.on_peer_connected([&](PeerHandle) { ++up_a; });
    b.on_peer_connected([&](PeerHandle) { ++up_b; });
    b.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) { if (data.size() == 2) ++got; });
    ZCHECK(a.start());
    ZCHECK(b.start());

    Endpoint ea;
    ea.address = {127, 0, 0, 1};
    ea.port = a.port();
    Endpoint eb;
    eb.address = {127, 0, 0, 1};
    eb.port = b.port();

    const auto ha = a.connect(eb, ConnectOptions{}.udp().punch().shared_key(psk));
    const auto hb = b.connect(ea, ConnectOptions{}.udp().punch().shared_key(psk));
    ZCHECK(ha);
    ZCHECK(hb);

    ZCHECK(ztest::wait_until([&] { return up_a.load() >= 1 && up_b.load() >= 1; }));
    const std::array<Byte, 2> message{1, 2};
    ZCHECK(a.send_to(ha.value(), message, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return got.load() == 1; }));
}

// --- Backpressure -----------------------------------------------------------------------------------------------------

namespace {

struct BackpressureLink {
    BackpressureLink() {
        server.on_message([this](PeerHandle, std::span<const Byte>, MessageInfo) { ++received; });
        client.on_error([this](const Endpoint&, Error error) {
            if (error == Error::WouldBlock) ++reports;
        });
    }
    bool open() {
        if (!server.start() || !client.start()) return false;
        Endpoint to;
        to.address = {127, 0, 0, 1};
        to.port = server.port();
        ConnectOptions options;
        options.transport = Transport::Udp;
        const auto handle = client.connect(to, options);
        if (!handle) return false;
        peer = handle.value();
        return ztest::wait_until([&] { return client.peer_identity(peer).has_value() && server.peers().size() == 1; });
    }
    Node server;
    Node client;
    PeerHandle peer;
    std::atomic<int> received{0};
    std::atomic<int> reports{0};
};

}  // namespace

ZTEST(refused_sends_are_counted_and_reported_once_per_burst) {
    BackpressureLink link;
    ZCHECK(link.open());
    link.client.set_send_refusal_simulation(0.5);

    constexpr int count = 400;
    const std::vector<Byte> message(100, 9);
    const auto started = std::chrono::steady_clock::now();
    for (int i = 0; i < count; ++i) {
        ZCHECK(link.client.send_to(link.peer, message, SendFlags::None));  // the caller is not told per message
        std::this_thread::sleep_for(500us);
    }
    link.client.set_send_refusal_simulation(0.0);
    // A 500 us sleep lasts much longer on some systems (macOS in CI): the report limit follows the real duration.
    const auto pressure = std::chrono::steady_clock::now() - started;
    std::this_thread::sleep_for(200ms);

    const auto node = link.client.stats();
    const auto peer = link.client.peer_stats(link.peer);
    ZCHECK(peer);
    ZCHECK(node.send_refused > 100 && node.send_refused < 300);
    ZCHECK_EQ(peer->send_refused, node.send_refused);
    // What did not reach the server is what the socket refused (a few refused datagrams may be acks or keepalives).
    ZCHECK(link.received.load() < count);
    ZCHECK(static_cast<std::uint64_t>(link.received.load()) + node.send_refused >= static_cast<std::uint64_t>(count));
    // Reported, but far less often than refused: at most once per 250 ms (about 0.3 s of pressure on Linux and Windows).
    ZCHECK(link.reports.load() >= 1);
    ZCHECK(link.reports.load() <= std::max(4, static_cast<int>(pressure / std::chrono::milliseconds(250)) + 2));

    // Once the pressure is gone nothing is refused any more.
    const auto before = link.client.stats().send_refused;
    for (int i = 0; i < 50; ++i) ZCHECK(link.client.send_to(link.peer, message, SendFlags::None));
    std::this_thread::sleep_for(50ms);
    ZCHECK_EQ(link.client.stats().send_refused, before);
}

ZTEST(reliable_messages_survive_refused_sends) {
    BackpressureLink link;
    ZCHECK(link.open());
    link.client.set_send_refusal_simulation(0.3);
    constexpr int count = 200;
    const std::vector<Byte> message(300, 5);
    for (int i = 0; i < count; ++i) ZCHECK(link.client.send_to(link.peer, message, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return link.received.load() == count; }, 30s));
    ZCHECK(link.client.stats().send_refused > 0);
}

// --- sendmmsg ---------------------------------------------------------------------------------------------------------

ZTEST(send_many_delivers_datagrams_of_different_sizes_in_order) {
    auto receiver = net::open_udp();
    auto sender = net::open_udp();
    ZCHECK(receiver && sender);
    Endpoint local;
    local.address = {127, 0, 0, 1};
    ZCHECK(net::bind(receiver.value(), local));
    local.port = net::local_port(receiver.value()).value();

    constexpr std::size_t count = 100;  // more than one sendmmsg call holds
    std::vector<std::vector<Byte>> packets;
    std::vector<net::DatagramRef> refs;
    for (std::size_t i = 0; i < count; ++i) {
        packets.emplace_back(10 + (i * 37) % 900, static_cast<Byte>(i));
    }
    for (const auto& p : packets) refs.push_back({p.data(), p.size()});
    const auto sent = net::send_many(sender.value(), refs.data(), refs.size(), local);
    ZCHECK(sent.status == net::IoStatus::Ok);
    ZCHECK_EQ(sent.bytes, count);

    std::vector<Byte> buffer(2048);
    for (std::size_t i = 0; i < count; ++i) {
        Endpoint from;
        net::IoResult got;
        ZCHECK(ztest::wait_until([&] {
            got = net::recv_from(receiver.value(), buffer.data(), buffer.size(), from);
            return got.status == net::IoStatus::Ok;
        }, 5s));
        ZCHECK_EQ(got.bytes, packets[i].size());
        ZCHECK_EQ(buffer[0], packets[i][0]);
    }
}

ZTEST(a_batch_of_packets_of_different_sizes_goes_out_in_fewer_system_calls) {
    if (!net::kHasSendMany) return;
    BackpressureLink link;
    ZCHECK(link.open());
    const auto before = link.client.stats();
    // Growing sizes, each too large to share a packet with the next: no two neighbours form a segmentation run
    // (equal sizes, then at most one shorter), so without sendmmsg every packet is a call of its own.
    constexpr int rounds = 5;
    constexpr int per_round = 8;
    for (int r = 0; r < rounds; ++r) {
        for (int k = 0; k < per_round; ++k) {
            const std::vector<Byte> message(750 + 50 * static_cast<std::size_t>(k), 1);
            ZCHECK(link.client.send_to(link.peer, message, SendFlags::None | SendFlags::Deferred));
        }
        link.client.flush();
    }
    ZCHECK(ztest::wait_until([&] { return link.received.load() == rounds * per_round; }));
    const auto after = link.client.stats();
    const auto datagrams = after.datagrams_sent - before.datagrams_sent;
    const auto calls = after.send_calls - before.send_calls;
    ZCHECK(datagrams >= rounds * per_round);
    ZCHECK(calls * 2 <= datagrams);  // 8 packets of one flush leave in about one call
}

// --- AES-GCM small-message path -----------------------------------------------------------------------------------------

namespace {

struct SmallGcmVector {
    std::size_t aad;
    std::size_t size;
    const char* tag;
    const char* cipher;  // the whole cipher text up to 48 bytes, else its first 16 bytes
};

// Generated with Python's `cryptography` AESGCM: key i*3+1, nonce A0.., aad 40.., plain i*7+3 (all mod 256).
constexpr SmallGcmVector kSmallGcm[] = {
    {0, 0, "a7125b93f40f0ce5e2bcb1f40e922352", ""},
    {0, 1, "0ff9d4c9fba7af7a0b3157354c53c84e", "d1"},
    {0, 15, "6c3f903a5643f18b7d4f08dc6ec78d9a", "d1ef5b6ef2d594b4e70f20b6302413"},
    {0, 16, "e0a0da3d9b6d0daf7b245fbb1ba66e08", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {0, 17, "db5e2a9540f3969c9fdc3eeef69c9711", "d1ef5b6ef2d594b4e70f20b6302413d840"},
    {0, 31, "008ba37c9e6d04e208f323cfc303edc0", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b"},
    {0, 32, "8ea605ee08cef1e7c81c6fecfa9e1867", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e"},
    {0, 33, "54f53c21d76b6a755045c8f84ea556e7", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9f"},
    {0, 47, "20db9c9ffd338239c100b5f00d9c2363", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e741473"},
    {0, 48, "6bba8eb13291d1a4ee3f09e41c03a226", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e74147348"},
    {0, 49, "1679fce150b603d159ba319670f52fb2", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {0, 64, "594f18b5f6c854d231cf53ca4b585d2b", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {1, 0, "38c840e7303c0005769e7cdd05332f5d", ""},
    {1, 1, "4e7153e140ac698d9607e24914a65f74", "d1"},
    {1, 15, "2db71712ed48377ce079bda036321aa0", "d1ef5b6ef2d594b4e70f20b6302413"},
    {1, 16, "a1285d152066cb58e612eac74353f932", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {1, 17, "72b517a2801ff8cc3462a647a916f44a", "d1ef5b6ef2d594b4e70f20b6302413d840"},
    {1, 31, "a9609e4b5e816ab2a34dbb669c898e9b", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b"},
    {1, 32, "274d38d9c8229fb763a2f745a5147b3c", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e"},
    {1, 33, "3207672a74a9b9fd8aac8ef0cf81ce2c", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9f"},
    {1, 47, "4629c7945ef151b11be9f3f88cb8bba8", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e741473"},
    {1, 48, "0d48d5ba9153022c34d64fec9d273aed", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e74147348"},
    {1, 49, "d6178abf7f705f3e58c3e3c72abe7be3", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {1, 64, "99216eebd90e083d30b6819b1113097a", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {16, 0, "d23926e89192c70f4fc0521e521dcd5e", ""},
    {16, 1, "86b3cd088c270744ccd5a7ec47e4eddd", "d1"},
    {16, 15, "e57589fb21c359b5baabf8056570a809", "d1ef5b6ef2d594b4e70f20b6302413"},
    {16, 16, "69eac3fceceda591bcc0af6210114b9b", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {16, 17, "515ff3b5403541f5508b54f70cdc3e5c", "d1ef5b6ef2d594b4e70f20b6302413d840"},
    {16, 31, "8a8a7a5c9eabd38bc7a449d63943448d", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b"},
    {16, 32, "04a7dcce0808268e074b05f500deb12a", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e"},
    {16, 33, "b5c4888bc8b03d4a7e3d58026b88c14f", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9f"},
    {16, 47, "c1ea2835e2e8d506ef78250a28b1b4cb", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e741473"},
    {16, 48, "8a8b3a1b2d4a869bc047991e392e358e", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e74147348"},
    {16, 49, "095c34e061c876425eae59515847b993", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {16, 64, "466ad0b4c7b6214136db3b0d63eacb0a", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {18, 0, "3ee5c740586ee4ea736cc26c1a987719", ""},
    {18, 1, "f63b24c17a67caabe394ad1a0f7d61cc", "d1"},
    {18, 15, "95fd6032d783945a95eaf2f32de92418", "d1ef5b6ef2d594b4e70f20b6302413"},
    {18, 16, "19622a351aad687e9381a5945888c78a", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {18, 17, "3c40b1550be8c049411be8843b6db4f9", "d1ef5b6ef2d594b4e70f20b6302413d840"},
    {18, 31, "e79538bcd5765237d634f5a50ef2ce28", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b"},
    {18, 32, "69b89e2e43d5a73216dbb986376f3b8f", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e"},
    {18, 33, "411b87a3e2ba650a93e008d054e04e0c", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9f"},
    {18, 47, "3535271dc8e28d4602a575d817d93b88", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e741473"},
    {18, 48, "7e5435330740dedb2d9ac9cc0646bacd", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e74147348"},
    {18, 49, "3a7bb1a60c63c1f33dc7ae6b394c0d4b", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {18, 64, "754d55f2aa1d96f055b2cc3702e17fd2", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {32, 0, "a52523ebeb3c7a7013b52e0927d262ad", ""},
    {32, 1, "8adb64868beeedc2ac1000c9e40d6fc9", "d1"},
    {32, 15, "e91d2075260ab333da6e5f20c6992a1d", "d1ef5b6ef2d594b4e70f20b6302413"},
    {32, 16, "65826a72eb244f17dc050847b3f8c98f", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {32, 17, "23c78a33cd0bbdf9cb59f2bbe0d3b7a8", "d1ef5b6ef2d594b4e70f20b6302413d840"},
    {32, 31, "f81203da13952f875c76ef9ad54ccd79", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b"},
    {32, 32, "763fa5488536da829c99a3b9ecd138de", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e"},
    {32, 33, "e650a39f062043723179d175fab88e43", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9f"},
    {32, 47, "927e03212c78ab3ea03cac7db981fbc7", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e741473"},
    {32, 48, "d91f110fe3daf8a38f031069a81e7a82", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e74147348"},
    {32, 49, "04405eee56accbede72d2ec12dc7aa8d", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {32, 64, "4b76babaf0d29cee8f584c9d166ad814", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {33, 0, "2e3cdd7abd071d40398fcc16b1aad523", ""},
    {33, 1, "ab1790bb0fba781eae38f501b7846fae", "d1"},
    {33, 15, "c8d1d448a25e26efd846aae895102a7a", "d1ef5b6ef2d594b4e70f20b6302413"},
    {33, 16, "444e9e4f6f70dacbde2dfd8fe071c9e8", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {33, 17, "48de36ef2e493f6ea2a0723d2bd9c6bd", "d1ef5b6ef2d594b4e70f20b6302413d840"},
    {33, 31, "930bbf06f0d7ad10358f6f1c1e46bc6c", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b"},
    {33, 32, "1d26199466745815f560233f27db49cb", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e"},
    {33, 33, "cf7cc8c83c39c188fb6eb3004b36dc88", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9f"},
    {33, 47, "bb526876166129c46a2bce08080fa90c", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e741473"},
    {33, 48, "f0337a58d9c37a594514721c19902849", "d1ef5b6ef2d594b4e70f20b6302413d840534d6faf493aea5ffdf0494a0e1b9e9fa633127964ac8219602d9e74147348"},
    {33, 49, "709c1b0cdacdf0ccc737578b0edc936b", "d1ef5b6ef2d594b4e70f20b6302413d8"},
    {33, 64, "3faaff587cb3a7cfaf4235d73571e1f2", "d1ef5b6ef2d594b4e70f20b6302413d8"},
};

std::string hex_of(const Byte* data, std::size_t size) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < size; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 15]);
    }
    return out;
}

}  // namespace

// Messages of up to 48 bytes with up to 32 bytes of associated data take a path of their own (four AES blocks at
// once, grouped GHASH); everything around those limits must give the same answers as the general path and as OpenSSL.
ZTEST(aes_gcm_small_message_path_matches_reference_vectors_at_every_boundary) {
    if (!aes_gcm::available()) return;
    alignas(16) std::array<Byte, aes_gcm::kContextSize> context{};
    std::array<Byte, 32> key{};
    for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<Byte>(i * 3 + 1);
    aes_gcm::init(context.data(), key.data());
    std::array<Byte, aes_gcm::kNonceSize> nonce{};
    for (std::size_t i = 0; i < nonce.size(); ++i) nonce[i] = static_cast<Byte>(0xA0 + i);

    for (const SmallGcmVector& v : kSmallGcm) {
        std::vector<Byte> aad(v.aad);
        for (std::size_t i = 0; i < aad.size(); ++i) aad[i] = static_cast<Byte>(0x40 + i);
        std::vector<Byte> plain(v.size);
        for (std::size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<Byte>(i * 7 + 3);

        std::vector<Byte> cipher(plain.size());
        std::array<Byte, 16> tag{};
        aes_gcm::seal(context.data(), nonce.data(), aad.data(), aad.size(), plain.data(), plain.size(), cipher.data(),
                      tag.data());
        ZCHECK_EQ(hex_of(tag.data(), tag.size()), std::string(v.tag));
        const std::size_t shown = std::min<std::size_t>(cipher.size(), v.size <= 48 ? 48 : 16);
        ZCHECK_EQ(hex_of(cipher.data(), shown), std::string(v.cipher).substr(0, shown * 2));

        std::vector<Byte> opened(plain.size());
        ZCHECK(aes_gcm::open(context.data(), nonce.data(), aad.data(), aad.size(), cipher.data(), cipher.size(),
                             tag.data(), opened.data()));
        ZCHECK(opened == plain);

        // In place, and a damaged tag or cipher text writes nothing.
        std::vector<Byte> in_place = cipher;
        ZCHECK(aes_gcm::open(context.data(), nonce.data(), aad.data(), aad.size(), in_place.data(), in_place.size(),
                             tag.data(), in_place.data()));
        ZCHECK(in_place == plain);
        auto bad_tag = tag;
        bad_tag[3] ^= 1;
        std::vector<Byte> untouched(plain.size(), 0xEE);
        ZCHECK(!aes_gcm::open(context.data(), nonce.data(), aad.data(), aad.size(), cipher.data(), cipher.size(),
                              bad_tag.data(), untouched.data()));
        ZCHECK(std::all_of(untouched.begin(), untouched.end(), [](Byte b) { return b == 0xEE; }));
        if (!cipher.empty()) {
            auto bad_cipher = cipher;
            bad_cipher[cipher.size() - 1] ^= 0x80;
            ZCHECK(!aes_gcm::open(context.data(), nonce.data(), aad.data(), aad.size(), bad_cipher.data(),
                                  bad_cipher.size(), tag.data(), untouched.data()));
        }
        if (!aad.empty()) {
            auto bad_aad = aad;
            bad_aad[0] ^= 1;
            ZCHECK(!aes_gcm::open(context.data(), nonce.data(), bad_aad.data(), bad_aad.size(), cipher.data(),
                                  cipher.size(), tag.data(), untouched.data()));
        }
    }
}

// Reassembly and decompression run outside the node lock (D4): a session ended by another thread while messages are
// coming in must still see Disconnected last, and every message delivered before it whole.
ZTEST(no_message_is_delivered_after_the_end_of_its_session_and_all_arrive_whole) {
    constexpr int kRounds = 12;
    for (int round = 0; round < kRounds; ++round) {
        NodeConfig config;
        config.bind_address = "127.0.0.1";
        std::atomic<bool> ended{false};
        std::atomic<bool> connected{false};
        std::atomic<std::uint64_t> server_peer{0};
        std::atomic<int> received{0};
        std::atomic<int> after_end{0};
        std::atomic<int> damaged{0};
        Node server(config);
        server.on_peer_connected([&](PeerHandle peer) { server_peer = peer.id.value; });
        server.on_peer_disconnected([&](PeerHandle, Error) { ended = true; });
        server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
            if (ended) ++after_end;
            bool whole = data.size() == 20000;
            for (std::size_t i = 0; whole && i < data.size(); ++i) whole = data[i] == static_cast<Byte>(i / 512);
            if (!whole) ++damaged;
            ++received;
        });
        ZCHECK(server.start());
        Node client(config);
        client.on_peer_connected([&](PeerHandle) { connected = true; });
        ZCHECK(client.start());

        Endpoint to;
        to.address = {127, 0, 0, 1};
        to.port = server.port();
        ConnectOptions options;
        options.transport = Transport::Udp;
        const auto peer = client.connect(to, options);
        ZCHECK(peer);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
        while ((!connected || server_peer == 0) && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        ZCHECK(connected && server_peer != 0);

        std::vector<Byte> message(20000);
        for (std::size_t i = 0; i < message.size(); ++i) message[i] = static_cast<Byte>(i / 512);
        std::atomic<bool> stop{false};
        std::thread sender([&] {
            unsigned n = 0;
            while (!stop) {
                const auto flags = SendFlags::Reliable | ((n++ & 1U) != 0 ? SendFlags::Compress : SendFlags::None);
                if (!client.send_to(peer.value(), message, flags)) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        });
        while (received < 5 && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        server.disconnect(PeerHandle{PeerId{server_peer.load()}});
        while (!ended && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        stop = true;
        sender.join();
        client.stop();
        server.stop();
        ZCHECK(ended.load());
        ZCHECK(received.load() >= 5);
        ZCHECK_EQ(after_end.load(), 0);
        ZCHECK_EQ(damaged.load(), 0);
    }
}

// The sending state of each UDP session has a lock of its own (D4). Senders, acks and retransmissions of several
// sessions run at once, against everything that still goes through the node lock: statistics, fresh keys, clock
// exchanges, Deferred flushes and sessions ending under the senders. Meant above all to run under ThreadSanitizer.
ZTEST(sessions_send_in_parallel_while_others_are_rekeyed_measured_and_closed) {
    constexpr std::size_t kPeers = 4;
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    std::atomic<int> received{0};
    std::atomic<int> connected{0};
    Node client(config);
    client.on_peer_connected([&](PeerHandle) { ++connected; });
    ZCHECK(client.start());
    NodeConfig lossy = config;
    lossy.udp_loss_simulation = 0.02;  // lost acks: loss timers and probes run too
    std::vector<std::unique_ptr<Node>> servers;
    std::vector<PeerHandle> handles;
    for (std::size_t i = 0; i < kPeers; ++i) {
        servers.push_back(std::make_unique<Node>(lossy));
        servers.back()->on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++received; });
        ZCHECK(servers.back()->start());
        Endpoint to;
        to.address = {127, 0, 0, 1};
        to.port = servers.back()->port();
        ConnectOptions options;
        options.transport = Transport::Udp;
        const auto peer = client.connect(to, options);
        ZCHECK(peer);
        handles.push_back(peer.value());
    }
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (connected < static_cast<int>(kPeers) && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ZCHECK_EQ(connected.load(), static_cast<int>(kPeers));

    std::atomic<bool> stop{false};
    std::vector<std::thread> threads;
    for (std::size_t i = 0; i < kPeers; ++i) {
        threads.emplace_back([&, i] {
            const std::vector<Byte> message(700, static_cast<Byte>(i));
            unsigned n = 0;
            while (!stop) {
                SendFlags flags = SendFlags::Reliable;
                ++n;
                if (n % 5 == 0) flags = flags | SendFlags::Queued;
                if (n % 7 == 0) flags = flags | SendFlags::Deferred;
                if (n % 11 == 0) flags = SendFlags::None;
                if (!client.send_to(handles[i], message, flags) || n % 16 == 0) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
        });
    }
    threads.emplace_back([&] {
        unsigned n = 0;
        while (!stop) {
            const PeerHandle peer = handles[n++ % kPeers];
            (void)client.peer_stats(peer);
            (void)client.sync_clock(peer);
            if (n % 8 == 0) (void)client.rekey(peer);
            client.flush();
            std::this_thread::sleep_for(std::chrono::milliseconds(3));
        }
    });

    const auto wait_for_messages = [&](int count) {
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (received < count && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        return received >= count;
    };
    ZCHECK(wait_for_messages(500));
    client.disconnect(handles[0]);  // while its sender keeps going
    ZCHECK(wait_for_messages(received + 300));
    servers[1]->stop();  // a session ended by the other side
    ZCHECK(wait_for_messages(received + 300));
    client.stop();  // under the senders that are left
    stop = true;
    for (auto& thread : threads) thread.join();
    for (auto& server : servers) server->stop();
}
