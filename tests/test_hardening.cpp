// Hardening tests that stay on loopback: counters that wrap at 2^32, and the handling of packets after decryption
// (what an authenticated but hostile peer can send).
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

#include "node_impl.hpp"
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

// A peer written against the public crypto API: it does the handshake with a node over a plain UDP socket and then
// seals whatever frames it likes with the session keys.
class RawPeer {
public:
    explicit RawPeer(std::uint16_t server_port) {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        server_.sin_family = AF_INET;
        server_.sin_port = htons(server_port);
        server_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    ~RawPeer() {
        if (fd_ >= 0) ::close(fd_);
    }

    bool handshake() {
        Handshake handshake(Handshake::Role::Initiator, identity_);
        const auto init = handshake.init();
        send_plain(PacketKind::HandshakeInit, init);
        std::vector<Byte> reply;
        if (!receive(reply) || reply.size() != kHeaderSize + Handshake::kResponseSize) return false;
        const auto response = decode_header(reply);
        if (!response || response->kind != PacketKind::HandshakeResponse) return false;
        const auto finish = handshake.finish_initiator(BufferView(reply.data() + kHeaderSize, Handshake::kResponseSize));
        if (!finish) return false;
        tx_.init(handshake.keys().send, handshake.suite());
        send_plain(PacketKind::HandshakeFinish, finish.value());
        std::vector<Byte> done;
        return receive(done) && done.size() >= kHeaderSize;  // HandshakeDone, sealed; not opened here
    }

    // Seals body as a packet of the given kind and sends it.
    void send_sealed(PacketKind kind, std::uint8_t flags, const std::vector<Byte>& body) {
        std::vector<Byte> packet(kHeaderSize + body.size() + kTagSize);
        PacketHeader header;
        header.kind = kind;
        header.flags = flags;
        header.length = static_cast<std::uint32_t>(body.size() + kTagSize);
        header.sequence = tx_.next_sequence(sequence_units(header.length));
        encode_header(header, packet.data());
        Byte* sealed = packet.data() + kHeaderSize;
        tx_.seal(header.sequence, BufferView(packet.data(), kHeaderSize), body.data(), body.size(), sealed,
                 sealed + body.size());
        ::sendto(fd_, packet.data(), packet.size(), 0, reinterpret_cast<const sockaddr*>(&server_), sizeof(server_));
    }

private:
    void send_plain(PacketKind kind, BufferView body) {
        std::vector<Byte> packet(kHeaderSize + body.size());
        PacketHeader header;
        header.kind = kind;
        header.length = static_cast<std::uint32_t>(body.size());
        encode_header(header, packet.data());
        std::copy(body.begin(), body.end(), packet.begin() + kHeaderSize);
        ::sendto(fd_, packet.data(), packet.size(), 0, reinterpret_cast<const sockaddr*>(&server_), sizeof(server_));
    }

    bool receive(std::vector<Byte>& out) {
        pollfd p{fd_, POLLIN, 0};
        if (::poll(&p, 1, 3000) <= 0) return false;
        out.resize(2048);
        const ssize_t n = ::recv(fd_, out.data(), out.size(), 0);
        if (n <= 0) return false;
        out.resize(static_cast<std::size_t>(n));
        return true;
    }

    int fd_ = -1;
    sockaddr_in server_{};
    Identity identity_;
    SendKeys tx_;
};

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
#endif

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
    for (int i = 0; i < count; ++i) {
        ZCHECK(link.client.send_to(link.peer, message, SendFlags::None));  // the caller is not told per message
        std::this_thread::sleep_for(500us);
    }
    link.client.set_send_refusal_simulation(0.0);
    std::this_thread::sleep_for(200ms);

    const auto node = link.client.stats();
    const auto peer = link.client.peer_stats(link.peer);
    ZCHECK(peer);
    ZCHECK(node.send_refused > 100 && node.send_refused < 300);
    ZCHECK_EQ(peer->send_refused, node.send_refused);
    // What did not reach the server is what the socket refused (a few refused datagrams may be acks or keepalives).
    ZCHECK(link.received.load() < count);
    ZCHECK(static_cast<std::uint64_t>(link.received.load()) + node.send_refused >= static_cast<std::uint64_t>(count));
    // Reported, but far less often than refused: at most once per 250 ms over a run of about 0.3 s.
    ZCHECK(link.reports.load() >= 1);
    ZCHECK(link.reports.load() <= 4);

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
