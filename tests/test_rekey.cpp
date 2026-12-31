// Key update (rekeying), replay and forgery after a key update, and the integrity limit (A8).

#include <algorithm>
#include <cstdio>
#include <array>
#include <atomic>
#include <cstring>
#include <deque>
#include <mutex>
#include <random>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "test.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/crypto/cipher.hpp"
#include "zephyr/pipeline/header.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;

namespace {

constexpr unsigned kTestShift = 9;  // epochs of 512 packets

// Sets the test hooks for one test and restores the defaults afterwards.
struct Hooks {
    explicit Hooks(unsigned shift, std::uint64_t limit = 0) {
        testing::set_rekey_shift(shift);
        testing::set_integrity_limit(limit);
    }
    ~Hooks() {
        testing::set_rekey_shift(0);
        testing::set_integrity_limit(0);
    }
    Hooks(const Hooks&) = delete;
    Hooks& operator=(const Hooks&) = delete;
};

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

std::vector<Byte> numbered(std::uint32_t value, std::size_t size) {
    std::vector<Byte> out(std::max<std::size_t>(size, 4));
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<Byte>(value * 31 + i * 7);
    store_le32(out.data(), value);
    return out;
}

std::uint64_t sequence_of(const std::vector<Byte>& datagram) { return load_le64(datagram.data() + 10); }
void set_sequence(std::vector<Byte>& datagram, std::uint64_t sequence) { store_le64(datagram.data() + 10, sequence); }
bool is_sealed(const Byte* data, std::size_t size) {
    return size >= kHeaderSize && data[3] >= static_cast<Byte>(PacketKind::Data);
}

#ifdef _WIN32
using RawSocket = SOCKET;
constexpr RawSocket kNoSocket = INVALID_SOCKET;
void close_raw(RawSocket socket) { closesocket(socket); }
int poll_raw(pollfd* fds, unsigned count, int timeout) { return WSAPoll(fds, count, timeout); }
#else
using RawSocket = int;
constexpr RawSocket kNoSocket = -1;
void close_raw(RawSocket socket) { ::close(socket); }
int poll_raw(pollfd* fds, unsigned count, int timeout) { return ::poll(fds, count, timeout); }
#endif

sockaddr_in loopback_address(std::uint16_t port) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return address;
}

// A UDP relay on 127.0.0.1 between a client and a server: it can drop and delay sealed datagrams (handshake packets
// always pass), record what the client sends, and inject datagrams to the server from the address the server knows
// the client by.
class UdpRelay {
public:
    struct Options {
        double drop = 0.0;
        unsigned delay_every = 0;  // hold every n-th sealed datagram of a direction...
        unsigned delay_by = 0;     // ...until this many later ones went through
        bool record = false;
    };

    UdpRelay(std::uint16_t server_port, Options options) : options_(options), server_(loopback_address(server_port)) {
#ifdef _WIN32
        WSADATA data;
        WSAStartup(MAKEWORD(2, 2), &data);
#endif
        client_side_ = open_socket(&port_);
        std::uint16_t ignored = 0;
        server_side_ = open_socket(&ignored);
        thread_ = std::thread([this] { run(); });
    }

    ~UdpRelay() {
        stop_ = true;
        thread_.join();
        close_raw(client_side_);
        close_raw(server_side_);
    }

    UdpRelay(const UdpRelay&) = delete;
    UdpRelay& operator=(const UdpRelay&) = delete;

    std::uint16_t port() const { return port_; }
    std::uint64_t late_across_epochs() const { return late_across_epochs_.load(); }

    std::vector<std::vector<Byte>> recorded() const {
        std::lock_guard lock(mutex_);
        return recorded_;
    }

    void inject(const std::vector<Byte>& datagram) {
        sendto(server_side_, reinterpret_cast<const char*>(datagram.data()), static_cast<int>(datagram.size()), 0,
               reinterpret_cast<const sockaddr*>(&server_), static_cast<socklen_t>(sizeof(server_)));
    }

private:
    struct Held {
        std::vector<Byte> bytes;
        unsigned countdown = 0;
    };
    struct Direction {
        std::deque<Held> held;
        unsigned count = 0;
        std::uint64_t highest_epoch = 0;
    };

    static RawSocket open_socket(std::uint16_t* port) {
        const RawSocket socket = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in address = loopback_address(0);
        bind(socket, reinterpret_cast<const sockaddr*>(&address), static_cast<socklen_t>(sizeof(address)));
        socklen_t length = static_cast<socklen_t>(sizeof(address));
        getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length);
        *port = ntohs(address.sin_port);
        return socket;
    }

    void send(bool to_server, const std::vector<Byte>& bytes) {
        const sockaddr_in& to = to_server ? server_ : client_;
        sendto(to_server ? server_side_ : client_side_, reinterpret_cast<const char*>(bytes.data()),
               static_cast<int>(bytes.size()), 0, reinterpret_cast<const sockaddr*>(&to), static_cast<socklen_t>(sizeof(to)));
    }

    void release(bool to_server, Held& held) {
        Direction& direction = directions_[to_server ? 1 : 0];
        if ((sequence_of(held.bytes) >> kTestShift) < direction.highest_epoch) ++late_across_epochs_;
        send(to_server, held.bytes);
    }

    void forward(bool to_server, std::vector<Byte> bytes) {
        Direction& direction = directions_[to_server ? 1 : 0];
        if (!is_sealed(bytes.data(), bytes.size())) return send(to_server, bytes);
        if (options_.record && to_server) {
            std::lock_guard lock(mutex_);
            recorded_.push_back(bytes);
        }
        if (options_.drop > 0.0 && std::uniform_real_distribution<double>(0.0, 1.0)(rng_) < options_.drop) return;
        if (options_.delay_every != 0 && ++direction.count % options_.delay_every == 0) {
            direction.held.push_back({std::move(bytes), options_.delay_by});
            return;
        }
        direction.highest_epoch = (std::max)(direction.highest_epoch, sequence_of(bytes) >> kTestShift);
        send(to_server, bytes);
        for (auto it = direction.held.begin(); it != direction.held.end();) {
            if (--it->countdown != 0) {
                ++it;
                continue;
            }
            release(to_server, *it);
            it = direction.held.erase(it);
        }
    }

    void run() {
        std::array<Byte, 2048> buffer{};
        while (!stop_) {
            std::array<pollfd, 2> fds{};
            fds[0].fd = client_side_;
            fds[0].events = POLLIN;
            fds[1].fd = server_side_;
            fds[1].events = POLLIN;
            if (poll_raw(fds.data(), 2, 2) <= 0) {
                // Idle: let held datagrams go.
                for (bool to_server : {false, true}) {
                    Direction& direction = directions_[to_server ? 1 : 0];
                    for (Held& held : direction.held) release(to_server, held);
                    direction.held.clear();
                }
                continue;
            }
            for (int side = 0; side < 2; ++side) {
                if ((fds[side].revents & POLLIN) == 0) continue;
                sockaddr_in from{};
                socklen_t length = static_cast<socklen_t>(sizeof(from));
                const auto received = recvfrom(side == 0 ? client_side_ : server_side_,
                                               reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()),
                                               0, reinterpret_cast<sockaddr*>(&from), &length);
                if (received <= 0) continue;
                if (side == 0) client_ = from;
                forward(side == 0, std::vector<Byte>(buffer.begin(), buffer.begin() + received));
            }
        }
    }

    Options options_;
    sockaddr_in server_;
    sockaddr_in client_{};
    RawSocket client_side_ = kNoSocket;
    RawSocket server_side_ = kNoSocket;
    std::uint16_t port_ = 0;
    std::array<Direction, 2> directions_;
    std::mt19937 rng_{7};
    std::atomic<std::uint64_t> late_across_epochs_{0};
    mutable std::mutex mutex_;
    std::vector<std::vector<Byte>> recorded_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

struct Received {
    std::mutex mutex;
    std::vector<std::vector<Byte>> messages;

    void attach(Node& node) {
        node.on_message([this](PeerHandle, std::span<const Byte> data, MessageInfo) {
            std::lock_guard lock(mutex);
            messages.emplace_back(data.begin(), data.end());
        });
    }
    std::size_t size() {
        std::lock_guard lock(mutex);
        return messages.size();
    }
};

// Connects client to server at port (the server's own, or a relay's).
struct Session {
    Session(NodeConfig client_config, NodeConfig server_config) : client(client_config), server(server_config) {
        server.on_peer_disconnected([this](PeerHandle, Error error) {
            server_closed_with = error;
            server_closed = true;
        });
    }

    bool start() { return server.start() && client.start(); }

    bool connect(std::uint16_t port, Transport transport) {
        std::atomic<bool> client_ready{false};
        std::atomic<bool> server_ready{false};
        client.on_peer_connected([&](PeerHandle) { client_ready = true; });
        server.on_peer_connected([&](PeerHandle) { server_ready = true; });
        ConnectOptions options;
        options.transport = transport;
        const auto handle = client.connect(loopback(port), options);
        if (!handle) return false;
        to_server = handle.value();
        const bool ready = ztest::wait_until([&] { return client_ready && server_ready; }, std::chrono::seconds(20));
        client.on_peer_connected(nullptr);
        server.on_peer_connected(nullptr);
        return ready;
    }

    bool send(const std::vector<Byte>& message, SendFlags flags) {
        for (std::size_t guard = 0; guard < 200000; ++guard) {
            const auto sent = client.send_to(to_server, message, flags);
            if (sent) return true;
            if (sent.error() != Error::WouldBlock) return false;
            std::this_thread::sleep_for(std::chrono::microseconds(100));
        }
        return false;
    }

    Node client;
    Node server;
    PeerHandle to_server;
    std::atomic<bool> server_closed{false};
    std::atomic<Error> server_closed_with{Error::None};
};

std::array<Byte, 32> random_key() {
    std::array<Byte, 32> key{};
    random_bytes(key);
    return key;
}

std::vector<CipherSuite> available_suites() {
    std::vector<CipherSuite> suites{CipherSuite::ChaCha20Poly1305};
    if (suite_available(CipherSuite::Aes256Gcm)) suites.push_back(CipherSuite::Aes256Gcm);
    return suites;
}

struct Sealed {
    std::uint64_t sequence = 0;
    std::array<Byte, 24> body{};
    std::array<Byte, kTagSize> tag{};
};

const std::array<Byte, 4> kAssociated{1, 2, 3, 4};
const std::array<Byte, 24> kPlain{9, 8, 7, 6, 5, 4, 3, 2, 1};

Sealed seal_with(const SealKeys& keys, std::uint64_t sequence) {
    Sealed out;
    out.sequence = sequence;
    keys.seal(sequence, kAssociated, kPlain.data(), kPlain.size(), out.body.data(), out.tag.data());
    return out;
}

Sealed seal_next(SendKeys& tx, std::uint64_t units = 1) {
    const std::uint64_t sequence = tx.next_sequence(units);
    return seal_with(tx.keys_for(sequence), sequence);
}

bool open_with(ReceiveKeys& rx, const Sealed& sealed, bool stream = false) {
    std::array<Byte, 24> plain{};
    const bool ok = rx.open(sealed.sequence, kAssociated, sealed.body.data(), sealed.body.size(), sealed.tag.data(),
                            plain.data(), stream);
    return ok && plain == kPlain;
}

}  // namespace

// --- Key schedule ---------------------------------------------------------------------------------------------------

ZTEST(send_and_receive_keys_ratchet_in_step_over_many_epochs) {
    Hooks hooks(kTestShift);
    for (const CipherSuite suite : available_suites()) {
        const auto key = random_key();
        SendKeys tx;
        ReceiveKeys rx;
        tx.init(key, suite);
        rx.init(key, suite);
        ReplayWindow window;
        for (std::uint64_t i = 0; i < 20 * 512 + 7; ++i) {
            const Sealed sealed = seal_next(tx);
            ZCHECK_EQ(sealed.sequence, i);
            ZCHECK_EQ(tx.epoch(), i >> kTestShift);
            ZCHECK(window.accepts(sealed.sequence));
            ZCHECK(open_with(rx, sealed));
            window.commit(sealed.sequence);
            rx.retire(window.lowest_acceptable());
            ZCHECK_EQ(rx.epoch(), i >> kTestShift);
        }
        ZCHECK_EQ(tx.epoch(), 20u);
    }
}

ZTEST(each_epoch_has_its_own_key_and_a_packet_sealed_under_an_old_key_is_refused) {
    Hooks hooks(kTestShift);
    for (const CipherSuite suite : available_suites()) {
        const auto key = random_key();
        auto zero = std::make_shared<CipherState>();
        zero->init(key, suite, kTestShift);
        auto one = std::make_shared<CipherState>();
        one->derive(*zero);
        auto again = std::make_shared<CipherState>();
        again->derive(*zero);
        ZCHECK_EQ(one->epoch(), 1u);
        ZCHECK_EQ(one->first_sequence(), 512u);

        // Deterministic on both sides, different from the key before.
        const Sealed by_one = seal_with({one, nullptr}, 600);
        const Sealed by_again = seal_with({again, nullptr}, 600);
        const Sealed by_zero = seal_with({zero, nullptr}, 600);
        ZCHECK(by_one.tag == by_again.tag && by_one.body == by_again.body);
        ZCHECK(by_one.tag != by_zero.tag);

        // A "key update" sealed with the old key (the attacker does not know the new one) does not authenticate and
        // does not move the receiver.
        ReceiveKeys rx;
        rx.init(key, suite);
        ZCHECK(!open_with(rx, by_zero));
        ZCHECK_EQ(rx.epoch(), 0u);
        ZCHECK(open_with(rx, by_one));
        ZCHECK_EQ(rx.epoch(), 1u);
    }
}

ZTEST(receive_keys_keep_the_previous_epoch_only_while_the_window_accepts_it) {
    Hooks hooks(kTestShift);
    const auto key = random_key();
    SendKeys tx;
    ReceiveKeys rx;
    tx.init(key, CipherSuite::ChaCha20Poly1305);
    rx.init(key, CipherSuite::ChaCha20Poly1305);
    std::vector<Sealed> sealed;
    for (int i = 0; i < 10 * 512; ++i) sealed.push_back(seal_next(tx));

    ReplayWindow window;
    const auto deliver = [&](std::uint64_t sequence) {
        if (!window.accepts(sequence) || !open_with(rx, sealed[sequence])) return false;
        window.commit(sequence);
        rx.retire(window.lowest_acceptable());
        return true;
    };
    for (std::uint64_t s = 0; s < 500; ++s) ZCHECK(deliver(s));
    // 500 to 519 arrive late, after the first packets of epoch 1 (512 on).
    for (std::uint64_t s = 520; s < 700; ++s) ZCHECK(deliver(s));
    ZCHECK_EQ(rx.epoch(), 1u);
    ZCHECK(rx.has_previous());
    for (std::uint64_t s = 500; s < 512; ++s) ZCHECK(deliver(s));  // late, previous epoch's key
    for (std::uint64_t s = 512; s < 520; ++s) ZCHECK(deliver(s));
    // Once the window has moved past 512 (highest 1023, still epoch 1), the previous key is gone.
    for (std::uint64_t s = 700; s < 1023; ++s) ZCHECK(deliver(s));
    ZCHECK(rx.has_previous());
    ZCHECK(deliver(1023));
    ZCHECK(!rx.has_previous());
    ZCHECK(!deliver(511));
    ZCHECK(!open_with(rx, sealed[511]));  // even without the window
    ZCHECK(deliver(1024));
    ZCHECK_EQ(rx.epoch(), 2u);

    // Beyond the keys held (epoch 2 + kLookahead), a packet is refused without trying and moves nothing.
    static_assert(ReceiveKeys::kLookahead == 3);
    ZCHECK(!open_with(rx, sealed[6 * 512 + 3]));  // epoch 6
    ZCHECK_EQ(rx.epoch(), 2u);
    // A forged packet of an epoch held fails its tag and moves nothing either.
    Sealed forged = sealed[5 * 512 + 9];  // epoch 5
    forged.tag[0] ^= 1;
    ZCHECK(!open_with(rx, forged));
    ZCHECK_EQ(rx.epoch(), 2u);
    // Epochs 3 and 4 lost entirely (A8): the first authentic packet of epoch 5 catches up.
    ZCHECK(deliver(5 * 512 + 9));
    ZCHECK_EQ(rx.epoch(), 5u);
    ZCHECK(rx.has_previous());                // epoch 4, for packets the window still accepts
    ZCHECK(!open_with(rx, sealed[3 * 512]));  // epoch 3 is gone
    ZCHECK(deliver(5 * 512 + 8));             // late, same epoch
    ZCHECK(deliver(5 * 512 - 1));             // late, epoch 4: still inside the window
    for (std::uint64_t s = 5 * 512 + 10; s < 6 * 512; ++s) ZCHECK(deliver(s));
    ZCHECK(!rx.has_previous());
    ZCHECK(!open_with(rx, sealed[9 * 512]));  // epoch 9: four ahead
    ZCHECK(deliver(8 * 512));                  // epoch 8: three ahead, from the new epoch
    ZCHECK_EQ(rx.epoch(), 8u);
}

// End to end: a UDP receiver that misses every datagram of whole epochs in a row (A8) keeps its session. Before, the
// first datagram after the gap belonged to an epoch two ahead and every later one was refused until the idle timeout.
ZTEST(udp_receiver_catches_up_after_losing_whole_epochs) {
    Hooks hooks(kTestShift);
    std::mutex mutex;
    std::vector<std::uint32_t> got;
    NodeConfig config;
    Node client(config);
    Node server(config);
    server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        if (data.size() < 4) return;
        std::lock_guard lock(mutex);
        got.push_back(load_le32(data.data()));
    });
    ZCHECK(server.start());
    ZCHECK(client.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    const auto peer = client.connect(loopback(server.port()), options);
    ZCHECK(peer);
    ZCHECK(ztest::wait_until([&] { return !server.peers().empty() && !client.peers().empty(); }));

    const auto send = [&](std::uint32_t value, SendFlags flags) {
        std::array<Byte, 8> message{};
        store_le32(message.data(), value);
        return static_cast<bool>(client.send_to(*peer, message, flags));
    };
    ZCHECK(send(1, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return got.size() == 1;
    }));

    // Every datagram lost for two and a half epochs (512 sequences each in tests), unreliable so that nothing waits.
    client.set_udp_loss_simulation(1.0);
    for (std::uint32_t i = 0; i < 1300; ++i) ZCHECK(send(100 + i, SendFlags::None));
    client.set_udp_loss_simulation(0.0);
    ZCHECK(send(2, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return got.size() == 2;
    }));
    std::lock_guard lock(mutex);
    ZCHECK_EQ(got.back(), 2u);
    ZCHECK_EQ(client.peers().size(), static_cast<std::size_t>(1));
}

ZTEST(stream_keys_follow_large_frames_across_skipped_epochs) {
    Hooks hooks(kTestShift);
    for (const CipherSuite suite : available_suites()) {
        const auto key = random_key();
        SendKeys tx;
        ReceiveKeys rx;
        tx.init(key, suite);
        rx.init(key, suite);
        std::uint64_t expected = 0;
        const std::array<std::uint64_t, 6> units{1, 300, sequence_units(std::uint64_t{48} << 20), 1, 2000, 1};
        for (const std::uint64_t u : units) {
            const Sealed sealed = seal_next(tx, u);
            ZCHECK_EQ(sealed.sequence, expected);
            ZCHECK(open_with(rx, sealed, true));
            expected += u;
            rx.retire(expected);
            ZCHECK_EQ(rx.epoch(), sealed.sequence >> kTestShift);
        }
        ZCHECK_EQ(tx.epoch(), 5u);  // 3,071 units
    }
}

ZTEST(seal_keys_captured_before_a_ratchet_still_seal_the_old_epoch) {
    Hooks hooks(kTestShift);
    const auto key = random_key();
    SendKeys tx;
    tx.init(key, CipherSuite::ChaCha20Poly1305);
    for (int i = 0; i < 511; ++i) tx.next_sequence();
    const std::uint64_t old_sequence = tx.next_sequence();  // last of epoch 0
    SealKeys held = tx.keys_for(old_sequence);
    const std::uint64_t first_new = tx.next_sequence();  // epoch 1
    SealKeys straddling = tx.keys_for(old_sequence);     // a batch with frames of epochs 0 and 1
    ZCHECK(straddling.previous != nullptr);
    for (int i = 0; i < 2000; ++i) tx.next_sequence();  // the sender moves on; epochs 0 and 1 are dropped
    ZCHECK(tx.epoch() >= 4);

    ReceiveKeys rx;
    rx.init(key, CipherSuite::ChaCha20Poly1305);
    ZCHECK(open_with(rx, seal_with(held, old_sequence)));
    ZCHECK(open_with(rx, seal_with(straddling, old_sequence)));
    ZCHECK(open_with(rx, seal_with(straddling, first_new)));
    ZCHECK_EQ(rx.epoch(), 1u);
}

ZTEST(integrity_limit_follows_the_suite_and_old_protocol_versions_are_refused) {
    ZCHECK_EQ(integrity_limit(CipherSuite::Aes256Gcm), std::uint64_t{1} << 52);
    ZCHECK_EQ(integrity_limit(CipherSuite::ChaCha20Poly1305), std::uint64_t{1} << 36);
    {
        Hooks hooks(0, 3);
        ZCHECK_EQ(integrity_limit(CipherSuite::Aes256Gcm), 3u);
    }
    ZCHECK_EQ(integrity_limit(CipherSuite::Aes256Gcm), std::uint64_t{1} << 52);
    ZCHECK_EQ(rekey_shift(), kRekeyShift);
    {
        Hooks hooks(1);  // clamped: an epoch is never shorter than the replay window
        ZCHECK_EQ(rekey_shift(), kMinRekeyShift);
    }

    // A peer of protocol 3 (no key update) is refused instead of failing at the first epoch boundary, one of
    // protocol 4 (one message per datagram, no frames) instead of misreading the packets, and one of protocol 5
    // (no path MTU probes: it would close the session on the first one), and one of protocol 6 (a handshake without
    // protection levels, pre-shared key or key policy: its init message has another size), and one of protocol 7 (no
    // fresh key exchange: it would close the session on the first request), and one of protocol 8 (identities in clear and
    // not bound to the session).
    std::array<Byte, kHeaderSize> header{};
    PacketHeader fields;
    encode_header(fields, header.data());
    ZCHECK(decode_header(header).has_value());
    ZCHECK_EQ(header[2], 9);
    for (const Byte old : {Byte{3}, Byte{4}, Byte{5}, Byte{6}, Byte{7}, Byte{8}}) {
        header[2] = old;
        ZCHECK(!decode_header(header).has_value());
    }
}

// --- Over the network (loopback only) -------------------------------------------------------------------------------

ZTEST(udp_rekey_under_loss_and_reordering_keeps_reliable_messages_in_order) {
    Hooks hooks(kTestShift);
    Received received;
    Session session({}, {});
    received.attach(session.server);
    ZCHECK(session.start());
    UdpRelay relay(session.server.port(), {0.05, 7, 20, false});
    ZCHECK(session.connect(relay.port(), Transport::Udp));

    // 700 B and more: two never share a datagram, so each message takes at least one sequence number.
    constexpr std::uint32_t kCount = 6000;
    for (std::uint32_t i = 0; i < kCount; ++i) ZCHECK(session.send(numbered(i, 700 + (i * 37) % 300), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return received.size() == kCount; }, std::chrono::seconds(60)));

    std::lock_guard lock(received.mutex);
    for (std::uint32_t i = 0; i < kCount; ++i) ZCHECK(received.messages[i] == numbered(i, 700 + (i * 37) % 300));
    ZCHECK(session.client.stats().key_updates >= kCount / 512);
    ZCHECK_EQ(session.server.stats().decryption_failures, 0u);
    ZCHECK_EQ(session.client.stats().decryption_failures, 0u);
}

ZTEST(udp_rekey_with_reordering_loses_no_datagram_late_across_an_epoch) {
    Hooks hooks(kTestShift);
    Received received;
    Session session({}, {});
    received.attach(session.server);
    ZCHECK(session.start());
    UdpRelay relay(session.server.port(), {0.0, 5, 12, false});
    ZCHECK(session.connect(relay.port(), Transport::Udp));

    // Unreliable, so a datagram the receiver could not open would be missing for good. Paced so that no socket buffer
    // overflows.
    constexpr std::uint32_t kCount = 5000;
    for (std::uint32_t i = 0; i < kCount; ++i) {
        ZCHECK(session.send(numbered(i, 64), SendFlags::None));
        if (i % 50 == 49) ztest::wait_until([&] { return received.size() + 60 >= i; }, std::chrono::seconds(2));
    }
    ZCHECK(ztest::wait_until([&] { return received.size() == kCount; }, std::chrono::seconds(20)));
    ZCHECK(relay.late_across_epochs() > 0);
    ZCHECK(session.client.stats().key_updates >= kCount / 512);
    ZCHECK_EQ(session.server.stats().decryption_failures, 0u);

    std::lock_guard lock(received.mutex);
    std::vector<bool> seen(kCount, false);
    for (const auto& message : received.messages) {
        const std::uint32_t i = load_le32(message.data());
        ZCHECK(i < kCount && !seen[i] && message == numbered(i, 64));
        seen[i] = true;
    }
}

ZTEST(tcp_rekey_keeps_order_with_frames_that_skip_whole_epochs) {
    Hooks hooks(kTestShift);
    NodeConfig config;
    config.max_message_size = 48u << 20;
    config.max_send_queue_bytes = 128u << 20;
    Received at_server;
    Received at_client;
    Session session(config, config);
    at_server.attach(session.server);
    at_client.attach(session.client);
    ZCHECK(session.start());
    ZCHECK(session.connect(session.server.port(), Transport::Tcp));

    // 1 unit per small frame, 17 for 1 MiB, 577 for 36 MiB: the large one jumps over a whole epoch.
    const auto size_of = [](std::uint32_t i) -> std::size_t {
        if (i == 1500) return 36u << 20;
        if (i % 400 == 7) return 1u << 20;
        if (i % 50 == 3) return 70 * 1024;
        return 16 + i % 300;
    };
    constexpr std::uint32_t kCount = 3000;
    for (std::uint32_t i = 0; i < kCount; ++i) ZCHECK(session.send(numbered(i, size_of(i)), SendFlags::None));
    PeerHandle to_client{};
    for (const PeerHandle peer : session.server.peers()) to_client = peer;
    for (std::uint32_t i = 0; i < 1500; ++i) ZCHECK(session.server.send_to(to_client, numbered(i, 40)));
    ZCHECK(ztest::wait_until([&] { return at_server.size() == kCount && at_client.size() == 1500; },
                             std::chrono::seconds(60)));
    {
        std::lock_guard lock(at_server.mutex);
        for (std::uint32_t i = 0; i < kCount; ++i) ZCHECK(at_server.messages[i] == numbered(i, size_of(i)));
    }
    {
        std::lock_guard lock(at_client.mutex);
        for (std::uint32_t i = 0; i < 1500; ++i) ZCHECK(at_client.messages[i] == numbered(i, 40));
    }
    ZCHECK(session.client.stats().key_updates >= 7);  // 3,764 units
    ZCHECK(session.server.stats().key_updates >= 2);
    ZCHECK(!session.server_closed);
}

ZTEST(concurrent_senders_keep_their_order_across_rekeys_on_both_transports) {
    Hooks hooks(kTestShift);
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        NodeConfig config;
        config.udp_loss_simulation = transport == Transport::Udp ? 0.05 : 0.0;
        constexpr std::uint32_t kThreads = 4;
        constexpr std::uint32_t kCount = 1500;
        // On UDP, too large to be packed two to a datagram: each message takes its own sequence number.
        const auto size_of = [transport](std::uint32_t i) -> std::size_t {
            return (transport == Transport::Udp ? 700 : 24) + i % 100;
        };
        std::mutex mutex;
        std::array<std::uint32_t, kThreads> next{};
        std::atomic<std::uint32_t> total{0};
        std::atomic<bool> ok{true};
        Session session(config, config);
        session.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
            std::lock_guard lock(mutex);
            const std::uint32_t thread = data[4];
            const std::uint32_t index = load_le32(data.data());
            if (thread >= kThreads || index != next[thread]++ || data.size() != size_of(index)) ok = false;
            ++total;
        });
        ZCHECK(session.start());
        ZCHECK(session.connect(session.server.port(), transport));

        std::vector<std::thread> senders;
        for (std::uint32_t t = 0; t < kThreads; ++t) {
            senders.emplace_back([&, t] {
                for (std::uint32_t i = 0; i < kCount; ++i) {
                    auto message = numbered(i, size_of(i));
                    message[4] = static_cast<Byte>(t);
                    SendFlags flags = transport == Transport::Udp ? SendFlags::Reliable : SendFlags::None;
                    flags |= std::array<SendFlags, 3>{SendFlags::Queued, SendFlags::Inline, SendFlags::Deferred}[i % 3];
                    if (!session.send(message, flags)) ok = false;
                }
            });
        }
        for (auto& sender : senders) sender.join();
        session.client.flush();
        ZCHECK(ztest::wait_until([&] { return total.load() == kThreads * kCount; }, std::chrono::seconds(60)));
        ZCHECK(ok.load());
        ZCHECK(session.client.stats().key_updates >= kThreads * kCount / 512);
        ZCHECK_EQ(session.server.stats().decryption_failures, 0u);
    }
}

ZTEST(replayed_and_forged_packets_after_rekey_are_rejected) {
    Hooks hooks(kTestShift);
    Received received;
    NodeConfig fixed;  // the number of epochs depends on the number of packets: a fixed datagram size
    fixed.mtu_discovery = false;
    Session session(fixed, fixed);
    received.attach(session.server);
    ZCHECK(session.start());
    UdpRelay relay(session.server.port(), {0.0, 0, 0, true});
    ZCHECK(session.connect(relay.port(), Transport::Udp));

    constexpr std::uint32_t kCount = 3000;
    for (std::uint32_t i = 0; i < kCount; ++i) ZCHECK(session.send(numbered(i, 700), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return received.size() == kCount; }, std::chrono::seconds(30)));
    ZCHECK(session.client.stats().key_updates >= 4);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    const auto recorded = relay.recorded();
    ZCHECK(!recorded.empty() && (sequence_of(recorded.back()) >> kTestShift) >= 4);
    const std::uint64_t delivered = session.server.stats().messages_delivered;
    ZCHECK_EQ(session.server.stats().decryption_failures, 0u);

    // Every packet again, from every epoch: the replay window refuses them before any key is tried.
    for (const auto& datagram : recorded) relay.inject(datagram);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    ZCHECK_EQ(session.server.stats().messages_delivered, delivered);
    ZCHECK_EQ(session.server.stats().decryption_failures, 0u);
    ZCHECK(!session.server_closed);

    // A forged key update: the newest packet moved to the start of the next epoch. It does not authenticate.
    std::uint64_t newest = 0;
    for (const auto& datagram : recorded) newest = (std::max)(newest, sequence_of(datagram));
    auto forged = recorded.back();
    set_sequence(forged, ((newest >> kTestShift) + 1) << kTestShift);
    relay.inject(forged);
    // A packet of epoch 0, moved into the current epoch so that the window lets it through: the old key does not
    // open it (no way back to an older key).
    auto downgraded = recorded.front();
    set_sequence(downgraded, newest + 1);
    relay.inject(downgraded);
    ZCHECK(ztest::wait_until([&] { return session.server.stats().decryption_failures == 2; }));
    ZCHECK_EQ(session.server.stats().messages_delivered, delivered);

    // The session is unharmed: the next messages arrive, once, in order.
    for (std::uint32_t i = kCount; i < kCount + 600; ++i) ZCHECK(session.send(numbered(i, 700), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return received.size() == kCount + 600; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    std::lock_guard lock(received.mutex);
    ZCHECK_EQ(received.messages.size(), kCount + 600u);
    for (std::uint32_t i = 0; i < kCount + 600; ++i) ZCHECK(received.messages[i] == numbered(i, 700));
    ZCHECK(!session.server_closed);
}

ZTEST(udp_session_is_closed_past_the_integrity_limit) {
    Hooks hooks(0, 8);
    Received received;
    Session session({}, {});
    received.attach(session.server);
    ZCHECK(session.start());
    UdpRelay relay(session.server.port(), {0.0, 0, 0, true});
    ZCHECK(session.connect(relay.port(), Transport::Udp));
    for (std::uint32_t i = 0; i < 10; ++i) ZCHECK(session.send(numbered(i, 700), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return received.size() == 10; }));
    const auto recorded = relay.recorded();
    ZCHECK(!recorded.empty());

    const auto forge = [&](std::uint64_t k) {
        auto datagram = recorded.back();
        set_sequence(datagram, sequence_of(datagram) + 100 + k);
        datagram[kHeaderSize] ^= 0x5A;
        relay.inject(datagram);
    };
    for (std::uint64_t k = 0; k < 8; ++k) forge(k);
    ZCHECK(ztest::wait_until([&] { return session.server.stats().decryption_failures == 8; }));
    // At the limit, not past it: still up.
    ZCHECK(session.send(numbered(10, 100), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return received.size() == 11; }));
    ZCHECK(!session.server_closed);

    forge(8);
    ZCHECK(ztest::wait_until([&] { return session.server_closed.load(); }));
    ZCHECK(session.server_closed_with.load() == Error::DecryptionFailed);
    ZCHECK_EQ(session.server.stats().decryption_failures, 9u);
}
