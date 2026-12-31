// Relay through a peer: A and C only know B, and open a session of their own through it.

#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "test.hpp"
#include "zephyr/extras/path_steward.hpp"
#include "zephyr/extras/routing.hpp"
#include "zephyr/peer_relay.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace std::chrono_literals;

namespace {

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

std::vector<Byte> bytes_of(const std::string& text) { return std::vector<Byte>(text.begin(), text.end()); }

extras::RouteMonitorConfig monitor_config() {
    extras::RouteMonitorConfig config;
    config.interval = 100ms;
    return config;
}

// One node with its relay. The message callback hands everything to the relay first and keeps the rest.
struct Member {
    explicit Member(PeerRelayConfig relay_config = {}, NodeConfig node_config = {})
        : node(node_config), relay(node, std::move(relay_config)), monitor(node, monitor_config()) {
        node.on_message([this](PeerHandle peer, std::span<const Byte> data, MessageInfo info) {
            if (relay.handle(peer, data, info)) return;
            if (monitor.handle(peer, data, info)) return;
            std::lock_guard lock(mutex);
            received.emplace_back(peer, std::string(data.begin(), data.end()));
        });
        node.on_peer_connected([this](PeerHandle peer) {
            std::lock_guard lock(mutex);
            connected.push_back(peer);
        });
        node.on_peer_disconnected([this](PeerHandle peer, Error) { relay.peer_gone(peer); });
    }
    // The node's callbacks reach the relay: stop the node before the relay goes.
    ~Member() { node.stop(); }
    bool start() { return static_cast<bool>(node.start()); }
    std::size_t count_received() {
        std::lock_guard lock(mutex);
        return received.size();
    }
    std::string last() {
        std::lock_guard lock(mutex);
        return received.empty() ? std::string() : received.back().second;
    }
    bool has_connected(PeerHandle peer) {
        std::lock_guard lock(mutex);
        for (const PeerHandle p : connected) {
            if (p == peer) return true;
        }
        return false;
    }

    Node node;
    PeerRelay relay;
    extras::RouteMonitor monitor;
    std::mutex mutex;
    std::vector<std::pair<PeerHandle, std::string>> received;
    std::vector<PeerHandle> connected;
};

PeerRelayConfig forwarding() {
    PeerRelayConfig config;
    config.allow_forwarding = true;
    return config;
}

PeerRelayConfig accepting() {
    PeerRelayConfig config;
    config.accept_tunnels = true;
    return config;
}

struct Triangle {
    explicit Triangle(PeerRelayConfig mediator = forwarding(), PeerRelayConfig far_end = accepting(), NodeConfig nodes = {})
        : b(std::move(mediator), nodes), a(PeerRelayConfig{}, nodes), c(std::move(far_end), nodes) {}
    // A and C connect to B (the mediator), nothing between A and C.
    bool open() {
        if (!a.start() || !b.start() || !c.start()) return false;
        const auto ab = a.node.connect(loopback(b.node.port()), ConnectOptions{}.udp());
        const auto cb = c.node.connect(loopback(b.node.port()), ConnectOptions{}.udp());
        if (!ab || !cb) return false;
        a_to_b = ab.value();
        c_to_b = cb.value();
        return ztest::wait_until([&] {
            return a.node.peer_identity(a_to_b) && c.node.peer_identity(c_to_b) && b.node.peers().size() == 2;
        });
    }
    Member b;
    Member a;
    Member c;
    PeerHandle a_to_b;
    PeerHandle c_to_b;
};

}  // namespace

ZTEST(two_nodes_open_an_end_to_end_session_through_a_mediator) {
    Triangle t;
    ZCHECK(t.open());
    const auto a_to_c = t.a.relay.connect(t.a_to_b, t.c.node.public_key());
    ZCHECK(a_to_c);
    ZCHECK(ztest::wait_until([&] { return t.a.has_connected(a_to_c.value()); }));
    ZCHECK(t.a.relay.is_tunneled(a_to_c.value()));
    ZCHECK(t.a.relay.via(a_to_c.value()) == std::optional<PeerHandle>(t.a_to_b));
    // The session is with C's key, pinned: not with the mediator.
    ZCHECK(t.a.node.peer_identity(a_to_c.value()).value() == t.c.node.public_key());

    // C sees a peer that is A, through B.
    ZCHECK(ztest::wait_until([&] { return t.c.node.peers().size() == 2; }));
    PeerHandle c_to_a;
    for (const PeerHandle p : t.c.node.peers()) {
        if (t.c.node.peer_identity(p).value() == t.a.node.public_key()) c_to_a = p;
    }
    ZCHECK(c_to_a.valid());
    ZCHECK(t.c.relay.is_tunneled(c_to_a));
    ZCHECK(!t.c.relay.is_tunneled(t.c_to_b));

    // Messages go both ways, reliable, large included (several datagrams, fragments).
    ZCHECK(t.a.node.send_to(a_to_c.value(), bytes_of("hello C"), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return t.c.last() == "hello C"; }));
    std::string big(60000, 'x');
    for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>('a' + i % 23);
    ZCHECK(t.c.node.send_to(c_to_a, bytes_of(big), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return t.a.last() == big; }, 15s));

    // The mediator forwarded datagrams and heard none of the messages itself.
    const auto mediator = t.b.relay.stats();
    ZCHECK(mediator.forwarded > 0);
    ZCHECK_EQ(t.b.count_received(), static_cast<std::size_t>(0));
    ZCHECK(t.a.relay.stats().sent_through > 0);
    ZCHECK(t.c.relay.stats().received_through > 0);
}

ZTEST(a_mediator_that_does_not_forward_carries_nothing) {
    Triangle t(PeerRelayConfig{}, accepting());
    ZCHECK(t.open());
    const auto a_to_c = t.a.relay.connect(t.a_to_b, t.c.node.public_key());
    ZCHECK(a_to_c);
    ZCHECK(!ztest::wait_until([&] { return t.a.has_connected(a_to_c.value()); }, 1500ms));
    ZCHECK(t.b.relay.stats().refused > 0);
    ZCHECK_EQ(t.b.relay.stats().forwarded, static_cast<std::uint64_t>(0));
}

ZTEST(the_forwarding_policy_sees_both_keys_and_can_refuse_a_pair) {
    std::mutex mutex;
    std::vector<std::pair<PublicKey, PublicKey>> asked;
    PeerRelayConfig mediator;
    mediator.allow_forwarding = true;
    mediator.may_forward = [&](const PublicKey& from, const PublicKey& to) {
        std::lock_guard lock(mutex);
        asked.emplace_back(from, to);
        return false;
    };
    Triangle t(std::move(mediator));
    ZCHECK(t.open());
    const auto a_to_c = t.a.relay.connect(t.a_to_b, t.c.node.public_key());
    ZCHECK(a_to_c);
    ZCHECK(!ztest::wait_until([&] { return t.a.has_connected(a_to_c.value()); }, 1500ms));
    std::lock_guard lock(mutex);
    ZCHECK(!asked.empty());
    ZCHECK(asked.front().first == t.a.node.public_key());
    ZCHECK(asked.front().second == t.c.node.public_key());
}

ZTEST(the_far_end_takes_sessions_through_a_peer_only_when_it_accepts_them) {
    Triangle t(forwarding(), PeerRelayConfig{});
    ZCHECK(t.open());
    const auto a_to_c = t.a.relay.connect(t.a_to_b, t.c.node.public_key());
    ZCHECK(a_to_c);
    ZCHECK(!ztest::wait_until([&] { return t.a.has_connected(a_to_c.value()); }, 1500ms));
    ZCHECK(t.c.relay.stats().dropped > 0);
    ZCHECK_EQ(t.c.relay.stats().tunnels, static_cast<std::size_t>(0));
}

ZTEST(a_tunnel_cannot_be_opened_to_a_key_the_mediator_does_not_know_or_to_ourselves) {
    Triangle t;
    ZCHECK(t.open());
    ZCHECK(!t.a.relay.connect(t.a_to_b, t.a.node.public_key()));
    PublicKey stranger{};
    stranger.fill(7);
    const auto to_stranger = t.a.relay.connect(t.a_to_b, stranger);  // the route exists, nobody answers
    ZCHECK(to_stranger);
    ZCHECK(!ztest::wait_until([&] { return t.a.has_connected(to_stranger.value()); }, 1000ms));
    ZCHECK(t.b.relay.stats().refused > 0);
    ZCHECK(!t.a.relay.connect(PeerHandle{}, t.c.node.public_key()));
}

ZTEST(hostile_relay_frames_do_not_hurt_the_mediator_or_the_far_end) {
    Triangle t;
    ZCHECK(t.open());
    const std::uint8_t channel = 250;
    const auto send_raw = [&](Member& from, PeerHandle to, std::vector<Byte> data) {
        (void)from.node.send_to(to, data, SendFlags::Reliable, channel);
    };
    send_raw(t.a, t.a_to_b, {0xE7});                                            // too short
    send_raw(t.a, t.a_to_b, {0xE7, 1, 0, 0});                                   // truncated key
    send_raw(t.a, t.a_to_b, std::vector<Byte>(34, 0));                          // wrong magic is not ours (ignored by handle)
    std::vector<Byte> forged(34 + 10, 0);
    forged[0] = 0xE7;
    forged[1] = 2;  // a "deliver" sent to a mediator, which has no tunnel for it
    send_raw(t.a, t.a_to_b, forged);
    forged[1] = 9;  // unknown kind
    send_raw(t.a, t.a_to_b, forged);
    // A "deliver" from A to C claiming to come from anybody: C has no tunnel for it and does not accept one from A as B.
    forged[1] = 2;
    std::memcpy(forged.data() + 2, t.c.node.public_key().data(), 32);
    send_raw(t.a, t.a_to_b, forged);
    ZCHECK(ztest::wait_until([&] { return t.b.relay.stats().dropped >= 3; }));
    // The sessions still work.
    ZCHECK(t.a.node.send_to(t.a_to_b, bytes_of("still here"), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return t.b.last() == "still here"; }));
}

ZTEST(tunnels_end_with_the_session_of_the_mediator) {
    Triangle t;
    ZCHECK(t.open());
    const auto a_to_c = t.a.relay.connect(t.a_to_b, t.c.node.public_key());
    ZCHECK(a_to_c);
    ZCHECK(ztest::wait_until([&] { return t.a.has_connected(a_to_c.value()); }));
    ZCHECK_EQ(t.a.relay.stats().tunnels, static_cast<std::size_t>(1));
    t.a.node.disconnect(t.a_to_b);
    ZCHECK(ztest::wait_until([&] { return t.a.relay.stats().tunnels == 0; }));
    ZCHECK(ztest::wait_until([&] { return t.b.node.peers().size() == 1; }));
}

ZTEST(a_mediator_that_alters_the_datagrams_cannot_get_a_session_nor_forge_one) {
    // B does not run PeerRelay: it carries A's frames to C by hand, changing one byte of every datagram.
    std::atomic<int> c_sessions{0};  // declared before the nodes: their callbacks may run until they are destroyed
    std::atomic<int> a_sessions{0};
    PeerHandle b_to_c;
    std::mutex mutex;
    Node a, b, c;
    PeerRelayConfig config;
    config.channel = 250;
    PeerRelay relay_a(a, config);
    PeerRelay relay_c(c, accepting());
    struct Stop {
        Node& a;
        Node& b;
        Node& c;
        ~Stop() {
            a.stop();
            b.stop();
            c.stop();
        }
    } stop_nodes{a, b, c};
    a.on_message([&](PeerHandle p, std::span<const Byte> d, MessageInfo i) { relay_a.handle(p, d, i); });
    c.on_message([&](PeerHandle p, std::span<const Byte> d, MessageInfo i) { relay_c.handle(p, d, i); });
    a.on_peer_connected([&](PeerHandle) { ++a_sessions; });
    c.on_peer_connected([&](PeerHandle) { ++c_sessions; });
    b.on_message([&](PeerHandle from, std::span<const Byte> d, MessageInfo) {
        if (d.size() < 35 || d[0] != 0xE7 || d[1] != 1) return;
        std::vector<Byte> out(d.begin(), d.end());
        out[1] = 2;
        const auto source = b.peer_identity(from);
        if (!source) return;
        std::memcpy(out.data() + 2, source.value().data(), 32);
        out.back() ^= 0x5A;  // the alteration
        std::lock_guard lock(mutex);
        (void)b.send_to(b_to_c, out, SendFlags::None, 250);
    });
    ZCHECK(a.start());
    ZCHECK(b.start());
    ZCHECK(c.start());
    const auto ab = a.connect(loopback(b.port()), ConnectOptions{}.udp());
    const auto cb = c.connect(loopback(b.port()), ConnectOptions{}.udp());
    ZCHECK(ab);
    ZCHECK(cb);
    ZCHECK(ztest::wait_until([&] { return b.peers().size() == 2; }));
    for (const PeerHandle p : b.peers()) {
        if (b.peer_identity(p).value() == c.public_key()) {
            std::lock_guard lock(mutex);
            b_to_c = p;
        }
    }
    ZCHECK(b_to_c.valid());
    // B has both sessions before A and C announce them: a late one must not be taken for a session through B.
    ZCHECK(ztest::wait_until([&] { return a_sessions.load() == 1 && c_sessions.load() == 1; }));
    a_sessions = 0;
    c_sessions = 0;
    const auto to_c = relay_a.connect(ab.value(), c.public_key());
    ZCHECK(to_c);
    ZCHECK(!ztest::wait_until([&] { return a_sessions.load() > 0 || c_sessions.load() > 0; }, 2s));
}

ZTEST(the_forwarding_rate_of_a_source_is_limited) {
    PeerRelayConfig mediator = forwarding();
    mediator.max_forward_per_second = 50;
    Triangle t(std::move(mediator));
    ZCHECK(t.open());
    std::vector<Byte> frame(2 + 32 + 100, 1);
    frame[0] = 0xE7;
    frame[1] = 1;
    const PublicKey c = t.c.node.public_key();
    std::memcpy(frame.data() + 2, c.data(), 32);
    for (int i = 0; i < 400; ++i) (void)t.a.node.send_to(t.a_to_b, frame, SendFlags::None, 250);
    ZCHECK(ztest::wait_until([&] { return t.b.relay.stats().forwarded + t.b.relay.stats().refused >= 300; }));
    ZCHECK(t.b.relay.stats().forwarded <= 50);
    ZCHECK(t.b.relay.stats().refused > 0);
}

ZTEST(a_direct_session_moves_onto_a_tunnel_and_back_without_losing_a_message) {
    std::atomic<int> migrations{0};  // before the nodes: their callbacks may run until they are destroyed
    std::atomic<int> c_migrations{0};
    Triangle t;
    ZCHECK(t.open());
    // A and C also have a direct session (here the path exists; in life it is the one that stops working).
    const auto direct = t.a.node.connect(loopback(t.c.node.port()), ConnectOptions{}.udp());
    ZCHECK(direct);
    ZCHECK(ztest::wait_until([&] { return t.a.node.peer_identity(direct.value()).has_value(); }));
    t.a.node.on_peer_migrated([&](PeerHandle, const Endpoint&, const Endpoint&) { ++migrations; });
    t.c.node.on_peer_migrated([&](PeerHandle, const Endpoint&, const Endpoint&) { ++c_migrations; });

    const auto path = t.a.relay.endpoint_for(t.a_to_b, t.c.node.public_key());
    ZCHECK(path);
    ZCHECK(!t.a.relay.is_tunneled(direct.value()));
    const auto forwarded_before = t.b.relay.stats().forwarded;
    ZCHECK(t.a.node.probe_path(direct.value(), path.value()));
    ZCHECK(ztest::wait_until([&] { return migrations.load() == 1; }));
    ZCHECK(t.a.relay.is_tunneled(direct.value()));
    ZCHECK(t.b.relay.stats().forwarded > forwarded_before);

    // Reliable messages sent while it moves, and after, all arrive once and in order.
    PeerHandle c_to_a;
    ZCHECK(ztest::wait_until([&] {
        for (const PeerHandle p : t.c.node.peers()) {
            const auto id = t.c.node.peer_identity(p);
            if (id && id.value() == t.a.node.public_key()) c_to_a = p;
        }
        return c_to_a.valid();
    }));
    for (int i = 0; i < 50; ++i) {
        ZCHECK(t.a.node.send_to(direct.value(), bytes_of("m" + std::to_string(i)), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return t.c.count_received() >= 50; }));
    {
        std::lock_guard lock(t.c.mutex);
        for (int i = 0; i < 50; ++i) ZCHECK_EQ(t.c.received[static_cast<std::size_t>(i)].second, "m" + std::to_string(i));
    }

    // And back to the direct address, once C has followed onto the tunnel.
    ZCHECK(ztest::wait_until([&] { return c_migrations.load() == 1; }));
    ZCHECK(t.a.node.probe_path(direct.value(), loopback(t.c.node.port())));
    ZCHECK(ztest::wait_until([&] { return migrations.load() == 2; }));
    ZCHECK(!t.a.relay.is_tunneled(direct.value()));
    // Once both ends are back, the mediator carries nothing of this session any more.
    ZCHECK(ztest::wait_until([&] { return c_migrations.load() == 2; }));
    std::this_thread::sleep_for(100ms);
    const auto through = t.b.relay.stats().forwarded;
    ZCHECK(t.a.node.send_to(direct.value(), bytes_of("direct again"), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return t.c.last() == "direct again"; }));
    std::this_thread::sleep_for(100ms);
    ZCHECK(t.b.relay.stats().forwarded <= through + 5);  // a few datagrams still in flight at most
}

namespace {

// A UDP forwarder between one client and one server on loopback, that can be told to drop everything: a path that dies.
class Blackhole {
public:
    explicit Blackhole(std::uint16_t server_port) {
#ifdef _WIN32
        WSADATA data;
        WSAStartup(MAKEWORD(2, 2), &data);
#endif
        socket_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in at{};
        at.sin_family = AF_INET;
        at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        at.sin_port = 0;
        ::bind(socket_, reinterpret_cast<sockaddr*>(&at), sizeof(at));
#ifdef _WIN32
        int length = sizeof(at);
#else
        socklen_t length = sizeof(at);
#endif
        ::getsockname(socket_, reinterpret_cast<sockaddr*>(&at), &length);
        port_ = ntohs(at.sin_port);
        server_.sin_family = AF_INET;
        server_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        server_.sin_port = htons(server_port);
#ifdef _WIN32
        DWORD timeout = 20;
        ::setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
#else
        timeval timeout{0, 20'000};
        ::setsockopt(socket_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#endif
        thread_ = std::thread([this] { run(); });
    }
    ~Blackhole() {
        stop_ = true;
        thread_.join();
#ifdef _WIN32
        ::closesocket(socket_);
#else
        ::close(socket_);
#endif
    }
    std::uint16_t port() const { return port_; }
    void drop(bool on) { dropping_ = on; }

private:
    void run() {
        std::vector<char> buffer(65536);
        sockaddr_in client{};
        bool known = false;
        while (!stop_) {
            sockaddr_in from{};
#ifdef _WIN32
            int length = sizeof(from);
#else
            socklen_t length = sizeof(from);
#endif
            const auto n = ::recvfrom(socket_, buffer.data(), static_cast<int>(buffer.size()), 0,
                                      reinterpret_cast<sockaddr*>(&from), &length);
            if (n <= 0 || dropping_) continue;
            const bool from_server = from.sin_port == server_.sin_port;
            if (!from_server && !known) {
                client = from;
                known = true;
            }
            if (from_server) {
                if (known) ::sendto(socket_, buffer.data(), static_cast<int>(n), 0, reinterpret_cast<sockaddr*>(&client), sizeof(client));
            } else {
                ::sendto(socket_, buffer.data(), static_cast<int>(n), 0, reinterpret_cast<sockaddr*>(&server_), sizeof(server_));
            }
        }
    }
    std::atomic<bool> stop_{false};
    std::atomic<bool> dropping_{false};
    std::uint16_t port_ = 0;
    sockaddr_in server_{};
#ifdef _WIN32
    SOCKET socket_ = INVALID_SOCKET;
#else
    int socket_ = -1;
#endif
    std::thread thread_;
};

}  // namespace

ZTEST(the_path_steward_moves_a_session_onto_a_tunnel_when_the_direct_path_dies_and_back_when_it_returns) {
    NodeConfig fast;
    fast.keepalive_interval = 100ms;
    std::atomic<int> migrations{0};
    Triangle t(forwarding(), accepting(), fast);
    ZCHECK(t.open());
    Blackhole hole(t.c.node.port());
    const auto direct = t.a.node.connect(loopback(hole.port()), ConnectOptions{}.udp());
    ZCHECK(direct);
    ZCHECK(ztest::wait_until([&] { return t.a.node.peer_identity(direct.value()).has_value(); }));
    t.a.node.on_peer_migrated([&](PeerHandle, const Endpoint&, const Endpoint&) { ++migrations; });

    extras::PathStewardConfig config;
    config.dead_after = 800ms;
    config.retry_direct = 600ms;
    config.settle = 300ms;
    extras::PathSteward steward(t.a.node, t.a.relay, t.a.monitor, config);
    steward.manage(direct.value(), loopback(hole.port()));

    std::atomic<bool> running{true};
    std::thread ticker([&] {
        while (running) {
            t.a.monitor.tick();
            t.b.monitor.tick();
            t.c.monitor.tick();
            steward.tick();
            std::this_thread::sleep_for(50ms);
        }
    });
    struct Join {
        std::atomic<bool>& running;
        std::thread& thread;
        ~Join() {
            running = false;
            thread.join();
        }
    } join{running, ticker};

    // A healthy direct path is left alone, and A learns what B measures to C.
    ZCHECK(ztest::wait_until([&] {
        return t.a.monitor.matrix().get(t.b.node.public_key(), t.c.node.public_key()).has_value();
    }));
    std::this_thread::sleep_for(1500ms);
    ZCHECK_EQ(steward.stats().to_tunnel, 0u);
    ZCHECK(!t.a.relay.is_tunneled(direct.value()));

    // The direct path dies: the session moves onto the tunnel through B and keeps working.
    hole.drop(true);
    ZCHECK(ztest::wait_until([&] { return t.a.relay.is_tunneled(direct.value()); }, 15000ms));
    ZCHECK(steward.stats().to_tunnel >= 1u);
    ZCHECK(t.a.node.send_to(direct.value(), bytes_of("over the tunnel"), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return t.c.last() == "over the tunnel"; }));
    ZCHECK(t.b.relay.stats().forwarded > 0);

    // The path comes back: the steward tries it again and the session leaves the tunnel.
    hole.drop(false);
    ZCHECK(ztest::wait_until([&] { return !t.a.relay.is_tunneled(direct.value()); }, 15000ms));
    ZCHECK(t.a.node.send_to(direct.value(), bytes_of("direct again"), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return t.c.last() == "direct again"; }));
    ZCHECK(migrations.load() >= 2);
}

// A neighbour that names a new source key in every datagram must not take all the tunnels, nor keep what it took.
ZTEST(a_neighbour_cannot_fill_every_tunnel_with_made_up_sources) {
    PeerRelayConfig config;
    config.accept_tunnels = true;
    config.max_tunnels = 8;
    config.max_tunnels_per_peer = 3;
    config.tunnel_idle_timeout = 300ms;
    Member victim(config);
    Node hostile;
    ZCHECK(victim.start() && hostile.start());
    ConnectOptions udp;
    udp.transport = Transport::Udp;  // channels only travel there
    const auto peer = hostile.connect(loopback(victim.node.port()), udp);
    ZCHECK(peer);
    ZCHECK(ztest::wait_until([&] { return static_cast<bool>(hostile.peer_identity(peer.value())); }));
    for (int i = 0; i < 20; ++i) {
        std::vector<Byte> frame(2 + 32 + 16, Byte{0});
        frame[0] = 0xE7;
        frame[1] = 2;  // deliver
        frame[2] = static_cast<Byte>(i + 1);
        ZCHECK(hostile.send_to(peer.value(), frame, SendFlags::Reliable, 250));
    }
    ZCHECK(ztest::wait_until([&] {
        const auto stats = victim.relay.stats();
        return stats.received_through + stats.dropped == 20;
    }));
    ZCHECK_EQ(victim.relay.stats().tunnels, 3u);
    ZCHECK(ztest::wait_until([&] { return victim.relay.stats().tunnels == 0; }));
}
