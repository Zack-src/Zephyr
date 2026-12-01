// Connection migration (roadmap F10): a UDP session follows its peer to a new address once the new address has proved
// that it receives.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <tuple>
#include <vector>

#include "platform/net.hpp"
#include "test.hpp"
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

NodeConfig local_config() {
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    return config;
}

net::Socket bound_socket() {
    auto opened = net::open_udp();
    if (!opened) throw ztest::Failure{"open_udp failed"};
    net::Socket socket = std::move(opened.value());
    if (!net::bind(socket, loopback(0)) || !net::set_nonblocking(socket)) throw ztest::Failure{"bind failed"};
    return socket;
}

// A NAT between a client and a server: the client talks to `inside_port`; the server sees the datagrams come from the
// current "outside" socket. rebind() gives the client a new outside socket, as a NAT that changed the mapping, or a
// phone that moved from Wi-Fi to 4G, would.
class NatBox {
public:
    explicit NatBox(const Endpoint& server) : server_(server), inside_(bound_socket()) {
        inside_port_ = net::local_port(inside_).value();
        outside_.push_back(std::make_unique<net::Socket>(bound_socket()));
        thread_ = std::thread([this] { run(); });
    }
    ~NatBox() {
        running_ = false;
        thread_.join();
    }
    std::uint16_t inside_port() const { return inside_port_; }
    Endpoint outside() {
        std::lock_guard lock(mutex_);
        return loopback(net::local_port(*outside_[active_]).value());
    }
    // The client's traffic now leaves from a new outside socket. `answers`: whether the server's replies to it reach
    // the client (false: the new path is one-way, as with a spoofed or forwarded source).
    // `mtu`: the largest datagram the new path carries in both directions (0 = any).
    Endpoint rebind(bool answers = true, std::size_t mtu = 0) {
        std::lock_guard lock(mutex_);
        mtu_ = mtu;
        outside_.push_back(std::make_unique<net::Socket>(bound_socket()));
        active_ = outside_.size() - 1;
        answer_new_ = answers;
        return loopback(net::local_port(*outside_[active_]).value());
    }
    void set_answers(bool answers) {
        std::lock_guard lock(mutex_);
        answer_new_ = answers;
    }
    // The last datagram the client sent towards the server.
    std::vector<Byte> last_from_client() {
        std::lock_guard lock(mutex_);
        return last_;
    }
    void pause_client_traffic(bool paused) { paused_ = paused; }

private:
    void run() {
        std::vector<Byte> buffer(4096);
        while (running_) {
            bool idle = true;
            Endpoint from;
            auto got = net::recv_from(inside_, buffer.data(), buffer.size(), from);
            if (got.status == net::IoStatus::Ok && got.bytes > 0) {
                idle = false;
                std::lock_guard lock(mutex_);
                client_ = from;
                has_client_ = true;
                last_.assign(buffer.begin(), buffer.begin() + static_cast<long>(got.bytes));
                if (!paused_ && (mtu_ == 0 || got.bytes <= mtu_)) {
                    (void)net::send_to(*outside_[active_], buffer.data(), got.bytes, server_);
                }
            }
            std::lock_guard lock(mutex_);
            for (std::size_t i = 0; i < outside_.size(); ++i) {
                got = net::recv_from(*outside_[i], buffer.data(), buffer.size(), from);
                if (got.status != net::IoStatus::Ok || got.bytes == 0) continue;
                idle = false;
                const bool newest = i + 1 == outside_.size();
                const bool fits = !newest || mtu_ == 0 || got.bytes <= mtu_;  // the new path, both ways
                if (has_client_ && (answer_new_ || !newest) && fits) {
                    (void)net::send_to(inside_, buffer.data(), got.bytes, client_);
                }
            }
            if (idle) std::this_thread::sleep_for(200us);
        }
    }

    Endpoint server_;
    net::Socket inside_;
    std::uint16_t inside_port_ = 0;
    std::vector<std::unique_ptr<net::Socket>> outside_;
    std::size_t active_ = 0;
    bool answer_new_ = true;
    std::size_t mtu_ = 0;
    Endpoint client_;
    bool has_client_ = false;
    std::vector<Byte> last_;
    std::mutex mutex_;
    std::atomic<bool> running_{true};
    std::atomic<bool> paused_{false};
    std::thread thread_;
};

struct Session {
    Node server;
    Node client;
    NatBox nat;
    std::mutex mutex;
    std::vector<std::vector<Byte>> at_server;
    std::vector<std::vector<Byte>> at_client;
    std::vector<std::tuple<Endpoint, Endpoint>> migrations;
    PeerHandle to_server{};

    Session(NodeConfig server_config, NodeConfig client_config, std::uint16_t server_port_hint = 0)
        : server(prepare(server_config)), client(client_config), nat(loopback(start_server(server_port_hint))) {
        server.on_message([this](PeerHandle, std::span<const Byte> data, MessageInfo) {
            std::lock_guard lock(mutex);
            at_server.emplace_back(data.begin(), data.end());
        });
        client.on_message([this](PeerHandle, std::span<const Byte> data, MessageInfo) {
            std::lock_guard lock(mutex);
            at_client.emplace_back(data.begin(), data.end());
        });
        server.on_peer_migrated([this](PeerHandle, const Endpoint& previous, const Endpoint& current) {
            std::lock_guard lock(mutex);
            migrations.emplace_back(previous, current);
        });
    }

    // The callbacks use the members declared after the nodes: stop the network threads before those are destroyed.
    ~Session() {
        client.stop();
        server.stop();
    }

    static NodeConfig prepare(NodeConfig config) { return config; }
    std::uint16_t start_server(std::uint16_t) {
        if (!server.start()) throw ztest::Failure{"server did not start"};
        return server.port();
    }

    void connect() {
        if (!client.start()) throw ztest::Failure{"client did not start"};
        ConnectOptions options;
        options.transport = Transport::Udp;
        const auto handle = client.connect(loopback(nat.inside_port()), options);
        if (!handle) throw ztest::Failure{"connect failed"};
        to_server = handle.value();
        if (!ztest::wait_until([&] { return server.peers().size() == 1 && client.peers().size() == 1; })) {
            throw ztest::Failure{"no session"};
        }
    }
    std::size_t server_count() {
        std::lock_guard lock(mutex);
        return at_server.size();
    }
    std::size_t client_count() {
        std::lock_guard lock(mutex);
        return at_client.size();
    }
    std::size_t migration_count() {
        std::lock_guard lock(mutex);
        return migrations.size();
    }
};

std::vector<Byte> payload(std::uint32_t n) {
    std::vector<Byte> out(64);
    for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<Byte>(n * 7 + i);
    out[0] = static_cast<Byte>(n);
    out[1] = static_cast<Byte>(n >> 8);
    return out;
}

}  // namespace

ZTEST(a_session_follows_its_peer_to_a_new_address_without_losing_a_message) {
    Session s(local_config(), local_config());
    s.connect();
    const Endpoint before = s.nat.outside();
    ZCHECK(s.server.remote_endpoint(s.server.peers().front()).value() == before);

    // Reliable messages both ways before, during and after the move of the client's address.
    constexpr std::size_t kEach = 300;
    for (std::size_t i = 0; i < kEach; ++i) {
        if (i == kEach / 3) (void)s.nat.rebind();
        ZCHECK(s.client.send_to(s.to_server, payload(static_cast<std::uint32_t>(i)), SendFlags::Reliable));
        ZCHECK(s.server.send_to(s.server.peers().front(), payload(static_cast<std::uint32_t>(i)), SendFlags::Reliable));
        std::this_thread::sleep_for(2ms);
    }
    ZCHECK(ztest::wait_until([&] { return s.server_count() == kEach && s.client_count() == kEach; }));
    {
        std::lock_guard lock(s.mutex);
        for (std::size_t i = 0; i < kEach; ++i) {
            ZCHECK(s.at_server[i] == payload(static_cast<std::uint32_t>(i)));  // in order
            ZCHECK(s.at_client[i] == payload(static_cast<std::uint32_t>(i)));
        }
    }
    ZCHECK(ztest::wait_until([&] { return s.migration_count() == 1; }));
    const Endpoint after = s.nat.outside();
    ZCHECK(after != before);
    {
        std::lock_guard lock(s.mutex);
        ZCHECK(std::get<0>(s.migrations[0]) == before);
        ZCHECK(std::get<1>(s.migrations[0]) == after);
    }
    ZCHECK(s.server.remote_endpoint(s.server.peers().front()).value() == after);
    ZCHECK_EQ(s.server.stats().migrations, 1u);
    ZCHECK(s.server.stats().path_challenges >= 1u);
    ZCHECK_EQ(s.server.peers().size(), 1u);  // still one session, not two
    s.client.stop();
    s.server.stop();
}

ZTEST(only_the_session_that_moved_migrates) {
    Node server(local_config());
    ZCHECK(server.start());
    NatBox nat_a(loopback(server.port()));
    NatBox nat_b(loopback(server.port()));
    Node client_a(local_config());
    Node client_b(local_config());
    ZCHECK(client_a.start());
    ZCHECK(client_b.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    ZCHECK(client_a.connect(loopback(nat_a.inside_port()), options));
    ZCHECK(client_b.connect(loopback(nat_b.inside_port()), options));
    ZCHECK(ztest::wait_until([&] { return server.peers().size() == 2; }));
    std::atomic<int> moved{0};
    server.on_peer_migrated([&](PeerHandle, const Endpoint&, const Endpoint&) { ++moved; });
    const Endpoint a_before = nat_a.outside();
    const Endpoint b_before = nat_b.outside();

    const Endpoint a_after = nat_a.rebind();
    for (int i = 0; i < 40; ++i) {
        ZCHECK(client_a.send_to(client_a.peers().front(), payload(static_cast<std::uint32_t>(i)), SendFlags::Reliable));
        ZCHECK(client_b.send_to(client_b.peers().front(), payload(static_cast<std::uint32_t>(i)), SendFlags::Reliable));
        std::this_thread::sleep_for(5ms);
    }
    ZCHECK(ztest::wait_until([&] { return moved.load() == 1; }));
    std::vector<Endpoint> remotes;
    for (const PeerHandle peer : server.peers()) remotes.push_back(server.remote_endpoint(peer).value());
    ZCHECK_EQ(remotes.size(), 2u);
    ZCHECK(std::find(remotes.begin(), remotes.end(), a_after) != remotes.end());
    ZCHECK(std::find(remotes.begin(), remotes.end(), b_before) != remotes.end());
    ZCHECK(std::find(remotes.begin(), remotes.end(), a_before) == remotes.end());
    ZCHECK_EQ(moved.load(), 1);
}

ZTEST(a_new_address_that_cannot_answer_the_challenge_does_not_take_the_session) {
    Session s(local_config(), local_config());
    s.connect();
    const Endpoint before = s.nat.outside();

    // The client's packets now arrive from a new address, but nothing the server sends there comes back: a forwarded or
    // spoofed source. The packets authenticate, the challenge goes unanswered, the session stays where it was.
    (void)s.nat.rebind(false);
    for (int i = 0; i < 30; ++i) {
        ZCHECK(s.client.send_to(s.to_server, payload(static_cast<std::uint32_t>(i)), SendFlags::Reliable));
        std::this_thread::sleep_for(10ms);
    }
    ZCHECK(ztest::wait_until([&] { return s.server.stats().path_challenges >= 1u; }));
    std::this_thread::sleep_for(200ms);
    ZCHECK_EQ(s.server.stats().migrations, 0u);
    ZCHECK_EQ(s.migration_count(), 0u);
    ZCHECK(s.server.remote_endpoint(s.server.peers().front()).value() == before);

    // The path starts answering (the challenge is asked again with the next packets): now the session moves.
    s.nat.set_answers(true);
    for (int i = 30; i < 60; ++i) {
        ZCHECK(s.client.send_to(s.to_server, payload(static_cast<std::uint32_t>(i)), SendFlags::Reliable));
        std::this_thread::sleep_for(10ms);
    }
    ZCHECK(ztest::wait_until([&] { return s.migration_count() == 1; }));
    ZCHECK(ztest::wait_until([&] { return s.server_count() == 60u; }));
    s.client.stop();
    s.server.stop();
}

ZTEST(migration_can_be_turned_off) {
    NodeConfig fixed = local_config();
    fixed.allow_migration = false;
    Session s(fixed, local_config());
    s.connect();
    const Endpoint before = s.nat.outside();
    (void)s.nat.rebind();
    for (int i = 0; i < 20; ++i) {
        ZCHECK(s.client.send_to(s.to_server, payload(static_cast<std::uint32_t>(i)), SendFlags::Reliable));
        std::this_thread::sleep_for(5ms);
    }
    std::this_thread::sleep_for(300ms);
    ZCHECK_EQ(s.server.stats().migrations, 0u);
    ZCHECK_EQ(s.server.stats().path_challenges, 0u);
    ZCHECK(s.server.remote_endpoint(s.server.peers().front()).value() == before);
}

ZTEST(replayed_and_forged_packets_from_a_new_address_move_nothing) {
    Session s(local_config(), local_config());
    s.connect();
    const Endpoint before = s.nat.outside();
    for (int i = 0; i < 20; ++i) {
        ZCHECK(s.client.send_to(s.to_server, payload(static_cast<std::uint32_t>(i)), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return s.server_count() == 20u; }));
    std::this_thread::sleep_for(100ms);
    const std::vector<Byte> captured = s.nat.last_from_client();  // a real, already delivered packet
    ZCHECK(captured.size() > 30);

    net::Socket intruder = bound_socket();
    const Endpoint server_at = loopback(s.server.port());
    // The same datagram again, from somewhere else: the replay window refuses it before any key is tried.
    for (int i = 0; i < 5; ++i) {
        (void)net::send_to(intruder, captured.data(), captured.size(), server_at);
    }
    // A packet that looks right and authenticates under nothing.
    std::vector<Byte> forged = captured;
    for (std::size_t i = 30; i < forged.size(); ++i) forged[i] = static_cast<Byte>(forged[i] ^ 0x5A);
    for (int i = 0; i < 5; ++i) {
        (void)net::send_to(intruder, forged.data(), forged.size(), server_at);
    }
    // And noise.
    const std::vector<Byte> noise(200, 0x42);
    (void)net::send_to(intruder, noise.data(), noise.size(), server_at);
    std::this_thread::sleep_for(300ms);
    ZCHECK_EQ(s.server.stats().path_challenges, 0u);
    ZCHECK_EQ(s.server.stats().migrations, 0u);
    ZCHECK(s.server.remote_endpoint(s.server.peers().front()).value() == before);
    // The session still works.
    ZCHECK(s.client.send_to(s.to_server, payload(99), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return s.server_count() == 21u; }));
}

ZTEST(trial_decryptions_for_unknown_addresses_are_rate_limited) {
    NodeConfig strict = local_config();
    strict.migration_attempts_per_second = 1.0;
    Session s(strict, local_config());
    s.connect();
    for (int i = 0; i < 10; ++i) {
        ZCHECK(s.client.send_to(s.to_server, payload(static_cast<std::uint32_t>(i)), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return s.server_count() == 10u; }));

    // Twenty packets of the right shape from a new address in a burst: only about one gets a trial decryption, and the
    // flood does not stop the real client from being heard.
    net::Socket intruder = bound_socket();
    std::vector<Byte> shape = s.nat.last_from_client();
    for (std::size_t i = 30; i < shape.size(); ++i) shape[i] = static_cast<Byte>(shape[i] ^ 0x33);
    for (int i = 0; i < 20; ++i) (void)net::send_to(intruder, shape.data(), shape.size(), loopback(s.server.port()));
    std::this_thread::sleep_for(200ms);
    ZCHECK_EQ(s.server.stats().migrations, 0u);
    ZCHECK(s.client.send_to(s.to_server, payload(77), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return s.server_count() == 11u; }));
}

ZTEST(a_session_does_not_move_to_a_path_that_cannot_carry_its_datagrams) {
    Session s(local_config(), local_config());
    s.connect();
    // The session grows to the largest datagram first.
    ZCHECK(ztest::wait_until([&] { return s.client.peer_stats(s.to_server)->path_mtu == 1472; }));
    ZCHECK(ztest::wait_until([&] { return s.server.peer_stats(s.server.peers().front())->path_mtu == 1472; }));
    const Endpoint before = s.nat.outside();
    ZCHECK(s.client.send_to(s.to_server, payload(1), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return s.server_count() == 1u; }));

    // The client changes network: the new path answers, but it only carries 1300 bytes towards the server. The
    // challenge is as large as the session datagrams, so it never arrives and the session stays where it was.
    s.nat.rebind(true, 1300);
    ZCHECK(s.client.send_to(s.to_server, payload(2), SendFlags::Reliable));
    std::this_thread::sleep_for(800ms);
    ZCHECK_EQ(s.server.stats().migrations, 0u);
    ZCHECK(s.server.stats().path_challenges >= 1u);
    ZCHECK(s.server.remote_endpoint(s.server.peers().front()).value() == before);
}

ZTEST(a_session_moves_to_a_path_that_carries_its_datagrams) {
    Session s(local_config(), local_config());
    s.connect();
    ZCHECK(ztest::wait_until([&] { return s.client.peer_stats(s.to_server)->path_mtu == 1472; }));
    ZCHECK(ztest::wait_until([&] { return s.server.peer_stats(s.server.peers().front())->path_mtu == 1472; }));
    const Endpoint after = s.nat.rebind(true, 1472);  // large enough: the challenge arrives
    ZCHECK(s.client.send_to(s.to_server, payload(3), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return s.server.stats().migrations == 1u; }));
    ZCHECK(s.server.remote_endpoint(s.server.peers().front()).value() == after);
}
