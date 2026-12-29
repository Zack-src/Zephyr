// Node::probe_path: a session whose two peers both changed address at the same moment (roadmap F10).

#include <atomic>
#include <chrono>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "platform/net.hpp"
#include "test.hpp"
#include "zephyr/core/endian.hpp"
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

// Two NATs between two nodes. Each side has a list of public sockets (its public addresses over time); only the
// newest one of a side works, the older ones are dead, as after a move from Wi-Fi to 4G: a node that talks to the
// old public address of its peer talks to nobody.
class TwoNats {
public:
    TwoNats(std::uint16_t a_port, std::uint16_t b_port) : a_node_(loopback(a_port)), b_node_(loopback(b_port)) {
        public_a_.push_back(std::make_unique<net::Socket>(bound_socket()));
        public_b_.push_back(std::make_unique<net::Socket>(bound_socket()));
        thread_ = std::thread([this] { run(); });
    }
    ~TwoNats() {
        running_ = false;
        thread_.join();
    }
    Endpoint a_public() { return newest(public_a_); }
    Endpoint b_public() { return newest(public_b_); }
    // Both under one lock: a datagram forwarded between two moves would come from a new address and be followed.
    void move_both() {
        std::lock_guard lock(mutex_);
        public_a_.push_back(std::make_unique<net::Socket>(bound_socket()));
        public_b_.push_back(std::make_unique<net::Socket>(bound_socket()));
    }
    std::uint64_t dropped_to_dead() const { return dropped_.load(); }

private:
    using Sockets = std::vector<std::unique_ptr<net::Socket>>;
    Endpoint newest(Sockets& sockets) {
        std::lock_guard lock(mutex_);
        return loopback(net::local_port(*sockets.back()).value());
    }

    // Datagrams that arrive on one side's public sockets are forwarded to the other node, from the other side's
    // newest public socket (that is the address the node sees). Arriving on a dead socket: nobody there, dropped.
    void forward(Sockets& arrive, Sockets& leave_from, const Endpoint& to, std::vector<Byte>& buffer, bool& idle) {
        for (std::size_t i = 0; i < arrive.size(); ++i) {
            Endpoint from;
            const auto got = net::recv_from(*arrive[i], buffer.data(), buffer.size(), from);
            if (got.status != net::IoStatus::Ok || got.bytes == 0) continue;
            idle = false;
            if (i + 1 != arrive.size()) {
                ++dropped_;
                continue;
            }
            (void)net::send_to(*leave_from.back(), buffer.data(), got.bytes, to);
        }
    }

    void run() {
        std::vector<Byte> buffer(4096);
        while (running_) {
            bool idle = true;
            {
                std::lock_guard lock(mutex_);
                forward(public_b_, public_a_, b_node_, buffer, idle);  // traffic of A towards the public address of B
                forward(public_a_, public_b_, a_node_, buffer, idle);  // traffic of B towards the public address of A
            }
            if (idle) std::this_thread::sleep_for(200us);
        }
    }

    Endpoint a_node_;
    Endpoint b_node_;
    Sockets public_a_;
    Sockets public_b_;
    std::mutex mutex_;
    std::atomic<std::uint64_t> dropped_{0};
    std::atomic<bool> running_{true};
    std::thread thread_;
};

bool send_number(Node& from, PeerHandle peer, std::uint32_t n) {
    std::vector<Byte> data(8);
    store_le32(data.data(), n);
    return from.send_to(peer, data, SendFlags::Reliable).has_value();
}

}  // namespace

ZTEST(probe_path_recovers_a_session_when_both_peers_moved_at_once) {
    Node a(local_config());
    Node b(local_config());
    ZCHECK(a.start());
    ZCHECK(b.start());
    std::mutex mutex;
    std::vector<std::uint32_t> at_a;
    std::vector<std::uint32_t> at_b;
    std::vector<Endpoint> moved_a;
    std::vector<Endpoint> moved_b;
    a.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        std::lock_guard lock(mutex);
        at_a.push_back(load_le32(data.data()));
    });
    b.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        std::lock_guard lock(mutex);
        at_b.push_back(load_le32(data.data()));
    });
    a.on_peer_migrated([&](PeerHandle, const Endpoint&, const Endpoint& now) {
        std::lock_guard lock(mutex);
        moved_a.push_back(now);
    });
    b.on_peer_migrated([&](PeerHandle, const Endpoint&, const Endpoint& now) {
        std::lock_guard lock(mutex);
        moved_b.push_back(now);
    });

    TwoNats world(a.port(), b.port());
    ConnectOptions options;
    options.transport = Transport::Udp;
    options.expected_key = b.public_key();
    ZCHECK(a.connect(world.b_public(), options));
    ZCHECK(ztest::wait_until([&] { return a.peers().size() == 1 && b.peers().size() == 1; }));
    const PeerHandle to_b = a.peers().front();
    const PeerHandle to_a = b.peers().front();
    ZCHECK(send_number(a, to_b, 1));
    ZCHECK(send_number(b, to_a, 2));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return at_a.size() == 1 && at_b.size() == 1;
    }));

    // Both move at once: every address the peers know is dead.
    const Endpoint old_a = world.a_public();
    const Endpoint old_b = world.b_public();
    world.move_both();
    const Endpoint new_a = world.a_public();
    const Endpoint new_b = world.b_public();
    ZCHECK(!(old_a == new_a) && !(old_b == new_b));
    ZCHECK(send_number(a, to_b, 3));  // goes to the dead address: reliable, it waits for a path
    ZCHECK(send_number(b, to_a, 4));
    std::this_thread::sleep_for(500ms);
    ZCHECK_EQ(a.stats().migrations, 0u);
    ZCHECK_EQ(b.stats().migrations, 0u);  // each side hears nothing from a new address: nothing to follow by itself
    ZCHECK(world.dropped_to_dead() > 0);

    // The application learned the new address (a rendezvous server would give it) and tells the node.
    ZCHECK(a.probe_path(to_b, old_b).error() == Error::InvalidArgument);  // that is where it already is
    ZCHECK(a.probe_path(to_b, new_b));
    ZCHECK(ztest::wait_until([&] { return a.stats().migrations == 1u && b.stats().migrations == 1u; }));
    ZCHECK(a.remote_endpoint(to_b).value() == new_b);
    ZCHECK(b.remote_endpoint(to_a).value() == new_a);
    {
        std::lock_guard lock(mutex);
        ZCHECK(moved_a.size() == 1 && moved_a.front() == new_b);
        ZCHECK(moved_b.size() == 1 && moved_b.front() == new_a);
    }
    // The reliable messages sent into the void arrive, and the session works both ways again.
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return at_a.size() == 2 && at_b.size() == 2;
    }, std::chrono::seconds(10)));
    ZCHECK(send_number(a, to_b, 5));
    ZCHECK(send_number(b, to_a, 6));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return at_a.size() == 3 && at_b.size() == 3;
    }));
}

ZTEST(probe_path_refuses_what_it_cannot_do) {
    Node a(local_config());
    Node b(local_config());
    ZCHECK(a.start());
    ZCHECK(b.start());
    ZCHECK(a.probe_path(PeerHandle{}, loopback(1)).error() == Error::PeerNotFound);
    ConnectOptions options;
    options.transport = Transport::Udp;
    ZCHECK(a.connect(loopback(b.port()), options));
    ZCHECK(ztest::wait_until([&] { return a.peers().size() == 1; }));
    ZCHECK(a.probe_path(a.peers().front(), loopback(b.port())).error() == Error::InvalidArgument);  // where it is

    NodeConfig fixed = local_config();
    fixed.allow_migration = false;
    Node c(fixed);
    ZCHECK(c.start());
    ZCHECK(c.connect(loopback(b.port()), options));
    ZCHECK(ztest::wait_until([&] { return c.peers().size() == 1; }));
    ZCHECK(c.probe_path(c.peers().front(), loopback(9)).error() == Error::InvalidArgument);  // migration is off
}
