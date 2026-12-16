// Choosing a route by round-trip times, and the monitor that gathers them.

#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>

#include "test.hpp"
#include "zephyr/extras/routing.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace zephyr::extras;
using namespace std::chrono_literals;

namespace {

PublicKey key(Byte seed) {
    PublicKey k{};
    k.fill(seed);
    return k;
}

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

const PublicKey kA = key(1), kB = key(2), kC = key(3), kD = key(4);

}  // namespace

ZTEST(the_shortest_path_wins_and_a_relay_beats_a_slow_direct_path) {
    RttMatrix m;
    m.set(kA, kC, 200ms);
    m.set(kA, kB, 20ms);
    m.set(kB, kC, 30ms);
    const auto route = choose_route(m, kA, kC);
    ZCHECK(route);
    ZCHECK(route->via == std::optional<PublicKey>(kB));
    ZCHECK(route->cost == 20ms + 30ms + 500us);

    // A fast direct path is taken as is.
    m.set(kA, kC, 40ms);
    const auto direct = choose_route(m, kA, kC);
    ZCHECK(direct && !direct->via);
    ZCHECK(direct->cost == 40ms);

    // Without a direct path (a failed punch) only the relay is left, and nothing at all with no relay known.
    RoutePolicy no_direct;
    no_direct.direct_possible = false;
    ZCHECK(choose_route(m, kA, kC, std::nullopt, no_direct)->via == std::optional<PublicKey>(kB));
    ZCHECK(!choose_route(m, kA, kD));
    ZCHECK(!choose_route(RttMatrix{}, kA, kC));
}

ZTEST(a_route_changes_only_for_a_gain_in_both_share_and_time) {
    RttMatrix m;
    m.set(kA, kB, 10ms);
    const Route current{std::nullopt, 100ms};

    // Direct 100 ms, relay 85 ms: 15 % and 15 ms, not enough (20 % needed).
    m.set(kA, kC, 100ms);
    m.set(kB, kC, 74ms + 500us);
    ZCHECK(!choose_route(m, kA, kC, current)->via);

    // Relay 60 ms: 40 % and 40 ms. It moves.
    m.set(kB, kC, 49ms + 500us);
    ZCHECK(choose_route(m, kA, kC, current)->via == std::optional<PublicKey>(kB));

    // Small paths: 20 ms against 15 ms is 25 % but only 5 ms. It stays.
    RttMatrix s;
    s.set(kA, kC, 20ms);
    s.set(kA, kB, 5ms);
    s.set(kB, kC, 10ms - 500us);
    ZCHECK(!choose_route(s, kA, kC, Route{std::nullopt, 20ms})->via);
}

ZTEST(two_paths_of_about_the_same_length_do_not_make_the_route_flap) {
    RttMatrix m;
    m.set(kA, kB, 10ms);
    std::optional<Route> current;
    int changes = 0;
    // The direct path and the relay take turns at being 1 to 8 % shorter: 1000 evaluations.
    for (int i = 0; i < 1000; ++i) {
        const double wobble = 1.0 + ((i % 2) ? 0.04 : -0.04) * (1 + i % 3);
        m.set(kA, kC, Rtt(static_cast<std::int64_t>(100'000 * wobble)));
        m.set(kB, kC, Rtt(static_cast<std::int64_t>(90'000 * (2.0 - wobble))));
        const auto next = choose_route(m, kA, kC, current);
        ZCHECK(next);
        if (current && !(*next == *current)) ++changes;
        current = next;
    }
    ZCHECK_EQ(changes, 0);
}

ZTEST(a_route_through_a_node_that_vanished_is_left_at_once) {
    RttMatrix m;
    m.set(kA, kC, 80ms);
    m.set(kA, kB, 5ms);
    m.set(kB, kC, 5ms);
    Route current{kB, 10ms};
    ZCHECK(choose_route(m, kA, kC, current)->via == std::optional<PublicKey>(kB));
    m.forget(kB);
    const auto after = choose_route(m, kA, kC, current);
    ZCHECK(after && !after->via);
    ZCHECK(after->cost == 80ms);
}

ZTEST(old_measurements_are_not_used_and_the_matrix_is_bounded) {
    RttMatrix m;
    const auto then = RttMatrix::Clock::now();
    m.set(kA, kC, 10ms, then);
    ZCHECK(m.get(kA, kC, then + 10s));
    ZCHECK(!m.get(kA, kC, then + 31s));
    ZCHECK(!choose_route(m, kA, kC, std::nullopt, {}, then + 31s));
    m.set_max_entries(10);
    for (int i = 0; i < 100; ++i) m.set(key(static_cast<Byte>(i + 10)), kD, 5ms, then + std::chrono::milliseconds(i));
    ZCHECK(m.size() <= 10);
}

namespace {

struct Mesh {
    struct Member {
        Member() : monitor(node, config()) {
            node.on_message([this](PeerHandle p, std::span<const Byte> d, MessageInfo i) { monitor.handle(p, d, i); });
        }
        ~Member() { node.stop(); }  // its callbacks reach the monitor
        static RouteMonitorConfig config() {
            RouteMonitorConfig c;
            c.interval = 50ms;
            return c;
        }
        Node node;
        RouteMonitor monitor;
    };
    Member a, b, c;
    PeerHandle a_to_b, c_to_b;
    bool open() {
        if (!a.node.start() || !b.node.start() || !c.node.start()) return false;
        const auto ab = a.node.connect(loopback(b.node.port()), ConnectOptions{}.udp());
        const auto cb = c.node.connect(loopback(b.node.port()), ConnectOptions{}.udp());
        if (!ab || !cb) return false;
        a_to_b = ab.value();
        c_to_b = cb.value();
        return ztest::wait_until([&] { return a.node.peer_identity(a_to_b) && c.node.peer_identity(c_to_b); });
    }
    void tick_all() {
        a.monitor.tick();
        b.monitor.tick();
        c.monitor.tick();
    }
};

}  // namespace

ZTEST(nodes_learn_the_round_trips_between_their_peers_from_reports) {
    Mesh mesh;
    ZCHECK(mesh.open());
    const PublicKey a = mesh.a.node.public_key(), b = mesh.b.node.public_key(), c = mesh.c.node.public_key();
    // A knows nothing of C directly; B reports its round trip to C, and A's own to B is measured.
    ZCHECK(ztest::wait_until(
        [&] {
            mesh.tick_all();
            const auto m = mesh.a.monitor.matrix();
            return m.get(a, b) && m.get(b, c);
        },
        10s));
    // With a measured path through B and none to C directly, the route is through B.
    const auto route = mesh.a.monitor.choose(c);
    ZCHECK(route);
    ZCHECK(route->via == std::optional<PublicKey>(b));
    // The session with B ends: what was learned through it goes.
    mesh.a.monitor.peer_gone(b);
    ZCHECK(!mesh.a.monitor.choose(c));
}

ZTEST(a_report_cannot_describe_paths_of_other_nodes_and_junk_is_ignored) {
    Mesh mesh;
    ZCHECK(mesh.open());
    const PublicKey a = mesh.a.node.public_key(), b = mesh.b.node.public_key(), c = mesh.c.node.public_key();
    // C claims, to B, a 1 ms path to A. It is a claim about the path (C, A): it is stored as (C, A), and nothing
    // about (B, A) or any other pair changes.
    std::vector<std::uint8_t> report(2 + 36, 0);
    report[0] = 0xE8;
    report[1] = 1;
    std::memcpy(report.data() + 2, a.data(), 32);
    report[2 + 32] = 0xE8;  // 1000 us
    report[2 + 33] = 0x03;
    ZCHECK(mesh.c.node.send_to(mesh.c_to_b, report, SendFlags::Reliable, 249));
    ZCHECK(ztest::wait_until([&] { return mesh.b.monitor.matrix().get(c, a).has_value(); }));
    ZCHECK(!mesh.b.monitor.matrix().get(b, a));
    // A report that names the receiver itself, a wrong length, a count over the limit: nothing is stored.
    std::vector<std::uint8_t> self(2 + 36, 0);
    self[0] = 0xE8;
    self[1] = 1;
    std::memcpy(self.data() + 2, b.data(), 32);
    self[2 + 32] = 1;
    ZCHECK(mesh.c.node.send_to(mesh.c_to_b, self, SendFlags::Reliable, 249));
    ZCHECK(mesh.c.node.send_to(mesh.c_to_b, std::vector<std::uint8_t>{0xE8, 5, 1, 2, 3}, SendFlags::Reliable, 249));
    ZCHECK(mesh.c.node.send_to(mesh.c_to_b, std::vector<std::uint8_t>{0xE8, 200}, SendFlags::Reliable, 249));
    std::this_thread::sleep_for(200ms);
    ZCHECK(!mesh.b.monitor.matrix().get(b, c) || mesh.b.monitor.matrix().get(b, c).value() != 1us);
}
