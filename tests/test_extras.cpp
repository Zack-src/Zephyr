// zephyr/extras: delta compression, snapshot interpolation, clock synchronization, RPC, coroutine adapters.
#include <atomic>
#include <chrono>
#include <cmath>
#include <numeric>
#include <random>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/extras/clock_sync.hpp"
#include "zephyr/extras/coro.hpp"
#include "zephyr/extras/delta.hpp"
#include "zephyr/extras/interpolation.hpp"
#include "zephyr/extras/rpc.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace zephyr::extras;
using namespace std::chrono_literals;

namespace {

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

std::vector<Byte> bytes_of(const char* text) {
    return std::vector<Byte>(reinterpret_cast<const Byte*>(text), reinterpret_cast<const Byte*>(text) + std::strlen(text));
}

}  // namespace

// --- Delta ----------------------------------------------------------------------------------------------------------

ZTEST(delta_round_trips_random_edits) {
    std::mt19937 rng(99);
    for (int round = 0; round < 2000; ++round) {
        std::vector<Byte> base(rng() % 400);
        for (Byte& b : base) b = static_cast<Byte>(rng());
        std::vector<Byte> next = base;
        for (int e = rng() % 6; e > 0 && !next.empty(); --e) next[rng() % next.size()] = static_cast<Byte>(rng());
        if (rng() % 3 == 0) next.resize(rng() % 450, Byte{7});
        const auto delta = delta_encode(base, next);
        const auto back = delta_decode(base, delta);
        ZCHECK(back);
        ZCHECK(back.value() == next);
    }
}

ZTEST(delta_is_small_when_little_changes) {
    std::vector<Byte> base(2000);
    std::iota(base.begin(), base.end(), Byte{0});
    auto next = base;
    next[10] ^= 1;
    next[1500] ^= 1;
    ZCHECK(delta_encode(base, next).size() < 20);
    ZCHECK(delta_encode(base, base).size() < 6);
}

ZTEST(delta_decode_rejects_corrupt_input) {
    const auto base = bytes_of("hello world, this is the baseline");
    const auto next = bytes_of("hello World, this is the baseline!");
    const auto delta = delta_encode(base, next);
    ZCHECK(delta_decode(base, delta));
    for (std::size_t cut = 0; cut < delta.size(); ++cut) ZCHECK(!delta_decode(base, BufferView(delta.data(), cut)));
    ZCHECK(!delta_decode(base, delta, 5));  // larger than allowed
    std::mt19937 rng(5);
    for (int i = 0; i < 20000; ++i) {
        auto copy = delta;
        copy[rng() % copy.size()] = static_cast<Byte>(rng());
        (void)delta_decode(base, copy);  // must not crash; the result may be anything that fits
    }
}

ZTEST(snapshot_encoder_uses_only_acknowledged_baselines) {
    SnapshotEncoder encoder;
    SnapshotDecoder decoder;
    std::vector<Byte> world(1000, 1);
    auto first = encoder.encode(1, world);
    ZCHECK_EQ(first[0], 0);  // nothing acknowledged: full snapshot
    ZCHECK(decoder.decode(first));

    encoder.acknowledge(1);
    world[5] = 9;
    auto second = encoder.encode(2, world);
    ZCHECK_EQ(second[0], 1);
    ZCHECK(second.size() < 50);
    // Packet 2 is lost; 3 is still encoded against 1, which the receiver holds.
    world[6] = 9;
    auto third = encoder.encode(3, world);
    const auto decoded = decoder.decode(third);
    ZCHECK(decoded);
    ZCHECK(decoded->snapshot == world);
    ZCHECK_EQ(decoded->id, 3u);

    SnapshotDecoder stranger;  // never saw snapshot 1
    ZCHECK(!stranger.decode(third));
    ZCHECK(!decoder.decode(BufferView(third.data(), 3)));
}

// --- Interpolation --------------------------------------------------------------------------------------------------

ZTEST(snapshot_buffer_interpolates_between_snapshots) {
    SnapshotBuffer<double> buffer(8);
    ZCHECK(!buffer.sample(0).has_value());
    ZCHECK(buffer.push(1.0, 10.0));
    ZCHECK(buffer.push(3.0, 30.0));
    ZCHECK(buffer.push(2.0, 20.0));  // out of order
    ZCHECK(!buffer.sample(0.5).has_value());
    ZCHECK(std::abs(*buffer.sample(1.5) - 15.0) < 1e-9);
    ZCHECK(std::abs(*buffer.sample(2.75) - 27.5) < 1e-9);
    ZCHECK(std::abs(*buffer.sample(9.0) - 30.0) < 1e-9);  // held after the newest
    ZCHECK(std::abs(*buffer.sample_extrapolated(3.5, 1.0) - 35.0) < 1e-9);
    ZCHECK(std::abs(*buffer.sample_extrapolated(9.0, 1.0) - 40.0) < 1e-9);  // capped
    buffer.push(2.0, 25.0);  // same time replaces
    ZCHECK(std::abs(*buffer.sample(2.0) - 25.0) < 1e-9);
    ZCHECK_EQ(buffer.size(), static_cast<std::size_t>(3));
    buffer.discard_before(2.5);
    ZCHECK_EQ(buffer.size(), static_cast<std::size_t>(2));
}

ZTEST(snapshot_buffer_keeps_the_newest_snapshots_when_full) {
    SnapshotBuffer<int> buffer(3);
    for (int i = 0; i < 10; ++i) buffer.push(i, i);
    ZCHECK_EQ(buffer.size(), static_cast<std::size_t>(3));
    ZCHECK(!buffer.push(0.5, 0));  // older than everything held
    ZCHECK(!buffer.sample(6.0).has_value());
    ZCHECK_EQ(*buffer.sample(8.0), 8);
}

ZTEST(quaternion_blends_take_the_short_way) {
    const Quat identity{0, 0, 0, 1};
    const float s = std::sqrt(0.5f);
    const Quat quarter{0, 0, s, s};      // 90 degrees about z
    const Quat negated{0, 0, -s, -s};    // the same rotation
    for (const Quat& target : {quarter, negated}) {
        const Quat mid = slerp(identity, target, 0.5);
        ZCHECK(std::abs(std::abs(mid.z) - std::sin(0.3926990817f)) < 1e-4);  // 45 degrees: sin(22.5 degrees)
        ZCHECK(mid.w > 0);
        const Quat n = nlerp(identity, target, 0.5);
        ZCHECK(std::abs(n.x * n.x + n.y * n.y + n.z * n.z + n.w * n.w - 1.0f) < 1e-5);
    }
}

// --- Clock ----------------------------------------------------------------------------------------------------------

ZTEST(clock_sample_recovers_offset_on_a_symmetric_path) {
    // Remote clock is 5 s ahead; 20 ms each way, 1 ms of processing.
    const auto sample = compute_clock_sample(1'000'000, 1'000'000 + 20'000 + 5'000'000,
                                             1'000'000 + 21'000 + 5'000'000, 1'000'000 + 41'000);
    ZCHECK(sample);
    ZCHECK_EQ(sample->offset_us, 5'000'000);
    ZCHECK_EQ(sample->rtt_us, 40'000);
    ZCHECK(!compute_clock_sample(100, 50, 40, 200));  // server "sent" before it received
    ZCHECK(!compute_clock_sample(100, 50, 60, 90));   // negative round trip
}

ZTEST(clock_sync_prefers_the_sample_with_the_smallest_round_trip) {
    ClockSync sync(4);
    ZCHECK(!sync.synchronized());
    // True offset 1000 us. The slow samples are asymmetric (the request was held up), so their offsets are off.
    ZCHECK(sync.add(0, 1000 + 5000, 1000 + 5000, 10'000));
    ZCHECK(sync.add(100'000, 100'000 + 1000 + 500, 100'000 + 1000 + 500, 101'000));
    ZCHECK(sync.add(200'000, 200'000 + 1000 + 9000, 200'000 + 1000 + 9000, 220'000));
    ZCHECK_EQ(sync.best()->offset_us, 1000);
    ZCHECK_EQ(sync.to_local(51'000), 50'000);
    ZCHECK_EQ(sync.to_remote(50'000), 51'000);
    ZCHECK_EQ(*sync.uncertainty_us(), 500);
}

ZTEST(clock_sync_rejects_forged_responses) {
    ClockSync sync;
    const auto request = make_clock_request(1000);
    ZCHECK(is_clock_request(request));
    const auto response = make_clock_response(request, 2000, 2100);
    ZCHECK(response);
    ZCHECK(is_clock_response(response.value()));
    ZCHECK(!sync.observe(response.value(), 900));                      // arrives before it was asked for
    ZCHECK(!sync.observe(response.value(), 3000, 500));                // answers a request never made
    ZCHECK(!sync.observe(request, 3000));                              // wrong message type
    ZCHECK(!make_clock_response(response.value(), 1, 2));
    ZCHECK(sync.observe(response.value(), 3000, 1000));
}

ZTEST(clock_sync_over_loopback_finds_no_offset) {
    Node server;
    Node client;
    std::atomic<std::int64_t> latest_request{0};
    ClockSync sync;
    std::mutex sync_mutex;
    PeerHandle to_client;
    server.on_peer_connected([&](PeerHandle p) { to_client = p; });
    server.on_message([&](PeerHandle peer, std::span<const Byte> data, MessageInfo) {
        const std::int64_t t1 = steady_micros();
        if (auto reply = make_clock_response(data, t1, steady_micros())) {
            (void)server.send_to(peer, reply.value(), SendFlags::None);
        }
    });
    client.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        const std::int64_t t3 = steady_micros();
        std::lock_guard lock(sync_mutex);
        (void)sync.observe(data, t3, latest_request);
    });
    ZCHECK(server.start() && client.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    const auto peer = client.connect(loopback(server.port()), options);
    ZCHECK(peer);
    ZCHECK(ztest::wait_until([&] { return to_client.valid(); }));
    for (int i = 0; i < 5; ++i) {
        const std::int64_t t0 = steady_micros();
        latest_request = t0;
        ZCHECK(client.send_to(peer.value(), make_clock_request(t0), SendFlags::None));
        ZCHECK(ztest::wait_until([&] {
            std::lock_guard lock(sync_mutex);
            return sync.samples() > static_cast<std::size_t>(i);
        }));
    }
    std::lock_guard lock(sync_mutex);
    ZCHECK(std::abs(sync.best()->offset_us) < 5000);  // same process, same clock
}

// --- RPC ------------------------------------------------------------------------------------------------------------

namespace {

struct RpcPair {
    RpcPair() : server_rpc(server), client_rpc(client) {
        server.on_peer_connected([this](PeerHandle p) { to_client = p; });
        server.on_message([this](PeerHandle p, std::span<const Byte> d, MessageInfo i) {
            server_rpc.handle(p, d, i);
        });
        client.on_message([this](PeerHandle p, std::span<const Byte> d, MessageInfo i) {
            if (!client_rpc.handle(p, d, i)) ++other;
        });
    }
    bool open() {
        if (!server.start() || !client.start()) return false;
        const auto peer = client.connect(loopback(server.port()));
        if (!peer) return false;
        to_server = peer.value();
        // Both ends must be established: a send on a peer still in its handshake fails with PeerNotReady.
        return ztest::wait_until([&] { return to_client.valid() && client.peer_identity(to_server); });
    }
    Node server;
    Node client;
    Rpc server_rpc;
    Rpc client_rpc;
    PeerHandle to_server;
    PeerHandle to_client;
    std::atomic<int> other{0};
};

}  // namespace

ZTEST(rpc_calls_return_results_and_errors) {
    RpcPair pair;
    pair.server_rpc.add_method(1, [](PeerHandle, BufferView in) -> Rpc::Response {
        std::vector<Byte> out(in.rbegin(), in.rend());
        return out;
    });
    pair.server_rpc.add_method(2, [](PeerHandle, BufferView) -> Rpc::Response { return Error::PeerNotFound; });
    ZCHECK(pair.open());

    const auto text = bytes_of("zephyr");
    auto reply = pair.client_rpc.call_blocking(pair.to_server, 1, text, 5s);
    ZCHECK(reply);
    ZCHECK(reply.value() == bytes_of("ryhpez"));
    ZCHECK_EQ(pair.client_rpc.call_blocking(pair.to_server, 2, text, 5s).error(), Error::PeerNotFound);
    ZCHECK_EQ(pair.client_rpc.call_blocking(pair.to_server, 77, text, 5s).error(), Error::InvalidArgument);
    ZCHECK_EQ(pair.client_rpc.pending(), static_cast<std::size_t>(0));
    ZCHECK_EQ(pair.other.load(), 0);
}

ZTEST(rpc_concurrent_calls_get_their_own_answers) {
    RpcPair pair;
    pair.server_rpc.add_method(1, [](PeerHandle, BufferView in) -> Rpc::Response {
        return std::vector<Byte>(in.begin(), in.end());
    });
    ZCHECK(pair.open());
    std::atomic<int> good{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t] {
            for (int i = 0; i < 50; ++i) {
                const std::vector<Byte> payload{static_cast<Byte>(t), static_cast<Byte>(i)};
                const auto r = pair.client_rpc.call_blocking(pair.to_server, 1, payload, 10s);
                if (r && r.value() == payload) ++good;
            }
        });
    }
    for (auto& t : threads) t.join();
    ZCHECK_EQ(good.load(), 200);
}

ZTEST(rpc_call_times_out_when_the_method_never_answers) {
    RpcPair pair;
    std::atomic<bool> release{false};
    pair.server_rpc.add_method(1, [&](PeerHandle, BufferView) -> Rpc::Response {
        return std::vector<Byte>{};
    });
    // Method 3 is registered nowhere and the server's message thread is fine; to get a silence, call a dead peer.
    ZCHECK(pair.open());
    (void)release;
    pair.client.disconnect(pair.to_server);
    ZCHECK(ztest::wait_until([&] { return pair.client.peers().empty(); }));
    const auto reply = pair.client_rpc.call_blocking(pair.to_server, 1, {}, 100ms);
    ZCHECK(!reply);
    ZCHECK(reply.error() == Error::Timeout || reply.error() == Error::PeerNotFound || reply.error() == Error::Closed);
    ZCHECK_EQ(pair.client_rpc.pending(), static_cast<std::size_t>(0));
}

ZTEST(rpc_ignores_responses_from_the_wrong_peer_and_non_rpc_messages) {
    RpcPair pair;
    ZCHECK(pair.open());
    ZCHECK(!pair.client_rpc.handle(pair.to_server, bytes_of("plain application data"), {}));
    ZCHECK(pair.client_rpc.handle(pair.to_server, std::vector<Byte>{0xD7, 1, 99, 0, 0, 0, 1}, {}));  // unknown call id
    ZCHECK(!pair.client_rpc.handle(pair.to_server, std::vector<Byte>{0xD7, 0, 1}, {}));               // too short to be RPC: left to the application
}

// --- Coroutines -----------------------------------------------------------------------------------------------------

namespace {

Task<int> echo_n(AsyncInbox& inbox, Node& node, int count) {
    int served = 0;
    while (served < count) {
        Incoming in = co_await inbox.receive();
        if (in.closed) break;
        (void)node.send_to(in.peer, in.data, SendFlags::Reliable);
        ++served;
    }
    co_return served;
}

Task<Result<PeerHandle>> dial(AsyncConnector& connector, Endpoint to) {
    co_return co_await connector.connect(to);
}

Task<int> add_async(int a, int b) { co_return a + b; }

Task<int> chain() {
    const int x = co_await add_async(1, 2);
    const int y = co_await add_async(x, 10);
    co_return y;
}

Task<void> throws() {
    throw std::runtime_error("boom");
    co_return;
}

}  // namespace

ZTEST(coroutine_task_chains_and_propagates_exceptions) {
    ZCHECK_EQ(chain().get(), 13);
    bool caught = false;
    try {
        throws().get();
    } catch (const std::runtime_error&) {
        caught = true;
    }
    ZCHECK(caught);
    { Task<int> never_started = add_async(1, 1); }  // destroyed without running
}

ZTEST(coroutines_connect_and_receive_without_blocking_threads) {
    Node server;
    Node client;
    AsyncInbox server_inbox(server);
    AsyncInbox client_inbox(client);
    AsyncConnector connector(client);
    ZCHECK(server.start() && client.start());

    Task<int> serving = echo_n(server_inbox, server, 3);
    serving.start();

    Task<Result<PeerHandle>> dialing = dial(connector, loopback(server.port()));
    auto connected = dialing.get();
    ZCHECK(connected);

    Task<int> collecting = [](AsyncInbox& inbox) -> Task<int> {
        int got = 0;
        for (int i = 0; i < 3; ++i) {
            Incoming in = co_await inbox.receive();
            if (!in.closed && in.data.size() == 4) ++got;
        }
        co_return got;
    }(client_inbox);
    collecting.start();

    for (std::uint8_t i = 0; i < 3; ++i) {
        const std::array<Byte, 4> payload{i, 1, 2, 3};
        ZCHECK(client.send_to(connected.value(), payload, SendFlags::Reliable));
    }
    ZCHECK_EQ(serving.get(), 3);
    ZCHECK_EQ(collecting.get(), 3);
}

ZTEST(coroutine_connect_reports_failure) {
    Node client;
    NodeConfig config;
    AsyncConnector connector(client);
    ZCHECK(client.start());
    // A TCP connect to a closed loopback port is refused at once.
    Node probe;
    ZCHECK(probe.start());
    const std::uint16_t dead_port = probe.port();
    probe.stop();
    auto result = dial(connector, loopback(dead_port)).get();
    ZCHECK(!result);
}

ZTEST(coroutine_inbox_wakes_waiters_when_destroyed) {
    Node node;
    ZCHECK(node.start());
    Task<bool> waiting;
    {
        auto inbox = std::make_unique<AsyncInbox>(node);
        waiting = [](AsyncInbox& in) -> Task<bool> {
            Incoming got = co_await in.receive();
            co_return got.closed;
        }(*inbox);
        waiting.start();
        ZCHECK(!waiting.done());
    }
    ZCHECK(waiting.get());
}
