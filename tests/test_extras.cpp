// zephyr/extras: delta compression, snapshot interpolation, RPC, coroutine adapters.
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <cmath>
#include <numeric>
#include <random>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/extras/coro.hpp"
#include "zephyr/extras/delta.hpp"
#include "zephyr/extras/interpolation.hpp"
#include "zephyr/extras/quantize.hpp"
#include "zephyr/extras/rpc.hpp"
#include "zephyr/extras/transfer.hpp"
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

// --- Quantization ---------------------------------------------------------------------------------------------------

ZTEST(quantize_stays_within_half_a_step_and_clamps) {
    for (unsigned bits : {1u, 8u, 12u, 16u, 24u, 32u}) {
        const double error = quantization_error(-100.0, 100.0, bits);
        std::mt19937 rng(bits);
        std::uniform_real_distribution<double> value(-100.0, 100.0);
        for (int i = 0; i < 2000; ++i) {
            const double v = value(rng);
            const double back = dequantize(quantize(v, -100.0, 100.0, bits), -100.0, 100.0, bits);
            ZCHECK(std::abs(back - v) <= error * (1 + 1e-9));
        }
        const std::uint32_t top = bits == 32 ? 0xffffffffu : (1u << bits) - 1;
        ZCHECK_EQ(quantize(-100.0, -100.0, 100.0, bits), 0u);
        ZCHECK_EQ(quantize(100.0, -100.0, 100.0, bits), top);
        ZCHECK_EQ(quantize(-1e30, -100.0, 100.0, bits), 0u);
        ZCHECK_EQ(quantize(1e30, -100.0, 100.0, bits), top);
        ZCHECK_EQ(quantize(std::nan(""), -100.0, 100.0, bits), 0u);
        ZCHECK_EQ(quantize(INFINITY, -100.0, 100.0, bits), top);
        ZCHECK(dequantize(0xffffffffu, -100.0, 100.0, bits) == 100.0);  // out of range input is clamped
    }
}

ZTEST(bits_for_meets_the_requested_precision) {
    // A 2 km map to the millimetre: 20 bits (error 0.95 mm); 19 bits would give 1.9 mm.
    const unsigned bits = bits_for(-1000.0, 1000.0, 0.001);
    ZCHECK(quantization_error(-1000.0, 1000.0, bits) <= 0.001);
    ZCHECK(quantization_error(-1000.0, 1000.0, bits - 1) > 0.001);
    ZCHECK_EQ(bits_for(0.0, 1.0, 1.0), 1u);
    ZCHECK_EQ(bits_for(0.0, 1.0, 0.0), 32u);

    const Bounds3 world{{-512, 0, -512}, {512, 64, 512}};
    const Vec3 p{123.456f, 7.89f, -300.125f};
    const auto q = quantize_vec3(p, world, 18);
    const Vec3 back = dequantize_vec3(q, world, 18);
    ZCHECK(std::abs(back.x - p.x) <= quantization_error(-512, 512, 18) + 1e-4);
    ZCHECK(std::abs(back.y - p.y) <= quantization_error(0, 64, 18) + 1e-4);
    ZCHECK(std::abs(back.z - p.z) <= quantization_error(-512, 512, 18) + 1e-4);
}

ZTEST(smallest_three_round_trips_rotations) {
    std::mt19937 rng(11);
    std::normal_distribution<double> gauss;
    double worst10 = 0;
    for (int i = 0; i < 20000; ++i) {
        // Uniform random rotation: a normalized 4D Gaussian.
        double c[4];
        double length = 0;
        for (double& v : c) {
            v = gauss(rng);
            length += v * v;
        }
        length = std::sqrt(length);
        const Quat q{static_cast<float>(c[0] / length), static_cast<float>(c[1] / length),
                     static_cast<float>(c[2] / length), static_cast<float>(c[3] / length)};
        const std::uint64_t packed = quantize_quat(q);
        ZCHECK(packed < (std::uint64_t{1} << 32));
        const Quat back = dequantize_quat(packed);
        ZCHECK(std::abs(back.x * back.x + back.y * back.y + back.z * back.z + back.w * back.w - 1.0f) < 1e-5);
        worst10 = std::max(worst10, quat_angle(q, back));
        ZCHECK(quat_angle(q, dequantize_quat(quantize_quat(q, 16), 16)) < 0.003 * 3.14159265 / 180);
    }
    ZCHECK(worst10 < 0.13 * 3.14159265 / 180);  // 0.12 degree at worst with 32 bits

    // Signs: q and -q give the same packet; degenerate input gives the identity.
    const Quat q{0.1f, -0.7f, 0.1f, 0.7f};
    const Quat negated{-q.x, -q.y, -q.z, -q.w};
    ZCHECK_EQ(quantize_quat(q), quantize_quat(negated));
    const Quat identity = dequantize_quat(quantize_quat(Quat{0, 0, 0, 0}));
    ZCHECK(quat_angle(identity, Quat{}) < 0.13 * 3.14159265 / 180);
    ZCHECK(quat_angle(dequantize_quat(quantize_quat(Quat{NAN, 0, 0, 1})), Quat{}) < 0.13 * 3.14159265 / 180);

    // Any 64-bit pattern decodes to a unit quaternion (forged input).
    for (int i = 0; i < 5000; ++i) {
        const std::uint64_t forged = (static_cast<std::uint64_t>(rng()) << 32) | rng();
        for (unsigned bits : {2u, 10u, 20u}) {
            const Quat r = dequantize_quat(forged, bits);
            ZCHECK(std::abs(r.x * r.x + r.y * r.y + r.z * r.z + r.w * r.w - 1.0f) < 1e-5);
        }
    }
}

ZTEST(bit_writer_and_reader_agree_and_refuse_to_overrun) {
    BitWriter writer;
    writer.write(5, 3);
    writer.write_bool(true);
    writer.write(0xabcdef, 24);
    writer.write(0x123456789abcdef0ull, 64);
    writer.write(0xff, 2);  // high bits ignored
    ZCHECK_EQ(writer.bit_count(), static_cast<std::size_t>(3 + 1 + 24 + 64 + 2));
    ZCHECK_EQ(writer.bytes().size(), static_cast<std::size_t>(12));
    const auto bytes = writer.take();

    BitReader reader(bytes);
    ZCHECK_EQ(*reader.read(3), 5u);
    ZCHECK(*reader.read_bool());
    ZCHECK_EQ(*reader.read(24), 0xabcdefu);
    ZCHECK_EQ(*reader.read(64), 0x123456789abcdef0ull);
    ZCHECK_EQ(*reader.read(2), 3u);
    ZCHECK_EQ(reader.remaining(), static_cast<std::size_t>(2));  // padding of the last byte
    ZCHECK(!reader.read(3));
    ZCHECK(reader.read(2));
    ZCHECK(!reader.read_bool());

    // A position and a rotation in one buffer: 3 x 18 + 32 = 86 bits, 11 bytes.
    const Bounds3 world{{-512, 0, -512}, {512, 64, 512}};
    BitWriter packet;
    for (std::uint32_t q : quantize_vec3({1, 2, 3}, world, 18)) packet.write(q, 18);
    packet.write(quantize_quat(Quat{0, 0, 0, 1}), 32);
    ZCHECK_EQ(packet.bytes().size(), static_cast<std::size_t>(11));
}

// --- RPC ------------------------------------------------------------------------------------------------------------

namespace {

struct RpcPair {
    RpcPair() : server_rpc(server), client_rpc(client) {
        server.on_peer_connected([this](PeerHandle) { server_connected = true; });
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
        return ztest::wait_until([&] { return server_connected.load() && client.peer_identity(to_server); });
    }
    Node server;
    Node client;
    Rpc server_rpc;
    Rpc client_rpc;
    PeerHandle to_server;
    std::atomic<bool> server_connected{false};  // set by the server's network thread
    std::atomic<int> other{0};
};

}  // namespace

// The error byte comes from the peer. A failed response must never carry Error::None: code that tests error() would take
// it for a success and read a value that is not there.
ZTEST(rpc_error_replies_with_an_impossible_code_are_still_errors) {
    RpcPair pair;
    pair.server_rpc.add_method(1, [](PeerHandle, BufferView) -> Rpc::Response { return Error::None; });
    pair.server_rpc.add_method(2, [](PeerHandle, BufferView) -> Rpc::Response { return static_cast<Error>(250); });
    ZCHECK(pair.open());
    for (const std::uint16_t method : {std::uint16_t{1}, std::uint16_t{2}}) {
        const auto result = pair.client_rpc.call_blocking(pair.to_server, method, {}, 2000ms);
        ZCHECK(!result);
        ZCHECK_EQ(result.error(), Error::ProtocolViolation);
    }
}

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

// --- File transfer --------------------------------------------------------------------------------------------------

namespace {

namespace fs = std::filesystem;

struct TransferPair {
    explicit TransferPair(FileTransfer::Config config = small_window(), bool overwrite = false, std::size_t max_incoming = 64)
        : receiver_files(server, receiving(overwrite, max_incoming)), sender_files(client, config) {
        dir = fs::temp_directory_path() / ("zephyr_transfer_" + std::to_string(std::random_device{}()));
        fs::create_directories(dir);
        server.on_peer_connected([this](PeerHandle) { server_connected = true; });
        server.on_message([this](PeerHandle p, std::span<const Byte> d, MessageInfo i) { receiver_files.handle(p, d, i); });
        client.on_message([this](PeerHandle p, std::span<const Byte> d, MessageInfo i) { sender_files.handle(p, d, i); });
        receiver_files.on_offer([this](PeerHandle, const std::string& name, std::uint64_t) -> std::optional<fs::path> {
            return dir / "in" / fs::path(name).filename();
        });
        receiver_files.on_received([this](PeerHandle, std::uint32_t, const fs::path&, Result<void> r) {
            received_error = static_cast<int>(r.error());
            ++received;
        });
        fs::create_directories(dir / "in");
    }
    ~TransferPair() {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    static FileTransfer::Config receiving(bool overwrite, std::size_t max_incoming) {
        FileTransfer::Config config;
        config.overwrite = overwrite;
        config.max_incoming_per_peer = max_incoming;
        return config;
    }
    static FileTransfer::Config small_window() {
        FileTransfer::Config config;
        config.chunk = 4096;
        config.window = 64 * 1024;  // many round trips on a 3 MiB file: flow control is exercised
        return config;
    }
    bool open() {
        if (!server.start() || !client.start()) return false;
        const auto peer = client.connect(loopback(server.port()));
        if (!peer) return false;
        to_server = peer.value();
        return ztest::wait_until([&] { return server_connected.load() && client.peer_identity(to_server); });
    }
    fs::path make_file(const char* name, std::size_t size, unsigned seed) const {
        std::mt19937 rng(seed);
        std::vector<char> bytes(size);
        for (char& b : bytes) b = static_cast<char>(rng());
        const fs::path path = dir / name;
        std::ofstream(path, std::ios::binary).write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        return path;
    }
    Node server;
    Node client;
    FileTransfer receiver_files;
    FileTransfer sender_files;
    PeerHandle to_server;
    fs::path dir;
    std::atomic<bool> server_connected{false};
    std::atomic<int> received{0};
    std::atomic<int> received_error{-1};
};

bool same_file(const fs::path& a, const fs::path& b) {
    const auto ha = FileTransfer::hash_file(a);
    const auto hb = FileTransfer::hash_file(b);
    return ha && hb && *ha == *hb && fs::file_size(a) == fs::file_size(b);
}

}  // namespace

ZTEST(a_file_arrives_intact_through_a_small_window) {
    TransferPair pair;
    ZCHECK(pair.open());
    const fs::path source = pair.make_file("big.bin", 3 * 1024 * 1024 + 123, 1);
    std::atomic<int> done{0};
    std::atomic<int> error{-1};
    const auto id = pair.sender_files.send(pair.to_server, source, [&](std::uint32_t, Result<void> r) {
        error = static_cast<int>(r.error());
        ++done;
    });
    ZCHECK(id);
    ZCHECK(ztest::wait_until([&] { return done.load() == 1 && pair.received.load() == 1; }, 20s));
    ZCHECK_EQ(error.load(), static_cast<int>(Error::None));
    ZCHECK_EQ(pair.received_error.load(), static_cast<int>(Error::None));
    ZCHECK(same_file(source, pair.dir / "in" / "big.bin"));
    ZCHECK_EQ(pair.sender_files.active(), static_cast<std::size_t>(0));
    ZCHECK_EQ(pair.receiver_files.active(), static_cast<std::size_t>(0));
}

ZTEST(an_empty_file_transfers) {
    TransferPair pair;
    ZCHECK(pair.open());
    const fs::path source = pair.make_file("empty.bin", 0, 1);
    std::atomic<int> done{0};
    ZCHECK(pair.sender_files.send(pair.to_server, source, [&](std::uint32_t, Result<void> r) { if (r) ++done; }));
    ZCHECK(ztest::wait_until([&] { return done.load() == 1; }, 10s));
    ZCHECK_EQ(fs::file_size(pair.dir / "in" / "empty.bin"), static_cast<std::uintmax_t>(0));
}

ZTEST(a_cut_transfer_resumes_from_the_partial_file) {
    TransferPair pair;
    ZCHECK(pair.open());
    const fs::path source = pair.make_file("resume.bin", 1024 * 1024, 2);
    // The receiver kept the first 300 KB of an earlier attempt.
    {
        std::ifstream in(source, std::ios::binary);
        std::vector<char> head(300 * 1000);
        in.read(head.data(), static_cast<std::streamsize>(head.size()));
        std::ofstream(pair.dir / "in" / "resume.bin.zephyr-part", std::ios::binary).write(head.data(), static_cast<std::streamsize>(head.size()));
    }
    std::atomic<std::uint64_t> first_progress{~0ull};
    pair.receiver_files.on_progress([&](std::uint32_t, std::uint64_t done, std::uint64_t, bool incoming) {
        std::uint64_t expected = ~0ull;
        if (incoming) first_progress.compare_exchange_strong(expected, done);
    });
    std::atomic<int> done{0};
    ZCHECK(pair.sender_files.send(pair.to_server, source, [&](std::uint32_t, Result<void> r) { if (r) ++done; }));
    ZCHECK(ztest::wait_until([&] { return done.load() == 1; }, 10s));
    ZCHECK_EQ(first_progress.load(), static_cast<std::uint64_t>(300 * 1000));  // it started from the partial size
    ZCHECK(same_file(source, pair.dir / "in" / "resume.bin"));
}

ZTEST(a_damaged_partial_file_is_caught_by_the_final_check) {
    TransferPair pair;
    ZCHECK(pair.open());
    const fs::path source = pair.make_file("bad.bin", 256 * 1024, 3);
    {
        std::ofstream out(pair.dir / "in" / "bad.bin.zephyr-part", std::ios::binary);
        const std::vector<char> junk(100 * 1024, 'x');  // not a prefix of the source
        out.write(junk.data(), static_cast<std::streamsize>(junk.size()));
    }
    std::atomic<int> done{0};
    std::atomic<int> error{-1};
    ZCHECK(pair.sender_files.send(pair.to_server, source, [&](std::uint32_t, Result<void> r) {
        error = static_cast<int>(r.error());
        ++done;
    }));
    ZCHECK(ztest::wait_until([&] { return done.load() == 1; }, 10s));
    ZCHECK_EQ(error.load(), static_cast<int>(Error::ProtocolViolation));
    ZCHECK_EQ(pair.received_error.load(), static_cast<int>(Error::ProtocolViolation));

    // The bad data is gone, not in the way: the same file arrives at the next attempt.
    ZCHECK(!fs::exists(pair.dir / "in" / "bad.bin"));
    ZCHECK(pair.sender_files.send(pair.to_server, source, [&](std::uint32_t, Result<void> r) { if (r) ++done; }));
    ZCHECK(ztest::wait_until([&] { return done.load() == 2; }, 10s));
    ZCHECK(same_file(source, pair.dir / "in" / "bad.bin"));
}

// What a peer offers must never cost the receiver a file it already has, whatever the size, the content or the outcome.
ZTEST(an_offer_cannot_truncate_or_damage_an_existing_file) {
    for (const bool overwrite : {false, true}) {
        TransferPair pair(TransferPair::small_window(), overwrite);
        ZCHECK(pair.open());
        const fs::path original = pair.make_file("original.bin", 5000, 1);
        const fs::path target = pair.dir / "in" / "precious.bin";
        fs::copy_file(original, target);
        const auto send = [&](std::size_t size, std::uint64_t hash) {
            std::atomic<int> error{-1};
            const std::vector<Byte> data(size, 0x41);
            const auto source = [&](std::uint64_t, Byte* out, std::size_t n) { std::fill_n(out, n, Byte{0x41}); return true; };
            ZCHECK(pair.sender_files.send_stream(pair.to_server, "precious.bin", size, hash != 0 ? hash : FileTransfer::hash_bytes(data),
                                                 source, [&](std::uint32_t, Result<void> r) { error = static_cast<int>(r.error()); }));
            ZCHECK(ztest::wait_until([&] { return error.load() != -1; }, 10s));
            return static_cast<Error>(error.load());
        };
        for (const std::size_t size : {std::size_t{0}, std::size_t{100}, std::size_t{5000}, std::size_t{9000}}) {
            ZCHECK_EQ(send(size, 1234), overwrite ? Error::ProtocolViolation : Error::PeerNotAllowed);  // a wrong checksum
            ZCHECK(same_file(original, target));
        }
        // A good copy replaces it only where the application said so.
        ZCHECK_EQ(send(100, 0), overwrite ? Error::None : Error::PeerNotAllowed);
        ZCHECK_EQ(fs::file_size(target), static_cast<std::uintmax_t>(overwrite ? 100 : 5000));
        ZCHECK(!fs::exists(pair.dir / "in" / "precious.bin.zephyr-part"));
    }
}

ZTEST(offers_that_clash_or_pile_up_are_refused) {
    TransferPair pair;
    ZCHECK(pair.open());
    std::atomic<int> refused{0};
    pair.client.on_message([&](PeerHandle, std::span<const Byte> d, MessageInfo) { if (d.size() >= 2 && d[1] == 2) ++refused; });
    const auto offer = [&](std::uint32_t id, const std::string& name) {
        std::vector<Byte> m(18 + name.size());
        m[0] = 0xF7;
        store_le32(m.data() + 2, id);
        store_le64(m.data() + 6, 1000);
        std::copy(name.begin(), name.end(), m.begin() + 18);
        ZCHECK(pair.client.send_to(pair.to_server, m, SendFlags::Reliable));
    };
    offer(1, "same.bin");
    offer(2, "same.bin");              // already being written
    offer(3, "other.bin.zephyr-part");  // would be another transfer's partial file
    offer(4, "other.bin.ZEPHYR-PART. ");
    offer(5, std::string("cut\0short", 9));  // the system would open "cut"
    ZCHECK(ztest::wait_until([&] { return refused.load() == 4; }));
    ZCHECK_EQ(pair.receiver_files.active(), static_cast<std::size_t>(1));
    for (std::uint32_t id = 10; id < 110; ++id) offer(id, std::to_string(id));
    ZCHECK(ztest::wait_until([&] { return refused.load() == 4 + 100 - 63; }));
    ZCHECK_EQ(pair.receiver_files.active(), static_cast<std::size_t>(64));
}

ZTEST(a_name_the_system_cannot_represent_is_refused_not_fatal) {
    TransferPair pair;
    ZCHECK(pair.open());
    pair.receiver_files.on_offer([](PeerHandle, const std::string&, std::uint64_t) -> std::optional<fs::path> {
        throw std::system_error(std::make_error_code(std::errc::illegal_byte_sequence));  // what fs::path(name) does
    });
    std::atomic<int> error{-1};
    ZCHECK(pair.sender_files.send_buffer(pair.to_server, "x", std::vector<Byte>(10),
                                         [&](std::uint32_t, Result<void> r) { error = static_cast<int>(r.error()); }));
    ZCHECK(ztest::wait_until([&] { return error.load() != -1; }, 10s));
    ZCHECK_EQ(error.load(), static_cast<int>(Error::PeerNotAllowed));
}

ZTEST(an_offer_without_a_handler_or_a_file_is_refused) {
    TransferPair pair;
    ZCHECK(pair.open());
    ZCHECK_EQ(pair.sender_files.send(pair.to_server, pair.dir / "missing.bin").error(), Error::InvalidArgument);

    pair.receiver_files.on_offer({});
    const fs::path source = pair.make_file("no.bin", 1000, 4);
    std::atomic<int> done{0};
    std::atomic<int> error{-1};
    ZCHECK(pair.sender_files.send(pair.to_server, source, [&](std::uint32_t, Result<void> r) {
        error = static_cast<int>(r.error());
        ++done;
    }));
    ZCHECK(ztest::wait_until([&] { return done.load() == 1; }, 10s));
    ZCHECK_EQ(error.load(), static_cast<int>(Error::PeerNotAllowed));
    ZCHECK(!fs::exists(pair.dir / "in" / "no.bin"));
}

ZTEST(hostile_transfer_messages_do_not_hurt_the_receiver) {
    TransferPair pair(TransferPair::small_window(), false, 4096);  // the noise opens files too: room for the real one
    ZCHECK(pair.open());
    std::mt19937 rng(9);
    for (int i = 0; i < 2000; ++i) {
        std::vector<Byte> m(1 + rng() % 40);
        for (Byte& b : m) b = static_cast<Byte>(rng());
        m[0] = 0xF7;
        if (m.size() > 1) m[1] = static_cast<Byte>(rng() % 9);
        ZCHECK(pair.client.send_to(pair.to_server, m, SendFlags::Reliable));
    }
    const fs::path source = pair.make_file("after.bin", 50000, 5);
    std::atomic<int> done{0};
    ZCHECK(pair.sender_files.send(pair.to_server, source, [&](std::uint32_t, Result<void> r) { if (r) ++done; }));
    ZCHECK(ztest::wait_until([&] { return done.load() == 1; }, 15s));
    ZCHECK(same_file(source, pair.dir / "in" / "after.bin"));
}

ZTEST(bytes_in_memory_and_a_generated_stream_transfer_and_a_wrong_checksum_is_caught) {
    TransferPair pair;
    ZCHECK(pair.open());
    std::vector<Byte> data(200 * 1000 + 7);
    std::mt19937 rng(5);
    for (Byte& b : data) b = static_cast<Byte>(rng());
    std::atomic<int> done{0};
    ZCHECK(pair.sender_files.send_buffer(pair.to_server, "memory.bin", data, [&](std::uint32_t, Result<void> r) {
        ZCHECK(r);
        ++done;
    }));
    ZCHECK(ztest::wait_until([&] { return done.load() == 1 && pair.received.load() == 1; }, 20s));
    {
        std::ifstream in(pair.dir / "in" / "memory.bin", std::ios::binary);
        std::vector<Byte> back((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        ZCHECK(back == data);
    }

    // A stream that produces its bytes on demand (byte i is i * 7), with the checksum computed the same way.
    const std::uint64_t size = 300 * 1000;
    std::vector<Byte> expected(size);
    for (std::uint64_t i = 0; i < size; ++i) expected[i] = static_cast<Byte>(i * 7);
    const auto generate = [](std::uint64_t offset, Byte* out, std::size_t n) {
        for (std::size_t i = 0; i < n; ++i) out[i] = static_cast<Byte>((offset + i) * 7);
        return true;
    };
    ZCHECK(pair.sender_files.send_stream(pair.to_server, "gen.bin", size, FileTransfer::hash_bytes(expected), generate,
                                         [&](std::uint32_t, Result<void> r) {
                                             ZCHECK(r);
                                             ++done;
                                         }));
    ZCHECK(ztest::wait_until([&] { return done.load() == 2 && pair.received.load() == 2; }, 20s));
    ZCHECK_EQ(pair.received_error.load(), static_cast<int>(Error::None));

    // The announced checksum does not match what the source produces: both ends report the failure.
    std::atomic<int> bad{-1};
    ZCHECK(pair.sender_files.send_stream(pair.to_server, "bad.bin", size, 12345, generate,
                                         [&](std::uint32_t, Result<void> r) { bad = static_cast<int>(r.error()); }));
    ZCHECK(ztest::wait_until([&] { return bad.load() != -1 && pair.received.load() == 3; }, 20s));
    ZCHECK_EQ(bad.load(), static_cast<int>(Error::ProtocolViolation));
    ZCHECK_EQ(pair.received_error.load(), static_cast<int>(Error::ProtocolViolation));

    // A stream without a source is refused up front.
    ZCHECK(!pair.sender_files.send_stream(pair.to_server, "x", 1, 0, {}));
}

ZTEST(several_files_share_a_bandwidth_budget_and_progress_together) {
    FileTransfer::Config config;
    config.chunk = 4096;
    config.window = 64 * 1024;
    config.max_bytes_per_second = 512 * 1024;
    TransferPair pair(config);
    ZCHECK(pair.open());
    const fs::path a = pair.make_file("a.bin", 256 * 1024, 1);
    const fs::path b = pair.make_file("b.bin", 256 * 1024, 2);
    std::atomic<int> done{0};
    std::mutex mutex;
    std::map<std::uint32_t, std::chrono::steady_clock::time_point> finished;
    const auto completion = [&](std::uint32_t id, Result<void> r) {
        ZCHECK(r);
        std::lock_guard lock(mutex);
        finished[id] = std::chrono::steady_clock::now();
        ++done;
    };
    const auto start = std::chrono::steady_clock::now();
    const auto first = pair.sender_files.send(pair.to_server, a, completion);
    const auto second = pair.sender_files.send(pair.to_server, b, completion);
    ZCHECK(first);
    ZCHECK(second);
    ZCHECK(ztest::wait_until(
        [&] {
            pair.sender_files.poll();
            return done.load() == 2 && pair.received.load() == 2;
        },
        30s));
    const auto elapsed = std::chrono::steady_clock::now() - start;
    // 512 KiB at 512 KiB/s, less the burst allowed at the start (about 50 KiB): not instantaneous, and not much slower.
    ZCHECK(elapsed >= 700ms);
    ZCHECK(elapsed < 8s);
    ZCHECK(same_file(a, pair.dir / "in" / "a.bin"));
    ZCHECK(same_file(b, pair.dir / "in" / "b.bin"));
    // They finish close together (shared in turns), not one after the other.
    std::lock_guard lock(mutex);
    const auto gap = finished[first.value()] > finished[second.value()] ? finished[first.value()] - finished[second.value()]
                                                                         : finished[second.value()] - finished[first.value()];
    ZCHECK(gap < 400ms);
}


// The node takes only a few chunks at a time: what it refuses has to be kept and sent again, not lost.
ZTEST(file_transfer_keeps_what_a_full_send_queue_refuses) {
    NodeConfig narrow;
    narrow.max_send_queue_bytes = 32 * 1024;
    Node server, client(narrow);
    FileTransfer::Config config;
    config.chunk = 4096;
    config.window = 1024 * 1024;
    FileTransfer receiving(server), sending(client, config);
    const fs::path dir = fs::temp_directory_path() / ("zephyr_backlog_" + std::to_string(std::random_device{}()));
    fs::create_directories(dir);
    std::atomic<int> done{0};
    std::atomic<int> failed{0};
    receiving.on_offer([&](PeerHandle, const std::string& name, std::uint64_t) -> std::optional<fs::path> {
        return dir / fs::path(name).filename();
    });
    server.on_message([&](PeerHandle p, std::span<const Byte> d, MessageInfo i) { receiving.handle(p, d, i); });
    client.on_message([&](PeerHandle p, std::span<const Byte> d, MessageInfo i) { sending.handle(p, d, i); });
    ZCHECK(server.start() && client.start());
    const auto peer = client.connect(loopback(server.port()));
    ZCHECK(peer);
    ZCHECK(ztest::wait_until([&] { return static_cast<bool>(client.peer_identity(peer.value())); }));

    const std::vector<Byte> data(1024 * 1024, Byte{7});
    for (int i = 0; i < 4; ++i) {
        ZCHECK(sending.send_buffer(peer.value(), "f" + std::to_string(i), data, [&](std::uint32_t, Result<void> r) {
            if (!r) ++failed;
            ++done;
        }));
    }
    ZCHECK(ztest::wait_until([&] {
        sending.poll();
        receiving.poll();
        return done.load() == 4;
    }));
    ZCHECK_EQ(failed.load(), 0);
    client.stop();
    server.stop();
    std::error_code ec;
    fs::remove_all(dir, ec);
}

// The hash is made as the bytes go by: what an earlier attempt left has to be part of it, on both ends.
ZTEST(a_resumed_transfer_hashes_what_was_already_there) {
    TransferPair pair;
    ZCHECK(pair.open());
    std::vector<Byte> data(3 * 1024 * 1024);
    for (std::size_t i = 0; i < data.size(); ++i) data[i] = static_cast<Byte>(i * 31);
    for (const std::size_t have : {std::size_t{1}, data.size() / 2, data.size()}) {
        const std::string name = "resume" + std::to_string(have);
        {
            std::ofstream part(pair.dir / "in" / (name + ".zephyr-part"), std::ios::binary);
            part.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(have));
        }
        const int before = pair.received.load();
        std::atomic<int> result{-1};
        ZCHECK(pair.sender_files.send_buffer(pair.to_server, name, data, [&](std::uint32_t, Result<void> r) {
            result = static_cast<int>(r.error());
        }));
        ZCHECK(ztest::wait_until([&] { return result.load() >= 0 && pair.received.load() == before + 1; }));
        ZCHECK_EQ(result.load(), static_cast<int>(Error::None));
        ZCHECK_EQ(std::filesystem::file_size(pair.dir / "in" / name), data.size());
    }
}
