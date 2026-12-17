#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "affinity.hpp"
#include "platform/net.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/extras/rpc.hpp"
#include "zephyr/extras/transfer.hpp"
#include "zephyr/pipeline/header.hpp"
#include "zephyr/relay.hpp"
#include "zephyr/zephyr.hpp"

#ifdef _WIN32
#include <timeapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "winmm.lib")
#endif
#endif

using namespace zephyr;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

namespace {

struct Options {
    bool quick = false;
    int repeat = 1;
    int ccd = 0;
    std::string csv;
    std::string filter;
};

Options g_options;

struct Row {
    std::string section;
    std::string name;
    std::string metric;
    double value = 0.0;
    std::string unit;
};

std::vector<Row> g_rows;

void record(const std::string& section, const std::string& name, const std::string& metric, double value,
            const std::string& unit) {
    g_rows.push_back({section, name, metric, value, unit});
}

bool selected(const std::string& section) {
    return g_options.filter.empty() || section.find(g_options.filter) != std::string::npos;
}

int g_failures = 0;
void fail_check(const std::string& section, const std::string& name, const std::string& what, double count);

struct Stats {
    double p50 = 0, p90 = 0, p99 = 0, max = 0, mean = 0;
    std::size_t count = 0;
};

Stats summarize(std::vector<double> values) {
    Stats stats;
    stats.count = values.size();
    if (values.empty()) return stats;
    std::sort(values.begin(), values.end());
    const auto at = [&](double fraction) {
        return values[static_cast<std::size_t>(fraction * static_cast<double>(values.size() - 1))];
    };
    stats.p50 = at(0.50);
    stats.p90 = at(0.90);
    stats.p99 = at(0.99);
    stats.max = values.back();
    double sum = 0;
    for (const double v : values) sum += v;
    stats.mean = sum / static_cast<double>(values.size());
    return stats;
}

void record_stats(const std::string& section, const std::string& name, const Stats& stats, const std::string& unit) {
    record(section, name, "p50", stats.p50, unit);
    record(section, name, "p90", stats.p90, unit);
    record(section, name, "p99", stats.p99, unit);
    record(section, name, "max", stats.max, unit);
}

double micros(Clock::duration d) { return std::chrono::duration<double, std::micro>(d).count(); }

std::uint64_t now_ns() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

void pace_until(Clock::time_point deadline) {
    for (;;) {
        const auto remaining = deadline - Clock::now();
        if (remaining <= 0ns) return;
        if (remaining > 2ms) {
            std::this_thread::sleep_for(remaining - 1500us);
        } else {
            std::this_thread::yield();
        }
    }
}

std::string pad(const std::string& text, std::size_t width) {
    return text.size() >= width ? text : text + std::string(width - text.size(), ' ');
}

std::string fixed(double value, int precision = 1) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(precision) << value;
    return out.str();
}

enum class PayloadKind { Transforms, Compressible, Random };

std::vector<Byte> make_payload(std::size_t size, PayloadKind kind) {
    std::vector<Byte> out(size);
    switch (kind) {
        case PayloadKind::Random:
            random_bytes(out);
            break;
        case PayloadKind::Compressible:
            for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<Byte>("zephyr-scene-state "[i % 19]);
            break;
        case PayloadKind::Transforms:
            for (std::size_t i = 0; i + 4 <= size; i += 4) {
                const float v = std::sin(static_cast<float>(i) * 0.37f) * 100.0f;
                std::memcpy(out.data() + i, &v, 4);
            }
            break;
    }
    return out;
}

struct Config {
    std::string name;
    Transport transport;
    SendFlags flags;
    bool whole_frame = false;
    bool flush_frame = false;
};

const std::vector<Config>& all_configs() {
    static const std::vector<Config> configs = {
        {"tcp", Transport::Tcp, SendFlags::None},
        {"tcp+lowlat", Transport::Tcp, SendFlags::LowLatency},
        {"tcp+lz4", Transport::Tcp, SendFlags::Compress},
        {"tcp+lowlat+lz4", Transport::Tcp, SendFlags::LowLatency | SendFlags::Compress},
        {"udp", Transport::Udp, SendFlags::None},
        {"udp+lz4", Transport::Udp, SendFlags::Compress},
        {"udp-rel", Transport::Udp, SendFlags::Reliable},
        {"udp-rel+lz4", Transport::Udp, SendFlags::Reliable | SendFlags::Compress},
    };
    return configs;
}

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

struct Link {
    explicit Link(const NodeConfig& config) : client(config), server(config) {}

    Node client;
    Node server;
    PeerHandle to_server;
    std::atomic<std::uint64_t> to_client_id{0};

    PeerHandle to_client() const { return PeerHandle{PeerId{to_client_id.load()}}; }
};

std::unique_ptr<Link> open_link(Transport transport, NodeConfig config = {}, ConnectOptions options = {}) {
    auto link = std::make_unique<Link>(config);

    std::atomic<bool> client_ready{false};
    link->client.on_peer_connected([&](PeerHandle) { client_ready = true; });
    link->server.on_peer_connected([&](PeerHandle peer) { link->to_client_id = peer.id.value; });
    std::atomic<Error> failure{Error::None};
    link->client.on_error([&](const Endpoint&, Error error) { failure = error; });
    const auto fail = [](const char* step, Error error) -> std::unique_ptr<Link> {
        std::cout << "  link setup failed at " << step << ": " << to_string(error) << "\n";
        return nullptr;
    };
    if (const auto r = link->server.start(); !r) return fail("server start", r.error());
    if (const auto r = link->client.start(); !r) return fail("client start", r.error());

    options.transport = transport;
    const auto handle = link->client.connect(loopback(link->server.port()), options);
    if (!handle) return fail("connect", handle.error());
    link->to_server = handle.value();

    const auto deadline = Clock::now() + 10s;
    while ((!client_ready || link->to_client_id == 0) && failure == Error::None && Clock::now() < deadline) {
        std::this_thread::sleep_for(1ms);
    }
    link->client.on_peer_connected(nullptr);
    link->server.on_peer_connected(nullptr);
    link->client.on_error(nullptr);
    if (failure != Error::None) return fail("handshake", failure);
    if (!client_ready || link->to_client_id == 0) return fail("handshake", Error::Timeout);
    return link;
}

void bench_micro() {
    if (!selected("micro")) return;
    std::cout << "\n== micro: primitives (single thread) ==\n";
    const auto budget = g_options.quick ? 100ms : 400ms;

    const auto measure = [&](const std::function<void()>& operation) {
        std::size_t iterations = 0;
        const auto started = Clock::now();
        while (Clock::now() - started < budget) {
            for (int i = 0; i < 16; ++i) operation();
            iterations += 16;
        }
        return std::chrono::duration<double, std::nano>(Clock::now() - started).count() /
               static_cast<double>(iterations);
    };

    std::array<Byte, 32> key{};
    random_bytes(key);
    std::array<Byte, kHeaderSize> header{};
    std::array<Byte, kTagSize> tag{};

    for (const CipherSuite suite : {CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm, CipherSuite::Aegis128L, CipherSuite::AuthOnly, CipherSuite::None}) {
    if (!suite_available(suite)) continue;
    CipherState cipher;
    cipher.init(key, suite);
    for (const std::size_t size : {32, 256, 1400, 16384, 262144}) {
        std::vector<Byte> buffer = make_payload(size, PayloadKind::Transforms);
        std::uint64_t sequence = 0;
        const double seal_ns = measure([&] {
            cipher.seal(sequence++, header, buffer.data(), buffer.size(), buffer.data(), tag.data());
        });
        std::vector<Byte> sealed(size);
        std::vector<Byte> opened(size);
        cipher.seal(7, header, buffer.data(), buffer.size(), sealed.data(), tag.data());
        bool authentic = true;
        const double open_ns = measure([&] {
            authentic &= cipher.open(7, header, sealed.data(), sealed.size(), tag.data(), opened.data());
        });
        if (!authentic) std::cout << "  aead open failed, measurement invalid\n";
        const double mib = static_cast<double>(size) / (1024.0 * 1024.0) / (seal_ns / 1e9);
        const std::string name =
            std::string(suite == CipherSuite::Aes256Gcm ? "aead-aes/" : suite == CipherSuite::Aegis128L ? "aead-aegis/" : suite == CipherSuite::AuthOnly ? "mac-only/"
                        : suite == CipherSuite::None ? "plain/" : "aead/") + std::to_string(size);
        record("micro", name, "seal", seal_ns, "ns");
        record("micro", name, "open", open_ns, "ns");
        record("micro", name, "seal_throughput", mib, "MiB/s");
        std::cout << "  " << pad(name, 18) << "seal " << pad(fixed(seal_ns, 0) + " ns", 12) << "open "
                  << pad(fixed(open_ns, 0) + " ns", 12) << fixed(mib, 0) << " MiB/s\n";
    }
    }

    for (const auto& [label, kind] : std::vector<std::pair<std::string, PayloadKind>>{
             {"transforms", PayloadKind::Transforms},
             {"compressible", PayloadKind::Compressible},
             {"random", PayloadKind::Random}}) {
        for (const std::size_t size : {40, 1024, 32768}) {
            const auto input = make_payload(size, kind);
            std::vector<Byte> packed(size + size / 255 + 64);
            std::vector<Byte> restored(size);
            std::size_t packed_size = 0;
            const double pack_ns = measure([&] {
                const auto r = compression::compress(input, packed);
                packed_size = r ? r.value() : size;
            });
            double unpack_ns = 0;
            if (packed_size < size) {
                unpack_ns = measure([&] {
                    (void)compression::decompress(BufferView(packed.data(), packed_size), restored);
                });
            }
            const std::string name = "lz4/" + label + "/" + std::to_string(size);
            const double ratio = static_cast<double>(packed_size) / static_cast<double>(size);
            record("micro", name, "compress", pack_ns, "ns");
            record("micro", name, "decompress", unpack_ns, "ns");
            record("micro", name, "ratio", ratio, "x");
            std::cout << "  " << pad(name, 26) << "pack " << pad(fixed(pack_ns, 0) + " ns", 12) << "unpack "
                      << pad(fixed(unpack_ns, 0) + " ns", 12) << "ratio " << fixed(ratio, 2) << "\n";
        }
    }

    const Identity alice;
    const Identity bob;
    const double handshake_ns = measure([&] {
        Handshake initiator(Handshake::Role::Initiator, alice);
        Handshake responder(Handshake::Role::Responder, bob);
        const auto response = responder.respond(initiator.init());
        const auto finish = initiator.finish_initiator(response.value());
        (void)responder.finish_responder(finish.value());
    });
    record("micro", "handshake/cpu", "both_sides", handshake_ns / 1000.0, "us");
    std::cout << "  handshake (both sides, CPU only)  " << fixed(handshake_ns / 1000.0, 0) << " us\n";

    // I1: the same handshake step by step. Costs per step on the side that runs it; each step is timed alone, with
    // its inputs prepared outside the timed part.
    //   new Handshake   : ephemeral key pair (1 X25519 base-point multiplication)
    //   respond         : 1 X25519, 1 BLAKE2b, 1 Ed25519 signature
    //   finish_initiator: 1 Ed25519 verification, 1 X25519, 1 BLAKE2b, 1 Ed25519 signature
    //   finish_responder: 1 Ed25519 verification
    // On the wire: init (initiator to responder), response, finish, done: 1.5 round trips before the initiator can send
    // data (it sends after the response) and 2 before the responder is sure the initiator holds the keys.
    {
        constexpr int rounds = 400;
        std::array<double, 5> total{};
        for (int i = 0; i < rounds; ++i) {
            const auto t0 = Clock::now();
            Handshake initiator(Handshake::Role::Initiator, alice);
            const auto t1 = Clock::now();
            Handshake responder(Handshake::Role::Responder, bob);
            const auto init = initiator.init();
            const auto t2 = Clock::now();
            const auto response = responder.respond(init);
            const auto t3 = Clock::now();
            const auto finish = initiator.finish_initiator(response.value());
            const auto t4 = Clock::now();
            (void)responder.finish_responder(finish.value());
            const auto t5 = Clock::now();
            total[0] += micros(t1 - t0);
            total[1] += micros(t3 - t2);
            total[2] += micros(t4 - t3);
            total[3] += micros(t5 - t4);
        }
        const char* const names[4] = {"new Handshake", "respond", "finish_initiator", "finish_responder"};
        for (int i = 0; i < 4; ++i) {
            const double step = total[static_cast<std::size_t>(i)] / rounds;
            record("micro", std::string("handshake/step/") + names[i], "cpu", step, "us");
            std::cout << "    " << pad(names[i], 18) << fixed(step, 1) << " us\n";
        }
    }
}

void bench_connect() {
    if (!selected("connect")) return;
    std::cout << "\n== connect: connect() -> on_peer_connected ==\n";
    const int attempts = g_options.quick ? 5 : 20;
    Node server;
    if (!server.start()) return;

    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        std::vector<double> samples;
        for (int i = 0; i < attempts; ++i) {
            Node client;
            std::atomic<bool> ready{false};
            client.on_peer_connected([&](PeerHandle) { ready = true; });
            if (!client.start()) continue;
            ConnectOptions options;
            options.transport = transport;
            const auto started = Clock::now();
            if (!client.connect(loopback(server.port()), options)) continue;
            while (!ready && Clock::now() - started < 5s) std::this_thread::yield();
            if (ready) samples.push_back(micros(Clock::now() - started));
        }
        const std::string name = transport == Transport::Tcp ? "tcp" : "udp";
        const Stats stats = summarize(samples);
        record_stats("connect", name, stats, "us");
        std::cout << "  " << pad(name, 6) << "p50 " << pad(fixed(stats.p50) + " us", 12) << "p99 "
                  << fixed(stats.p99) << " us\n";
    }
}

Stats raw_udp_rtt(std::size_t size, std::size_t iterations) {
    auto a = net::open_udp();
    auto b = net::open_udp();
    if (!a || !b || !net::bind(a.value(), loopback(0)) || !net::bind(b.value(), loopback(0))) return {};
    const Endpoint to_b = loopback(net::local_port(b.value()).value());
    const Endpoint to_a = loopback(net::local_port(a.value()).value());

    std::thread echo([&] {
        std::vector<Byte> buffer(2048);
        for (;;) {
            Endpoint from;
            const auto r = net::recv_from(b.value(), buffer.data(), buffer.size(), from);
            if (r.status != net::IoStatus::Ok || r.bytes == 1) return;
            net::send_to(b.value(), buffer.data(), r.bytes, to_a);
        }
    });

    std::vector<Byte> payload(size, 7);
    std::vector<Byte> buffer(2048);
    std::vector<double> samples;
    for (std::size_t i = 0; i < iterations; ++i) {
        const auto started = Clock::now();
        net::send_to(a.value(), payload.data(), payload.size(), to_b);
        Endpoint from;
        net::recv_from(a.value(), buffer.data(), buffer.size(), from);
        samples.push_back(micros(Clock::now() - started));
    }
    const Byte quit = 0;
    net::send_to(a.value(), &quit, 1, to_b);
    echo.join();
    return summarize(samples);
}

Stats raw_tcp_rtt(std::size_t size, std::size_t iterations) {
    auto listener = net::open_tcp();
    if (!listener) return {};
    (void)net::set_reuse_address(listener.value());
    if (!net::bind(listener.value(), loopback(0)) || !net::listen(listener.value(), 4)) return {};
    const Endpoint target = loopback(net::local_port(listener.value()).value());

    const auto read_exact = [](net::Socket& socket, Byte* data, std::size_t length) {
        std::size_t done = 0;
        while (done < length) {
            const auto r = net::recv(socket, data + done, length - done);
            if (r.status != net::IoStatus::Ok) return false;
            done += r.bytes;
        }
        return true;
    };
    const auto write_all = [](net::Socket& socket, const Byte* data, std::size_t length) {
        const BufferView parts[1] = {BufferView(data, length)};
        net::sendv(socket, parts);
    };

    std::thread echo([&] {
        auto accepted = net::accept(listener.value());
        if (!accepted) return;
        (void)net::set_nodelay(accepted.value().socket);
        std::vector<Byte> buffer(size);
        while (read_exact(accepted.value().socket, buffer.data(), size)) {
            write_all(accepted.value().socket, buffer.data(), size);
        }
    });

    auto client = net::open_tcp();
    std::vector<double> samples;
    if (client && net::connect(client.value(), target)) {
        (void)net::set_nodelay(client.value());
        std::vector<Byte> payload(size, 7);
        for (std::size_t i = 0; i < iterations; ++i) {
            const auto started = Clock::now();
            write_all(client.value(), payload.data(), size);
            if (!read_exact(client.value(), payload.data(), size)) break;
            samples.push_back(micros(Clock::now() - started));
        }
        client.value().reset();
    }
    echo.join();
    return summarize(samples);
}

struct RttResult {
    Stats stats;
    std::size_t lost = 0;
};

RttResult zephyr_rtt(Link& link, const Config& config, std::size_t size, std::size_t iterations, bool from_app) {
    const auto payload = make_payload(size, PayloadKind::Transforms);
    std::mutex mutex;
    std::condition_variable signal;
    std::vector<double> samples;
    samples.reserve(iterations);
    Clock::time_point sent_at;
    std::size_t received = 0;
    bool arrived = false;
    const std::size_t warmup = iterations / 10;
    const std::size_t total = iterations + warmup;

    link.server.on_message([&](PeerHandle peer, std::span<const Byte> data, MessageInfo) {
        (void)link.server.send_to(peer, data, config.flags);
    });

    link.client.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) {
        const auto now = Clock::now();
        std::lock_guard lock(mutex);
        ++received;
        if (received > warmup) samples.push_back(micros(now - sent_at));
        if (from_app) {
            arrived = true;
            signal.notify_one();
            return;
        }
        if (received >= total) {
            signal.notify_one();
            return;
        }
        sent_at = Clock::now();
        (void)link.client.send_to(link.to_server, payload, config.flags);
    });

    std::size_t lost = 0;
    if (from_app) {
        for (std::size_t i = 0; i < total; ++i) {
            {
                std::lock_guard lock(mutex);
                arrived = false;
                sent_at = Clock::now();
            }
            (void)link.client.send_to(link.to_server, payload, config.flags);
            std::unique_lock lock(mutex);
            if (!signal.wait_for(lock, 200ms, [&] { return arrived; })) ++lost;
        }
    } else {
        std::unique_lock lock(mutex);
        sent_at = Clock::now();
        std::size_t progress = received;
        lock.unlock();
        (void)link.client.send_to(link.to_server, payload, config.flags);
        lock.lock();
        while (received < total) {
            if (!signal.wait_for(lock, 200ms, [&] { return received >= total; }) && received == progress) {
                ++lost;
                sent_at = Clock::now();
                lock.unlock();
                (void)link.client.send_to(link.to_server, payload, config.flags);
                lock.lock();
            }
            progress = received;
        }
    }

    link.client.on_message(nullptr);
    link.server.on_message(nullptr);
    std::lock_guard lock(mutex);
    return {summarize(samples), lost};
}

void bench_rtt() {
    if (!selected("rtt")) return;
    const std::size_t iterations = g_options.quick ? 300 : 2000;
    std::cout << "\n== rtt: round trip, echo by the remote callback (" << iterations << " samples) ==\n";
    std::cout << "  app  = send_to() called from an application thread, like a render loop\n";
    std::cout << "  loop = next send issued from inside on_message (network thread only)\n";

    for (const std::size_t size : {40, 512, 1200}) {
        const auto print = [&](const std::string& name, const Stats& stats, std::size_t lost) {
            std::cout << "  " << pad(name, 30) << "p50 " << pad(fixed(stats.p50) + " us", 12) << "p90 "
                      << pad(fixed(stats.p90) + " us", 12) << "p99 " << pad(fixed(stats.p99) + " us", 12) << "max "
                      << pad(fixed(stats.max) + " us", 12) << (lost ? "lost " + std::to_string(lost) : "") << "\n";
        };

        const std::string suffix = "/" + std::to_string(size);
        const Stats udp_raw = raw_udp_rtt(size, iterations);
        record_stats("rtt", "raw-udp" + suffix, udp_raw, "us");
        print("raw-udp" + suffix, udp_raw, 0);
        const Stats tcp_raw = raw_tcp_rtt(size, iterations);
        record_stats("rtt", "raw-tcp" + suffix, tcp_raw, "us");
        print("raw-tcp" + suffix, tcp_raw, 0);

        for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
            auto link = open_link(transport);
            if (!link) {
                std::cout << "  link setup failed\n";
                continue;
            }
            for (const Config& config : all_configs()) {
                if (config.transport != transport) continue;
                for (const bool from_app : {true, false}) {
                    const std::string name = config.name + (from_app ? "/app" : "/loop") + suffix;
                    const RttResult result = zephyr_rtt(*link, config, size, iterations, from_app);
                    record_stats("rtt", name, result.stats, "us");
                    record("rtt", name, "lost", static_cast<double>(result.lost), "count");
                    print(name, result.stats, result.lost);
                }
            }
        }
    }
}

void bench_throughput() {
    if (!selected("throughput")) return;
    const auto duration = g_options.quick ? 300ms : 1000ms;
    std::cout << "\n== throughput: one-way flood from an application thread ==\n";

    struct Case {
        std::size_t size;
        PayloadKind kind;
        std::string label;
    };
    const std::vector<Case> cases = {
        {40, PayloadKind::Transforms, "40"},
        {1200, PayloadKind::Transforms, "1200"},
        {1200, PayloadKind::Compressible, "1200-compressible"},
        {16384, PayloadKind::Transforms, "16K"},
        {262144, PayloadKind::Transforms, "256K"},
        {262144, PayloadKind::Compressible, "256K-compressible"},
        {1048576, PayloadKind::Transforms, "1M"},
    };

    for (const std::size_t size : {40, 1200}) {
        auto sender = net::open_udp();
        auto receiver = net::open_udp();
        if (!sender || !receiver || !net::bind(receiver.value(), loopback(0))) continue;
        const Endpoint target = loopback(net::local_port(receiver.value()).value());
        std::atomic<bool> stop{false};
        std::atomic<std::uint64_t> received{0};
        std::thread sink([&] {
            std::vector<Byte> buffer(2048);
            while (!stop) {
                Endpoint from;
                const auto r = net::recv_from(receiver.value(), buffer.data(), buffer.size(), from);
                if (r.status == net::IoStatus::Ok && r.bytes > 1) received.fetch_add(1, std::memory_order_relaxed);
            }
        });
        const std::vector<Byte> payload(size, 3);
        std::uint64_t sent = 0;
        const auto started = Clock::now();
        while (Clock::now() - started < duration) {
            net::send_to(sender.value(), payload.data(), payload.size(), target);
            ++sent;
        }
        const double seconds = std::chrono::duration<double>(Clock::now() - started).count();
        std::this_thread::sleep_for(100ms);
        stop = true;
        const Byte wake = 0;
        net::send_to(sender.value(), &wake, 1, target);
        sink.join();
        const double rate = static_cast<double>(sent) / seconds;
        const double loss = 100.0 * (1.0 - static_cast<double>(received.load()) / static_cast<double>(sent));
        const std::string name = "raw-udp/" + std::to_string(size);
        record("throughput", name, "msgs_per_s", rate, "msg/s");
        record("throughput", name, "send_cost", 1e6 / rate, "us");
        record("throughput", name, "loss", loss, "%");
        std::cout << "  " << pad(name, 34) << pad(fixed(rate, 0) + " msg/s", 18) << pad(fixed(1e6 / rate, 2) + " us/send", 16)
                  << "loss " << fixed(loss, 1) << "%\n";
    }

    // Queued and Deferred floods let the network thread put many messages in each packet (B3).
    std::vector<Config> configs = all_configs();
    configs.push_back({"udp+queued", Transport::Udp, SendFlags::Queued});
    configs.push_back({"udp-rel+queued", Transport::Udp, SendFlags::Reliable | SendFlags::Queued});
    configs.push_back({"udp-rel+deferred", Transport::Udp, SendFlags::Reliable | SendFlags::Deferred});

    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        auto link = open_link(transport);
        if (!link) continue;
        for (const Config& config : configs) {
            if (config.transport != transport) continue;
            for (const Case& item : cases) {
                if (transport == Transport::Udp && item.size > 1200) continue;
                const bool compress = has_flag(config.flags, SendFlags::Compress);
                if (!compress && item.kind == PayloadKind::Compressible) continue;

                const auto payload = make_payload(item.size, item.kind);
                std::atomic<std::uint64_t> received{0};
                std::atomic<std::uint64_t> last_arrival{0};
                link->server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) {
                    received.fetch_add(1, std::memory_order_relaxed);
                    last_arrival.store(now_ns(), std::memory_order_relaxed);
                });

                std::uint64_t sent = 0;
                std::uint64_t would_block = 0;
                const auto started = Clock::now();
                const std::uint64_t started_ns = now_ns();
                while (Clock::now() - started < duration) {
                    const auto r = link->client.send_to(link->to_server, payload, config.flags);
                    if (r) {
                        ++sent;
                    } else if (r.error() == Error::WouldBlock) {
                        ++would_block;
                        std::this_thread::yield();
                    } else {
                        break;
                    }
                }

                // A reliable flow (TCP, or Reliable on UDP) must deliver everything, and its backlog can take seconds to
                // drain: wait for it, or the leftovers would be counted in the next case.
                const bool reliable = transport == Transport::Tcp || has_flag(config.flags, SendFlags::Reliable);
                std::uint64_t seen = received.load();
                auto quiet_since = Clock::now();
                while (Clock::now() - quiet_since < (reliable ? 5000ms : 300ms) && received.load() < sent) {
                    std::this_thread::sleep_for(5ms);
                    if (received.load() != seen) {
                        seen = received.load();
                        quiet_since = Clock::now();
                    }
                }
                link->server.on_message(nullptr);
                if (reliable) fail_check("throughput", config.name + "/" + item.label, "undelivered",
                                         static_cast<double>(sent) - static_cast<double>(received.load()));

                const double seconds =
                    std::max(1e-9, static_cast<double>(last_arrival.load() - started_ns) / 1e9);
                const double delivered = static_cast<double>(received.load());
                const double msgs = delivered / seconds;
                const double mib = delivered * static_cast<double>(item.size) / (1024.0 * 1024.0) / seconds;
                const double loss = sent ? 100.0 * (1.0 - delivered / static_cast<double>(sent)) : 0.0;

                const std::string name = config.name + "/" + item.label;
                record("throughput", name, "msgs_per_s", msgs, "msg/s");
                record("throughput", name, "mib_per_s", mib, "MiB/s");
                record("throughput", name, "loss", loss, "%");
                const double send_cost = sent ? micros(duration) / static_cast<double>(sent) : 0.0;
                record("throughput", name, "send_cost", send_cost, "us");
                std::cout << "  " << pad(name, 34) << pad(fixed(msgs, 0) + " msg/s", 18)
                          << pad(fixed(mib, 1) + " MiB/s", 16) << "loss " << pad(fixed(loss, 1) + "%", 9)
                          << (would_block ? "backpressure " + std::to_string(would_block) : "") << "\n";
            }
        }
    }
}

// --- Relay cost: the same measurements, direct and through a RelayService on loopback --------------------------------

// The server node listens on the relay, the client connects through it. The relay only forwards ciphertext, so the
// difference with a direct link is one extra hop through the relay's thread and socket, the 37 byte relay header and
// the fixed 1400 byte datagrams of relayed sessions (no MTU discovery).
std::unique_ptr<Link> open_relayed_link(const Endpoint& relay) {
    auto link = std::make_unique<Link>(NodeConfig{});
    std::atomic<bool> client_ready{false};
    link->client.on_peer_connected([&](PeerHandle) { client_ready = true; });
    link->server.on_peer_connected([&](PeerHandle peer) { link->to_client_id = peer.id.value; });
    const auto fail = [](const char* step, Error error) -> std::unique_ptr<Link> {
        std::cout << "  relayed link setup failed at " << step << ": " << to_string(error) << "\n";
        return nullptr;
    };
    if (const auto r = link->server.start(); !r) return fail("server start", r.error());
    if (const auto r = link->client.start(); !r) return fail("client start", r.error());
    if (const auto r = link->server.relay_listen(relay); !r) return fail("relay_listen", r.error());
    const auto handle = link->client.connect_via_relay(relay, link->server.public_key());
    if (!handle) return fail("connect_via_relay", handle.error());
    link->to_server = handle.value();
    const auto deadline = Clock::now() + 10s;
    while ((!client_ready || link->to_client_id == 0) && Clock::now() < deadline) std::this_thread::sleep_for(1ms);
    link->client.on_peer_connected(nullptr);
    link->server.on_peer_connected(nullptr);
    if (!client_ready || link->to_client_id == 0) return fail("handshake", Error::Timeout);
    return link;
}

struct FloodResult {
    double msgs_per_s = 0;
    double mib_per_s = 0;
    double loss = 0;
};

FloodResult flood(Link& link, SendFlags flags, const std::vector<Byte>& payload, Clock::duration duration) {
    std::atomic<std::uint64_t> received{0};
    std::atomic<std::uint64_t> last_arrival{0};
    link.server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) {
        received.fetch_add(1, std::memory_order_relaxed);
        last_arrival.store(now_ns(), std::memory_order_relaxed);
    });
    std::uint64_t sent = 0;
    const auto started = Clock::now();
    const std::uint64_t started_ns = now_ns();
    while (Clock::now() - started < duration) {
        const auto r = link.client.send_to(link.to_server, payload, flags);
        if (r) {
            ++sent;
        } else if (r.error() == Error::WouldBlock) {
            std::this_thread::yield();
        } else {
            break;
        }
    }
    const bool reliable = has_flag(flags, SendFlags::Reliable);
    std::uint64_t seen = received.load();
    auto quiet_since = Clock::now();
    while (Clock::now() - quiet_since < (reliable ? 5000ms : 300ms) && received.load() < sent) {
        std::this_thread::sleep_for(5ms);
        if (received.load() != seen) {
            seen = received.load();
            quiet_since = Clock::now();
        }
    }
    link.server.on_message(nullptr);
    FloodResult result;
    const double seconds = std::max(1e-9, static_cast<double>(last_arrival.load() - started_ns) / 1e9);
    const double delivered = static_cast<double>(received.load());
    result.msgs_per_s = delivered / seconds;
    result.mib_per_s = delivered * static_cast<double>(payload.size()) / (1024.0 * 1024.0) / seconds;
    result.loss = sent ? 100.0 * (1.0 - delivered / static_cast<double>(sent)) : 0.0;
    return result;
}

void bench_relay() {
    if (!selected("relay")) return;
    const std::size_t iterations = g_options.quick ? 300 : 2000;
    const auto duration = g_options.quick ? 300ms : 1000ms;
    std::cout << "\n== relay: direct UDP session vs the same through a RelayService on loopback ==\n";
    std::cout << "  relay      = rate limits lifted, to see the cost of the hop itself\n";
    std::cout << "  relay-cap  = default RelayConfig (5000 datagrams/s per source IP; both nodes share 127.0.0.1)\n";

    RelayConfig open_config;
    open_config.rate_per_second = 1e9;
    open_config.burst = 1e9;
    RelayService open_relay(open_config);
    RelayService capped_relay;
    if (!open_relay.start(0, "127.0.0.1") || !capped_relay.start(0, "127.0.0.1")) {
        std::cout << "  relay start failed\n";
        return;
    }

    struct Path {
        std::string name;
        std::unique_ptr<Link> link;
    };
    std::vector<Path> paths;
    paths.push_back({"direct", open_link(Transport::Udp)});
    paths.push_back({"relay", open_relayed_link(loopback(open_relay.port()))});
    paths.push_back({"relay-cap", open_relayed_link(loopback(capped_relay.port()))});

    const std::vector<Config> rtt_configs = {{"udp", Transport::Udp, SendFlags::None},
                                             {"udp-rel", Transport::Udp, SendFlags::Reliable}};
    for (const std::size_t size : {40, 1200}) {
        for (const Config& config : rtt_configs) {
            for (Path& path : paths) {
                if (!path.link || path.name == "relay-cap") continue;  // a round trip at a time stays under the cap
                const std::string name = path.name + "/rtt/" + config.name + "/" + std::to_string(size);
                const RttResult result = zephyr_rtt(*path.link, config, size, iterations, true);
                record_stats("relay", name, result.stats, "us");
                std::cout << "  " << pad(name, 30) << "p50 " << pad(fixed(result.stats.p50) + " us", 12) << "p99 "
                          << pad(fixed(result.stats.p99) + " us", 12) << "max "
                          << pad(fixed(result.stats.max) + " us", 12)
                          << (result.lost ? "lost " + std::to_string(result.lost) : "") << "\n";
            }
        }
    }

    const std::vector<Config> flood_configs = {{"udp-rel+queued", Transport::Udp, SendFlags::Reliable | SendFlags::Queued},
                                               {"udp", Transport::Udp, SendFlags::None}};
    for (const std::size_t size : {40, 1200}) {
        const auto payload = make_payload(size, PayloadKind::Transforms);
        for (const Config& config : flood_configs) {
            for (Path& path : paths) {
                if (!path.link) continue;
                const std::string name = path.name + "/flood/" + config.name + "/" + std::to_string(size);
                const FloodResult result = flood(*path.link, config.flags, payload, duration);
                record("relay", name, "msgs_per_s", result.msgs_per_s, "msg/s");
                record("relay", name, "mib_per_s", result.mib_per_s, "MiB/s");
                record("relay", name, "loss", result.loss, "%");
                std::cout << "  " << pad(name, 38) << pad(fixed(result.msgs_per_s, 0) + " msg/s", 18)
                          << pad(fixed(result.mib_per_s, 1) + " MiB/s", 16) << "loss " << fixed(result.loss, 1)
                          << "%\n";
            }
        }
    }
    for (Path& path : paths) path.link.reset();
    const RelayStats stats = open_relay.stats();
    const RelayStats capped = capped_relay.stats();
    std::cout << "  relay forwarded " << stats.forwarded << " datagrams; relay-cap forwarded " << capped.forwarded
              << ", rate limited " << capped.rate_limited << "\n";
}

constexpr std::size_t kTransformSize = 32;
constexpr std::size_t kFrameHeaderSize = 8 + 4 + 2 + 2;
constexpr std::size_t kObjectsPerDatagram = 42;

struct SceneSpec {
    std::size_t objects = 100;
    int fps = 240;
    bool duplex = false;
    std::chrono::microseconds callback_work{0};
};

struct SceneTally {
    std::mutex mutex;
    std::vector<double> latencies;
    std::vector<std::uint32_t> per_frame_objects;
    std::uint64_t updates = 0;
};

struct SceneSender {
    std::vector<double> send_cost;
    std::uint64_t dropped = 0;
    std::uint32_t frames = 0;
};

void busy_wait(std::chrono::microseconds work) {
    if (work.count() == 0) return;
    const auto until = Clock::now() + work;
    while (Clock::now() < until) {
    }
}

Node::MessageCallback scene_receiver(SceneTally& tally, std::chrono::microseconds work) {
    return [&tally, work](PeerHandle, std::span<const Byte> data, MessageInfo) {
        if (data.size() < kFrameHeaderSize) return;
        const std::uint64_t arrived = now_ns();
        const std::uint64_t sent = load_le64(data.data());
        const std::uint32_t frame = load_le32(data.data() + 8);
        const std::uint16_t count = load_le16(data.data() + 12);
        {
            std::lock_guard lock(tally.mutex);
            tally.latencies.push_back(static_cast<double>(arrived - sent) / 1000.0);
            if (frame >= tally.per_frame_objects.size()) tally.per_frame_objects.resize(frame + 1, 0);
            tally.per_frame_objects[frame] += count;
            tally.updates += count;
        }
        busy_wait(work);
    };
}

void stream_scene(Node& node, PeerHandle peer, const Config& config, const SceneSpec& spec,
                  std::chrono::milliseconds duration, SceneSender& out) {
    const std::size_t per_message =
        config.transport == Transport::Udp && !config.whole_frame ? std::min(spec.objects, kObjectsPerDatagram)
                                                                   : spec.objects;
    const std::size_t messages_per_frame = (spec.objects + per_message - 1) / per_message;
    std::vector<Byte> message(kFrameHeaderSize + per_message * kTransformSize);
    const auto interval = std::chrono::nanoseconds(1'000'000'000 / spec.fps);
    const auto started = Clock::now();
    auto next = started;

    while (Clock::now() - started < duration) {
        // Only the calls into the library are timed, not building the frame (about 4,000 sin/cos at 1,000 objects).
        Clock::duration in_send{};
        for (std::size_t m = 0; m < messages_per_frame; ++m) {
            const std::size_t first = m * per_message;
            const std::size_t count = std::min(per_message, spec.objects - first);
            const std::size_t size = kFrameHeaderSize + count * kTransformSize;
            store_le64(message.data(), now_ns());
            store_le32(message.data() + 8, out.frames);
            store_le16(message.data() + 12, static_cast<std::uint16_t>(count));
            store_le16(message.data() + 14, static_cast<std::uint16_t>(first));
            Byte* cursor = message.data() + kFrameHeaderSize;
            for (std::size_t o = 0; o < count; ++o, cursor += kTransformSize) {
                const auto id = static_cast<std::uint32_t>(first + o);
                const float t = static_cast<float>(out.frames) / static_cast<float>(spec.fps) + static_cast<float>(id);
                const float values[7] = {std::cos(t) * 50.0f, std::sin(t) * 50.0f, t, 0.0f, 0.0f,
                                         std::sin(t * 0.5f), std::cos(t * 0.5f)};
                store_le32(cursor, id);
                std::memcpy(cursor + 4, values, sizeof(values));
            }
            const auto send_start = Clock::now();
            const bool sent = static_cast<bool>(node.send_to(peer, std::span(message.data(), size), config.flags));
            in_send += Clock::now() - send_start;
            if (!sent) ++out.dropped;
        }
#ifdef ZEPHYR_HAS_FLUSH
        if (config.flush_frame) {
            const auto flush_start = Clock::now();
            node.flush();
            in_send += Clock::now() - flush_start;
        }
#endif
        out.send_cost.push_back(micros(in_send));
        ++out.frames;
        next += interval;
        pace_until(next);
    }
}

void run_scene(const std::string& section, const std::string& label, const Config& config, const SceneSpec& spec,
               double loss) {
    NodeConfig node_config;
    node_config.udp_loss_simulation = loss;
    auto link = open_link(config.transport, node_config);
    if (!link) {
        std::cout << "  " << label << ": link setup failed\n";
        return;
    }
    const auto duration = g_options.quick ? 600ms : 2000ms;

    SceneTally at_server;
    SceneTally at_client;
    link->server.on_message(scene_receiver(at_server, spec.callback_work));
    link->client.on_message(scene_receiver(at_client, spec.callback_work));

    SceneSender forward;
    SceneSender backward;
    std::thread reverse;
    if (spec.duplex) {
        reverse = std::thread(
            [&] { stream_scene(link->server, link->to_client(), config, spec, duration, backward); });
    }
    const auto started = Clock::now();
    stream_scene(link->client, link->to_server, config, spec, duration, forward);
    if (reverse.joinable()) reverse.join();
    const double elapsed = std::chrono::duration<double>(Clock::now() - started).count();
    std::this_thread::sleep_for(loss > 0 ? 1500ms : 300ms);
    link->server.on_message(nullptr);
    link->client.on_message(nullptr);

    std::vector<double> latencies;
    std::vector<double> costs = forward.send_cost;
    std::uint64_t updates = 0;
    std::size_t complete = 0;
    double frames_sent = forward.frames;
    const auto absorb = [&](SceneTally& tally, std::uint32_t frames) {
        std::lock_guard lock(tally.mutex);
        latencies.insert(latencies.end(), tally.latencies.begin(), tally.latencies.end());
        updates += tally.updates;
        for (std::uint32_t f = 0; f < frames && f < tally.per_frame_objects.size(); ++f) {
            if (tally.per_frame_objects[f] == spec.objects) ++complete;
        }
    };
    absorb(at_server, forward.frames);
    if (spec.duplex) {
        absorb(at_client, backward.frames);
        costs.insert(costs.end(), backward.send_cost.begin(), backward.send_cost.end());
        frames_sent += backward.frames;
    }

    const Stats latency = summarize(latencies);
    const Stats cost = summarize(costs);
    const double delivered = 100.0 * static_cast<double>(updates) / (frames_sent * static_cast<double>(spec.objects));
    const double complete_pct = 100.0 * static_cast<double>(complete) / frames_sent;
    const double interval_us = 1e6 / spec.fps;
    const double late = latencies.empty() ? 0.0
                                          : 100.0 *
                                                static_cast<double>(std::count_if(latencies.begin(), latencies.end(),
                                                                                  [&](double v) { return v > interval_us; })) /
                                                static_cast<double>(latencies.size());
    const double fps = static_cast<double>(forward.frames) / elapsed;

    record_stats(section, label, latency, "us");
    record(section, label, "send_cost_p50", cost.p50, "us");
    record(section, label, "send_cost_p99", cost.p99, "us");
    record(section, label, "fps_achieved", fps, "fps");
    record(section, label, "delivered", delivered, "%");
    record(section, label, "complete_frames", complete_pct, "%");
    record(section, label, "late", late, "%");
    record(section, label, "dropped_sends", static_cast<double>(forward.dropped + backward.dropped), "count");
    std::cout << "  " << pad(label, 34) << "lat p50 " << pad(fixed(latency.p50) + " us", 11) << "p99 "
              << pad(fixed(latency.p99) + " us", 12) << "max " << pad(fixed(latency.max) + " us", 12) << "send p50 "
              << pad(fixed(cost.p50) + " us", 10) << "p99 " << pad(fixed(cost.p99) + " us", 10) << "fps "
              << pad(fixed(fps, 0), 5) << "deliv " << pad(fixed(delivered) + "%", 8) << "full "
              << pad(fixed(complete_pct) + "%", 8) << "late " << fixed(late) << "%\n";
}

const std::vector<Config>& feature_configs() {
    static const std::vector<Config> configs = {
#ifdef ZEPHYR_HAS_FRAGMENTATION
        {"udp-frag", Transport::Udp, SendFlags::None, true, false},
        {"udp-frag+seq", Transport::Udp, SendFlags::Sequenced, true, false},
        {"udp-frag+deferred", Transport::Udp, SendFlags::Deferred, true, false},
        {"udp-frag+queued", Transport::Udp, SendFlags::Queued, true, false},
        {"tcp+queued", Transport::Tcp, SendFlags::Queued, false, false},
        {"udp+queued", Transport::Udp, SendFlags::Queued, false, false},
        {"tcp+flush", Transport::Tcp, SendFlags::Deferred, false, true},
#endif
    };
    return configs;
}

std::vector<std::string> with_features(std::vector<std::string> names) {
    for (const Config& config : feature_configs()) names.push_back(config.name);
    return names;
}

const Config& config_named(const std::string& name) {
    for (const Config& config : feature_configs()) {
        if (config.name == name) return config;
    }
    for (const Config& config : all_configs()) {
        if (config.name == name) return config;
    }
    return all_configs().front();
}

void bench_scene() {
    if (selected("scene")) {
        std::cout << "\n== scene: N objects x FPS streamed one-way from a render thread ==\n";
        std::cout << "  frame = 16 B header + 32 B per object (id + position + quaternion). UDP frames are split\n"
                     "  into datagrams of at most 42 objects (UDP messages cannot exceed ~1.3 KiB).\n"
                     "  lat = sender clock to receiver callback, send = time the render thread spends in send_to\n"
                     "  per frame, full = frames whose every object arrived, late = updates older than one frame\n";
        for (const std::string& name : with_features({"tcp", "tcp+lowlat", "tcp+lowlat+lz4", "udp", "udp+lz4", "udp-rel"})) {
            for (const std::size_t objects : {1, 100, 1000}) {
                for (const int fps : {60, 240}) {
                    SceneSpec spec;
                    spec.objects = objects;
                    spec.fps = fps;
                    run_scene("scene", name + "/" + std::to_string(objects) + "obj@" + std::to_string(fps),
                              config_named(name), spec, 0.0);
                }
            }
        }
    }

    if (selected("scene-loss")) {
        std::cout << "\n== scene-loss: 100 objects @ 240 FPS with simulated UDP packet loss ==\n";
        for (const double loss : {0.01, 0.05}) {
#ifdef ZEPHYR_HAS_FRAGMENTATION
            for (const std::string name : {"udp", "udp-rel", "udp-frag+seq"}) {
#else
            for (const std::string& name : {"udp", "udp-rel"}) {
#endif
                SceneSpec spec;
                run_scene("scene-loss", name + "/loss" + fixed(loss * 100, 0) + "%", config_named(name), spec, loss);
            }
        }
    }

    if (selected("scene-duplex")) {
        std::cout << "\n== scene-duplex: both peers stream 100 objects @ 240 FPS to each other ==\n";
        std::cout << "  work = CPU time the application spends inside on_message per update\n";
        for (const std::string name : {"tcp+lowlat", "udp"}) {
            for (const int work : {0, 100, 500}) {
                SceneSpec spec;
                spec.duplex = true;
                spec.callback_work = std::chrono::microseconds(work);
                run_scene("scene-duplex", name + "/work" + std::to_string(work) + "us", config_named(name), spec, 0.0);
            }
        }
    }
}

std::string us_or_ms(double value) {
    return value >= 1000.0 ? fixed(value / 1000.0, 1) + " ms" : fixed(value) + " us";
}

void bench_recv() {
    if (!selected("recv")) return;
    const auto duration = g_options.quick ? 300ms : 1000ms;
    std::cout << "\n== recv: cost of the receive side ==\n";

    {
        auto sender = net::open_udp();
        auto receiver = net::open_udp();
        if (sender && receiver && net::bind(receiver.value(), loopback(0)) && net::set_nonblocking(receiver.value())) {
            const Endpoint target = loopback(net::local_port(receiver.value()).value());
            std::atomic<bool> stop{false};
            std::thread flood([&] {
                const std::vector<Byte> payload(1200, 5);
                while (!stop) net::send_to(sender.value(), payload.data(), payload.size(), target);
            });
            std::vector<Byte> buffer(2048);
            std::uint64_t received = 0;
            double busy_us = 0;
            const auto started = Clock::now();
            while (Clock::now() - started < duration) {
                Endpoint from;
                const auto before = Clock::now();
                const auto r = net::recv_from(receiver.value(), buffer.data(), buffer.size(), from);
                if (r.status == net::IoStatus::Ok && r.bytes > 0) {
                    busy_us += micros(Clock::now() - before);
                    ++received;
                }
            }
            stop = true;
            flood.join();
            const double cost = received ? busy_us / static_cast<double>(received) : 0.0;
            record("recv", "raw-udp/1200", "recv_cost", cost, "us");
            std::cout << "  " << pad("raw-udp/1200", 34) << fixed(cost, 2) << " us per successful recvfrom\n";
        }
    }

    for (const std::size_t senders : {1, 3}) {
        NodeConfig config;
        Node hub(config);
        std::atomic<std::uint64_t> delivered{0};
        hub.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) {
            delivered.fetch_add(1, std::memory_order_relaxed);
        });
        if (!hub.start()) continue;
        std::vector<std::unique_ptr<Node>> clients;
        std::vector<PeerHandle> handles;
        for (std::size_t i = 0; i < senders; ++i) {
            auto client = std::make_unique<Node>(config);
            std::atomic<bool> ready{false};
            client->on_peer_connected([&](PeerHandle) { ready = true; });
            if (!client->start()) break;
            ConnectOptions options;
            options.transport = Transport::Udp;
            const auto handle = client->connect(loopback(hub.port()), options);
            const auto deadline = Clock::now() + 5s;
            while (handle && !ready && Clock::now() < deadline) std::this_thread::sleep_for(1ms);
            client->on_peer_connected(nullptr);
            if (!handle || !ready) break;
            handles.push_back(handle.value());
            clients.push_back(std::move(client));
        }
        if (clients.size() != senders) {
            std::cout << "  recv capacity: link setup failed\n";
            continue;
        }

        std::atomic<std::uint64_t> sent{0};
        std::vector<std::thread> threads;
        const auto payload = make_payload(1200, PayloadKind::Transforms);
        const auto started = Clock::now();
        for (std::size_t i = 0; i < senders; ++i) {
            threads.emplace_back([&, i] {
                while (Clock::now() - started < duration) {
                    if (clients[i]->send_to(handles[i], payload)) sent.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        for (auto& thread : threads) thread.join();
        const double seconds = std::chrono::duration<double>(Clock::now() - started).count();
        std::this_thread::sleep_for(200ms);

        const double rate = static_cast<double>(delivered.load()) / seconds;
        const double loss = sent ? 100.0 * (1.0 - static_cast<double>(delivered.load()) / static_cast<double>(sent.load())) : 0.0;
        const std::string name = "udp/1200x" + std::to_string(senders) + "senders";
        record("recv", name, "received_per_s", rate, "msg/s");
        record("recv", name, "loss", loss, "%");
        std::cout << "  " << pad(name, 34) << pad(fixed(rate, 0) + " msg/s received", 26) << "loss " << fixed(loss, 1) << "%\n";
    }
}

void run_repair(const std::string& label, double loss) {
    NodeConfig config;
    config.udp_loss_simulation = loss;
    auto link = open_link(Transport::Udp, config);
    if (!link) return;

    std::mutex mutex;
    std::vector<double> latencies;
    link->server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        if (data.size() < 8) return;
        const double latency = static_cast<double>(now_ns() - load_le64(data.data())) / 1000.0;
        std::lock_guard lock(mutex);
        latencies.push_back(latency);
    });

    const auto duration = g_options.quick ? 1000ms : 3000ms;
    std::vector<Byte> message(40, 0);
    const auto started = Clock::now();
    auto next = started;
    std::uint64_t sent = 0;
    while (Clock::now() - started < duration) {
        store_le64(message.data(), now_ns());
        if (link->client.send_to(link->to_server, message, SendFlags::Reliable)) ++sent;
        next += 2ms;
        pace_until(next);
    }
    const auto deadline = Clock::now() + 5s;
    while (Clock::now() < deadline) {
        {
            std::lock_guard lock(mutex);
            if (latencies.size() >= sent) break;
        }
        std::this_thread::sleep_for(5ms);
    }
    link->server.on_message(nullptr);

    std::lock_guard lock(mutex);
    std::vector<double> repaired;
    for (const double v : latencies) {
        if (v > 1000.0) repaired.push_back(v);
    }
    const Stats all = summarize(latencies);
    const Stats slow = summarize(repaired);
    const double delivered = sent ? 100.0 * static_cast<double>(latencies.size()) / static_cast<double>(sent) : 0.0;
    record_stats("repair", label, all, "us");
    record("repair", label, "repair_p50", slow.p50, "us");
    record("repair", label, "delivered", delivered, "%");
    std::cout << "  " << pad(label, 34) << "lat p50 " << pad(fixed(all.p50) + " us", 12) << "p99 "
              << pad(us_or_ms(all.p99), 12) << "max " << pad(us_or_ms(all.max), 12) << "repaired msgs p50 "
              << pad(us_or_ms(slow.p50), 12) << "deliv " << fixed(delivered) << "%\n";
}

void bench_repair() {
    if (!selected("repair")) return;
    std::cout << "\n== repair: reliable UDP, 500 msg/s, 10% simulated loss ==\n";
    std::cout << "  repaired = messages that needed a retransmission (latency above 1 ms)\n";
    run_repair("udp-rel/loss10%/timer1ms", 0.10);
#ifdef _WIN32
    timeEndPeriod(1);
    run_repair("udp-rel/loss10%/timer-default", 0.10);
    timeBeginPeriod(1);
#endif
}

void bench_peers() {
    if (!selected("peers")) return;
    const auto duration = g_options.quick ? 600ms : 2000ms;
    std::cout << "\n== peers: N peers each streaming 40 B at 100 Hz to one hub over UDP ==\n";
    for (const std::size_t count : {1, 8, 32}) {
        Node hub;
        std::mutex mutex;
        std::vector<double> latencies;
        hub.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
            if (data.size() < 8) return;
            const double latency = static_cast<double>(now_ns() - load_le64(data.data())) / 1000.0;
            std::lock_guard lock(mutex);
            latencies.push_back(latency);
        });
        if (!hub.start()) continue;

        std::vector<std::unique_ptr<Node>> peers;
        std::vector<PeerHandle> handles;
        for (std::size_t i = 0; i < count; ++i) {
            auto peer = std::make_unique<Node>();
            std::atomic<bool> ready{false};
            peer->on_peer_connected([&](PeerHandle) { ready = true; });
            if (const auto started = peer->start(); !started) {
                std::cout << "  peer " << i << " start failed: " << to_string(started.error()) << "\n";
                break;
            }
            ConnectOptions options;
            options.transport = Transport::Udp;
            const auto handle = peer->connect(loopback(hub.port()), options);
            const auto deadline = Clock::now() + 5s;
            while (handle && !ready && Clock::now() < deadline) std::this_thread::sleep_for(1ms);
            peer->on_peer_connected(nullptr);
            if (!handle || !ready) {
                std::cout << "  peer " << i << " connect failed: " << (handle ? "timeout" : to_string(handle.error())) << "\n";
                break;
            }
            handles.push_back(handle.value());
            peers.push_back(std::move(peer));
        }
        if (peers.size() != count) {
            std::cout << "  peers=" << count << ": link setup failed\n";
            continue;
        }

        std::vector<Byte> message(40, 0);
        const auto started = Clock::now();
        auto next = started;
        while (Clock::now() - started < duration) {
            for (std::size_t i = 0; i < count; ++i) {
                store_le64(message.data(), now_ns());
                (void)peers[i]->send_to(handles[i], message);
            }
            next += 10ms;
            pace_until(next);
        }
        std::this_thread::sleep_for(200ms);
        hub.on_message(nullptr);

        std::lock_guard lock(mutex);
        const Stats stats = summarize(latencies);
        const std::string name = "udp/" + std::to_string(count) + "peers";
        record_stats("peers", name, stats, "us");
        std::cout << "  " << pad(name, 34) << "lat p50 " << pad(fixed(stats.p50) + " us", 12) << "p99 "
                  << pad(fixed(stats.p99) + " us", 12) << "max " << fixed(stats.max) << " us\n";
    }
}


// --- stress: integrity and stability --------------------------------------------------------------------------------
//
// Every message carries its own index, a length and a body derived from both, so the receiver checks content and order
// without keeping the data. A mismatch, a missing or reordered message, or a decryption failure counts as an error and
// makes the program exit with 1.

void fail_check(const std::string& section, const std::string& name, const std::string& what, double count) {
    if (count <= 0) return;
    ++g_failures;
    record(section, name, what, count, "count");
    std::cout << "  !! " << name << ": " << what << " = " << fixed(count, 0) << "\n";
}

std::size_t stress_size(std::uint32_t i) { return 16 + (i * 2654435761u >> 8) % 1200; }

void fill_stress(std::vector<Byte>& out, std::uint32_t i) {
    out.resize(stress_size(i));
    store_le32(out.data(), i);
    std::uint32_t x = i * 747796405u + 2891336453u;
    for (std::size_t k = 4; k < out.size(); ++k) {
        x = x * 1664525u + 1013904223u;
        out[k] = static_cast<Byte>(x >> 24);
    }
}

struct StressCase {
    std::string name;
    Transport transport;
    bool aes;
    double loss;
    bool conditioned;  // reorder + duplication + jitter
    unsigned rekey_shift;  // 0 = protocol default
    SendFlags flags;
    bool congestion = true;
    double tolerance = 0.02;
    Protection protection = Protection::Encrypted;
    bool per_message = false;
    std::uint64_t rekey_after = 0;
    std::chrono::milliseconds fresh_every{0};  // a fresh key exchange (Diffie-Hellman) inside the session this often
};

void run_stress_case(const StressCase& c, std::uint32_t count) {
    testing::set_rekey_shift(c.rekey_shift);
    NodeConfig config;
    config.enable_aes_gcm = c.aes;
    config.udp_loss_simulation = c.loss;
    config.congestion_control = c.congestion;
    config.congestion_loss_tolerance = c.tolerance;
    config.allow_authenticated_only = true;
    config.allow_unprotected = true;
    if (c.conditioned) {
        config.network.latency = 300us;
        config.network.jitter = 200us;
        config.network.reorder = 0.03;
        config.network.reorder_delay = 2ms;
        config.network.duplicate = 0.02;
    }
    ConnectOptions connect_options;
    connect_options.protection = c.protection;
    connect_options.per_message_keys = c.per_message;
    connect_options.rekey_after_packets = c.rekey_after;
    connect_options.fresh_keys_interval = c.fresh_every;
    auto link = open_link(c.transport, config, connect_options);
    if (!link) {
        fail_check("stress", c.name, "setup", 1);
        testing::set_rekey_shift(0);
        return;
    }
    struct State {
        std::atomic<std::uint32_t> next{0};
        std::atomic<std::uint64_t> bad_content{0};
        std::atomic<std::uint64_t> out_of_order{0};
        std::atomic<std::uint64_t> bytes{0};
    } state;
    const bool ordered = has_flag(c.flags, SendFlags::Reliable) || c.transport == Transport::Tcp;
    link->server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        if (data.size() < 4) {
            ++state.bad_content;
            return;
        }
        const std::uint32_t index = load_le32(data.data());
        thread_local std::vector<Byte> expected;
        fill_stress(expected, index);
        if (data.size() != expected.size() || !std::equal(data.begin(), data.end(), expected.begin())) ++state.bad_content;
        if (ordered && index != state.next.load()) ++state.out_of_order;
        state.next = index + 1;
        state.bytes += data.size();
    });

    std::vector<Byte> message;
    const auto started = Clock::now();
    std::uint32_t sent = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        fill_stress(message, i);
        const auto r = link->client.send_to(link->to_server, message, c.flags);
        if (!r) {
            if (r.error() != Error::WouldBlock) break;
            --i;
            std::this_thread::yield();
            continue;
        }
        ++sent;
        if (!ordered && i % 64 == 63) std::this_thread::sleep_for(100us);  // plain UDP: stay inside the socket buffers
    }
    const auto sent_at = Clock::now();
    // Reliable and TCP must deliver everything; plain UDP may lose some, so wait for the stream to go quiet.
    const bool all_required = ordered;
    auto last_change = Clock::now();
    std::uint64_t last_bytes = 0;
    const auto deadline = Clock::now() + 60s;
    while (Clock::now() < deadline) {
        const std::uint64_t now_bytes = state.bytes.load();
        if (now_bytes != last_bytes) {
            last_bytes = now_bytes;
            last_change = Clock::now();
        }
        if (all_required ? state.next.load() >= sent : Clock::now() - last_change > 1s) break;
        std::this_thread::sleep_for(5ms);
    }
    const double seconds = std::chrono::duration<double>(Clock::now() - started).count();
    link->server.on_message(nullptr);

    const NodeStats cs = link->client.stats();
    const NodeStats ss = link->server.stats();
    const double delivered_pct = sent ? 100.0 * static_cast<double>(state.next.load()) / static_cast<double>(sent) : 0.0;
    record("stress", c.name, "msg_per_s", static_cast<double>(sent) / seconds, "msg/s");
    record("stress", c.name, "mib_per_s", static_cast<double>(state.bytes.load()) / 1048576.0 / seconds, "MiB/s");
    record("stress", c.name, "key_updates", static_cast<double>(cs.key_updates), "count");
    if (c.fresh_every.count() > 0) record("stress", c.name, "key_exchanges", static_cast<double>(cs.key_exchanges), "count");
    std::cout << "  " << pad(c.name, 34) << pad(fixed(static_cast<double>(sent) / seconds / 1000.0) + " kmsg/s", 14)
              << pad(fixed(static_cast<double>(state.bytes.load()) / 1048576.0 / seconds) + " MiB/s", 14) << "rekeys "
              << pad(std::to_string(cs.key_updates), 7) << "delivered " << fixed(delivered_pct) << "%"
              << (c.fresh_every.count() > 0 ? "  DH exchanges " + std::to_string(cs.key_exchanges) : std::string()) << "\n";
    (void)sent_at;
    fail_check("stress", c.name, "bad_content", static_cast<double>(state.bad_content.load()));
    fail_check("stress", c.name, "out_of_order", static_cast<double>(state.out_of_order.load()));
    fail_check("stress", c.name, "decryption_failures", static_cast<double>(cs.decryption_failures + ss.decryption_failures));
    if (c.fresh_every.count() > 0) {
        fail_check("stress", c.name, "no_key_exchange", cs.key_exchanges == 0 ? 1 : 0);
        fail_check("stress", c.name, "key_exchange_failures", static_cast<double>(cs.key_exchange_failures + ss.key_exchange_failures));
    }
    if (all_required) fail_check("stress", c.name, "undelivered", static_cast<double>(sent) - static_cast<double>(state.next.load()));
    testing::set_rekey_shift(0);
}

// Connections that come and go: the server must end with no peer, and keep working.
void run_churn(Transport transport, int rounds) {
    const std::string name = std::string("churn/") + (transport == Transport::Tcp ? "tcp" : "udp");
    Node server;
    Node client;
    std::atomic<int> messages{0};
    server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++messages; });
    if (!server.start() || !client.start()) {
        fail_check("stress", name, "setup", 1);
        return;
    }
    const std::vector<Byte> hello(100, 7);
    const auto started = Clock::now();
    int connected = 0;
    for (int i = 0; i < rounds; ++i) {
        ConnectOptions options;
        options.transport = transport;
        const auto handle = client.connect(loopback(server.port()), options);
        if (!handle) continue;
        const auto limit = Clock::now() + 5s;
        while (!client.peer_identity(handle.value()) && Clock::now() < limit) std::this_thread::sleep_for(200us);
        if (client.peer_identity(handle.value()) && client.send_to(handle.value(), hello, SendFlags::Reliable)) ++connected;
        client.disconnect(handle.value());
    }
    const double seconds = std::chrono::duration<double>(Clock::now() - started).count();
    const auto limit = Clock::now() + 10s;
    while ((!server.peers().empty() || !client.peers().empty()) && Clock::now() < limit) std::this_thread::sleep_for(5ms);
    record("stress", name, "cycles_per_s", connected / seconds, "1/s");
    std::cout << "  " << pad(name, 34) << pad(fixed(connected / seconds) + " connect+close/s", 24) << "left on server "
              << server.peers().size() << ", on client " << client.peers().size() << "\n";
    fail_check("stress", name, "connections_failed", rounds - connected);
    fail_check("stress", name, "peers_left_on_server", static_cast<double>(server.peers().size()));
    fail_check("stress", name, "peers_left_on_client", static_cast<double>(client.peers().size()));
}

// RPC latency and a file transfer, each end to end.
void run_services(Transport transport) {
    const std::string tag = transport == Transport::Tcp ? "tcp" : "udp";
    auto link = open_link(transport);
    if (!link) {
        fail_check("stress", "services/" + tag, "setup", 1);
        return;
    }
    extras::Rpc server_rpc(link->server);
    extras::Rpc client_rpc(link->client);
    server_rpc.add_method(1, [](PeerHandle, BufferView in) -> extras::Rpc::Response { return std::vector<Byte>(in.begin(), in.end()); });
    namespace fs = std::filesystem;
    const fs::path dir = fs::temp_directory_path() / ("zephyr_bench_" + std::to_string(std::random_device{}()));
    fs::create_directories(dir / "in");
    extras::FileTransfer server_files(link->server);
    extras::FileTransfer client_files(link->client);
    std::atomic<int> received_error{-1};
    server_files.on_offer([&](PeerHandle, const std::string& name, std::uint64_t) -> std::optional<fs::path> { return dir / "in" / fs::path(name).filename(); });
    server_files.on_received([&](PeerHandle, std::uint32_t, const fs::path&, Result<void> r) { received_error = static_cast<int>(r.error()); });
    link->server.on_message([&](PeerHandle p, std::span<const Byte> d, MessageInfo i) { (void)(server_rpc.handle(p, d, i) || server_files.handle(p, d, i)); });
    link->client.on_message([&](PeerHandle p, std::span<const Byte> d, MessageInfo i) { (void)(client_rpc.handle(p, d, i) || client_files.handle(p, d, i)); });

    // RPC round trip, blocking caller.
    const int calls = g_options.quick ? 300 : 2000;
    std::vector<double> latencies;
    const std::vector<Byte> payload(64, 3);
    int rpc_wrong = 0;
    for (int i = 0; i < calls; ++i) {
        const auto t0 = Clock::now();
        const auto reply = client_rpc.call_blocking(link->to_server, 1, payload, 5s);
        latencies.push_back(micros(Clock::now() - t0));
        if (!reply || reply.value() != payload) ++rpc_wrong;
    }
    const Stats rpc = summarize(latencies);
    record_stats("stress", "rpc/" + tag, rpc, "us");
    std::cout << "  " << pad("rpc/" + tag, 34) << "p50 " << pad(fixed(rpc.p50) + " us", 12) << "p99 "
              << pad(fixed(rpc.p99) + " us", 12) << "max " << fixed(rpc.max) << " us\n";
    fail_check("stress", "rpc/" + tag, "wrong_or_failed_calls", rpc_wrong);

    // File transfer with the end-to-end hash.
    const std::size_t size = (g_options.quick ? 16u : 64u) * 1024 * 1024;
    {
        std::mt19937 rng(5);
        std::vector<char> block(1 << 20);
        std::ofstream out(dir / "payload.bin", std::ios::binary);
        for (std::size_t written = 0; written < size; written += block.size()) {
            for (char& b : block) b = static_cast<char>(rng());
            out.write(block.data(), static_cast<std::streamsize>(block.size()));
        }
    }
    std::atomic<int> done{0};
    std::atomic<int> sender_error{-1};
    const auto t0 = Clock::now();
    const auto id = client_files.send(link->to_server, dir / "payload.bin", [&](std::uint32_t, Result<void> r) {
        sender_error = static_cast<int>(r.error());
        ++done;
    });
    const auto limit = Clock::now() + 120s;
    while (id && done == 0 && Clock::now() < limit) std::this_thread::sleep_for(2ms);
    const double seconds = std::chrono::duration<double>(Clock::now() - t0).count();
    const double mib = static_cast<double>(size) / 1048576.0 / seconds;
    record("stress", "transfer/" + tag, "mib_per_s", mib, "MiB/s");
    std::cout << "  " << pad("transfer/" + tag + " (" + std::to_string(size >> 20) + " MiB)", 34) << pad(fixed(mib) + " MiB/s", 14) << "\n";
    fail_check("stress", "transfer/" + tag, "not_completed", done == 1 ? 0 : 1);
    fail_check("stress", "transfer/" + tag, "sender_error", sender_error.load() > 0 ? sender_error.load() : 0);
    fail_check("stress", "transfer/" + tag, "receiver_error", received_error.load() > 0 ? received_error.load() : 0);
    std::error_code ec;
    if (done == 1 && !fs::exists(dir / "in" / "payload.bin", ec)) fail_check("stress", "transfer/" + tag, "missing_file", 1);
    else if (done == 1) fail_check("stress", "transfer/" + tag, "size_mismatch", fs::file_size(dir / "in" / "payload.bin") == size ? 0 : 1);
    link->server.on_message(nullptr);
    link->client.on_message(nullptr);
    fs::remove_all(dir, ec);
}

void bench_stress() {
    if (!selected("stress")) return;
    const std::uint32_t count = g_options.quick ? 20000 : 200000;
    std::cout << "\n== stress: integrity and stability (" << count << " messages per case, content and order checked) ==\n";
    std::cout << "  small rekey shift = a key change every few hundred datagrams\n";
    const unsigned small_shift = 9;
    const SendFlags rel = SendFlags::Reliable;
    const std::vector<StressCase> cases = {
        {"tcp/aes", Transport::Tcp, true, 0.0, false, 0, SendFlags::None},
        {"tcp/chacha", Transport::Tcp, false, 0.0, false, 0, SendFlags::None},
        {"tcp/chacha/rekey", Transport::Tcp, false, 0.0, false, small_shift, SendFlags::None},
        {"udp/aes", Transport::Udp, true, 0.0, false, 0, SendFlags::None},
        {"udp-rel/aes", Transport::Udp, true, 0.0, false, 0, rel},
        {"udp-rel/chacha", Transport::Udp, false, 0.0, false, 0, rel},
        {"udp-rel/aes/rekey", Transport::Udp, true, 0.0, false, small_shift, rel},
        {"udp-rel/chacha/rekey", Transport::Udp, false, 0.0, false, small_shift, rel},
        {"udp-rel/aes/loss5%", Transport::Udp, true, 0.05, false, 0, rel},
        {"udp-rel/aes/loss5%+rekey", Transport::Udp, true, 0.05, false, small_shift, rel},
        {"udp-rel/chacha/loss20%", Transport::Udp, false, 0.20, false, 0, rel},
        {"udp-rel/aes/reorder+dup", Transport::Udp, true, 0.0, true, 0, rel},
        {"udp-rel/aes/all+rekey", Transport::Udp, true, 0.05, true, small_shift, rel},
        {"udp-unrel/reorder+dup+rekey", Transport::Udp, true, 0.0, true, small_shift, SendFlags::None},
        // Protection levels: what skipping encryption, or only the MAC, saves.
        {"tcp/authenticated", Transport::Tcp, true, 0.0, false, 0, SendFlags::None, true, 0.02, Protection::Authenticated},
        {"tcp/unprotected", Transport::Tcp, true, 0.0, false, 0, SendFlags::None, true, 0.02, Protection::None},
        {"udp-rel/authenticated", Transport::Udp, true, 0.0, false, 0, rel, true, 0.02, Protection::Authenticated},
        {"udp-rel/unprotected", Transport::Udp, true, 0.0, false, 0, rel, true, 0.02, Protection::None},
        {"udp-rel/authenticated/loss5%+rekey", Transport::Udp, true, 0.05, true, small_shift, rel, true, 0.10, Protection::Authenticated},
        // Key policy: a key for every message, and a new epoch key for every packet (TCP).
        {"tcp/per-message", Transport::Tcp, true, 0.0, false, 0, SendFlags::None, true, 0.02, Protection::Encrypted, true},
        {"tcp/per-message+rekey-every-packet", Transport::Tcp, true, 0.0, false, 0, SendFlags::None, true, 0.02, Protection::Encrypted, true, 1},
        {"tcp/chacha-rekey-every-packet", Transport::Tcp, false, 0.0, false, 0, SendFlags::None, true, 0.02, Protection::Encrypted, false, 1},
        {"udp-rel/per-message", Transport::Udp, true, 0.0, false, 0, rel, true, 0.02, Protection::Encrypted, true},
        {"udp-rel/per-message+rekey512", Transport::Udp, true, 0.0, false, 0, rel, true, 0.02, Protection::Encrypted, true, 512},
        {"udp-rel/per-message/loss5%+reorder", Transport::Udp, true, 0.05, true, 0, rel, true, 0.10, Protection::Encrypted, true, 512},
        // The same paths with a fixed window (no congestion control): what the window costs on a lossy path.
        {"udp-rel/aes/loss5%/tolerance10%", Transport::Udp, true, 0.05, false, 0, rel, true, 0.10},
        {"udp-rel/aes/loss5%/cc-off", Transport::Udp, true, 0.05, false, 0, rel, false},
        {"udp-rel/aes/reorder+dup/cc-off", Transport::Udp, true, 0.0, true, 0, rel, false},
        {"udp-rel/aes/all+rekey/cc-off", Transport::Udp, true, 0.05, true, small_shift, rel, false},
        // A fresh Diffie-Hellman exchange every 20 ms under load: the cost of switching keys while traffic flows.
        {"tcp/fresh-keys-20ms", Transport::Tcp, true, 0.0, false, 0, SendFlags::None, true, 0.02, Protection::Encrypted, false, 0, 20ms},
        {"tcp/per-message+fresh-keys-20ms", Transport::Tcp, true, 0.0, false, 0, SendFlags::None, true, 0.02, Protection::Encrypted, true, 1, 20ms},
        {"udp-rel/fresh-keys-20ms", Transport::Udp, true, 0.0, false, 0, rel, true, 0.02, Protection::Encrypted, false, 0, 20ms},
        {"udp-rel/loss5%+reorder/fresh-keys-20ms", Transport::Udp, true, 0.05, true, 0, rel, true, 0.10, Protection::Encrypted, false, 0, 20ms},
        {"udp-rel/per-message/fresh-keys-20ms", Transport::Udp, true, 0.0, false, 0, rel, true, 0.02, Protection::Encrypted, true, 512, 20ms},
    };
    for (const StressCase& c : cases) run_stress_case(c, c.loss >= 0.2 ? count / 4 : count);
    for (const Transport t : {Transport::Tcp, Transport::Udp}) run_churn(t, g_options.quick ? 100 : 500);
    for (const Transport t : {Transport::Tcp, Transport::Udp}) run_services(t);
}

void write_csv(const std::string& path) {
    std::ofstream out(path);
    out << "section,case,metric,value,unit\n";
    for (const Row& row : g_rows) {
        out << row.section << ',' << row.name << ',' << row.metric << ',' << std::setprecision(10) << row.value << ','
            << row.unit << '\n';
    }
    std::cout << "\nresults written to " << path << " (" << g_rows.size() << " rows)\n";
}

std::map<std::string, std::pair<double, std::string>> read_csv(const std::string& path) {
    std::map<std::string, std::pair<double, std::string>> rows;
    std::ifstream in(path);
    std::string line;
    std::getline(in, line);
    while (std::getline(in, line)) {
        std::vector<std::string> fields;
        std::stringstream stream(line);
        std::string field;
        while (std::getline(stream, field, ',')) fields.push_back(field);
        if (fields.size() != 5) continue;
        rows[fields[0] + "," + fields[1] + "," + fields[2]] = {std::stod(fields[3]), fields[4]};
    }
    return rows;
}

int compare(const std::string& before_path, const std::string& after_path) {
    const auto before = read_csv(before_path);
    const auto after = read_csv(after_path);
    if (before.empty() || after.empty()) {
        std::cerr << "cannot read input files\n";
        return 1;
    }
    std::cout << pad("section,case,metric", 64) << pad("before", 14) << pad("after", 14) << "change\n";
    for (const auto& [key, value] : before) {
        const auto found = after.find(key);
        if (found == after.end()) continue;
        const double old_value = value.first;
        const double new_value = found->second.first;
        const double change = old_value != 0.0 ? 100.0 * (new_value - old_value) / std::fabs(old_value) : 0.0;
        std::cout << pad(key, 64) << pad(fixed(old_value, 2), 14) << pad(fixed(new_value, 2), 14)
                  << (change >= 0 ? "+" : "") << fixed(change, 1) << "% " << value.second << "\n";
    }
    if (g_failures > 0) std::cout << "\n" << g_failures << " integrity or stability check(s) FAILED\n";
    return g_failures > 0 ? 1 : 0;
}

void usage() {
    std::cout << "usage: zephyr_bench [--quick] [--repeat N] [--csv FILE] [--ccd N|none]\n"
                 "         [--filter micro|connect|rtt|throughput|relay|recv|repair|peers|scene|scene-loss|scene-duplex|stress]\n"
                 "       --ccd pins every thread to one CCD (L3 domain), CCD 0 by default\n"
                 "       zephyr_bench --compare BEFORE.csv AFTER.csv\n";
}

}  // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--quick") {
            g_options.quick = true;
        } else if (arg == "--csv" && i + 1 < argc) {
            g_options.csv = argv[++i];
        } else if (arg == "--filter" && i + 1 < argc) {
            g_options.filter = argv[++i];
        } else if (arg == "--repeat" && i + 1 < argc) {
            g_options.repeat = std::max(1, std::stoi(argv[++i]));
        } else if (arg == "--ccd" && i + 1 < argc) {
            const std::string value = argv[++i];
            g_options.ccd = value == "none" ? -1 : std::stoi(value);
        } else if (arg == "--compare" && i + 2 < argc) {
            return compare(argv[i + 1], argv[i + 2]);
        } else {
            usage();
            return arg == "--help" ? 0 : 1;
        }
    }

    const bench_affinity::Pinning pinning = bench_affinity::pin_process_to_ccd(g_options.ccd);
#ifdef _WIN32
    timeBeginPeriod(1);
#endif
    if (!net::initialize()) return 1;

    std::vector<std::string> order;
    std::map<std::string, std::pair<Row, std::vector<double>>> runs;
    for (int run = 0; run < g_options.repeat; ++run) {
        std::cout << "zephyr benchmark" << (g_options.quick ? " (quick)" : "") << ", loopback 127.0.0.1";
        if (g_options.repeat > 1) std::cout << ", run " << run + 1 << "/" << g_options.repeat;
        std::cout << "\n" << pinning.describe() << "\n";
        g_rows.clear();
        record("meta", "affinity", "ccd", pinning.pinned ? pinning.ccd : -1, "index");
        bench_micro();
        bench_connect();
        bench_rtt();
        bench_throughput();
        bench_relay();
        bench_recv();
        bench_repair();
        bench_peers();
        bench_scene();
        bench_stress();
        for (const Row& row : g_rows) {
            const std::string key = row.section + "," + row.name + "," + row.metric;
            auto [it, inserted] = runs.try_emplace(key, row, std::vector<double>{});
            if (inserted) order.push_back(key);
            it->second.second.push_back(row.value);
        }
    }
    g_rows.clear();
    for (const std::string& key : order) {
        auto& [row, values] = runs[key];
        std::sort(values.begin(), values.end());
        row.value = values[values.size() / 2];
        g_rows.push_back(row);
    }
    if (g_options.repeat > 1) std::cout << "\nmedian of " << g_options.repeat << " runs kept for every metric\n";
    if (!g_options.csv.empty()) write_csv(g_options.csv);

#ifdef _WIN32
    timeEndPeriod(1);
#endif
    if (g_failures > 0) std::cout << "\n" << g_failures << " integrity or stability check(s) FAILED\n";
    return g_failures > 0 ? 1 : 0;
}
