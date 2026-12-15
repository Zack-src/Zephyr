#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <numeric>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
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

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

struct Inbox {
    std::mutex mutex;
    std::vector<std::vector<Byte>> messages;
    std::vector<MessageInfo> infos;
    std::vector<std::thread::id> threads;

    void attach(Node& node) {
        node.on_message([this](PeerHandle, std::span<const Byte> data, MessageInfo info) {
            std::lock_guard lock(mutex);
            messages.emplace_back(data.begin(), data.end());
            infos.push_back(info);
            threads.push_back(std::this_thread::get_id());
        });
    }

    std::size_t size() {
        std::lock_guard lock(mutex);
        return messages.size();
    }
};

struct Pair {
    explicit Pair(NodeConfig config = {}, NodeConfig server_config = {}) : client(config), server(server_config) {}

    bool open(Transport transport) {
        std::atomic<bool> client_ready{false};
        std::atomic<bool> server_ready{false};
        client.on_peer_connected([&](PeerHandle) { client_ready = true; });
        server.on_peer_connected([&](PeerHandle peer) {
            to_client = peer;
            server_ready = true;
        });
        if (!server.start() || !client.start()) return false;
        ConnectOptions options;
        options.transport = transport;
        const auto handle = client.connect(loopback(server.port()), options);
        if (!handle) return false;
        to_server = handle.value();
        const bool ready = ztest::wait_until([&] {
            client.poll();
            server.poll();
            return client_ready && server_ready;
        }, std::chrono::seconds(20));
        client.on_peer_connected(nullptr);
        server.on_peer_connected(nullptr);
        return ready;
    }

    Node client;
    Node server;
    PeerHandle to_server;
    PeerHandle to_client;
};

std::vector<Byte> numbered(std::uint32_t value, std::size_t size) {
    std::vector<Byte> out(size);
    for (std::size_t i = 0; i < size; ++i) out[i] = static_cast<Byte>(value * 31 + i);
    store_le32(out.data(), value);
    return out;
}

// Message index of one sending thread: thread, index, then a pattern that is compressible when asked.
std::vector<Byte> tagged(std::uint32_t thread, std::uint32_t index, std::size_t size, bool compressible) {
    std::vector<Byte> out(size);
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = compressible ? static_cast<Byte>("zephyr"[i % 6]) : static_cast<Byte>(thread * 131 + index * 31 + i * 7);
    }
    store_le32(out.data(), thread);
    store_le32(out.data() + 4, index);
    return out;
}

struct Tally {
    explicit Tally(std::size_t threads) : next(threads, 0) {}

    void check(std::span<const Byte> data, std::size_t size_of(std::uint32_t), bool compressible_of(std::uint32_t)) {
        std::lock_guard lock(mutex);
        if (data.size() < 8) {
            ok = false;
            return;
        }
        const std::uint32_t thread = load_le32(data.data());
        const std::uint32_t index = load_le32(data.data() + 4);
        if (thread >= next.size() || index != next[thread]) {
            ok = false;
            return;
        }
        ++next[thread];
        const auto expected = tagged(thread, index, size_of(index), compressible_of(index));
        if (!std::equal(data.begin(), data.end(), expected.begin(), expected.end())) ok = false;
        ++received;
    }

    std::mutex mutex;
    std::vector<std::uint32_t> next;
    std::atomic<std::size_t> received{0};
    bool ok = true;
};

}  // namespace

ZTEST(replay_window_tracks_512_packets) {
    ReplayWindow window;
    for (std::uint64_t s = 0; s < 600; s += 2) window.commit(s);
    ZCHECK(!window.accepts(598));
    ZCHECK(window.accepts(597));
    ZCHECK(window.accepts(101));
    ZCHECK(!window.accepts(88));
    window.commit(5000);
    ZCHECK(!window.accepts(597));
    ZCHECK(window.accepts(4999));
}

ZTEST(buffer_pool_recycles_large_buffers) {
    BufferPool pool(1024);
    { PooledBuffer big = pool.acquire(100000); ZCHECK(big.capacity() >= 100000); }
    ZCHECK_EQ(pool.cached_large(), 1u);
    PooledBuffer again = pool.acquire(90000);
    ZCHECK_EQ(pool.cached_large(), 0u);
}

ZTEST(start_reports_an_occupied_explicit_port_and_retries_random_ports) {
    Node first;
    ZCHECK(first.start());
    NodeConfig config;
    config.port = first.port();
    Node clash(config);
    ZCHECK(!clash.start());

    for (int i = 0; i < 200; ++i) {
        Node node;
        ZCHECK(node.start());
    }
}

ZTEST(udp_fragmented_messages_survive_loss_reliably_and_in_order) {
    NodeConfig lossy;
    lossy.udp_loss_simulation = 0.2;
    Pair pair(lossy, lossy);
    Inbox inbox;
    inbox.attach(pair.server);
    ZCHECK(pair.open(Transport::Udp));

    constexpr std::uint32_t count = 40;
    for (std::uint32_t i = 0; i < count; ++i) {
        ZCHECK(pair.client.send_to(pair.to_server, numbered(i, 12000), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return inbox.size() == count; }, std::chrono::seconds(20)));
    std::lock_guard lock(inbox.mutex);
    for (std::uint32_t i = 0; i < count; ++i) ZCHECK(inbox.messages[i] == numbered(i, 12000));
}

ZTEST(udp_congestion_control_delivers_a_large_transfer_through_heavy_loss_and_cuts_the_window) {
    NodeConfig lossy;
    lossy.udp_loss_simulation = 0.1;  // well above the 2 % the controller tolerates as a clear path
    Pair pair(lossy, lossy);
    Inbox inbox;
    inbox.attach(pair.server);
    ZCHECK(pair.open(Transport::Udp));

    constexpr std::uint32_t count = 120;
    for (std::uint32_t i = 0; i < count; ++i) {
        ZCHECK(pair.client.send_to(pair.to_server, numbered(i, 16000), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return inbox.size() == count; }, std::chrono::seconds(60)));
    {
        std::lock_guard lock(inbox.mutex);
        for (std::uint32_t i = 0; i < count; ++i) ZCHECK(inbox.messages[i] == numbered(i, 16000));
    }
    ZCHECK(pair.client.stats().congestion_events > 0);
}

ZTEST(udp_with_congestion_control_off_the_fixed_window_still_delivers_in_order) {
    NodeConfig fixed;
    fixed.congestion_control = false;
    fixed.udp_loss_simulation = 0.05;
    Pair pair(fixed, fixed);
    Inbox inbox;
    inbox.attach(pair.server);
    ZCHECK(pair.open(Transport::Udp));

    constexpr std::uint32_t count = 120;
    for (std::uint32_t i = 0; i < count; ++i) {
        ZCHECK(pair.client.send_to(pair.to_server, numbered(i, 16000), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return inbox.size() == count; }, std::chrono::seconds(60)));
    std::lock_guard lock(inbox.mutex);
    for (std::uint32_t i = 0; i < count; ++i) ZCHECK(inbox.messages[i] == numbered(i, 16000));
    ZCHECK_EQ(pair.client.stats().congestion_events, 0u);
}

ZTEST(peer_stats_report_the_udp_path_and_stay_zero_on_tcp) {
    {
        Pair pair{};
        Inbox inbox;
        inbox.attach(pair.server);
        ZCHECK(pair.open(Transport::Udp));
        constexpr std::uint32_t count = 200;
        for (std::uint32_t i = 0; i < count; ++i) {
            ZCHECK(pair.client.send_to(pair.to_server, numbered(i, 8000), SendFlags::Reliable));
        }
        ZCHECK(ztest::wait_until([&] { return inbox.size() == count; }, std::chrono::seconds(30)));
        const auto stats = pair.client.peer_stats(pair.to_server);
        ZCHECK(stats.has_value());
        ZCHECK(stats->rtt.count() > 0);
        ZCHECK(stats->min_rtt.count() > 0 && stats->min_rtt <= stats->latest_rtt + std::chrono::milliseconds(1));
        ZCHECK(stats->congestion_window >= 4);
        ZCHECK(stats->delivery_rate > 0);
        ZCHECK(stats->loss_rate >= 0.0 && stats->loss_rate <= 1.0);
        ZCHECK(!pair.client.peer_stats(PeerHandle{987654}).has_value());
    }
    Pair tcp{};
    ZCHECK(tcp.open(Transport::Tcp));
    const auto stats = tcp.client.peer_stats(tcp.to_server);
    ZCHECK(stats.has_value());
    ZCHECK_EQ(stats->congestion_window, 0u);
    ZCHECK_EQ(stats->delivery_rate, 0u);
}

ZTEST(udp_unordered_reliable_delivers_everything_once) {
    NodeConfig lossy;
    lossy.udp_loss_simulation = 0.2;
    Pair pair(lossy, lossy);
    Inbox inbox;
    inbox.attach(pair.server);
    ZCHECK(pair.open(Transport::Udp));

    constexpr std::uint32_t count = 200;
    for (std::uint32_t i = 0; i < count; ++i) {
        ZCHECK(pair.client.send_to(pair.to_server, numbered(i, 64), SendFlags::Reliable | SendFlags::Unordered, 3));
    }
    ZCHECK(ztest::wait_until([&] { return inbox.size() == count; }, std::chrono::seconds(20)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    std::lock_guard lock(inbox.mutex);
    ZCHECK_EQ(inbox.messages.size(), static_cast<std::size_t>(count));
    std::set<std::uint32_t> seen;
    for (std::size_t i = 0; i < inbox.messages.size(); ++i) {
        seen.insert(load_le32(inbox.messages[i].data()));
        ZCHECK_EQ(inbox.infos[i].channel, 3);
        ZCHECK(inbox.infos[i].reliable);
    }
    ZCHECK_EQ(seen.size(), static_cast<std::size_t>(count));
}

ZTEST(udp_sequenced_messages_never_go_backwards) {
    NodeConfig lossy;
    lossy.udp_loss_simulation = 0.3;
    Pair pair(lossy, lossy);
    Inbox inbox;
    inbox.attach(pair.server);
    ZCHECK(pair.open(Transport::Udp));

    for (std::uint32_t i = 0; i < 300; ++i) {
        ZCHECK(pair.client.send_to(pair.to_server, numbered(i, i % 2 ? 4000 : 200), SendFlags::Sequenced, 1));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    std::lock_guard lock(inbox.mutex);
    ZCHECK(!inbox.messages.empty());
    std::uint32_t last = 0;
    for (std::size_t i = 0; i < inbox.messages.size(); ++i) {
        const std::uint32_t value = load_le32(inbox.messages[i].data());
        if (i > 0) ZCHECK(value > last);
        ZCHECK(inbox.messages[i] == numbered(value, value % 2 ? 4000 : 200));
        last = value;
    }
}

ZTEST(manual_dispatch_runs_callbacks_on_the_polling_thread) {
    NodeConfig manual;
    manual.dispatch = DispatchMode::Manual;
    Pair pair({}, manual);
    Inbox inbox;
    inbox.attach(pair.server);
    ZCHECK(pair.open(Transport::Udp));

    ZCHECK(pair.client.send_to(pair.to_server, numbered(1, 100)));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    ZCHECK_EQ(inbox.size(), 0u);
    ZCHECK(ztest::wait_until([&] {
        pair.server.poll();
        return inbox.size() == 1;
    }));
    std::lock_guard lock(inbox.mutex);
    ZCHECK(inbox.threads[0] == std::this_thread::get_id());
}

ZTEST(send_is_not_blocked_by_a_slow_callback) {
    Pair pair;
    std::atomic<bool> inside{false};
    pair.server.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) {
        inside = true;
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        inside = false;
    });
    ZCHECK(pair.open(Transport::Udp));

    ZCHECK(pair.client.send_to(pair.to_server, numbered(1, 10)));
    ZCHECK(ztest::wait_until([&] { return inside.load(); }));
    const auto started = std::chrono::steady_clock::now();
    ZCHECK(pair.server.send_to(pair.to_client, numbered(2, 10)));
    const auto elapsed = std::chrono::steady_clock::now() - started;
    ZCHECK(inside.load());
    ZCHECK(elapsed < std::chrono::milliseconds(50));
}

ZTEST(tcp_flush_and_udp_deferred_sends_are_delivered) {
    Pair tcp;
    Inbox tcp_inbox;
    tcp_inbox.attach(tcp.server);
    ZCHECK(tcp.open(Transport::Tcp));
    for (std::uint32_t i = 0; i < 100; ++i) ZCHECK(tcp.client.send_to(tcp.to_server, numbered(i, 40), SendFlags::Deferred));
    tcp.client.flush();
    ZCHECK(ztest::wait_until([&] { return tcp_inbox.size() == 100; }));

    Pair udp;
    Inbox udp_inbox;
    udp_inbox.attach(udp.server);
    ZCHECK(udp.open(Transport::Udp));
    ZCHECK(udp.client.send_to(udp.to_server, numbered(7, 30000), SendFlags::Deferred));
    ZCHECK(udp.client.send_to(udp.to_server, numbered(8, 30000), SendFlags::Deferred | SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return udp_inbox.size() == 2; }));
    std::lock_guard lock(udp_inbox.mutex);
    ZCHECK(udp_inbox.messages[0] == numbered(7, 30000) || udp_inbox.messages[1] == numbered(7, 30000));
}

ZTEST(reliable_order_survives_the_16_bit_channel_counter_wrap) {
    Pair pair;
    std::mutex mutex;
    std::uint32_t expected = 0;
    bool ordered = true;
    std::atomic<std::uint32_t> received{0};
    pair.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        std::lock_guard lock(mutex);
        if (load_le32(data.data()) != expected) ordered = false;
        ++expected;
        ++received;
    });
    ZCHECK(pair.open(Transport::Udp));

    constexpr std::uint32_t count = 70000;
    std::array<Byte, 8> message{};
    for (std::uint32_t i = 0; i < count; ++i) {
        store_le32(message.data(), i);
        while (pair.client.send_to(pair.to_server, message, SendFlags::Reliable).error() == Error::WouldBlock) {
            std::this_thread::yield();
        }
    }
    ZCHECK(ztest::wait_until([&] { return received.load() == count; }, std::chrono::seconds(30)));
    std::lock_guard lock(mutex);
    ZCHECK(ordered);
}

namespace {

std::size_t tcp_size(std::uint32_t index) { return std::array<std::size_t, 4>{40, 3000, 70000, 9}[index % 4]; }
bool tcp_compressible(std::uint32_t index) { return index % 3 == 0; }

std::size_t udp_size(std::uint32_t index) { return std::array<std::size_t, 3>{40, 1200, 5000}[index % 3]; }
bool udp_compressible(std::uint32_t index) { return index % 5 == 0; }

}  // namespace

// Senders seal outside the node lock: frames from concurrent threads must still reach the stream whole and in
// each thread's order.
ZTEST(tcp_concurrent_senders_keep_each_thread_in_order) {
    Pair pair;
    constexpr std::uint32_t threads = 4;
    constexpr std::uint32_t count = 300;
    Tally tally(threads);
    pair.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        tally.check(data, tcp_size, tcp_compressible);
    });
    ZCHECK(pair.open(Transport::Tcp));

    std::atomic<std::uint32_t> failures{0};
    std::vector<std::thread> senders;
    for (std::uint32_t t = 0; t < threads; ++t) {
        senders.emplace_back([&, t] {
            for (std::uint32_t i = 0; i < count; ++i) {
                const auto message = tagged(t, i, tcp_size(i), tcp_compressible(i));
                SendFlags flags = std::array<SendFlags, 3>{SendFlags::None, SendFlags::LowLatency, SendFlags::Deferred}[i % 3];
                if (tcp_compressible(i)) flags |= SendFlags::Compress;
                for (;;) {
                    const auto sent = pair.client.send_to(pair.to_server, message, flags);
                    if (sent) break;
                    if (sent.error() != Error::WouldBlock) {
                        ++failures;
                        return;
                    }
                    std::this_thread::yield();
                }
            }
        });
    }
    for (auto& sender : senders) sender.join();
    pair.client.flush();
    ZCHECK_EQ(failures.load(), 0u);
    ZCHECK(ztest::wait_until([&] { return tally.received.load() == threads * count; }, std::chrono::seconds(30)));
    std::lock_guard lock(tally.mutex);
    ZCHECK(tally.ok);
}

// Application threads stage reliable sends while the loop thread acknowledges, retransmits and echoes.
ZTEST(udp_concurrent_reliable_senders_with_loss_and_echo) {
    NodeConfig lossy;
    lossy.udp_loss_simulation = 0.05;
    Pair pair(lossy, lossy);
    constexpr std::uint32_t threads = 4;
    constexpr std::uint32_t count = 400;
    Tally at_server(threads);
    Tally at_client(threads);
    pair.server.on_message([&](PeerHandle peer, std::span<const Byte> data, MessageInfo info) {
        at_server.check(data, udp_size, udp_compressible);
        (void)pair.server.send_to(peer, data, SendFlags::Reliable, info.channel);
    });
    pair.client.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        at_client.check(data, udp_size, udp_compressible);
    });
    ZCHECK(pair.open(Transport::Udp));

    std::atomic<std::uint32_t> failures{0};
    std::vector<std::thread> senders;
    for (std::uint32_t t = 0; t < threads; ++t) {
        senders.emplace_back([&, t] {
            for (std::uint32_t i = 0; i < count; ++i) {
                const auto message = tagged(t, i, udp_size(i), udp_compressible(i));
                SendFlags flags = SendFlags::Reliable;
                if (udp_compressible(i)) flags |= SendFlags::Compress;
                if (i % 7 == 0) flags |= SendFlags::Deferred;
                for (;;) {
                    const auto sent = pair.client.send_to(pair.to_server, message, flags, static_cast<std::uint8_t>(t));
                    if (sent) break;
                    if (sent.error() != Error::WouldBlock) {
                        ++failures;
                        return;
                    }
                    std::this_thread::yield();
                }
            }
        });
    }
    for (auto& sender : senders) sender.join();
    pair.client.flush();
    ZCHECK_EQ(failures.load(), 0u);
    ZCHECK(ztest::wait_until([&] { return at_client.received.load() == threads * count; }, std::chrono::seconds(30)));
    std::lock_guard server_lock(at_server.mutex);
    std::lock_guard client_lock(at_client.mutex);
    ZCHECK(at_server.ok);
    ZCHECK(at_client.ok);
}

ZTEST(disconnect_and_stop_while_threads_are_sending) {
    for (const bool disconnect_first : {true, false}) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        Pair pair;
        ZCHECK(pair.open(transport));
        std::atomic<bool> stop{false};
        std::vector<std::thread> senders;
        for (std::uint32_t t = 0; t < 3; ++t) {
            senders.emplace_back([&, t] {
                std::uint32_t i = 0;
                while (!stop) {
                    const SendFlags flags = transport == Transport::Udp && i % 2 ? SendFlags::Reliable : SendFlags::None;
                    (void)pair.client.send_to(pair.to_server, tagged(t, i, i % 2 ? 9000 : 100, false), flags);
                    ++i;
                }
            });
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        if (disconnect_first) {
            pair.client.disconnect(pair.to_server);
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            ZCHECK(!pair.client.send_to(pair.to_server, numbered(1, 10)));
        }
        pair.client.stop();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        ZCHECK(!pair.client.send_to(pair.to_server, numbered(1, 10)));
        stop = true;
        for (auto& sender : senders) sender.join();
    }
    }
}

ZTEST(reliable_channels_are_independent) {
    Pair pair;
    Inbox inbox;
    inbox.attach(pair.server);
    ZCHECK(pair.open(Transport::Udp));
    for (std::uint32_t i = 0; i < 50; ++i) {
        ZCHECK(pair.client.send_to(pair.to_server, numbered(i, 32), SendFlags::Reliable, static_cast<std::uint8_t>(i % 2)));
    }
    ZCHECK(ztest::wait_until([&] { return inbox.size() == 50; }));
    std::lock_guard lock(inbox.mutex);
    std::uint32_t last[2] = {0, 0};
    bool any[2] = {false, false};
    for (std::size_t i = 0; i < inbox.messages.size(); ++i) {
        const std::uint32_t value = load_le32(inbox.messages[i].data());
        const auto channel = inbox.infos[i].channel;
        ZCHECK_EQ(channel, value % 2);
        if (any[channel]) ZCHECK(value > last[channel]);
        any[channel] = true;
        last[channel] = value;
    }
}

namespace {

void exchange_both_ways(Transport transport, NodeConfig client_config, NodeConfig server_config) {
    Pair pair(client_config, server_config);
    Inbox at_server;
    Inbox at_client;
    at_server.attach(pair.server);
    at_client.attach(pair.client);
    ZCHECK(pair.open(transport));

    for (std::uint32_t i = 0; i < 20; ++i) {
        ZCHECK(pair.client.send_to(pair.to_server, numbered(i, 40 + i * 211), SendFlags::Reliable));
        ZCHECK(pair.server.send_to(pair.to_client, numbered(100 + i, 40 + i * 211), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return at_server.size() == 20 && at_client.size() == 20; }));
    std::lock_guard a(at_server.mutex);
    std::lock_guard b(at_client.mutex);
    for (std::uint32_t i = 0; i < 20; ++i) {
        ZCHECK(at_server.messages[i] == numbered(i, 40 + i * 211));
        ZCHECK(at_client.messages[i] == numbered(100 + i, 40 + i * 211));
    }
}

}  // namespace

ZTEST(peers_with_and_without_aes_gcm_interoperate_on_both_transports) {
    NodeConfig chacha_only;
    chacha_only.enable_aes_gcm = false;
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        exchange_both_ways(transport, {}, {});
        exchange_both_ways(transport, chacha_only, {});
        exchange_both_ways(transport, {}, chacha_only);
        exchange_both_ways(transport, chacha_only, chacha_only);
    }
}

ZTEST(small_reliable_messages_are_packed_and_stay_ordered_under_loss) {
    // Heavy loss on the sender keeps the head of the window unacknowledged for a while, so the window fills and the
    // messages queue in the backlog, where they get packed. Loss alone does not guarantee it when the network thread
    // keeps up with the sender (seen under ThreadSanitizer), so the receiver also stalls its network thread once, in
    // the first callback: no acks come back meanwhile and the window surely fills.
    NodeConfig lossy_sender;
    lossy_sender.udp_loss_simulation = 0.5;
    NodeConfig lossy_receiver;
    lossy_receiver.udp_loss_simulation = 0.1;
    Pair pair(lossy_sender, lossy_receiver);
    Inbox inbox;
    std::atomic<bool> stalled{false};
    pair.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo info) {
        if (!stalled.exchange(true)) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        std::lock_guard lock(inbox.mutex);
        inbox.messages.emplace_back(data.begin(), data.end());
        inbox.infos.push_back(info);
    });
    ZCHECK(pair.open(Transport::Udp));

    // Two channels interleaved in bursts, sizes from 0 to 200 bytes, enough to fill the window and queue a backlog.
    constexpr std::uint32_t kCount = 6000;
    for (std::uint32_t i = 0; i < kCount; ++i) {
        const std::uint8_t channel = (i / 50) % 2;
        auto message = numbered(i, 8 + (i * 37) % 193);
        std::size_t guard = 0;
        while (true) {
            const auto sent = pair.client.send_to(pair.to_server, message, SendFlags::Reliable, channel);
            if (sent) break;
            ZCHECK(++guard < 100000);
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        }
    }
    ZCHECK(ztest::wait_until([&] { return inbox.size() == kCount; }, std::chrono::seconds(60)));
    ZCHECK(pair.client.stats().messages_packed > 0);

    // Order is kept per channel.
    std::lock_guard lock(inbox.mutex);
    std::uint32_t last[2] = {0, 0};
    bool seen[2] = {false, false};
    for (std::size_t n = 0; n < inbox.messages.size(); ++n) {
        const std::uint32_t i = load_le32(inbox.messages[n].data());
        ZCHECK(inbox.messages[n] == numbered(i, 8 + (i * 37) % 193));
        const std::uint8_t channel = (i / 50) % 2;
        if (seen[channel]) ZCHECK(i > last[channel]);
        seen[channel] = true;
        last[channel] = i;
    }
}

// Queued sends: the caller only copies; the network thread compresses, frames, seals and sends. Each thread's messages
// keep their order even when it mixes queued, inline and deferred sends.
ZTEST(queued_sends_keep_each_thread_in_order_on_both_transports) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        NodeConfig config;
        config.udp_loss_simulation = transport == Transport::Udp ? 0.05 : 0.0;
        Pair pair(config, config);
        constexpr std::uint32_t threads = 4;
        constexpr std::uint32_t count = 300;
        const auto size_of = transport == Transport::Tcp ? tcp_size : udp_size;
        const auto compressible_of = transport == Transport::Tcp ? tcp_compressible : udp_compressible;
        Tally tally(threads);
        pair.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
            tally.check(data, size_of, compressible_of);
        });
        ZCHECK(pair.open(transport));

        std::atomic<std::uint32_t> failures{0};
        std::vector<std::thread> senders;
        for (std::uint32_t t = 0; t < threads; ++t) {
            senders.emplace_back([&, t] {
                for (std::uint32_t i = 0; i < count; ++i) {
                    const auto message = tagged(t, i, size_of(i), compressible_of(i));
                    SendFlags flags = transport == Transport::Udp ? SendFlags::Reliable : SendFlags::None;
                    if (compressible_of(i)) flags |= SendFlags::Compress;
                    flags |= std::array<SendFlags, 4>{SendFlags::Queued, SendFlags::Inline, SendFlags::Queued,
                                                      SendFlags::Deferred}[i % 4];
                    for (;;) {
                        const auto sent = pair.client.send_to(pair.to_server, message, flags);
                        if (sent) break;
                        if (sent.error() != Error::WouldBlock) {
                            ++failures;
                            return;
                        }
                        std::this_thread::yield();
                    }
                }
            });
        }
        for (auto& sender : senders) sender.join();
        pair.client.flush();
        ZCHECK_EQ(failures.load(), 0u);
        ZCHECK(ztest::wait_until([&] { return tally.received.load() == threads * count; }, std::chrono::seconds(60)));
        {
            std::lock_guard lock(tally.mutex);
            ZCHECK(tally.ok);
        }
        ZCHECK(pair.client.stats().messages_queued > 0);
    }
}

ZTEST(queued_sends_report_a_full_queue_and_reject_bad_requests_at_once) {
    NodeConfig tight;
    tight.max_queued_bytes = 1000;
    Pair pair(tight, {});
    ZCHECK(pair.open(Transport::Udp));

    const std::vector<Byte> big(2000, 7);
    ZCHECK(pair.client.send_to(pair.to_server, big, SendFlags::Queued).error() == Error::WouldBlock);
    const std::vector<Byte> small(100, 7);
    ZCHECK(pair.client.send_to(pair.to_server, small, SendFlags::Queued));
    ZCHECK(pair.client.send_to(PeerHandle{PeerId{9999}}, small, SendFlags::Queued).error() == Error::PeerNotFound);

    NodeConfig huge;
    huge.max_message_size = 500;
    Pair limited(huge, {});
    ZCHECK(limited.open(Transport::Tcp));
    ZCHECK(limited.client.send_to(limited.to_server, big, SendFlags::Queued).error() == Error::MessageTooLarge);
}

// A reliable queued send that reaches a peer whose reliable store is full (16 MiB) used to be dropped by the network
// thread after send_to had returned Ok. It now waits in the queue; the queue fills and send_to says WouldBlock.
ZTEST(queued_reliable_sends_are_never_dropped_when_the_peer_store_is_full) {
    std::mutex mutex;  // before the nodes, whose threads use it until they stop
    std::uint32_t received = 0;
    bool in_order = true;
    std::atomic<int> failures{0};
    NodeConfig config;
    config.network.latency = std::chrono::milliseconds(20);  // slow acks: the store fills faster than it drains
    config.max_queued_bytes = 1024 * 1024;                     // so that queue + store hold less than what is sent
    Pair pair(config, {});
    pair.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        std::lock_guard lock(mutex);
        if (data.size() < 4 || load_le32(data.data()) != received) in_order = false;
        ++received;
    });
    pair.client.on_error([&](const Endpoint&, Error) { ++failures; });
    ZCHECK(pair.open(Transport::Udp));

    constexpr std::uint32_t kCount = 30000;  // 30 MB of 1000 byte messages, about twice the store
    std::uint64_t would_block = 0;
    for (std::uint32_t i = 0; i < kCount; ++i) {
        const auto message = numbered(i, 1000);
        for (;;) {
            const auto sent = pair.client.send_to(pair.to_server, message, SendFlags::Reliable | SendFlags::Queued);
            if (sent) break;
            ZCHECK(sent.error() == Error::WouldBlock);
            ++would_block;
            std::this_thread::sleep_for(std::chrono::microseconds(100));
        }
    }
    ZCHECK(would_block > 0);  // the backpressure reached the caller
    ZCHECK(ztest::wait_until(
        [&] {
            std::lock_guard lock(mutex);
            return received == kCount;
        },
        std::chrono::seconds(60)));
    std::lock_guard lock(mutex);
    ZCHECK(in_order);
    ZCHECK_EQ(failures.load(), 0);
}

// A peer that stopped answering (its reliable store full until the idle timeout) holds up no other peer: its entries
// wait on their own, sends to it are refused, and sends to the others, queued or direct, go through at once.
ZTEST(a_blocked_peer_does_not_hold_up_queued_sends_to_the_others) {
    std::atomic<std::uint32_t> at_live{0};
    Node server;
    Node gone;
    Node live;
    live.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++at_live; });
    std::mutex peers_mutex;
    std::vector<PeerHandle> peers;
    server.on_peer_connected([&](PeerHandle peer) {
        std::lock_guard lock(peers_mutex);
        peers.push_back(peer);
    });
    ZCHECK(server.start());
    ZCHECK(gone.start());
    ZCHECK(live.start());
    ConnectOptions udp;
    udp.transport = Transport::Udp;
    ZCHECK(gone.connect(loopback(server.port()), udp));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(peers_mutex);
        return peers.size() == 1;
    }));
    ZCHECK(live.connect(loopback(server.port()), udp));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(peers_mutex);
        return peers.size() == 2;
    }));
    const PeerHandle to_gone = peers[0];
    const PeerHandle to_live = peers[1];
    gone.set_udp_loss_simulation(1.0);  // never acks again; the server keeps the session until its idle timeout

    // Fill the stopped peer's reliable store (16 MiB) and queue more behind it.
    const std::vector<Byte> chunk(1000, 7);
    std::uint64_t accepted = 0;
    const auto started = std::chrono::steady_clock::now();
    while (std::chrono::steady_clock::now() - started < std::chrono::seconds(10)) {
        const auto sent = server.send_to(to_gone, chunk, SendFlags::Reliable | SendFlags::Queued);
        if (sent) {
            ++accepted;
            continue;
        }
        ZCHECK(sent.error() == Error::WouldBlock);
        if (accepted > 16'000) break;  // past the store: blocked for good
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    ZCHECK(accepted > 16'000);
    ZCHECK(server.send_to(to_gone, chunk, SendFlags::Reliable).error() == Error::WouldBlock);  // direct as well

    for (std::uint32_t i = 0; i < 200; ++i) {
        const auto message = numbered(i, 500);
        ZCHECK(server.send_to(to_live, message, SendFlags::Reliable | (i % 2 ? SendFlags::Queued : SendFlags::Inline)));
    }
    ZCHECK(ztest::wait_until([&] { return at_live.load() == 200; }, std::chrono::seconds(5)));
    server.stop();
    live.stop();
    gone.stop();
}

// The queue and a disconnect or stop race: nothing may crash or hang, and the sender keeps getting clean errors.
ZTEST(queued_sends_survive_disconnect_and_stop) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        Pair pair;
        std::atomic<std::uint32_t> errors{0};
        pair.client.on_error([&](const Endpoint&, Error) { ++errors; });
        ZCHECK(pair.open(transport));

        std::atomic<bool> stop_senders{false};
        std::vector<std::thread> senders;
        for (std::uint32_t t = 0; t < 3; ++t) {
            senders.emplace_back([&, t] {
                std::uint32_t i = 0;
                while (!stop_senders) {
                    const auto message = tagged(t, i, 200 + (i % 7) * 100, false);
                    ++i;
                    (void)pair.client.send_to(pair.to_server, message, SendFlags::Queued);
                }
            });
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        pair.client.disconnect(pair.to_server);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        pair.client.stop();
        stop_senders = true;
        for (auto& sender : senders) sender.join();
    }
}

// Auto mode sends small messages directly and large ones through the queue; a direct message must never overtake a
// queued one sent earlier by the same thread.
ZTEST(auto_send_mode_keeps_order_between_inline_and_queued_messages) {
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        NodeConfig config;
        config.send_mode = SendMode::Auto;
        config.queue_threshold = 300;
        config.spin_before_sleep = std::chrono::microseconds(50);
        Pair pair(config, {});
        Inbox inbox;
        inbox.attach(pair.server);
        ZCHECK(pair.open(transport));

        constexpr std::uint32_t kCount = 400;
        const SendFlags flags = transport == Transport::Udp ? SendFlags::Reliable : SendFlags::None;
        for (std::uint32_t i = 0; i < kCount; ++i) {
            const auto message = numbered(i, i % 3 == 0 ? 900 : 40);  // 900 B is queued, 40 B is inline
            while (pair.client.send_to(pair.to_server, message, flags).error() == Error::WouldBlock) {
                std::this_thread::yield();
            }
        }
        pair.client.flush();
        ZCHECK(ztest::wait_until([&] { return inbox.size() == kCount; }, std::chrono::seconds(30)));
        std::lock_guard lock(inbox.mutex);
        for (std::uint32_t i = 0; i < kCount; ++i) {
            ZCHECK(inbox.messages[i] == numbered(i, i % 3 == 0 ? 900 : 40));
        }
        ZCHECK(pair.client.stats().messages_queued >= kCount / 3);
    }
}

// D2: a queued send and the peer and statistics queries use the peer directory and atomic counters, not the node lock.
// The server's authentication callback runs on its network thread under that lock; while it blocks, they must
// still return at once.
ZTEST(queued_send_and_queries_do_not_wait_for_the_node_lock) {
    std::mutex gate_mutex;
    std::condition_variable gate;
    bool hold = false;
    bool entered = false;
    bool released = false;
    NodeConfig server_config;
    Pair pair({}, server_config);
    pair.server.on_authenticate([&](const PublicKey&, const Endpoint&) {
        std::unique_lock lock(gate_mutex);
        if (!hold) return true;
        entered = true;
        gate.notify_all();
        gate.wait_for(lock, std::chrono::seconds(5), [&] { return released; });
        return true;
    });
    Inbox inbox;
    inbox.attach(pair.client);
    ZCHECK(pair.open(Transport::Udp));

    {
        std::lock_guard lock(gate_mutex);
        hold = true;
    }
    Node late;
    ZCHECK(late.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    ZCHECK(late.connect(loopback(pair.server.port()), options));
    {
        std::unique_lock lock(gate_mutex);
        ZCHECK(gate.wait_for(lock, std::chrono::seconds(10), [&] { return entered; }));
    }

    const auto started = std::chrono::steady_clock::now();
    const std::vector<Byte> message = numbered(7, 3000);
    ZCHECK(pair.server.send_to(pair.to_client, message, SendFlags::Queued | SendFlags::Reliable));
    ZCHECK(pair.server.stats().messages_queued == 1);
    ZCHECK(pair.server.peers().size() == 1);
    ZCHECK(pair.server.remote_endpoint(pair.to_client));
    ZCHECK(pair.server.peer_identity(pair.to_client).value() == pair.client.public_key());
    ZCHECK(pair.server.send_to(PeerHandle{PeerId{9999}}, message, SendFlags::Queued).error() == Error::PeerNotFound);
    const auto elapsed = std::chrono::steady_clock::now() - started;
    {
        std::lock_guard lock(gate_mutex);
        released = true;
    }
    gate.notify_all();
    ZCHECK(elapsed < std::chrono::seconds(2));

    // The message waited in the queue behind the blocked network thread, and goes out once it is free.
    ZCHECK(ztest::wait_until([&] { return inbox.size() == 1; }));
    std::lock_guard lock(inbox.mutex);
    ZCHECK(inbox.messages[0] == message);
}

// Peers come and go while threads send queued messages to whoever is listed and read the statistics and peer
// state. Errors must stay the documented ones, counters never go backwards, and every connection is matched by a
// disconnection once everything has stopped.
ZTEST(queued_sends_and_queries_race_with_connect_and_disconnect) {
    Node server;
    std::mutex events_mutex;
    std::set<std::uint64_t> connected;
    std::set<std::uint64_t> disconnected;
    std::atomic<std::uint32_t> unexpected{0};
    server.on_peer_connected([&](PeerHandle peer) {
        std::lock_guard lock(events_mutex);
        if (!connected.insert(peer.id.value).second) ++unexpected;
    });
    server.on_peer_disconnected([&](PeerHandle peer, Error) {
        std::lock_guard lock(events_mutex);
        if (!connected.contains(peer.id.value) || !disconnected.insert(peer.id.value).second) ++unexpected;
    });
    server.on_error([&](const Endpoint&, Error error) {
        if (error != Error::PeerNotFound && error != Error::PeerNotReady && error != Error::WouldBlock) ++unexpected;
    });
    ZCHECK(server.start());

    std::atomic<bool> done{false};
    std::vector<std::thread> workers;
    for (std::uint32_t t = 0; t < 3; ++t) {
        workers.emplace_back([&, t] {
            NodeStats last{};
            std::uint32_t i = 0;
            while (!done) {
                for (const PeerHandle peer : server.peers()) {
                    const auto message = tagged(t, i, 100 + (i % 5) * 700, false);
                    ++i;
                    const auto sent = server.send_to(peer, message, SendFlags::Queued | SendFlags::Reliable);
                    if (!sent && sent.error() != Error::PeerNotFound && sent.error() != Error::PeerNotReady &&
                        sent.error() != Error::WouldBlock) {
                        ++unexpected;
                    }
                    const auto identity = server.peer_identity(peer);
                    if (!identity && identity.error() != Error::PeerNotFound && identity.error() != Error::PeerNotReady) {
                        ++unexpected;
                    }
                    (void)server.remote_endpoint(peer);
                }
                const NodeStats now = server.stats();
                if (now.messages_queued < last.messages_queued || now.datagrams_sent < last.datagrams_sent ||
                    now.datagrams_received < last.datagrams_received || now.messages_delivered < last.messages_delivered) {
                    ++unexpected;
                }
                last = now;
                std::this_thread::yield();
            }
        });
    }

    std::atomic<std::uint64_t> echoed{0};
    for (std::uint32_t round = 0; round < 12; ++round) {
        Node client;
        client.on_message([&](PeerHandle, std::span<const Byte>, MessageInfo) { ++echoed; });
        ZCHECK(client.start());
        ConnectOptions options;
        options.transport = round % 2 == 0 ? Transport::Udp : Transport::Tcp;
        const auto handle = client.connect(loopback(server.port()), options);
        ZCHECK(handle);
        if (round % 3 == 0) {
            // Leave while the handshake may still be running.
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        } else {
            const std::uint64_t before = echoed.load();
            ZCHECK(ztest::wait_until([&] { return echoed.load() > before; }, std::chrono::seconds(20)));
        }
        if (round % 2 == 0) client.disconnect(handle.value());
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        client.stop();
    }
    done = true;
    for (auto& worker : workers) worker.join();

    ZCHECK(ztest::wait_until([&] { return server.peers().empty(); }, std::chrono::seconds(40)));
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(events_mutex);
        return connected == disconnected;
    }, std::chrono::seconds(40)));
    server.stop();
    ZCHECK_EQ(unexpected.load(), 0u);
    ZCHECK(echoed.load() > 0);
    ZCHECK(server.stats().messages_queued > 0);
}

// Reliability under deterministic loss and reordering (workstream E). A relay on 127.0.0.1 sits between a client and a
// server and decides the fate of each datagram from its kind and its rank, so a test can drop exactly the datagram it
// is about. POSIX sockets only: these tests are not built on Windows.
#ifndef _WIN32
namespace {

class Relay {
public:
    enum class Action { Forward, Drop, Hold };

    struct Packet {
        bool to_server = false;
        PacketKind kind = PacketKind::Data;
        std::uint8_t flags = 0;
        std::uint64_t sequence = 0;  // the packet number
        std::size_t size = 0;
        // Rank among the reliable data datagrams, or the standalone acks, of the same direction; npos otherwise.
        std::size_t reliable = std::string::npos;
        std::size_t ack = std::string::npos;
    };
    using Rule = std::function<Action(const Packet&)>;

    Relay(std::uint16_t server_port, Rule rule) : rule_(std::move(rule)) {
        fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in local = address(0);
        ::bind(fd_, reinterpret_cast<const sockaddr*>(&local), sizeof(local));
        socklen_t length = sizeof(local);
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&local), &length);
        port_ = ntohs(local.sin_port);
        server_ = address(server_port);
        thread_ = std::thread([this] { run(); });
    }
    ~Relay() {
        stop_ = true;
        thread_.join();
        ::close(fd_);
    }
    Relay(const Relay&) = delete;
    Relay& operator=(const Relay&) = delete;

    std::uint16_t port() const noexcept { return port_; }
    std::size_t dropped() const noexcept { return dropped_.load(); }

private:
    static sockaddr_in address(std::uint16_t port) {
        sockaddr_in out{};
        out.sin_family = AF_INET;
        out.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        out.sin_port = htons(port);
        return out;
    }

    void forward(const std::vector<Byte>& bytes, const sockaddr_in& to) {
        ::sendto(fd_, bytes.data(), bytes.size(), 0, reinterpret_cast<const sockaddr*>(&to), sizeof(to));
    }

    void run() {
        std::array<std::size_t, 2> reliable{};
        std::array<std::size_t, 2> acks{};
        std::array<std::optional<std::vector<Byte>>, 2> held;
        std::optional<sockaddr_in> client;
        std::vector<Byte> buffer(65536);
        while (!stop_) {
            pollfd entry{fd_, POLLIN, 0};
            if (::poll(&entry, 1, 10) <= 0) continue;
            sockaddr_in from{};
            socklen_t length = sizeof(from);
            const auto got = ::recvfrom(fd_, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&from), &length);
            if (got <= 0) continue;
            const bool to_server = from.sin_port != server_.sin_port;
            if (to_server) {
                client = from;
            } else if (!client) {
                continue;
            }
            const std::size_t direction = to_server ? 0 : 1;
            std::vector<Byte> bytes(buffer.begin(), buffer.begin() + got);

            Packet packet;
            packet.to_server = to_server;
            packet.size = bytes.size();
            if (const auto header = decode_header(BufferView(bytes.data(), bytes.size()))) {
                packet.kind = header->kind;
                packet.flags = header->flags;
                packet.sequence = header->sequence;
                if (header->kind == PacketKind::Data && (header->flags & header_flags::kReliable) != 0) {
                    packet.reliable = reliable[direction]++;
                } else if (header->kind == PacketKind::Ack) {
                    packet.ack = acks[direction]++;
                }
            }
            const sockaddr_in to = to_server ? server_ : *client;
            switch (rule_(packet)) {
                case Action::Drop:
                    ++dropped_;
                    continue;
                case Action::Hold:
                    if (held[direction]) forward(*held[direction], to);
                    held[direction] = std::move(bytes);
                    continue;
                case Action::Forward:
                    forward(bytes, to);
                    if (held[direction]) {
                        forward(*held[direction], to);
                        held[direction].reset();
                    }
                    continue;
            }
        }
    }

    Rule rule_;
    int fd_ = -1;
    std::uint16_t port_ = 0;
    sockaddr_in server_{};
    std::atomic<bool> stop_{false};
    std::atomic<std::size_t> dropped_{0};
    std::thread thread_;
};

// A client connected to a server through a relay.
// These tests count datagrams and acks for a given packing, which depends on the datagram size: they run with the
// fixed size of 1400 bytes (path MTU discovery has its own tests in test_mtu.cpp).
NodeConfig fixed_datagram(NodeConfig config) {
    config.mtu_discovery = false;
    return config;
}

struct RelayLink {
    explicit RelayLink(Relay::Rule relay_rule, NodeConfig client_config = {}, NodeConfig server_config = {})
        : rule(std::move(relay_rule)), client(fixed_datagram(client_config)), server(fixed_datagram(server_config)) {}
    ~RelayLink() {
        client.stop();
        server.stop();
    }

    bool open() {
        std::atomic<bool> client_ready{false};
        std::atomic<bool> server_ready{false};
        client.on_peer_connected([&](PeerHandle) { client_ready = true; });
        server.on_peer_connected([&](PeerHandle) { server_ready = true; });
        if (!server.start() || !client.start()) return false;
        relay = std::make_unique<Relay>(server.port(), rule);
        ConnectOptions options;
        options.transport = Transport::Udp;
        const auto handle = client.connect(loopback(relay->port()), options);
        if (!handle) return false;
        to_server = handle.value();
        const bool ready = ztest::wait_until([&] { return client_ready && server_ready; }, std::chrono::seconds(20));
        client.on_peer_connected(nullptr);
        server.on_peer_connected(nullptr);
        // Let both network threads settle into a long sleep, as between two frames of an application.
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        return ready;
    }

    Relay::Rule rule;
    std::unique_ptr<Relay> relay;
    Node client;
    Node server;
    PeerHandle to_server;
};

bool in_order(Inbox& inbox, std::uint32_t count, std::size_t size) {
    std::lock_guard lock(inbox.mutex);
    if (inbox.messages.size() != count) return false;
    for (std::uint32_t i = 0; i < count; ++i) {
        if (inbox.messages[i] != numbered(i, size)) return false;
    }
    return true;
}

}  // namespace

ZTEST(udp_lost_last_datagram_of_a_burst_is_resent_by_a_tail_probe) {
    RelayLink link([](const Relay::Packet& p) {
        return p.to_server && p.reliable == 3 ? Relay::Action::Drop : Relay::Action::Forward;
    });
    Inbox inbox;
    inbox.attach(link.server);
    ZCHECK(link.open());

    for (std::uint32_t i = 0; i < 4; ++i) ZCHECK(link.client.send_to(link.to_server, numbered(i, 100), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return inbox.size() == 4; }));
    ZCHECK(in_order(inbox, 4, 100));
    ZCHECK_EQ(link.relay->dropped(), 1u);
    // Nothing was sent after the lost datagram, so only a probe can resend it, and the first probe is a tail probe.
    const NodeStats stats = link.client.stats();
    ZCHECK(stats.tail_probes >= 1);
    ZCHECK(stats.retransmissions >= 1);
}

ZTEST(udp_loss_is_repaired_when_the_sender_hears_nothing_after_a_burst) {
    // The last datagram and the only ack of the burst are lost. The client's network thread fell asleep before the
    // burst with nothing in flight, so its own probe timer is the only way out: the send must have armed it.
    RelayLink link([](const Relay::Packet& p) {
        if (p.to_server && p.reliable == 2) return Relay::Action::Drop;
        if (!p.to_server && p.ack == 0) return Relay::Action::Drop;
        return Relay::Action::Forward;
    });
    Inbox inbox;
    inbox.attach(link.server);
    ZCHECK(link.open());

    const auto started = std::chrono::steady_clock::now();
    for (std::uint32_t i = 0; i < 3; ++i) ZCHECK(link.client.send_to(link.to_server, numbered(i, 100), SendFlags::Reliable));
    // Without the timer, the repair waits for the 5 s keepalive.
    ZCHECK(ztest::wait_until([&] { return inbox.size() == 3; }, std::chrono::seconds(3)));
    ZCHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(3));
    ZCHECK(in_order(inbox, 3, 100));
    ZCHECK(link.client.stats().tail_probes >= 1);
}

ZTEST(udp_hole_is_repaired_by_loss_detection_without_a_probe) {
    // Only one datagram follows the lost one, so the packet threshold (3) is not met: the time threshold must resend
    // it, from the loss timer, without waiting for another ack.
    RelayLink link([](const Relay::Packet& p) {
        return p.to_server && p.reliable == 0 ? Relay::Action::Drop : Relay::Action::Forward;
    });
    Inbox inbox;
    inbox.attach(link.server);
    ZCHECK(link.open());

    for (std::uint32_t i = 0; i < 2; ++i) ZCHECK(link.client.send_to(link.to_server, numbered(i, 100), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return inbox.size() == 2; }));
    ZCHECK(in_order(inbox, 2, 100));
    ZCHECK(link.client.stats().fast_retransmissions >= 1);
}

ZTEST(udp_burst_behind_a_hole_is_acknowledged_once_per_receive_batch) {
    // The server's network thread stalls in its first callback, so the burst that follows queues up in its socket and
    // is read as one batch. The first datagram of the burst is lost: every other one is out of order and asks for an
    // immediate ack, which used to mean one ack per datagram.
    RelayLink link([](const Relay::Packet& p) {
        return p.to_server && p.reliable == 1 ? Relay::Action::Drop : Relay::Action::Forward;
    });
    std::atomic<bool> stalled{false};
    Inbox inbox;
    link.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        if (!stalled.exchange(true)) std::this_thread::sleep_for(std::chrono::milliseconds(150));
        std::lock_guard lock(inbox.mutex);
        inbox.messages.emplace_back(data.begin(), data.end());
    });
    ZCHECK(link.open());

    const std::uint64_t acks_before = link.server.stats().acks_sent;
    ZCHECK(link.client.send_to(link.to_server, numbered(0, 100), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return stalled.load(); }));
    constexpr std::uint32_t count = 65;
    for (std::uint32_t i = 1; i < count; ++i) {
        ZCHECK(link.client.send_to(link.to_server, numbered(i, 100), SendFlags::Reliable));
    }
    ZCHECK(ztest::wait_until([&] { return inbox.size() == count; }));
    ZCHECK(in_order(inbox, count, 100));
    const std::uint64_t acks = link.server.stats().acks_sent - acks_before;
    ZCHECK(acks >= 1);
    // One ack per receive batch, not one per datagram (that was 64). The datagrams of the burst are not always all in
    // the socket when the stalled thread reads, so a few batches are normal: less than half of the datagrams.
    ZCHECK(acks <= count / 2);
}

ZTEST(udp_reliable_delivery_survives_a_fixed_pattern_of_loss_and_reordering) {
    // Every 11th reliable datagram to the server is dropped, every 7th is overtaken by the next one, and every 5th
    // standalone ack back is dropped. Enough messages to wrap the window ring many times and fill the backlog.
    RelayLink link([](const Relay::Packet& p) {
        if (p.to_server && p.reliable != std::string::npos) {
            if (p.reliable % 11 == 3) return Relay::Action::Drop;
            if (p.reliable % 7 == 5) return Relay::Action::Hold;
        }
        if (!p.to_server && p.ack != std::string::npos && p.ack % 5 == 2) return Relay::Action::Drop;
        return Relay::Action::Forward;
    });
    std::mutex mutex;
    std::vector<std::uint32_t> ordered;
    std::vector<std::uint32_t> unordered;
    bool intact = true;
    const auto size_of = [](std::uint32_t i) -> std::size_t { return i % 97 == 0 ? 3000 : 8 + (i * 37) % 300; };
    link.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo info) {
        std::lock_guard lock(mutex);
        const std::uint32_t value = data.size() >= 4 ? load_le32(data.data()) : 0xFFFFFFFF;
        const auto expected = numbered(value, size_of(value));
        if (!std::equal(data.begin(), data.end(), expected.begin(), expected.end())) intact = false;
        (info.channel == 2 ? ordered : unordered).push_back(value);
    });
    ZCHECK(link.open());

    constexpr std::uint32_t count = 3000;
    std::uint32_t sent_unordered = 0;
    for (std::uint32_t i = 0; i < count; ++i) {
        const bool loose = i % 5 == 4;
        const SendFlags flags = loose ? SendFlags::Reliable | SendFlags::Unordered : SendFlags::Reliable;
        while (true) {
            const auto result = link.client.send_to(link.to_server, numbered(i, size_of(i)), flags, loose ? 4 : 2);
            if (result) break;
            ZCHECK(result.error() == Error::WouldBlock);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (loose) ++sent_unordered;
    }
    ZCHECK(ztest::wait_until([&] {
        std::lock_guard lock(mutex);
        return ordered.size() + unordered.size() >= count;
    }, std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    std::lock_guard lock(mutex);
    ZCHECK(intact);
    ZCHECK_EQ(ordered.size() + unordered.size(), static_cast<std::size_t>(count));
    ZCHECK_EQ(unordered.size(), static_cast<std::size_t>(sent_unordered));
    for (std::size_t k = 1; k < ordered.size(); ++k) ZCHECK(ordered[k] > ordered[k - 1]);
    std::set<std::uint32_t> loose(unordered.begin(), unordered.end());
    ZCHECK_EQ(loose.size(), unordered.size());
    ZCHECK(link.relay->dropped() > 0);
}

ZTEST(udp_sender_backs_off_and_times_out_when_nothing_comes_back) {
    std::atomic<bool> blackhole{false};
    NodeConfig client_config;
    client_config.idle_timeout = std::chrono::milliseconds(1000);
    RelayLink link([&](const Relay::Packet&) { return blackhole ? Relay::Action::Drop : Relay::Action::Forward; },
                   client_config);
    std::atomic<int> timeouts{0};
    link.client.on_peer_disconnected([&](PeerHandle, Error error) {
        if (error == Error::Timeout) ++timeouts;
    });
    ZCHECK(link.open());

    blackhole = true;
    ZCHECK(link.client.send_to(link.to_server, numbered(0, 100), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return timeouts.load() == 1; }, std::chrono::seconds(5)));
    // Probe timeouts double: about 25 probes fit in one second, against one every millisecond without backoff.
    const NodeStats stats = link.client.stats();
    ZCHECK(stats.retransmissions >= 3);
    ZCHECK(stats.retransmissions <= 60);
    ZCHECK_EQ(stats.tail_probes, 1u);
}

// Packets of several frames (phase 2, protocol 5). To make packing deterministic, the client's network thread is held
// inside a callback while the application stages Deferred or Queued messages; flush() then closes and sends the
// packets from the application thread, exactly as the loop would have.
namespace {

class LoopStall {
public:
    explicit LoopStall(RelayLink& link) : link_(link) {
        link_.client.on_message([this](PeerHandle, std::span<const Byte>, MessageInfo) {
            inside_ = true;
            while (!released_) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            inside_ = false;
        });
    }
    ~LoopStall() {
        release();
        link_.client.on_message(nullptr);
    }
    LoopStall(const LoopStall&) = delete;
    LoopStall& operator=(const LoopStall&) = delete;

    // The server sends one unreliable message to the client; its callback holds the client's network thread.
    bool hold() {
        released_ = false;
        const auto peers = link_.server.peers();
        if (peers.empty() || !link_.server.send_to(peers.front(), std::vector<Byte>(4, 1))) return false;
        return ztest::wait_until([&] { return inside_.load(); });
    }
    void release() {
        released_ = true;
        ztest::wait_until([&] { return !inside_.load(); });
    }

private:
    RelayLink& link_;
    std::atomic<bool> inside_{false};
    std::atomic<bool> released_{true};
};

// Every message of one channel arrived once, in order, intact. value: index of the message in the order sent.
struct ChannelLog {
    std::mutex mutex;
    std::map<std::uint8_t, std::vector<std::uint32_t>> by_channel;
    std::vector<MessageInfo> infos;
    bool intact = true;

    void attach(Node& node, std::size_t (*size_of)(std::uint32_t)) {
        node.on_message([this, size_of](PeerHandle, std::span<const Byte> data, MessageInfo info) {
            std::lock_guard lock(mutex);
            const std::uint32_t value = data.size() >= 4 ? load_le32(data.data()) : 0xFFFFFFFF;
            const auto expected = numbered(value, size_of(value));
            if (!std::equal(data.begin(), data.end(), expected.begin(), expected.end())) intact = false;
            by_channel[info.channel].push_back(value);
            infos.push_back(info);
        });
    }
    std::size_t size() {
        std::lock_guard lock(mutex);
        std::size_t total = 0;
        for (const auto& [channel, values] : by_channel) total += values.size();
        return total;
    }
};

std::size_t burst_size(std::uint32_t i) { return i % 7 == 3 ? 5000 : 100; }

}  // namespace

ZTEST(udp_messages_that_fill_a_packet_are_not_fragmented) {
    // 1,360 B (a scene message of 42 objects) fitted one datagram in protocol 4; with a frame header it fits only
    // without its length field. Reliable or not, it must still take one packet, and arrive whole after a loss. Sizes
    // just above a full fragment piece (1,350 B) are covered too: they were once cut to it. The client's network
    // thread is held while sending, so the packet count is only that of the sends (no probe, no ack).
    std::atomic<bool> drop_first{true};
    Inbox inbox;
    RelayLink link([&](const Relay::Packet& p) {
        if (p.to_server && p.reliable != std::string::npos && drop_first.exchange(false)) return Relay::Action::Drop;
        return Relay::Action::Forward;
    });
    inbox.attach(link.server);
    ZCHECK(link.open());
    LoopStall stall(link);
    ZCHECK(stall.hold());

    constexpr std::array<std::size_t, 5> kSizes{1351, 1355, 1358, 1359, 1360};
    const std::array<SendFlags, 4> kinds{SendFlags::Reliable, SendFlags::Reliable | SendFlags::Unordered,
                                         SendFlags::Sequenced, SendFlags::None};
    for (std::uint32_t i = 0; i < kinds.size(); ++i) {
        for (const std::size_t size : kSizes) {
            const NodeStats before = link.client.stats();
            ZCHECK(link.client.send_to(link.to_server, numbered(i, size), kinds[i], static_cast<std::uint8_t>(i)));
            ZCHECK_EQ(link.client.stats().datagrams_sent - before.datagrams_sent, 1u);
        }
    }
    stall.release();
    // The first reliable one was dropped and resent; every message arrives whole.
    ZCHECK(ztest::wait_until([&] { return inbox.size() == kSizes.size() * kinds.size(); }));
    std::lock_guard lock(inbox.mutex);
    for (const auto& message : inbox.messages) {
        const std::uint32_t i = load_le32(message.data());
        ZCHECK(message == numbered(i, message.size()));
        ZCHECK(std::find(kSizes.begin(), kSizes.end(), message.size()) != kSizes.end());
    }
    ZCHECK_EQ(link.relay->dropped(), 1u);
}

ZTEST(udp_deferred_messages_and_fragments_share_packets_and_survive_loss) {
    // Phase 1 checks the packing, phase 2 drops the first and the third packet of the burst: each carries several
    // frames, among them pieces of the fragmented message, and their pieces must come back in new packets.
    std::atomic<bool> lossy{false};
    std::atomic<std::size_t> lossy_rank{0};
    ChannelLog log;
    RelayLink link([&](const Relay::Packet& p) {
        if (!lossy || !p.to_server || p.reliable == std::string::npos) return Relay::Action::Forward;
        const std::size_t rank = lossy_rank++;
        return rank == 0 || rank == 2 ? Relay::Action::Drop : Relay::Action::Forward;
    });
    log.attach(link.server, burst_size);
    ZCHECK(link.open());
    LoopStall stall(link);

    // Per burst: 3 small messages, one of 5,000 B, 3 small ones. One message per datagram, this took 10 datagrams.
    // Packed: [3 small + head of the large one], [piece], [piece], [last piece], [3 small].
    const auto burst = [&](std::uint32_t first) {
        ZCHECK(stall.hold());
        const NodeStats before = link.client.stats();
        for (std::uint32_t i = first; i < first + 7; ++i) {
            ZCHECK(link.client.send_to(link.to_server, numbered(i, burst_size(i)), SendFlags::Reliable | SendFlags::Deferred, 1));
        }
        link.client.flush();
        const NodeStats after = link.client.stats();
        stall.release();
        ZCHECK_EQ(after.datagrams_sent - before.datagrams_sent, 5u);
        ZCHECK_EQ(after.messages_packed - before.messages_packed, 5u);
    };

    burst(0);
    ZCHECK(ztest::wait_until([&] { return log.size() == 7; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    const NodeStats clean = link.client.stats();

    lossy = true;
    burst(7);
    ZCHECK(ztest::wait_until([&] { return log.size() == 14; }));
    ZCHECK_EQ(link.relay->dropped(), 2u);
    const NodeStats repaired = link.client.stats();
    ZCHECK(repaired.fast_retransmissions + repaired.retransmissions > clean.fast_retransmissions + clean.retransmissions);

    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    std::lock_guard lock(log.mutex);
    ZCHECK(log.intact);
    std::vector<std::uint32_t> expected(14);
    std::iota(expected.begin(), expected.end(), 0u);
    ZCHECK(log.by_channel[1] == expected);
}

ZTEST(udp_queued_messages_of_all_kinds_share_packets_and_keep_their_semantics) {
    // Ordered and unordered reliable, sequenced and plain unreliable messages, small and fragmented, queued while the
    // network thread is held: flush() sends them in a few packets of mixed frames.
    ChannelLog log;
    RelayLink link([](const Relay::Packet&) { return Relay::Action::Forward; });
    const auto size_of = [](std::uint32_t i) -> std::size_t { return i % 50 == 17 ? 3000 : 20 + (i * 13) % 60; };
    log.attach(link.server, size_of);
    ZCHECK(link.open());
    LoopStall stall(link);

    // Channel = kind: 1 ordered, 2 unordered, 3 sequenced, 4 unreliable.
    const auto flags_of = [](std::uint32_t i) {
        return std::array<SendFlags, 4>{SendFlags::Reliable, SendFlags::Reliable | SendFlags::Unordered,
                                        SendFlags::Sequenced, SendFlags::None}[i % 4];
    };
    constexpr std::uint32_t kCount = 800;
    std::size_t bytes = 0;
    ZCHECK(stall.hold());
    const NodeStats before = link.client.stats();
    for (std::uint32_t i = 0; i < kCount; ++i) {
        ZCHECK(link.client.send_to(link.to_server, numbered(i, size_of(i)), flags_of(i) | SendFlags::Queued,
                                   static_cast<std::uint8_t>(1 + i % 4)));
        bytes += size_of(i);
    }
    link.client.flush();
    stall.release();

    ZCHECK(ztest::wait_until([&] { return log.size() == kCount; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    // One message per datagram, this took more than 800 datagrams. Packets are closed at the end of each group of 64
    // queued entries, and a piece is not cut below kMinHeadPiece, so some room is left here and there. The count is
    // taken once everything went out: the reliable messages beyond the first window only leave as acks come back,
    // which the held network thread could not process at flush() time.
    const NodeStats after = link.client.stats();
    const std::size_t packets = after.datagrams_sent - before.datagrams_sent;
    ZCHECK(packets <= bytes / 1000 + kCount / 64 + 4);
    ZCHECK(after.messages_packed - before.messages_packed >= kCount - packets);
    ZCHECK_EQ(log.size(), static_cast<std::size_t>(kCount));
    std::lock_guard lock(log.mutex);
    ZCHECK(log.intact);
    // Nothing was lost or reordered on the way, so every kind arrives whole and, but for unordered, in order.
    for (std::uint8_t channel = 1; channel <= 4; ++channel) {
        std::vector<std::uint32_t> expected;
        for (std::uint32_t i = 0; i < kCount; ++i) {
            if (1 + i % 4 == channel) expected.push_back(i);
        }
        std::vector<std::uint32_t> got = log.by_channel[channel];
        if (channel == 2) std::sort(got.begin(), got.end());
        ZCHECK(got == expected);
    }
    for (const MessageInfo& info : log.infos) ZCHECK(info.reliable == (info.channel <= 2));
}

ZTEST(udp_lost_unreliable_packets_leave_gaps_that_resend_no_reliable_packet) {
    // Every packet that carries no reliable frame is dropped, so the receiver sees a gap before each reliable packet
    // and acks with many ranges. The server's network thread stalls in its first callback while a burst queues up
    // behind it, and the first reliable packet of the burst is lost: the rest is read in one batch that delivers
    // nothing and holds far more gaps than an ack frame has ranges. The sender must still learn of every reliable
    // packet that arrived: only the lost one is declared lost. Probes resend message 0 while the server stalls; their
    // packets are told apart from those of the burst by their size.
    std::atomic<std::size_t> first_size{0};
    std::atomic<bool> hole{false};
    Inbox inbox;
    std::atomic<bool> stalled{false};
    RelayLink link([&](const Relay::Packet& p) {
        if (!p.to_server) return Relay::Action::Forward;
        if (p.kind == PacketKind::Data && (p.flags & header_flags::kReliable) == 0) return Relay::Action::Drop;
        if (p.reliable == 0) first_size = p.size;
        if (p.reliable != std::string::npos && p.size != first_size && !hole.exchange(true)) return Relay::Action::Drop;
        return Relay::Action::Forward;
    });
    link.server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        if (!stalled.exchange(true)) std::this_thread::sleep_for(std::chrono::milliseconds(150));
        std::lock_guard lock(inbox.mutex);
        inbox.messages.emplace_back(data.begin(), data.end());
    });
    ZCHECK(link.open());

    const auto size_of = [](std::uint32_t i) -> std::size_t { return i == 0 ? 200 : 60; };
    ZCHECK(link.client.send_to(link.to_server, numbered(0, size_of(0)), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return stalled.load(); }));
    constexpr std::uint32_t kCount = 129;
    for (std::uint32_t i = 1; i < kCount; ++i) {
        const SendFlags flags = i % 2 == 1 ? SendFlags::None : SendFlags::Reliable;
        ZCHECK(link.client.send_to(link.to_server, numbered(i, size_of(i)), flags));
    }
    constexpr std::size_t kReliable = kCount / 2 + 1;  // message 0, then every even one
    ZCHECK(ztest::wait_until([&] { return inbox.size() == kReliable; }));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    std::lock_guard lock(inbox.mutex);
    ZCHECK_EQ(inbox.messages.size(), kReliable);
    for (std::uint32_t k = 0; k < kReliable; ++k) ZCHECK(inbox.messages[k] == numbered(2 * k, size_of(2 * k)));
    ZCHECK_EQ(link.relay->dropped(), static_cast<std::size_t>(kCount / 2 + 1));
    const NodeStats client = link.client.stats();
    ZCHECK(client.fast_retransmissions <= 1);
}

ZTEST(udp_pieces_lost_at_the_end_of_an_epoch_are_resent_under_the_next_key) {
    // Epochs of 512 packets. The relay drops the reliable packet that ends each epoch, so its frames (several queued
    // messages each) can only come back in a packet of the next epoch, sealed with the next key.
    struct Shift {
        Shift() { zephyr::testing::set_rekey_shift(9); }
        ~Shift() { zephyr::testing::set_rekey_shift(0); }
    } shift;
    ChannelLog log;
    RelayLink link([](const Relay::Packet& p) {
        return p.to_server && p.reliable != std::string::npos && p.sequence % 512 == 511 ? Relay::Action::Drop
                                                                                          : Relay::Action::Forward;
    });
    const auto size_of = [](std::uint32_t i) -> std::size_t { return 200 + (i * 7) % 200; };
    log.attach(link.server, size_of);
    ZCHECK(link.open());

    constexpr std::uint32_t kCount = 8000;  // about 4 messages per packet: 4 epochs
    for (std::uint32_t i = 0; i < kCount; ++i) {
        while (true) {
            const auto sent = link.client.send_to(link.to_server, numbered(i, size_of(i)),
                                                  SendFlags::Reliable | SendFlags::Queued, 6);
            if (sent) break;
            ZCHECK(sent.error() == Error::WouldBlock);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
    ZCHECK(ztest::wait_until([&] { return log.size() == kCount; }, std::chrono::seconds(30)));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    const NodeStats stats = link.client.stats();
    ZCHECK(stats.key_updates >= 3);
    ZCHECK(link.relay->dropped() >= 2);
    ZCHECK(stats.messages_packed > kCount / 2);
    ZCHECK_EQ(link.server.stats().decryption_failures, 0u);
    std::lock_guard lock(log.mutex);
    ZCHECK(log.intact);
    std::vector<std::uint32_t> expected(kCount);
    std::iota(expected.begin(), expected.end(), 0u);
    ZCHECK(log.by_channel[6] == expected);
}
#endif

// --- Reordering on the path is not loss ------------------------------------------------------------------------------

ZTEST(reliable_udp_through_a_reordering_path_recognises_late_packets_and_delivers_everything) {
    NodeConfig config;
    config.network.latency = std::chrono::microseconds(300);
    config.network.reorder = 0.05;
    config.network.reorder_delay = std::chrono::milliseconds(3);
    Node server;
    Node client(config);
    std::atomic<std::uint32_t> received{0};
    std::atomic<std::uint32_t> out_of_order{0};
    server.on_message([&](PeerHandle, std::span<const Byte> data, MessageInfo) {
        std::uint32_t index = 0;
        if (data.size() >= 4) std::memcpy(&index, data.data(), 4);
        if (index != received.load()) ++out_of_order;
        ++received;
    });
    ZCHECK(server.start());
    ZCHECK(client.start());
    Endpoint to;
    to.address = {127, 0, 0, 1};
    to.port = server.port();
    ConnectOptions options;
    options.transport = Transport::Udp;
    const auto peer = client.connect(to, options);
    ZCHECK(peer);
    ZCHECK(ztest::wait_until([&] { return client.peer_identity(peer.value()).has_value() && server.peers().size() == 1; }));
    constexpr std::uint32_t kCount = 4000;
    std::vector<Byte> message(800);
    for (std::uint32_t i = 0; i < kCount; ++i) {
        std::memcpy(message.data(), &i, 4);
        while (true) {
            const auto r = client.send_to(peer.value(), message, SendFlags::Reliable);
            if (r) break;
            ZCHECK_EQ(r.error(), Error::WouldBlock);
            std::this_thread::yield();
        }
    }
    ZCHECK(ztest::wait_until([&] { return received.load() == kCount; }, std::chrono::seconds(30)));
    ZCHECK_EQ(out_of_order.load(), 0u);
    const auto stats = client.stats();
    ZCHECK(stats.spurious_losses > 0);  // late packets were recognised
    ZCHECK(stats.spurious_losses * 2 > stats.fast_retransmissions);  // most declared losses were only late
    ZCHECK(stats.congestion_events * 5 < stats.fast_retransmissions);  // and few of them kept their window cut
}
