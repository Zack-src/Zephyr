#include <algorithm>
#include <array>
#include <atomic>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/crypto/cipher.hpp"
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
