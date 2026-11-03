// Path MTU discovery (roadmap B5): a session starts at 1200 bytes per datagram and grows to what the path carries.

#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>
#include <vector>

#include "test.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/relay.hpp"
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

// Two nodes on loopback; `path_mtu` (0 = unlimited) is the size of the largest datagram the simulated path carries, in
// both directions.
struct Link {
    Node client;
    Node server;
    std::mutex mutex;
    std::vector<std::size_t> at_server;  // sizes of the messages the server received
    std::vector<std::size_t> at_client;
    PeerHandle to_server{};

    static NodeConfig config(std::size_t path_mtu, bool discovery) {
        NodeConfig c;
        c.bind_address = "127.0.0.1";
        c.network.mtu = path_mtu;
        c.mtu_discovery = discovery;
        return c;
    }

    explicit Link(std::size_t path_mtu = 0, bool discovery = true)
        : client(config(path_mtu, discovery)), server(config(path_mtu, discovery)) {
        server.on_message([this](PeerHandle, std::span<const Byte> data, MessageInfo) {
            std::lock_guard lock(mutex);
            at_server.push_back(data.size());
        });
        client.on_message([this](PeerHandle, std::span<const Byte> data, MessageInfo) {
            std::lock_guard lock(mutex);
            at_client.push_back(data.size());
        });
    }

    bool open() {
        if (!client.start() || !server.start()) return false;
        ConnectOptions options;
        options.transport = Transport::Udp;
        options.expected_key = server.public_key();
        const auto handle = client.connect(loopback(server.port()), options);
        if (!handle) return false;
        to_server = *handle;
        return ztest::wait_until([&] { return client.peers().size() == 1 && server.peers().size() == 1; });
    }

    std::uint32_t mtu_of(Node& node) {
        const auto peers = node.peers();
        if (peers.empty()) return 0;
        const auto stats = node.peer_stats(peers.front());
        return stats ? stats->path_mtu : 0;
    }
    std::size_t server_count() {
        std::lock_guard lock(mutex);
        return at_server.size();
    }
    std::size_t client_count() {
        std::lock_guard lock(mutex);
        return at_client.size();
    }
};

}  // namespace

ZTEST(path_mtu_grows_to_the_largest_datagram_on_an_open_path) {
    Link link;
    ZCHECK(link.open());
    // Both sides find 1472 (an Ethernet frame over IPv4) in a few round trips.
    ZCHECK(ztest::wait_until([&] { return link.mtu_of(link.client) == 1472 && link.mtu_of(link.server) == 1472; }));
    ZCHECK(link.client.stats().mtu_probes >= 1u);
    // A message of 1430 bytes now fits one datagram.
    const NodeStats before = link.client.stats();
    ZCHECK(link.client.send_to(link.to_server, std::vector<Byte>(1430, 7), SendFlags::None));
    ZCHECK(ztest::wait_until([&] { return link.server_count() == 1; }));
    ZCHECK_EQ(link.client.stats().datagrams_sent - before.datagrams_sent, 1u);
}

ZTEST(path_mtu_stops_at_what_a_smaller_path_carries_and_everything_still_flows) {
    for (const std::size_t path : {1300u, 1450u, 1280u}) {
        Link link(path);
        ZCHECK(link.open());
        // The search ends within 8 bytes under the limit; a size above it never gets a reply.
        ZCHECK(ztest::wait_until([&] {
            const auto a = link.mtu_of(link.client);
            const auto b = link.mtu_of(link.server);
            return a + 8 > path && a <= path && b + 8 > path && b <= path;
        }, std::chrono::seconds(10)));
        // Reliable messages, small and large, both ways, whole.
        std::vector<Byte> big(60'000);
        for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<Byte>(i * 7 + 3);
        ZCHECK(link.client.send_to(link.to_server, big, SendFlags::Reliable));
        ZCHECK(link.server.send_to(link.server.peers().front(), big, SendFlags::Reliable));
        ZCHECK(link.client.send_to(link.to_server, std::vector<Byte>(900, 1), SendFlags::Reliable));
        ZCHECK(ztest::wait_until([&] { return link.server_count() == 2 && link.client_count() == 1; },
                                 std::chrono::seconds(10)));
    }
}

ZTEST(path_mtu_traffic_sent_before_the_search_ends_survives_a_small_path) {
    // A path that carries 1250 bytes: messages sent during the first round trips go in 1200-byte packets.
    Link link(1250);
    ZCHECK(link.open());
    std::vector<Byte> big(40'000, 0x5A);
    for (int i = 0; i < 5; ++i) ZCHECK(link.client.send_to(link.to_server, big, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return link.server_count() == 5; }, std::chrono::seconds(10)));
}

ZTEST(path_mtu_a_path_at_the_minimum_keeps_the_minimum) {
    Link link(1200);
    ZCHECK(link.open());
    std::this_thread::sleep_for(1500ms);  // the search gives up on every size above 1200
    ZCHECK_EQ(link.mtu_of(link.client), 1200u);
    ZCHECK(link.client.stats().mtu_probes >= 2u);
    ZCHECK(link.client.send_to(link.to_server, std::vector<Byte>(30'000, 1), SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return link.server_count() == 1; }, std::chrono::seconds(10)));
}

ZTEST(path_mtu_discovery_off_uses_the_old_fixed_size_and_sends_no_probe) {
    Link link(0, false);
    ZCHECK(link.open());
    std::this_thread::sleep_for(400ms);
    ZCHECK_EQ(link.mtu_of(link.client), 1400u);
    ZCHECK_EQ(link.client.stats().mtu_probes, 0u);
    ZCHECK_EQ(link.server.stats().mtu_probes, 0u);
}

ZTEST(path_mtu_a_relayed_session_keeps_the_size_it_always_had) {
    RelayService relay;
    ZCHECK(relay.start(0, "127.0.0.1"));
    NodeConfig config = Link::config(0, true);
    Node a(config);
    Node b(config);
    ZCHECK(a.start());
    ZCHECK(b.start());
    ZCHECK(b.relay_listen(loopback(relay.port())));
    ZCHECK(a.connect_via_relay(loopback(relay.port()), b.public_key()));
    ZCHECK(ztest::wait_until([&] { return a.peers().size() == 1 && b.peers().size() == 1; }));
    std::this_thread::sleep_for(400ms);
    ZCHECK(a.is_relayed(a.peers().front()));
    ZCHECK_EQ(a.peer_stats(a.peers().front())->path_mtu, 1400u);
    ZCHECK_EQ(a.stats().mtu_probes, 0u);
}

ZTEST(path_mtu_configured_bounds_are_respected) {
    NodeConfig config = Link::config(0, true);
    config.max_datagram = 1350;
    Node a(config);
    Node b(config);
    ZCHECK(a.start());
    ZCHECK(b.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    ZCHECK(a.connect(loopback(b.port()), options));
    ZCHECK(ztest::wait_until([&] { return a.peers().size() == 1; }));
    ZCHECK(ztest::wait_until([&] { return a.peer_stats(a.peers().front())->path_mtu == 1350; }));
    std::this_thread::sleep_for(300ms);
    ZCHECK_EQ(a.peer_stats(a.peers().front())->path_mtu, 1350u);  // never above the configured maximum
}
