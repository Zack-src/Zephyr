// Discovery of nodes on the local network (broadcast announcements).

#include <array>
#include <chrono>
#include <thread>
#include <vector>

#include "platform/net.hpp"
#include "test.hpp"
#include "zephyr/lan_discovery.hpp"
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

// Reserves a UDP port number: binds port 0, reads the number, closes. (Good enough on loopback, one test at a time.)
std::uint16_t free_port() {
    auto opened = net::open_udp(false);
    ZCHECK(opened);
    net::Socket socket = std::move(opened.value());
    ZCHECK(net::bind(socket, loopback(0)));
    return net::local_port(socket).value();
}

PublicKey key_of(Byte seed) {
    PublicKey key{};
    key.fill(seed);
    return key;
}

LanDiscoveryConfig config_for(std::uint16_t port, std::string name) {
    LanDiscoveryConfig config;
    config.port = port;
    config.bind_address = "127.0.0.1";
    config.name = std::move(name);
    config.interval = 200ms;
    config.peer_ttl = 1s;
    return config;
}

std::vector<Byte> announcement(Byte type, const PublicKey& key, std::uint16_t port, const std::string& name) {
    std::vector<Byte> out = {'Z', 'L', 'D', 1, type};
    for (const Byte b : key) out.push_back(b);  // (not insert: GCC 11 reports a false overread there)
    out.push_back(static_cast<Byte>(port >> 8));
    out.push_back(static_cast<Byte>(port));
    out.push_back(static_cast<Byte>(name.size()));
    out.insert(out.end(), name.begin(), name.end());
    return out;
}

void send_raw(const std::vector<Byte>& packet, const Endpoint& to) {
    auto opened = net::open_udp(false);
    ZCHECK(opened);
    net::Socket socket = std::move(opened.value());
    (void)net::send_to(socket, packet.data(), packet.size(), to);
}

}  // namespace

ZTEST(lan_discovery_nodes_find_each_other_and_never_list_themselves) {
    const std::uint16_t port_a = free_port();
    const std::uint16_t port_b = free_port();
    LanDiscoveryConfig config_a = config_for(port_a, "alice");
    config_a.destinations = {loopback(port_b)};
    LanDiscoveryConfig config_b = config_for(port_b, "bob");
    config_b.destinations = {loopback(port_a), loopback(port_b)};  // (its own too: it must ignore it)
    LanDiscovery a(key_of(1), 7001, config_a);
    LanDiscovery b(key_of(2), 7002, config_b);
    std::atomic<int> found_by_a{0};
    a.on_found([&](const LanPeer&) { ++found_by_a; });
    ZCHECK(a.start());
    ZCHECK(b.start());

    ZCHECK(ztest::wait_until([&] { return a.peers().size() == 1 && b.peers().size() == 1; }));
    const LanPeer seen_by_a = a.peers().front();
    ZCHECK(seen_by_a.key == key_of(2));
    ZCHECK(seen_by_a.name == "bob");
    ZCHECK(seen_by_a.endpoint == loopback(7002));  // the source address and the announced node port
    const LanPeer seen_by_b = b.peers().front();
    ZCHECK(seen_by_b.key == key_of(1));
    ZCHECK(seen_by_b.name == "alice");
    ZCHECK(seen_by_b.endpoint == loopback(7001));
    // Announced again and again, listed once, reported once.
    std::this_thread::sleep_for(700ms);
    ZCHECK_EQ(a.peers().size(), 1u);
    ZCHECK_EQ(found_by_a.load(), 1);
    ZCHECK(a.stats().announcements_received >= 2);
}

ZTEST(lan_discovery_a_new_node_hears_the_others_at_once_by_asking) {
    const std::uint16_t port_a = free_port();
    const std::uint16_t port_b = free_port();
    LanDiscoveryConfig config_a = config_for(port_a, "old");
    config_a.interval = 30s;  // it will not announce again by itself
    config_a.destinations = {loopback(port_b)};
    LanDiscoveryConfig config_b = config_for(port_b, "new");
    config_b.interval = 30s;
    config_b.destinations = {loopback(port_a)};
    LanDiscovery a(key_of(1), 7001, config_a);
    ZCHECK(a.start());
    std::this_thread::sleep_for(200ms);  // a's first announcement went nowhere: b was not there
    LanDiscovery b(key_of(2), 7002, config_b);
    ZCHECK(b.start());
    // b's first announcement carries a query; a answers b alone.
    ZCHECK(ztest::wait_until([&] { return b.peers().size() == 1; }, 2s));
    ZCHECK(b.peers().front().key == key_of(1));
}

ZTEST(lan_discovery_a_node_that_goes_quiet_leaves_the_list) {
    const std::uint16_t port_a = free_port();
    const std::uint16_t port_b = free_port();
    LanDiscoveryConfig config_a = config_for(port_a, "stays");
    config_a.destinations = {loopback(port_b)};
    LanDiscoveryConfig config_b = config_for(port_b, "leaves");
    config_b.destinations = {loopback(port_a)};
    LanDiscovery a(key_of(1), 7001, config_a);
    ZCHECK(a.start());
    {
        LanDiscovery b(key_of(2), 7002, config_b);
        ZCHECK(b.start());
        ZCHECK(ztest::wait_until([&] { return a.peers().size() == 1; }));
    }
    ZCHECK(ztest::wait_until([&] { return a.peers().empty(); }, 3s));  // peer_ttl is one second
}

ZTEST(lan_discovery_ignores_malformed_datagrams_and_limits_what_it_keeps) {
    const std::uint16_t port = free_port();
    LanDiscoveryConfig config = config_for(port, "me");
    config.destinations = {loopback(free_port())};  // announcements go nowhere
    config.max_peers = 2;
    LanDiscovery lan(key_of(9), 7009, config);
    ZCHECK(lan.start());

    send_raw({1, 2, 3}, loopback(port));                                       // too short
    send_raw(std::vector<Byte>(60, 0x41), loopback(port));                    // wrong magic
    send_raw(announcement(1, key_of(3), 0, "no port"), loopback(port));       // port 0
    auto truncated = announcement(1, key_of(3), 7003, "name");
    truncated.pop_back();
    send_raw(truncated, loopback(port));                                       // name shorter than announced
    send_raw(announcement(7, key_of(3), 7003, "bad type"), loopback(port));    // unknown type
    send_raw(announcement(1, key_of(9), 7009, "myself"), loopback(port));     // this node's own key
    ZCHECK(ztest::wait_until([&] { return lan.stats().malformed >= 5; }));
    ZCHECK(lan.peers().empty());

    send_raw(announcement(1, key_of(3), 7003, "one"), loopback(port));
    send_raw(announcement(1, key_of(4), 7004, "two"), loopback(port));
    send_raw(announcement(1, key_of(5), 7005, "three"), loopback(port));  // over max_peers
    ZCHECK(ztest::wait_until([&] { return lan.stats().dropped >= 1; }));
    ZCHECK_EQ(lan.peers().size(), 2u);
}

ZTEST(lan_discovery_a_found_peer_is_a_peer_to_connect_to) {
    const std::uint16_t port_a = free_port();
    const std::uint16_t port_b = free_port();
    NodeConfig node_config;
    node_config.bind_address = "127.0.0.1";
    Node server(node_config);
    Node client(node_config);
    ZCHECK(server.start());
    ZCHECK(client.start());

    LanDiscoveryConfig config_a = config_for(port_a, "server");
    config_a.destinations = {loopback(port_b)};
    LanDiscoveryConfig config_b = config_for(port_b, "client");
    config_b.destinations = {loopback(port_a)};
    LanDiscovery announced(server.public_key(), server.port(), config_a);
    LanDiscovery looking(client.public_key(), client.port(), config_b);
    ZCHECK(announced.start());
    ZCHECK(looking.start());
    ZCHECK(ztest::wait_until([&] { return !looking.peers().empty(); }));

    const LanPeer peer = looking.peers().front();
    ZCHECK(peer.key == server.public_key());
    ConnectOptions options;
    options.transport = Transport::Udp;
    options.expected_key = peer.key;  // the announcement is only a hint: the handshake proves the key
    ZCHECK(client.connect(peer.endpoint, options));
    ZCHECK(ztest::wait_until([&] { return client.peers().size() == 1 && server.peers().size() == 1; }));
}

ZTEST(lan_discovery_real_broadcast_reaches_another_discovery_on_the_same_port) {
    // Two discoveries of one machine share a port and hear each other's broadcasts. Some sandboxes and VPN setups
    // have no broadcast route: then there is nothing to check here, and the test does not fail for that.
    const std::uint16_t port = free_port();
    LanDiscoveryConfig config_a;
    config_a.port = port;
    config_a.name = "a";
    config_a.interval = 200ms;
    LanDiscoveryConfig config_b = config_a;
    config_b.name = "b";
    LanDiscovery a(key_of(1), 7001, config_a);
    LanDiscovery b(key_of(2), 7002, config_b);
    ZCHECK(a.start());
    ZCHECK(b.start());  // the same port: the address is shared
    const bool heard = ztest::wait_until([&] { return !a.peers().empty() && !b.peers().empty(); }, 3s);
    if (!heard) return;
    ZCHECK(a.peers().front().key == key_of(2));
    ZCHECK(b.peers().front().key == key_of(1));
}
