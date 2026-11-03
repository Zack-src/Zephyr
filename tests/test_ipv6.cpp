// IPv6 and dual-stack (roadmap F3). Tests that need IPv6 on the machine return at once when there is none.

#include <array>
#include <atomic>
#include <chrono>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "platform/net.hpp"
#include "rendezvous_wire.hpp"
#include "test.hpp"
#include "zephyr/relay.hpp"
#include "zephyr/rendezvous.hpp"
#include "zephyr/stun_server.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace std::chrono_literals;

namespace {

bool have_ipv6() {
    if (!net::ipv6_available()) return false;
    // The loopback address must be usable too (some containers have IPv6 sockets but no ::1).
    auto socket = net::open_udp(true);
    if (!socket) return false;
    auto endpoint = Endpoint::parse("[::1]:0");
    return endpoint && static_cast<bool>(net::bind(socket.value(), endpoint.value()));
}

Endpoint v6_loopback(std::uint16_t port) {
    std::array<Byte, 16> address{};
    address[15] = 1;
    return Endpoint::from_ipv6(address, port);
}

Endpoint v4_loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

NodeConfig v6_config(const char* bind = "::1") {
    NodeConfig config;
    config.enable_ipv6 = true;
    config.bind_address = bind;
    config.relay_registration_timeout = 3s;
    return config;
}

struct Pair {
    Node left;
    Node right;
    std::mutex mutex;
    int connected = 0;
    std::vector<std::pair<int, std::vector<Byte>>> received;

    Pair(const NodeConfig& a, const NodeConfig& b) : left(a), right(b) {
        for (int side = 0; side < 2; ++side) {
            Node& node = side == 0 ? left : right;
            node.on_peer_connected([this](PeerHandle) {
                std::lock_guard lock(mutex);
                ++connected;
            });
            node.on_message([this, side](PeerHandle, std::span<const Byte> data, MessageInfo) {
                std::lock_guard lock(mutex);
                received.emplace_back(side, std::vector<Byte>(data.begin(), data.end()));
            });
        }
    }
    std::size_t count(int side) {
        std::lock_guard lock(mutex);
        std::size_t n = 0;
        for (const auto& entry : received) n += entry.first == side ? 1 : 0;
        return n;
    }
};

}  // namespace

ZTEST(endpoint_parses_prints_and_normalizes_ipv4_and_ipv6) {
    const auto v6 = Endpoint::parse("[2001:db8::7]:4242");
    ZCHECK(v6);
    ZCHECK(v6->v6);
    ZCHECK_EQ(v6->port, 4242u);
    ZCHECK_EQ(v6->to_string(), std::string("[2001:db8::7]:4242"));
    ZCHECK(Endpoint::parse(v6->to_string()).value() == v6.value());

    const auto v4 = Endpoint::parse("192.0.2.9:80");
    ZCHECK(v4 && !v4->v6);
    ZCHECK_EQ(v4->to_string(), std::string("192.0.2.9:80"));

    // An IPv4-mapped address is the IPv4 endpoint it stands for.
    const auto mapped = Endpoint::parse("[::ffff:192.0.2.9]:80");
    ZCHECK(mapped && !mapped->v6);
    ZCHECK(mapped.value() == v4.value());

    // An IPv6 address needs the brackets; bad ports and empty brackets are refused.
    ZCHECK(!Endpoint::parse("2001:db8::7:80"));
    ZCHECK(!Endpoint::parse("[2001:db8::7]:99999"));
    ZCHECK(!Endpoint::parse("[]:80"));
    ZCHECK(!Endpoint::parse("[not-an-address]:80"));
    ZCHECK(v6_loopback(1).is_loopback());
    ZCHECK(v4_loopback(1).is_loopback());
    ZCHECK(!v6.value().is_loopback());

    // parse_all keeps a literal as is.
    const auto all = Endpoint::parse_all("[::1]:9");
    ZCHECK(all && all->size() == 1 && all->front() == v6_loopback(9));
    // "localhost" gives IPv4 and, when the machine has it, IPv6 (first).
    const auto local = Endpoint::parse_all("localhost:9");
    ZCHECK(local && !local->empty());
    bool seen_v4 = false;
    for (const Endpoint& endpoint : local.value()) {
        ZCHECK(endpoint.is_loopback());
        if (!endpoint.v6) seen_v4 = true;
    }
    ZCHECK(seen_v4);
    for (std::size_t i = 1; i < local->size(); ++i) ZCHECK(!((*local)[i].v6 && !(*local)[i - 1].v6));  // IPv6 first
}

ZTEST(a_dual_stack_socket_reaches_both_families_and_reports_ipv4_peers_as_ipv4) {
    if (!have_ipv6()) return;
    auto server = net::open_udp(true);
    ZCHECK(server);
    ZCHECK(net::bind(server.value(), Endpoint::from_ipv6({}, 0)));  // "::"
    ZCHECK(net::set_nonblocking(server.value()));
    const std::uint16_t port = net::local_port(server.value()).value();

    for (const bool v6 : {false, true}) {
        auto client = net::open_udp(v6);
        ZCHECK(client);
        const Byte payload[3] = {1, 2, 3};
        ZCHECK(net::send_to(client.value(), payload, 3, v6 ? v6_loopback(port) : v4_loopback(port)).status ==
               net::IoStatus::Ok);
        Endpoint from;
        Byte buffer[16];
        net::IoResult got;
        ZCHECK(ztest::wait_until([&] {
            got = net::recv_from(server.value(), buffer, sizeof(buffer), from);
            return got.status == net::IoStatus::Ok;
        }));
        ZCHECK_EQ(got.bytes, 3u);
        ZCHECK_EQ(from.v6, v6);  // an IPv4 client appears as an IPv4 endpoint, not as ::ffff:127.0.0.1
        ZCHECK(from.is_loopback());
    }
    // An IPv4-only socket cannot send to an IPv6 endpoint.
    auto plain = net::open_udp(false);
    ZCHECK(plain);
    const Byte byte = 0;
    ZCHECK(net::send_to(plain.value(), &byte, 1, v6_loopback(port)).status == net::IoStatus::Failed);
}

ZTEST(two_ipv6_nodes_talk_over_tcp_and_udp_on_the_ipv6_loopback) {
    if (!have_ipv6()) return;
    for (const Transport transport : {Transport::Tcp, Transport::Udp}) {
        Pair pair(v6_config(), v6_config());
        ZCHECK(pair.left.start());
        ZCHECK(pair.right.start());
        ConnectOptions options;
        options.transport = transport;
        const auto handle = pair.left.connect(v6_loopback(pair.right.port()), options);
        ZCHECK(handle);
        ZCHECK(ztest::wait_until([&] { return pair.left.peers().size() == 1 && pair.right.peers().size() == 1; }));
        const auto remote = pair.left.remote_endpoint(handle.value());
        ZCHECK(remote && remote->v6);
        ZCHECK(remote.value() == v6_loopback(pair.right.port()));
        const auto seen_by_right = pair.right.remote_endpoint(pair.right.peers().front());
        ZCHECK(seen_by_right && seen_by_right->v6 && seen_by_right->is_loopback());

        std::vector<Byte> big(9000);
        for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<Byte>(i * 13 + 5);
        ZCHECK(pair.left.send_to(pair.left.peers().front(), big, SendFlags::Reliable));
        ZCHECK(pair.right.send_to(pair.right.peers().front(), big, SendFlags::Reliable));
        ZCHECK(ztest::wait_until([&] { return pair.count(0) == 1 && pair.count(1) == 1; }));
        {
            std::lock_guard lock(pair.mutex);
            for (const auto& [side, data] : pair.received) ZCHECK(data == big);
        }
        pair.left.stop();
        pair.right.stop();
    }
}

ZTEST(a_dual_stack_node_serves_ipv4_and_ipv6_peers_at_once) {
    if (!have_ipv6()) return;
    NodeConfig dual;
    dual.enable_ipv6 = true;
    dual.bind_address = "0.0.0.0";  // means "::" with IPv6 on
    Node server(dual);
    std::atomic<int> connected{0};
    server.on_peer_connected([&](PeerHandle) { ++connected; });
    ZCHECK(server.start());

    NodeConfig old_style;  // an IPv4-only node
    old_style.bind_address = "127.0.0.1";
    Node v4_client(old_style);
    Node v6_client(v6_config());
    ZCHECK(v4_client.start());
    ZCHECK(v6_client.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    ZCHECK(v4_client.connect(v4_loopback(server.port()), options));
    ZCHECK(v6_client.connect(v6_loopback(server.port()), options));
    ZCHECK(ztest::wait_until([&] { return connected.load() == 2; }));
    ZCHECK_EQ(server.peers().size(), 2u);
    bool saw_v4 = false;
    bool saw_v6 = false;
    for (const PeerHandle peer : server.peers()) {
        (server.remote_endpoint(peer)->v6 ? saw_v6 : saw_v4) = true;
    }
    ZCHECK(saw_v4 && saw_v6);
}

ZTEST(an_ipv4_only_node_refuses_ipv6_endpoints_and_ipv6_bind_addresses) {
    if (!have_ipv6()) return;
    NodeConfig old_style;
    old_style.bind_address = "127.0.0.1";
    Node node(old_style);
    ZCHECK(node.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    ZCHECK(node.connect(v6_loopback(9), options).error() == Error::InvalidArgument);

    NodeConfig wrong;
    wrong.bind_address = "::1";  // an IPv6 address without enable_ipv6
    Node refused(wrong);
    ZCHECK(refused.start().error() == Error::InvalidArgument);
}

ZTEST(a_dual_stack_node_connects_to_a_name_with_both_addresses_and_keeps_one_session) {
    if (!have_ipv6()) return;
    NodeConfig dual;
    dual.enable_ipv6 = true;
    dual.bind_address = "0.0.0.0";
    Node server(dual);
    Node client(dual);
    ZCHECK(server.start());
    ZCHECK(client.start());
    ConnectOptions options;
    options.transport = Transport::Udp;
    // "localhost" is ::1 and 127.0.0.1: both are tried at once, the first handshake to complete wins.
    ZCHECK(client.connect("localhost:" + std::to_string(server.port()), options));
    ZCHECK(ztest::wait_until([&] { return client.peers().size() == 1 && server.peers().size() >= 1; }));
    std::this_thread::sleep_for(300ms);
    ZCHECK_EQ(client.peers().size(), 1u);
}

ZTEST(stun_server_answers_ipv6_sources_and_a_node_reads_the_ipv6_mapped_address) {
    // The logic, with a made-up IPv6 source.
    StunServer server;
    std::array<Byte, 16> source_address = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef};
    const Endpoint source = Endpoint::from_ipv6(source_address, 40404);
    std::vector<Byte> request(20, 0);
    request[1] = 0x01;
    request[4] = 0x21;
    request[5] = 0x12;
    request[6] = 0xA4;
    request[7] = 0x42;
    for (int i = 0; i < 12; ++i) request[8 + i] = static_cast<Byte>(i + 1);
    const auto response = server.handle(BufferView(request.data(), request.size()), source, StunServer::Clock::now());
    ZCHECK_EQ(response.size(), 44u);
    ZCHECK_EQ(response[25], 0x02);  // IPv6
    ZCHECK_EQ(static_cast<std::uint16_t>(((response[26] << 8) | response[27]) ^ 0x2112), source.port);
    std::array<Byte, 16> mask{0x21, 0x12, 0xA4, 0x42};
    for (int i = 0; i < 12; ++i) mask[static_cast<std::size_t>(4 + i)] = request[static_cast<std::size_t>(8 + i)];
    for (std::size_t i = 0; i < 16; ++i) ZCHECK_EQ(static_cast<Byte>(response[28 + i] ^ mask[i]), source_address[i]);

    if (!have_ipv6()) return;
    // And over the wire: a service on ::1, a node that asks it.
    StunService service;
    ZCHECK(service.start(0, "::1"));
    Node node(v6_config());
    ZCHECK(node.start());
    const auto found = node.discover_public_endpoint(v6_loopback(service.port()), 2s);
    ZCHECK(found);
    ZCHECK(found.value() == v6_loopback(node.port()));
}

ZTEST(rendezvous_wire_carries_ipv4_and_ipv6_endpoints) {
    namespace wire = rendezvous_wire;
    wire::Writer out;
    out.endpoint(v6_loopback(1234));
    out.endpoint(v4_loopback(5678));
    wire::Reader in(out.data().data(), out.data().size());
    Endpoint first;
    Endpoint second;
    ZCHECK(in.endpoint(first) && in.endpoint(second) && in.done());
    ZCHECK(first == v6_loopback(1234));
    ZCHECK(second == v4_loopback(5678));
    // An unknown family or a truncated address is refused.
    const std::vector<Byte> bad_family = {5, 1, 2, 3, 4, 0, 80};
    wire::Reader bad(bad_family.data(), bad_family.size());
    Endpoint ignored;
    ZCHECK(!bad.endpoint(ignored));
    const std::vector<Byte> short_v6 = {6, 0, 0, 0, 1, 0, 80};
    wire::Reader shorter(short_v6.data(), short_v6.size());
    ZCHECK(!shorter.endpoint(ignored));
}

ZTEST(rendezvous_over_ipv6_introduces_two_nodes_that_then_connect) {
    if (!have_ipv6()) return;
    RendezvousService service;
    ZCHECK(service.start(0, "::1"));
    const Endpoint server = v6_loopback(service.port());
    Pair pair(v6_config(), v6_config());
    ZCHECK(pair.left.start());
    ZCHECK(pair.right.start());

    RendezvousOptions options;
    options.timeout = 10s;
    auto other = std::async(std::launch::async, [&] { return pair.right.rendezvous(server, "v6-room", options); });
    std::this_thread::sleep_for(100ms);
    const auto mine = pair.left.rendezvous(server, "v6-room", options);
    const auto theirs = other.get();
    ZCHECK(mine);
    ZCHECK(theirs);
    ZCHECK(mine->public_endpoint == v6_loopback(pair.left.port()));
    ZCHECK(mine->peer == v6_loopback(pair.right.port()));
    ZCHECK(theirs->peer == v6_loopback(pair.left.port()));
    ZCHECK(mine->peer_key == pair.right.public_key());
    ZCHECK(mine->symmetric_nat.has_value() && !*mine->symmetric_nat);
    // Each side told the server its global IPv6 address, when it has one, and the server passed it on.
    for (const Endpoint& address : pair.right.local_endpoints()) {
        if (address.v6) ZCHECK(mine->peer_local6 == address);
    }
    for (const Endpoint& address : pair.left.local_endpoints()) {
        if (address.v6) ZCHECK(theirs->peer_local6 == address);
    }

    const auto connect = [](Node& node, const RendezvousResult& result) {
        std::this_thread::sleep_until(result.start_at);
        ConnectOptions connect_options;
        connect_options.transport = Transport::Udp;
        connect_options.hole_punch = true;
        connect_options.expected_key = result.peer_key;
        const auto handle = node.connect(result.peer, connect_options);
        return handle.has_value() || handle.error() == Error::AlreadyConnected;
    };
    auto right_connects = std::async(std::launch::async, [&] { return connect(pair.right, *theirs); });
    ZCHECK(connect(pair.left, *mine));
    ZCHECK(right_connects.get());
    ZCHECK(ztest::wait_until([&] { return pair.left.peers().size() == 1 && pair.right.peers().size() == 1; }));
    ZCHECK(pair.left.remote_endpoint(pair.left.peers().front())->v6);
}

ZTEST(relay_over_ipv6_carries_a_session_between_two_ipv6_nodes) {
    if (!have_ipv6()) return;
    RelayService relay;
    ZCHECK(relay.start(0, "::1"));
    const Endpoint server = v6_loopback(relay.port());
    Pair pair(v6_config(), v6_config());
    ZCHECK(pair.left.start());
    ZCHECK(pair.right.start());

    auto right_connects =
        std::async(std::launch::async, [&] { return pair.right.connect_via_relay(server, pair.left.public_key()); });
    const auto mine = pair.left.connect_via_relay(server, pair.right.public_key());
    const auto theirs = right_connects.get();
    ZCHECK(mine.has_value() || mine.error() == Error::AlreadyConnected);
    ZCHECK(theirs.has_value() || theirs.error() == Error::AlreadyConnected);
    ZCHECK(ztest::wait_until([&] { return pair.left.peers().size() == 1 && pair.right.peers().size() == 1; }));
    ZCHECK(pair.left.is_relayed(pair.left.peers().front()));
    const std::vector<Byte> hello = {'v', '6'};
    ZCHECK(pair.left.send_to(pair.left.peers().front(), hello, SendFlags::Reliable));
    ZCHECK(ztest::wait_until([&] { return pair.count(1) == 1; }));
    ZCHECK(relay.stats().forwarded > 0u);
}
