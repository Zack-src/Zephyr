// The minimal STUN server (own server instead of a third party's).

#include <array>
#include <chrono>
#include <thread>
#include <vector>

#include "platform/net.hpp"
#include "test.hpp"
#include "zephyr/stun_server.hpp"
#include "zephyr/zephyr.hpp"

using namespace zephyr;
using namespace std::chrono_literals;

namespace {

constexpr std::uint32_t kCookie = 0x2112A442;

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

Endpoint address(Byte last, std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {198, 51, 100, last};
    endpoint.port = port;
    return endpoint;
}

std::vector<Byte> binding_request(Byte transaction_seed = 1, std::size_t attribute_bytes = 0) {
    std::vector<Byte> out(20 + attribute_bytes, 0);
    out[0] = 0x00;
    out[1] = 0x01;  // Binding request
    out[2] = static_cast<Byte>(attribute_bytes >> 8);
    out[3] = static_cast<Byte>(attribute_bytes);
    out[4] = 0x21;
    out[5] = 0x12;
    out[6] = 0xA4;
    out[7] = 0x42;
    for (int i = 0; i < 12; ++i) out[8 + i] = static_cast<Byte>(transaction_seed + i);
    return out;
}

}  // namespace

ZTEST(stun_server_answers_a_binding_request_with_the_xor_mapped_address) {
    StunServer server;
    const Endpoint from = address(7, 40123);
    const auto request = binding_request(9);
    const auto response = server.handle(BufferView(request.data(), request.size()), from, StunServer::Clock::now());
    ZCHECK_EQ(response.size(), 32u);
    ZCHECK_EQ(response[0], 0x01);
    ZCHECK_EQ(response[1], 0x01);  // Binding success
    ZCHECK_EQ(response[3], 12);    // one 12 byte attribute
    ZCHECK(std::equal(response.begin() + 4, response.begin() + 20, request.begin() + 4));  // cookie + transaction id
    ZCHECK_EQ(response[20], 0x00);
    ZCHECK_EQ(response[21], 0x20);  // XOR-MAPPED-ADDRESS
    ZCHECK_EQ(response[23], 8);
    ZCHECK_EQ(response[25], 0x01);  // IPv4
    const std::uint16_t port =
        static_cast<std::uint16_t>(((response[26] << 8) | response[27]) ^ (kCookie >> 16));
    ZCHECK_EQ(port, from.port);
    for (int i = 0; i < 4; ++i) {
        ZCHECK_EQ(static_cast<Byte>(response[28 + i] ^ static_cast<Byte>(kCookie >> (24 - 8 * i))), from.address[i]);
    }
    ZCHECK_EQ(server.stats().answered, 1u);
}

ZTEST(stun_server_ignores_what_is_not_a_binding_request) {
    StunServer server;
    const auto now = StunServer::Clock::now();
    const Endpoint from = address(7, 1);
    const auto ask = [&](std::vector<Byte> datagram) {
        return server.handle(BufferView(datagram.data(), datagram.size()), from, now).empty();
    };
    ZCHECK(ask({}));
    ZCHECK(ask(std::vector<Byte>(10, 0)));
    auto wrong_type = binding_request();
    wrong_type[1] = 0x02;
    ZCHECK(ask(wrong_type));
    auto wrong_cookie = binding_request();
    wrong_cookie[5] = 0;
    ZCHECK(ask(wrong_cookie));
    auto wrong_length = binding_request(1, 4);
    wrong_length.resize(20);  // the length field says 4 bytes of attributes that are not there
    ZCHECK(ask(wrong_length));
    auto not_stun = binding_request();
    not_stun[0] = 0x80;  // a Zephyr or other packet: the top two bits must be zero
    ZCHECK(ask(not_stun));
    ZCHECK_EQ(server.stats().malformed, 6u);
    ZCHECK_EQ(server.stats().answered, 0u);
    // Attributes in the request are accepted and skipped.
    auto with_attribute = binding_request(1, 8);
    ZCHECK(!server.handle(BufferView(with_attribute.data(), with_attribute.size()), from, now).empty());
}

ZTEST(stun_server_limits_each_source_address_and_forgets_it) {
    StunConfig config;
    config.rate_per_second = 1.0;
    config.burst = 3.0;
    StunServer server(config);
    const auto t0 = StunServer::Clock::now();
    const auto request = binding_request();
    const auto ask = [&](const Endpoint& from, StunServer::Clock::time_point now) {
        return !server.handle(BufferView(request.data(), request.size()), from, now).empty();
    };
    ZCHECK(ask(address(1, 1), t0));
    ZCHECK(ask(address(1, 1), t0));
    ZCHECK(ask(address(1, 1), t0));
    ZCHECK(!ask(address(1, 1), t0));  // burst of 3 used up
    ZCHECK(ask(address(2, 1), t0));   // another address is not affected
    ZCHECK(ask(address(1, 1), t0 + 2s));  // refilled with time
    ZCHECK_EQ(server.stats().rate_limited, 1u);
    // Idle sources are forgotten.
    ZCHECK(ask(address(3, 1), t0 + 60s));
    ZCHECK_EQ(server.state_entries(), 1u);
}

ZTEST(node_discovers_its_public_endpoint_from_the_own_stun_service) {
    StunService service;
    ZCHECK(service.start(0, "127.0.0.1"));
    NodeConfig config;
    config.bind_address = "127.0.0.1";
    Node node(config);
    ZCHECK(node.start());
    const auto found = node.discover_public_endpoint(loopback(service.port()), 2s);
    ZCHECK(found);
    ZCHECK(found.value() == loopback(node.port()));  // no NAT on loopback: the address it sent from
    ZCHECK_EQ(service.stats().answered, 1u);
    service.stop();
}
