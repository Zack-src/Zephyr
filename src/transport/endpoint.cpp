#include "zephyr/transport/endpoint.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>

#include "platform/net.hpp"

#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#endif

namespace zephyr {

namespace {

// An IPv4-mapped address (::ffff:a.b.c.d) is the IPv4 address a.b.c.d.
bool is_mapped(const Byte* v6) {
    static constexpr Byte prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    return std::memcmp(v6, prefix, sizeof(prefix)) == 0;
}

}  // namespace

std::string Endpoint::join(const std::string& host, std::uint16_t port) {
    const bool bare_v6 = host.find(':') != std::string::npos && host.front() != '[';
    return (bare_v6 ? "[" + host + "]" : host) + ":" + std::to_string(port);
}

Endpoint Endpoint::from_ipv6(const std::array<Byte, 16>& address, std::uint16_t port) {
    Endpoint endpoint;
    endpoint.port = port;
    if (is_mapped(address.data())) {
        std::memcpy(endpoint.address.data(), address.data() + 12, 4);
    } else {
        endpoint.v6 = true;
        endpoint.address6 = address;
    }
    return endpoint;
}

Result<std::vector<Endpoint>> Endpoint::resolve_all(const std::string& host, std::uint16_t port) {
    if (auto r = net::initialize(); !r) return r.error();

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    addrinfo* found = nullptr;
    std::string name = host;
    if (name.size() > 2 && name.front() == '[' && name.back() == ']') name = name.substr(1, name.size() - 2);
    if (::getaddrinfo(name.c_str(), nullptr, &hints, &found) != 0 || found == nullptr) return Error::ResolveFailed;

    std::vector<Endpoint> out;
    for (const addrinfo* entry = found; entry != nullptr; entry = entry->ai_next) {
        Endpoint endpoint;
        endpoint.port = port;
        if (entry->ai_family == AF_INET) {
            const auto* address = reinterpret_cast<const sockaddr_in*>(entry->ai_addr);
            std::memcpy(endpoint.address.data(), &address->sin_addr, 4);
        } else if (entry->ai_family == AF_INET6) {
            const auto* address = reinterpret_cast<const sockaddr_in6*>(entry->ai_addr);
            std::array<Byte, 16> bytes{};
            std::memcpy(bytes.data(), &address->sin6_addr, 16);
            endpoint = Endpoint::from_ipv6(bytes, port);
        } else {
            continue;
        }
        bool duplicate = false;
        for (const Endpoint& known : out) duplicate = duplicate || known == endpoint;
        if (!duplicate) out.push_back(endpoint);
    }
    ::freeaddrinfo(found);
    if (out.empty()) return Error::ResolveFailed;
    // IPv6 first, whatever getaddrinfo returned: it is the caller who decides what to try (Happy Eyeballs).
    std::stable_partition(out.begin(), out.end(), [](const Endpoint& endpoint) { return endpoint.v6; });
    return out;
}

Result<Endpoint> Endpoint::resolve(const std::string& host, std::uint16_t port) {
    auto all = resolve_all(host, port);
    if (!all) return all.error();
    for (const Endpoint& endpoint : all.value()) {
        if (!endpoint.v6) return endpoint;  // IPv4 first, as always
    }
    return all.value().front();
}

Result<std::vector<Endpoint>> Endpoint::parse_all(std::string_view text) {
    const auto colon = text.rfind(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 >= text.size()) return Error::InvalidArgument;
    const std::string_view host = text.substr(0, colon);
    if (host.front() == '[' || host.find(':') != std::string_view::npos) {
        auto one = parse(text);  // an IPv6 literal, or something that is not valid
        if (!one) return one.error();
        return std::vector<Endpoint>{one.value()};
    }
    unsigned port = 0;
    const auto digits = text.substr(colon + 1);
    const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), port);
    if (ec != std::errc{} || end != digits.data() + digits.size() || port > 65535) return Error::InvalidArgument;
    return resolve_all(std::string(host), static_cast<std::uint16_t>(port));
}

Result<Endpoint> Endpoint::parse(std::string_view text) {
    const auto colon = text.rfind(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 >= text.size()) return Error::InvalidArgument;

    unsigned port = 0;
    const auto digits = text.substr(colon + 1);
    const auto [end, ec] = std::from_chars(digits.data(), digits.data() + digits.size(), port);
    if (ec != std::errc{} || end != digits.data() + digits.size() || port > 65535) return Error::InvalidArgument;

    std::string_view host = text.substr(0, colon);
    if (host.front() == '[') {
        // "[v6]:PORT"
        if (host.size() < 3 || host.back() != ']') return Error::InvalidArgument;
        host = host.substr(1, host.size() - 2);
        if (auto r = net::initialize(); !r) return r.error();
        in6_addr parsed{};
        const std::string owned(host);
        if (::inet_pton(AF_INET6, owned.c_str(), &parsed) != 1) return Error::InvalidArgument;
        std::array<Byte, 16> bytes{};
        std::memcpy(bytes.data(), &parsed, 16);
        return Endpoint::from_ipv6(bytes, static_cast<std::uint16_t>(port));
    }
    if (host.find(':') != std::string_view::npos) return Error::InvalidArgument;  // an IPv6 address without brackets
    return resolve(std::string(host), static_cast<std::uint16_t>(port));
}

std::string Endpoint::to_string() const {
    if (v6) {
        char text[INET6_ADDRSTRLEN] = {};
        in6_addr native{};
        std::memcpy(&native, address6.data(), 16);
        if (::inet_ntop(AF_INET6, &native, text, sizeof(text)) == nullptr) return "[?]:" + std::to_string(port);
        return std::string("[") + text + "]:" + std::to_string(port);
    }
    return std::to_string(address[0]) + '.' + std::to_string(address[1]) + '.' + std::to_string(address[2]) + '.' +
           std::to_string(address[3]) + ':' + std::to_string(port);
}

bool Endpoint::is_loopback() const noexcept {
    if (!v6) return address[0] == 127;
    static constexpr Byte loopback[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return std::memcmp(address6.data(), loopback, 16) == 0;
}

}  // namespace zephyr
