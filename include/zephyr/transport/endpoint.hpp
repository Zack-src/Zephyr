#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"

namespace zephyr {

// An IPv4 or IPv6 address and a port. For an IPv4 endpoint `address` holds the address and `v6` is false; for an IPv6
// endpoint `v6` is true and `address6` holds the address (`address` is zero). An IPv4-mapped IPv6 address (::ffff:a.b.c.d)
// is always turned into the IPv4 endpoint it stands for, so one peer has one Endpoint however the socket sees it.
struct Endpoint {
    std::array<Byte, 4> address{};
    std::uint16_t port = 0;
    std::array<Byte, 16> address6{};
    bool v6 = false;

    // The first address of `host` (IPv4 preferred, as before; IPv6 when the name has no IPv4 address).
    static Result<Endpoint> resolve(const std::string& host, std::uint16_t port);
    // Every address of `host`, IPv6 first (the order getaddrinfo gives, which favours IPv6 when the host can use it).
    static Result<std::vector<Endpoint>> resolve_all(const std::string& host, std::uint16_t port);
    // "HOST:PORT", "a.b.c.d:PORT" or "[v6]:PORT" (an IPv6 address needs the brackets).
    static Result<Endpoint> parse(std::string_view text);
    // Like parse, but a name gives all its addresses (resolve_all): IPv6 first.
    static Result<std::vector<Endpoint>> parse_all(std::string_view text);
    static Endpoint from_ipv6(const std::array<Byte, 16>& address, std::uint16_t port);
    // "HOST:PORT" text for parse(), with the brackets an IPv6 host needs.
    static std::string join(const std::string& host, std::uint16_t port);

    std::string to_string() const;  // "a.b.c.d:PORT" or "[v6]:PORT"
    bool is_loopback() const noexcept;

    auto operator<=>(const Endpoint&) const = default;
};

}  // namespace zephyr
