#pragma once

// A 32 bit key for rate limiting and per-source caps: the address of an IPv4 source, and for an IPv6 source a hash of its
// /64 prefix (one subscriber normally holds a whole /64, so limiting single addresses would be no limit at all). A hash
// collision only makes two sources share a bucket.

#include <cstdint>

#include "zephyr/transport/endpoint.hpp"

namespace zephyr {

inline std::uint32_t source_key(const Endpoint& endpoint) {
    if (!endpoint.v6) {
        return (static_cast<std::uint32_t>(endpoint.address[0]) << 24) |
               (static_cast<std::uint32_t>(endpoint.address[1]) << 16) |
               (static_cast<std::uint32_t>(endpoint.address[2]) << 8) | endpoint.address[3];
    }
    std::uint32_t hash = 2166136261u;  // FNV-1a over the first 8 bytes
    for (int i = 0; i < 8; ++i) {
        hash ^= endpoint.address6[static_cast<std::size_t>(i)];
        hash *= 16777619u;
    }
    return hash | 0x80000000u;
}

}  // namespace zephyr
