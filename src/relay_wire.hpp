#pragma once

// Wire format of the relay protocol (roadmap F2), shared by RelayServer and the node's relay client. Every message starts
// with "ZRL" and a version byte, then a kind byte. "ZRL" is neither a Zephyr packet (first byte 0x50), nor a STUN
// message (first two bits zero), nor a rendezvous message ("ZRV"), so the relay can share a socket with them.
//
//   Register    client -> relay  cookie(16) key(32) server(19) signature(64)   signature over every byte before it;
//                                server is the address the client sends to (family, 16 bytes, port): a relay that knows its
//                                own addresses refuses a registration made for another one, so a hostile relay cannot
//                                pass on what its clients sign
//   Challenge   relay -> client  cookie(16)                            the client registers again with it
//   Registered  relay -> client  ttl_s(2) observed
//   Data        client -> relay  dest_key(32) payload                  payload: 1 to kMaxPayload bytes
//   Data        relay -> client  source_key(32) payload
//   Unregistered relay -> client (nothing)                              sent to an address that sends Data without being
//                                registered (it moved to another network, or its registration expired): the client
//                                registers again at once instead of waiting for its next refresh. 5 bytes, smaller
//                                than the Data (38 at least) that causes it
//
// Integers are big endian; an endpoint is a family byte (4 or 6), the address (4 or 16 bytes), then the port (2). A Register (136 bytes) is larger than
// the Challenge (21) it can cause from an unverified source.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "zephyr/core/types.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/transport/endpoint.hpp"

namespace zephyr::relay_wire {

inline constexpr std::array<Byte, 4> kMagic = {'Z', 'R', 'L', 3};
inline constexpr std::size_t kHeader = kMagic.size() + 1;  // magic + kind
inline constexpr std::size_t kCookieSize = 16;
inline constexpr std::size_t kKeySize = 32;
inline constexpr std::size_t kDataHeader = kHeader + kKeySize;
inline constexpr std::size_t kMaxPayload = 1500;
inline constexpr std::size_t kServerSize = 1 + 16 + 2;
inline constexpr std::size_t kRegisterSize = kHeader + kCookieSize + kKeySize + kServerSize + 64;

using Cookie = std::array<Byte, kCookieSize>;

enum class Kind : Byte {
    Register = 1,
    Challenge = 2,
    Registered = 3,
    Data = 4,
    Unregistered = 5,
};

inline bool is_relay(const Byte* data, std::size_t size) {
    return size >= kHeader && std::memcmp(data, kMagic.data(), kMagic.size()) == 0;
}

inline Kind kind_of(const Byte* data) { return static_cast<Kind>(data[kMagic.size()]); }

inline std::vector<Byte> start(Kind kind, std::size_t reserve = 64) {
    std::vector<Byte> out;
    out.reserve(reserve);
    for (const Byte b : kMagic) out.push_back(b);  // (not insert: GCC 11 -O3 reports a false overflow there)
    out.push_back(static_cast<Byte>(kind));
    return out;
}

// family (4 or 6), the address, the port.
inline void put_endpoint(std::vector<Byte>& out, const Endpoint& endpoint) {
    if (endpoint.v6) {
        out.push_back(6);
        out.insert(out.end(), endpoint.address6.begin(), endpoint.address6.end());
    } else {
        out.push_back(4);
        out.insert(out.end(), endpoint.address.begin(), endpoint.address.end());
    }
    out.push_back(static_cast<Byte>(endpoint.port >> 8));
    out.push_back(static_cast<Byte>(endpoint.port));
}

// An endpoint on a fixed number of bytes, whatever its family.
inline std::array<Byte, kServerSize> server_bytes(const Endpoint& endpoint) {
    std::array<Byte, kServerSize> out{};
    out[0] = endpoint.v6 ? 6 : 4;
    if (endpoint.v6) std::memcpy(out.data() + 1, endpoint.address6.data(), 16);
    else std::memcpy(out.data() + 1, endpoint.address.data(), 4);
    out[17] = static_cast<Byte>(endpoint.port >> 8);
    out[18] = static_cast<Byte>(endpoint.port);
    return out;
}

// server: the relay's address, as the client knows it.
inline std::vector<Byte> encode_register(const Identity& identity, const Cookie& cookie, const Endpoint& server = {}) {
    auto out = start(Kind::Register, kRegisterSize);
    out.insert(out.end(), cookie.begin(), cookie.end());
    out.insert(out.end(), identity.public_key().begin(), identity.public_key().end());
    const auto to = server_bytes(server);
    out.insert(out.end(), to.begin(), to.end());
    const Signature signature = identity.sign(BufferView(out.data(), out.size()));
    out.insert(out.end(), signature.begin(), signature.end());
    return out;
}

// Builds a Data message: `key` is the destination (client -> relay) or the source (relay -> client).
inline std::vector<Byte> encode_data(const PublicKey& key, const Byte* payload, std::size_t size) {
    auto out = start(Kind::Data, kDataHeader + size);
    out.insert(out.end(), key.begin(), key.end());
    out.insert(out.end(), payload, payload + size);
    return out;
}

}  // namespace zephyr::relay_wire
