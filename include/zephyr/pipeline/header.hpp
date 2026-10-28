#pragma once

#include <array>
#include <cstdint>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"

namespace zephyr {

inline constexpr std::uint16_t kMagic = 0x5A50;
inline constexpr std::uint8_t kProtocolVersion = 3;
inline constexpr std::size_t kHeaderSize = 18;

enum class PacketKind : std::uint8_t {
    HandshakeInit = 1,
    HandshakeResponse,
    HandshakeFinish,
    HandshakeDone,
    Data,
    Ack,
    Ping,
    Close,
};

namespace header_flags {
inline constexpr std::uint8_t kCompressed = 1 << 0;
inline constexpr std::uint8_t kReliable = 1 << 1;
inline constexpr std::uint8_t kAckIncluded = 1 << 2;
inline constexpr std::uint8_t kFragment = 1 << 3;
inline constexpr std::uint8_t kSequenced = 1 << 4;
inline constexpr std::uint8_t kUnordered = 1 << 5;
// Reliable ordered datagram carrying several small messages of one channel: after the 6-byte reliable prefix (whose
// channel counter belongs to the first message) come repeated (length16, payload); message k has counter + k.
inline constexpr std::uint8_t kPacked = 1 << 6;
}  // namespace header_flags

struct PacketHeader {
    PacketKind kind = PacketKind::Data;
    std::uint8_t flags = 0;
    std::uint8_t channel = 0;
    std::uint32_t length = 0;
    std::uint64_t sequence = 0;
};

void encode_header(const PacketHeader& header, Byte* out) noexcept;
Result<PacketHeader> decode_header(BufferView bytes) noexcept;

}  // namespace zephyr
