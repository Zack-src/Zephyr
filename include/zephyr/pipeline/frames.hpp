#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "zephyr/core/types.hpp"

// Frames inside a sealed UDP packet (protocol 5). The plaintext of a Data or Ack packet is a list of frames, read in
// order until the end of the body:
//
//   ACK      0x40, largest (varint), ack delay in us (varint), extra range count (varint), first range (varint),
//            then per extra range: gap (varint), range (varint). The first range covers [largest - first, largest];
//            each next one ends gap + 2 below the start of the previous one and covers range + 1 packet numbers
//            (the encoding of QUIC, RFC 9000 section 19.3).
//   MESSAGE  0x80 | flags, channel (u8), [id (u32)], [index (u16), count (u16), offset (u32)], [length (varint)],
//            payload. The id is present when the message is reliable, sequenced or a fragment: the channel counter
//            of a reliable message (ordered and unordered have separate counters), the message number of an
//            unreliable one. Index, count and offset are present for a fragment: piece index of count pieces, and
//            the byte offset of the piece in the message. Pieces may have any size; the last one ends the message.
//            With flag kToEnd there is no length: the payload runs to the end of the packet.
//
// Integers are little endian, varints are QUIC's (two high bits give the length: 1, 2, 4 or 8 bytes).
namespace zephyr::frames {

inline constexpr std::uint8_t kTypeMask = 0xC0;
inline constexpr std::uint8_t kAck = 0x40;
inline constexpr std::uint8_t kMessage = 0x80;

namespace flags {
inline constexpr std::uint8_t kReliable = 1 << 0;
inline constexpr std::uint8_t kUnordered = 1 << 1;  // reliable only
inline constexpr std::uint8_t kSequenced = 1 << 2;  // unreliable only
inline constexpr std::uint8_t kCompressed = 1 << 3;
inline constexpr std::uint8_t kFragment = 1 << 4;
// No length field: the payload runs to the end of the packet (the last frame only). Lets a message of up to 2 bytes
// more fit a packet of its own.
inline constexpr std::uint8_t kToEnd = 1 << 5;
inline constexpr std::uint8_t kKnown = 0x3F;
}  // namespace flags

// Ranges an ACK frame may carry, the first included.
inline constexpr std::size_t kMaxAckRanges = 16;
// Pieces of one fragmented message.
inline constexpr std::uint16_t kMaxPieces = 128;
inline constexpr std::uint64_t kMaxVarint = (std::uint64_t{1} << 62) - 1;

constexpr std::size_t varint_size(std::uint64_t value) noexcept {
    return value < (1u << 6) ? 1 : value < (1u << 14) ? 2 : value < (1u << 30) ? 4 : 8;
}
// value must not exceed kMaxVarint.
Byte* put_varint(Byte* out, std::uint64_t value) noexcept;
bool get_varint(const Byte*& in, const Byte* end, std::uint64_t& value) noexcept;

struct Message {
    std::uint8_t flags = 0;
    std::uint8_t channel = 0;
    std::uint32_t id = 0;
    std::uint16_t index = 0;
    std::uint16_t count = 1;
    std::uint32_t offset = 0;
    std::uint32_t length = 0;
    const Byte* data = nullptr;
};

inline constexpr bool has_id(std::uint8_t message_flags) noexcept {
    return (message_flags & (flags::kReliable | flags::kSequenced | flags::kFragment)) != 0;
}

// Bytes in front of the payload of a MESSAGE frame.
constexpr std::size_t message_overhead(std::uint8_t message_flags, std::size_t length) noexcept {
    return 2 + ((message_flags & flags::kToEnd) ? 0 : varint_size(length)) + (has_id(message_flags) ? 4 : 0) +
           ((message_flags & flags::kFragment) ? 8 : 0);
}
// Writes the frame up to its payload (message.data is not used) and returns where the payload goes.
Byte* write_message(Byte* out, const Message& message) noexcept;

// An inclusive range of packet numbers.
struct AckRange {
    std::uint64_t low = 0;
    std::uint64_t high = 0;
};

struct Ack {
    std::uint64_t delay_us = 0;
    std::size_t count = 0;
    // Disjoint, in descending order; ranges[0].high is the largest packet number acknowledged.
    std::array<AckRange, kMaxAckRanges> ranges{};
};

// ranges: disjoint, descending and not adjacent, at most kMaxAckRanges.
std::size_t ack_size(const AckRange* ranges, std::size_t count, std::uint64_t delay_us) noexcept;
Byte* write_ack(Byte* out, const AckRange* ranges, std::size_t count, std::uint64_t delay_us) noexcept;

enum class Kind : std::uint8_t { Ack, Message };

// Reads the frames of a packet body in order. next() returns false at the end of the body, or at the first malformed
// frame, after which failed() is true.
class Reader {
public:
    Reader(const Byte* data, std::size_t size) noexcept : cursor_(data), end_(data + size) {}

    bool next() noexcept;
    bool failed() const noexcept { return failed_; }
    Kind kind() const noexcept { return kind_; }
    const Message& message() const noexcept { return message_; }
    const Ack& ack() const noexcept { return ack_; }

private:
    bool read_message(std::uint8_t type) noexcept;
    bool read_ack() noexcept;

    const Byte* cursor_;
    const Byte* end_;
    bool failed_ = false;
    Kind kind_ = Kind::Message;
    Message message_;
    Ack ack_;
};

}  // namespace zephyr::frames
