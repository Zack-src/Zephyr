#pragma once

#include <array>
#include <cstdint>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"

namespace zephyr {

inline constexpr std::uint16_t kMagic = 0x5A50;
inline constexpr std::uint8_t kProtocolVersion = 9;
inline constexpr std::size_t kHeaderSize = 18;

enum class PacketKind : std::uint8_t {
    HandshakeInit = 1,
    HandshakeResponse,
    HandshakeFinish,
    HandshakeDone,
    Data,
    Ack,
    Ping,
    Close,         // sealed; body: empty, or one byte, a CloseReason
    ClockRequest,  // body: t0 (8 bytes, little endian, microseconds of the sender's clock)
    ClockReply,    // body: t0, t1 (receipt), t2 (reply), 24 bytes; not ack-eliciting, like Ping
    PathChallenge,  // body: 8 random bytes then zeros up to the session datagram size; asks the address it is sent to to prove
                    // it receives datagrams of that size (connection migration)
    PathResponse,   // body: the same 8 bytes, sent back from the address the challenge went to; not ack-eliciting
    MtuProbe,       // body: id (4 bytes) then zeros: a packet of the size being tried (path MTU discovery); not ack-eliciting
    MtuReply,       // body: id (4), size of the datagram received (2, little endian); not ack-eliciting
    RekeyRequest,    // empty: the responder asks the initiator for a fresh key exchange
    RekeyInit,       // body: Rekey::kInitSize bytes (exchange number, ephemeral key, signature), initiator to responder
    RekeyReply,      // body: Rekey::kReplySize bytes, responder to initiator
    RekeyCommit,     // UDP: the first sequence sent under the new keys (8 bytes, little endian); TCP: empty, the last
                     // packet sent under the old keys
    RekeyCommitAck,  // UDP only: the same for the other direction, and the commit is acknowledged
    ResumeInit,      // clear: Resumption::kInitSize bytes, in place of HandshakeInit when the initiator holds a ticket
    ResumeResponse,  // clear: Resumption::kResponseSize bytes, or only the echo of the init: the ticket is refused
    Ticket,          // sealed, responder to initiator: a session ticket, only when the handshake offer asked for one
    HandshakeRetry,  // clear, UDP only: Handshake::kRetrySize bytes; the init must come again with this address cookie
};

// Why a session is refused or ended, when the other end should know more than that it is over.
enum class CloseReason : std::uint8_t {
    TooManyPeers = 1,  // NodeConfig::max_peers
};

// Header flags. On TCP a Data frame is one message and only kCompressed is used. On UDP a Data or Ack packet is a list
// of frames (zephyr/pipeline/frames.hpp) that carry their own flags; the header only summarizes the packet, under the
// authentication: kReliable when it carries reliable frames (it is ack-eliciting), kAckIncluded when it carries an
// ACK frame. The channel byte is 0 on UDP.
namespace header_flags {
inline constexpr std::uint8_t kCompressed = 1 << 0;
inline constexpr std::uint8_t kReliable = 1 << 1;
inline constexpr std::uint8_t kAckIncluded = 1 << 2;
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
