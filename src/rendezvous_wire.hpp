#pragma once

// Wire format of the rendezvous protocol (roadmap F1), shared by Node::rendezvous (the client, in udp.cpp) and
// RendezvousServer (rendezvous.cpp). Every message starts with "ZRV" and a version byte, which can be neither a Zephyr
// packet (magic 0x5A50 little endian, first byte 0x50) nor a STUN message (first two bits zero), so the node's UDP
// socket can carry the three kinds. Integers are big endian. An endpoint is a family byte (4 or 6), the address (4 or 16 bytes) and the port (2).
//
//   Register   client -> server  nonce(16) cookie(16) key(32) room_len(1) room(room_len) expect(1) [expect_key(32)]
//                                invite_len(2) invite(invite_len) local local6 server signature(64)  expect is 1 when the client names the key it expects to meet;
//                                local is the sender's own address on its network (port 0 = unknown), for a peer behind
//                                the same router, which may not reach it through the public address (hairpin NAT);
//                                local6 is its IPv6 address, the one a dual-stack peer can reach directly; invite is an
//                                Invitation (zephyr/invitation.hpp), empty when the client has none;
//                                server is the address the client sends to, which a server that knows its own checks
//   Challenge  server -> client  nonce(16) cookie(16) observed
//   Registered server -> client  nonce(16) observed room_ttl_s(2) probe_port(2)
//   Introduce  server -> client  nonce(16) peer peer_key(32) start_in_ms(4) probe_port(2) peer_local peer_local6
//   Reject     server -> client  nonce(16) reason(1)
//   Probe      client -> server  nonce(16) padding, at least 32 bytes in all   (sent to the probe port)
//   Observed   server -> client  nonce(16) observed                         (sent from the probe port)
//
// Probe and Observed detect a symmetric NAT: the server answers from a second port, and a client whose public port
// differs between the two destinations has a NAT that cannot be punched. probe_port is 0 when the server has none.
// A Probe is padded to be larger than its answer, so it cannot be used to amplify traffic.
//
// The signature is the Ed25519 signature, by `key`, of every byte before it. An endpoint is the IPv4 address (4) then
// the port (2). A Register is always larger than the answers it can cause from an unverified source (a Challenge), so
// the server cannot be used to amplify traffic towards a spoofed address.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "zephyr/core/types.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/transport/endpoint.hpp"

namespace zephyr::rendezvous_wire {

inline constexpr std::array<Byte, 4> kMagic = {'Z', 'R', 'V', 8};
inline constexpr std::size_t kNonceSize = 16;
inline constexpr std::size_t kCookieSize = 16;
inline constexpr std::size_t kMaxRoom = 64;
inline constexpr std::size_t kSignatureSize = 64;
inline constexpr std::size_t kMinProbe = 32;

using Nonce = std::array<Byte, kNonceSize>;
using Cookie = std::array<Byte, kCookieSize>;

enum class Type : Byte {
    Register = 1,
    Challenge = 2,
    Registered = 3,
    Introduce = 4,
    Reject = 5,
    Probe = 6,
    Observed = 7,
};

enum class Reason : Byte {
    TooManyRooms = 1,      // the server holds its maximum of waiting rooms
    TooManyForSource = 2,  // this source address already waits in too many rooms
    KeyMismatch = 3,       // the room's key is not the one this client expects, or it expects another key than yours
    InvitationRejected = 4,  // the server wants an invitation and this one is missing, invalid, expired or revoked
    PeerNotAllowed = 5,      // an invitation does not allow meeting the other key
    WrongServer = 6,         // the registration was signed for another server address
};

inline bool is_rendezvous(const Byte* data, std::size_t size) {
    return size >= kMagic.size() + 1 && std::memcmp(data, kMagic.data(), 3) == 0;
}

// Room names: 1 to 64 printable ASCII characters, no space.
inline bool valid_room(std::string_view room) {
    if (room.empty() || room.size() > kMaxRoom) return false;
    for (const char c : room) {
        if (c <= ' ' || c > '~') return false;
    }
    return true;
}

class Writer {
public:
    Writer() = default;  // raw bytes, no header
    explicit Writer(Type type) {
        out_.assign(kMagic.begin(), kMagic.end());
        out_.push_back(static_cast<Byte>(type));
    }
    void bytes(const Byte* data, std::size_t size) { out_.insert(out_.end(), data, data + size); }
    template <std::size_t N>
    void bytes(const std::array<Byte, N>& data) {
        bytes(data.data(), N);
    }
    void u8(Byte value) { out_.push_back(value); }
    void u16(std::uint16_t value) {
        out_.push_back(static_cast<Byte>(value >> 8));
        out_.push_back(static_cast<Byte>(value));
    }
    void u32(std::uint32_t value) {
        for (int shift = 24; shift >= 0; shift -= 8) out_.push_back(static_cast<Byte>(value >> shift));
    }
    void endpoint(const Endpoint& value) {
        if (value.v6) {
            u8(6);
            bytes(value.address6);
        } else {
            u8(4);
            bytes(value.address);
        }
        u16(value.port);
    }
    std::vector<Byte>& data() { return out_; }

private:
    std::vector<Byte> out_;
};

class Reader {
public:
    Reader(const Byte* data, std::size_t size) : data_(data), size_(size) {}

    // Checks the magic and returns the type; false when the message is not a rendezvous message of this version.
    std::optional<Type> header() {
        if (size_ < kMagic.size() + 1 || std::memcmp(data_, kMagic.data(), kMagic.size()) != 0) return std::nullopt;
        offset_ = kMagic.size() + 1;
        return static_cast<Type>(data_[kMagic.size()]);
    }
    bool bytes(Byte* out, std::size_t size) {
        if (size_ - offset_ < size) return false;
        std::memcpy(out, data_ + offset_, size);
        offset_ += size;
        return true;
    }
    template <std::size_t N>
    bool bytes(std::array<Byte, N>& out) {
        return bytes(out.data(), N);
    }
    bool u8(Byte& out) { return bytes(&out, 1); }
    bool u16(std::uint16_t& out) {
        Byte raw[2];
        if (!bytes(raw, 2)) return false;
        out = static_cast<std::uint16_t>((raw[0] << 8) | raw[1]);
        return true;
    }
    bool u32(std::uint32_t& out) {
        Byte raw[4];
        if (!bytes(raw, 4)) return false;
        out = (static_cast<std::uint32_t>(raw[0]) << 24) | (static_cast<std::uint32_t>(raw[1]) << 16) |
              (static_cast<std::uint32_t>(raw[2]) << 8) | raw[3];
        return true;
    }
    bool endpoint(Endpoint& out) {
        Byte family = 0;
        out = Endpoint{};
        if (!u8(family)) return false;
        if (family == 4) {
            out.v6 = false;
            return bytes(out.address) && u16(out.port);
        }
        if (family == 6) {
            out.v6 = true;
            return bytes(out.address6) && u16(out.port);
        }
        return false;
    }
    std::size_t offset() const { return offset_; }
    bool done() const { return offset_ == size_; }

private:
    const Byte* data_;
    std::size_t size_;
    std::size_t offset_ = 0;
};

struct Register {
    Nonce nonce{};
    Cookie cookie{};
    PublicKey key{};
    std::string room;
    std::optional<PublicKey> expect;  // the key the sender wants to meet
    std::vector<Byte> invite;         // an encoded Invitation, empty when none
    Endpoint local;                   // the sender's address on its own network, port 0 when unknown
    Endpoint local6;                  // its IPv6 address, port 0 when it has none
    Endpoint server;                  // the server's address, as the sender knows it
    Signature signature{};
    std::size_t signed_size = 0;  // bytes covered by the signature
};

// Builds a signed Register.
inline std::vector<Byte> encode_register(const Identity& identity, const Nonce& nonce, const Cookie& cookie,
                                         std::string_view room, const std::optional<PublicKey>& expect = std::nullopt,
                                         const Endpoint& local = {}, const Endpoint& local6 = {},
                                         const std::vector<Byte>& invite = {}, const Endpoint& server = {}) {
    Writer out(Type::Register);
    out.bytes(nonce);
    out.bytes(cookie);
    out.bytes(identity.public_key());
    out.u8(static_cast<Byte>(room.size()));
    out.bytes(reinterpret_cast<const Byte*>(room.data()), room.size());
    out.u8(expect ? 1 : 0);
    if (expect) out.bytes(*expect);
    out.u16(static_cast<std::uint16_t>(invite.size()));
    out.bytes(invite.data(), invite.size());
    out.endpoint(local);
    out.endpoint(local6);
    out.endpoint(server);
    const Signature signature = identity.sign(BufferView(out.data().data(), out.data().size()));
    out.bytes(signature);
    return std::move(out.data());
}

// Parses a Register (after header() returned Type::Register). Does not check the signature.
inline std::optional<Register> decode_register(Reader& in) {
    Register message;
    Byte room_size = 0;
    if (!in.bytes(message.nonce) || !in.bytes(message.cookie) || !in.bytes(message.key) || !in.u8(room_size)) {
        return std::nullopt;
    }
    if (room_size == 0 || room_size > kMaxRoom) return std::nullopt;
    message.room.resize(room_size);
    if (!in.bytes(reinterpret_cast<Byte*>(message.room.data()), room_size)) return std::nullopt;
    Byte expects = 0;
    if (!in.u8(expects) || expects > 1) return std::nullopt;
    if (expects == 1) {
        PublicKey expected{};
        if (!in.bytes(expected)) return std::nullopt;
        message.expect = expected;
    }
    std::uint16_t invite_size = 0;
    if (!in.u16(invite_size) || invite_size > 512) return std::nullopt;
    message.invite.resize(invite_size);
    if (invite_size != 0 && !in.bytes(message.invite.data(), invite_size)) return std::nullopt;
    if (!in.endpoint(message.local) || !in.endpoint(message.local6) || !in.endpoint(message.server)) return std::nullopt;
    message.signed_size = in.offset();
    if (!in.bytes(message.signature) || !in.done()) return std::nullopt;
    if (!valid_room(message.room)) return std::nullopt;
    return message;
}

}  // namespace zephyr::rendezvous_wire
