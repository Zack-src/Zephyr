#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>

namespace zephyr {

using Byte = std::uint8_t;
using BufferView = std::span<const Byte>;
using MutableBufferView = std::span<Byte>;

struct PeerId {
    std::uint64_t value = 0;

    constexpr explicit operator bool() const noexcept { return value != 0; }
    friend constexpr auto operator<=>(PeerId, PeerId) = default;
};

struct PeerHandle {
    PeerId id{};

    constexpr bool valid() const noexcept { return static_cast<bool>(id); }
    friend constexpr auto operator<=>(PeerHandle, PeerHandle) = default;
};

enum class Transport : std::uint8_t { Tcp, Udp };

enum class SecurityLevel : std::uint8_t { Standard, Strict };

// What a session does to its data (chosen per connection, agreed in the handshake, never downgraded: the offer is
// signed and mixed into the keys). The handshake authenticates both identities in every mode.
//  - Encrypted:     confidential and authenticated (AES-256-GCM or ChaCha20-Poly1305). The default.
//  - Authenticated: readable on the wire, but a keyed MAC detects any change, replay or forgery.
//  - None:          sent as is, with no confidentiality and no integrity. For a path you already trust (a VPN, a
//                   loopback, a benchmark) or data that is public anyway.
// A node only offers or accepts the two weaker modes when NodeConfig allows them, and never under SecurityLevel::Strict.
enum class Protection : std::uint8_t { Encrypted, Authenticated, None };

enum class SendFlags : std::uint8_t {
    None = 0,
    Compress = 1 << 0,
    Reliable = 1 << 1,
    LowLatency = 1 << 2,
    Sequenced = 1 << 3,
    Unordered = 1 << 4,
    Deferred = 1 << 5,
    // Copy the message and let the network thread do the compression, framing, sealing and the syscalls: send() costs
    // about a memcpy. Errors that depend on the network thread (peer gone, queue full on the UDP backlog) come back as
    // on_error events instead of the return value. Order with earlier sends from the same thread is kept.
    Queued = 1 << 6,
    // Do the work on the calling thread even when NodeConfig::send_mode would queue it.
    Inline = 1 << 7,
};

constexpr SendFlags operator|(SendFlags a, SendFlags b) noexcept {
    return static_cast<SendFlags>(static_cast<std::uint8_t>(a) | static_cast<std::uint8_t>(b));
}

constexpr SendFlags operator&(SendFlags a, SendFlags b) noexcept {
    return static_cast<SendFlags>(static_cast<std::uint8_t>(a) & static_cast<std::uint8_t>(b));
}

constexpr SendFlags& operator|=(SendFlags& a, SendFlags b) noexcept { return a = a | b; }

constexpr bool has_flag(SendFlags value, SendFlags flag) noexcept {
    return (value & flag) != SendFlags::None;
}

struct MessageInfo {
    Transport transport = Transport::Tcp;
    bool reliable = true;
    bool compressed = false;
    std::uint8_t channel = 0;
    std::uint64_t sequence = 0;
};

enum class DispatchMode : std::uint8_t { NetworkThread, Manual };

}  // namespace zephyr

template <>
struct std::hash<zephyr::PeerId> {
    std::size_t operator()(zephyr::PeerId id) const noexcept { return std::hash<std::uint64_t>{}(id.value); }
};

template <>
struct std::hash<zephyr::PeerHandle> {
    std::size_t operator()(zephyr::PeerHandle handle) const noexcept {
        return std::hash<zephyr::PeerId>{}(handle.id);
    }
};
