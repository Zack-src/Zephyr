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

enum class SendFlags : std::uint8_t {
    None = 0,
    Compress = 1 << 0,
    Reliable = 1 << 1,
    LowLatency = 1 << 2,
    Sequenced = 1 << 3,
    Unordered = 1 << 4,
    Deferred = 1 << 5,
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
