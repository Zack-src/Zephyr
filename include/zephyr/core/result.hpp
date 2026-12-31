#pragma once

#include <cstdint>
#include <string_view>
#include <utility>
#include <variant>

namespace zephyr {

enum class Error : std::uint8_t {
    None = 0,
    InvalidArgument,
    NotRunning,
    AlreadyRunning,
    AlreadyConnected,
    SocketFailure,
    ResolveFailed,
    ConnectFailed,
    HandshakeFailed,
    AuthenticationFailed,
    UntrustedPeer,
    ProtocolViolation,
    DecryptionFailed,
    DecompressionFailed,
    MessageTooLarge,
    PeerNotFound,
    PeerNotReady,
    WouldBlock,
    Timeout,
    Closed,
    StunFailed,
    RendezvousRejected,
    RendezvousPeerMismatch,
    InvitationRejected,
    PeerNotAllowed,
    TooManyPeers,
    NetworkFull,
};

constexpr std::string_view to_string(Error error) noexcept {
    switch (error) {
        case Error::None: return "none";
        case Error::InvalidArgument: return "invalid argument";
        case Error::NotRunning: return "node not running";
        case Error::AlreadyRunning: return "node already running";
        case Error::AlreadyConnected: return "already connected";
        case Error::SocketFailure: return "socket failure";
        case Error::ResolveFailed: return "address resolution failed";
        case Error::ConnectFailed: return "connection failed";
        case Error::HandshakeFailed: return "handshake failed";
        case Error::AuthenticationFailed: return "authentication failed";
        case Error::UntrustedPeer: return "untrusted peer";
        case Error::ProtocolViolation: return "protocol violation";
        case Error::DecryptionFailed: return "decryption failed";
        case Error::DecompressionFailed: return "decompression failed";
        case Error::MessageTooLarge: return "message too large";
        case Error::PeerNotFound: return "peer not found";
        case Error::PeerNotReady: return "peer not ready";
        case Error::WouldBlock: return "would block";
        case Error::Timeout: return "timeout";
        case Error::Closed: return "closed";
        case Error::StunFailed: return "stun failure";
        case Error::RendezvousRejected: return "rejected by the rendezvous server";
        case Error::RendezvousPeerMismatch: return "the room holds a different key than the expected peer's";
        case Error::InvitationRejected: return "the server refused the invitation (missing, invalid, expired or revoked)";
        case Error::PeerNotAllowed: return "the invitation does not allow meeting that peer";
        case Error::TooManyPeers: return "too many peers: this node, or the one it called, takes no other";
        case Error::NetworkFull: return "the network has all the members it takes";
    }
    return "unknown";
}

template <class T>
class [[nodiscard]] Result {
public:
    Result(T value) : state_(std::in_place_index<0>, std::move(value)) {}
    Result(Error error) : state_(std::in_place_index<1>, error) {}

    bool has_value() const noexcept { return state_.index() == 0; }
    explicit operator bool() const noexcept { return has_value(); }

    T& value() & { return std::get<0>(state_); }
    const T& value() const& { return std::get<0>(state_); }
    T&& value() && { return std::get<0>(std::move(state_)); }

    T& operator*() & { return value(); }
    const T& operator*() const& { return value(); }
    T* operator->() { return &std::get<0>(state_); }
    const T* operator->() const { return &std::get<0>(state_); }

    Error error() const noexcept { return has_value() ? Error::None : std::get<1>(state_); }

private:
    std::variant<T, Error> state_;
};

template <>
class [[nodiscard]] Result<void> {
public:
    Result() noexcept = default;
    Result(Error error) noexcept : error_(error) {}

    bool has_value() const noexcept { return error_ == Error::None; }
    explicit operator bool() const noexcept { return has_value(); }
    Error error() const noexcept { return error_; }

private:
    Error error_ = Error::None;
};

}  // namespace zephyr
