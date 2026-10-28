#pragma once

#include <array>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/crypto/identity.hpp"

namespace zephyr {

struct SessionKeys {
    std::array<Byte, 32> send{};
    std::array<Byte, 32> receive{};
};

class Handshake {
public:
    enum class Role : std::uint8_t { Initiator, Responder };

    static constexpr std::size_t kInitSize = 32;
    static constexpr std::size_t kResponseSize = 128;
    static constexpr std::size_t kFinishSize = 96;

    Handshake(Role role, const Identity& identity);
    Handshake(const Handshake&) = delete;
    Handshake& operator=(const Handshake&) = delete;
    ~Handshake();

    Role role() const noexcept { return role_; }
    const std::array<Byte, 32>& ephemeral_public() const noexcept { return ephemeral_public_; }
    const std::array<Byte, 32>& remote_ephemeral() const noexcept { return remote_ephemeral_; }
    bool has_remote_ephemeral() const noexcept { return has_remote_; }

    std::array<Byte, kInitSize> init() const noexcept { return ephemeral_public_; }
    Result<std::array<Byte, kResponseSize>> respond(BufferView init);
    Result<std::array<Byte, kFinishSize>> finish_initiator(BufferView response);
    Result<void> finish_responder(BufferView finish);

    const PublicKey& peer_identity() const noexcept { return peer_identity_; }
    const SessionKeys& keys() const noexcept { return keys_; }

private:
    bool derive_keys();
    std::array<Byte, 72> transcript(const char* label) const noexcept;

    Role role_;
    const Identity* identity_;
    std::array<Byte, 32> ephemeral_secret_{};
    std::array<Byte, 32> ephemeral_public_{};
    std::array<Byte, 32> remote_ephemeral_{};
    bool has_remote_ = false;
    PublicKey peer_identity_{};
    SessionKeys keys_{};
};

}  // namespace zephyr
