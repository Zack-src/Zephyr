#pragma once

#include <array>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/identity.hpp"

namespace zephyr {

struct SessionKeys {
    std::array<Byte, 32> send{};
    std::array<Byte, 32> receive{};
};

class Handshake {
public:
    enum class Role : std::uint8_t { Initiator, Responder };

    // Init: ephemeral key, then the mask of offered cipher suites. Response: ephemeral key, chosen suite id, identity
    // key, signature. Both the offer and the choice are signed and mixed into the keys, so they cannot be downgraded.
    static constexpr std::size_t kInitSize = 34;  // ephemeral key, offer byte, key policy byte
    static constexpr std::size_t kResponseSize = 129;
    static constexpr std::size_t kFinishSize = 96;
    // Bit of the offer byte: the initiator mixes a pre-shared key into the keys.
    static constexpr std::uint8_t kPskFlag = 0x80;

    // psk: a key both ends hold beforehand (null: none). It is mixed into the session keys, so a peer without it cannot
    // derive them even with the right identity, and the offer says a key is used: both ends must agree, or the
    // handshake fails at once instead of ending in unreadable packets.
    Handshake(Role role, const Identity& identity, std::uint8_t offered_suites = supported_suites(),
              const std::array<Byte, 32>* psk = nullptr, const KeyPolicy& key_policy = {});
    Handshake(const Handshake&) = delete;
    Handshake& operator=(const Handshake&) = delete;
    ~Handshake();

    Role role() const noexcept { return role_; }
    const std::array<Byte, 32>& ephemeral_public() const noexcept { return ephemeral_public_; }
    const std::array<Byte, 32>& remote_ephemeral() const noexcept { return remote_ephemeral_; }
    bool has_remote_ephemeral() const noexcept { return has_remote_; }

    std::array<Byte, kInitSize> init() const noexcept;
    Result<std::array<Byte, kResponseSize>> respond(BufferView init);
    Result<std::array<Byte, kFinishSize>> finish_initiator(BufferView response);
    Result<void> finish_responder(BufferView finish);

    // The key policy of the session: what the initiator asked for, as the responder accepted it.
    const KeyPolicy& key_policy() const noexcept { return key_policy_; }
    const PublicKey& peer_identity() const noexcept { return peer_identity_; }
    const SessionKeys& keys() const noexcept { return keys_; }
    CipherSuite suite() const noexcept { return suite_; }

private:
    bool derive_keys();
    std::array<Byte, 75> transcript(const char* label) const noexcept;

    Role role_;
    const Identity* identity_;
    std::array<Byte, 32> ephemeral_secret_{};
    std::array<Byte, 32> ephemeral_public_{};
    std::array<Byte, 32> remote_ephemeral_{};
    bool has_remote_ = false;
    std::array<Byte, 32> psk_{};
    bool has_psk_ = false;
    KeyPolicy key_policy_;
    std::uint8_t offered_ = 0;  // suites offered by the initiator (bits 0-3), and the PSK flag (kPskFlag)
    std::uint8_t own_suites_ = 0;
    CipherSuite suite_ = CipherSuite::ChaCha20Poly1305;
    PublicKey peer_identity_{};
    SessionKeys keys_{};
};

// A fresh key exchange inside an established session: new ephemeral X25519 keys, signed by both identities, give new keys
// for both directions that nothing sent before can reveal. A key stolen from the session (an epoch key, or every
// message key it derives) opens nothing sent under the new keys, and the signatures stop anyone who holds only session
// keys from standing in the middle. The two messages travel sealed with the keys in use. `number` (one byte) tells
// the exchanges apart; it is signed.
class Rekey {
public:
    static constexpr std::size_t kInitSize = 1 + 32 + 64;   // exchange number, ephemeral key, signature
    static constexpr std::size_t kReplySize = 1 + 32 + 64;

    Rekey(Handshake::Role role, const Identity& identity, const PublicKey& peer_identity, unsigned number);
    Rekey(const Rekey&) = delete;
    Rekey& operator=(const Rekey&) = delete;
    ~Rekey();

    unsigned number() const noexcept { return number_; }
    const SessionKeys& keys() const noexcept { return keys_; }
    // The initiator's ephemeral key: identifies the exchange, so a repeated init is answered with the same reply.
    const std::array<Byte, 32>& initiator_ephemeral() const noexcept { return initiator_; }

    std::array<Byte, kInitSize> init() const noexcept;
    Result<std::array<Byte, kReplySize>> respond(BufferView init);
    Result<void> finish(BufferView reply);

private:
    std::array<Byte, 73> signed_bytes(char label, bool with_reply) const noexcept;
    bool derive_keys();

    Handshake::Role role_;
    const Identity* identity_;
    PublicKey peer_identity_;
    unsigned number_;
    std::array<Byte, 32> secret_{};
    std::array<Byte, 32> initiator_{};
    std::array<Byte, 32> responder_{};
    SessionKeys keys_{};
};

}  // namespace zephyr
