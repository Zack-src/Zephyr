#include "zephyr/crypto/handshake.hpp"

#include <algorithm>
#include <cstring>

#include "monocypher.h"

namespace zephyr {

namespace {

constexpr char kResponderLabel[] = "zephyr/r";
constexpr char kInitiatorLabel[] = "zephyr/i";
constexpr char kKeyLabel[] = "zephyr/keys";

}  // namespace

namespace {

// The key policy on the wire: bit 7 per-message keys, bits 0-6 the epoch shift plus one (0: the default).
Byte encode_policy(const KeyPolicy& policy) noexcept {
    const unsigned code = policy.shift ? std::min(*policy.shift, 62U) + 1 : 0;
    return static_cast<Byte>((policy.per_message ? 0x80 : 0) | code);
}

KeyPolicy decode_policy(Byte value) noexcept {
    KeyPolicy policy;
    policy.per_message = (value & 0x80) != 0;
    if ((value & 0x7F) != 0) policy.shift = static_cast<unsigned>(value & 0x7F) - 1;
    return policy;
}

}  // namespace

Handshake::Handshake(Role role, const Identity& identity, std::uint8_t offered_suites, const std::array<Byte, 32>* psk,
                     const KeyPolicy& key_policy)
    : role_(role), identity_(&identity), own_suites_(offered_suites) {
    if (role == Role::Initiator) key_policy_ = key_policy;
    if (psk != nullptr) {
        psk_ = *psk;
        has_psk_ = true;
    }
    if (role == Role::Initiator) offered_ = static_cast<std::uint8_t>(offered_suites | (has_psk_ ? kPskFlag : 0));
    random_bytes(ephemeral_secret_);
    crypto_x25519_public_key(ephemeral_public_.data(), ephemeral_secret_.data());
}

Handshake::~Handshake() {
    crypto_wipe(ephemeral_secret_.data(), ephemeral_secret_.size());
    crypto_wipe(psk_.data(), psk_.size());
    crypto_wipe(&keys_, sizeof(keys_));
}

std::array<Byte, Handshake::kInitSize> Handshake::init() const noexcept {
    std::array<Byte, kInitSize> out{};
    std::memcpy(out.data(), ephemeral_public_.data(), 32);
    out[32] = offered_;
    out[33] = encode_policy(key_policy_);
    return out;
}

std::array<Byte, 75> Handshake::transcript(const char* label) const noexcept {
    const auto& initiator = role_ == Role::Initiator ? ephemeral_public_ : remote_ephemeral_;
    const auto& responder = role_ == Role::Initiator ? remote_ephemeral_ : ephemeral_public_;
    std::array<Byte, 75> out{};
    std::memcpy(out.data(), label, 8);
    std::memcpy(out.data() + 8, initiator.data(), 32);
    std::memcpy(out.data() + 40, responder.data(), 32);
    out[72] = offered_;
    out[73] = static_cast<Byte>(suite_);
    out[74] = encode_policy(key_policy_);
    if (has_psk_) {
        // Proof of the pre-shared key: the signed bytes carry a MAC of the transcript under the key, in place of the
        // responder's ephemeral key (which the MAC covers). A peer with another key signs, or verifies, other bytes,
        // so the handshake fails here, before either side takes the session for established.
        std::array<Byte, 32> mac{};
        crypto_blake2b_keyed(mac.data(), mac.size(), psk_.data(), psk_.size(), out.data(), out.size());
        std::memcpy(out.data() + 40, mac.data(), 32);
    }
    return out;
}

bool Handshake::derive_keys() {
    std::array<Byte, 32> shared{};
    crypto_x25519(shared.data(), ephemeral_secret_.data(), remote_ephemeral_.data());

    const std::array<Byte, 32> zero{};
    if (crypto_verify32(shared.data(), zero.data()) == 0) return false;

    const auto& initiator = role_ == Role::Initiator ? ephemeral_public_ : remote_ephemeral_;
    const auto& responder = role_ == Role::Initiator ? remote_ephemeral_ : ephemeral_public_;

    std::array<Byte, sizeof(kKeyLabel) - 1 + 32 * 3 + 3> input{};
    Byte* cursor = input.data();
    std::memcpy(cursor, kKeyLabel, sizeof(kKeyLabel) - 1);
    cursor += sizeof(kKeyLabel) - 1;
    std::memcpy(cursor, shared.data(), 32);
    cursor += 32;
    std::memcpy(cursor, initiator.data(), 32);
    cursor += 32;
    std::memcpy(cursor, responder.data(), 32);
    cursor += 32;
    cursor[0] = offered_;
    cursor[1] = static_cast<Byte>(suite_);
    cursor[2] = encode_policy(key_policy_);

    std::array<Byte, 64> okm{};
    if (has_psk_) {
        crypto_blake2b_keyed(okm.data(), okm.size(), psk_.data(), psk_.size(), input.data(), input.size());
    } else {
        crypto_blake2b(okm.data(), okm.size(), input.data(), input.size());
    }

    const Byte* first = okm.data();
    const Byte* second = okm.data() + 32;
    std::memcpy(keys_.send.data(), role_ == Role::Initiator ? first : second, 32);
    std::memcpy(keys_.receive.data(), role_ == Role::Initiator ? second : first, 32);

    crypto_wipe(shared.data(), shared.size());
    crypto_wipe(okm.data(), okm.size());
    crypto_wipe(input.data(), input.size());
    return true;
}

Result<std::array<Byte, Handshake::kResponseSize>> Handshake::respond(BufferView init) {
    if (role_ != Role::Responder || init.size() != kInitSize) return Error::HandshakeFailed;
    std::memcpy(remote_ephemeral_.data(), init.data(), 32);
    offered_ = init.data()[32];
    key_policy_ = decode_policy(init.data()[33]);
    has_remote_ = true;

    // An offer that includes an encrypting suite must include the mandatory one. The strongest common suite wins; the
    // suites without encryption are in an offer only when the initiator asked for exactly that, and in `own_suites_`
    // only when this node allows them, so neither side can be pushed down to them.
    const std::uint8_t encrypting = suite_bit(CipherSuite::ChaCha20Poly1305) | suite_bit(CipherSuite::Aes256Gcm);
    // Both ends must agree on using a pre-shared key; a mismatch cannot end well, so it ends now.
    if (((offered_ & kPskFlag) != 0) != has_psk_) return Error::HandshakeFailed;
    const std::uint8_t common = offered_ & own_suites_;
    if (common == 0 || ((offered_ & encrypting) != 0 && (offered_ & suite_bit(CipherSuite::ChaCha20Poly1305)) == 0)) {
        return Error::HandshakeFailed;
    }
    if ((common & suite_bit(CipherSuite::Aes256Gcm)) != 0) suite_ = CipherSuite::Aes256Gcm;
    else if ((common & suite_bit(CipherSuite::ChaCha20Poly1305)) != 0) suite_ = CipherSuite::ChaCha20Poly1305;
    else if ((common & suite_bit(CipherSuite::AuthOnly)) != 0) suite_ = CipherSuite::AuthOnly;
    else suite_ = CipherSuite::None;
    if (!derive_keys()) return Error::HandshakeFailed;

    const auto signature = identity_->sign(transcript(kResponderLabel));
    std::array<Byte, kResponseSize> out{};
    std::memcpy(out.data(), ephemeral_public_.data(), 32);
    out[32] = static_cast<Byte>(suite_);
    std::memcpy(out.data() + 33, identity_->public_key().data(), 32);
    std::memcpy(out.data() + 65, signature.data(), 64);
    return out;
}

Result<std::array<Byte, Handshake::kFinishSize>> Handshake::finish_initiator(BufferView response) {
    if (role_ != Role::Initiator || response.size() != kResponseSize) return Error::HandshakeFailed;
    std::memcpy(remote_ephemeral_.data(), response.data(), 32);
    has_remote_ = true;
    const Byte chosen = response.data()[32];
    if (chosen < static_cast<Byte>(CipherSuite::ChaCha20Poly1305) || chosen > static_cast<Byte>(CipherSuite::None)) {
        return Error::HandshakeFailed;
    }
    suite_ = static_cast<CipherSuite>(chosen);
    if ((offered_ & suite_bit(suite_)) == 0) return Error::HandshakeFailed;
    std::memcpy(peer_identity_.data(), response.data() + 33, 32);
    Signature signature{};
    std::memcpy(signature.data(), response.data() + 65, 64);

    if (!verify_signature(peer_identity_, transcript(kResponderLabel), signature)) return Error::AuthenticationFailed;
    if (!derive_keys()) return Error::HandshakeFailed;

    const auto own_signature = identity_->sign(transcript(kInitiatorLabel));
    std::array<Byte, kFinishSize> out{};
    std::memcpy(out.data(), identity_->public_key().data(), 32);
    std::memcpy(out.data() + 32, own_signature.data(), 64);
    return out;
}

Result<void> Handshake::finish_responder(BufferView finish) {
    if (role_ != Role::Responder || !has_remote_ || finish.size() != kFinishSize) return Error::HandshakeFailed;
    PublicKey identity{};
    std::memcpy(identity.data(), finish.data(), 32);
    Signature signature{};
    std::memcpy(signature.data(), finish.data() + 32, 64);

    if (!verify_signature(identity, transcript(kInitiatorLabel), signature)) return Error::AuthenticationFailed;
    peer_identity_ = identity;
    return {};
}

Rekey::Rekey(Handshake::Role role, const Identity& identity, const PublicKey& peer_identity, unsigned number)
    : role_(role), identity_(&identity), peer_identity_(peer_identity), number_(number & 0xFF) {
    random_bytes(secret_);
    auto& own = role == Handshake::Role::Initiator ? initiator_ : responder_;
    crypto_x25519_public_key(own.data(), secret_.data());
}

Rekey::~Rekey() {
    crypto_wipe(secret_.data(), secret_.size());
    crypto_wipe(&keys_, sizeof(keys_));
}

// "zephyr/" and a digit, the exchange number, both ephemeral keys (the reply's is zero in the init).
std::array<Byte, 73> Rekey::signed_bytes(char label, bool with_reply) const noexcept {
    std::array<Byte, 73> out{};
    std::memcpy(out.data(), "zephyr/", 7);
    out[7] = static_cast<Byte>(label);
    out[8] = static_cast<Byte>(number_);
    std::memcpy(out.data() + 9, initiator_.data(), 32);
    if (with_reply) std::memcpy(out.data() + 41, responder_.data(), 32);
    return out;
}

bool Rekey::derive_keys() {
    const auto& remote = role_ == Handshake::Role::Initiator ? responder_ : initiator_;
    std::array<Byte, 32> shared{};
    crypto_x25519(shared.data(), secret_.data(), remote.data());
    const std::array<Byte, 32> zero{};
    if (crypto_verify32(shared.data(), zero.data()) == 0) return false;

    std::array<Byte, sizeof("zephyr/rk") - 1 + 32 * 3 + 1> input{};
    Byte* cursor = input.data();
    std::memcpy(cursor, "zephyr/rk", sizeof("zephyr/rk") - 1);
    cursor += sizeof("zephyr/rk") - 1;
    std::memcpy(cursor, shared.data(), 32);
    cursor += 32;
    std::memcpy(cursor, initiator_.data(), 32);
    cursor += 32;
    std::memcpy(cursor, responder_.data(), 32);
    cursor += 32;
    *cursor = static_cast<Byte>(number_);

    std::array<Byte, 64> okm{};
    crypto_blake2b(okm.data(), okm.size(), input.data(), input.size());
    std::memcpy(keys_.send.data(), role_ == Handshake::Role::Initiator ? okm.data() : okm.data() + 32, 32);
    std::memcpy(keys_.receive.data(), role_ == Handshake::Role::Initiator ? okm.data() + 32 : okm.data(), 32);
    crypto_wipe(shared.data(), shared.size());
    crypto_wipe(okm.data(), okm.size());
    crypto_wipe(input.data(), input.size());
    return true;
}

std::array<Byte, Rekey::kInitSize> Rekey::init() const noexcept {
    std::array<Byte, kInitSize> out{};
    out[0] = static_cast<Byte>(number_);
    std::memcpy(out.data() + 1, initiator_.data(), 32);
    const auto signature = identity_->sign(signed_bytes('1', false));
    std::memcpy(out.data() + 33, signature.data(), 64);
    return out;
}

Result<std::array<Byte, Rekey::kReplySize>> Rekey::respond(BufferView init) {
    if (role_ != Handshake::Role::Responder || init.size() != kInitSize || init.data()[0] != number_) {
        return Error::HandshakeFailed;
    }
    std::memcpy(initiator_.data(), init.data() + 1, 32);
    Signature signature{};
    std::memcpy(signature.data(), init.data() + 33, 64);
    if (!verify_signature(peer_identity_, signed_bytes('1', false), signature)) return Error::AuthenticationFailed;
    if (!derive_keys()) return Error::HandshakeFailed;

    std::array<Byte, kReplySize> out{};
    out[0] = static_cast<Byte>(number_);
    std::memcpy(out.data() + 1, responder_.data(), 32);
    const auto own = identity_->sign(signed_bytes('2', true));
    std::memcpy(out.data() + 33, own.data(), 64);
    return out;
}

Result<void> Rekey::finish(BufferView reply) {
    if (role_ != Handshake::Role::Initiator || reply.size() != kReplySize || reply.data()[0] != number_) {
        return Error::HandshakeFailed;
    }
    std::memcpy(responder_.data(), reply.data() + 1, 32);
    Signature signature{};
    std::memcpy(signature.data(), reply.data() + 33, 64);
    if (!verify_signature(peer_identity_, signed_bytes('2', true), signature)) return Error::AuthenticationFailed;
    if (!derive_keys()) return Error::HandshakeFailed;
    return {};
}

}  // namespace zephyr
