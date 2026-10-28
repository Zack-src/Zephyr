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

Handshake::Handshake(Role role, const Identity& identity) : role_(role), identity_(&identity) {
    random_bytes(ephemeral_secret_);
    crypto_x25519_public_key(ephemeral_public_.data(), ephemeral_secret_.data());
}

Handshake::~Handshake() {
    crypto_wipe(ephemeral_secret_.data(), ephemeral_secret_.size());
    crypto_wipe(&keys_, sizeof(keys_));
}

std::array<Byte, 72> Handshake::transcript(const char* label) const noexcept {
    const auto& initiator = role_ == Role::Initiator ? ephemeral_public_ : remote_ephemeral_;
    const auto& responder = role_ == Role::Initiator ? remote_ephemeral_ : ephemeral_public_;
    std::array<Byte, 72> out{};
    std::memcpy(out.data(), label, 8);
    std::memcpy(out.data() + 8, initiator.data(), 32);
    std::memcpy(out.data() + 40, responder.data(), 32);
    return out;
}

bool Handshake::derive_keys() {
    std::array<Byte, 32> shared{};
    crypto_x25519(shared.data(), ephemeral_secret_.data(), remote_ephemeral_.data());

    const std::array<Byte, 32> zero{};
    if (crypto_verify32(shared.data(), zero.data()) == 0) return false;

    const auto& initiator = role_ == Role::Initiator ? ephemeral_public_ : remote_ephemeral_;
    const auto& responder = role_ == Role::Initiator ? remote_ephemeral_ : ephemeral_public_;

    std::array<Byte, sizeof(kKeyLabel) - 1 + 32 * 3> input{};
    Byte* cursor = input.data();
    std::memcpy(cursor, kKeyLabel, sizeof(kKeyLabel) - 1);
    cursor += sizeof(kKeyLabel) - 1;
    std::memcpy(cursor, shared.data(), 32);
    cursor += 32;
    std::memcpy(cursor, initiator.data(), 32);
    cursor += 32;
    std::memcpy(cursor, responder.data(), 32);

    std::array<Byte, 64> okm{};
    crypto_blake2b(okm.data(), okm.size(), input.data(), input.size());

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
    std::memcpy(remote_ephemeral_.data(), init.data(), kInitSize);
    has_remote_ = true;
    if (!derive_keys()) return Error::HandshakeFailed;

    const auto signature = identity_->sign(transcript(kResponderLabel));
    std::array<Byte, kResponseSize> out{};
    std::memcpy(out.data(), ephemeral_public_.data(), 32);
    std::memcpy(out.data() + 32, identity_->public_key().data(), 32);
    std::memcpy(out.data() + 64, signature.data(), 64);
    return out;
}

Result<std::array<Byte, Handshake::kFinishSize>> Handshake::finish_initiator(BufferView response) {
    if (role_ != Role::Initiator || response.size() != kResponseSize) return Error::HandshakeFailed;
    std::memcpy(remote_ephemeral_.data(), response.data(), 32);
    has_remote_ = true;
    std::memcpy(peer_identity_.data(), response.data() + 32, 32);
    Signature signature{};
    std::memcpy(signature.data(), response.data() + 64, 64);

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

}  // namespace zephyr
