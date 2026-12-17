#include "zephyr/crypto/handshake.hpp"

#include <algorithm>
#include <cstring>
#include <future>
#include <system_error>
#include <thread>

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
    ephemeral_public_ = x25519_public_key(ephemeral_secret_);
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

Handshake::Secret Handshake::resumption_secret() const noexcept {
    static constexpr char kLabel[] = "zephyr/res";
    std::array<Byte, sizeof(kLabel) - 1 + 64> input{};
    const auto& first = role_ == Role::Initiator ? keys_.send : keys_.receive;
    const auto& second = role_ == Role::Initiator ? keys_.receive : keys_.send;
    std::memcpy(input.data(), kLabel, sizeof(kLabel) - 1);
    std::memcpy(input.data() + sizeof(kLabel) - 1, first.data(), 32);
    std::memcpy(input.data() + sizeof(kLabel) - 1 + 32, second.data(), 32);
    Secret out{};
    crypto_blake2b(out.data(), out.size(), input.data(), input.size());
    crypto_wipe(input.data(), input.size());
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
    const std::uint8_t encrypting = suite_bit(CipherSuite::ChaCha20Poly1305) | suite_bit(CipherSuite::Aes256Gcm) | suite_bit(CipherSuite::Aegis128L);
    // Both ends must agree on using a pre-shared key; a mismatch cannot end well, so it ends now.
    if (((offered_ & kPskFlag) != 0) != has_psk_) return Error::HandshakeFailed;
    const std::uint8_t common = offered_ & own_suites_;
    if (common == 0 || ((offered_ & encrypting) != 0 && (offered_ & suite_bit(CipherSuite::ChaCha20Poly1305)) == 0)) {
        return Error::HandshakeFailed;
    }
    if ((common & suite_bit(CipherSuite::Aegis128L)) != 0) suite_ = CipherSuite::Aegis128L;
    else if ((common & suite_bit(CipherSuite::Aes256Gcm)) != 0) suite_ = CipherSuite::Aes256Gcm;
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
    if (chosen < static_cast<Byte>(CipherSuite::ChaCha20Poly1305) || chosen > static_cast<Byte>(CipherSuite::Aegis128L)) {
        return Error::HandshakeFailed;
    }
    suite_ = static_cast<CipherSuite>(chosen);
    if ((offered_ & suite_bit(suite_)) == 0) return Error::HandshakeFailed;
    std::memcpy(peer_identity_.data(), response.data() + 33, 32);
    Signature signature{};
    std::memcpy(signature.data(), response.data() + 65, 64);

    // The check of the responder's signature is the longest step and needs nothing from the other two, so it runs on
    // another core while this one derives the keys and signs. Nothing of either leaves this function unless it passes.
    const auto signed_by_responder = transcript(kResponderLabel);
    const auto check = [this, &signed_by_responder, &signature] {
        return verify_signature(peer_identity_, signed_by_responder, signature);
    };
    std::future<bool> verified;
    if (std::thread::hardware_concurrency() > 1) {
        try {
            verified = std::async(std::launch::async, check);
        } catch (const std::system_error&) {
            // No thread to be had: checked below, on this one.
        }
    }
    const bool derived = derive_keys();
    const auto own_signature = identity_->sign(transcript(kInitiatorLabel));
    if (!(verified.valid() ? verified.get() : check())) {
        crypto_wipe(&keys_, sizeof(keys_));
        return Error::AuthenticationFailed;
    }
    if (!derived) return Error::HandshakeFailed;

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
    own = x25519_public_key(secret_);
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

namespace zephyr {

namespace {

std::uint64_t ticket_millis(TicketKeeper::Clock::time_point at) noexcept {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(at.time_since_epoch()).count());
}

CipherSuite strongest_encrypting(std::uint8_t common) noexcept {
    if ((common & suite_bit(CipherSuite::Aegis128L)) != 0) return CipherSuite::Aegis128L;
    if ((common & suite_bit(CipherSuite::Aes256Gcm)) != 0) return CipherSuite::Aes256Gcm;
    return CipherSuite::ChaCha20Poly1305;
}

}  // namespace

TicketKeeper::TicketKeeper() { random_bytes(key_); }

TicketKeeper::~TicketKeeper() { crypto_wipe(key_.data(), key_.size()); }

TicketKeeper::Ticket TicketKeeper::issue(const Handshake::Secret& secret, const PublicKey& initiator,
                                         Clock::time_point expires) const {
    std::array<Byte, 88> plain{};
    std::memcpy(plain.data(), secret.data(), 32);
    std::memcpy(plain.data() + 32, initiator.data(), 32);
    const std::uint64_t until = ticket_millis(expires);
    for (std::size_t i = 0; i < 8; ++i) plain[64 + i] = static_cast<Byte>(until >> (8 * i));
    random_bytes(MutableBufferView(plain.data() + 72, 16));
    Ticket ticket{};
    random_bytes(MutableBufferView(ticket.data(), 24));
    crypto_aead_lock(ticket.data() + 40, ticket.data() + 24, key_.data(), ticket.data(), nullptr, 0, plain.data(),
                     plain.size());
    crypto_wipe(plain.data(), plain.size());
    return ticket;
}

std::optional<TicketKeeper::Contents> TicketKeeper::read(const Byte* ticket, Clock::time_point now) const {
    std::array<Byte, 88> plain{};
    if (crypto_aead_unlock(plain.data(), ticket + 24, key_.data(), ticket, nullptr, 0, ticket + 40, plain.size()) != 0) {
        return std::nullopt;
    }
    Contents contents;
    std::memcpy(contents.secret.data(), plain.data(), 32);
    std::memcpy(contents.initiator.data(), plain.data() + 32, 32);
    for (std::size_t i = 0; i < 8; ++i) contents.expires |= std::uint64_t{plain[64 + i]} << (8 * i);
    std::memcpy(contents.id.data(), plain.data() + 72, 16);
    crypto_wipe(plain.data(), plain.size());
    if (ticket_millis(now) >= contents.expires) return std::nullopt;
    return contents;
}

bool TicketKeeper::spend(const Contents& contents, Clock::time_point now) {
    if (spent_.size() >= kMaxSpent) {
        // An expired ticket is refused by its date: it no longer needs remembering.
        const std::uint64_t at = ticket_millis(now);
        std::erase_if(spent_, [at](const auto& entry) { return entry.second <= at; });
        if (spent_.size() >= kMaxSpent) return false;
    }
    return spent_.emplace(contents.id, contents.expires).second;
}

Resumption::Resumption(const Handshake::Secret& secret, const TicketKeeper::Ticket& ticket, std::uint8_t offered,
                       const KeyPolicy& policy)
    : secret_(secret), key_policy_(policy) {
    random_bytes(ephemeral_secret_);
    const auto own = x25519_public_key(ephemeral_secret_);
    std::memcpy(init_.data(), own.data(), 32);
    init_[32] = offered;
    init_[33] = encode_policy(policy);
    std::memcpy(init_.data() + 34, ticket.data(), ticket.size());
    static constexpr char kLabel[] = "zephyr/rb";
    crypto_blake2b_ctx mac;
    crypto_blake2b_keyed_init(&mac, 16, secret_.data(), secret_.size());
    crypto_blake2b_update(&mac, reinterpret_cast<const Byte*>(kLabel), sizeof(kLabel) - 1);
    crypto_blake2b_update(&mac, init_.data(), kInitSize - 16);
    crypto_blake2b_final(&mac, init_.data() + kInitSize - 16);
}

Resumption::Resumption(const Handshake::Secret& secret) : secret_(secret) { random_bytes(ephemeral_secret_); }

Resumption::~Resumption() {
    crypto_wipe(secret_.data(), secret_.size());
    crypto_wipe(ephemeral_secret_.data(), ephemeral_secret_.size());
    crypto_wipe(next_secret_.data(), next_secret_.size());
    crypto_wipe(&keys_, sizeof(keys_));
}

bool Resumption::authentic(BufferView init) const noexcept {
    if (init.size() != kInitSize) return false;
    static constexpr char kLabel[] = "zephyr/rb";
    std::array<Byte, 16> expected{};
    crypto_blake2b_ctx mac;
    crypto_blake2b_keyed_init(&mac, 16, secret_.data(), secret_.size());
    crypto_blake2b_update(&mac, reinterpret_cast<const Byte*>(kLabel), sizeof(kLabel) - 1);
    crypto_blake2b_update(&mac, init.data(), kInitSize - 16);
    crypto_blake2b_final(&mac, expected.data());
    return crypto_verify16(expected.data(), init.data() + kInitSize - 16) == 0;
}

// Keys, confirmation tag and the next resumption secret, all from the secret, the fresh shared point and everything both
// messages said.
bool Resumption::derive(const std::array<Byte, 32>& remote, bool initiator, std::array<Byte, 16>& confirmation) {
    std::array<Byte, 32> shared{};
    crypto_x25519(shared.data(), ephemeral_secret_.data(), remote.data());
    const std::array<Byte, 32> zero{};
    if (crypto_verify32(shared.data(), zero.data()) == 0) return false;

    const Byte suite = static_cast<Byte>(suite_);
    const auto expand = [&](const char* label, Byte* out, std::size_t size) {
        crypto_blake2b_ctx context;
        crypto_blake2b_keyed_init(&context, size, secret_.data(), secret_.size());
        crypto_blake2b_update(&context, reinterpret_cast<const Byte*>(label), std::strlen(label) + 1);
        crypto_blake2b_update(&context, shared.data(), shared.size());
        crypto_blake2b_update(&context, init_.data(), init_.size());
        crypto_blake2b_update(&context, responder_.data(), responder_.size());
        crypto_blake2b_update(&context, &suite, 1);
        crypto_blake2b_final(&context, out);
    };
    std::array<Byte, 64> okm{};
    expand("zephyr/resume keys", okm.data(), okm.size());
    std::memcpy(keys_.send.data(), okm.data() + (initiator ? 0 : 32), 32);
    std::memcpy(keys_.receive.data(), okm.data() + (initiator ? 32 : 0), 32);
    expand("zephyr/resume confirm", confirmation.data(), confirmation.size());
    expand("zephyr/resume next", next_secret_.data(), next_secret_.size());
    crypto_wipe(okm.data(), okm.size());
    crypto_wipe(shared.data(), shared.size());
    return true;
}

Result<std::array<Byte, Resumption::kResponseSize>> Resumption::respond(BufferView init, std::uint8_t own_suites) {
    if (!authentic(init)) return Error::AuthenticationFailed;
    std::memcpy(init_.data(), init.data(), kInitSize);
    constexpr std::uint8_t kEncrypting = suite_bit(CipherSuite::ChaCha20Poly1305) | suite_bit(CipherSuite::Aes256Gcm) |
                                         suite_bit(CipherSuite::Aegis128L);
    const auto common = static_cast<std::uint8_t>(init_[32] & own_suites & kEncrypting);
    if (common == 0) return Error::HandshakeFailed;
    suite_ = strongest_encrypting(common);
    key_policy_ = decode_policy(init_[33]);
    responder_ = x25519_public_key(ephemeral_secret_);
    std::array<Byte, 32> remote{};
    std::memcpy(remote.data(), init_.data(), 32);
    std::array<Byte, 16> confirmation{};
    if (!derive(remote, false, confirmation)) return Error::HandshakeFailed;
    std::array<Byte, kResponseSize> out{};
    std::memcpy(out.data(), responder_.data(), 32);
    out[32] = static_cast<Byte>(suite_);
    std::memcpy(out.data() + 33, confirmation.data(), 16);
    return out;
}

Result<void> Resumption::finish(BufferView response) {
    if (response.size() != kResponseSize) return Error::HandshakeFailed;
    const Byte chosen = response.data()[32];
    if (chosen != static_cast<Byte>(CipherSuite::ChaCha20Poly1305) && chosen != static_cast<Byte>(CipherSuite::Aes256Gcm) &&
        chosen != static_cast<Byte>(CipherSuite::Aegis128L)) {
        return Error::HandshakeFailed;
    }
    suite_ = static_cast<CipherSuite>(chosen);
    if ((init_[32] & suite_bit(suite_)) == 0) return Error::HandshakeFailed;
    std::memcpy(responder_.data(), response.data(), 32);
    std::array<Byte, 16> confirmation{};
    if (!derive(responder_, true, confirmation)) return Error::HandshakeFailed;
    if (crypto_verify16(confirmation.data(), response.data() + 33) != 0) {
        crypto_wipe(&keys_, sizeof(keys_));
        return Error::AuthenticationFailed;
    }
    return {};
}

}  // namespace zephyr
