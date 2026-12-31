#include "zephyr/crypto/handshake.hpp"

#include <algorithm>
#include <cstring>
#include <future>
#include <initializer_list>
#include <system_error>
#include <thread>

#include "monocypher.h"

namespace zephyr {

namespace {

constexpr char kResponderLabel = 'r';
constexpr char kInitiatorLabel = 'i';

// BLAKE2b of a label (with its final zero, so no label is the start of another) and some byte strings, keyed when `key`
// is given.
void derive(MutableBufferView out, const std::array<Byte, 32>* key, const char* label,
            std::initializer_list<BufferView> parts) noexcept {
    crypto_blake2b_ctx context;
    if (key != nullptr) {
        crypto_blake2b_keyed_init(&context, out.size(), key->data(), key->size());
    } else {
        crypto_blake2b_init(&context, out.size());
    }
    crypto_blake2b_update(&context, reinterpret_cast<const Byte*>(label), std::strlen(label) + 1);
    for (const BufferView part : parts) crypto_blake2b_update(&context, part.data(), part.size());
    crypto_blake2b_final(&context, out.data());
}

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
    // The shift is used unchecked in the key schedule (1 << shift, sequence >> shift): a peer-supplied value above 62
    // is undefined behaviour. Honest peers never send one (encode_policy caps at 62); clamp a hostile one.
    if ((value & 0x7F) != 0) policy.shift = std::min<unsigned>(static_cast<unsigned>(value & 0x7F) - 1, 62U);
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
    crypto_wipe(master_.data(), master_.size());
    crypto_wipe(resumption_.data(), resumption_.size());
    crypto_wipe(&keys_, sizeof(keys_));
}

Handshake::Echo Handshake::echo_of(const std::array<Byte, 32>& initiator_ephemeral) noexcept {
    Echo out{};
    derive(out, nullptr, "zephyr/9 echo", {initiator_ephemeral});
    return out;
}

bool Handshake::answers(BufferView body, const std::array<Byte, 32>& initiator_ephemeral) noexcept {
    if (body.size() < kEchoSize) return false;
    const Echo expected = echo_of(initiator_ephemeral);
    return std::memcmp(body.data() + body.size() - kEchoSize, expected.data(), kEchoSize) == 0;
}

std::array<Byte, Handshake::kInitSize> Handshake::init(const Cookie& cookie) const noexcept {
    std::array<Byte, kInitSize> out{};
    std::memcpy(out.data(), ephemeral_public_.data(), 32);
    out[32] = offered_;
    out[33] = encode_policy(key_policy_);
    std::memcpy(out.data() + kCookieAt, cookie.data(), cookie.size());
    return out;
}

// The secret both ends share after the two ephemeral keys: everything said in clear is in it (the cookie proves an address
// and is not part of the exchange), and so is the pre-shared key, so an end with another one cannot open what the
// other seals.
bool Handshake::derive_master() noexcept {
    std::array<Byte, 32> shared{};
    crypto_x25519(shared.data(), ephemeral_secret_.data(), remote_ephemeral_.data());
    const std::array<Byte, 32> zero{};
    if (crypto_verify32(shared.data(), zero.data()) == 0) return false;

    const auto& initiator = role_ == Role::Initiator ? ephemeral_public_ : remote_ephemeral_;
    const auto& responder = role_ == Role::Initiator ? remote_ephemeral_ : ephemeral_public_;
    const std::array<Byte, 3> terms{offered_, encode_policy(key_policy_), static_cast<Byte>(suite_)};
    derive(transcript_, nullptr, "zephyr/9 transcript", {initiator, responder, terms});
    derive(master_, has_psk_ ? &psk_ : nullptr, "zephyr/9 master", {shared, transcript_});
    crypto_wipe(shared.data(), shared.size());
    return true;
}

void Handshake::derive_session(const PublicKey& initiator, const PublicKey& responder) noexcept {
    std::array<Byte, 64> okm{};
    derive(okm, &master_, "zephyr/9 session", {initiator, responder});
    std::memcpy(keys_.send.data(), okm.data() + (role_ == Role::Initiator ? 0 : 32), 32);
    std::memcpy(keys_.receive.data(), okm.data() + (role_ == Role::Initiator ? 32 : 0), 32);
    derive(resumption_, &master_, "zephyr/9 resumption", {initiator, responder});
    crypto_wipe(okm.data(), okm.size());
}

// The responder signs before it knows who the initiator is: that field is then zero.
Handshake::Signed Handshake::signed_bytes(char label, const PublicKey& responder, const PublicKey& initiator) const noexcept {
    Signed out{};
    std::memcpy(out.data(), "zephyr9", 7);
    out[7] = static_cast<Byte>(label);
    std::memcpy(out.data() + 8, transcript_.data(), 32);
    std::memcpy(out.data() + 40, responder.data(), 32);
    std::memcpy(out.data() + 72, initiator.data(), 32);
    return out;
}

// identity key || signature, sealed under a key used for this one message.
Handshake::Sealed Handshake::seal(char label, const Signature& signature) const noexcept {
    Secret key{};
    derive(key, &master_, "zephyr/9 identity", {BufferView(reinterpret_cast<const Byte*>(&label), 1)});
    std::array<Byte, 96> plain{};
    std::memcpy(plain.data(), identity_->public_key().data(), 32);
    std::memcpy(plain.data() + 32, signature.data(), 64);
    const std::array<Byte, 24> nonce{};
    Sealed out{};
    crypto_aead_lock(out.data(), out.data() + plain.size(), key.data(), nonce.data(), nullptr, 0, plain.data(), plain.size());
    crypto_wipe(key.data(), key.size());
    return out;
}

bool Handshake::open(char label, const Byte* sealed, PublicKey& identity, Signature& signature) const noexcept {
    Secret key{};
    derive(key, &master_, "zephyr/9 identity", {BufferView(reinterpret_cast<const Byte*>(&label), 1)});
    std::array<Byte, 96> plain{};
    const std::array<Byte, 24> nonce{};
    const bool ok = crypto_aead_unlock(plain.data(), sealed + plain.size(), key.data(), nonce.data(), nullptr, 0, sealed,
                                       plain.size()) == 0;
    crypto_wipe(key.data(), key.size());
    if (!ok) return false;
    std::memcpy(identity.data(), plain.data(), 32);
    std::memcpy(signature.data(), plain.data() + 32, 64);
    return true;
}

Handshake::Secret Handshake::resumption_secret() const noexcept { return resumption_; }

bool Handshake::uses_key(const std::array<Byte, 32>* psk) const noexcept {
    if (psk == nullptr || !has_psk_) return (psk != nullptr) == has_psk_;
    return crypto_verify32(psk_.data(), psk->data()) == 0;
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
    if (!derive_master()) return Error::HandshakeFailed;

    const auto sealed = seal(kResponderLabel, identity_->sign(signed_bytes(kResponderLabel, identity_->public_key(), {})));
    const Echo echo = echo_of(remote_ephemeral_);
    std::array<Byte, kResponseSize> out{};
    std::memcpy(out.data(), ephemeral_public_.data(), 32);
    out[32] = static_cast<Byte>(suite_);
    std::memcpy(out.data() + 33, sealed.data(), sealed.size());
    std::memcpy(out.data() + 33 + sealed.size(), echo.data(), echo.size());
    return out;
}

Result<std::array<Byte, Handshake::kFinishSize>> Handshake::finish_initiator(BufferView response) {
    if (role_ != Role::Initiator || response.size() != kResponseSize || !answers(response, ephemeral_public_)) return Error::HandshakeFailed;
    std::memcpy(remote_ephemeral_.data(), response.data(), 32);
    has_remote_ = true;
    const Byte chosen = response.data()[32];
    if (chosen < static_cast<Byte>(CipherSuite::ChaCha20Poly1305) || chosen > static_cast<Byte>(CipherSuite::Aegis128L)) {
        return Error::HandshakeFailed;
    }
    suite_ = static_cast<CipherSuite>(chosen);
    if ((offered_ & suite_bit(suite_)) == 0) return Error::HandshakeFailed;
    if (!derive_master()) return Error::HandshakeFailed;
    Signature signature{};
    if (!open(kResponderLabel, response.data() + 33, peer_identity_, signature)) return Error::AuthenticationFailed;

    // The check of the responder's signature is the longest step and needs nothing from the rest, so it runs on another
    // core while this one derives the session keys and signs. Nothing of either leaves this function unless it passes.
    const auto signed_by_responder = signed_bytes(kResponderLabel, peer_identity_, {});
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
    derive_session(identity_->public_key(), peer_identity_);
    const auto out = seal(kInitiatorLabel,
                          identity_->sign(signed_bytes(kInitiatorLabel, peer_identity_, identity_->public_key())));
    if (!(verified.valid() ? verified.get() : check())) {
        crypto_wipe(&keys_, sizeof(keys_));
        crypto_wipe(resumption_.data(), resumption_.size());
        return Error::AuthenticationFailed;
    }
    return out;
}

Result<void> Handshake::finish_responder(BufferView finish) {
    if (role_ != Role::Responder || !has_remote_ || finish.size() != kFinishSize) return Error::HandshakeFailed;
    PublicKey identity{};
    Signature signature{};
    if (!open(kInitiatorLabel, finish.data(), identity, signature) ||
        !verify_signature(identity, signed_bytes(kInitiatorLabel, identity_->public_key(), identity), signature)) {
        return Error::AuthenticationFailed;
    }
    peer_identity_ = identity;
    derive_session(identity, identity_->public_key());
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

// "zephyr/" and a digit, the exchange number, both ephemeral keys (the reply's is zero in the init), both identities:
// a signature made for one peer is worth nothing in a session with another.
std::array<Byte, 137> Rekey::signed_bytes(char label, bool with_reply) const noexcept {
    std::array<Byte, 137> out{};
    std::memcpy(out.data(), "zephyr/", 7);
    out[7] = static_cast<Byte>(label);
    out[8] = static_cast<Byte>(number_);
    std::memcpy(out.data() + 9, initiator_.data(), 32);
    if (with_reply) std::memcpy(out.data() + 41, responder_.data(), 32);
    const bool initiator = role_ == Handshake::Role::Initiator;
    std::memcpy(out.data() + 73, (initiator ? identity_->public_key() : peer_identity_).data(), 32);
    std::memcpy(out.data() + 105, (initiator ? peer_identity_ : identity_->public_key()).data(), 32);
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
    const auto echo = Handshake::echo_of(remote);
    std::memcpy(out.data() + 49, echo.data(), echo.size());
    return out;
}

bool Resumption::answered_by(BufferView body) const noexcept {
    std::array<Byte, 32> own{};
    std::memcpy(own.data(), init_.data(), own.size());
    return Handshake::answers(body, own);
}

Result<void> Resumption::finish(BufferView response) {
    if (response.size() != kResponseSize || !answered_by(response)) return Error::HandshakeFailed;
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
