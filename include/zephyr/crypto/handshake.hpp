#pragma once

#include <array>
#include <chrono>
#include <map>
#include <optional>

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

    // Init: ephemeral key, offer byte (cipher suites and flags), key policy byte, address cookie (zeros until the
    // responder asks for one), zeros up to the size of the response, so an init from a spoofed address is never answered
    // with more than it cost.
    // Response: ephemeral key, chosen suite, sealed(identity key, signature), echo of the init.
    // Finish: sealed(identity key, signature).
    // Identities travel sealed under keys only the two ends of the exchange can derive. Each signature covers the
    // offer, the choice, both ephemeral keys and the identities known so far, and the session keys are derived from both
    // identities: nobody in the middle can put another identity in the place of one end's (unknown key share).
    static constexpr std::size_t kSealedSize = 32 + 64 + 16;
    static constexpr std::size_t kEchoSize = 8;
    static constexpr std::size_t kResponseSize = 32 + 1 + kSealedSize + kEchoSize;
    static constexpr std::size_t kCookieAt = 34;
    static constexpr std::size_t kCookieSize = 16;
    static constexpr std::size_t kInitSize = kResponseSize;
    static constexpr std::size_t kFinishSize = kSealedSize;
    static constexpr std::size_t kRetrySize = kCookieSize + kEchoSize;  // cookie, echo of the init
    using Cookie = std::array<Byte, kCookieSize>;
    using Echo = std::array<Byte, kEchoSize>;
    // Bit of the offer byte: the initiator mixes a pre-shared key into the keys.
    static constexpr std::uint8_t kPskFlag = 0x80;
    // Bit of the offer byte: the initiator would take a session ticket.
    static constexpr std::uint8_t kTicketFlag = 0x40;
    using Secret = std::array<Byte, 32>;

    // psk: a key both ends hold beforehand (null: none). It is mixed into the session keys, so a peer without it cannot
    // derive them even with the right identity, and the offer says a key is used: both ends must agree, or the
    // handshake fails at once instead of ending in unreadable packets.
    Handshake(Role role, const Identity& identity, std::uint8_t offered_suites = supported_suites(),
              const std::array<Byte, 32>* psk = nullptr, const KeyPolicy& key_policy = {});
    Handshake(const Handshake&) = delete;
    Handshake& operator=(const Handshake&) = delete;
    ~Handshake();

    Role role() const noexcept { return role_; }
    // For the attempts of one connect_candidates group, before init(): they all present the same ephemeral key, so that
    // a simultaneous open gives an end the same role on every path and one end alone picks the path that wins. Only
    // one attempt of a group ever becomes a session, and each responder draws its own key: no session key is used twice.
    void share_ephemeral(const Handshake& first) noexcept {
        ephemeral_secret_ = first.ephemeral_secret_;
        ephemeral_public_ = first.ephemeral_public_;
    }
    const std::array<Byte, 32>& ephemeral_public() const noexcept { return ephemeral_public_; }
    const std::array<Byte, 32>& remote_ephemeral() const noexcept { return remote_ephemeral_; }
    bool has_remote_ephemeral() const noexcept { return has_remote_; }
    // Whether this handshake mixes exactly this pre-shared key (null: none).
    bool uses_key(const std::array<Byte, 32>* psk) const noexcept;

    // What every clear answer to an init ends with. Only someone who saw the init can make it, so an answer without it
    // comes from elsewhere and is ignored instead of ending the attempt.
    static Echo echo_of(const std::array<Byte, 32>& initiator_ephemeral) noexcept;
    static bool answers(BufferView body, const std::array<Byte, 32>& initiator_ephemeral) noexcept;

    std::array<Byte, kInitSize> init(const Cookie& cookie = {}) const noexcept;
    Result<std::array<Byte, kResponseSize>> respond(BufferView init);
    Result<std::array<Byte, kFinishSize>> finish_initiator(BufferView response);
    Result<void> finish_responder(BufferView finish);

    // The key policy of the session: what the initiator asked for, as the responder accepted it.
    const KeyPolicy& key_policy() const noexcept { return key_policy_; }
    const PublicKey& peer_identity() const noexcept { return peer_identity_; }
    const SessionKeys& keys() const noexcept { return keys_; }
    CipherSuite suite() const noexcept { return suite_; }
    bool ticket_requested() const noexcept { return (offered_ & kTicketFlag) != 0; }
    // What a later session can be resumed from: known to both ends, and independent of the session keys.
    Secret resumption_secret() const noexcept;

private:
    using Signed = std::array<Byte, 8 + 32 * 3>;
    using Sealed = std::array<Byte, kSealedSize>;

    bool derive_master() noexcept;
    void derive_session(const PublicKey& initiator, const PublicKey& responder) noexcept;
    Signed signed_bytes(char label, const PublicKey& responder, const PublicKey& initiator) const noexcept;
    Sealed seal(char label, const Signature& signature) const noexcept;
    bool open(char label, const Byte* sealed, PublicKey& identity, Signature& signature) const noexcept;

    Role role_;
    const Identity* identity_;
    std::array<Byte, 32> ephemeral_secret_{};
    std::array<Byte, 32> ephemeral_public_{};
    std::array<Byte, 32> remote_ephemeral_{};
    bool has_remote_ = false;
    std::array<Byte, 32> psk_{};
    bool has_psk_ = false;
    KeyPolicy key_policy_;
    std::array<Byte, 32> transcript_{};  // hash of the init and of the clear part of the response
    Secret master_{};                    // from the exchange, the transcript and the pre-shared key
    Secret resumption_{};
    std::uint8_t offered_ = 0;  // suites offered by the initiator (bits 0-4), and the PSK flag (kPskFlag)
    std::uint8_t own_suites_ = 0;
    CipherSuite suite_ = CipherSuite::ChaCha20Poly1305;
    PublicKey peer_identity_{};
    SessionKeys keys_{};
};

// Session tickets, responder side. A ticket holds the resumption secret and the initiator's identity, sealed under a
// key only this object knows, so the responder keeps no state per ticket issued. It is good once, until it expires, and
// dies with the object (a restarted node refuses the tickets of the previous one). Not thread-safe.
class TicketKeeper {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t kTicketSize = 24 + 16 + 88;  // nonce, tag, sealed contents
    using Ticket = std::array<Byte, kTicketSize>;

    struct Contents {
        Handshake::Secret secret{};
        PublicKey initiator{};
        std::uint64_t expires = 0;  // milliseconds of Clock
        std::array<Byte, 16> id{};
    };

    TicketKeeper();
    TicketKeeper(const TicketKeeper&) = delete;
    TicketKeeper& operator=(const TicketKeeper&) = delete;
    ~TicketKeeper();

    Ticket issue(const Handshake::Secret& secret, const PublicKey& initiator, Clock::time_point expires) const;
    // Empty when the ticket is not one of ours, was altered, or has expired.
    std::optional<Contents> read(const Byte* ticket, Clock::time_point now) const;
    // Marks the ticket used; false when it already was, or when too many are remembered to tell.
    bool spend(const Contents& contents, Clock::time_point now);

private:
    static constexpr std::size_t kMaxSpent = 65536;
    Handshake::Secret key_{};
    std::map<std::array<Byte, 16>, std::uint64_t> spent_;
};

// The handshake of a resumed session: a fresh X25519 exchange, authenticated by the resumption secret in place of the two
// signatures. One round trip, no data before it ends (nothing here can be replayed into the application), and forward
// secret: the ticket key alone opens no traffic.
class Resumption {
public:
    static constexpr std::size_t kInitSize = 32 + 1 + 1 + TicketKeeper::kTicketSize + 16;
    static constexpr std::size_t kResponseSize = 32 + 1 + 16 + Handshake::kEchoSize;
    static constexpr std::size_t kRefusalSize = Handshake::kEchoSize;

    // Initiator. offered: the suite mask.
    Resumption(const Handshake::Secret& secret, const TicketKeeper::Ticket& ticket, std::uint8_t offered,
               const KeyPolicy& policy);
    // Responder, for an init whose ticket TicketKeeper::read accepted.
    explicit Resumption(const Handshake::Secret& secret);
    Resumption(const Resumption&) = delete;
    Resumption& operator=(const Resumption&) = delete;
    ~Resumption();

    static const Byte* ticket_of(const Byte* init) noexcept { return init + 34; }
    // True when the init was made by someone who holds the secret. Changes nothing.
    bool authentic(BufferView init) const noexcept;

    const std::array<Byte, kInitSize>& init() const noexcept { return init_; }
    // Whether a clear answer was made by someone who saw this init (see Handshake::answers).
    bool answered_by(BufferView body) const noexcept;
    Result<std::array<Byte, kResponseSize>> respond(BufferView init, std::uint8_t own_suites);
    Result<void> finish(BufferView response);

    const SessionKeys& keys() const noexcept { return keys_; }
    CipherSuite suite() const noexcept { return suite_; }
    const KeyPolicy& key_policy() const noexcept { return key_policy_; }
    const Handshake::Secret& next_secret() const noexcept { return next_secret_; }

private:
    bool derive(const std::array<Byte, 32>& remote, bool initiator, std::array<Byte, 16>& confirmation);

    Handshake::Secret secret_{};
    std::array<Byte, 32> ephemeral_secret_{};
    std::array<Byte, 32> responder_{};
    std::array<Byte, kInitSize> init_{};
    CipherSuite suite_ = CipherSuite::ChaCha20Poly1305;
    KeyPolicy key_policy_;
    SessionKeys keys_{};
    Handshake::Secret next_secret_{};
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
    std::array<Byte, 137> signed_bytes(char label, bool with_reply) const noexcept;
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
