#pragma once

// Signed, expiring invitations (roadmap F9): a central server (the "issuer": an application's login server, a game's
// matchmaker) decides who may connect to whom and says so with a small signed token. The rendezvous server, or any
// application through `Invitation::check`, accepts only the tokens signed by the issuers it trusts.
//
// An invitation says: the key `holder` may use the service from `not_before` to `expires` (Unix seconds), optionally
// only in `room` and only to meet the key `audience`. It is bound to the holder's key: a registration that carries it is
// signed by the holder, so a stolen invitation is useless to anyone else. It has an `id`, so that the server can revoke
// one, and a short life does the rest: issue it for minutes, not for months.
//
//   const zephyr::Identity issuer;                                        // kept by the login server
//   zephyr::InvitationRequest request;
//   request.holder = player.public_key();
//   request.audience = friend.public_key();                               // optional
//   const auto invitation = zephyr::Invitation::issue(issuer, request);   // sent to the player over the login channel
//   ...
//   RendezvousOptions options;
//   options.invitation = invitation.encode();                              // the rendezvous server checks it
//
// The rendezvous server turns the check on with `RendezvousConfig::trusted_issuers`.
//
// Encoding (big endian): "ZIV" and a version byte (1), holder (32), audience (32, all zero = anyone), id (8),
// not_before (8), expires (8), issuer (32), room length (1), room, signature (64) by the issuer of every byte before it.

#include <chrono>
#include <cstdint>
#include <span>
#include <string_view>
#include <string>
#include <vector>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/crypto/identity.hpp"

namespace zephyr {

enum class InvitationStatus : std::uint8_t {
    Valid,
    Malformed,
    UntrustedIssuer,  // not signed by one of the issuers given
    BadSignature,
    NotYetValid,
    Expired,
    WrongHolder,  // issued to another key
    WrongRoom,
    WrongPeer,  // the holder may not meet that key
};

constexpr std::string_view to_string(InvitationStatus status) noexcept {
    switch (status) {
        case InvitationStatus::Valid: return "valid";
        case InvitationStatus::Malformed: return "malformed";
        case InvitationStatus::UntrustedIssuer: return "signed by an issuer that is not trusted";
        case InvitationStatus::BadSignature: return "bad signature";
        case InvitationStatus::NotYetValid: return "not valid yet";
        case InvitationStatus::Expired: return "expired";
        case InvitationStatus::WrongHolder: return "issued to another key";
        case InvitationStatus::WrongRoom: return "issued for another room";
        case InvitationStatus::WrongPeer: return "does not allow meeting that key";
    }
    return "unknown";
}

struct InvitationRequest {
    PublicKey holder{};    // who gets it
    PublicKey audience{};  // the only key the holder may meet; all zero = anyone
    std::string room;      // the only room it works in (at most 64 bytes); empty = any
    std::chrono::seconds valid_for{std::chrono::minutes(10)};
    // Unix seconds the validity starts at; 0 = now. A small tolerance for clocks that differ is the issuer's to give:
    // start a little in the past.
    std::uint64_t not_before = 0;
};

class Invitation {
public:
    static constexpr std::size_t kMaxRoom = 64;
    static constexpr std::size_t kMaxSize = 4 + 32 + 32 + 8 + 8 + 8 + 32 + 1 + kMaxRoom + 64;

    PublicKey holder{};
    PublicKey audience{};
    std::uint64_t id = 0;
    std::uint64_t not_before = 0;
    std::uint64_t expires = 0;
    PublicKey issuer{};
    std::string room;
    Signature signature{};

    // Signs an invitation with the issuer's identity. `now` is Unix seconds (0 = the system clock).
    static Invitation issue(const Identity& issuer, const InvitationRequest& request, std::uint64_t now = 0);
    static Result<Invitation> decode(BufferView bytes);

    std::vector<Byte> encode() const;
    std::string to_hex() const;
    static Result<Invitation> from_hex(std::string_view hex);

    // Is it valid for `holder`, at `now` (Unix seconds, 0 = the system clock), signed by one of `trusted_issuers`?
    // `room` (when not empty) and `peer` (when given) must be allowed by it.
    InvitationStatus check(std::span<const PublicKey> trusted_issuers, const PublicKey& holder_key,
                           std::uint64_t now = 0, std::string_view requested_room = {},
                           const PublicKey* peer = nullptr) const;
    // Does it allow its holder to meet `peer`?
    bool allows(const PublicKey& peer) const;
};

// Unix seconds from the system clock.
std::uint64_t unix_now();

}  // namespace zephyr
