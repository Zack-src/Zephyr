#pragma once

// Rendezvous server (roadmap F1): introduces two peers that agreed on a room name, so they can hole punch towards each
// other without exchanging their addresses by hand. The client side is Node::rendezvous.
//
// A peer registers (room, public key) from the socket its session will use. The server answers with the address it
// saw (the job of STUN), and once a second key registers in the same room it sends each peer the other's address and
// key plus a delay after which both should connect, then forgets the room. It only ever sees addresses and public keys:
// the sessions stay end-to-end encrypted and each side pins the key it was given.
//
// Abuse limits:
//   - a source must echo a cookie (a MAC of its address, key, room and the time) before any state is created, so a
//     spoofed source creates nothing and the reply to an unverified source is smaller than its request;
//   - registrations are signed by the registering key and carry a fresh nonce; a nonce is accepted once (replay), the
//     cookie expires after two periods and is bound to the source address, so a captured registration cannot be
//     replayed later or from elsewhere, nor forged for someone else's key;
//   - token-bucket rate limit per source IP address (checked first, before any parsing or cryptography);
//   - waiting rooms expire, are capped in total and per source IP;
//   - the pair is kept for `introduction_memory` (10 s) after the introduction, only to repeat it to a side that missed
//     it; then nothing is kept (only the random nonces, until their cookie expires).

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/transport/endpoint.hpp"

namespace zephyr {

struct RendezvousConfig {
    // A waiting room is dropped when its member has not refreshed it for this long (clients refresh every second)...
    std::chrono::milliseconds room_ttl{std::chrono::seconds(30)};
    // ...and in any case this long after it was created.
    std::chrono::milliseconds room_max_lifetime{std::chrono::minutes(10)};
    std::size_t max_rooms = 10'000;
    std::size_t max_rooms_per_source = 4;  // per source IP address
    // Token bucket per source IP address, in datagrams.
    double rate_per_second = 10.0;
    double burst = 20.0;
    std::size_t max_sources = 100'000;  // rate-limit entries; past it, datagrams from new addresses are dropped
    // Nonces remembered against replays (each for two cookie periods). Past it a registration is ignored, never an old
    // nonce forgotten early; clients repeat theirs.
    std::size_t max_nonces = 200'000;
    // Validity of a cookie: the period it was issued in and the next one.
    std::chrono::milliseconds cookie_period{std::chrono::seconds(30)};
    // Introduced peers are told to connect this long after they receive the introduction.
    std::chrono::milliseconds start_delay{500};
    // After an introduction the server remembers the pair this long, and answers a side that registers again (it
    // missed both copies of its introduction) with the same introduction. 0 forgets the pair at once.
    std::chrono::milliseconds introduction_memory{std::chrono::seconds(10)};
    // Second UDP port of the server, announced to clients, from which it answers Probe messages so a client can tell
    // whether its NAT keeps the same public port for another destination. Set by RendezvousService; 0 = none.
    std::uint16_t probe_port = 0;
    // Access control (roadmap F9, zephyr/invitation.hpp). Empty: anyone may register. Otherwise every registration must
    // carry an invitation signed by one of these issuers, issued to the registering key (and for this room, when the
    // invitation names one), unexpired and not revoked; and an invitation that names an audience only lets its holder
    // meet that key. A registration without a valid invitation is answered with a Reject.
    std::vector<PublicKey> trusted_issuers;
    // The addresses clients reach this server at (address and port, after any NAT; a host name's addresses). A client signs
    // the address it registers at: with this list, a registration signed for another server is refused, so a hostile
    // server cannot use its clients' registrations here. Empty: not checked, since a server cannot tell its public address.
    std::vector<Endpoint> public_addresses;
    // Unix seconds, for the invitations' validity. Empty: the system clock. Tests give their own.
    std::function<std::uint64_t()> unix_time;
};

struct RendezvousStats {
    std::uint64_t received = 0;
    std::uint64_t rate_limited = 0;
    std::uint64_t malformed = 0;
    std::uint64_t challenges = 0;     // registrations without a valid cookie, answered with one
    std::uint64_t bad_signature = 0;
    std::uint64_t wrong_server = 0;   // registrations signed for another server (RendezvousConfig::public_addresses)
    std::uint64_t replays = 0;        // registrations whose nonce was already used
    std::uint64_t nonces_full = 0;    // registrations ignored because max_nonces was reached
    std::uint64_t registered = 0;     // rooms created
    std::uint64_t refreshed = 0;
    std::uint64_t introductions = 0;  // pairs introduced
    std::uint64_t reintroductions = 0;  // introductions sent again to a side that registered after the pair was formed
    std::uint64_t rejected = 0;       // room caps
    std::uint64_t probes = 0;         // probes answered
    std::uint64_t key_mismatches = 0;  // arrivals turned away because of an expected key
    std::uint64_t rooms_expired = 0;
    std::uint64_t invitations_refused = 0;  // registrations without a valid invitation (when one is required)
    std::uint64_t peers_not_allowed = 0;    // arrivals an invitation does not allow to meet the room's key
};

struct RendezvousDatagram {
    Endpoint to;
    std::vector<Byte> data;
    bool from_probe_port = false;  // send it from the probe port's socket
};

// The protocol logic, without sockets or clocks of its own: feed it datagrams and the time, send what it returns.
// Not thread safe.
class RendezvousServer {
public:
    using Clock = std::chrono::steady_clock;

    explicit RendezvousServer(RendezvousConfig config = {});
    ~RendezvousServer();
    RendezvousServer(const RendezvousServer&) = delete;
    RendezvousServer& operator=(const RendezvousServer&) = delete;

    // Handles one datagram received from `from`; the replies are appended to `out`. `on_probe_port` says it arrived on
    // the probe port, where only Probe messages are accepted.
    void handle(BufferView datagram, const Endpoint& from, Clock::time_point now, std::vector<RendezvousDatagram>& out,
                bool on_probe_port = false);
    // Drops expired rooms, nonces and rate-limit entries. handle() calls it at most once a second on its own.
    void expire(Clock::time_point now);

    std::size_t rooms() const noexcept;
    // Every piece of state held: rooms, remembered nonces, rate-limit entries.
    std::size_t state_entries() const noexcept;
    const RendezvousStats& stats() const noexcept;
    // The probe port announced to clients (RendezvousConfig::probe_port); 0 = none.
    void set_probe_port(std::uint16_t port) noexcept;
    std::uint16_t probe_port() const noexcept;
    // Refuses an invitation from now on, by its id (Invitation::id) or every invitation of a key.
    void revoke_invitation(std::uint64_t id);
    void revoke_holder(const PublicKey& key);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// RendezvousServer on a UDP socket, with its own thread.
class RendezvousService {
public:
    explicit RendezvousService(RendezvousConfig config = {});
    ~RendezvousService();
    RendezvousService(const RendezvousService&) = delete;
    RendezvousService& operator=(const RendezvousService&) = delete;

    Result<void> start(std::uint16_t port, const std::string& bind_address = "0.0.0.0");
    void stop();
    std::uint16_t port() const noexcept;
    // The second port, from which Probe messages are answered (0 when it could not be opened).
    std::uint16_t probe_port() const;
    RendezvousStats stats() const;
    std::size_t rooms() const;
    void revoke_invitation(std::uint64_t id);
    void revoke_holder(const PublicKey& key);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zephyr
