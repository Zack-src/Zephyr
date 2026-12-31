#pragma once

// Relay server (roadmap F2): forwards opaque datagrams between two peers that cannot reach each other directly
// (symmetric NAT, CGNAT, a firewall that drops unsolicited UDP). DERP-style: a peer is addressed by its public key, the
// relay keeps no session state and only ever sees ciphertext, because the Zephyr handshake and everything after it run
// end to end between the two peers, through the relay. The client side is Node::connect_via_relay.
//
// A client registers its key from its own UDP socket (signed with the key, after echoing a stateless cookie, as in the
// rendezvous server), then sends `Data` datagrams naming the destination key; the relay forwards the payload to the
// destination's registered address, naming the source key. The source of a `Data` must be a registered address, so a
// spoofed source cannot use the relay, and the registration is refreshed regularly (it also keeps the NAT mapping).
//
// Abuse limits:
//   - a token bucket per source IP address, checked before anything is parsed (datagrams per second);
//   - a cookie (MAC of the address, key and time) must be echoed before any state exists, and the reply to an unverified
//     source is smaller than its request, so the relay cannot amplify towards a spoofed address;
//   - registrations are signed by the key they register: nobody can take over another key's address;
//   - registrations expire; the total and the number per source IP address are capped;
//   - the relay never answers a datagram with more bytes than it received (forwarding preserves the size, plus a
//     fixed 37 byte header that replaces the destination key), so it cannot be used as an amplifier either.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/transport/endpoint.hpp"

namespace zephyr {

struct RelayConfig {
    // A registration is dropped when it has not been refreshed for this long (clients refresh every 10 s).
    std::chrono::milliseconds client_ttl{std::chrono::seconds(40)};
    std::size_t max_clients = 100'000;
    std::size_t max_clients_per_source = 8;  // per source IP address
    // Token bucket per source IP address, in datagrams.
    double rate_per_second = 5000.0;
    double burst = 10000.0;
    std::size_t max_sources = 100'000;
    std::chrono::milliseconds cookie_period{std::chrono::seconds(30)};
    // The addresses clients reach this server at (address and port, after any NAT; a host name's addresses). A client signs
    // the address it registers at: with this list, a registration signed for another server is refused, so a hostile
    // server cannot use its clients' registrations here. Empty: not checked, since a server cannot tell its public address.
    std::vector<Endpoint> public_addresses;
};

struct RelayStats {
    std::uint64_t received = 0;
    std::uint64_t rate_limited = 0;
    std::uint64_t malformed = 0;
    std::uint64_t challenges = 0;
    std::uint64_t bad_signature = 0;
    std::uint64_t wrong_server = 0;  // registrations signed for another server (RelayConfig::public_addresses)
    std::uint64_t registered = 0;  // new registrations
    std::uint64_t refreshed = 0;
    std::uint64_t rejected = 0;  // caps
    std::uint64_t forwarded = 0;
    std::uint64_t forwarded_bytes = 0;
    std::uint64_t unregistered_source = 0;  // Data from an address that is not registered (or expired); each is told so
    std::uint64_t unknown_destination = 0;
    std::uint64_t expired = 0;
};

struct RelayDatagram {
    Endpoint to;
    std::vector<Byte> data;
};

// The protocol logic, without sockets or clocks of its own. Not thread safe.
class RelayServer {
public:
    using Clock = std::chrono::steady_clock;

    explicit RelayServer(RelayConfig config = {});
    ~RelayServer();
    RelayServer(const RelayServer&) = delete;
    RelayServer& operator=(const RelayServer&) = delete;

    // Handles one datagram received from `from`; what must be sent is appended to `out`.
    void handle(BufferView datagram, const Endpoint& from, Clock::time_point now, std::vector<RelayDatagram>& out);
    // Drops expired registrations and rate-limit entries. handle() calls it at most once a second on its own.
    void expire(Clock::time_point now);

    std::size_t clients() const noexcept;
    // Every piece of state held: registrations and rate-limit entries.
    std::size_t state_entries() const noexcept;
    const RelayStats& stats() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// RelayServer on a UDP socket, with its own thread.
class RelayService {
public:
    explicit RelayService(RelayConfig config = {});
    ~RelayService();
    RelayService(const RelayService&) = delete;
    RelayService& operator=(const RelayService&) = delete;

    Result<void> start(std::uint16_t port, const std::string& bind_address = "0.0.0.0");
    void stop();
    std::uint16_t port() const noexcept;
    RelayStats stats() const;
    std::size_t clients() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zephyr
