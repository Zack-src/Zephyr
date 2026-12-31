#pragma once

#include <chrono>
#include <cstddef>
#include <functional>
#include <limits>
#include <memory>
#include <array>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/transport/endpoint.hpp"
#include "zephyr/version.hpp"

namespace zephyr {

namespace detail {
class NodeImpl;
}

#ifndef ZEPHYR_DEFAULT_BIND_ADDRESS
#define ZEPHYR_DEFAULT_BIND_ADDRESS "0.0.0.0"
#endif

enum class SendMode : std::uint8_t {
    Inline,  // the calling thread seals and sends (lowest latency for one message)
    Queued,  // every send is handed to the network thread
    Auto,    // inline below NodeConfig::queue_threshold bytes, queued above
};

// A built-in network conditioner, for testing over a bad path on one machine. It acts on the datagrams this node
// sends (so put it on both nodes for a symmetric link), after the random loss of NodeConfig::udp_loss_simulation.
// Everything off by default. Order of effects: bandwidth cap (with a finite queue that drops its tail), then
// latency and jitter, then duplication and reordering.
struct NetworkConditions {
    // One-way delay added to every datagram.
    std::chrono::microseconds latency{0};
    // Each datagram's delay varies uniformly by up to +- jitter around latency. Datagrams stay in order unless
    // `reorder` asks otherwise.
    std::chrono::microseconds jitter{0};
    // Probability (0 to 1) that a datagram is sent twice.
    double duplicate = 0.0;
    // Probability (0 to 1) that a datagram is held back by reorder_delay, so that the ones behind it overtake it.
    double reorder = 0.0;
    std::chrono::microseconds reorder_delay{10'000};
    // Datagrams larger than this many bytes are dropped (a path with a smaller MTU); 0 = no limit.
    std::size_t mtu = 0;
    // Bottleneck rate in bytes per second; 0 = unlimited. The queue before the bottleneck holds queue_bytes (0 picks
    // 100 ms worth of the rate, at least 16 KiB); a datagram that does not fit is dropped.
    std::uint64_t bandwidth = 0;
    std::size_t queue_bytes = 0;

    bool active() const noexcept {
        return latency.count() > 0 || jitter.count() > 0 || duplicate > 0.0 || reorder > 0.0 || bandwidth > 0 || mtu > 0;
    }
};

// Scheduling class of a channel when NodeConfig::lanes is on (roadmap F6). Higher priority is served first; lanes of the
// same priority share the bandwidth in proportion to their weight. See docs/LANES_AND_CLOCK.md.
struct Lane {
    std::uint8_t priority = 0;
    std::uint16_t weight = 1;  // 0 counts as 1
};

struct NodeConfig {
    std::uint16_t port = 0;
    bool enable_compression = true;
    // Offer AES-256-GCM when the CPU has hardware AES (peers pick the strongest suite both support); false forces
    // ChaCha20-Poly1305.
    bool enable_aes_gcm = true;
    // Offer and accept AEGIS-128L, ahead of the other suites, when the CPU has hardware AES. Both ends must set it.
    // Off by default: the cipher is still a CFRG draft.
    bool enable_aegis = false;
    SecurityLevel security_level = SecurityLevel::Standard;
    // Session tickets. A node that accepts a connection hands the other end a ticket, and a later connection to the same
    // address presents it: one round trip instead of two, and no signatures. Both ends must turn it on. A ticket is good
    // once, for ticket_lifetime, and only until the accepting node restarts; a refused one falls back to the full
    // handshake. The new session has fresh keys (ECDHE) and the peer's trust is checked again. Not used with a
    // pre-shared key, a protection other than Encrypted, hole punching or connect_candidates.
    bool session_resumption = false;
    std::chrono::milliseconds ticket_lifetime{std::chrono::hours(1)};
    // Protection other than full encryption (see Protection). A node accepts an incoming session without encryption
    // only when it allows it here, and can ask for one in ConnectOptions::protection only when it allows it too. A peer
    // that insists on a protection this node does not allow is refused (Error::HandshakeFailed), never talked down.
    // Ignored under SecurityLevel::Strict.
    bool allow_authenticated_only = false;
    bool allow_unprotected = false;
    // A key both ends hold beforehand, 32 random bytes (random_bytes). It is mixed into every session's keys on top of
    // the key exchange, so a peer without it cannot talk to this node, and a stolen identity key is not enough. Both ends
    // must have one, or neither: a mismatch fails the handshake. Applies to every connection this node accepts or opens,
    // unless ConnectOptions::pre_shared_key says otherwise for one connection.
    std::optional<std::array<Byte, 32>> pre_shared_key;
    // Rotation by time: this node starts a new sending key at the first packet after this much time with the current
    // one (the old key is wiped). It only concerns what this node sends: the other end follows without any setting, and
    // each end may use its own interval. Works with a packet count (ConnectOptions::rekey_after_packets): whichever
    // comes first. 0: off. ConnectOptions::rekey_interval overrides it for one connection.
    std::chrono::milliseconds rekey_interval{0};
    // Fresh key exchange: connections this node opened run a new signed key exchange inside the session every so often,
    // so keys stolen from the session (even all of them, at one moment) say nothing about what comes after, nor about
    // what came before: the new keys depend on secrets that were never sent. Needs both ends to run this version. 0: off.
    // Node::rekey does it on demand, from either end. ConnectOptions::fresh_keys_interval overrides it per connection.
    std::chrono::milliseconds fresh_keys_interval{0};

    std::string bind_address = ZEPHYR_DEFAULT_BIND_ADDRESS;
    // Dual-stack IPv6 (roadmap F3): the node's TCP and UDP sockets accept and reach both IPv6 and IPv4 peers. The default
    // bind address "0.0.0.0" then means "::" (every IPv4 and IPv6 address); an IPv6 literal such as "::1" binds only that
    // address. Off by default: the node is IPv4 only, as before. start() fails with Error::SocketFailure when the system
    // has no IPv6.
    bool enable_ipv6 = false;
    // Connection migration for UDP sessions. When an authenticated packet of an established session arrives from a new
    // address (the peer went from Wi-Fi to 4G, its NAT changed the port, its router rebooted), the node challenges that
    // address and, once the challenge is answered from it, sends the session's traffic there from then on
    // (on_peer_migrated). The packet must authenticate under the session's keys and be new (a replay never moves a
    // session), and nothing is sent to the new address before it proves it receives, so a forwarded or spoofed packet
    // cannot redirect the session. Packets from unknown addresses cost a trial decryption against each established
    // session, so they are limited to migration_attempts_per_second. A peer of an older build closes the session on the
    // challenge (unknown packet kind).
    bool allow_migration = true;
    double migration_attempts_per_second = 50.0;
    // Path MTU discovery (UDP, roadmap B5). A session starts with datagrams of min_datagram bytes (1200: every path
    // carries them, IPv6 included), then tries bigger ones with probe packets that the peer answers, and keeps the
    // largest size that went through, up to max_datagram (1472 fills an Ethernet frame over IPv4, 1452 over IPv6). A
    // size is tried twice before it is given up on. The size only grows, so the pieces already cut never have to be
    // cut again. Off: datagrams of min(1400, max_datagram) bytes, as before. Relayed sessions always use that.
    bool mtu_discovery = true;
    std::size_t min_datagram = 1200;
    std::size_t max_datagram = 1472;
    std::optional<Identity> identity;
    std::vector<PublicKey> trusted_peers;

    DispatchMode dispatch = DispatchMode::NetworkThread;
    // DispatchMode::Manual: the messages that may wait for poll(). Past it an unreliable message is dropped
    // (NodeStats::messages_dropped); a reliable one is never lost in silence: its session is closed with
    // Error::WouldBlock.
    std::size_t max_pending_events = 65536;

    std::size_t max_message_size = 16 * 1024 * 1024;
    std::size_t max_udp_message_size = 64 * 1024;
    std::size_t buffer_size = 256 * 1024;
    std::size_t initial_buffers = 8;
    std::size_t max_send_queue_bytes = 64 * 1024 * 1024;
    // Default for sends that do not pass SendFlags::Queued or SendFlags::Inline.
    SendMode send_mode = SendMode::Inline;
    std::size_t queue_threshold = 1024;
    // Bytes waiting in the hand-off queue; past it send() returns WouldBlock.
    std::size_t max_queued_bytes = 16 * 1024 * 1024;
    // The network thread polls for this long before it sleeps, to catch a send or a packet without a wakeup (costs
    // one core while idle). 0 turns it off.
    std::chrono::microseconds spin_before_sleep{0};
    // How many other nodes this one keeps a direct session with, whichever end opened it. 0: no limit. Nodes are told
    // apart by identity, so one that comes back before its old session timed out is not refused; with a limit, a node
    // may hold two sessions at most, and the older one ends when a third comes. Past the limit connect() returns
    // Error::TooManyPeers, and a node that calls this one gets on_error with the same error once it has proved who it is.
    // Sessions through a peer (PeerRelay, Mesh) are not direct and do not count; sessions through a relay server do.
    std::size_t max_peers = 0;
    std::size_t max_pending_handshakes = 256;
    // From this many pending handshakes on (never more than half of max_pending_handshakes), an unknown UDP address must
    // first prove that it receives what is sent to it: it is asked, without anything being kept, to send its first packet
    // again with a cookie. One more round trip for it, and a flood from spoofed addresses cannot take the other places.
    // 0: always.
    std::size_t handshake_cookie_threshold = 32;
    // Under the same load, the pending handshakes one source (an IPv4 address, an IPv6 /64) may hold.
    std::size_t max_pending_handshakes_per_source = 64;

    std::chrono::milliseconds handshake_timeout{10'000};
    std::chrono::milliseconds idle_timeout{30'000};
    std::chrono::milliseconds keepalive_interval{5'000};
    std::chrono::microseconds reliable_min_rto{1000};
    bool high_resolution_timers = true;

    // Probability (0 to 1) that a UDP datagram this node sends is dropped. Can be changed while running with
    // Node::set_udp_loss_simulation.
    double udp_loss_simulation = 0.0;
    // Latency, jitter, duplication, reordering and a bandwidth cap on the datagrams this node sends (a test tool, off
    // by default). Can be changed while running with Node::set_network_conditions.
    NetworkConditions network;

    // While no UDP session exists, a node that did a STUN lookup (discover_public_endpoint) sends a binding request
    // to that server this often, so the NAT mapping the person is about to paste does not expire. 0 turns it off.
    std::chrono::milliseconds nat_keepalive_interval{15'000};
    // How long relay_listen / connect_via_relay wait for the relay to accept this node's registration (Error::Timeout).
    std::chrono::milliseconds relay_registration_timeout{5'000};

    // Limits the reliable UDP packets in flight to a window that follows the path (slow start, then CUBIC; it shrinks
    // on loss). Off: a fixed window of 256 packets, which caps the rate at 256 packets per round trip. Unreliable
    // messages are not subject to it.
    bool congestion_control = true;
    // Spreads the packets the window allows over the round trip instead of sending them in bursts (needs
    // congestion_control; inactive below 1 ms of round trip). Off by default: it helps a path with a shallow queue and
    // costs throughput on long paths, see docs/PROTOCOL.md (section 5).
    bool pacing = false;
    // Share of recent packets (0 to 1) lost before every loss counts as congestion, whatever the round trip does. Below
    // it, an isolated loss on a clear path is repaired by retransmission and the window is left alone. Raise it for a
    // path that loses packets at random (Wi-Fi, mobile: 0.1 keeps the window up to 10 % loss); lower it, or set 0,
    // to treat every loss as congestion like a classic CUBIC.
    double congestion_loss_tolerance = 0.02;

    // Channel priorities and weights for the reliable UDP pieces that wait for room in the congestion window (F6). Off:
    // pieces leave in the order of the sends, exactly as before. On: each channel is a lane (Node::set_lane), so voice
    // and input go ahead of a bulk transfer when the path is congested. TCP peers are not affected.
    bool lanes = false;
    // With lanes: after this many pieces in a row sent ahead of a waiting lower priority, one piece of the best lower
    // lane goes out, so bulk traffic is slowed down but never starved. 0 means strict priority.
    unsigned lane_starvation_limit = 16;

    // Ask every peer for a clock exchange at this interval (a few quick ones right after the connection), see
    // Node::peer_clock. 0 (default): only Node::sync_clock sends requests. Answering requests is always on.
    std::chrono::milliseconds clock_sync_interval{0};
};

// Estimate of a peer's clock against ours, from NTP-style exchanges (Node::sync_clock or
// NodeConfig::clock_sync_interval). Meant for interpolation and lag compensation: peer_time = local_time + offset.
// The estimate comes from the exchange with the smallest round trip among the last 8. The offset is exact when the two
// directions take the same time and is otherwise off by half their difference, never more than error_bound.
struct PeerClock {
    bool synchronized = false;                 // false until one exchange completed
    std::chrono::microseconds offset{};        // peer clock minus Node::clock_now()
    std::chrono::microseconds rtt{};           // round trip of the exchange the estimate comes from
    std::chrono::microseconds error_bound{};   // rtt / 2: the offset is within this of the true value
    std::uint32_t samples = 0;                 // exchanges completed so far

    std::chrono::microseconds to_local(std::chrono::microseconds peer_time) const noexcept { return peer_time - offset; }
    std::chrono::microseconds to_peer(std::chrono::microseconds local_time) const noexcept { return local_time + offset; }
};

struct NodeStats {
    std::uint64_t datagrams_sent = 0;
    std::uint64_t datagrams_received = 0;
    std::uint64_t send_calls = 0;
    std::uint64_t offloaded_batches = 0;
    std::uint64_t acks_sent = 0;
    std::uint64_t acks_piggybacked = 0;
    std::uint64_t messages_queued = 0;  // sends handed to the network thread
    std::uint64_t messages_packed = 0;  // UDP messages (or fragments) that shared a packet with an earlier one
    std::uint64_t acks_received = 0;
    // UDP packets whose reliable frames were sent again in new packets: as probes, because no ack came in time...
    std::uint64_t retransmissions = 0;
    std::uint64_t fast_retransmissions = 0;  // ...or because they were declared lost (packets sent after them acked)
    // Packets declared lost that were acknowledged afterwards (late, not lost): reordering on the path. Each one took
    // back the window cut it caused and widened the loss thresholds.
    std::uint64_t spurious_losses = 0;
    std::uint64_t tail_probes = 0;           // the first, early probe after a silent tail (also in retransmissions)
    std::uint64_t messages_delivered = 0;
    // Packets of established sessions that failed authentication (forged, corrupted, or for a key the session no
    // longer holds). A UDP session is closed with Error::DecryptionFailed once they exceed the integrity limit of its
    // cipher suite; a TCP session at the first one.
    std::uint64_t decryption_failures = 0;
    std::uint64_t key_updates = 0;  // sending keys ratcheted to a new epoch (rekeying)
    std::uint64_t key_exchanges = 0;          // fresh key exchanges completed (the sending keys switched)
    std::uint64_t key_exchange_failures = 0;  // fresh key exchanges that failed or timed out
    std::uint64_t handshake_retries = 0;  // first packets answered with an address cookie (handshake_cookie_threshold)
    std::uint64_t sessions_resumed = 0;  // sessions established from a ticket (NodeConfig::session_resumption), either side
    std::uint64_t migrations = 0;        // sessions that moved to a new address (connection migration), once validated
    std::uint64_t mtu_probes = 0;        // path MTU probes sent
    std::uint64_t path_challenges = 0;   // challenges sent to a new address
    std::uint64_t nat_keepalives = 0;  // STUN requests sent to keep the NAT mapping alive before a session
    // Times the UDP congestion window was cut after losses (at most one per round trip and peer).
    std::uint64_t congestion_events = 0;
    // Datagrams the operating system refused because the socket's send buffer was full (EAGAIN/ENOBUFS). They are
    // not sent: an unreliable message in them is lost, a reliable one is repaired by retransmission. Each burst of
    // refusals also reaches on_error as Error::WouldBlock (at most one report per 250 ms), see Node::on_error.
    std::uint64_t send_refused = 0;
    std::uint64_t messages_dropped = 0;  // unreliable messages that found the Manual inbox full (max_pending_events)
    // Callbacks that threw. The exception is swallowed (it would have ended the program on the network thread); an
    // on_authenticate that throws refuses the peer.
    std::uint64_t callback_errors = 0;
};

// What a peer's reliable UDP path looks like right now (roadmap F3). Meant for adapting quality (frame rate, bitrate)
// to the connection. All zero for a TCP peer, whose RTT and windows belong to the kernel. Values are 0 until measured.
struct PeerStats {
    Protection protection = Protection::Encrypted;  // what the session agreed on (valid for TCP and UDP)
    std::uint64_t key_exchanges = 0;                 // fresh key exchanges completed on this session
    std::chrono::microseconds rtt{};            // smoothed round trip
    std::chrono::microseconds rtt_variation{};
    std::chrono::microseconds latest_rtt{};
    std::chrono::microseconds min_rtt{};        // lowest round trip of the last 10 s
    double loss_rate = 0.0;                     // share of the last ~256 packets declared lost (0 to 1)
    std::uint32_t congestion_window = 0;        // packets the path allows in flight
    std::uint32_t packets_in_flight = 0;
    std::uint64_t delivery_rate = 0;            // bytes per second acknowledged recently (0 while idle or unmeasured)
    std::uint64_t congestion_events = 0;
    std::uint32_t path_mtu = 0;                 // datagram size in use (bytes), see NodeConfig::mtu_discovery
    std::uint64_t send_refused = 0;             // datagrams to this peer the socket refused (send buffer full)
    std::chrono::milliseconds silent_for{};     // time since a packet last arrived from this peer (keepalives count)
};

struct ConnectOptions {
    Transport transport = Transport::Tcp;
    bool hole_punch = false;
    std::optional<PublicKey> expected_key;
    // What the session does to its data. Anything but Encrypted needs the matching NodeConfig flag, or connect fails
    // with Error::InvalidArgument. The other end must allow it as well.
    Protection protection = Protection::Encrypted;
    // A key for this connection only, instead of NodeConfig::pre_shared_key.
    std::optional<std::array<Byte, 32>> pre_shared_key;
    // Key renewal for this connection (see KeyPolicy). `per_message_keys`: every packet is sealed with a key of its own
    // that is never reused, so breaking one message's key exposes that message only. `rekey_after_packets`: how many
    // packets one key lives (rounded up to a power of two; 0: the default, about 4 million): the keys of past traffic
    // are wiped at that rhythm, so a stolen device state exposes at most that many packets. UDP needs at least 512; a TCP
    // connection may ask for 1 (a new key for every packet). The other end accepts what is asked, and the choice is
    // signed in the handshake.
    bool per_message_keys = false;
    std::uint64_t rekey_after_packets = 0;
    // New sending key after this much time (see NodeConfig::rekey_interval); 0: the node's setting.
    std::chrono::milliseconds rekey_interval{0};
    // A fresh key exchange inside the session this often (see NodeConfig::fresh_keys_interval); 0: the node's setting.
    std::chrono::milliseconds fresh_keys_interval{0};

    // --- Fluent form: `node.connect(addr, Security::shared_key(key).key_per_message().rotate_every(10min))` ---
    ConnectOptions& udp() { transport = Transport::Udp; return *this; }
    ConnectOptions& tcp() { transport = Transport::Tcp; return *this; }
    // A key both ends hold beforehand (see NodeConfig::pre_shared_key).
    ConnectOptions& shared_key(const std::array<Byte, 32>& key) { pre_shared_key = key; return *this; }
    // The peer's public key, known beforehand: any other key is refused.
    ConnectOptions& expect(const PublicKey& key) { expected_key = key; return *this; }
    ConnectOptions& punch() { hole_punch = true; return *this; }
    // A key of its own for every message.
    ConnectOptions& key_per_message() { per_message_keys = true; return *this; }
    // A new key every `packets` packets (UDP: at least 512) ...
    ConnectOptions& rotate_every(std::uint64_t packets) { rekey_after_packets = packets; return *this; }
    // ... or after this much time, whichever comes first.
    template <class Rep, class Period>
    ConnectOptions& rotate_every(std::chrono::duration<Rep, Period> time) {
        rekey_interval = std::chrono::duration_cast<std::chrono::milliseconds>(time);
        return *this;
    }
    // A fresh key exchange (new ephemeral keys, signed) inside the session this often: what was sent before cannot be
    // read with keys stolen later, and what comes after cannot be read with keys stolen before.
    template <class Rep, class Period>
    ConnectOptions& fresh_keys_every(std::chrono::duration<Rep, Period> time) {
        fresh_keys_interval = std::chrono::duration_cast<std::chrono::milliseconds>(time);
        return *this;
    }
};

// The ways to start a connection, by what the session does to the data. Each returns ConnectOptions to refine:
//     node.connect("host:7000");                                       encrypted, the default
//     node.connect("host:7000", Security::unprotected());              plain bytes, nothing checked
//     node.connect("host:7000", Security::authenticated().udp());      readable, but any change is detected
//     node.connect("host:7000", Security::shared_key(key).key_per_message().rotate_every(1000));
// Anything but encrypted needs the matching NodeConfig flag on this node (allow_authenticated_only, allow_unprotected).
struct Security {
    static ConnectOptions encrypted() { return {}; }
    static ConnectOptions authenticated() { ConnectOptions o; o.protection = Protection::Authenticated; return o; }
    static ConnectOptions unprotected() { ConnectOptions o; o.protection = Protection::None; return o; }
    static ConnectOptions shared_key(const std::array<Byte, 32>& key) { return ConnectOptions{}.shared_key(key); }
    static ConnectOptions key_per_message() { return ConnectOptions{}.key_per_message(); }
};

// Node::rendezvous (roadmap F1). The registration is sent from the node's UDP socket, so the address the server sees is
// the NAT mapping the session will use.
struct RendezvousOptions {
    // How long to wait for the other peer. The room is kept alive meanwhile by a registration every retry_interval.
    std::chrono::milliseconds timeout{std::chrono::seconds(120)};
    std::chrono::milliseconds retry_interval{1000};
    // Polled while waiting; returning true gives up with Error::Closed.
    std::function<bool()> cancelled;
    // The key the other peer must have, given out of band. Sent (signed) with the registration: the server introduces
    // two keys only if each one's expectation, when it has one, matches the other, so someone who guesses the room name
    // is refused (Error::RendezvousPeerMismatch) instead of taking the friend's place.
    std::optional<PublicKey> expected_peer;
    // An encoded Invitation (zephyr/invitation.hpp, Invitation::encode) issued to this node's key. Sent (signed) with
    // the registration; a server that requires invitations refuses the registration without a valid one
    // (Error::InvitationRejected), and one that does not require them ignores it. If the invitation names an audience,
    // meeting any other key is refused (Error::PeerNotAllowed).
    std::vector<Byte> invitation;
};

struct RendezvousResult {
    Endpoint public_endpoint;  // this node's address as the server saw it
    Endpoint peer;             // the other peer's address as the server saw it
    PublicKey peer_key;        // pin it: ConnectOptions::expected_key
    // When both sides should call connect (with hole_punch): the server's delay, counted from the introduction.
    std::chrono::steady_clock::time_point start_at;
    // The other peer's address on its own network, as it reported it (port 0 when unknown). Behind the same router
    // (equal public addresses) a router without hairpin NAT only lets the peers reach each other through it: see
    // choose_peer_endpoint and Node::connect_candidates.
    Endpoint peer_local;
    // The other peer's IPv6 address (port 0 when it has none or this node did not tell the server it has one). A
    // dual-stack peer is reachable there directly, whatever the IPv4 NATs do: try it with the others in
    // Node::connect_candidates.
    Endpoint peer_local6;
    // Does this node's NAT keep the same public port for another destination (the server's probe port)? true = it does
    // not (symmetric NAT): hole punching will most likely fail. Empty when the server has no probe port or did not
    // answer in time.
    std::optional<bool> symmetric_nat;
};

bool verify_statement(const PublicKey& key, std::span<const std::uint8_t> statement, const Signature& signature);

class Node {
public:
    using PeerCallback = std::function<void(PeerHandle)>;
    using DisconnectCallback = std::function<void(PeerHandle, Error)>;
    using MessageCallback = std::function<void(PeerHandle, std::span<const std::uint8_t>, MessageInfo)>;
    using ErrorCallback = std::function<void(const Endpoint&, Error)>;
    // A UDP session moved to another address of its peer (Wi-Fi to 4G, a NAT that changed the port): (peer, previous,
    // current). See NodeConfig::allow_migration.
    using MigrationCallback = std::function<void(PeerHandle, const Endpoint&, const Endpoint&)>;
    using AuthCallback = std::function<bool(const PublicKey&, const Endpoint&)>;

    explicit Node(NodeConfig config = {});
    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;
    // May run inside a callback of this node: no further callback is made, and the network thread closes the sessions
    // and frees the rest after the callback returns. Touch nothing of the node after it.
    ~Node();

    void on_peer_connected(PeerCallback callback);
    void on_peer_disconnected(DisconnectCallback callback);
    void on_message(MessageCallback callback);
    void on_error(ErrorCallback callback);
    void on_peer_migrated(MigrationCallback callback);
    void on_authenticate(AuthCallback callback);

    Result<void> start();
    void stop();
    bool running() const noexcept;

    Result<PeerHandle> connect(const Endpoint& endpoint, const ConnectOptions& options = {});
    Result<PeerHandle> connect(std::string_view address, const ConnectOptions& options = {});
    // Tries several addresses of the same peer at once (UDP or TCP): its public address and its local one, for instance,
    // when it may or may not be behind the same router, or when one address may sit behind a double NAT. The first
    // handshake to complete wins; the other attempts are closed without any event. The handle returned is the first
    // candidate's; the event for the session that worked (on_peer_connected) carries the handle of the winner, so use
    // that one. If every attempt fails, the last one to end reports its error (the others end quietly while one is
    // still going). Over TCP this is the race of Happy Eyeballs: Node::connect("name:port") starts one connection
    // per address of the name, IPv6 and IPv4, and keeps the first that completes the handshake.
    Result<PeerHandle> connect_candidates(std::span<const Endpoint> candidates, const ConnectOptions& options = {});

    // Relay (roadmap F2), for peers that cannot reach each other directly (symmetric NAT, CGNAT). The node registers its
    // key on a zephyr relay server (include/zephyr/relay.hpp) and talks to the peer through it: the handshake and all
    // traffic stay end to end, the relay forwards ciphertext only. Both sides call connect_via_relay with the other's key
    // (the rendezvous server gives it), at the same time; the session is pinned to that key. One relay per node. A node
    // that only wants to be reachable through the relay calls relay_listen once; it then accepts peers that connect to
    // it through the relay. is_relayed tells which sessions go through it.
    Result<void> relay_listen(const Endpoint& relay);
    Result<PeerHandle> connect_via_relay(const Endpoint& relay, const PublicKey& peer_key,
                                         const ConnectOptions& options = {});
    bool is_relayed(PeerHandle peer) const;
    void disconnect(PeerHandle peer);
    // disconnect() drops what has not left yet. This one closes once every reliable message already given to send_to has
    // been delivered (TCP: handed to the socket), or after `linger`, whichever comes first. on_peer_disconnected fires
    // then. stop() does not wait.
    void disconnect(PeerHandle peer, std::chrono::milliseconds linger);

    Result<void> send_to(PeerHandle peer, std::span<const std::uint8_t> data, SendFlags flags = SendFlags::None,
                         std::uint8_t channel = 0);
    Result<void> send_to(PeerHandle peer, std::span<const std::span<const std::uint8_t>> parts,
                         SendFlags flags = SendFlags::None, std::uint8_t channel = 0);
    std::size_t broadcast(std::span<const std::uint8_t> data, SendFlags flags = SendFlags::None,
                          std::uint8_t channel = 0);
    void flush();

    std::size_t poll(std::size_t max_events = (std::numeric_limits<std::size_t>::max)());

    // Test tools: change the simulated loss (0 to 1) and the network conditioner while the node runs. They apply to
    // the datagrams sent from then on.
    void set_udp_loss_simulation(double probability);
    // Makes the node treat this share of its UDP sends (0 to 1) as refused by a full socket buffer, to test how an
    // application reacts to backpressure: the datagram is not sent and counts in send_refused, as a real refusal would.
    void set_send_refusal_simulation(double probability);
    void set_network_conditions(const NetworkConditions& conditions);

    // Hairpin NAT test: sends a datagram from this node's socket to `own_public` (the address a STUN server reported
    // for it) and waits for it to come back. true: two peers behind this router can reach each other through their
    // public addresses. false: they cannot; use local addresses (see choose_peer_endpoint).
    Result<bool> test_hairpin(const Endpoint& own_public, std::chrono::milliseconds timeout = std::chrono::seconds(1));
    // IPv4 addresses of this machine's interfaces (loopback and link-local excluded), with this node's port.
    std::vector<Endpoint> local_endpoints() const;

    Result<Endpoint> discover_public_endpoint(const Endpoint& stun_server,
                                              std::chrono::milliseconds timeout = std::chrono::seconds(3));

    // Registers this node's key in `room` on a zephyr_rendezvous server and blocks until a second key joins the room
    // (or the timeout: Error::Timeout; a refusal from the server: Error::RendezvousRejected; a key that is not
    // options.expected_peer: Error::RendezvousPeerMismatch). Room names are 1 to 64
    // printable ASCII characters without spaces. The registration is signed with the node's identity. Then connect to
    // result.peer with hole_punch and expected_key = result.peer_key, at result.start_at.
    Result<RendezvousResult> rendezvous(const Endpoint& server, std::string_view room,
                                        const RendezvousOptions& options = {});

    // Signs a statement of the application with the node's identity. What is signed starts with a label of its own, so a
    // statement can never pass for a handshake or a registration. Check it with verify_statement.
    Signature sign(std::span<const std::uint8_t> statement) const;
    // Declares that the sessions with this address go through another peer (PeerRelay does it for its own endpoints):
    // they do not count in NodeConfig::max_peers.
    void set_indirect(const Endpoint& endpoint, bool indirect = true);

    std::uint16_t port() const noexcept;
    const PublicKey& public_key() const noexcept;
    std::vector<PeerHandle> peers() const;
    Result<Endpoint> remote_endpoint(PeerHandle peer) const;
    // Both peers changed address at the same moment (Wi-Fi to 4G on both sides): neither can reach the other's new
    // address by itself, since each only sees packets from a place it does not know. When the application learns where
    // the peer is now (it met again through the rendezvous server, with the same room and expected key), this asks the
    // peer at that address to prove it holds the session: it is sent a challenge, and the session moves there when the
    // answer comes back (on_peer_migrated). The peer, receiving the challenge from an address it does not know, does
    // the same for ours. The session keeps using the old address until then. UDP sessions only; Error::PeerNotFound,
    // Error::PeerNotReady, Error::InvalidArgument (a TCP session, migration off, or the address it is already at).
    Result<void> probe_path(PeerHandle peer, const Endpoint& candidate);
    // Starts a fresh key exchange with the peer now (see NodeConfig::fresh_keys_interval), from either end: the end that
    // did not connect asks the other to start it. Returns when it is started; it completes a round trip later
    // (NodeStats::key_exchanges, PeerStats::key_exchanges). Error::PeerNotFound, Error::PeerNotReady, Error::InvalidArgument
    // (a session without protection has no keys).
    Result<void> rekey(PeerHandle peer);
    Result<PublicKey> peer_identity(PeerHandle peer) const;
    Result<PeerStats> peer_stats(PeerHandle peer) const;

    // Lanes (needs NodeConfig::lanes, otherwise InvalidArgument). The table is per node and covers all channels;
    // changing a lane applies to the pieces still waiting. Every channel starts as Lane{0, 1}.
    Result<void> set_lane(std::uint8_t channel, Lane lane);
    Lane lane(std::uint8_t channel) const;

    // Clock synchronization. clock_now() is this node's clock, in microseconds (monotonic, arbitrary origin, the one
    // the offsets refer to). sync_clock sends `exchanges` requests (1 to 16) to the peer, which answers on its own;
    // peer_clock then reflects the replies as they come in.
    std::chrono::microseconds clock_now() const noexcept;
    Result<void> sync_clock(PeerHandle peer, unsigned exchanges = 4);
    Result<PeerClock> peer_clock(PeerHandle peer) const;
    NodeStats stats() const;

private:
    std::unique_ptr<detail::NodeImpl> impl_;
};

// Which address to connect to for a peer that announced a public and a local address. Two peers with the same public
// IP address are behind the same router: they use the local address (shorter, and the only one that works when the
// router does no hairpin NAT, see Node::test_hairpin). Different public addresses: the public one.
Endpoint choose_peer_endpoint(const Endpoint& own_public, const Endpoint& peer_public, const Endpoint& peer_local);

}  // namespace zephyr
