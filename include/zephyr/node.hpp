#pragma once

#include <chrono>
#include <cstddef>
#include <functional>
#include <limits>
#include <memory>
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
    SecurityLevel security_level = SecurityLevel::Standard;

    std::string bind_address = ZEPHYR_DEFAULT_BIND_ADDRESS;
    std::optional<Identity> identity;
    std::vector<PublicKey> trusted_peers;

    DispatchMode dispatch = DispatchMode::NetworkThread;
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
    std::size_t max_pending_handshakes = 256;

    std::chrono::milliseconds handshake_timeout{10'000};
    std::chrono::milliseconds idle_timeout{30'000};
    std::chrono::milliseconds keepalive_interval{5'000};
    std::chrono::microseconds reliable_min_rto{1000};
    bool high_resolution_timers = true;

    double udp_loss_simulation = 0.0;

    // Limits the reliable UDP packets in flight to a window that follows the path (slow start, then CUBIC; it shrinks
    // on loss). Off: a fixed window of 256 packets, which caps the rate at 256 packets per round trip. Unreliable
    // messages are not subject to it.
    bool congestion_control = true;
    // Spreads the packets the window allows over the round trip instead of sending them in bursts (needs
    // congestion_control; inactive below 1 ms of round trip). Off by default: it helps a path with a shallow queue and
    // costs throughput on long paths, see docs/OPTIMIZATION_PLAN_V2.md (F2).
    bool pacing = false;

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
    std::uint64_t tail_probes = 0;           // the first, early probe after a silent tail (also in retransmissions)
    std::uint64_t messages_delivered = 0;
    // Packets of established sessions that failed authentication (forged, corrupted, or for a key the session no
    // longer holds). A UDP session is closed with Error::DecryptionFailed once they exceed the integrity limit of its
    // cipher suite; a TCP session at the first one.
    std::uint64_t decryption_failures = 0;
    std::uint64_t key_updates = 0;  // sending keys ratcheted to a new epoch (rekeying)
    // Times the UDP congestion window was cut after losses (at most one per round trip and peer).
    std::uint64_t congestion_events = 0;
};

// What a peer's reliable UDP path looks like right now (roadmap F3). Meant for adapting quality (frame rate, bitrate)
// to the connection. All zero for a TCP peer, whose RTT and windows belong to the kernel. Values are 0 until measured.
struct PeerStats {
    std::chrono::microseconds rtt{};            // smoothed round trip
    std::chrono::microseconds rtt_variation{};
    std::chrono::microseconds latest_rtt{};
    std::chrono::microseconds min_rtt{};        // lowest round trip of the last 10 s
    double loss_rate = 0.0;                     // share of the last ~256 packets declared lost (0 to 1)
    std::uint32_t congestion_window = 0;        // packets the path allows in flight
    std::uint32_t packets_in_flight = 0;
    std::uint64_t delivery_rate = 0;            // bytes per second acknowledged recently (0 while idle or unmeasured)
    std::uint64_t congestion_events = 0;
};

struct ConnectOptions {
    Transport transport = Transport::Tcp;
    bool hole_punch = false;
    std::optional<PublicKey> expected_key;
};

class Node {
public:
    using PeerCallback = std::function<void(PeerHandle)>;
    using DisconnectCallback = std::function<void(PeerHandle, Error)>;
    using MessageCallback = std::function<void(PeerHandle, std::span<const std::uint8_t>, MessageInfo)>;
    using ErrorCallback = std::function<void(const Endpoint&, Error)>;
    using AuthCallback = std::function<bool(const PublicKey&, const Endpoint&)>;

    explicit Node(NodeConfig config = {});
    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;
    ~Node();

    void on_peer_connected(PeerCallback callback);
    void on_peer_disconnected(DisconnectCallback callback);
    void on_message(MessageCallback callback);
    void on_error(ErrorCallback callback);
    void on_authenticate(AuthCallback callback);

    Result<void> start();
    void stop();
    bool running() const noexcept;

    Result<PeerHandle> connect(const Endpoint& endpoint, const ConnectOptions& options = {});
    Result<PeerHandle> connect(std::string_view address, const ConnectOptions& options = {});
    void disconnect(PeerHandle peer);

    Result<void> send_to(PeerHandle peer, std::span<const std::uint8_t> data, SendFlags flags = SendFlags::None,
                         std::uint8_t channel = 0);
    Result<void> send_to(PeerHandle peer, std::span<const std::span<const std::uint8_t>> parts,
                         SendFlags flags = SendFlags::None, std::uint8_t channel = 0);
    std::size_t broadcast(std::span<const std::uint8_t> data, SendFlags flags = SendFlags::None,
                          std::uint8_t channel = 0);
    void flush();

    std::size_t poll(std::size_t max_events = (std::numeric_limits<std::size_t>::max)());

    Result<Endpoint> discover_public_endpoint(const Endpoint& stun_server,
                                              std::chrono::milliseconds timeout = std::chrono::seconds(3));

    std::uint16_t port() const noexcept;
    const PublicKey& public_key() const noexcept;
    std::vector<PeerHandle> peers() const;
    Result<Endpoint> remote_endpoint(PeerHandle peer) const;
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

}  // namespace zephyr
