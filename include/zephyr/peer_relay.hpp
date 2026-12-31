#pragma once

// Relay through a peer (roadmap, "chemin optimal", step 3). Two nodes that both have a session with a third one, but
// cannot reach each other (symmetric NAT on both sides, a firewall), open a session of their own THROUGH that third node:
//
//     A  <-- session -->  B  <-- session -->  C          A and C: a session of their own, through B
//
// The mediator B forwards datagrams of the A-C session inside its own sessions with A and with C, and sees only
// ciphertext: the handshake and all the traffic of A-C stay end to end (A pins C's key with ConnectOptions::expected_key,
// every message is authenticated by the A-C keys). B cannot read, change or invent what A and C say; it can drop it.
// It is the same mechanism as the relay server (zephyr/relay.hpp), with a peer in place of a server: A and C see each
// other as loopback endpoints made by this class, so the A-C session is an ordinary UDP session of the node.
//
// The class does not take over Node::on_message (like Rpc and FileTransfer): the application forwards each message to
// handle(), which returns true when it was a relay message and consumed it. It uses one channel of the node's sessions
// (Config::channel, 250 by default) for its own frames, unreliable: loss is repaired by the A-C session, end to end.
//
//     PeerRelayConfig config;
//     config.allow_forwarding = true;
//     config.accept_tunnels = true;
//     PeerRelay relay(node, config);
//     node.on_message([&](PeerHandle p, std::span<const std::uint8_t> d, MessageInfo i) {
//         if (!relay.handle(p, d, i)) application_message(p, d, i);
//     });
//     node.on_peer_disconnected([&](PeerHandle p, Error) { relay.peer_gone(p); });
//     ...
//     auto to_c = relay.connect(via_b, c_key);        // on A: a session with C through B, pinned to C's key
//
// Lifetime: the node's callbacks call into the relay, so stop the node (Node::stop) before the relay is destroyed.
//
// Cost and consent: a node forwards only if Config::allow_forwarding is set, and for the pairs Config::may_forward accepts
// (it is told the keys of both ends). It pays the bandwidth of both directions, so the rate per source peer is limited.
// The node at the far end (C) takes sessions that arrive through a peer only with Config::accept_tunnels, and decides
// whether to keep them as for any peer (NodeConfig::trusted_peers, Node::on_authenticate).
//
// Datagrams of the A-C session are 1200 to ~1470 bytes, and the frame adds 34: they cross a session whose packets hold
// about the same, so a datagram may split in two there. Set NodeConfig::min_datagram to 1100 or less on nodes that relay
// a lot to avoid it. IPv4 loopback only for now.
//
// Wire format of a frame (message on Config::channel): u8 0xE7, u8 kind (1 forward, 2 deliver), 32 bytes of key (forward:
// the destination; deliver: the source, written by the mediator from the identity of the session the frame came in), the
// datagram.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>

#include "zephyr/node.hpp"

namespace zephyr {

struct PeerRelayConfig {
    std::uint8_t channel = 250;
    // This node forwards between its peers (default: no).
    bool allow_forwarding = false;
    // Sessions may arrive through a peer: another node reaches this one via a mediator (default: no).
    bool accept_tunnels = false;
    // Asked before every forward: (source key, destination key). Empty: every pair is accepted.
    std::function<bool(const PublicKey&, const PublicKey&)> may_forward;
    // Datagrams per second one source peer may have forwarded (0: no limit). The rest is dropped.
    std::size_t max_forward_per_second = 5000;
    // Tunnels (sessions through a peer) at most, outgoing and incoming together.
    std::size_t max_tunnels = 64;
    // A tunnel opened by what arrives costs a socket, and the keys it names are only what the neighbour says: how many one
    // neighbour may have open (0: no limit), and how long one of them may stay without traffic before it is closed (0:
    // for ever). A live session is never that quiet, its keepalives go through.
    std::size_t max_tunnels_per_peer = 16;
    std::chrono::milliseconds tunnel_idle_timeout{60'000};
    // Forwarding over several nodes. Asked for every datagram on its way to a node this one has no session with: which peer
    // is next (none: it is dropped). It must be answered without calling the relay. With it, connect(target) works
    // without naming a mediator, the path may change under a session without the session noticing, and may_forward is also
    // asked before a tunnel is accepted. Zephyr's Mesh (zephyr/mesh.hpp) provides it.
    std::function<std::optional<PeerHandle>(const PublicKey& destination)> next_hop;
    std::uint8_t max_hops = 16;
};

struct PeerRelayStats {
    std::uint64_t forwarded = 0;        // datagrams this node passed between two peers
    std::uint64_t forwarded_bytes = 0;
    std::uint64_t refused = 0;          // forward requests refused (not allowed, unknown destination, rate)
    std::uint64_t sent_through = 0;     // datagrams of this node's tunnels, out
    std::uint64_t received_through = 0; // datagrams of this node's tunnels, in
    std::uint64_t dropped = 0;          // malformed, no tunnel to take them, over a limit
    std::size_t tunnels = 0;
};

class PeerRelay {
public:
    explicit PeerRelay(Node& node, PeerRelayConfig config = {});
    ~PeerRelay();
    PeerRelay(const PeerRelay&) = delete;
    PeerRelay& operator=(const PeerRelay&) = delete;

    // True when the message is a relay message, handled here. Call it for every message the node delivers.
    bool handle(PeerHandle from, std::span<const std::uint8_t> data, const MessageInfo& info = {});

    // A session with `target` through the session with `via`: the target is a peer of `via` that holds an identity key
    // (given out of band or by a rendezvous server). The session is pinned to that key. Both ends call connect (or the
    // far end has accept_tunnels), like connect_via_relay; the event for the session is the node's on_peer_connected.
    // Error::PeerNotFound or PeerNotReady (via), Error::InvalidArgument (the target is this node), Error::WouldBlock
    // (too many tunnels).
    Result<PeerHandle> connect(PeerHandle via, const PublicKey& target, const ConnectOptions& options = {});

    // The same through whatever peers PeerRelayConfig::next_hop names, one hop after the other (InvalidArgument without it).
    Result<PeerHandle> connect(const PublicKey& target, const ConnectOptions& options = {});

    // Ends the tunnel connect(target) made (its session should be over: call it once the target is gone for good).
    void forget(const PublicKey& target);

    // Is this the address of one of the relay's tunnels, as the node sees it?
    bool owns(const Endpoint& endpoint) const;

    // The loopback address that stands for `target` through the session with `via` (made on first use). A session that
    // already exists with `target` (a direct one, say) can move onto this path with Node::probe_path(session, endpoint):
    // the same session, same keys, now carried through the mediator; probe_path with the direct address moves it back.
    // The far end needs accept_tunnels (it answers the challenge that arrives from the mediator) and migration on.
    Result<Endpoint> endpoint_for(PeerHandle via, const PublicKey& target);

    // Does this session of the node run through a peer, and through which one? (An invalid handle when next_hop decides.)
    bool is_tunneled(PeerHandle peer) const;
    std::optional<PeerHandle> via(PeerHandle peer) const;

    // The session with `peer` ended (Node::on_peer_disconnected): the tunnels through it end with it.
    void peer_gone(PeerHandle peer);

    PeerRelayStats stats() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zephyr
