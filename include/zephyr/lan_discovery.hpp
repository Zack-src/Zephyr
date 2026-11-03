#pragma once

// Discovery of Zephyr nodes on the local network (roadmap F10), with no server and no configuration: every node that
// runs a LanDiscovery announces itself by UDP broadcast, listens for the others' announcements, and keeps the list of
// those seen recently. The application then connects to one of them like to any peer:
//
//   zephyr::LanDiscovery lan(node.public_key(), node.port(), config);
//   lan.start();
//   ...
//   for (const auto& peer : lan.peers()) node.connect(peer.endpoint, {.expected_key = peer.key});
//
// An announcement is unsigned and is only a hint: the key it names is pinned in ConnectOptions::expected_key, so a
// forged announcement can only make a connection attempt fail, never a session with someone else. What it carries
// (a public key, a port and a short name) is public by nature: announce only on networks where that is acceptable.
// IPv4 only; broadcast does not cross routers.
//
// Protocol: "ZLD" and a version byte, a type byte (1 announce, 2 query), the key (32), the node's port (2, big endian),
// the length of the name (1) and the name. A query makes the others announce at once, so a node that just started does
// not wait for the next period. The address of a peer is the source address of its announcement.

#include <chrono>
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

struct LanDiscoveryConfig {
    // The UDP port every node listens on and announces to. All the nodes of a network must use the same one.
    std::uint16_t port = 41999;
    std::string bind_address = "0.0.0.0";
    // Announce every `interval`; a node not heard for `peer_ttl` leaves the list.
    std::chrono::milliseconds interval{2000};
    std::chrono::milliseconds peer_ttl{7000};
    // A name shown to the others (at most 32 bytes, anything else is cut).
    std::string name;
    // Where announcements and queries go. Empty: the broadcast address (255.255.255.255) on `port`. Tests give the
    // addresses of other discoveries here (unicast), several of them on one machine.
    std::vector<Endpoint> destinations;
    std::size_t max_peers = 1024;
    // Datagrams read per second at most; the rest is dropped.
    std::size_t max_datagrams_per_second = 2000;
};

struct LanPeer {
    PublicKey key{};
    Endpoint endpoint;  // where to connect: the announcement's source address and the announced port
    std::string name;
    std::chrono::steady_clock::time_point last_seen{};
};

struct LanDiscoveryStats {
    std::uint64_t announcements_sent = 0;
    std::uint64_t announcements_received = 0;
    std::uint64_t queries_received = 0;
    std::uint64_t malformed = 0;
    std::uint64_t dropped = 0;  // over the rate limit or the peer limit
};

class LanDiscovery {
public:
    // called on the discovery thread when a peer is heard for the first time (or again after it left the list)
    using FoundCallback = std::function<void(const LanPeer&)>;

    LanDiscovery(const PublicKey& own_key, std::uint16_t node_port, LanDiscoveryConfig config = {});
    ~LanDiscovery();
    LanDiscovery(const LanDiscovery&) = delete;
    LanDiscovery& operator=(const LanDiscovery&) = delete;

    void on_found(FoundCallback callback);
    Result<void> start();
    void stop();
    bool running() const noexcept;
    // The port the discovery listens on (useful when config.port is 0).
    std::uint16_t port() const noexcept;
    // The peers heard within peer_ttl, most recently seen first. This node itself is never listed.
    std::vector<LanPeer> peers() const;
    LanDiscoveryStats stats() const;
    // Announce now, and ask the others to do the same.
    void query();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace zephyr
