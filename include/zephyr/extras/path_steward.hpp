// Keeps a session alive when its direct path stops answering, by moving it onto a tunnel through another peer
// (PeerRelay), and moves it back when the direct path answers again.
//
// A session is "managed" with the direct address it was opened at. Each tick():
//   - on the direct path: if nothing has arrived from the peer for `dead_after`, the best mediator is chosen from the
//     RouteMonitor's matrix (a peer both this node and the target answer) and the session moves onto a tunnel through it
//     (PeerRelay::endpoint_for + Node::probe_path: same session, same keys, no message lost).
//   - on a tunnel: every `retry_direct` the direct address is probed again. The probe only moves the session when the
//     peer answers there, so a path that is still dead costs one challenge. If the mediator itself goes silent or ends,
//     another one is chosen.
//
// What it does not do: leave a working direct path for a tunnel that is faster (a direct path is better by nature: no
// mediator's bandwidth, no one else in the middle). Call tick() every 200 ms to 1 s, from any one thread.
//
// Lifetime: the node, the relay and the monitor must outlive the steward; stop the node first (see peer_relay.hpp).
#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <vector>

#include "zephyr/extras/routing.hpp"
#include "zephyr/peer_relay.hpp"
#include "zephyr/zephyr.hpp"

namespace zephyr::extras {

struct PathStewardConfig {
    // Silence on the direct path that counts as dead. The node sends a keepalive every NodeConfig::keepalive_interval
    // (5 s by default), so this must be well above it, or an idle session looks dead.
    std::chrono::milliseconds dead_after{8000};
    // On a tunnel: how often the direct address is tried again.
    std::chrono::milliseconds retry_direct{10000};
    // After a move was started, nothing else is started for this long (a probe needs a round trip to complete).
    std::chrono::milliseconds settle{2000};
};

struct PathStewardStats {
    std::uint64_t to_tunnel = 0;   // moves onto a tunnel started
    std::uint64_t to_direct = 0;   // probes of the direct address started
    std::uint64_t no_route = 0;    // the direct path is dead and no mediator is known
};

class PathSteward {
public:
    using Clock = std::chrono::steady_clock;

    PathSteward(Node& node, PeerRelay& relay, RouteMonitor& monitor, PathStewardConfig config = {})
        : node_(node), relay_(relay), monitor_(monitor), config_(config) {}

    void manage(PeerHandle peer, const Endpoint& direct) {
        std::lock_guard lock(mutex_);
        managed_[peer] = Entry{peer, direct, {}, {}};
    }
    void unmanage(PeerHandle peer) {
        std::lock_guard lock(mutex_);
        managed_.erase(peer);
    }

    void tick() {
        const auto now = Clock::now();
        std::vector<Entry> entries;
        {
            std::lock_guard lock(mutex_);
            for (const auto& [id, entry] : managed_) entries.push_back(entry);
        }
        for (const Entry& entry : entries) steer(entry, now);
    }

    PathStewardStats stats() const {
        std::lock_guard lock(mutex_);
        return stats_;
    }

private:
    struct Entry {
        PeerHandle peer;
        Endpoint direct;
        Clock::time_point last_action{};
        Clock::time_point last_direct_try{};
    };

    // The session with this key, other than `except`, that is established.
    std::optional<PeerHandle> handle_of(const PublicKey& key) const {
        for (const PeerHandle p : node_.peers()) {
            const auto id = node_.peer_identity(p);
            if (id && id.value() == key) return p;
        }
        return std::nullopt;
    }

    void remember(PeerHandle peer, Clock::time_point now, bool direct_try) {
        std::lock_guard lock(mutex_);
        const auto it = managed_.find(peer);
        if (it == managed_.end()) return;
        it->second.last_action = now;
        if (direct_try) it->second.last_direct_try = now;
    }

    void steer(const Entry& entry, Clock::time_point now) {
        if (now - entry.last_action < config_.settle) return;
        const auto stats = node_.peer_stats(entry.peer);
        const auto target = node_.peer_identity(entry.peer);
        if (!stats || !target) return;  // not established (yet), or gone
        const auto via = relay_.via(entry.peer);

        if (!via) {
            if (stats.value().silent_for < config_.dead_after) return;
            to_tunnel(entry, target.value(), now, std::nullopt);
            return;
        }
        // On a tunnel. The mediator's own session is what carries it.
        const auto mediator_stats = node_.peer_stats(*via);
        const bool mediator_dead = !mediator_stats || mediator_stats.value().silent_for >= config_.dead_after;
        if (mediator_dead) {
            const auto mediator_key = node_.peer_identity(*via);
            to_tunnel(entry, target.value(), now,
                      mediator_key ? std::optional<PublicKey>(mediator_key.value()) : std::nullopt);
            return;
        }
        if (now - entry.last_direct_try >= config_.retry_direct) {
            // Moves only if the peer answers at the direct address.
            if (node_.probe_path(entry.peer, entry.direct)) {
                std::lock_guard lock(mutex_);
                ++stats_.to_direct;
            }
            remember(entry.peer, now, true);
        }
    }

    // `avoid`: a mediator that is known dead (its matrix entries may not have expired yet).
    void to_tunnel(const Entry& entry, const PublicKey& target, Clock::time_point now, std::optional<PublicKey> avoid) {
        RoutePolicy policy = monitor_.policy();
        policy.direct_possible = false;
        auto matrix = monitor_.matrix();
        if (avoid) matrix.forget(*avoid);
        const auto route = choose_route(matrix, node_.public_key(), target, std::nullopt, policy);
        if (!route || !route->via) {
            std::lock_guard lock(mutex_);
            ++stats_.no_route;
            return;
        }
        const auto mediator = handle_of(*route->via);
        if (!mediator) return;
        const auto endpoint = relay_.endpoint_for(*mediator, target);
        if (!endpoint) return;
        if (node_.probe_path(entry.peer, endpoint.value())) {
            std::lock_guard lock(mutex_);
            ++stats_.to_tunnel;
        }
        remember(entry.peer, now, false);
    }

    Node& node_;
    PeerRelay& relay_;
    RouteMonitor& monitor_;
    PathStewardConfig config_;
    mutable std::mutex mutex_;
    std::map<PeerHandle, Entry> managed_;
    PathStewardStats stats_;
};

}  // namespace zephyr::extras
