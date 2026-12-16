#pragma once

// Choosing a route by round-trip times (header only), the decision half of "relay through a peer" (zephyr/peer_relay.hpp).
//
// Every node measures its round trip to each of its peers (Node::peer_stats) and tells them: a RouteMonitor sends a short
// report to each peer every `interval` and keeps the reports it receives, so each node knows a growing part of the matrix
// of round trips between the nodes it hears about. choose_route() then answers, for a target the node reaches directly or
// not: directly, or through which peer (at most one intermediate: the relay does not chain), with hysteresis so that two
// paths of about the same length do not make the session flap between them.
//
//     RouteMonitor monitor(node);
//     node.on_message([&](PeerHandle p, std::span<const std::uint8_t> d, MessageInfo i) {
//         if (monitor.handle(p, d, i)) return;
//         if (relay.handle(p, d, i)) return;
//         application_message(p, d, i);
//     });
//     // from a timer, every second or so:
//     monitor.tick();
//     const Route route = monitor.choose(target_key, current_route);
//     if (route.via && !current_route.via) peer_relay.connect(handle_of(*route.via), target_key);
//
// A report is a claim of the peer that sends it, about the paths of that peer only (it can say nothing about the round
// trip between two other nodes), and a peer that lies can only attract traffic to itself: the traffic it carries stays
// end to end, so the worst it does is slow or drop it. Reports older than `max_age` are forgotten.
//
// Wire format of a report (message on `channel`, unreliable): u8 0xE8, u8 count (at most 32), then per entry the peer's key
// (32 bytes) and its round trip in microseconds (u32, little endian).

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include "zephyr/core/endian.hpp"
#include "zephyr/node.hpp"

namespace zephyr::extras {

using Rtt = std::chrono::microseconds;

// The round trips known between pairs of nodes, by key. Symmetric: an entry is a path, whichever end reported it.
class RttMatrix {
public:
    using Clock = std::chrono::steady_clock;

    void set(const PublicKey& a, const PublicKey& b, Rtt rtt, Clock::time_point now = Clock::now()) {
        if (a == b || rtt.count() <= 0) return;
        const std::size_t before = entries_.size();
        entries_[order(a, b)] = Entry{rtt, now};
        if (entries_.size() > before && entries_.size() > max_entries_) evict_oldest();
    }
    std::optional<Rtt> get(const PublicKey& a, const PublicKey& b, Clock::time_point now = Clock::now(),
                           Clock::duration max_age = std::chrono::seconds(30)) const {
        const auto it = entries_.find(order(a, b));
        if (it == entries_.end() || now - it->second.at > max_age) return std::nullopt;
        return it->second.rtt;
    }
    // Everything known about a node (it left, or its session ended).
    void forget(const PublicKey& node) {
        for (auto it = entries_.begin(); it != entries_.end();) {
            it = (it->first.first == node || it->first.second == node) ? entries_.erase(it) : std::next(it);
        }
    }
    // Every node that appears in a fresh entry with `node`.
    std::vector<PublicKey> neighbours(const PublicKey& node, Clock::time_point now = Clock::now(),
                                      Clock::duration max_age = std::chrono::seconds(30)) const {
        std::vector<PublicKey> out;
        for (const auto& [pair, entry] : entries_) {
            if (now - entry.at > max_age) continue;
            if (pair.first == node) out.push_back(pair.second);
            if (pair.second == node) out.push_back(pair.first);
        }
        return out;
    }
    std::size_t size() const noexcept { return entries_.size(); }
    void set_max_entries(std::size_t n) noexcept { max_entries_ = n; }

private:
    using Pair = std::pair<PublicKey, PublicKey>;
    struct Entry {
        Rtt rtt{};
        Clock::time_point at{};
    };
    static Pair order(const PublicKey& a, const PublicKey& b) { return a < b ? Pair{a, b} : Pair{b, a}; }
    void evict_oldest() {
        auto oldest = entries_.begin();
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->second.at < oldest->second.at) oldest = it;
        }
        entries_.erase(oldest);
    }
    std::map<Pair, Entry> entries_;
    std::size_t max_entries_ = 4096;
};

// A way to reach a target: directly, or through the node `via`. cost is the round trip it is expected to have.
struct Route {
    std::optional<PublicKey> via;
    Rtt cost{};
    friend bool operator==(const Route& a, const Route& b) { return a.via == b.via; }
};

struct RoutePolicy {
    // Leave the current route only for one that is better by this share of its cost AND by this much time.
    double min_gain = 0.2;
    Rtt min_gain_absolute{10'000};
    // What a hop through a peer adds to the sum of the two round trips (its forwarding, one more session).
    Rtt relay_overhead{500};
    // Is a direct path possible at all? false: only routes through a peer are considered (after a failed hole punch).
    bool direct_possible = true;
};

// The best route from `self` to `target`, given what is known. `current` is the route in use (an empty `via` is the direct
// path): it is kept unless another beats it by the policy's margins, or it is no longer known to work. Returns nullopt
// when no route is known at all.
inline std::optional<Route> choose_route(const RttMatrix& matrix, const PublicKey& self, const PublicKey& target,
                                         const std::optional<Route>& current = std::nullopt, const RoutePolicy& policy = {},
                                         RttMatrix::Clock::time_point now = RttMatrix::Clock::now()) {
    std::optional<Route> best;
    const auto consider = [&](Route candidate) {
        if (!best || candidate.cost < best->cost) best = candidate;
    };
    if (policy.direct_possible) {
        if (const auto direct = matrix.get(self, target, now)) consider(Route{std::nullopt, *direct});
    }
    for (const PublicKey& middle : matrix.neighbours(self, now)) {
        if (middle == target) continue;
        const auto first = matrix.get(self, middle, now);
        const auto second = matrix.get(middle, target, now);
        if (first && second) consider(Route{middle, *first + *second + policy.relay_overhead});
    }
    if (!best || !current) return best;

    // The cost of the route in use, from what is known now. Unknown (it vanished): no loyalty to it.
    std::optional<Rtt> current_cost;
    if (!current->via) {
        if (policy.direct_possible) current_cost = matrix.get(self, target, now);
    } else {
        const auto first = matrix.get(self, *current->via, now);
        const auto second = matrix.get(*current->via, target, now);
        if (first && second) current_cost = *first + *second + policy.relay_overhead;
    }
    if (!current_cost) return best;
    if (best->via == current->via) return Route{current->via, *current_cost};
    const Rtt gain = *current_cost - best->cost;
    const bool worth = gain.count() >= policy.min_gain_absolute.count() &&
                       static_cast<double>(gain.count()) >= policy.min_gain * static_cast<double>(current_cost->count());
    if (worth) return best;
    return Route{current->via, *current_cost};
}

struct RouteMonitorConfig {
    std::uint8_t channel = 249;
    std::chrono::milliseconds interval{2000};
    RttMatrix::Clock::duration max_age = std::chrono::seconds(30);
    RoutePolicy policy;
};

class RouteMonitor {
public:
    using Clock = RttMatrix::Clock;
    static constexpr std::size_t kMaxEntries = 32;

    explicit RouteMonitor(Node& node, RouteMonitorConfig config = {}) : node_(node), config_(config) {}

    // Measures the round trip to every peer and, once per interval, reports them all to every peer. Call it often (every
    // 100 ms to 1 s); it does the work at its own rhythm.
    void tick() {
        const auto now = Clock::now();
        std::vector<std::pair<PeerHandle, PublicKey>> peers;
        for (const PeerHandle peer : node_.peers()) {
            const auto identity = node_.peer_identity(peer);
            if (identity) peers.emplace_back(peer, identity.value());
        }
        std::vector<std::pair<PublicKey, Rtt>> measured;
        for (const auto& [peer, key] : peers) {
            const auto stats = node_.peer_stats(peer);
            if (stats && stats.value().rtt.count() > 0) measured.emplace_back(key, stats.value().rtt);
        }
        {
            std::lock_guard lock(mutex_);
            for (const auto& [key, rtt] : measured) matrix_.set(node_.public_key(), key, rtt, now);
            if (now - last_report_ < config_.interval) return;
            last_report_ = now;
        }
        if (measured.empty()) return;
        if (measured.size() > kMaxEntries) measured.resize(kMaxEntries);
        std::vector<std::uint8_t> report(2 + measured.size() * 36);
        report[0] = kMagic;
        report[1] = static_cast<std::uint8_t>(measured.size());
        std::size_t at = 2;
        for (const auto& [key, rtt] : measured) {
            std::memcpy(report.data() + at, key.data(), 32);
            store_le32(report.data() + at + 32, static_cast<std::uint32_t>(std::min<std::int64_t>(rtt.count(), 0xFFFFFFFFll)));
            at += 36;
        }
        for (const auto& [peer, key] : peers) (void)node_.send_to(peer, report, SendFlags::None, config_.channel);
    }

    // True when the message is a report, consumed here.
    bool handle(PeerHandle from, std::span<const std::uint8_t> data, const MessageInfo& info = {}) {
        if (info.channel != config_.channel || data.size() < 2 || data[0] != kMagic) return false;
        const std::size_t count = data[1];
        if (count > kMaxEntries || data.size() != 2 + count * 36) return true;  // malformed: ignored
        const auto sender = node_.peer_identity(from);
        if (!sender) return true;
        const auto now = Clock::now();
        std::lock_guard lock(mutex_);
        for (std::size_t i = 0; i < count; ++i) {
            PublicKey other{};
            std::memcpy(other.data(), data.data() + 2 + i * 36, 32);
            const std::uint32_t micros = load_le32(data.data() + 2 + i * 36 + 32);
            // Only the paths of the sender are its to report: (sender, other). Never one through this node.
            if (other == node_.public_key()) continue;
            matrix_.set(sender.value(), other, Rtt(micros), now);
        }
        return true;
    }

    // The sender's reports are forgotten when its session ends.
    void peer_gone(const PublicKey& key) {
        std::lock_guard lock(mutex_);
        matrix_.forget(key);
    }

    std::optional<Route> choose(const PublicKey& target, const std::optional<Route>& current = std::nullopt) const {
        std::lock_guard lock(mutex_);
        return choose_route(matrix_, node_.public_key(), target, current, config_.policy, Clock::now());
    }

    const RoutePolicy& policy() const { return config_.policy; }

    RttMatrix matrix() const {
        std::lock_guard lock(mutex_);
        return matrix_;
    }

private:
    static constexpr std::uint8_t kMagic = 0xE8;
    Node& node_;
    RouteMonitorConfig config_;
    mutable std::mutex mutex_;
    RttMatrix matrix_;
    Clock::time_point last_report_{};
};

}  // namespace zephyr::extras
