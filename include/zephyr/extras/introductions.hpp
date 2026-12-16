// Introductions: A, connected to both B and C, presents them to each other so that they open a session of their own
// (hole punching, at the same moment). A tells B where C was seen (its public address, as A sees it) and C's identity
// key; and C the same about B. Each then connects with `expected_key` set, so a lying introducer can only make the
// connection fail: it can never put itself between them.
//
//   Introductions intro(node);                      // intro.accept = [](const PublicKey& introducer, const PublicKey& who) {...}
//   node.on_message([&](PeerHandle p, auto data, MessageInfo info) { if (intro.handle(p, data, info)) return; ... });
//   intro.introduce(b, c);                          // on A
//   loop: intro.tick();                             // on B and C, every 50 to 200 ms
//
// Nothing is accepted by default (`accept` is empty): a node must agree to be introduced. Lifetime: the node's callbacks
// call handle(), so stop the node before the Introductions goes (see peer_relay.hpp).
#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <mutex>
#include <optional>
#include <vector>

#include "zephyr/zephyr.hpp"

namespace zephyr::extras {

struct IntroductionsConfig {
    std::uint8_t channel = 248;
    // Asked for each introduction received: (the introducer's key, the key of the node to meet). Empty: refuse all.
    std::function<bool(const PublicKey&, const PublicKey&)> accept;
    std::size_t max_pending = 16;
    // Both sides start this long after the introduction is sent (the same moment, to open the NATs together).
    std::chrono::milliseconds start_after{300};
};

struct IntroductionsStats {
    std::uint64_t sent = 0;
    std::uint64_t accepted = 0;
    std::uint64_t refused = 0;   // not accepted by the policy, already known, itself, too many, malformed
    std::uint64_t started = 0;   // connections started
};

class Introductions {
public:
    using Clock = std::chrono::steady_clock;

    explicit Introductions(Node& node, IntroductionsConfig config = {}) : node_(node), config_(std::move(config)) {}

    // Presents the two peers to each other. Error::PeerNotFound / PeerNotReady, or InvalidArgument (the same peer twice,
    // or an address that cannot be given out).
    Result<void> introduce(PeerHandle b, PeerHandle c) {
        if (b == c) return Error::InvalidArgument;
        const auto key_b = node_.peer_identity(b);
        const auto key_c = node_.peer_identity(c);
        const auto at_b = node_.remote_endpoint(b);
        const auto at_c = node_.remote_endpoint(c);
        if (!key_b || !key_c) return Error::PeerNotReady;
        if (!at_b || !at_c) return Error::PeerNotFound;
        const auto to_b = encode(key_c.value(), at_c.value());
        const auto to_c = encode(key_b.value(), at_b.value());
        if (const auto r = node_.send_to(b, to_b, SendFlags::Reliable, config_.channel); !r) return r.error();
        if (const auto r = node_.send_to(c, to_c, SendFlags::Reliable, config_.channel); !r) return r.error();
        std::lock_guard lock(mutex_);
        stats_.sent += 2;
        return {};
    }

    // True when the message is an introduction (accepted or not), consumed here.
    bool handle(PeerHandle from, std::span<const std::uint8_t> data, const MessageInfo& info = {}) {
        if (info.channel != config_.channel || data.empty() || data[0] != kMagic) return false;
        PublicKey who{};
        Endpoint where;
        if (data.size() != kSize || !decode(data, who, where)) return refuse();
        const auto introducer = node_.peer_identity(from);
        if (!introducer || who == node_.public_key() || !config_.accept || !config_.accept(introducer.value(), who)) {
            return refuse();
        }
        // Already in touch with it: nothing to do.
        for (const PeerHandle p : node_.peers()) {
            const auto id = node_.peer_identity(p);
            if (id && id.value() == who) return refuse();
        }
        std::lock_guard lock(mutex_);
        for (const Pending& p : pending_) {
            if (p.who == who) {
                ++stats_.refused;
                return true;
            }
        }
        if (pending_.size() >= config_.max_pending) {
            ++stats_.refused;
            return true;
        }
        pending_.push_back(Pending{who, where, Clock::now() + config_.start_after});
        ++stats_.accepted;
        return true;
    }

    // Starts the connections that are due.
    void tick() {
        const auto now = Clock::now();
        std::vector<Pending> due;
        {
            std::lock_guard lock(mutex_);
            for (auto it = pending_.begin(); it != pending_.end();) {
                if (it->at <= now) {
                    due.push_back(*it);
                    it = pending_.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (const Pending& p : due) {
            if (node_.connect(p.where, ConnectOptions{}.udp().punch().expect(p.who))) {
                std::lock_guard lock(mutex_);
                ++stats_.started;
            }
        }
    }

    IntroductionsStats stats() const {
        std::lock_guard lock(mutex_);
        return stats_;
    }

private:
    static constexpr std::uint8_t kMagic = 0xE9;
    static constexpr std::size_t kSize = 1 + 32 + 1 + 16 + 2;

    struct Pending {
        PublicKey who;
        Endpoint where;
        Clock::time_point at;
    };

    static std::vector<std::uint8_t> encode(const PublicKey& who, const Endpoint& where) {
        std::vector<std::uint8_t> out(kSize, 0);
        out[0] = kMagic;
        std::memcpy(out.data() + 1, who.data(), 32);
        out[33] = where.v6 ? 1 : 0;
        if (where.v6) {
            std::memcpy(out.data() + 34, where.address6.data(), 16);
        } else {
            std::memcpy(out.data() + 34, where.address.data(), 4);
        }
        out[50] = static_cast<std::uint8_t>(where.port & 0xFF);
        out[51] = static_cast<std::uint8_t>(where.port >> 8);
        return out;
    }

    static bool decode(std::span<const std::uint8_t> data, PublicKey& who, Endpoint& where) {
        std::memcpy(who.data(), data.data() + 1, 32);
        if (data[33] > 1) return false;
        where.v6 = data[33] == 1;
        if (where.v6) {
            std::memcpy(where.address6.data(), data.data() + 34, 16);
        } else {
            std::memcpy(where.address.data(), data.data() + 34, 4);
        }
        where.port = static_cast<std::uint16_t>(data[50] | (data[51] << 8));
        return where.port != 0;  // a port 0 is nowhere
    }

    bool refuse() {
        std::lock_guard lock(mutex_);
        ++stats_.refused;
        return true;
    }

    Node& node_;
    IntroductionsConfig config_;
    mutable std::mutex mutex_;
    std::vector<Pending> pending_;
    IntroductionsStats stats_;
};

}  // namespace zephyr::extras
