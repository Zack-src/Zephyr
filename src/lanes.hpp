#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <vector>

#include "zephyr/node.hpp"

namespace zephyr::detail {

// Roadmap F6, the scheduler behind NodeConfig::lanes. It orders the reliable pieces that wait for room in the
// congestion window (never the ones already sent, never unreliable messages): each channel is a lane with a FIFO of
// piece ids, so the order inside a channel is the order of the sends. Between lanes:
//   - the highest priority wins;
//   - lanes of the same priority share the bandwidth by weight (virtual time: a lane that sent more bytes per unit of
//     weight waits for the others);
//   - starvation protection: after `starvation_limit` pieces in a row sent while a lower priority waited, one piece
//     goes to the best lower lane. 0 turns it off (strict priority).
// Only the network thread's lock (NodeImpl::mutex_) protects it, like the rest of Reliability.
class LaneScheduler {
public:
    using Table = std::array<Lane, 256>;

    explicit LaneScheduler(unsigned starvation_limit) noexcept : limit_(starvation_limit) {}

    bool empty() const noexcept { return pending_ == 0; }
    std::size_t pending() const noexcept { return pending_; }

    void push(std::uint8_t channel, std::uint64_t id) {
        State& state = state_of(channel);
        if (state.queue.empty()) {
            if (state.virtual_time < clock_) state.virtual_time = clock_;  // no credit for the time spent idle
            active_.push_back(channel);
        }
        state.queue.push_back(id);
        ++pending_;
    }

    // The lane to serve next. Requires !empty().
    std::uint8_t pick(const Table& table) const noexcept {
        std::uint8_t top = table[active_.front()].priority;
        for (const std::uint8_t channel : active_) top = table[channel].priority > top ? table[channel].priority : top;
        std::uint8_t level = top;
        if (limit_ != 0 && streak_ >= limit_) {
            // Starvation protection: the best priority below the top one, when something waits there.
            bool found = false;
            std::uint8_t below = 0;
            for (const std::uint8_t channel : active_) {
                const std::uint8_t priority = table[channel].priority;
                if (priority < top && (!found || priority > below)) {
                    below = priority;
                    found = true;
                }
            }
            if (found) level = below;
        }
        std::uint8_t best = 0;
        bool found = false;
        for (const std::uint8_t channel : active_) {
            if (table[channel].priority != level) continue;
            if (!found || states_[channel]->virtual_time < states_[best]->virtual_time) {
                best = channel;
                found = true;
            }
        }
        return best;
    }

    std::uint64_t front(std::uint8_t channel) const noexcept { return states_[channel]->queue.front(); }

    // The piece at the front of `channel` (the one pick() returned) is being sent; bytes: its size.
    void pop(std::uint8_t channel, std::size_t bytes, const Table& table) noexcept {
        std::uint8_t top = 0;
        bool lower_waits = false;
        for (const std::uint8_t other : active_) top = table[other].priority > top ? table[other].priority : top;
        for (const std::uint8_t other : active_) lower_waits |= table[other].priority < top;
        if (table[channel].priority < top) {
            streak_ = 0;
        } else {
            streak_ = lower_waits ? streak_ + 1 : 0;
        }

        State& state = *states_[channel];
        clock_ = state.virtual_time;
        const std::uint32_t weight = table[channel].weight == 0 ? 1 : table[channel].weight;
        state.virtual_time += (static_cast<std::uint64_t>(bytes) + kPieceCost) * kScale / weight;
        state.queue.pop_front();
        --pending_;
        if (state.queue.empty()) {
            for (std::size_t i = 0; i < active_.size(); ++i) {
                if (active_[i] == channel) {
                    active_[i] = active_.back();
                    active_.pop_back();
                    break;
                }
            }
        }
    }

private:
    // A piece costs its size plus a fixed amount, so tiny messages (inputs, voice) do not look free.
    static constexpr std::uint64_t kPieceCost = 32;
    static constexpr std::uint64_t kScale = 1024;

    struct State {
        std::deque<std::uint64_t> queue;
        std::uint64_t virtual_time = 0;
    };

    State& state_of(std::uint8_t channel) {
        if (!states_[channel]) states_[channel] = std::make_unique<State>();
        return *states_[channel];
    }

    unsigned limit_;
    unsigned streak_ = 0;
    std::uint64_t clock_ = 0;
    std::size_t pending_ = 0;
    std::vector<std::uint8_t> active_;
    std::array<std::unique_ptr<State>, 256> states_;
};

}  // namespace zephyr::detail
