#pragma once

// Congestion control for the reliable UDP path (roadmap F1): how many ack-eliciting packets one peer may have in
// flight. CUBIC (RFC 9438) in packets, with a classic slow start that also leaves on a delay increase (HyStart) so a
// path with a deep queue is not filled to the brim before the first loss.
//
//  - Slow start: +1 packet per packet acknowledged, until the first loss, a delay increase, or ssthresh.
//  - Congestion avoidance: the cubic curve around the window at the last loss, never slower than Reno.
//  - Loss: one reduction per round trip (a recovery episode ends when a packet sent after it is lost), by factor 0.7,
//    but only when the loss is a sign of congestion: the round trip has grown above its minimum (a queue is filling),
//    or more than 2 % of the recent packets were lost. Isolated loss on a clear path (Wi-Fi, mobile) is repaired by
//    retransmission without cutting the window: a loss-only CUBIC falls to a few MB/s at 0.5 % random loss.
//  - Persistent congestion (several probes in a row without an answer): back to the minimum window.
//  - The window only grows while the sender actually fills it: an application that sends little does not build up a
//    huge window that would then be spent in one burst.
//
// With congestion control off the window is the fixed 256 packets of the first design.

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <limits>

namespace zephyr::detail {

class Congestion {
public:
    using Clock = std::chrono::steady_clock;

    // Fixed window used when congestion control is off.
    static constexpr std::uint32_t kFixedWindow = 256;
    // 32 packets (~45 KB): sent in the first round trip. Slow start doubles it every round trip.
    static constexpr double kInitialWindow = 32.0;
    static constexpr double kMinWindow = 4.0;
    // About 2.9 MB in flight at most: under the 4 MiB socket buffers, and far above the bandwidth-delay product of any
    // path this library targets (100 MB/s at 29 ms).
    static constexpr double kMaxWindow = 2048.0;

    // Loss rate (over about the last 256 packets) above which every loss counts, whatever the delay does.
    static constexpr double kLossTolerance = 0.02;

    explicit Congestion(bool enabled = true, bool pacing = false, double loss_tolerance = kLossTolerance)
        : loss_tolerance_(loss_tolerance), enabled_(enabled), pacing_(enabled && pacing), window_(enabled ? kInitialWindow : kFixedWindow) {}

    bool enabled() const noexcept { return enabled_; }
    std::uint32_t window() const noexcept { return static_cast<std::uint32_t>(window_); }
    bool slow_start() const noexcept { return window_ < ssthresh_; }
    std::uint64_t events() const noexcept { return events_; }
    // Smoothed share of recent packets declared lost (0 to 1), and the path's minimum round trip (0 before a sample).
    double loss_rate() const noexcept { return loss_rate_; }
    Clock::duration min_rtt() const noexcept { return min_rtt_ == Clock::duration::max() ? Clock::duration::zero() : min_rtt_; }

    // Pacing (F2): a window that opens must not release its packets as one burst, which fills a shallow queue and
    // makes the loss that cubic then reads as congestion. Packets are spread over the round trip at 2x the window per
    // round trip in slow start (the window doubles each round) and 1.25x afterwards, with a burst of 10 packets
    // (RFC 9002), or 2 ms of sending at the current rate when that is more: the loop wakes with a granularity of about
    // a millisecond (WSAPoll rounds up), and a smaller burst would cap the rate at burst / granularity. Off when congestion control is off, before the first round trip sample, and below 1 ms of round trip
    // (loopback, LAN: a timer cannot be that precise, and msquic does the same). Opt-in (NodeConfig::pacing): see the
    // measurements in docs/PROTOCOL.md (section 5).
    static constexpr double kPaceBurst = 10.0;
    static constexpr double kPaceSlack = 0.002;  // seconds of sending allowed as a burst
    static constexpr Clock::duration kPaceMinRtt = std::chrono::milliseconds(1);

    // May one more packet go out now? True consumes a token. False: paced_until() says when to try again.
    bool pace(Clock::time_point now, Clock::duration srtt) noexcept {
        if (!pacing_ || srtt < kPaceMinRtt) {
            paced_until_ = Clock::time_point{};
            return true;
        }
        const double rate = window_ * (slow_start() ? 2.0 : 1.25) / std::chrono::duration<double>(srtt).count();
        const double burst = std::max(kPaceBurst, rate * kPaceSlack);
        if (pace_stamp_ == Clock::time_point{}) {
            tokens_ = burst;
        } else if (now > pace_stamp_) {
            tokens_ = std::min(burst, tokens_ + rate * std::chrono::duration<double>(now - pace_stamp_).count());
        }
        pace_stamp_ = now;
        if (tokens_ >= 1.0) {
            tokens_ -= 1.0;
            paced_until_ = Clock::time_point{};
            return true;
        }
        paced_until_ = now + std::chrono::ceil<Clock::duration>(std::chrono::duration<double>((1.0 - tokens_) / rate));
        return false;
    }
    // When the packet refused by pace() may go; the epoch time_point when nothing waits for the pacer.
    Clock::time_point paced_until() const noexcept { return paced_until_; }
    void clear_pacing() noexcept { paced_until_ = Clock::time_point{}; }

    // The sender wanted to put another packet in flight and the window said no.
    void mark_limited() noexcept { limited_ = true; }

    // A probe timeout may send two packets whatever the window says (RFC 9002): without them a window full of lost
    // packets could never be repaired. Everything else, retransmissions included, waits for room in the window.
    void grant_probe_credit() noexcept { probe_credit_ = 2; }
    bool take_probe_credit() noexcept {
        if (probe_credit_ == 0) return false;
        --probe_credit_;
        return true;
    }

    // `packets` acknowledged packets that were sent after the current recovery began (older ones do not count: they
    // say nothing about the window reduced since). `in_flight` is the count before this ack.
    void on_acked(std::uint32_t packets, std::size_t in_flight, Clock::time_point now, Clock::duration srtt) noexcept {
        if (!enabled_ || packets == 0) return;
        loss_rate_ -= loss_rate_ * std::min(1.0, static_cast<double>(packets) / kLossMemory);
        // Application-limited: the window was not the constraint, so there is no evidence it is too small.
        const bool used = limited_ || static_cast<double>(in_flight) * 2.0 >= window_;
        limited_ = false;
        if (!used) return;

        if (slow_start()) {
            window_ = std::min(window_ + packets, kMaxWindow);
            return;
        }
        // CUBIC. The epoch starts at the first acknowledgement after a reduction.
        if (!epoch_) {
            epoch_ = true;
            epoch_start_ = now;
            if (window_ < w_max_) {
                k_ = std::cbrt((w_max_ - window_) / kC);
                origin_ = w_max_;
            } else {
                k_ = 0.0;
                origin_ = window_;
            }
            w_est_ = window_;
        }
        const double t = std::chrono::duration<double>(now - epoch_start_).count() +
                         std::chrono::duration<double>(srtt).count();
        const double dt = t - k_;
        double target = origin_ + kC * dt * dt * dt;
        w_est_ += kAlpha * packets / window_;  // what Reno would have reached
        target = std::max(target, w_est_);
        target = std::min(target, window_ * 1.5);
        if (target > window_) window_ += (target - window_) / window_ * packets;
        window_ = std::min(window_, kMaxWindow);
    }

    // Delay-based exit from slow start (HyStart): the minimum round trip of a round of packets rose clearly above the
    // previous round's, so a queue is building and the window is already enough.
    void on_rtt(Clock::duration sample, Clock::time_point now, std::uint64_t acked_index,
                std::uint64_t next_index) noexcept {
        if (!enabled_) return;
        // Minimum round trip of the path, forgotten after 10 s so a route change is followed.
        if (sample <= min_rtt_ || now - min_rtt_stamp_ > std::chrono::seconds(10)) {
            min_rtt_ = sample;
            min_rtt_stamp_ = now;
        }
        if (!slow_start()) return;
        if (acked_index >= round_end_) {
            last_round_min_ = round_min_;
            round_min_ = Clock::duration::max();
            round_samples_ = 0;
            round_end_ = next_index;
        }
        round_min_ = std::min(round_min_, sample);
        if (++round_samples_ < 4 || last_round_min_ == Clock::duration::max()) return;
        const auto eta = std::clamp<Clock::duration>(last_round_min_ / 8, std::chrono::milliseconds(4),
                                                     std::chrono::milliseconds(16));
        if (round_min_ >= last_round_min_ + eta) {
            ssthresh_ = window_;
        }
    }

    // A packet was declared lost. `lost_index` and `next_index` are send indices: a loss of a packet sent before the
    // current recovery began belongs to it and reduces nothing more. Returns true for a new congestion event.
    bool on_loss(std::uint64_t lost_index, std::uint64_t next_index, Clock::duration srtt) noexcept {
        if (!enabled_) return false;
        loss_rate_ += (1.0 - loss_rate_) / kLossMemory;
        if (lost_index < recovery_end_) return false;
        // Clear path and light loss: not congestion.
        const bool queue_building = min_rtt_ != Clock::duration::max() &&
                                    srtt > min_rtt_ + std::max<Clock::duration>(std::chrono::milliseconds(2), min_rtt_ / 8);
        if (!queue_building && loss_rate_ < loss_tolerance_) return false;
        recovery_end_ = next_index;
        ++events_;
        undo_ = {window_, w_max_, ssthresh_, lost_index, true};
        // Fast convergence: when the previous peak was not reached again, give room to newer flows.
        w_max_ = window_ < w_max_ ? window_ * (1.0 + kBeta) / 2.0 : window_;
        window_ = std::max(window_ * kBeta, kMinWindow);
        ssthresh_ = window_;
        epoch_ = false;
        return true;
    }

    // The packet that caused the last reduction (or any other) turned out to be late, not lost: forget it counted. The
    // loss rate gives back what the loss added, and when this packet is the one that cut the window, the window
    // and thresholds come back to what they were (RFC 9438 section 4.9, spurious congestion event).
    void on_spurious_loss(std::uint64_t lost_index) noexcept {
        if (!enabled_) return;
        loss_rate_ = std::max(0.0, loss_rate_ - 1.0 / kLossMemory);
        if (undo_.valid && undo_.trigger == lost_index) {
            window_ = std::max(window_, undo_.window);
            w_max_ = undo_.w_max;
            ssthresh_ = std::max(ssthresh_, undo_.ssthresh);
            epoch_ = false;
            undo_.valid = false;
            if (events_ > 0) --events_;
        }
    }

    // Packets sent at or after this index count for growth.
    std::uint64_t recovery_end() const noexcept { return recovery_end_; }

    // Probes keep going unanswered: assume the path changed or broke, and start over from the minimum. The threshold is
    // left alone (RFC 9002): the window grows back exponentially up to what the path was known to carry, instead of
    // crawling in congestion avoidance from a threshold set while the window was small.
    void on_persistent(std::uint64_t next_index) noexcept {
        if (!enabled_) return;
        recovery_end_ = next_index;
        w_max_ = std::max(window_, w_max_);
        window_ = kMinWindow;
        epoch_ = false;
    }

private:
    static constexpr double kC = 0.4;
    static constexpr double kBeta = 0.7;
    static constexpr double kAlpha = 3.0 * (1.0 - kBeta) / (1.0 + kBeta);

    static constexpr double kLossMemory = 256.0;

    double loss_tolerance_;
    bool enabled_;
    bool pacing_;
    double window_;
    double loss_rate_ = 0.0;
    Clock::duration min_rtt_ = Clock::duration::max();
    Clock::time_point min_rtt_stamp_{};
    double ssthresh_ = std::numeric_limits<double>::infinity();
    bool limited_ = false;
    unsigned probe_credit_ = 0;
    double tokens_ = 0.0;
    Clock::time_point pace_stamp_{};
    Clock::time_point paced_until_{};
    std::uint64_t events_ = 0;
    std::uint64_t recovery_end_ = 0;
    struct Undo {
        double window = 0.0;
        double w_max = 0.0;
        double ssthresh = 0.0;
        std::uint64_t trigger = 0;
        bool valid = false;
    } undo_;

    // CUBIC state.
    bool epoch_ = false;
    Clock::time_point epoch_start_{};
    double w_max_ = 0.0;
    double k_ = 0.0;
    double origin_ = 0.0;
    double w_est_ = 0.0;

    // HyStart state: rounds are delimited by send indices.
    std::uint64_t round_end_ = 0;
    Clock::duration round_min_ = Clock::duration::max();
    Clock::duration last_round_min_ = Clock::duration::max();
    unsigned round_samples_ = 0;
};

}  // namespace zephyr::detail
