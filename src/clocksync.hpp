#pragma once

#include <array>
#include <cstdint>
#include <initializer_list>

#include "zephyr/node.hpp"

namespace zephyr::detail {

// NTP-style estimate of the offset between a peer's clock and ours (roadmap: clock synchronization). One exchange
// gives four timestamps in microseconds: t0 we send, t1 the peer receives, t2 the peer answers, t3 we receive.
//   rtt    = (t3 - t0) - (t2 - t1)
//   offset = ((t1 - t0) + (t2 - t3)) / 2        (peer clock minus ours)
// The offset is exact when both directions take the same time; otherwise it is wrong by half the difference between
// them, which can never exceed rtt / 2. Queueing delay inflates the round trip, so the estimate comes from the sample
// with the smallest round trip among the last kWindow (the NTP clock filter), and rtt / 2 of that sample is the bound.
class ClockEstimator {
public:
    static constexpr std::size_t kWindow = 8;
    static constexpr std::int64_t kMaxRtt = 10'000'000;  // samples slower than 10 s say nothing

    // t0, t1 and t2 come from the peer. Beyond this (142 years) they are lies, and the arithmetic here, or a caller's
    // conversion of the offset to nanoseconds, would overflow.
    static constexpr std::int64_t kMaxTime = std::int64_t{1} << 52;

    bool add(std::int64_t t0, std::int64_t t1, std::int64_t t2, std::int64_t t3) noexcept {
        for (const std::int64_t t : {t0, t1, t2}) {
            if (t < -kMaxTime || t > kMaxTime) return false;
        }
        const std::int64_t rtt = (t3 - t0) - (t2 - t1);
        if (rtt < 0 || rtt > kMaxRtt || t2 < t1) return false;
        samples_[next_ % kWindow] = Sample{((t1 - t0) + (t2 - t3)) / 2, rtt};
        ++next_;
        return true;
    }

    std::uint32_t count() const noexcept { return static_cast<std::uint32_t>(next_); }

    PeerClock estimate() const noexcept {
        PeerClock out;
        if (next_ == 0) return out;
        const std::size_t n = next_ < kWindow ? static_cast<std::size_t>(next_) : kWindow;
        std::size_t best = 0;
        for (std::size_t i = 1; i < n; ++i) {
            if (samples_[i].rtt < samples_[best].rtt) best = i;
        }
        out.synchronized = true;
        out.offset = std::chrono::microseconds(samples_[best].offset);
        out.rtt = std::chrono::microseconds(samples_[best].rtt);
        out.error_bound = std::chrono::microseconds((samples_[best].rtt + 1) / 2);
        out.samples = count();
        return out;
    }

private:
    struct Sample {
        std::int64_t offset = 0;
        std::int64_t rtt = 0;
    };

    std::array<Sample, kWindow> samples_{};
    std::uint64_t next_ = 0;
};

}  // namespace zephyr::detail
