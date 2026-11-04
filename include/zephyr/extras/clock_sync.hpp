#pragma once

// Clock synchronization between two peers, NTP style (header only, no dependency on Node).
//
// The client sends a request carrying its clock t0. The server answers with t0, its receive time t1 and its send time
// t2. The client reads t3 on arrival and computes
//     rtt    = (t3 - t0) - (t2 - t1)
//     offset = ((t1 - t0) + (t2 - t3)) / 2          (server clock minus client clock)
// An asymmetric path makes the offset wrong by up to half the difference of the two one-way delays, which no
// algorithm can tell apart; the estimate is as good as the path is symmetric. Samples with a large rtt are the least
// trustworthy, so ClockSync keeps the last N samples and uses the offset of the one with the smallest rtt (the classic
// NTP clock filter), which also rides out a few delayed or queued packets.
//
// Times are signed microseconds on whatever clock each side uses. The caller sends the messages (any channel, reliable
// or not; a lost request is simply a missing sample) and calls observe() with the response.

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <optional>

#include "zephyr/core/endian.hpp"
#include "zephyr/core/result.hpp"
#include "zephyr/core/types.hpp"

namespace zephyr::extras {

// Microseconds on the steady clock of this process: the natural local time for ClockSync.
inline std::int64_t steady_micros() noexcept {
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

inline constexpr std::size_t kClockRequestSize = 9;
inline constexpr std::size_t kClockResponseSize = 25;

struct ClockSample {
    std::int64_t offset_us = 0;  // remote clock minus local clock
    std::int64_t rtt_us = 0;
};

// The two messages. The first byte tells them apart from each other (and from other traffic on a shared channel).
inline std::array<Byte, kClockRequestSize> make_clock_request(std::int64_t t0) noexcept {
    std::array<Byte, kClockRequestSize> out{};
    out[0] = 0xC1;
    store_le64(out.data() + 1, static_cast<std::uint64_t>(t0));
    return out;
}

inline bool is_clock_request(BufferView message) noexcept {
    return message.size() == kClockRequestSize && message[0] == 0xC1;
}

inline bool is_clock_response(BufferView message) noexcept {
    return message.size() == kClockResponseSize && message[0] == 0xC2;
}

// Server side: t1 is the local time when the request arrived, t2 the local time just before the response is sent.
inline Result<std::array<Byte, kClockResponseSize>> make_clock_response(BufferView request, std::int64_t t1,
                                                                        std::int64_t t2) noexcept {
    if (!is_clock_request(request)) return Error::ProtocolViolation;
    std::array<Byte, kClockResponseSize> out{};
    out[0] = 0xC2;
    std::memcpy(out.data() + 1, request.data() + 1, 8);
    store_le64(out.data() + 9, static_cast<std::uint64_t>(t1));
    store_le64(out.data() + 17, static_cast<std::uint64_t>(t2));
    return out;
}

// Pure arithmetic, exposed for tests and for callers with their own transport.
inline std::optional<ClockSample> compute_clock_sample(std::int64_t t0, std::int64_t t1, std::int64_t t2,
                                                       std::int64_t t3) noexcept {
    const std::int64_t rtt = (t3 - t0) - (t2 - t1);
    if (rtt < 0 || t3 < t0 || t2 < t1) return std::nullopt;  // clocks that run backwards or a forged response
    return ClockSample{((t1 - t0) + (t2 - t3)) / 2, rtt};
}

class ClockSync {
public:
    explicit ClockSync(std::size_t window = 8) : window_(std::max<std::size_t>(window, 1)) {}

    // Reads a response received at local time t3. The request it answers is identified by t0, which must be the value
    // this side put in a request; responses to unknown or future timestamps are rejected.
    Result<ClockSample> observe(BufferView response, std::int64_t t3, std::int64_t latest_request = INT64_MAX) {
        if (!is_clock_response(response)) return Error::ProtocolViolation;
        const auto t0 = static_cast<std::int64_t>(load_le64(response.data() + 1));
        const auto t1 = static_cast<std::int64_t>(load_le64(response.data() + 9));
        const auto t2 = static_cast<std::int64_t>(load_le64(response.data() + 17));
        if (t0 > latest_request) return Error::ProtocolViolation;
        return add(t0, t1, t2, t3);
    }

    Result<ClockSample> add(std::int64_t t0, std::int64_t t1, std::int64_t t2, std::int64_t t3) {
        const auto sample = compute_clock_sample(t0, t1, t2, t3);
        if (!sample) return Error::ProtocolViolation;
        samples_.push_back(*sample);
        while (samples_.size() > window_) samples_.pop_front();
        return *sample;
    }

    bool synchronized() const noexcept { return !samples_.empty(); }
    std::size_t samples() const noexcept { return samples_.size(); }

    // Best estimate: the sample with the smallest round trip among the last `window`.
    std::optional<ClockSample> best() const {
        if (samples_.empty()) return std::nullopt;
        return *std::min_element(samples_.begin(), samples_.end(),
                                 [](const ClockSample& a, const ClockSample& b) { return a.rtt_us < b.rtt_us; });
    }

    // Converts a time on the remote clock to the local clock and back. Both need synchronized() to be true.
    std::int64_t to_local(std::int64_t remote_us) const { return remote_us - best().value().offset_us; }
    std::int64_t to_remote(std::int64_t local_us) const { return local_us + best().value().offset_us; }

    // Half the best round trip is the largest error caused by an asymmetric path.
    std::optional<std::int64_t> uncertainty_us() const {
        const auto b = best();
        return b ? std::optional<std::int64_t>(b->rtt_us / 2) : std::nullopt;
    }

    void reset() { samples_.clear(); }

private:
    std::size_t window_;
    std::deque<ClockSample> samples_;
};

}  // namespace zephyr::extras
