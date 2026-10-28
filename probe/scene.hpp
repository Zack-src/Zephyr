#pragma once

// "Scene" test: what a networked FPS does all the time. Each side sends the state of N players at a fixed rate, as
// unreliable sequenced messages (no ack, no retransmission: a stale position is worthless), and measures what it
// receives. The goal is a stream that stays steady and far under a latency budget without ever flooding the link.
//
// Measurements, all independent of any clock shared between the two machines:
//  - round trip: every state packet echoes the newest packet received from the peer and how long it was held, so the
//    sender gets an RTT sample per packet against its own clock;
//  - delay variation: arrival time minus the sender's timestamp, minus the minimum of its 1-second block (the unknown
//    clock offset cancels, and a drift of the two clocks is too slow to matter inside one second);
//  - jitter (RFC 3550), gaps between arrivals, stalls (a gap longer than one period plus the budget), loss (packets
//    handed to the library by the peer minus packets received).
// The one-way latency estimate is RTT_min / 2 + delay variation: it assumes a symmetric path.

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <mutex>
#include <span>
#include <thread>
#include <vector>

#include <zephyr/zephyr.hpp>

#include "protocol.hpp"

namespace probe::scene {

using Clock = std::chrono::steady_clock;

inline std::uint64_t now_ns() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

inline constexpr std::uint8_t kChannel = 2;  // data channel of the scene stream (unreliable, sequenced)
inline constexpr std::uint32_t kTest = 1;
inline constexpr std::size_t kPlayerBytes = 40;  // id, flags, position (3 x f32), velocity (3 x f32), yaw, pitch, roll
// sequence (u32), sender timestamp (u64), echoed timestamp (u64), echo hold time in microseconds (u32)
inline constexpr std::size_t kStateHeader = 24;

struct Params {
    std::uint32_t rate_hz = 60;
    std::uint32_t players = 24;
    std::uint32_t duration_ms = 30000;
    std::uint32_t stall_ms = 37;  // a gap between two arrivals longer than this is a visible hitch

    static constexpr std::size_t kSize = 16;

    std::uint64_t period_ns() const { return 1'000'000'000ull / rate_hz; }
    std::size_t message_bytes() const { return kHeaderSize + kStateHeader + kPlayerBytes * players; }
    double kbit_per_s() const { return static_cast<double>(message_bytes()) * 8.0 * rate_hz / 1000.0; }

    std::vector<Byte> encode() const {
        Writer writer(kSize);
        writer.u32(rate_hz);
        writer.u32(players);
        writer.u32(duration_ms);
        writer.u32(stall_ms);
        return writer.take();
    }

    // Bounds keep a malformed or hostile request from turning the server into a flood source.
    static bool read(std::span<const Byte> data, Params& out) {
        Reader reader(data);
        Params value;
        if (!reader.u32(value.rate_hz) || !reader.u32(value.players) || !reader.u32(value.duration_ms) ||
            !reader.u32(value.stall_ms)) {
            return false;
        }
        if (value.rate_hz < 1 || value.rate_hz > 1000) return false;
        if (value.players < 1 || value.players > 1000) return false;
        if (value.duration_ms < 1000 || value.duration_ms > 3'600'000) return false;
        out = value;
        return true;
    }
};

// What one side measured: of the stream it received, and of the stream it sent. Travels as a list of u64.
struct Summary {
    std::uint64_t peer_sent = 0;
    std::uint64_t received = 0;
    std::uint64_t out_of_order = 0;
    std::uint64_t bytes = 0;
    std::uint64_t gap_max_ns = 0;
    std::uint64_t stalls = 0;
    std::uint64_t jitter_ns = 0;
    std::uint64_t var_p50_ns = 0;
    std::uint64_t var_p99_ns = 0;
    std::uint64_t var_max_ns = 0;
    std::uint64_t rtt_samples = 0;
    std::uint64_t rtt_min_ns = 0;
    std::uint64_t rtt_p50_ns = 0;
    std::uint64_t rtt_p99_ns = 0;
    std::uint64_t rtt_max_ns = 0;
    std::uint64_t tx_sent = 0;
    std::uint64_t tx_blocked = 0;
    std::uint64_t tx_late_ticks = 0;
    std::uint64_t tx_max_late_ns = 0;
    std::uint64_t tx_max_send_ns = 0;

    std::uint64_t lost() const { return peer_sent > received ? peer_sent - received : 0; }
    double loss_percent() const {
        return peer_sent == 0 ? 0.0 : 100.0 * static_cast<double>(lost()) / static_cast<double>(peer_sent);
    }

    template <typename Self, typename Visit>
    static void each(Self& self, Visit&& visit) {
        visit(self.peer_sent);
        visit(self.received);
        visit(self.out_of_order);
        visit(self.bytes);
        visit(self.gap_max_ns);
        visit(self.stalls);
        visit(self.jitter_ns);
        visit(self.var_p50_ns);
        visit(self.var_p99_ns);
        visit(self.var_max_ns);
        visit(self.rtt_samples);
        visit(self.rtt_min_ns);
        visit(self.rtt_p50_ns);
        visit(self.rtt_p99_ns);
        visit(self.rtt_max_ns);
        visit(self.tx_sent);
        visit(self.tx_blocked);
        visit(self.tx_late_ticks);
        visit(self.tx_max_late_ns);
        visit(self.tx_max_send_ns);
    }

    std::vector<Byte> encode() const {
        Writer writer(160);
        each(*this, [&](const std::uint64_t& value) { writer.u64(value); });
        return writer.take();
    }

    static bool decode(std::span<const Byte> data, Summary& out) {
        Reader reader(data);
        Summary value;
        bool ok = true;
        each(value, [&](std::uint64_t& field) { ok = ok && reader.u64(field); });
        if (ok) out = value;
        return ok;
    }
};

inline std::uint64_t percentile(const std::vector<std::uint64_t>& sorted, double p) {
    if (sorted.empty()) return 0;
    const auto rank = static_cast<std::size_t>(std::ceil(p * static_cast<double>(sorted.size())));
    return sorted[std::min(sorted.size() - 1, rank == 0 ? 0 : rank - 1)];
}

// Receive side: fed by the network thread, read by the thread that runs the test.
class Recorder {
public:
    explicit Recorder(std::uint64_t stall_ns) : stall_ns_(stall_ns) {}

    // `body` is the message after the probe header.
    void on_state(std::span<const Byte> body, std::uint64_t arrival_ns) {
        if (body.size() < kStateHeader) return;
        const std::uint32_t seq = zephyr::load_le32(body.data());
        const std::uint64_t sent_ns = zephyr::load_le64(body.data() + 4);
        const std::uint64_t echo_sent = zephyr::load_le64(body.data() + 12);
        const std::uint64_t echo_hold = static_cast<std::uint64_t>(zephyr::load_le32(body.data() + 20)) * 1000ull;

        std::lock_guard lock(mutex_);
        if (echo_sent != 0 && echo_sent != last_echo_sent_) {
            last_echo_sent_ = echo_sent;
            if (arrival_ns > echo_sent + echo_hold) {
                const std::uint64_t rtt = arrival_ns - echo_sent - echo_hold;
                rtt_.push_back(rtt);
                window_rtt_sum_ += rtt;
                ++window_rtt_count_;
            }
        }
        if (have_ && seq <= last_seq_) {
            ++out_of_order_;
            return;
        }
        ++received_;
        bytes_ += body.size();
        if (have_) {
            const std::uint64_t gap = arrival_ns - last_arrival_;
            gap_max_ = std::max(gap_max_, gap);
            window_gap_max_ = std::max(window_gap_max_, gap);
            if (gap > stall_ns_) ++stalls_;
            const double spacing = static_cast<double>(static_cast<std::int64_t>(gap)) -
                                   static_cast<double>(static_cast<std::int64_t>(sent_ns - last_sent_));
            jitter_ += (std::fabs(spacing) - jitter_) / 16.0;
        } else {
            first_arrival_ = arrival_ns;
        }
        have_ = true;
        last_seq_ = seq;
        last_arrival_ = arrival_ns;
        last_sent_ = sent_ns;
        ++window_received_;
        if (delay_.size() < kMaxSamples) {
            delay_.push_back({static_cast<std::uint32_t>((arrival_ns - first_arrival_) / 1'000'000'000ull),
                              static_cast<std::int64_t>(arrival_ns) - static_cast<std::int64_t>(sent_ns)});
        }
    }

    // The newest packet received and how long it has been held: echoed in the next packet sent.
    void echo(std::uint64_t now, std::uint64_t& sent_ns, std::uint32_t& hold_us) const {
        std::lock_guard lock(mutex_);
        sent_ns = have_ ? last_sent_ : 0;
        const std::uint64_t held = have_ && now > last_arrival_ ? (now - last_arrival_) / 1000 : 0;
        hold_us = static_cast<std::uint32_t>(std::min<std::uint64_t>(held, 0xFFFFFFFFull));
    }

    struct Window {
        std::uint32_t received = 0;
        std::uint64_t gap_max_ns = 0;
        std::uint64_t rtt_avg_ns = 0;
        bool has_rtt = false;
    };

    // Counters since the last call, for the per-second line.
    Window take_window() {
        std::lock_guard lock(mutex_);
        Window window;
        window.received = window_received_;
        window.gap_max_ns = window_gap_max_;
        window.has_rtt = window_rtt_count_ != 0;
        window.rtt_avg_ns = window.has_rtt ? window_rtt_sum_ / window_rtt_count_ : 0;
        window_received_ = 0;
        window_gap_max_ = 0;
        window_rtt_sum_ = 0;
        window_rtt_count_ = 0;
        return window;
    }

    // `peer_sent`: packets the peer says it handed to the library.
    Summary finish(std::uint64_t peer_sent) const {
        std::lock_guard lock(mutex_);
        Summary summary;
        summary.peer_sent = peer_sent;
        summary.received = received_;
        summary.out_of_order = out_of_order_;
        summary.bytes = bytes_;
        summary.gap_max_ns = gap_max_;
        summary.stalls = stalls_;
        summary.jitter_ns = static_cast<std::uint64_t>(jitter_);

        std::vector<std::int64_t> block_min;
        for (const Delay& sample : delay_) {
            if (block_min.size() <= sample.block) block_min.resize(sample.block + 1, INT64_MAX);
            block_min[sample.block] = std::min(block_min[sample.block], sample.delay);
        }
        std::vector<std::uint64_t> variation;
        variation.reserve(delay_.size());
        for (const Delay& sample : delay_) {
            variation.push_back(static_cast<std::uint64_t>(sample.delay - block_min[sample.block]));
        }
        std::sort(variation.begin(), variation.end());
        summary.var_p50_ns = percentile(variation, 0.50);
        summary.var_p99_ns = percentile(variation, 0.99);
        summary.var_max_ns = variation.empty() ? 0 : variation.back();

        std::vector<std::uint64_t> rtt = rtt_;
        std::sort(rtt.begin(), rtt.end());
        summary.rtt_samples = rtt.size();
        summary.rtt_min_ns = rtt.empty() ? 0 : rtt.front();
        summary.rtt_p50_ns = percentile(rtt, 0.50);
        summary.rtt_p99_ns = percentile(rtt, 0.99);
        summary.rtt_max_ns = rtt.empty() ? 0 : rtt.back();
        return summary;
    }

private:
    struct Delay {
        std::uint32_t block;
        std::int64_t delay;
    };
    static constexpr std::size_t kMaxSamples = 4'000'000;

    const std::uint64_t stall_ns_;
    mutable std::mutex mutex_;
    bool have_ = false;
    std::uint32_t last_seq_ = 0;
    std::uint64_t last_arrival_ = 0;
    std::uint64_t last_sent_ = 0;
    std::uint64_t first_arrival_ = 0;
    std::uint64_t last_echo_sent_ = 0;
    std::uint64_t received_ = 0;
    std::uint64_t out_of_order_ = 0;
    std::uint64_t bytes_ = 0;
    std::uint64_t gap_max_ = 0;
    std::uint64_t stalls_ = 0;
    double jitter_ = 0.0;
    std::vector<Delay> delay_;
    std::vector<std::uint64_t> rtt_;
    std::uint32_t window_received_ = 0;
    std::uint64_t window_gap_max_ = 0;
    std::uint64_t window_rtt_sum_ = 0;
    std::uint64_t window_rtt_count_ = 0;
};

// Send side: one thread, one message per tick, at a fixed rate. A tick that cannot be sent (backpressure) is dropped,
// never retried, and a tick that is late by more than a period moves the schedule instead of sending a burst to catch
// up: the stream can fall behind but it can never become a flood.
class Sender {
public:
    using Done = std::function<void(std::uint64_t sent)>;

    Sender(zephyr::Node& node, zephyr::PeerHandle peer, Params params, const Recorder& echo,
           const std::atomic<bool>& cancel, Done done = {})
        : node_(node), peer_(peer), params_(params), echo_(echo), cancel_(cancel), done_callback_(std::move(done)) {}

    ~Sender() { join(); }

    Sender(const Sender&) = delete;
    Sender& operator=(const Sender&) = delete;

    void start() {
        thread_ = std::thread([this] { run(); });
    }

    void join() {
        if (thread_.joinable()) thread_.join();
    }

    bool done() const { return done_.load(std::memory_order_acquire); }
    std::uint64_t sent() const { return sent_.load(std::memory_order_acquire); }

    // Valid once done() (or after join()).
    void fill(Summary& summary) const {
        summary.tx_sent = sent_.load(std::memory_order_acquire);
        summary.tx_blocked = blocked_;
        summary.tx_late_ticks = late_ticks_;
        summary.tx_max_late_ns = max_late_ns_;
        summary.tx_max_send_ns = max_send_ns_;
    }

private:
    using nanoseconds = std::chrono::nanoseconds;

    // The OS sleeps a little too long (about 1 ms on Windows), so sleep to just before the tick and spin the rest.
    static void wait_until(Clock::time_point target) {
        const auto coarse = target - std::chrono::microseconds(1500);
        if (Clock::now() < coarse) std::this_thread::sleep_until(coarse);
        while (Clock::now() < target) std::this_thread::yield();
    }

    static void store_float(Byte* out, float value) { zephyr::store_le32(out, std::bit_cast<std::uint32_t>(value)); }

    // A made-up but plausible pose: players walking in circles, so the bytes change every tick.
    static void write_players(Byte* out, std::uint32_t players, std::uint64_t tick, std::uint32_t rate_hz) {
        const float t = static_cast<float>(tick) / static_cast<float>(rate_hz);
        for (std::uint32_t i = 0; i < players; ++i) {
            Byte* p = out + static_cast<std::size_t>(i) * kPlayerBytes;
            const float phase = static_cast<float>(i) * 0.7f;
            const float angle = t * 0.4f + phase;
            zephyr::store_le16(p, static_cast<std::uint16_t>(i));
            zephyr::store_le16(p + 2, static_cast<std::uint16_t>(tick & 0xFFFF));
            store_float(p + 4, 40.0f * std::cos(angle));
            store_float(p + 8, 1.8f);
            store_float(p + 12, 40.0f * std::sin(angle));
            store_float(p + 16, -16.0f * std::sin(angle));
            store_float(p + 20, 0.0f);
            store_float(p + 24, 16.0f * std::cos(angle));
            store_float(p + 28, angle);
            store_float(p + 32, 0.1f * std::sin(t));
            store_float(p + 36, 0.0f);
        }
    }

    void run() {
        const std::uint64_t period = params_.period_ns();
        std::vector<Byte> message(params_.message_bytes());
        probe::write_header(message.data(), Type::SceneState, 0, kTest,
                            static_cast<std::uint32_t>(message.size() - kHeaderSize));
        Byte* body = message.data() + kHeaderSize;
        const auto flags = zephyr::SendFlags::Sequenced | zephyr::SendFlags::LowLatency;

        const auto begin = Clock::now() + std::chrono::milliseconds(5);
        const auto end = begin + std::chrono::milliseconds(params_.duration_ms);
        auto origin = begin;
        std::uint64_t sent = 0;
        for (std::uint64_t tick = 0; !cancel_.load(); ++tick) {
            const auto target = origin + nanoseconds(tick * period);
            if (target >= end) break;
            wait_until(target);
            const auto woke = Clock::now();
            const std::uint64_t late =
                woke > target ? static_cast<std::uint64_t>(std::chrono::duration_cast<nanoseconds>(woke - target).count())
                              : 0;
            max_late_ns_ = std::max(max_late_ns_, late);
            if (late > period) {
                ++late_ticks_;
                origin = woke - nanoseconds(tick * period);
            }

            std::uint64_t echo_sent = 0;
            std::uint32_t echo_hold = 0;
            const std::uint64_t stamp = now_ns();
            echo_.echo(stamp, echo_sent, echo_hold);
            zephyr::store_le32(body, static_cast<std::uint32_t>(sent));
            zephyr::store_le64(body + 4, stamp);
            zephyr::store_le64(body + 12, echo_sent);
            zephyr::store_le32(body + 20, echo_hold);
            write_players(body + kStateHeader, params_.players, tick, params_.rate_hz);

            const auto before = Clock::now();
            const auto result = node_.send_to(peer_, message, flags, kChannel);
            const auto spent = static_cast<std::uint64_t>(
                std::chrono::duration_cast<nanoseconds>(Clock::now() - before).count());
            max_send_ns_ = std::max(max_send_ns_, spent);
            if (result) {
                ++sent;
                sent_.store(sent, std::memory_order_release);
            } else if (result.error() == zephyr::Error::WouldBlock) {
                ++blocked_;
            } else {
                break;
            }
        }
        done_.store(true, std::memory_order_release);
        if (done_callback_) done_callback_(sent);
    }

    zephyr::Node& node_;
    zephyr::PeerHandle peer_;
    Params params_;
    const Recorder& echo_;
    const std::atomic<bool>& cancel_;
    Done done_callback_;
    std::thread thread_;
    std::atomic<std::uint64_t> sent_{0};
    std::atomic<bool> done_{false};
    std::uint64_t blocked_ = 0;
    std::uint64_t late_ticks_ = 0;
    std::uint64_t max_late_ns_ = 0;
    std::uint64_t max_send_ns_ = 0;
};

}  // namespace probe::scene
