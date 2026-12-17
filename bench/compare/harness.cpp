#include "harness.hpp"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <thread>

namespace cmp {

using namespace std::chrono_literals;

std::uint64_t now_ns() {
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

bool wait_for(const std::function<bool()>& condition, std::chrono::milliseconds timeout) {
    const auto started = Clock::now();
    const auto deadline = started + timeout;
    while (Clock::now() < deadline) {
        if (condition()) return true;
        if (Clock::now() - started < 100ms) {
            std::this_thread::yield();
        } else {
            std::this_thread::sleep_for(1ms);
        }
    }
    return condition();
}

namespace {

struct Stats {
    double p50 = 0, p90 = 0, p99 = 0, max = 0;
    std::size_t count = 0;
};

Stats summarize(std::vector<double> values) {
    Stats stats;
    stats.count = values.size();
    if (values.empty()) return stats;
    std::sort(values.begin(), values.end());
    const auto at = [&](double f) { return values[static_cast<std::size_t>(f * static_cast<double>(values.size() - 1))]; };
    stats.p50 = at(0.5);
    stats.p90 = at(0.9);
    stats.p99 = at(0.99);
    stats.max = values.back();
    return stats;
}

double micros(Clock::duration d) { return std::chrono::duration<double, std::micro>(d).count(); }

std::string fixed(double v, int precision = 1) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(precision) << v;
    return out.str();
}

std::string pad(const std::string& text, std::size_t width) {
    return text.size() >= width ? text + " " : text + std::string(width - text.size(), ' ');
}

std::string human_us(double us) {
    if (!std::isfinite(us)) return "-";
    if (us >= 1e6) return fixed(us / 1e6, 2) + " s";
    if (us >= 1e3) return fixed(us / 1e3, 1) + " ms";
    return fixed(us, 1) + " us";
}

void pace_until(Clock::time_point deadline) {
    for (;;) {
        const auto remaining = deadline - Clock::now();
        if (remaining <= 0ns) return;
        if (remaining > 2ms) {
            std::this_thread::sleep_for(remaining - 1500us);
        } else {
            std::this_thread::yield();
        }
    }
}

const char* mode_name(Mode mode) { return mode == Mode::Reliable ? "reliable" : "unreliable"; }

class Run {
public:
    Run(const Contender& contender, const HarnessOptions& options, std::vector<Row>& rows)
        : contender_(contender), options_(options), rows_(rows) {}

    void all() {
        std::cout << "\n=== " << contender_.name << " (" << contender_.transport << (contender_.encrypted ? ", chiffre" : ", NON chiffre")
                  << ") ===\n";
        if (selected("connect")) connect();

        std::string error;
        auto link = contender_.open(LinkOptions{}, error);
        if (!link) {
            std::cout << "  ouverture impossible : " << error << "\n";
            record("error", "open", "failed", 1, "count");
            return;
        }
        std::vector<Mode> modes = {Mode::Reliable};
        if (contender_.unreliable) modes.push_back(Mode::Unreliable);

        if (selected("rtt")) {
            for (const std::size_t size : {40, 1200}) {
                for (const Mode mode : modes) rtt(*link, size, mode);
            }
        }
        if (selected("throughput")) {
            throughput(*link, 40, Mode::Reliable);
            throughput(*link, 65536, Mode::Reliable);
            if (contender_.unreliable) throughput(*link, 1200, Mode::Unreliable);
        }
        if (selected("scene")) {
            for (const std::size_t objects : {100, 1000}) {
                for (const Mode mode : modes) scene(*link, "scene", objects, mode, 0.0);
            }
        }
        link.reset();

        if (selected("loss") && contender_.transport == "udp") {
            for (const double loss : {0.01, 0.05}) {
                auto lossy = contender_.open(LinkOptions{loss}, error);
                if (!lossy) {
                    std::cout << "  ouverture avec perte impossible : " << error << "\n";
                    continue;
                }
                for (const Mode mode : modes) scene(*lossy, "loss", 100, mode, loss);
            }
        }
    }

private:
    bool selected(const std::string& section) const {
        return options_.filter.empty() || section.find(options_.filter) != std::string::npos;
    }

    void record(const std::string& section, const std::string& name, const std::string& metric, double value, const std::string& unit) {
        rows_.push_back({section, contender_.name, name, metric, value, unit});
    }

    void record_stats(const std::string& section, const std::string& name, const Stats& stats) {
        record(section, name, "p50", stats.p50, "us");
        record(section, name, "p90", stats.p90, "us");
        record(section, name, "p99", stats.p99, "us");
        record(section, name, "max", stats.max, "us");
    }

    void connect() {
        const int attempts = options_.quick ? 3 : 8;
        std::vector<double> samples;
        for (int i = 0; i < attempts; ++i) {
            std::string error;
            const auto started = Clock::now();
            auto link = contender_.open(LinkOptions{}, error);
            if (!link) {
                std::cout << "  connexion " << i << " echouee : " << error << "\n";
                continue;
            }
            samples.push_back(micros(Clock::now() - started));
        }
        const Stats stats = summarize(samples);
        record_stats("connect", "open", stats);
        std::cout << "  " << pad("connexion + handshake", 36) << "p50 " << pad(human_us(stats.p50), 12) << "p99 " << human_us(stats.p99) << "\n";
    }

    void rtt(Link& link, std::size_t size, Mode mode) {
        if (mode == Mode::Unreliable && size > link.max_unreliable_payload()) return;
        const std::size_t iterations = options_.quick ? 300 : 1500;
        const std::size_t warmup = iterations / 10;
        std::mutex mutex;
        std::condition_variable signal;
        bool arrived = false;
        Clock::time_point arrived_at;
        link.set_receiver([&](Side to, Bytes data, Mode m) {
            if (to == Side::Server) {
                link.send(Side::Server, data, m);
                return;
            }
            const auto now = Clock::now();
            std::lock_guard lock(mutex);
            arrived = true;
            arrived_at = now;
            signal.notify_one();
        });

        std::vector<std::uint8_t> payload(size, 0x5A);
        std::vector<double> samples;
        std::size_t lost = 0;
        for (std::size_t i = 0; i < iterations + warmup; ++i) {
            Clock::time_point sent_at;
            {
                std::lock_guard lock(mutex);
                arrived = false;
                sent_at = Clock::now();
            }
            if (!link.send(Side::Client, payload, mode)) {
                ++lost;
                continue;
            }
            std::unique_lock lock(mutex);
            if (!signal.wait_for(lock, 200ms, [&] { return arrived; })) {
                ++lost;
                continue;
            }
            if (i >= warmup) samples.push_back(micros(arrived_at - sent_at));
        }
        link.set_receiver(nullptr);
        std::this_thread::sleep_for(50ms);

        const std::string name = std::string(mode_name(mode)) + "/" + std::to_string(size);
        const Stats stats = summarize(samples);
        record_stats("rtt", name, stats);
        record("rtt", name, "lost", static_cast<double>(lost), "count");
        std::cout << "  " << pad("aller-retour " + name, 36) << "p50 " << pad(human_us(stats.p50), 12) << "p99 "
                  << pad(human_us(stats.p99), 12) << (lost ? "perdus " + std::to_string(lost) : "") << "\n";
    }

    void throughput(Link& link, std::size_t size, Mode mode) {
        if (mode == Mode::Unreliable && size > link.max_unreliable_payload()) return;
        const auto duration = options_.quick ? 400ms : 1500ms;
        std::atomic<std::uint64_t> received{0};
        std::atomic<std::uint64_t> last_arrival{0};
        link.set_receiver([&](Side to, Bytes, Mode) {
            if (to != Side::Server) return;
            received.fetch_add(1, std::memory_order_relaxed);
            last_arrival.store(now_ns(), std::memory_order_relaxed);
        });

        std::vector<std::uint8_t> payload(size, 0x33);
        std::uint64_t sent = 0;
        const std::uint64_t started_ns = now_ns();
        const auto started = Clock::now();
        while (Clock::now() - started < duration) {
            if (link.send(Side::Client, payload, mode)) {
                ++sent;
            } else {
                std::this_thread::yield();
            }
        }
        std::uint64_t seen = received.load();
        auto quiet_since = Clock::now();
        while (Clock::now() - quiet_since < 500ms && received.load() < sent) {
            std::this_thread::sleep_for(5ms);
            if (received.load() != seen) {
                seen = received.load();
                quiet_since = Clock::now();
            }
        }
        link.set_receiver(nullptr);

        const double seconds = std::max(1e-9, static_cast<double>(last_arrival.load() - started_ns) / 1e9);
        const double delivered = static_cast<double>(received.load());
        const double rate = delivered / seconds;
        const double mib = delivered * static_cast<double>(size) / (1024.0 * 1024.0) / seconds;
        const double loss = sent ? 100.0 * (1.0 - delivered / static_cast<double>(sent)) : 0.0;
        const std::string name = std::string(mode_name(mode)) + "/" + std::to_string(size);
        record("throughput", name, "msgs_per_s", rate, "msg/s");
        record("throughput", name, "mib_per_s", mib, "MiB/s");
        record("throughput", name, "loss", loss, "%");
        std::cout << "  " << pad("debit " + name, 36) << pad(fixed(rate, 0) + " msg/s", 18) << pad(fixed(mib, 1) + " MiB/s", 14)
                  << (loss > 0.05 ? "perte " + fixed(loss) + " %" : "") << "\n";
    }

    void scene(Link& link, const std::string& section, std::size_t objects, Mode mode, double loss) {
        constexpr std::size_t kHeader = 16;
        constexpr std::size_t kObject = 32;
        const int fps = 240;
        std::size_t per_message = objects;
        if (mode == Mode::Unreliable && !contender_.fragments_unreliable) {
            per_message = std::max<std::size_t>(1, (link.max_unreliable_payload() - kHeader) / kObject);
        }
        per_message = std::min(per_message, objects);
        const std::size_t messages_per_frame = (objects + per_message - 1) / per_message;
        const auto duration = options_.quick ? 700ms : 2000ms;

        std::mutex mutex;
        std::vector<double> latencies;
        std::vector<std::uint32_t> per_frame;
        std::uint64_t updates = 0;
        link.set_receiver([&](Side to, Bytes data, Mode) {
            if (to != Side::Server || data.size() < kHeader) return;
            const std::uint64_t arrived = now_ns();
            std::uint64_t sent = 0;
            std::uint32_t frame = 0;
            std::uint16_t count = 0;
            std::memcpy(&sent, data.data(), 8);
            std::memcpy(&frame, data.data() + 8, 4);
            std::memcpy(&count, data.data() + 12, 2);
            std::lock_guard lock(mutex);
            latencies.push_back(static_cast<double>(arrived - sent) / 1000.0);
            if (frame >= per_frame.size()) per_frame.resize(frame + 1, 0);
            per_frame[frame] += count;
            updates += count;
        });

        std::vector<std::uint8_t> message(kHeader + per_message * kObject);
        std::vector<double> send_cost;
        std::uint64_t dropped = 0;
        std::uint32_t frame = 0;
        const auto interval = std::chrono::nanoseconds(1'000'000'000 / fps);
        const auto started = Clock::now();
        auto next = started;
        while (Clock::now() - started < duration) {
            const auto frame_start = Clock::now();
            for (std::size_t m = 0; m < messages_per_frame; ++m) {
                const std::size_t first = m * per_message;
                const std::size_t count = std::min(per_message, objects - first);
                const std::size_t size = kHeader + count * kObject;
                const std::uint64_t stamp = now_ns();
                const auto count16 = static_cast<std::uint16_t>(count);
                const auto first16 = static_cast<std::uint16_t>(first);
                std::memcpy(message.data(), &stamp, 8);
                std::memcpy(message.data() + 8, &frame, 4);
                std::memcpy(message.data() + 12, &count16, 2);
                std::memcpy(message.data() + 14, &first16, 2);
                std::uint8_t* cursor = message.data() + kHeader;
                for (std::size_t o = 0; o < count; ++o, cursor += kObject) {
                    const auto id = static_cast<std::uint32_t>(first + o);
                    const float t = static_cast<float>(frame) / static_cast<float>(fps) + static_cast<float>(id);
                    const float values[7] = {std::cos(t) * 50.0f, std::sin(t) * 50.0f, t, 0.0f, 0.0f, std::sin(t * 0.5f), std::cos(t * 0.5f)};
                    std::memcpy(cursor, &id, 4);
                    std::memcpy(cursor + 4, values, sizeof(values));
                }
                bool ok = link.send(Side::Client, Bytes(message.data(), size), mode);
                if (!ok && mode == Mode::Reliable) {
                    const auto retry_until = Clock::now() + 5ms;
                    while (!ok && Clock::now() < retry_until) {
                        std::this_thread::yield();
                        ok = link.send(Side::Client, Bytes(message.data(), size), mode);
                    }
                }
                if (!ok) ++dropped;
            }
            send_cost.push_back(micros(Clock::now() - frame_start));
            ++frame;
            next += interval;
            pace_until(next);
        }
        std::this_thread::sleep_for(loss > 0 ? 1500ms : 300ms);
        link.set_receiver(nullptr);

        std::lock_guard lock(mutex);
        const Stats latency = summarize(latencies);
        const Stats cost = summarize(send_cost);
        std::size_t complete = 0;
        for (std::uint32_t f = 0; f < frame && f < per_frame.size(); ++f) {
            if (per_frame[f] == objects) ++complete;
        }
        const double frames = static_cast<double>(frame);
        const double delivered = 100.0 * static_cast<double>(updates) / (frames * static_cast<double>(objects));
        const double complete_pct = 100.0 * static_cast<double>(complete) / frames;

        std::string name = std::string(mode_name(mode)) + "/" + std::to_string(objects) + "obj@240";
        if (loss > 0) name += "/loss" + fixed(loss * 100, 0) + "%";
        record_stats(section, name, latency);
        record(section, name, "send_cost_p50", cost.p50, "us");
        record(section, name, "send_cost_p99", cost.p99, "us");
        record(section, name, "delivered", delivered, "%");
        record(section, name, "complete_frames", complete_pct, "%");
        record(section, name, "messages_per_frame", static_cast<double>(messages_per_frame), "count");
        record(section, name, "dropped_sends", static_cast<double>(dropped), "count");
        std::cout << "  " << pad("scene " + name, 36) << "lat p50 " << pad(human_us(latency.p50), 11) << "p99 " << pad(human_us(latency.p99), 11)
                  << "envoi " << pad(human_us(cost.p50), 10) << "recu " << pad(fixed(delivered) + " %", 9) << "complet " << fixed(complete_pct)
                  << " %" << (messages_per_frame > 1 ? "  (" + std::to_string(messages_per_frame) + " msg/frame)" : "") << "\n";
    }

    const Contender& contender_;
    const HarnessOptions& options_;
    std::vector<Row>& rows_;
};

}  // namespace

std::vector<Row> run_all(const std::vector<Contender>& contenders, const HarnessOptions& options) {
    std::vector<Row> rows;
    for (const Contender& contender : contenders) {
        if (!options.only.empty() && contender.name.find(options.only) == std::string::npos) continue;
        Run(contender, options, rows).all();
    }
    return rows;
}

}  // namespace cmp
