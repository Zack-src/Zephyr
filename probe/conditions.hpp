#pragma once

// Command-line options for the library's built-in network conditioner (zephyr::NetworkConditions), shared by
// zephyr_probe and zephyr_probe_server. The conditioner acts on the datagrams the process sends, so for a symmetric
// link give the same options to both programs. zephyr_netem does the same job from outside, between the two.

#include <cmath>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>

#include <zephyr/zephyr.hpp>

namespace probe::conditions {

struct Options {
    double latency_ms = 0.0;
    double jitter_ms = 0.0;
    double duplicate_percent = 0.0;
    double reorder_percent = 0.0;
    double reorder_delay_ms = 10.0;
    double bandwidth_mbit = 0.0;
    double queue_kb = 0.0;
    double loss_percent = 0.0;  // --net-loss: random loss on top (used by the scene test)

    bool active() const {
        return latency_ms > 0 || jitter_ms > 0 || duplicate_percent > 0 || reorder_percent > 0 || bandwidth_mbit > 0;
    }
};

inline constexpr const char* kUsage =
    "  --latency MS        built-in conditioner: one-way delay added to every datagram this side sends\n"
    "  --jitter MS         +- variation of that delay (datagrams stay in order unless --reorder)\n"
    "  --dup PCT           percent of datagrams sent twice\n"
    "  --reorder PCT       percent of datagrams held back (--reorder-delay MS, default 10) so later ones pass\n"
    "  --bandwidth MBIT    bottleneck rate in Mbit/s, with a tail-drop queue (--queue KB, default 100 ms worth)\n"
    "  --net-loss PCT      random loss on the datagrams this side sends (scene test; the battery has --loss)\n"
    "                      These act on this side's sends only: give both programs the same options for a\n"
    "                      symmetric link\n";

inline bool parse_number(std::string_view text, double& out, double low, double high) {
    if (text.empty()) return false;
    const std::string owned(text);
    char* end = nullptr;
    const double value = std::strtod(owned.c_str(), &end);
    if (end == nullptr || *end != '\0' || !std::isfinite(value) || value < low || value > high) return false;
    out = value;
    return true;
}

// Handles `arg` when it is one of the options above. Returns nullopt when it is not; otherwise true when the value
// was valid. `next` returns the argument's value or nullopt.
template <class Next>
std::optional<bool> parse_option(Options& options, std::string_view arg, Next&& next) {
    struct Entry {
        std::string_view name;
        double Options::*field;
        double high;
    };
    static constexpr Entry kEntries[] = {
        {"--latency", &Options::latency_ms, 60'000},
        {"--jitter", &Options::jitter_ms, 60'000},
        {"--dup", &Options::duplicate_percent, 100},
        {"--reorder", &Options::reorder_percent, 100},
        {"--reorder-delay", &Options::reorder_delay_ms, 60'000},
        {"--bandwidth", &Options::bandwidth_mbit, 100'000},
        {"--queue", &Options::queue_kb, 1'000'000},
        {"--net-loss", &Options::loss_percent, 100},
    };
    for (const Entry& entry : kEntries) {
        if (arg != entry.name) continue;
        const auto value = next(arg);
        if (!value || !parse_number(*value, options.*entry.field, 0.0, entry.high)) {
            std::cerr << "invalid " << arg << "\n";
            return false;
        }
        return true;
    }
    return std::nullopt;
}

inline zephyr::NetworkConditions to_library(const Options& options) {
    zephyr::NetworkConditions out;
    const auto micros = [](double ms) { return std::chrono::microseconds(static_cast<long long>(ms * 1000.0)); };
    out.latency = micros(options.latency_ms);
    out.jitter = micros(options.jitter_ms);
    out.reorder_delay = micros(options.reorder_delay_ms);
    out.duplicate = options.duplicate_percent / 100.0;
    out.reorder = options.reorder_percent / 100.0;
    out.bandwidth = static_cast<std::uint64_t>(options.bandwidth_mbit * 1'000'000.0 / 8.0);
    out.queue_bytes = static_cast<std::size_t>(options.queue_kb * 1024.0);
    return out;
}

inline std::string describe(const Options& options) {
    if (!options.active() && options.loss_percent <= 0.0) return "none";
    std::string text;
    const auto add = [&](const std::string& part) { text += (text.empty() ? "" : ", ") + part; };
    const auto number = [](double value) {
        std::string s = std::to_string(value);
        s.erase(s.find_last_not_of('0') + 1);
        if (!s.empty() && s.back() == '.') s.pop_back();
        return s;
    };
    if (options.latency_ms > 0) add(number(options.latency_ms) + " ms latency");
    if (options.jitter_ms > 0) add(number(options.jitter_ms) + " ms jitter");
    if (options.duplicate_percent > 0) add(number(options.duplicate_percent) + "% duplicated");
    if (options.reorder_percent > 0) add(number(options.reorder_percent) + "% reordered");
    if (options.bandwidth_mbit > 0) add(number(options.bandwidth_mbit) + " Mbit/s");
    if (options.loss_percent > 0) add(number(options.loss_percent) + "% loss");
    return text;
}

}  // namespace probe::conditions
