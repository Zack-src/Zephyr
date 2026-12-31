#include <algorithm>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <zephyr/lan_discovery.hpp>
#include <zephyr/zephyr.hpp>

#include "protocol.hpp"
#include "conditions.hpp"
#include "punch.hpp"
#include "scene.hpp"

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using zephyr::Byte;
using zephyr::ConnectOptions;
using zephyr::Endpoint;
using zephyr::Error;
using zephyr::MessageInfo;
using zephyr::Node;
using zephyr::NodeConfig;
using zephyr::NodeStats;
using zephyr::PeerHandle;
using zephyr::SendFlags;
using zephyr::Transport;
using zephyr::has_flag;

enum class Mode { Full, Loss, Scene };

// Must stay within the server's kMaxStreamCount.
constexpr std::uint32_t kMaxReverseMessages = 8u * 1024u * 1024u;

std::uint64_t now_ns() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

double micros(Clock::duration duration) { return std::chrono::duration<double, std::micro>(duration).count(); }
double millis(Clock::duration duration) { return std::chrono::duration<double, std::milli>(duration).count(); }

std::string fixed(double value, int precision = 2) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(precision) << value;
    return out.str();
}

std::string pad(std::string text, std::size_t width) {
    if (text.size() < width) text.append(width - text.size(), ' ');
    return text;
}

std::string short_key(const zephyr::PublicKey& key) {
    const std::string text = zephyr::to_hex(key);
    return text.substr(0, 16) + "...";
}

struct Options {
    std::string target;
    bool run_tcp = true;
    bool run_udp = true;
    bool quick = false;
    int duration_ms = 1000;
    int rtt_samples = 300;
    double loss_percent = 2.0;
    std::string expect_key;
    std::string seed;
    std::string json;
    std::string csv;
    int timeout_s = 30;
    bool reverse = true;
    bool queued = false;
    bool verbose = false;
    bool punch = false;
    std::string stun = probe::punch::kDefaultStun;
    std::string rendezvous;  // HOST:PORT of a zephyr_rendezvous server
    std::string room;
    std::string invitation;  // hex of an Invitation (zephyr_invite issue), for a rendezvous server that requires one
    std::string relay;  // HOST:PORT of a zephyr relay server: fallback when punching fails
    bool lan = false;  // find the server on the local network (broadcast) instead of giving HOST:PORT
    int lan_port = 41999;
    bool ipv6 = false;  // NodeConfig::enable_ipv6: reach IPv6 hosts ([addr]:port) as well
    bool force_relay = false;  // go through the relay at once, to test that path
    int port = 0;
    bool transport_set = false;
    bool no_cc = false;
    bool pacing = false;
    bool scene = false;
    int scene_rate = 60;
    int scene_players = 24;
    int scene_duration_s = 30;
    double scene_budget_ms = 20.0;
    double scene_loss_percent = 1.0;
    probe::conditions::Options net;
};

void usage() {
    std::cout << "usage: zephyr_probe HOST:PORT [options]\n"
                 "\n"
                 "Connects to a zephyr_probe_server and runs automatic exchange tests.\n"
                 "Exit code is 0 when every functional check passed.\n"
                 "\n"
                 "  --tcp               only test TCP\n"
                 "  --udp               only test UDP\n"
                 "  --both              test TCP then UDP (default)\n"
                 "  --quick             fewer samples, 300 ms per throughput case\n"
                 "  --duration MS       milliseconds per throughput case (default 1000)\n"
                 "  --rtt N             round-trip samples per size (default 300)\n"
                 "  --loss PCT          simulated UDP send loss for reliability tests (default 2, 0 disables)\n"
                 "  --no-reverse        skip server-to-client throughput\n"
                 "  --queued            queue TCP and unreliable UDP throughput sends (reliable UDP stays inline)\n"
                 "  --expect-key HEX    pin the server's Ed25519 key (64 hex characters)\n"
                 "  --seed HEX          stable client identity (64 hex characters)\n"
                 "  --timeout SEC       per-operation timeout (default 30)\n"
                 "  --json FILE         write a machine-readable report\n"
                 "  --csv FILE          append metrics to a CSV file\n"
                 "  --verbose           print each stream as it runs\n"
                 "  --help              show this text\n"
                 "  --punch             hole punching without a rendezvous server (UDP only): prints this side's\n"
                 "                      public address, then connects while the peer connects here. HOST:PORT\n"
                 "                      is then optional (asked on stdin otherwise)\n"
                 "  --stun HOST:PORT    STUN server for the public address (default stun.l.google.com:19302,\n"
                 "                      'none' skips the lookup)\n"
                 "  --rendezvous HOST:PORT  hole punching through a zephyr_rendezvous server instead of pasting\n"
                 "                      lines (needs --room; the peer's key comes from the server and is pinned,\n"
                 "                      --expect-key must then match it)\n"
                 "  --room NAME         room name agreed with the peer (1 to 64 characters, no spaces)\n"
                 "  --relay HOST:PORT   when punching has not worked after 15 s, go through this relay (zephyr_rendezvous\n"
                 "                      --relay-port); the peer must pass the same option\n"
                 "  --force-relay       with --relay: skip the wait and go through the relay at once, to test that path\n"
                 "  --ipv6              dual-stack IPv6: reach IPv6 hosts too (give them as [ADDRESS]:PORT)\n"
                 "  --invitation HEX    invitation for a rendezvous server that requires one (zephyr_invite issue)\n"
                 "  --lan               find the server on the local network (zephyr_probe_server --lan) instead of HOST:PORT\n"
                 "  --lan-port N        UDP port of the local discovery (default 41999)\n"
                 "  --port N            local UDP port (default: any)\n"
                 "  --no-cc             turn congestion control off (fixed window of 256 packets), to compare\n"
                 "  --pacing            spread packets over the round trip (NodeConfig::pacing)\n"
                 "  --scene             game-state test instead of the battery: both sides stream the state of N\n"
                 "                      players at a fixed rate (unreliable sequenced, no ack) and measure latency,\n"
                 "                      jitter, loss and stalls. UDP only unless --tcp/--both is given\n"
                 "  --scene-rate HZ     messages per second each way (default 60)\n"
                 "  --scene-players N   players per message, 40 B each (default 24)\n"
                 "  --scene-duration S  seconds (default 30, 10 with --quick)\n"
                 "  --scene-budget MS   one-way latency budget for the verdict (default 20)\n"
                 "  --scene-loss PCT    loss accepted by the verdict (default 1)\n"
              << probe::conditions::kUsage;
}

bool parse_int(std::string_view text, int& out) {
    if (text.empty()) return false;
    const std::string owned(text);
    char* end = nullptr;
    const long value = std::strtol(owned.c_str(), &end, 10);
    if (end == nullptr || *end != '\0') return false;
    if (value < std::numeric_limits<int>::min() || value > std::numeric_limits<int>::max()) return false;
    out = static_cast<int>(value);
    return true;
}

bool parse_double(std::string_view text, double& out) {
    if (text.empty()) return false;
    const std::string owned(text);
    char* end = nullptr;
    const double value = std::strtod(owned.c_str(), &end);
    if (end == nullptr || *end != '\0' || !std::isfinite(value)) return false;
    out = value;
    return true;
}

bool parse(Options& options, int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        const auto next = [&](std::string_view name) -> std::optional<std::string> {
            if (i + 1 >= argc) {
                std::cerr << "missing value for " << name << "\n";
                return std::nullopt;
            }
            return std::string(argv[++i]);
        };
        if (arg == "--help" || arg == "-h") {
            usage();
            std::exit(0);
        }
        if (arg == "--tcp") {
            options.run_tcp = true;
            options.run_udp = false;
            options.transport_set = true;
        } else if (arg == "--udp") {
            options.run_tcp = false;
            options.run_udp = true;
            options.transport_set = true;
        } else if (arg == "--both") {
            options.run_tcp = true;
            options.run_udp = true;
            options.transport_set = true;
        } else if (arg == "--no-cc") {
            options.no_cc = true;
        } else if (arg == "--pacing") {
            options.pacing = true;
        } else if (arg == "--scene") {
            options.scene = true;
        } else if (arg == "--scene-rate") {
            const auto value = next(arg);
            if (!value || !parse_int(*value, options.scene_rate) || options.scene_rate < 1 ||
                options.scene_rate > 1000) {
                std::cerr << "invalid --scene-rate (1 to 1000)\n";
                return false;
            }
        } else if (arg == "--scene-players") {
            const auto value = next(arg);
            if (!value || !parse_int(*value, options.scene_players) || options.scene_players < 1 ||
                options.scene_players > 1000) {
                std::cerr << "invalid --scene-players (1 to 1000)\n";
                return false;
            }
        } else if (arg == "--scene-duration") {
            const auto value = next(arg);
            if (!value || !parse_int(*value, options.scene_duration_s) || options.scene_duration_s < 1 ||
                options.scene_duration_s > 3600) {
                std::cerr << "invalid --scene-duration (1 to 3600 seconds)\n";
                return false;
            }
        } else if (arg == "--scene-budget") {
            const auto value = next(arg);
            if (!value || !parse_double(*value, options.scene_budget_ms) || options.scene_budget_ms <= 0.0) {
                std::cerr << "invalid --scene-budget\n";
                return false;
            }
        } else if (arg == "--scene-loss") {
            const auto value = next(arg);
            if (!value || !parse_double(*value, options.scene_loss_percent) || options.scene_loss_percent < 0.0 ||
                options.scene_loss_percent > 100.0) {
                std::cerr << "invalid --scene-loss\n";
                return false;
            }
        } else if (arg == "--quick") {
            options.quick = true;
        } else if (arg == "--no-reverse") {
            options.reverse = false;
        } else if (arg == "--queued") {
            options.queued = true;
        } else if (arg == "--verbose") {
            options.verbose = true;
        } else if (arg == "--punch") {
            options.punch = true;
        } else if (const auto handled = probe::conditions::parse_option(options.net, arg, next)) {
            if (!*handled) return false;
        } else if (arg == "--stun") {
            const auto value = next(arg);
            if (!value) return false;
            options.stun = *value;
        } else if (arg == "--rendezvous") {
            const auto value = next(arg);
            if (!value) return false;
            options.rendezvous = *value;
            options.punch = true;
        } else if (arg == "--room") {
            const auto value = next(arg);
            if (!value) return false;
            options.room = *value;
        } else if (arg == "--invitation") {
            const auto value = next(arg);
            if (!value) return false;
            options.invitation = *value;
        } else if (arg == "--ipv6") {
            options.ipv6 = true;
        } else if (arg == "--lan") {
            options.lan = true;
        } else if (arg == "--lan-port") {
            const auto value = next(arg);
            if (!value || !parse_int(*value, options.lan_port) || options.lan_port < 1 || options.lan_port > 65535) {
                std::cerr << "invalid --lan-port\n";
                return false;
            }
        } else if (arg == "--force-relay") {
            options.force_relay = true;
        } else if (arg == "--relay") {
            const auto value = next(arg);
            if (!value) return false;
            options.relay = *value;
        } else if (arg == "--port") {
            const auto value = next(arg);
            if (!value || !parse_int(*value, options.port) || options.port < 0 || options.port > 65535) {
                std::cerr << "invalid --port\n";
                return false;
            }
        } else if (arg == "--duration") {
            const auto value = next(arg);
            if (!value || !parse_int(*value, options.duration_ms) || options.duration_ms < 50 ||
                options.duration_ms > 600000) {
                std::cerr << "invalid --duration\n";
                return false;
            }
        } else if (arg == "--rtt") {
            const auto value = next(arg);
            if (!value || !parse_int(*value, options.rtt_samples) || options.rtt_samples < 10 ||
                options.rtt_samples > 100000) {
                std::cerr << "invalid --rtt\n";
                return false;
            }
        } else if (arg == "--loss") {
            const auto value = next(arg);
            if (!value || !parse_double(*value, options.loss_percent) || options.loss_percent < 0.0 ||
                options.loss_percent > 100.0) {
                std::cerr << "invalid --loss\n";
                return false;
            }
        } else if (arg == "--timeout") {
            const auto value = next(arg);
            if (!value || !parse_int(*value, options.timeout_s) || options.timeout_s < 1 ||
                options.timeout_s > 3600) {
                std::cerr << "invalid --timeout\n";
                return false;
            }
        } else if (arg == "--expect-key") {
            const auto value = next(arg);
            if (!value) return false;
            options.expect_key = *value;
        } else if (arg == "--seed") {
            const auto value = next(arg);
            if (!value) return false;
            options.seed = *value;
        } else if (arg == "--json") {
            const auto value = next(arg);
            if (!value) return false;
            options.json = *value;
        } else if (arg == "--csv") {
            const auto value = next(arg);
            if (!value) return false;
            options.csv = *value;
        } else if (!arg.empty() && arg[0] == '-') {
            std::cerr << "unknown option: " << arg << "\n";
            usage();
            return false;
        } else if (options.target.empty()) {
            options.target = std::string(arg);
        } else {
            std::cerr << "unexpected argument: " << arg << "\n";
            return false;
        }
    }
    if (options.rendezvous.empty() != options.room.empty()) {
        std::cerr << "--rendezvous and --room go together\n";
        return false;
    }
    if (options.force_relay && options.relay.empty()) {
        std::cerr << "--force-relay needs --relay HOST:PORT\n";
        return false;
    }
    if (!options.relay.empty() && !options.punch) {
        std::cerr << "--relay is a fallback for hole punching: use it with --punch or --rendezvous\n";
        return false;
    }
    if (!options.rendezvous.empty() && !options.target.empty()) {
        std::cerr << "HOST:PORT and --rendezvous are two ways to find the peer: pick one\n";
        return false;
    }
    if (options.punch) {
        // One UDP session on one socket: the address announced to the peer is the one the handshake leaves from.
        options.run_tcp = false;
        options.run_udp = true;
        // The simulated-loss phase runs on this same session (Node::set_udp_loss_simulation), see main().
    }
    if (options.scene) {
        // The scene stream is the unreliable UDP kind; TCP is only run when asked for, as a comparison.
        if (!options.transport_set) {
            options.run_tcp = false;
            options.run_udp = true;
        }
        options.loss_percent = 0.0;
        if (options.quick) options.scene_duration_s = std::min(options.scene_duration_s, 10);
    }
    if (options.target.empty() && !options.punch && !options.lan) {
        std::cerr << "missing HOST:PORT\n";
        usage();
        return false;
    }
    if (options.quick) {
        options.duration_ms = 300;
        options.rtt_samples = std::min(options.rtt_samples, 100);
    }
    return true;
}

struct Distribution {
    double min = 0;
    double p50 = 0;
    double p90 = 0;
    double p99 = 0;
    double max = 0;
    double mean = 0;
    std::size_t count = 0;
};

Distribution summarize(std::vector<double> values) {
    Distribution out;
    out.count = values.size();
    if (values.empty()) return out;
    std::sort(values.begin(), values.end());
    const auto at = [&](double fraction) {
        return values[static_cast<std::size_t>(fraction * static_cast<double>(values.size() - 1))];
    };
    out.min = values.front();
    out.p50 = at(0.50);
    out.p90 = at(0.90);
    out.p99 = at(0.99);
    out.max = values.back();
    double sum = 0;
    for (const double value : values) sum += value;
    out.mean = sum / static_cast<double>(values.size());
    return out;
}

struct Check {
    std::string scope;
    std::string name;
    bool pass = false;
    std::string detail;
};

struct Metric {
    std::string group;
    std::string name;
    std::string metric;
    double value = 0;
    std::string unit;
};

struct Results {
    std::vector<Check> checks;
    std::vector<Metric> metrics;

    void check(const std::string& scope, const std::string& name, bool pass, const std::string& detail) {
        checks.push_back({scope, name, pass, detail});
        std::string label = scope + "/" + name;
        std::cout << (pass ? "[PASS] " : "[FAIL] ") << pad(label, 34) << detail << "\n" << std::flush;
    }

    void metric(const std::string& group, const std::string& name, const std::string& metric_name, double value,
                const std::string& unit) {
        metrics.push_back({group, name, metric_name, value, unit});
    }

    bool all_passed() const {
        return std::all_of(checks.begin(), checks.end(), [](const Check& check) { return check.pass; });
    }

    std::size_t passed() const {
        return static_cast<std::size_t>(
            std::count_if(checks.begin(), checks.end(), [](const Check& check) { return check.pass; }));
    }
};

struct ClientState {
    std::mutex mutex;
    std::condition_variable cv;
    bool connected = false;
    bool disconnected = false;
    Error error = Error::None;
    PeerHandle peer{};
    std::optional<PeerHandle> abandoned;  // an attempt given up for another route: its events mean nothing
    std::uint64_t errors = 0;
    std::uint64_t backpressure = 0;
    std::string last_error_text;
    std::uint64_t malformed = 0;

    bool has_hello = false;
    probe::Hello hello;

    std::uint64_t last_pong = 0;
    std::uint64_t last_echo = 0;
    bool echo_compressed = false;
    std::vector<Byte> echo_payload;

    std::set<std::uint32_t> ready;
    std::set<std::uint32_t> ended;
    std::map<std::uint32_t, std::uint32_t> end_counts;
    std::map<std::uint32_t, probe::StreamReport> reports;
    std::map<std::uint32_t, probe::StreamState> incoming;

    // Scene test. The recorder is set before the test starts and cleared after it ends.
    std::atomic<probe::scene::Recorder*> scene_rx{nullptr};
    bool scene_ready = false;
    bool scene_ended = false;
    std::uint64_t scene_peer_sent = 0;
    std::optional<probe::scene::Summary> scene_report;
};

void handle_message(ClientState& state, PeerHandle peer, std::span<const Byte> data, const MessageInfo& info) {
    const std::uint64_t arrival = probe::scene::now_ns();
    (void)peer;
    probe::Header header;
    if (!probe::unframe(data, header)) {
        std::lock_guard lock(state.mutex);
        ++state.malformed;
        return;
    }
    const std::span<const Byte> payload = data.subspan(probe::kHeaderSize);

    switch (header.type) {
        case probe::Type::Pong: {
            if (payload.size() < 8) break;
            const std::uint64_t nonce = zephyr::load_le64(payload.data());
            std::lock_guard lock(state.mutex);
            state.last_pong = nonce;
            state.cv.notify_all();
            break;
        }
        case probe::Type::EchoReply: {
            if (payload.size() < 8) break;
            const std::uint64_t nonce = zephyr::load_le64(payload.data());
            std::lock_guard lock(state.mutex);
            state.last_echo = nonce;
            state.echo_compressed = info.compressed;
            state.echo_payload.assign(payload.begin(), payload.end());
            state.cv.notify_all();
            break;
        }
        case probe::Type::HelloAck: {
            probe::Hello hello;
            if (!probe::Hello::decode(payload, true, hello)) break;
            std::lock_guard lock(state.mutex);
            state.hello = hello;
            state.has_hello = true;
            state.cv.notify_all();
            break;
        }
        case probe::Type::StreamReady: {
            std::lock_guard lock(state.mutex);
            state.ready.insert(header.test);
            state.cv.notify_all();
            break;
        }
        case probe::Type::SceneState: {
            if (auto* recorder = state.scene_rx.load(std::memory_order_acquire)) recorder->on_state(payload, arrival);
            break;
        }
        case probe::Type::SceneReady: {
            std::lock_guard lock(state.mutex);
            state.scene_ready = true;
            state.cv.notify_all();
            break;
        }
        case probe::Type::SceneEnd: {
            if (payload.size() < 8) break;
            std::lock_guard lock(state.mutex);
            state.scene_peer_sent = zephyr::load_le64(payload.data());
            state.scene_ended = true;
            state.cv.notify_all();
            break;
        }
        case probe::Type::SceneReport: {
            probe::scene::Summary summary;
            if (!probe::scene::Summary::decode(payload, summary)) break;
            std::lock_guard lock(state.mutex);
            state.scene_report = summary;
            state.cv.notify_all();
            break;
        }
        case probe::Type::Report: {
            probe::StreamReport report;
            if (!probe::StreamReport::read(payload.data(), payload.size(), report)) break;
            std::lock_guard lock(state.mutex);
            state.reports[header.test] = report;
            state.cv.notify_all();
            break;
        }
        case probe::Type::StreamData: {
            if (payload.size() < probe::kStreamPrefix) {
                std::lock_guard lock(state.mutex);
                ++state.malformed;
                break;
            }
            const std::uint32_t index = zephyr::load_le32(payload.data());
            const std::uint64_t checksum = zephyr::load_le64(payload.data() + 4);
            const auto body = payload.subspan(probe::kStreamPrefix);
            const std::uint64_t arrived = now_ns();
            std::lock_guard lock(state.mutex);
            state.incoming[header.test].on_data(index, checksum, body, info.compressed, arrived);
            break;
        }
        case probe::Type::StreamEnd: {
            std::uint32_t sent = 0;
            if (payload.size() >= 4) sent = zephyr::load_le32(payload.data());
            std::lock_guard lock(state.mutex);
            state.incoming[header.test].on_end();
            state.end_counts[header.test] = sent;
            state.ended.insert(header.test);
            state.cv.notify_all();
            break;
        }
        case probe::Type::ProbeError: {
            std::string text;
            if (payload.size() >= 8) {
                const std::uint16_t length = zephyr::load_le16(payload.data() + 4);
                if (payload.size() >= 8u + length) {
                    text.assign(reinterpret_cast<const char*>(payload.data() + 8), length);
                }
            }
            std::lock_guard lock(state.mutex);
            ++state.errors;
            state.error = Error::ProtocolViolation;
            state.last_error_text = text.empty() ? "server reported an error" : text;
            state.cv.notify_all();
            break;
        }
        default:
            break;
    }
}

class Session {
public:
    Session(const Options& options, Results& results, Transport transport, std::string label, Mode mode,
            double loss_percent)
        : options_(options),
          results_(results),
          transport_(transport),
          label_(std::move(label)),
          mode_(mode),
          loss_percent_(loss_percent) {}

    ~Session() { close(); }

    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    bool open() {
        NodeConfig config;
        config.port = static_cast<std::uint16_t>(options_.port);
        config.enable_compression = true;
        config.udp_loss_simulation = loss_percent_ / 100.0;
        config.network = probe::conditions::to_library(options_.net);
        // The scene test has no loss phase of its own: --net-loss applies to its UDP stream.
        if (mode_ == Mode::Scene && transport_ == Transport::Udp) config.udp_loss_simulation = options_.net.loss_percent / 100.0;
        config.congestion_control = !options_.no_cc;
        config.enable_ipv6 = options_.ipv6;
        config.pacing = options_.pacing;
        if (options_.punch) config.handshake_timeout = probe::punch::kTimeout;

        if (!options_.seed.empty()) {
            const auto seed = zephyr::public_key_from_hex(options_.seed);
            if (!seed) {
                results_.check(label_, "start", false, "invalid --seed");
                return false;
            }
            zephyr::Seed value{};
            std::copy(seed->begin(), seed->end(), value.begin());
            config.identity = zephyr::Identity(value);
        }

        node_ = std::make_unique<Node>(config);
        node_->on_peer_connected([this](PeerHandle peer) {
            std::lock_guard lock(state_.mutex);
            if (state_.abandoned && *state_.abandoned == peer) return;
            state_.connected = true;
            state_.peer = peer;
            state_.cv.notify_all();
        });
        node_->on_peer_disconnected([this](PeerHandle peer, Error error) {
            std::lock_guard lock(state_.mutex);
            if (state_.abandoned && *state_.abandoned == peer) return;
            state_.disconnected = true;
            state_.error = error;
            state_.cv.notify_all();
        });
        node_->on_error([this](const Endpoint&, Error error) {
            std::lock_guard lock(state_.mutex);
            if (error == Error::WouldBlock) {
                // Queued sends drop under backpressure and report it here; it is not a protocol error.
                ++state_.backpressure;
            } else {
                ++state_.errors;
                state_.error = error;
            }
            state_.cv.notify_all();
        });
        node_->on_message([this](PeerHandle peer, std::span<const Byte> data, MessageInfo info) {
            handle_message(state_, peer, data, info);
        });

        if (const auto started = node_->start(); !started) {
            results_.check(label_, "start", false, std::string(zephyr::to_string(started.error())));
            return false;
        }

        Endpoint target;
        ConnectOptions connect_options;
        connect_options.transport = transport_;
        std::optional<probe::punch::Peer> punched;
        if (options_.punch) {
            if (!options_.rendezvous.empty()) {
                punched = probe::punch::rendezvous(*node_, options_.rendezvous, options_.room, options_.expect_key,
                                                   [] { return false; }, options_.invitation);
            } else {
                probe::punch::announce(*node_, options_.stun);
                punched = probe::punch::obtain_peer(options_.target, options_.expect_key, [] { return false; });
            }
            if (!punched) {
                results_.check(label_, "connect", false,
                               options_.rendezvous.empty() ? "no peer address" : "rendezvous failed");
                return false;
            }
            target = punched->endpoint;
            std::cout << "punching towards " << target.to_string() << ", waiting for the peer (up to "
                      << probe::punch::kTimeout.count() << " s)\n"
                      << std::flush;
        } else if (options_.lan) {
            // A server announced itself by broadcast: the first one heard. Its key comes with the announcement, and is
            // pinned, so a forged announcement can only make the connection fail.
            zephyr::LanDiscoveryConfig lan_config;
            lan_config.port = static_cast<std::uint16_t>(options_.lan_port);
            lan_config.name = "zephyr_probe";
            zephyr::LanDiscovery lan(node_->public_key(), node_->port(), lan_config);
            if (const auto lan_started = lan.start(); !lan_started) {
                results_.check(label_, "connect", false,
                               "cannot listen for announcements: " + std::string(zephyr::to_string(lan_started.error())));
                return false;
            }
            std::cout << "looking for a server on the local network (UDP port " << options_.lan_port << ", up to 15 s)\n"
                      << std::flush;
            std::optional<zephyr::LanPeer> server;
            const auto until = Clock::now() + std::chrono::seconds(15);
            while (!server && Clock::now() < until) {
                for (const zephyr::LanPeer& peer : lan.peers()) {
                    if (peer.name.rfind("zephyr_probe_server", 0) == 0) {
                        server = peer;
                        break;
                    }
                }
                if (!server) std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            if (!server) {
                results_.check(label_, "connect", false,
                               "no server announced itself on the local network (broadcast blocked, or "
                               "zephyr_probe_server not started with --lan on the same network)");
                return false;
            }
            std::cout << "found " << server->name << " at " << server->endpoint.to_string() << " key "
                      << zephyr::to_hex(server->key) << "\n"
                      << std::flush;
            target = server->endpoint;
            connect_options.expected_key = server->key;
        } else {
            const auto parsed = Endpoint::parse(options_.target);
            if (!parsed) {
                results_.check(label_, "connect", false, "invalid target, expected HOST:PORT");
                return false;
            }
            target = *parsed;
        }
        if (!options_.punch && !options_.expect_key.empty()) {
            const auto key = zephyr::public_key_from_hex(options_.expect_key);
            if (!key) {
                results_.check(label_, "connect", false, "invalid --expect-key");
                return false;
            }
            connect_options.expected_key = *key;
        }

        const auto started = Clock::now();
        // --force-relay: no direct attempt at all, so that nothing races with the relayed one.
        const bool direct = !(punched && options_.force_relay && !options_.relay.empty());
        if (direct) {
            const auto handle =
                punched ? probe::punch::connect_punched(*node_, *punched) : node_->connect(target, connect_options);
            if (!handle) {
                results_.check(label_, "connect", false,
                               "cannot connect to " + target.to_string() + ": " +
                                   std::string(zephyr::to_string(handle.error())));
                return false;
            }
            peer_ = *handle;
        }

        bool ready = false;
        {
            std::unique_lock lock(state_.mutex);
            const auto punch_wait = !options_.relay.empty() && punched
                                        ? (options_.force_relay ? std::chrono::seconds(0) : probe::punch::kRelayAfter)
                                        : probe::punch::kTimeout;
            const auto wait = options_.punch ? std::chrono::duration_cast<std::chrono::milliseconds>(punch_wait)
                                             : op_timeout();
            ready = state_.cv.wait_until(lock, started + wait, [&] {
                return state_.connected || state_.disconnected || state_.errors > 0;
            });
        }
        // Hole punching did not work in time: the same handshake goes through the relay, which only forwards
        // ciphertext. The peer does the same after the same delay, since both pass --relay.
        bool through_relay = false;
        if (!options_.relay.empty() && punched && punched->key) {
            bool up = false;
            {
                std::lock_guard lock(state_.mutex);
                up = state_.connected && !state_.disconnected;
            }
            if (!up) {
                const auto relay = Endpoint::parse(options_.relay);
                if (!relay) {
                    results_.check(label_, "relay", false, "invalid --relay, expected HOST:PORT");
                    return false;
                }
                std::cout << "hole punching did not work after "
                          << (options_.force_relay ? 0 : probe::punch::kRelayAfter.count())
                          << " s: falling back to the relay " << relay->to_string() << "\n"
                          << std::flush;
                if (direct) {
                    // The abandoned attempt reports its end (or its success, late): its events are ignored by handle,
                    // so that they are not taken for the relayed one, and there is nothing to wait for.
                    {
                        std::lock_guard lock(state_.mutex);
                        state_.abandoned = peer_;
                    }
                    node_->disconnect(peer_);
                }
                {
                    std::lock_guard lock(state_.mutex);
                    state_.connected = false;
                    state_.disconnected = false;
                    state_.errors = 0;
                    state_.error = Error::None;
                }
                const auto relayed = node_->connect_via_relay(*relay, *punched->key);
                if (!relayed) {
                    results_.check(label_, "relay", false,
                                   "cannot reach the relay: " + std::string(zephyr::to_string(relayed.error())));
                    return false;
                }
                peer_ = *relayed;
                through_relay = true;
                std::unique_lock lock(state_.mutex);
                ready = state_.cv.wait_until(lock, Clock::now() + probe::punch::kTimeout, [&] {
                    return state_.connected || state_.disconnected || state_.errors > 0;
                });
            }
        }
        if (!ready) {
            results_.check(label_, "handshake", false,
                           "timeout after " + fixed(millis(Clock::now() - started), 1) + " ms");
            return false;
        }

        Error failure = Error::None;
        bool connected = false;
        {
            std::lock_guard lock(state_.mutex);
            connected = state_.connected && !state_.disconnected;
            failure = state_.error;
            // With several candidate addresses the session that worked may not be the handle connect returned.
            if (connected) peer_ = state_.peer;
        }
        if (!connected) {
            std::string detail(zephyr::to_string(failure));
            if (failure == Error::Timeout && options_.punch) {
                detail += " after " + fixed(millis(Clock::now() - started), 0) +
                          " ms: the peer did not start in time, or a NAT blocks hole punching (symmetric NAT, CGNAT)";
            } else if (failure == Error::Timeout) {
                // UDP has no refusal signal: a filtered port looks exactly like a sleeping server.
                detail += transport_ == Transport::Udp
                              ? " after " + fixed(millis(Clock::now() - started), 0) +
                                    " ms without a UDP reply (port filtered, NAT, or server down)"
                              : " after " + fixed(millis(Clock::now() - started), 0) + " ms (handshake incomplete)";
            }
            results_.check(label_, "handshake", false, detail);
            return false;
        }

        const double elapsed = millis(Clock::now() - started);
        results_.check(label_, "handshake", true, fixed(elapsed, 2) + " ms");
        results_.metric("connect", label_, "handshake_ms", elapsed, "ms");
        relayed_path_ = through_relay;
        if (punched) {
            results_.check(label_, "path", true, through_relay ? "relayed (hole punching did not work)" : "direct");
        }
        return true;
    }

    // The simulated-loss phase on the session that is already open: the loss is switched on at runtime, which is what
    // punch mode needs (a second node would have to punch again, and the peer accepts one session).
    void run_loss_phase(double loss_percent) {
        label_ = "udp-loss";
        mode_ = Mode::Loss;
        loss_percent_ = loss_percent;
        node_->set_udp_loss_simulation(loss_percent / 100.0);
        run_loss_tests();
        node_->set_udp_loss_simulation(0.0);
        run_clean_check();
    }

    void run() {
        run_hello();
        if (mode_ == Mode::Scene) {
            run_scene();
            return;
        }
        if (mode_ == Mode::Loss) {
            run_loss_tests();
            run_clean_check();
            return;
        }
        run_rtt();
        run_echo_tests();
        run_forward_tests();
        if (options_.reverse && reverse_supported_) run_reverse_tests();
        run_clean_check();
    }

private:
    std::chrono::milliseconds op_timeout() const {
        return std::chrono::milliseconds(static_cast<long long>(options_.timeout_s) * 1000);
    }

    bool wait_for(const std::function<bool()>& predicate, std::chrono::milliseconds timeout) {
        std::unique_lock lock(state_.mutex);
        return state_.cv.wait_until(lock, Clock::now() + timeout, [&] {
            return predicate() || state_.disconnected;
        });
    }

    std::string death_reason() {
        std::lock_guard lock(state_.mutex);
        return state_.disconnected ? std::string(zephyr::to_string(state_.error)) : std::string("timeout");
    }

    bool send(probe::Type type, std::uint8_t header_flags, std::uint32_t test, std::span<const Byte> payload,
              SendFlags send_flags, std::uint8_t channel, std::chrono::milliseconds timeout) {
        if (!node_) return false;
        const auto message = probe::frame(type, header_flags, test, payload);
        const auto deadline = Clock::now() + timeout;
        for (;;) {
            const auto result = node_->send_to(peer_, message, send_flags, channel);
            if (result) return true;
            if (result.error() != Error::WouldBlock) {
                if (options_.verbose) {
                    std::cerr << "  send failed: " << zephyr::to_string(result.error()) << "\n";
                }
                return false;
            }
            if (Clock::now() > deadline) return false;
            std::this_thread::sleep_for(200us);
        }
    }

    bool send_control(probe::Type type, std::uint32_t test, std::span<const Byte> payload,
                      std::chrono::milliseconds timeout) {
        return send(type, 0, test, payload, SendFlags::Reliable | SendFlags::LowLatency, probe::kControlChannel,
                    timeout);
    }

    void run_scene() {
        probe::scene::Params params;
        params.rate_hz = static_cast<std::uint32_t>(options_.scene_rate);
        params.players = static_cast<std::uint32_t>(options_.scene_players);
        params.duration_ms = static_cast<std::uint32_t>(options_.scene_duration_s) * 1000u;
        params.stall_ms = static_cast<std::uint32_t>(std::ceil(1000.0 / params.rate_hz + options_.scene_budget_ms));

        std::cout << "== " << label_ << " scene: " << params.rate_hz << " Hz x " << params.players << " players = "
                  << params.message_bytes() << " B/message, " << fixed(params.kbit_per_s(), 0) << " kbit/s each way, "
                  << options_.scene_duration_s << " s, " << (transport_ == Transport::Udp ? "unreliable sequenced" : "ordered")
                  << ", no ack from the application ==\n"
                  << std::flush;

        probe::scene::Recorder recorder(static_cast<std::uint64_t>(params.stall_ms) * 1'000'000ull);
        std::atomic<bool> cancel{false};
        struct Detach {
            ClientState& state;
            ~Detach() { state.scene_rx.store(nullptr, std::memory_order_release); }
        } detach{state_};
        state_.scene_rx.store(&recorder, std::memory_order_release);

        if (!send_control(probe::Type::SceneBegin, probe::scene::kTest, params.encode(), 5s)) {
            results_.check(label_, "scene-stream", false, "cannot send the scene request");
            return;
        }
        if (!wait_for([&] { return state_.scene_ready; }, op_timeout())) {
            results_.check(label_, "scene-stream", false,
                           "the server did not start the scene (" + death_reason() + "); is it the same version?");
            return;
        }

        probe::scene::Sender sender(*node_, peer_, params, recorder, cancel);
        sender.start();
        const auto begin = Clock::now();
        int second = 0;
        while (!sender.done()) {
            std::this_thread::sleep_for(20ms);
            {
                std::lock_guard lock(state_.mutex);
                if (state_.disconnected) cancel = true;
            }
            if (Clock::now() - begin >= std::chrono::seconds(second + 1)) {
                ++second;
                const auto window = recorder.take_window();
                std::cout << "  t=" << pad(std::to_string(second) + "s", 5) << " rx " << pad(std::to_string(window.received), 4)
                          << " gap max " << pad(fixed(static_cast<double>(window.gap_max_ns) / 1e6, 1) + " ms", 10) << " rtt "
                          << (window.has_rtt ? fixed(static_cast<double>(window.rtt_avg_ns) / 1e6, 2) + " ms" : std::string("-"))
                          << "\n"
                          << std::flush;
            }
        }
        sender.join();

        std::vector<Byte> end(8);
        zephyr::store_le64(end.data(), sender.sent());
        (void)send_control(probe::Type::SceneEnd, probe::scene::kTest, end, 5s);
        (void)wait_for([&] { return state_.scene_ended; }, 10s);
        std::this_thread::sleep_for(300ms);  // the last unreliable packets of the server's stream

        std::uint64_t server_sent = 0;
        {
            std::lock_guard lock(state_.mutex);
            server_sent = state_.scene_peer_sent;
        }
        probe::scene::Summary from_server = recorder.finish(server_sent);  // client's view: the stream it received
        sender.fill(from_server);
        (void)wait_for([&] { return state_.scene_report.has_value(); }, 10s);
        std::optional<probe::scene::Summary> from_client;  // server's view: the stream the client sent
        {
            std::lock_guard lock(state_.mutex);
            from_client = state_.scene_report;
        }
        if (!from_client) {
            results_.check(label_, "scene-stream", false, "no report from the server (" + death_reason() + ")");
            return;
        }
        report_scene(params, *from_client, from_server);
    }

    void report_scene(const probe::scene::Params& params, const probe::scene::Summary& at_server,
                      const probe::scene::Summary& at_client) {
        const auto ms = [](std::uint64_t ns) { return static_cast<double>(ns) / 1e6; };
        // Each side measured its own round trip; the path is assumed symmetric, so one-way = RTT_min / 2 + variation.
        const double floor_ms = ms(at_client.rtt_min_ns) / 2.0;
        const auto one_way = [&](std::uint64_t variation_ns) { return floor_ms + ms(variation_ns); };

        std::cout << "\n  round trip (measured here)   min " << fixed(ms(at_client.rtt_min_ns), 2) << "  p50 "
                  << fixed(ms(at_client.rtt_p50_ns), 2) << "  p99 " << fixed(ms(at_client.rtt_p99_ns), 2) << "  max "
                  << fixed(ms(at_client.rtt_max_ns), 2) << " ms  (" << at_client.rtt_samples << " samples)\n";
        const auto direction = [&](const char* name, const probe::scene::Summary& rx) {
            std::cout << "  " << name << "   received " << rx.received << "/" << rx.peer_sent << "  loss "
                      << fixed(rx.loss_percent(), 2) << " %  stalls " << rx.stalls << "  max gap " << fixed(ms(rx.gap_max_ns), 1)
                      << " ms  jitter " << fixed(ms(rx.jitter_ns), 2) << " ms\n"
                      << "                       one-way estimate  p50 " << fixed(one_way(rx.var_p50_ns), 2) << "  p99 "
                      << fixed(one_way(rx.var_p99_ns), 2) << "  max " << fixed(one_way(rx.var_max_ns), 2) << " ms"
                      << (rx.out_of_order != 0 ? "  (" + std::to_string(rx.out_of_order) + " out of order)" : std::string())
                      << "\n";
        };
        direction("client -> server", at_server);
        direction("server -> client", at_client);
        const auto sender_line = [&](const char* name, const probe::scene::Summary& tx) {
            std::cout << "  " << name << " sent " << tx.tx_sent << " ticks, backpressure drops " << tx.tx_blocked
                      << ", late ticks " << tx.tx_late_ticks << ", max lateness " << fixed(ms(tx.tx_max_late_ns), 2)
                      << " ms, slowest send call " << fixed(static_cast<double>(tx.tx_max_send_ns) / 1e3, 0) << " us\n";
        };
        sender_line("client", at_client);
        sender_line("server", at_server);
        std::cout << "\n";

        const double budget = options_.scene_budget_ms;
        const double c2s = one_way(at_server.var_p99_ns);
        const double s2c = one_way(at_client.var_p99_ns);
        const bool measured = at_client.rtt_samples > 0 && at_server.received > 0 && at_client.received > 0;
        results_.check(label_, "scene-stream", measured,
                       "client->server " + std::to_string(at_server.received) + "/" + std::to_string(at_server.peer_sent) +
                           ", server->client " + std::to_string(at_client.received) + "/" +
                           std::to_string(at_client.peer_sent) + ", " + std::to_string(at_client.rtt_samples) +
                           " round-trip samples");
        results_.check(label_, "scene-latency", measured && c2s <= budget && s2c <= budget,
                       "one-way p99 " + fixed(c2s, 2) + " ms out, " + fixed(s2c, 2) + " ms in (budget " + fixed(budget, 1) +
                           " ms, estimate = RTT/2 + variation)");
        const double limit = options_.scene_loss_percent;
        results_.check(label_, "scene-loss", at_server.loss_percent() <= limit && at_client.loss_percent() <= limit,
                       "loss " + fixed(at_server.loss_percent(), 2) + " % out, " + fixed(at_client.loss_percent(), 2) +
                           " % in (limit " + fixed(limit, 1) + " %)");
        results_.check(label_, "scene-continuity", at_server.stalls == 0 && at_client.stalls == 0,
                       "stalls (gap over " + std::to_string(params.stall_ms) + " ms): " + std::to_string(at_server.stalls) +
                           " out, " + std::to_string(at_client.stalls) + " in; longest gap " +
                           fixed(ms(at_server.gap_max_ns), 1) + " ms out, " + fixed(ms(at_client.gap_max_ns), 1) + " ms in");
        const bool paced = at_client.tx_blocked == 0 && at_server.tx_blocked == 0 && at_client.tx_late_ticks == 0 &&
                           at_server.tx_late_ticks == 0;
        results_.check(label_, "scene-send-rate", paced,
                       "exactly " + std::to_string(params.rate_hz) + " messages/s each way, " +
                           std::to_string(at_client.tx_blocked + at_server.tx_blocked) + " dropped by backpressure, " +
                           std::to_string(at_client.tx_late_ticks + at_server.tx_late_ticks) + " late ticks");

        const auto record = [&](const char* side, const probe::scene::Summary& rx) {
            const std::string group = std::string("scene-") + side;
            results_.metric(group, label_, "loss", rx.loss_percent(), "%");
            results_.metric(group, label_, "one_way_p50", one_way(rx.var_p50_ns), "ms");
            results_.metric(group, label_, "one_way_p99", one_way(rx.var_p99_ns), "ms");
            results_.metric(group, label_, "one_way_max", one_way(rx.var_max_ns), "ms");
            results_.metric(group, label_, "gap_max", ms(rx.gap_max_ns), "ms");
            results_.metric(group, label_, "jitter", ms(rx.jitter_ns), "ms");
            results_.metric(group, label_, "stalls", static_cast<double>(rx.stalls), "count");
        };
        record("out", at_server);
        record("in", at_client);
        results_.metric("scene", label_, "rtt_min", ms(at_client.rtt_min_ns), "ms");
        results_.metric("scene", label_, "rtt_p50", ms(at_client.rtt_p50_ns), "ms");
        results_.metric("scene", label_, "rtt_p99", ms(at_client.rtt_p99_ns), "ms");
        results_.metric("scene", label_, "rtt_max", ms(at_client.rtt_max_ns), "ms");
    }

    void run_hello() {
        probe::Hello hello;
        hello.version = probe::kVersion;
        hello.features = probe::kFeatureReverse;
        hello.name = "zephyr-probe";
        const auto body = probe::Hello::encode(hello);

        const auto started = Clock::now();
        if (!send_control(probe::Type::Hello, 0, body, op_timeout())) {
            results_.check(label_, "hello", false, "cannot send hello");
            return;
        }
        const bool arrived = wait_for([&] { return state_.has_hello; }, op_timeout());
        if (!arrived) {
            results_.check(label_, "hello", false, death_reason());
            return;
        }

        probe::Hello ack;
        {
            std::lock_guard lock(state_.mutex);
            ack = state_.hello;
        }

        bool pass = true;
        std::string detail = "server \"" + ack.name + "\"";
        if (ack.version != probe::kVersion) {
            pass = false;
            detail += ", protocol " + std::to_string(ack.version) + " (expected " +
                      std::to_string(probe::kVersion) + ")";
        }
        const auto identity = node_->peer_identity(peer_);
        if (!identity) {
            pass = false;
            detail += ", identity unavailable";
        } else if (*identity != ack.key) {
            pass = false;
            detail += ", advertised key does not match the authenticated peer";
        } else {
            detail += ", key " + short_key(ack.key);
        }
        if (!options_.expect_key.empty()) {
            const auto pinned = zephyr::public_key_from_hex(options_.expect_key);
            if (!pinned) {
                pass = false;
                detail += ", invalid --expect-key";
            } else if (*pinned != ack.key) {
                pass = false;
                detail += ", key is not the pinned key";
            } else {
                detail += " (pinned)";
            }
        }
        if ((ack.features & probe::kFeatureReverse) == 0) {
            reverse_supported_ = false;
            detail += ", no reverse streams";
        }
        const double elapsed = millis(Clock::now() - started);
        results_.check(label_, "hello", pass, detail + ", " + fixed(elapsed, 2) + " ms");
        results_.metric("connect", label_, "hello_ms", elapsed, "ms");
    }

    void run_rtt() {
        const std::size_t total = static_cast<std::size_t>(options_.rtt_samples);
        const std::size_t warmup = total / 10;
        const std::size_t iterations = total + warmup;
        std::cout << "\n== " << label_ << " latency: round trip, " << total << " samples per size ==\n";
        std::cout << "  " << pad("size", 26) << pad("p50", 10) << pad("p90", 10) << pad("p99", 10) << pad("max", 10)
                  << "replies\n";

        for (const std::uint32_t size : {32u, 512u, 1200u}) {
            std::vector<Byte> payload(size);
            probe::fill_pattern(std::span<Byte>(payload.data() + 8, size - 8), 0, 1);
            std::vector<double> samples;
            samples.reserve(total);
            std::size_t lost = 0;

            for (std::size_t i = 0; i < iterations; ++i) {
                const std::uint64_t nonce = ++nonce_;
                zephyr::store_le64(payload.data(), nonce);
                const auto started = Clock::now();
                if (!send(probe::Type::Ping, 0, 0, payload, SendFlags::None, probe::kDataChannel,
                          std::chrono::seconds(2))) {
                    ++lost;
                    continue;
                }
                const bool arrived = wait_for([&] { return state_.last_pong == nonce; }, std::chrono::seconds(2));
                bool matched = false;
                {
                    std::lock_guard lock(state_.mutex);
                    matched = state_.last_pong == nonce;
                }
                if (!arrived || !matched) {
                    ++lost;
                    continue;
                }
                if (i >= warmup) samples.push_back(micros(Clock::now() - started));
            }

            const Distribution distribution = summarize(std::move(samples));
            const std::string name = std::to_string(size) + "B";
            const std::size_t replies = iterations - lost;
            const bool pass = lost * 100 <= iterations;
            std::string detail = std::to_string(replies) + "/" + std::to_string(iterations) + " replies, p50 " +
                                 fixed(distribution.p50 / 1000.0, 3) + " ms, p99 " +
                                 fixed(distribution.p99 / 1000.0, 3) + " ms";
            if (lost > 0) detail += ", " + std::to_string(lost) + " lost";

            std::cout << "  " << pad(name, 26) << pad(fixed(distribution.p50 / 1000.0, 3), 10)
                      << pad(fixed(distribution.p90 / 1000.0, 3), 10)
                      << pad(fixed(distribution.p99 / 1000.0, 3), 10)
                      << pad(fixed(distribution.max / 1000.0, 3), 10) << replies << "/" << iterations << "\n";

            results_.check(label_, "rtt/" + name, pass, detail);

            results_.metric("rtt", label_ + "/" + name, "p50", distribution.p50 / 1000.0, "ms");
            results_.metric("rtt", label_ + "/" + name, "p90", distribution.p90 / 1000.0, "ms");
            results_.metric("rtt", label_ + "/" + name, "p99", distribution.p99 / 1000.0, "ms");
            results_.metric("rtt", label_ + "/" + name, "max", distribution.max / 1000.0, "ms");
            results_.metric("rtt", label_ + "/" + name, "lost", static_cast<double>(lost), "count");

            if (distribution.count > 0) {
                const double drain = 2.0 * distribution.p99 / 1e6 + 0.02;
                drain_s_ = std::max(drain_s_, std::min(1.0, std::max(0.05, drain)));
            }
        }
    }

    struct EchoCase {
        std::string label;
        std::uint32_t size = 0;
        std::uint32_t count = 0;
        SendFlags flags = SendFlags::None;
        std::uint8_t pattern = 0;
        bool expect_compressed = false;
    };

    void run_echo_tests() {
        std::vector<EchoCase> cases;
        if (transport_ == Transport::Tcp) {
            cases = {
                {"32B", 32, 50, SendFlags::None, 0, false},
                {"1200B", 1200, 50, SendFlags::None, 0, false},
                {"8KiB", 8 * 1024, 20, SendFlags::None, 0, false},
                {"256KiB+lz4", 256 * 1024, 5, SendFlags::Compress, 1, true},
                {"4MiB", 4 * 1024 * 1024, 1, SendFlags::None, 0, false},
            };
        } else {
            cases = {
                {"32B", 32, 50, SendFlags::Reliable, 0, false},
                {"1200B", 1200, 50, SendFlags::Reliable, 0, false},
                {"8KiB", 8 * 1024, 20, SendFlags::Reliable, 0, false},
                {"60KiB", 60 * 1024, 5, SendFlags::Reliable, 0, false},
                {"8KiB+lz4", 8 * 1024, 20, SendFlags::Reliable | SendFlags::Compress, 1, true},
            };
        }
        std::cout << "\n== " << label_ << " integrity: echo, byte-for-byte ==\n";
        for (const EchoCase& item : cases) {
            const std::uint32_t count = options_.quick ? std::max<std::uint32_t>(1, item.count / 5) : item.count;
            run_echo_case(item, count);
        }
    }

    void run_echo_case(const EchoCase& item, std::uint32_t count) {
        std::size_t corrupt = 0;
        std::size_t timeouts = 0;
        std::size_t not_compressed = 0;
        const auto started = Clock::now();

        for (std::uint32_t i = 0; i < count; ++i) {
            const std::uint64_t nonce = ++nonce_;
            std::vector<Byte> payload(item.size);
            zephyr::store_le64(payload.data(), nonce);
            probe::fill_pattern(std::span<Byte>(payload.data() + 8, item.size - 8), item.pattern,
                                static_cast<std::uint32_t>(nonce));

            if (!send(probe::Type::Echo, static_cast<std::uint8_t>(item.flags), 0, payload, item.flags,
                      probe::kDataChannel, op_timeout())) {
                ++timeouts;
                continue;
            }
            const bool arrived = wait_for([&] { return state_.last_echo == nonce; }, op_timeout());
            bool matched = false;
            bool compressed = false;
            std::vector<Byte> received;
            {
                std::lock_guard lock(state_.mutex);
                matched = state_.last_echo == nonce;
                if (matched) {
                    received = state_.echo_payload;
                    compressed = state_.echo_compressed;
                }
            }
            if (!arrived || !matched) {
                ++timeouts;
                continue;
            }
            if (received.size() != payload.size() ||
                std::memcmp(received.data(), payload.data(), payload.size()) != 0) {
                ++corrupt;
            }
            if (item.expect_compressed && !compressed) ++not_compressed;
        }

        const double elapsed = millis(Clock::now() - started);
        const bool pass = corrupt == 0 && timeouts == 0 && not_compressed == 0;
        std::string detail = std::to_string(count - timeouts) + "/" + std::to_string(count) + " identical, " +
                             fixed(elapsed, 1) + " ms";
        if (corrupt > 0) detail += ", " + std::to_string(corrupt) + " corrupt";
        if (not_compressed > 0) detail += ", " + std::to_string(not_compressed) + " not compressed";
        results_.check(label_, "echo/" + item.label, pass, detail);
        results_.metric("echo", label_ + "/" + item.label, "messages", static_cast<double>(count), "count");
        results_.metric("echo", label_ + "/" + item.label, "corrupt", static_cast<double>(corrupt), "count");
        results_.metric("echo", label_ + "/" + item.label, "timeouts", static_cast<double>(timeouts), "count");
    }

    struct StreamCase {
        std::string label;
        std::uint32_t size = 0;
        std::uint8_t pattern = 0;
        SendFlags flags = SendFlags::None;
        bool expect_compressed = false;
    };

    struct StreamOutcome {
        bool ok = false;
        std::string error;
        probe::StreamReport report;
        std::uint32_t sent = 0;
        NodeStats before;
        NodeStats after;
        double span_s = 0;
        double send_s = 0;
        double client_s = 0;
        std::uint64_t would_block = 0;
        // Messages the library dropped after reporting WouldBlock (queued sends under backpressure).
        std::uint64_t dropped = 0;
    };

    std::vector<StreamCase> forward_cases() const {
        std::vector<StreamCase> cases;
        if (transport_ == Transport::Tcp) {
            cases = {
                {"64B", 64, 0, SendFlags::None, false},
                {"1200B", 1200, 0, SendFlags::None, false},
                {"16KiB", 16 * 1024, 0, SendFlags::None, false},
                {"256KiB", 256 * 1024, 0, SendFlags::None, false},
                {"1MiB", 1024 * 1024, 0, SendFlags::None, false},
                {"256KiB-text", 256 * 1024, 1, SendFlags::None, false},
                {"256KiB-text+lz4", 256 * 1024, 1, SendFlags::Compress, true},
            };
        } else {
            cases = {
                {"64B", 64, 0, SendFlags::None, false},
                {"512B", 512, 0, SendFlags::None, false},
                {"1200B", 1200, 0, SendFlags::None, false},
                {"1200B-rel", 1200, 0, SendFlags::Reliable, false},
                {"8KiB", 8 * 1024, 0, SendFlags::None, false},
                {"8KiB-rel", 8 * 1024, 0, SendFlags::Reliable, false},
                {"48KiB-rel", 48 * 1024, 0, SendFlags::Reliable, false},
                {"1200B-text+lz4", 1200, 1, SendFlags::Reliable | SendFlags::Compress, true},
                {"8KiB-text+lz4", 8 * 1024, 1, SendFlags::Reliable | SendFlags::Compress, true},
            };
        }
        if (options_.queued) {
            for (StreamCase& item : cases) {
                // Reliable UDP keeps its messages inline: a queued send dropped under backpressure cannot be
                // recovered by the library, and the stream would no longer be exactly-once.
                if (transport_ == Transport::Udp && has_flag(item.flags, SendFlags::Reliable)) continue;
                item.flags |= SendFlags::Queued;
                item.label += "+queued";
            }
        }
        return cases;
    }

    bool is_reliable(SendFlags flags) const {
        return transport_ == Transport::Tcp || has_flag(flags, SendFlags::Reliable);
    }

    StreamOutcome run_stream(const StreamCase& item, std::uint32_t count, bool verify, std::uint32_t duration_ms,
                             bool paced = false) {
        StreamOutcome outcome;
        const std::uint32_t test = next_test_++;

        probe::StreamSpec spec;
        spec.count = count;
        spec.size = item.size;
        spec.duration_ms = count == 0 ? duration_ms : 0;
        spec.flags = static_cast<std::uint32_t>(item.flags);
        spec.pattern = item.pattern;
        spec.verify = verify ? 1 : 0;

        std::vector<Byte> spec_body(probe::kStreamSpecSize);
        spec.write(spec_body.data());

        if (!send_control(probe::Type::StreamBegin, test, spec_body, op_timeout())) {
            outcome.error = "cannot send stream begin";
            return outcome;
        }
        if (!wait_for([&] { return state_.ready.count(test) != 0; }, op_timeout())) {
            outcome.error = "server did not acknowledge the stream: " + death_reason();
            return outcome;
        }

        std::vector<Byte> message(probe::kHeaderSize + probe::kStreamPrefix + item.size);
        probe::write_header(message.data(), probe::Type::StreamData, 0, test,
                            static_cast<std::uint32_t>(probe::kStreamPrefix + item.size));
        std::span<Byte> body(message.data() + probe::kHeaderSize + probe::kStreamPrefix, item.size);
        probe::fill_pattern(body, item.pattern, test);
        const std::uint64_t checksum = verify ? probe::fnv1a(body) : 0;

        outcome.before = node_->stats();
        outcome.after = outcome.before;
        std::uint64_t backpressure_before = 0;
        {
            std::lock_guard lock(state_.mutex);
            backpressure_before = state_.backpressure;
        }
        const auto started = Clock::now();
        const auto send_deadline =
            count == 0 ? started + std::chrono::milliseconds(duration_ms) : Clock::now() + op_timeout();
        std::uint32_t sent = 0;

        const auto finished = [&] { return count != 0 ? sent >= count : Clock::now() >= send_deadline; };
        while (!finished()) {
            if (count == 0 && Clock::now() > send_deadline + op_timeout()) {
                outcome.error = "send loop overran its deadline";
                break;
            }
            if (count != 0 && Clock::now() > send_deadline) {
                outcome.error = "send timeout with " + std::to_string(sent) + "/" + std::to_string(count) +
                                " messages";
                break;
            }
            zephyr::store_le32(message.data() + probe::kHeaderSize, sent);
            zephyr::store_le64(message.data() + probe::kHeaderSize + 4, checksum);
            const auto result = node_->send_to(peer_, message, item.flags, probe::kDataChannel);
            if (!result) {
                if (result.error() == Error::WouldBlock) {
                    ++outcome.would_block;
                    std::this_thread::sleep_for(100us);
                    continue;
                }
                outcome.error = "send failed: " + std::string(zephyr::to_string(result.error()));
                break;
            }
            ++sent;
            // A burst of a few hundred datagrams sent back to back overflows a receive buffer the host kept small
            // (Linux caps SO_RCVBUF at net.core.rmem_max, 208 KiB by default): the loss test measures the simulated
            // loss, not the host's queue, so it leaves the receiver a moment every 16 messages.
            // (through a relay, which limits the packets per second, 10 ms: 1600 messages per second, the relay counts both directions of a host)
            if (paced && sent % 16 == 0) std::this_thread::sleep_for(relayed_path_ ? 10ms : 1ms);
        }
        node_->flush();
        const auto sent_at = Clock::now();
        outcome.send_s = std::chrono::duration<double>(sent_at - started).count();
        outcome.sent = sent;

        if (!outcome.error.empty() || sent == 0) {
            if (outcome.error.empty()) outcome.error = "no message accepted";
            return outcome;
        }

        if (!is_reliable(item.flags)) {
            std::this_thread::sleep_for(std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::duration<double>(drain_s_)));
        }

        std::vector<Byte> end(4);
        zephyr::store_le32(end.data(), sent);
        if (!send(probe::Type::StreamEnd, 0, test, end, SendFlags::Reliable | SendFlags::LowLatency,
                  probe::kDataChannel, op_timeout())) {
            outcome.error = "cannot send stream end";
            return outcome;
        }
        if (!wait_for([&] { return state_.reports.count(test) != 0; }, op_timeout())) {
            outcome.error = "no report from the server: " + death_reason();
            return outcome;
        }
        {
            std::lock_guard lock(state_.mutex);
            outcome.report = state_.reports[test];
        }
        const auto reported_at = Clock::now();
        outcome.after = node_->stats();
        outcome.client_s = std::chrono::duration<double>(reported_at - started).count();
        outcome.span_s = static_cast<double>(outcome.report.span_ns) / 1e9;
        {
            std::lock_guard lock(state_.mutex);
            outcome.dropped = state_.backpressure - backpressure_before;
        }

        bool ok = outcome.report.corrupt == 0 && outcome.report.duplicates == 0;
        if (is_reliable(item.flags)) {
            // Queued sends can be dropped under backpressure (reported through on_error): the invariant then is
            // "delivered + dropped == sent", not "delivered == sent". Direct sends must deliver everything.
            const std::uint64_t accounted = outcome.report.unique + outcome.dropped;
            ok = ok && accounted == sent && outcome.report.out_of_order == 0;
        }
        if (item.expect_compressed) ok = ok && outcome.report.compressed > 0;
        if (outcome.after.decryption_failures != outcome.before.decryption_failures) ok = false;
        outcome.ok = ok;
        if (!ok) {
            outcome.error = "delivered " + std::to_string(outcome.report.unique) + "/" + std::to_string(sent) +
                            ", dup " + std::to_string(outcome.report.duplicates) + ", reorder " +
                            std::to_string(outcome.report.out_of_order) + ", corrupt " +
                            std::to_string(outcome.report.corrupt);
            if (outcome.dropped != 0) outcome.error += ", dropped " + std::to_string(outcome.dropped);
        }
        return outcome;
    }

    void record_stream_metrics(const std::string& name, const StreamOutcome& outcome) {
        const double mib_s =
            outcome.span_s > 0 ? static_cast<double>(outcome.report.bytes) / (1024.0 * 1024.0) / outcome.span_s : 0;
        const double msg_s =
            outcome.span_s > 0 ? static_cast<double>(outcome.report.unique) / outcome.span_s : 0;
        const double delivered_mib_s =
            outcome.client_s > 0
                ? static_cast<double>(outcome.report.bytes) / (1024.0 * 1024.0) / outcome.client_s
                : 0;
        const double loss = outcome.sent > 0
                                ? 100.0 * (1.0 - static_cast<double>(outcome.report.unique) /
                                                     static_cast<double>(outcome.sent))
                                : 0;
        const double send_us = outcome.sent > 0 ? 1e6 * outcome.send_s / static_cast<double>(outcome.sent) : 0;
        const std::uint64_t retransmissions = outcome.after.retransmissions - outcome.before.retransmissions;
        const std::uint64_t datagrams = outcome.after.datagrams_sent - outcome.before.datagrams_sent;

        results_.metric("throughput", label_ + "/" + name, "mib_s", mib_s, "MiB/s");
        results_.metric("throughput", label_ + "/" + name, "msg_s", msg_s, "msg/s");
        results_.metric("throughput", label_ + "/" + name, "delivered_mib_s", delivered_mib_s, "MiB/s");
        results_.metric("throughput", label_ + "/" + name, "loss", loss, "%");
        results_.metric("throughput", label_ + "/" + name, "send_us", send_us, "us");
        results_.metric("throughput", label_ + "/" + name, "retransmissions",
                        static_cast<double>(retransmissions), "count");
        results_.metric("throughput", label_ + "/" + name, "datagrams_sent", static_cast<double>(datagrams),
                        "count");
        results_.metric("throughput", label_ + "/" + name, "would_block",
                        static_cast<double>(outcome.would_block), "count");
        results_.metric("throughput", label_ + "/" + name, "dropped", static_cast<double>(outcome.dropped),
                        "count");
        results_.metric("throughput", label_ + "/" + name, "span_ms", outcome.span_s * 1000.0, "ms");
        results_.metric("throughput", label_ + "/" + name, "compressed_messages",
                        static_cast<double>(outcome.report.compressed), "count");
        if (options_.verbose) {
            std::cout << "  " << pad(name, 24) << pad(fixed(mib_s, 1) + " MiB/s", 14)
                      << "sent " << outcome.sent << ", got " << outcome.report.unique << ", retrans "
                      << retransmissions << "\n";
        }
    }

    void print_stream_row(const std::string& name, const StreamOutcome& outcome) {
        const double mib_s =
            outcome.span_s > 0 ? static_cast<double>(outcome.report.bytes) / (1024.0 * 1024.0) / outcome.span_s : 0;
        const double msg_s =
            outcome.span_s > 0 ? static_cast<double>(outcome.report.unique) / outcome.span_s : 0;
        const double loss = outcome.sent > 0
                                ? 100.0 * (1.0 - static_cast<double>(outcome.report.unique) /
                                                     static_cast<double>(outcome.sent))
                                : 0;
        const std::uint64_t retransmissions = outcome.after.retransmissions - outcome.before.retransmissions;
        std::cout << "  " << pad(name, 24) << pad(fixed(mib_s, 1), 10) << pad(fixed(msg_s, 0), 12)
                  << pad(fixed(100.0 - loss, 1) + "%", 9) << pad(fixed(loss, 2) + "%", 9)
                  << pad(std::to_string(retransmissions), 9);
        if (outcome.would_block > 0) std::cout << "backpressure " << outcome.would_block;
        if (!outcome.error.empty() && !outcome.ok) std::cout << " " << outcome.error;
        std::cout << "\n" << std::flush;
    }

    void run_forward_tests() {
        const std::vector<StreamCase> cases = forward_cases();
        std::size_t failed = 0;
        bool compression_ok = true;
        std::vector<std::string> problems;

        std::cout << "\n== " << label_ << " throughput: client -> server (" << options_.duration_ms
                  << " ms per case) ==\n";
        std::cout << "  " << pad("case", 24) << pad("MiB/s", 10) << pad("msg/s", 12) << pad("deliv.", 9)
                  << pad("loss", 9) << "retrans\n";

        for (const StreamCase& item : cases) {
            const StreamOutcome outcome = run_stream(item, 0, false, static_cast<std::uint32_t>(options_.duration_ms));
            record_stream_metrics(item.label, outcome);
            print_stream_row(item.label, outcome);
            if (!outcome.ok) {
                ++failed;
                problems.push_back(item.label + ": " + outcome.error);
            }
            if (item.expect_compressed && (!outcome.ok || outcome.report.compressed == 0)) {
                compression_ok = false;
            }
        }

        std::string detail = failed == 0 ? std::to_string(cases.size()) + "/" + std::to_string(cases.size()) +
                                              (options_.queued
                                                   ? " cases completed, delivered + dropped == sent on reliable cases"
                                                   : " cases completed, reliable cases delivered exactly once")
                                        : problems.front();
        results_.check(label_, "throughput", failed == 0, detail);
        results_.check(label_, "compression", compression_ok,
                       compression_ok ? "LZ4 used and payload intact on compressible cases"
                                      : "a compressible case was not compressed");
    }

    std::vector<StreamCase> reverse_cases() const {
        if (transport_ == Transport::Tcp) {
            return {
                {"1200B", 1200, 0, SendFlags::None, false},
                {"16KiB", 16 * 1024, 0, SendFlags::None, false},
                {"1MiB", 1024 * 1024, 0, SendFlags::None, false},
                {"256KiB-text+lz4", 256 * 1024, 1, SendFlags::Compress, true},
            };
        }
        return {
            {"1200B", 1200, 0, SendFlags::None, false},
            {"1200B-rel", 1200, 0, SendFlags::Reliable, false},
            {"8KiB-rel", 8 * 1024, 0, SendFlags::Reliable, false},
            {"8KiB-text+lz4", 8 * 1024, 1, SendFlags::Reliable | SendFlags::Compress, true},
        };
    }

    StreamOutcome run_reverse(const StreamCase& item, std::uint32_t duration_ms) {
        StreamOutcome outcome;
        const std::uint32_t test = next_test_++;

        probe::StreamSpec spec;
        // The server streams as fast as the socket accepts while the client is the slow side (a compressed payload
        // expands on receipt). Cap the total volume so the run stays bounded even on a very fast link; the duration
        // normally stops the stream first.
        constexpr std::uint64_t kMaxReverseBytes = 512ull * 1024 * 1024;
        spec.count = static_cast<std::uint32_t>(
            std::clamp<std::uint64_t>(kMaxReverseBytes / item.size, 64, kMaxReverseMessages));
        spec.size = item.size;
        spec.duration_ms = duration_ms;
        spec.flags = static_cast<std::uint32_t>(item.flags);
        spec.pattern = item.pattern;
        spec.verify = 0;
        spec.reserved = static_cast<std::uint16_t>(std::min(1000.0, drain_s_ * 1000.0));

        {
            std::lock_guard lock(state_.mutex);
            state_.incoming[test].begin(spec);
            state_.ended.erase(test);
            state_.end_counts.erase(test);
        }
        outcome.before = node_->stats();
        outcome.after = outcome.before;

        std::vector<Byte> spec_body(probe::kStreamSpecSize);
        spec.write(spec_body.data());
        if (!send_control(probe::Type::ReverseBegin, test, spec_body, op_timeout())) {
            outcome.error = "cannot send reverse begin";
            return outcome;
        }
        if (!wait_for([&] { return state_.ready.count(test) != 0; }, op_timeout())) {
            outcome.error = "server did not acknowledge the reverse stream: " + death_reason();
            return outcome;
        }

        const auto started = Clock::now();
        if (!wait_for([&] { return state_.ended.count(test) != 0; }, op_timeout() + std::chrono::milliseconds(duration_ms))) {
            outcome.error = "no end marker from the server: " + death_reason();
            return outcome;
        }
        const auto ended = Clock::now();
        outcome.after = node_->stats();
        outcome.client_s = std::chrono::duration<double>(ended - started).count();

        probe::StreamState state;
        std::uint32_t sent = 0;
        {
            std::lock_guard lock(state_.mutex);
            state = state_.incoming[test];
            const auto it = state_.end_counts.find(test);
            if (it != state_.end_counts.end()) sent = it->second;
        }
        outcome.sent = sent;
        outcome.report = probe::make_report(state.counters(), outcome.before, outcome.after);
        outcome.span_s = static_cast<double>(outcome.report.span_ns) / 1e9;

        bool ok = outcome.report.corrupt == 0 && sent > 0;
        if (is_reliable(item.flags)) {
            ok = ok && outcome.report.unique == sent;
        }
        if (item.expect_compressed) ok = ok && outcome.report.compressed > 0;
        outcome.ok = ok;
        if (!ok) {
            outcome.error = "server sent " + std::to_string(sent) + ", client received " +
                            std::to_string(outcome.report.unique) + ", corrupt " +
                            std::to_string(outcome.report.corrupt);
        }
        return outcome;
    }

    void run_reverse_tests() {
        const std::vector<StreamCase> cases = reverse_cases();
        std::size_t failed = 0;
        bool compression_ok = true;
        std::vector<std::string> problems;

        std::cout << "\n== " << label_ << " throughput: server -> client (" << options_.duration_ms
                  << " ms per case) ==\n";
        std::cout << "  " << pad("case", 24) << pad("MiB/s", 10) << pad("msg/s", 12) << pad("deliv.", 9)
                  << pad("loss", 9) << "retrans\n";

        for (const StreamCase& item : cases) {
            const StreamOutcome outcome = run_reverse(item, static_cast<std::uint32_t>(options_.duration_ms));
            record_stream_metrics(item.label, outcome);
            print_stream_row(item.label, outcome);
            if (!outcome.ok) {
                ++failed;
                problems.push_back(item.label + ": " + outcome.error);
            }
            if (item.expect_compressed && (!outcome.ok || outcome.report.compressed == 0)) {
                compression_ok = false;
            }
        }

        const std::string detail =
            failed == 0 ? std::to_string(cases.size()) + "/" + std::to_string(cases.size()) +
                              " cases completed, reliable cases delivered exactly once"
                        : problems.front();
        results_.check(label_, "reverse", failed == 0, detail);
        results_.check(label_, "compression-reverse", compression_ok,
                       compression_ok ? "LZ4 used on the reverse compressible case"
                                      : "the reverse compressible case was not compressed");
    }

    void run_loss_tests() {
        const std::uint32_t messages = options_.quick ? 500 : 2000;
        std::cout << "\n== udp reliability with " << fixed(loss_percent_, 1)
                  << "% simulated send loss ==\n";

        StreamCase reliable{"reliable/1024B", 1024, 0, SendFlags::Reliable, false};
        const StreamOutcome rel = run_stream(reliable, messages, true, 0);
        const std::uint64_t rel_retrans = rel.after.retransmissions - rel.before.retransmissions;
        const std::uint64_t rel_fast = rel.after.fast_retransmissions - rel.before.fast_retransmissions;
        const std::uint64_t rel_probes = rel.after.tail_probes - rel.before.tail_probes;
        const std::uint64_t rel_total = rel_retrans + rel_fast;
        const bool rel_ok = rel.ok && rel.report.unique == rel.sent && rel.report.expected == rel.sent &&
                            rel.report.duplicates == 0 && rel.report.out_of_order == 0 &&
                            rel.report.corrupt == 0 && (loss_percent_ <= 0.0 || rel_total > 0);
        std::string rel_detail = std::to_string(rel.report.unique) + "/" + std::to_string(rel.sent) +
                                 " unique, " + std::to_string(rel.report.duplicates) + " dup, " +
                                 std::to_string(rel.report.out_of_order) + " reorder, " +
                                 std::to_string(rel.report.corrupt) + " corrupt, " + std::to_string(rel_total) +
                                 " retransmissions (" + std::to_string(rel_retrans) + " timer, " +
                                 std::to_string(rel_fast) + " fast, " + std::to_string(rel_probes) + " probes), " +
                                 fixed(rel.span_s * 1000.0, 1) + " ms";
        if (!rel.ok && !rel.error.empty()) rel_detail += ", " + rel.error;
        std::cout << "  " << pad("reliable/1024B", 24) << pad(std::to_string(rel.sent) + " msgs", 12)
                  << pad(fixed(rel.span_s * 1000.0, 1) + " ms", 10) << rel_total << " retransmissions\n";
        results_.check(label_, "reliable", rel_ok, rel_detail);
        results_.metric("reliability", label_ + "/reliable", "retransmissions", static_cast<double>(rel_retrans),
                        "count");
        results_.metric("reliability", label_ + "/reliable", "fast_retransmissions", static_cast<double>(rel_fast),
                        "count");
        results_.metric("reliability", label_ + "/reliable", "tail_probes", static_cast<double>(rel_probes), "count");
        results_.metric("reliability", label_ + "/reliable", "span_ms", rel.span_s * 1000.0, "ms");
        results_.metric("reliability", label_ + "/reliable", "messages", static_cast<double>(rel.report.unique),
                        "count");

        if (loss_percent_ <= 0.0) {
            std::cout << "  unreliable test skipped (loss simulation disabled)\n";
            return;
        }

        // The relay limits the packets per second of a host: let its allowance fill again after the throughput cases.
        if (relayed_path_) std::this_thread::sleep_for(2s);
        StreamCase unreliable{"unreliable/512B", 512, 0, SendFlags::None, false};
        const StreamOutcome unrel = run_stream(unreliable, messages / 2, false, 0, true);
        const double measured =
            unrel.sent > 0 ? 100.0 * (1.0 - static_cast<double>(unrel.report.unique) / unrel.sent) : 0;
        const std::uint64_t unrel_retrans = unrel.after.retransmissions - unrel.before.retransmissions;
        const std::uint64_t unrel_fast = unrel.after.fast_retransmissions - unrel.before.fast_retransmissions;
        const bool loss_seen = measured >= loss_percent_ * 0.3 && measured <= loss_percent_ + 5.0;
        const bool unrel_ok = unrel.ok && loss_seen && unrel_retrans + unrel_fast == 0;
        std::string unrel_detail = std::to_string(unrel.report.unique) + "/" + std::to_string(unrel.sent) +
                                   " delivered, measured " + fixed(measured, 2) + "% loss for " +
                                   fixed(loss_percent_, 2) + "% configured, " +
                                   std::to_string(unrel_retrans + unrel_fast) + " retransmissions";
        if (!unrel.ok && !unrel.error.empty()) unrel_detail += ", " + unrel.error;
        std::cout << "  " << pad("unreliable/512B", 24) << pad(std::to_string(unrel.sent) + " msgs", 12)
                  << pad(fixed(measured, 2) + "% loss", 12) << unrel_retrans + unrel_fast << " retransmissions\n";
        results_.check(label_, "unreliable", unrel_ok, unrel_detail);
        results_.metric("reliability", label_ + "/unreliable", "measured_loss", measured, "%");
        results_.metric("reliability", label_ + "/unreliable", "messages", static_cast<double>(unrel.report.unique),
                        "count");
    }

    void run_clean_check() {
        const NodeStats stats = node_->stats();
        if (transport_ == Transport::Udp) {
            if (const auto path = node_->peer_stats(peer_)) {
                std::cout << "  path MTU found: " << path->path_mtu << " bytes per datagram (" << stats.mtu_probes
                          << " probes)\n";
                results_.metric("path", label_, "mtu", static_cast<double>(path->path_mtu), "bytes");
            }
        }
        std::uint64_t malformed = 0;
        std::uint64_t errors = 0;
        std::uint64_t backpressure = 0;
        std::string last_error;
        {
            std::lock_guard lock(state_.mutex);
            malformed = state_.malformed;
            errors = state_.errors;
            backpressure = state_.backpressure;
            last_error = state_.last_error_text;
        }
        const bool clean = malformed == 0 && errors == 0 && stats.decryption_failures == 0;
        std::string detail = std::to_string(stats.messages_delivered) + " messages delivered";
        if (transport_ == Transport::Udp) {
            detail += ", " + std::to_string(stats.datagrams_sent) + " sent / " +
                      std::to_string(stats.datagrams_received) + " received datagrams";
        }
        if (backpressure > 0) {
            detail += ", " + std::to_string(backpressure) + " queued sends dropped under backpressure";
        }
        if (malformed > 0) detail += ", " + std::to_string(malformed) + " malformed messages";
        if (stats.decryption_failures > 0) {
            detail += ", " + std::to_string(stats.decryption_failures) + " decryption failures";
        }
        if (errors > 0) detail += ", " + std::to_string(errors) + " errors";
        if (!last_error.empty()) detail += " (" + last_error + ")";
        results_.check(label_, "protocol/clean", clean, detail);
        results_.metric("session", label_, "key_updates", static_cast<double>(stats.key_updates), "count");
    }

    void close() {
        if (!node_) return;
        bool connected = false;
        {
            std::lock_guard lock(state_.mutex);
            connected = state_.connected && !state_.disconnected;
        }
        if (connected) {
            (void)send(probe::Type::Bye, 0, 0, {}, SendFlags::Reliable | SendFlags::LowLatency,
                       probe::kControlChannel, std::chrono::milliseconds(500));
        }
        node_->stop();
        node_.reset();
    }

    const Options& options_;
    Results& results_;
    Transport transport_;
    std::string label_;
    Mode mode_;
    double loss_percent_;
    ClientState state_;
    std::unique_ptr<Node> node_;
    PeerHandle peer_{};
    bool relayed_path_ = false;  // the session goes through the relay
    std::uint32_t next_test_ = 1;
    std::uint64_t nonce_ = 0;
    bool reverse_supported_ = true;
    double drain_s_ = 0.1;
};

std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buffer[8];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", static_cast<unsigned>(c));
                    out += buffer;
                } else {
                    out += c;
                }
                break;
        }
    }
    return out;
}

std::string timestamp() {
    const std::time_t now = std::time(nullptr);
    std::tm local{};
#ifdef _WIN32
    localtime_s(&local, &now);
#else
    localtime_r(&now, &local);
#endif
    char buffer[40];
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%S", &local);
    return buffer;
}

double finite(double value) { return std::isfinite(value) ? value : 0.0; }

void write_json(const Options& options, const Results& results, double elapsed_s, const std::string& started_at) {
    std::ofstream out(options.json, std::ios::trunc);
    if (!out) {
        std::cerr << "cannot write " << options.json << "\n";
        return;
    }
    out << "{\n"
        << "  \"program\": \"zephyr_probe\",\n"
        << "  \"version\": \"" << ZEPHYR_VERSION_MAJOR << '.' << ZEPHYR_VERSION_MINOR << '.'
        << ZEPHYR_VERSION_PATCH << "\",\n"
        << "  \"target\": \"" << json_escape(options.target) << "\",\n"
        << "  \"started\": \"" << started_at << "\",\n"
        << "  \"elapsed_s\": " << std::setprecision(6) << finite(elapsed_s) << ",\n"
        << "  \"pass\": " << (results.all_passed() ? "true" : "false") << ",\n"
        << "  \"checks_total\": " << results.checks.size() << ",\n"
        << "  \"checks_passed\": " << results.passed() << ",\n"
        << "  \"checks\": [\n";
    for (std::size_t i = 0; i < results.checks.size(); ++i) {
        const Check& check = results.checks[i];
        out << "    {\"scope\": \"" << json_escape(check.scope) << "\", \"name\": \"" << json_escape(check.name)
            << "\", \"pass\": " << (check.pass ? "true" : "false") << ", \"detail\": \""
            << json_escape(check.detail) << "\"}" << (i + 1 < results.checks.size() ? "," : "") << "\n";
    }
    out << "  ],\n  \"metrics\": [\n";
    for (std::size_t i = 0; i < results.metrics.size(); ++i) {
        const Metric& metric = results.metrics[i];
        out << "    {\"group\": \"" << json_escape(metric.group) << "\", \"name\": \"" << json_escape(metric.name)
            << "\", \"metric\": \"" << json_escape(metric.metric) << "\", \"value\": " << std::setprecision(10)
            << finite(metric.value) << ", \"unit\": \"" << json_escape(metric.unit) << "\"}"
            << (i + 1 < results.metrics.size() ? "," : "") << "\n";
    }
    out << "  ]\n}\n";
    std::cout << "wrote " << options.json << "\n";
}

void write_csv(const Options& options, const Results& results) {
    bool empty = true;
    {
        std::ifstream check(options.csv, std::ios::binary | std::ios::ate);
        empty = !check || check.tellg() == 0;
    }
    std::ofstream out(options.csv, std::ios::app);
    if (!out) {
        std::cerr << "cannot write " << options.csv << "\n";
        return;
    }
    if (empty) out << "group,name,metric,value,unit\n";
    out << std::setprecision(10);
    for (const Metric& metric : results.metrics) {
        out << metric.group << ',' << metric.name << ',' << metric.metric << ',' << finite(metric.value) << ','
            << metric.unit << '\n';
    }
    std::cout << "appended " << results.metrics.size() << " metrics to " << options.csv << "\n";
}

}  // namespace

int main(int argc, char** argv) {
    Options options;
    if (!parse(options, argc, argv)) return 2;

    Results results;
    const auto started = Clock::now();
    const std::string started_at = timestamp();

    std::string shown_target = options.target;
    if (options.punch) shown_target = options.target.empty() ? "hole punching" : "hole punching to " + options.target;
    if (!options.rendezvous.empty()) shown_target = "hole punching, room " + options.room + " on " + options.rendezvous;

    std::cout << "zephyr_probe " << ZEPHYR_VERSION_MAJOR << '.' << ZEPHYR_VERSION_MINOR << '.' << ZEPHYR_VERSION_PATCH
              << "\ntarget " << shown_target << "\n"
              << "transports " << (options.run_tcp ? "tcp " : "") << (options.run_udp ? "udp" : "") << "\n"
              << "mode " << (options.scene ? "scene" : options.quick ? "quick" : "full") << ", " << options.duration_ms
              << " ms per throughput case, " << options.rtt_samples << " rtt samples, " << fixed(options.loss_percent, 1)
              << "% simulated UDP loss\n"
              << "network conditions " << probe::conditions::describe(options.net) << "\n\n"
              << std::flush;

    if (options.run_tcp) {
        Session session(options, results, Transport::Tcp, "tcp", options.scene ? Mode::Scene : Mode::Full, 0.0);
        if (session.open()) session.run();
        std::cout << "\n";
    }
    if (options.run_udp) {
        Session session(options, results, Transport::Udp, "udp", options.scene ? Mode::Scene : Mode::Full, 0.0);
        if (session.open()) {
            session.run();
            if (options.punch && options.loss_percent > 0.0) {
                std::cout << "\n";
                session.run_loss_phase(options.loss_percent);
            }
        }
        std::cout << "\n";
    }
    if (options.run_udp && !options.punch && options.loss_percent > 0.0) {
        Session session(options, results, Transport::Udp, "udp-loss", Mode::Loss, options.loss_percent);
        if (session.open()) session.run();
        std::cout << "\n";
    }

    const auto elapsed = std::chrono::duration<double>(Clock::now() - started).count();
    std::cout << "== summary ==\n"
              << "  checks " << results.passed() << "/" << results.checks.size() << " passed\n"
              << "  elapsed " << fixed(elapsed, 1) << " s\n"
              << (results.all_passed() ? "  RESULT: PASS\n" : "  RESULT: FAIL\n")
              << std::flush;

    if (!options.json.empty()) write_json(options, results, elapsed, started_at);
    if (!options.csv.empty()) write_csv(options, results);
    return results.all_passed() ? 0 : 1;
}
