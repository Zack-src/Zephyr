#include <algorithm>
#include <atomic>
#include <chrono>
#include <compare>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <zephyr/zephyr.hpp>

#include "protocol.hpp"

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;
using zephyr::Byte;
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

constexpr std::uint32_t kMaxStreamBytes = 16u * 1024u * 1024u;
constexpr std::uint32_t kMaxStreamCount = 8u * 1024u * 1024u;

volatile std::sig_atomic_t g_stop = 0;

void on_signal(int) { g_stop = 1; }

std::uint64_t now_ns() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

std::string hex(const zephyr::PublicKey& key) { return zephyr::to_hex(key); }

std::string clock_text() {
    const auto now = std::chrono::system_clock::now();
    const std::time_t seconds = std::chrono::system_clock::to_time_t(now);
    const auto millis =
        std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count() % 1000;
    std::tm local{};
#ifdef _WIN32
    localtime_s(&local, &seconds);
#else
    localtime_r(&seconds, &local);
#endif
    char buffer[32];
    std::strftime(buffer, sizeof(buffer), "%H:%M:%S", &local);
    std::string out(buffer);
    out += '.';
    const std::string digits = std::to_string(millis);
    out += std::string(3 - std::min<std::size_t>(3, digits.size()), '0');
    out += digits;
    return out;
}

std::mutex g_log_mutex;

void log_line(const std::string& text, bool enabled = true) {
    if (!enabled) return;
    std::lock_guard lock(g_log_mutex);
    std::cout << '[' << clock_text() << "] " << text << '\n' << std::flush;
}

struct Options {
    std::uint16_t port = 9000;
    std::string bind = "0.0.0.0";
    std::string name = "probe-server";
    std::string seed;
    std::vector<std::string> trust_keys;
    bool quiet = false;
};

void usage() {
    std::cout << "usage: zephyr_probe_server [options]\n"
                 "\n"
                 "Remote endpoint for zephyr_probe. Listens on TCP and UDP on the same port.\n"
                 "\n"
                 "  --port N            port to listen on (default 9000, 0 = ephemeral)\n"
                 "  --bind ADDR         address to bind (default 0.0.0.0)\n"
                 "  --name NAME         name shown in logs and sent to the tester\n"
                 "  --seed HEX          stable Ed25519 identity (64 hex characters)\n"
                 "  --trust-key HEX     only accept this peer key (repeatable, implies Strict)\n"
                 "  --quiet             only log errors\n"
                 "  --help              show this text\n";
}

bool parse_u16(std::string_view text, std::uint16_t& out) {
    if (text.empty()) return false;
    const std::string owned(text);
    char* end = nullptr;
    const unsigned long value = std::strtoul(owned.c_str(), &end, 10);
    if (end == nullptr || *end != '\0' || value > 65535) return false;
    out = static_cast<std::uint16_t>(value);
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
        if (arg == "--port") {
            const auto value = next(arg);
            if (!value || !parse_u16(*value, options.port)) {
                std::cerr << "invalid --port\n";
                return false;
            }
        } else if (arg == "--bind") {
            const auto value = next(arg);
            if (!value) return false;
            options.bind = *value;
        } else if (arg == "--name") {
            const auto value = next(arg);
            if (!value) return false;
            options.name = *value;
        } else if (arg == "--seed") {
            const auto value = next(arg);
            if (!value) return false;
            options.seed = *value;
        } else if (arg == "--trust-key") {
            const auto value = next(arg);
            if (!value) return false;
            options.trust_keys.push_back(*value);
        } else if (arg == "--quiet") {
            options.quiet = true;
        } else {
            std::cerr << "unknown option: " << arg << "\n";
            usage();
            return false;
        }
    }
    return true;
}

struct StreamKey {
    std::uint64_t peer = 0;
    std::uint32_t test = 0;
    auto operator<=>(const StreamKey&) const = default;
};

struct ActiveStream {
    probe::StreamState state;
    NodeStats before;
};

struct PeerInfo {
    Endpoint endpoint;
    Transport transport = Transport::Tcp;
    std::string name;
    zephyr::PublicKey key{};
};

class Server {
public:
    explicit Server(Options options) : options_(std::move(options)) {}

    ~Server() { stop(); }

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    bool start() {
        NodeConfig config;
        config.port = options_.port;
        config.bind_address = options_.bind;
        config.enable_compression = true;

        if (!options_.seed.empty()) {
            const auto seed = zephyr::public_key_from_hex(options_.seed);
            if (!seed) {
                std::cerr << "invalid --seed: expected 64 hex characters\n";
                return false;
            }
            zephyr::Seed value{};
            std::copy(seed->begin(), seed->end(), value.begin());
            config.identity = zephyr::Identity(value);
        }

        if (!options_.trust_keys.empty()) {
            config.security_level = zephyr::SecurityLevel::Strict;
            for (const std::string& text : options_.trust_keys) {
                const auto key = zephyr::public_key_from_hex(text);
                if (!key) {
                    std::cerr << "invalid --trust-key: " << text << "\n";
                    return false;
                }
                config.trusted_peers.push_back(*key);
            }
        }

        node_ = std::make_unique<Node>(config);
        node_->on_peer_connected([this](PeerHandle peer) { on_connected(peer); });
        node_->on_peer_disconnected([this](PeerHandle peer, Error error) { on_disconnected(peer, error); });
        node_->on_error([this](const Endpoint& endpoint, Error error) {
            log_line("error from " + endpoint.to_string() + ": " + std::string(zephyr::to_string(error)), !options_.quiet);
        });
        node_->on_message([this](PeerHandle peer, std::span<const Byte> data, MessageInfo info) {
            on_message(peer, data, info);
        });

        if (const auto started = node_->start(); !started) {
            std::cerr << "cannot start: " << zephyr::to_string(started.error()) << "\n";
            return false;
        }

        std::cout << "zephyr_probe_server " << ZEPHYR_VERSION_MAJOR << '.' << ZEPHYR_VERSION_MINOR << '.'
                  << ZEPHYR_VERSION_PATCH << "\n"
                  << "listening on " << options_.bind << ':' << node_->port() << " (TCP and UDP)\n"
                  << "identity " << hex(node_->public_key()) << "\n"
                  << "protocol " << probe::kVersion << ", Ctrl-C to stop\n"
                  << std::flush;
        return true;
    }

    void run() {
        while (g_stop == 0) std::this_thread::sleep_for(100ms);
    }

    void stop() {
        if (node_) {
            node_->stop();
            join_reverse();
            const NodeStats stats = node_->stats();
            log_line("stopped: " + std::to_string(stats.datagrams_received) + " datagrams received, " +
                         std::to_string(stats.messages_delivered) + " messages delivered",
                     !options_.quiet);
            node_.reset();
        }
        join_reverse();
    }

private:
    std::string label(PeerHandle peer) const { return "peer " + std::to_string(peer.id.value); }

    void on_connected(PeerHandle peer) {
        const auto endpoint = node_->remote_endpoint(peer);
        const auto key = node_->peer_identity(peer);
        PeerInfo info;
        if (endpoint) info.endpoint = *endpoint;
        if (key) info.key = *key;
        // Transport is not directly exposed; the endpoint port cannot tell. Recorded on first message instead.
        peers_[peer.id.value] = info;
        log_line(label(peer) + " connected from " + (endpoint ? endpoint->to_string() : std::string("?")) +
                     ", key " + (key ? hex(*key) : std::string("?")),
                 !options_.quiet);
    }

    void on_disconnected(PeerHandle peer, Error error) {
        peers_.erase(peer.id.value);
        for (auto it = streams_.begin(); it != streams_.end();) {
            if (it->first.peer == peer.id.value) {
                it = streams_.erase(it);
            } else {
                ++it;
            }
        }
        log_line(label(peer) + " disconnected: " + std::string(zephyr::to_string(error)), !options_.quiet);
    }

    bool send(PeerHandle peer, probe::Type type, std::uint8_t flags, std::uint32_t test,
              std::span<const Byte> payload, SendFlags send_flags, std::uint8_t channel) {
        const auto message = probe::frame(type, flags, test, payload);
        const auto deadline = Clock::now() + 200ms;
        for (;;) {
            const auto result = node_->send_to(peer, message, send_flags, channel);
            if (result) return true;
            if (result.error() != Error::WouldBlock) {
                log_line(label(peer) + " send failed: " + std::string(zephyr::to_string(result.error())),
                         !options_.quiet);
                return false;
            }
            if (Clock::now() > deadline) {
                log_line(label(peer) + " send would block, dropping control message", !options_.quiet);
                return false;
            }
            std::this_thread::sleep_for(500us);
        }
    }

    void send_error(PeerHandle peer, std::uint32_t test, std::string_view text) {
        const auto payload = probe::encode_error(1, text);
        send(peer, probe::Type::ProbeError, 0, test, payload, SendFlags::Reliable | SendFlags::LowLatency,
             probe::kControlChannel);
    }

    void on_message(PeerHandle peer, std::span<const Byte> data, MessageInfo info) {
        probe::Header header;
        if (!probe::unframe(data, header)) {
            log_line(label(peer) + " malformed message (" + std::to_string(data.size()) + " bytes)", !options_.quiet);
            return;
        }
        auto& peer_info = peers_[peer.id.value];
        peer_info.transport = info.transport;

        const std::span<const Byte> payload = data.subspan(probe::kHeaderSize);
        switch (header.type) {
            case probe::Type::Hello:
                on_hello(peer, payload);
                break;
            case probe::Type::Ping:
                send(peer, probe::Type::Pong, header.flags, header.test, payload,
                     static_cast<SendFlags>(header.flags), info.channel);
                break;
            case probe::Type::Echo:
                send(peer, probe::Type::EchoReply, header.flags, header.test, payload,
                     static_cast<SendFlags>(header.flags), info.channel);
                break;
            case probe::Type::StreamBegin:
                on_stream_begin(peer, header, payload);
                break;
            case probe::Type::StreamData:
                on_stream_data(peer, header, payload, info);
                break;
            case probe::Type::StreamEnd:
                on_stream_end(peer, header);
                break;
            case probe::Type::ReverseBegin:
                on_reverse_begin(peer, header, payload, info.transport);
                break;
            case probe::Type::Bye:
                log_line(label(peer) + " bye", !options_.quiet);
                break;
            case probe::Type::ProbeError:
                log_line(label(peer) + " reported an error", !options_.quiet);
                break;
            default:
                log_line(label(peer) + " unknown message type " +
                             std::to_string(static_cast<unsigned>(header.type)),
                         !options_.quiet);
                break;
        }
    }

    void on_hello(PeerHandle peer, std::span<const Byte> payload) {
        probe::Hello hello;
        if (!probe::Hello::decode(payload, false, hello)) {
            send_error(peer, 0, "malformed hello");
            return;
        }
        if (hello.version != probe::kVersion) {
            send_error(peer, 0, "unsupported protocol version");
            log_line(label(peer) + " unsupported protocol version " + std::to_string(hello.version),
                     !options_.quiet);
            return;
        }
        auto& info = peers_[peer.id.value];
        info.name = hello.name;
        log_line(label(peer) + " hello: name=\"" + hello.name + "\" transport=" +
                     (info.transport == Transport::Udp ? "udp" : "tcp") +
                     " from " + info.endpoint.to_string(),
                 !options_.quiet);

        probe::Hello reply;
        reply.version = probe::kVersion;
        reply.features = probe::kFeatureReverse;
        reply.name = options_.name;
        reply.key = node_->public_key();
        reply.has_key = true;
        const auto body = probe::Hello::encode(reply);
        send(peer, probe::Type::HelloAck, 0, 0, body, SendFlags::Reliable | SendFlags::LowLatency,
             probe::kControlChannel);
    }

    bool validate_spec(PeerHandle peer, std::uint32_t test, const probe::StreamSpec& spec) {
        if (spec.size == 0 || spec.size > kMaxStreamBytes) {
            send_error(peer, test, "stream size out of range");
            return false;
        }
        if (spec.count > kMaxStreamCount) {
            send_error(peer, test, "stream count out of range");
            return false;
        }
        if (spec.count == 0 && spec.duration_ms == 0) {
            send_error(peer, test, "stream needs a count or a duration");
            return false;
        }
        return true;
    }

    void on_stream_begin(PeerHandle peer, const probe::Header& header, std::span<const Byte> payload) {
        probe::StreamSpec spec;
        if (!probe::StreamSpec::read(payload.data(), payload.size(), spec)) {
            send_error(peer, header.test, "malformed stream begin");
            return;
        }
        if (!validate_spec(peer, header.test, spec)) return;

        ActiveStream& active = streams_[StreamKey{peer.id.value, header.test}];
        active.state.begin(spec);
        active.before = node_->stats();
        send(peer, probe::Type::StreamReady, 0, header.test, {}, SendFlags::Reliable | SendFlags::LowLatency,
             probe::kControlChannel);
        log_line(label(peer) + " stream " + std::to_string(header.test) + " begin: " +
                     std::to_string(spec.size) + " B x " +
                     (spec.count ? std::to_string(spec.count) : "duration " + std::to_string(spec.duration_ms) + " ms") +
                     ", flags " + std::to_string(spec.flags) + ", pattern " + std::to_string(spec.pattern) +
                     (spec.verify ? ", verified" : ""),
                 !options_.quiet);
    }

    void on_stream_data(PeerHandle peer, const probe::Header& header, std::span<const Byte> payload,
                        const MessageInfo& info) {
        const auto it = streams_.find(StreamKey{peer.id.value, header.test});
        if (it == streams_.end()) {
            ++stray_data_;
            return;
        }
        if (payload.size() < probe::kStreamPrefix) {
            ++it->second.state.corrupt;
            return;
        }
        const std::uint32_t index = zephyr::load_le32(payload.data());
        const std::uint64_t checksum = zephyr::load_le64(payload.data() + 4);
        it->second.state.on_data(index, checksum, payload.subspan(probe::kStreamPrefix), info.compressed, now_ns());
    }

    void on_stream_end(PeerHandle peer, const probe::Header& header) {
        const auto it = streams_.find(StreamKey{peer.id.value, header.test});
        if (it == streams_.end()) return;
        it->second.state.on_end();
        const NodeStats after = node_->stats();
        const probe::StreamReport report = probe::make_report(it->second.state.counters(), it->second.before, after);
        const auto payload = [&] {
            std::vector<Byte> out(probe::kStreamReportSize);
            report.write(out.data());
            return out;
        }();
        send(peer, probe::Type::Report, 0, header.test, payload, SendFlags::Reliable | SendFlags::LowLatency,
             probe::kControlChannel);

        const double span_s = static_cast<double>(report.span_ns) / 1e9;
        const double mib = span_s > 0 ? static_cast<double>(report.bytes) / (1024.0 * 1024.0) / span_s : 0.0;
        log_line(label(peer) + " stream " + std::to_string(header.test) + " report: " +
                     std::to_string(report.unique) + "/" +
                     (report.expected ? std::to_string(report.expected) : "?") + " messages, " +
                     std::to_string(static_cast<double>(report.bytes) / (1024.0 * 1024.0)) + " MiB, " +
                     std::to_string(span_s) + " s (" + std::to_string(mib) + " MiB/s), dup " +
                     std::to_string(report.duplicates) + ", reorder " + std::to_string(report.out_of_order) +
                     ", corrupt " + std::to_string(report.corrupt),
                 !options_.quiet);
        streams_.erase(it);
    }

    void on_reverse_begin(PeerHandle peer, const probe::Header& header, std::span<const Byte> payload,
                          Transport transport) {
        probe::StreamSpec spec;
        if (!probe::StreamSpec::read(payload.data(), payload.size(), spec)) {
            send_error(peer, header.test, "malformed reverse begin");
            return;
        }
        if (!validate_spec(peer, header.test, spec)) return;
        send(peer, probe::Type::StreamReady, 0, header.test, {}, SendFlags::Reliable | SendFlags::LowLatency,
             probe::kControlChannel);
        log_line(label(peer) + " reverse stream " + std::to_string(header.test) + ": " + std::to_string(spec.size) +
                     " B x " +
                     (spec.duration_ms != 0 ? "duration " + std::to_string(spec.duration_ms) + " ms"
                                            : std::to_string(spec.count) + " messages") +
                     (spec.duration_ms != 0 && spec.count != 0 ? ", cap " + std::to_string(spec.count) : ""),
                 !options_.quiet);

        std::lock_guard lock(reverse_mutex_);
        reverse_.emplace_back([this, peer, test = header.test, spec, transport] {
            send_reverse(peer, test, spec, transport);
        });
    }

    void send_reverse(PeerHandle peer, std::uint32_t test, probe::StreamSpec spec, Transport transport) {
        std::vector<Byte> message(probe::kHeaderSize + probe::kStreamPrefix + spec.size);
        probe::write_header(message.data(), probe::Type::StreamData, 0, test,
                            static_cast<std::uint32_t>(probe::kStreamPrefix + spec.size));
        std::span<Byte> data(message.data() + probe::kHeaderSize + probe::kStreamPrefix, spec.size);
        probe::fill_pattern(data, spec.pattern, test);
        const std::uint64_t checksum = spec.verify ? probe::fnv1a(data) : 0;
        const auto flags = static_cast<SendFlags>(spec.flags);
        const bool reliable = transport == Transport::Tcp || has_flag(flags, SendFlags::Reliable);

        const auto deadline = Clock::now() + std::chrono::milliseconds(spec.duration_ms);
        // A reverse stream can carry a duration, a message cap, or both: the first limit reached stops it.
        const auto within_limits = [&](std::uint32_t sent) {
            if (spec.duration_ms != 0 && Clock::now() >= deadline) return false;
            return spec.count == 0 || sent < spec.count;
        };
        std::uint32_t sent = 0;
        while (g_stop == 0 && within_limits(sent)) {
            zephyr::store_le32(message.data() + probe::kHeaderSize, sent);
            zephyr::store_le64(message.data() + probe::kHeaderSize + 4, checksum);
            const auto result = node_->send_to(peer, message, flags, probe::kDataChannel);
            if (!result) {
                if (result.error() == Error::WouldBlock) {
                    std::this_thread::sleep_for(200us);
                    continue;
                }
                log_line(label(peer) + " reverse stream " + std::to_string(test) + " stopped: " +
                             std::string(zephyr::to_string(result.error())),
                         !options_.quiet);
                return;
            }
            ++sent;
        }
        node_->flush();
        if (!reliable) {
            const auto drain = spec.reserved != 0 ? std::chrono::milliseconds(spec.reserved)
                                                  : std::chrono::milliseconds(200);
            std::this_thread::sleep_for(drain);
        }

        std::vector<Byte> end(4);
        zephyr::store_le32(end.data(), sent);
        send(peer, probe::Type::StreamEnd, 0, test, end, SendFlags::Reliable | SendFlags::LowLatency,
             probe::kDataChannel);
        log_line(label(peer) + " reverse stream " + std::to_string(test) + " sent " + std::to_string(sent) +
                     " messages",
                 !options_.quiet);
    }

    void join_reverse() {
        std::vector<std::thread> threads;
        {
            std::lock_guard lock(reverse_mutex_);
            threads.swap(reverse_);
        }
        for (auto& thread : threads) {
            if (thread.joinable()) thread.join();
        }
    }

    Options options_;
    std::unique_ptr<Node> node_;
    std::map<std::uint64_t, PeerInfo> peers_;
    std::map<StreamKey, ActiveStream> streams_;
    std::uint64_t stray_data_ = 0;
    std::mutex reverse_mutex_;
    std::vector<std::thread> reverse_;
};

}  // namespace

int main(int argc, char** argv) {
    std::signal(SIGINT, on_signal);
#ifdef SIGTERM
    std::signal(SIGTERM, on_signal);
#endif

    Options options;
    if (!parse(options, argc, argv)) return 1;

    Server server(std::move(options));
    if (!server.start()) return 1;
    server.run();
    server.stop();
    return 0;
}
