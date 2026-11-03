#include "zephyr/stun_server.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <thread>
#include <unordered_map>

#include "platform/net.hpp"
#include "source_key.hpp"

namespace zephyr {

namespace {

using Clock = StunServer::Clock;

constexpr std::uint32_t kCookie = 0x2112A442;
constexpr std::uint16_t kBindingRequest = 0x0001;
constexpr std::uint16_t kBindingSuccess = 0x0101;
constexpr std::uint16_t kXorMappedAddress = 0x0020;
constexpr std::size_t kHeader = 20;

std::uint32_t ip_of(const Endpoint& endpoint) { return source_key(endpoint); }

void put16(std::vector<Byte>& out, std::uint16_t value) {
    out.push_back(static_cast<Byte>(value >> 8));
    out.push_back(static_cast<Byte>(value));
}

void put32(std::vector<Byte>& out, std::uint32_t value) {
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<Byte>(value >> shift));
}

struct Source {
    double tokens = 0.0;
    Clock::time_point last{};
};

}  // namespace

struct StunServer::Impl {
    explicit Impl(StunConfig c) : config(c) {
        if (config.rate_per_second <= 0.0) config.rate_per_second = 1.0;
        if (config.burst < 1.0) config.burst = 1.0;
    }

    StunConfig config;
    StunStats stats;
    Clock::time_point last_sweep{};
    std::unordered_map<std::uint32_t, Source> sources;

    bool admit(std::uint32_t ip, Clock::time_point now) {
        if (now - last_sweep >= std::chrono::seconds(5)) {
            last_sweep = now;
            const double refill = config.burst / config.rate_per_second;
            std::erase_if(sources, [&](const auto& entry) {
                return std::chrono::duration<double>(now - entry.second.last).count() >= refill;
            });
        }
        auto found = sources.find(ip);
        if (found == sources.end()) {
            if (sources.size() >= config.max_sources) return false;
            found = sources.emplace(ip, Source{config.burst, now}).first;
        }
        Source& source = found->second;
        const double elapsed = std::chrono::duration<double>(now - source.last).count();
        if (elapsed > 0.0) source.tokens = std::min(config.burst, source.tokens + elapsed * config.rate_per_second);
        source.last = now;
        if (source.tokens < 1.0) return false;
        source.tokens -= 1.0;
        return true;
    }
};

StunServer::StunServer(StunConfig config) : impl_(std::make_unique<Impl>(config)) {}
StunServer::~StunServer() = default;

std::vector<Byte> StunServer::handle(BufferView datagram, const Endpoint& from, Clock::time_point now) {
    Impl& self = *impl_;
    ++self.stats.received;
    if (!self.admit(ip_of(from), now)) {
        ++self.stats.rate_limited;
        return {};
    }
    const Byte* in = datagram.data();
    const std::size_t size = datagram.size();
    const auto be16 = [&](std::size_t at) { return static_cast<std::uint16_t>((in[at] << 8) | in[at + 1]); };
    const auto be32 = [&](std::size_t at) {
        return (static_cast<std::uint32_t>(in[at]) << 24) | (static_cast<std::uint32_t>(in[at + 1]) << 16) |
               (static_cast<std::uint32_t>(in[at + 2]) << 8) | in[at + 3];
    };
    // A Binding request: the two top bits are zero, the magic cookie is there and the length matches the datagram.
    if (size < kHeader || (in[0] & 0xC0) != 0 || be16(0) != kBindingRequest || be32(4) != kCookie ||
        be16(2) % 4 != 0 || be16(2) != size - kHeader) {
        ++self.stats.malformed;
        return {};
    }

    std::vector<Byte> out;
    out.reserve(44);
    put16(out, kBindingSuccess);
    put16(out, from.v6 ? 24 : 12);  // one attribute: 4 header bytes + 8 (IPv4) or 20 (IPv6)
    put32(out, kCookie);
    out.insert(out.end(), in + 8, in + 20);  // the transaction id, echoed
    put16(out, kXorMappedAddress);
    put16(out, from.v6 ? 20 : 8);
    out.push_back(0);
    out.push_back(from.v6 ? 0x02 : 0x01);
    put16(out, static_cast<std::uint16_t>(from.port ^ (kCookie >> 16)));
    if (from.v6) {
        // XOR-ed with the magic cookie followed by the transaction id (RFC 5389, 15.2).
        std::array<Byte, 16> mask{};
        for (int i = 0; i < 4; ++i) mask[static_cast<std::size_t>(i)] = static_cast<Byte>(kCookie >> (24 - 8 * i));
        std::memcpy(mask.data() + 4, in + 8, 12);
        for (std::size_t i = 0; i < 16; ++i) out.push_back(static_cast<Byte>(from.address6[i] ^ mask[i]));
    } else {
        put32(out, ip_of(from) ^ kCookie);
    }
    ++self.stats.answered;
    return out;
}

std::size_t StunServer::state_entries() const noexcept { return impl_->sources.size(); }
const StunStats& StunServer::stats() const noexcept { return impl_->stats; }

// --- StunService ------------------------------------------------------------------------------------------------------

struct StunService::Impl {
    explicit Impl(StunConfig config) : server(config) {}

    mutable std::mutex mutex;  // guards server
    StunServer server;
    net::Socket socket;
    std::thread thread;
    std::atomic<bool> running{false};
    std::uint16_t port = 0;

    void run() {
        std::vector<Byte> buffer(2048);
        while (running.load()) {
            net::PollFd fd = net::make_poll(socket, POLLIN);
            const int ready = net::poll(&fd, 1, 100'000);
            if (ready <= 0) continue;
            for (int i = 0; i < 256; ++i) {
                Endpoint from;
                const auto got = net::recv_from(socket, buffer.data(), buffer.size(), from);
                if (got.status != net::IoStatus::Ok) break;
                std::vector<Byte> response;
                {
                    std::lock_guard lock(mutex);
                    response = server.handle(BufferView(buffer.data(), got.bytes), from, StunServer::Clock::now());
                }
                if (!response.empty()) (void)net::send_to(socket, response.data(), response.size(), from);
            }
        }
    }
};

StunService::StunService(StunConfig config) : impl_(std::make_unique<Impl>(config)) {}

StunService::~StunService() { stop(); }

Result<void> StunService::start(std::uint16_t port, const std::string& bind_address) {
    if (impl_->running.load()) return Error::AlreadyRunning;
    auto base = Endpoint::parse(Endpoint::join(bind_address, port));
    if (!base) return Error::InvalidArgument;
    auto opened = net::open_udp(base->v6);  // a bind address of "::" makes a dual-stack socket
    if (!opened) return opened.error();
    net::Socket socket = std::move(opened.value());
    if (auto r = net::set_exclusive_address(socket); !r) return r;
    if (auto r = net::set_nonblocking(socket); !r) return r;
    if (auto r = net::bind(socket, *base); !r) return r;
    const auto bound = net::local_port(socket);
    if (!bound) return bound.error();
    impl_->socket = std::move(socket);
    impl_->port = bound.value();
    impl_->running = true;
    impl_->thread = std::thread([this] { impl_->run(); });
    return {};
}

void StunService::stop() {
    if (!impl_->running.exchange(false)) return;
    if (impl_->thread.joinable()) impl_->thread.join();
    impl_->socket.reset();
}

std::uint16_t StunService::port() const noexcept { return impl_->port; }

StunStats StunService::stats() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->server.stats();
}

}  // namespace zephyr
