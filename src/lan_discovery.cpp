#include "zephyr/lan_discovery.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <mutex>
#include <thread>

#include "platform/net.hpp"

namespace zephyr {

namespace {

using Clock = std::chrono::steady_clock;

constexpr Byte kMagic[4] = {'Z', 'L', 'D', 1};
constexpr Byte kAnnounce = 1;
constexpr Byte kQuery = 2;
constexpr std::size_t kMaxName = 32;
constexpr std::size_t kFixed = 4 + 1 + 32 + 2 + 1;  // magic, type, key, port, name length
constexpr std::size_t kRepliesPerSecond = 20;

std::vector<Byte> encode(Byte type, const PublicKey& key, std::uint16_t port, const std::string& name) {
    std::vector<Byte> out;
    out.reserve(kFixed + kMaxName);
    out.insert(out.end(), std::begin(kMagic), std::end(kMagic));
    out.push_back(type);
    out.insert(out.end(), key.begin(), key.end());
    out.push_back(static_cast<Byte>(port >> 8));
    out.push_back(static_cast<Byte>(port));
    const std::size_t length = std::min(name.size(), kMaxName);
    out.push_back(static_cast<Byte>(length));
    out.insert(out.end(), name.begin(), name.begin() + static_cast<std::ptrdiff_t>(length));
    return out;
}

}  // namespace

struct LanDiscovery::Impl {
    Impl(const PublicKey& k, std::uint16_t p, LanDiscoveryConfig c) : key(k), node_port(p), config(std::move(c)) {
        if (config.name.size() > kMaxName) config.name.resize(kMaxName);
    }

    const PublicKey key;
    const std::uint16_t node_port;
    LanDiscoveryConfig config;

    net::Socket socket;
    std::thread thread;
    std::atomic<bool> running{false};
    std::atomic<bool> announce_now{false};
    std::uint16_t bound_port = 0;

    mutable std::mutex mutex;  // guards peers, stats, callback
    std::vector<LanPeer> peers;
    LanDiscoveryStats stats;
    FoundCallback callback;

    void send_to_all(const std::vector<Byte>& packet) {
        if (config.destinations.empty()) {
            Endpoint all;
            all.address = {255, 255, 255, 255};
            all.port = bound_port;
            (void)net::send_to(socket, packet.data(), packet.size(), all);
        } else {
            for (const Endpoint& destination : config.destinations) {
                (void)net::send_to(socket, packet.data(), packet.size(), destination);
            }
        }
    }

    void announce(bool with_query) {
        const auto packet = encode(kAnnounce, key, node_port, config.name);
        send_to_all(packet);
        std::size_t sent = 1;
        if (with_query) {
            send_to_all(encode(kQuery, key, node_port, config.name));
            ++sent;
        }
        std::lock_guard lock(mutex);
        stats.announcements_sent += sent;
    }

    void expire(Clock::time_point now) {
        std::lock_guard lock(mutex);
        std::erase_if(peers, [&](const LanPeer& peer) { return now - peer.last_seen > config.peer_ttl; });
    }

    void handle(const Byte* data, std::size_t size, const Endpoint& from, Clock::time_point now,
                std::size_t& replies) {
        if (size < kFixed || std::memcmp(data, kMagic, sizeof(kMagic)) != 0) {
            std::lock_guard lock(mutex);
            ++stats.malformed;
            return;
        }
        const Byte type = data[4];
        PublicKey peer_key{};
        std::memcpy(peer_key.data(), data + 5, peer_key.size());
        const std::uint16_t port = static_cast<std::uint16_t>((data[37] << 8) | data[38]);
        const std::size_t name_length = data[39];
        if ((type != kAnnounce && type != kQuery) || name_length > kMaxName || size != kFixed + name_length ||
            port == 0 || from.v6) {
            std::lock_guard lock(mutex);
            ++stats.malformed;
            return;
        }
        if (peer_key == key) return;  // this node's own broadcast
        const std::string name(reinterpret_cast<const char*>(data + kFixed), name_length);

        if (type == kQuery) {
            {
                std::lock_guard lock(mutex);
                ++stats.queries_received;
            }
            // Answer the asker alone, not the whole network, and not more often than a few times per second.
            if (replies < kRepliesPerSecond) {
                ++replies;
                const auto packet = encode(kAnnounce, key, node_port, config.name);
                (void)net::send_to(socket, packet.data(), packet.size(), from);
                std::lock_guard lock(mutex);
                ++stats.announcements_sent;
            }
            return;
        }

        LanPeer found;
        found.key = peer_key;
        found.endpoint = from;
        found.endpoint.port = port;
        found.name = name;
        found.last_seen = now;
        bool is_new = false;
        FoundCallback notify;
        {
            std::lock_guard lock(mutex);
            ++stats.announcements_received;
            auto it = std::find_if(peers.begin(), peers.end(), [&](const LanPeer& p) { return p.key == peer_key; });
            if (it != peers.end()) {
                *it = found;  // the address or the name may have changed
            } else if (peers.size() >= config.max_peers) {
                ++stats.dropped;
                return;
            } else {
                peers.push_back(found);
                is_new = true;
            }
            notify = callback;
        }
        if (is_new && notify) {
            try {
                notify(found);
            } catch (...) {  // the application's: it must not end this thread
            }
        }
    }

    void run() {
        std::vector<Byte> buffer(512);
        auto next_announce = Clock::now();
        auto window = Clock::now();
        std::size_t datagrams = 0;
        std::size_t replies = 0;
        bool first = true;
        while (running.load()) {
            net::PollFd fd = net::make_poll(socket, POLLIN);
            (void)net::poll(&fd, 1, 50'000);
            const auto now = Clock::now();
            if (now - window >= std::chrono::seconds(1)) {
                window = now;
                datagrams = 0;
                replies = 0;
            }
            for (int i = 0; i < 256; ++i) {
                Endpoint from;
                const auto got = net::recv_from(socket, buffer.data(), buffer.size(), from);
                if (got.status != net::IoStatus::Ok) break;
                if (++datagrams > config.max_datagrams_per_second) {
                    std::lock_guard lock(mutex);
                    ++stats.dropped;
                    continue;
                }
                handle(buffer.data(), got.bytes, from, now, replies);
            }
            const bool asked = announce_now.exchange(false);
            if (now >= next_announce || asked) {
                // The first announcement, and the ones asked for, also ask the others to announce: a node that just
                // joined hears the network at once instead of waiting for a period.
                announce(first || asked);
                first = false;
                if (!asked) next_announce = now + config.interval;
            }
            expire(now);
        }
    }
};

LanDiscovery::LanDiscovery(const PublicKey& own_key, std::uint16_t node_port, LanDiscoveryConfig config)
    : impl_(std::make_unique<Impl>(own_key, node_port, std::move(config))) {}

LanDiscovery::~LanDiscovery() { stop(); }

void LanDiscovery::on_found(FoundCallback callback) {
    std::lock_guard lock(impl_->mutex);
    impl_->callback = std::move(callback);
}

Result<void> LanDiscovery::start() {
    if (impl_->running.load()) return Error::AlreadyRunning;
    if (impl_->node_port == 0) return Error::InvalidArgument;
    auto base = Endpoint::parse(Endpoint::join(impl_->config.bind_address, impl_->config.port));
    if (!base || base->v6) return Error::InvalidArgument;
    auto opened = net::open_udp(false);
    if (!opened) return opened.error();
    net::Socket socket = std::move(opened.value());
    // Several programs of one machine (and of one network) share the discovery port.
    if (auto r = net::set_shared_address(socket); !r) return r;
    if (auto r = net::set_broadcast(socket); !r) return r;
    if (auto r = net::set_nonblocking(socket); !r) return r;
    if (auto r = net::bind(socket, *base); !r) return r;
    const auto bound = net::local_port(socket);
    if (!bound) return bound.error();
    impl_->socket = std::move(socket);
    impl_->bound_port = bound.value();
    impl_->running = true;
    impl_->thread = std::thread([this] { impl_->run(); });
    return {};
}

void LanDiscovery::stop() {
    if (!impl_->running.exchange(false)) return;
    if (impl_->thread.joinable()) impl_->thread.join();
    impl_->socket.reset();
    std::lock_guard lock(impl_->mutex);
    impl_->peers.clear();
}

bool LanDiscovery::running() const noexcept { return impl_->running.load(); }
std::uint16_t LanDiscovery::port() const noexcept { return impl_->bound_port; }

std::vector<LanPeer> LanDiscovery::peers() const {
    const auto now = Clock::now();
    std::vector<LanPeer> out;
    {
        std::lock_guard lock(impl_->mutex);
        for (const LanPeer& peer : impl_->peers) {
            if (now - peer.last_seen <= impl_->config.peer_ttl) out.push_back(peer);
        }
    }
    std::sort(out.begin(), out.end(), [](const LanPeer& a, const LanPeer& b) { return a.last_seen > b.last_seen; });
    return out;
}

LanDiscoveryStats LanDiscovery::stats() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->stats;
}

void LanDiscovery::query() { impl_->announce_now = true; }

}  // namespace zephyr
