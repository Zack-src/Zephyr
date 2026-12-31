#include "zephyr/peer_relay.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

#include "platform/net.hpp"

namespace zephyr {

namespace {

constexpr Byte kMagic = 0xE7;
constexpr Byte kForward = 1;
constexpr Byte kDeliver = 2;
constexpr Byte kRoute = 3;  // hops left (1), source key, destination key, payload
constexpr std::size_t kHeader = 2 + 32;
constexpr std::size_t kRouteHeader = 3 + 32 + 32;
constexpr std::size_t kMaxDatagram = 1500;

Endpoint loopback(std::uint16_t port) {
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

}  // namespace

struct PeerRelay::Impl {
    struct Route {
        PublicKey peer{};  // the far end of the tunnel
        PeerHandle via;    // the mediator; invalid: whatever next_hop says, for each datagram
        net::Socket socket;
        Endpoint local;
        // Opened by an arriving datagram, on account of the neighbour that brought it: limited, and closed when idle.
        bool incoming = false;
        PeerHandle from;
        std::chrono::steady_clock::time_point used{};
    };

    Impl(Node& n, PeerRelayConfig c) : node(n), config(std::move(c)) {}

    Node& node;
    PeerRelayConfig config;

    mutable std::mutex mutex;  // guards routes, windows, stats
    std::vector<std::shared_ptr<Route>> routes;
    struct Window {
        std::chrono::steady_clock::time_point start{};
        std::size_t count = 0;
    };
    std::map<PeerHandle, Window> windows;
    PeerRelayStats counters;

    net::Socket wake_rx;
    net::Socket wake_tx;
    Endpoint wake_target;
    std::thread thread;
    std::atomic<bool> running{false};

    Result<void> start() {
        auto rx = net::open_udp(false);
        if (!rx) return rx.error();
        auto tx = net::open_udp(false);
        if (!tx) return tx.error();
        wake_rx = std::move(rx.value());
        wake_tx = std::move(tx.value());
        if (auto r = net::set_nonblocking(wake_rx); !r) return r;
        if (auto r = net::bind(wake_rx, loopback(0)); !r) return r;
        const auto port = net::local_port(wake_rx);
        if (!port) return port.error();
        wake_target = loopback(port.value());
        running = true;
        thread = std::thread([this] { run(); });
        return {};
    }

    void stop() {
        if (!running.exchange(false)) return;
        wake();
        if (thread.joinable()) thread.join();
        std::lock_guard lock(mutex);
        routes.clear();
    }

    void wake() {
        const Byte byte = 0;
        (void)net::send_to(wake_tx, &byte, 1, wake_target);
    }

    std::shared_ptr<Route> find(const PublicKey& peer, PeerHandle via) const {
        for (const auto& route : routes) {
            if (route->peer == peer && route->via == via) return route;
        }
        return nullptr;
    }

    // mutex held
    Result<std::shared_ptr<Route>> make(const PublicKey& peer, PeerHandle via) {
        if (routes.size() >= config.max_tunnels) return Error::WouldBlock;
        auto opened = net::open_udp(false);
        if (!opened) return opened.error();
        auto route = std::make_shared<Route>();
        route->peer = peer;
        route->via = via;
        route->used = std::chrono::steady_clock::now();
        route->socket = std::move(opened.value());
        if (auto r = net::set_nonblocking(route->socket); !r) return r.error();
        if (auto r = net::bind(route->socket, loopback(0)); !r) return r.error();
        const auto port = net::local_port(route->socket);
        if (!port) return port.error();
        route->local = loopback(port.value());
        node.set_indirect(route->local);
        routes.push_back(route);
        wake();  // the loop polls the new socket from now on
        return route;
    }

    // mutex held
    template <typename Match>
    void drop(const Match& match) {
        std::erase_if(routes, [&](const auto& route) {
            if (!match(*route)) return false;
            node.set_indirect(route->local, false);
            return true;
        });
    }

    static std::vector<Byte> frame(Byte kind, const PublicKey& key, const Byte* data, std::size_t size) {
        std::vector<Byte> out(kHeader + size);
        out[0] = kMagic;
        out[1] = kind;
        std::memcpy(out.data() + 2, key.data(), key.size());
        if (size != 0) std::memcpy(out.data() + kHeader, data, size);
        return out;
    }

    // The established peer of this node that holds `key`.
    std::optional<PeerHandle> peer_with(const PublicKey& key) const {
        for (const PeerHandle peer : node.peers()) {
            const auto identity = node.peer_identity(peer);
            if (identity && identity.value() == key) return peer;
        }
        return std::nullopt;
    }

    bool within_rate(PeerHandle source) {
        if (config.max_forward_per_second == 0) return true;
        const auto now = std::chrono::steady_clock::now();
        std::lock_guard lock(mutex);
        Window& window = windows[source];
        if (now - window.start >= std::chrono::seconds(1)) {
            window.start = now;
            window.count = 0;
        }
        return ++window.count <= config.max_forward_per_second;
    }

    void count(std::uint64_t PeerRelayStats::*field, std::uint64_t amount = 1) {
        std::lock_guard lock(mutex);
        counters.*field += amount;
    }

    // The application's two questions. One that throws answers "no": it must not end a thread of this library.
    bool allows(const PublicKey& source, const PublicKey& destination) const {
        if (!config.may_forward) return true;
        try {
            return config.may_forward(source, destination);
        } catch (...) {
            return false;
        }
    }

    std::optional<PeerHandle> hop_to(const PublicKey& destination) const {
        if (!config.next_hop) return std::nullopt;
        try {
            return config.next_hop(destination);
        } catch (...) {
            return std::nullopt;
        }
    }

    bool handle(PeerHandle from, std::span<const Byte> data) {
        if (data.size() < 2 || data[0] != kMagic) return false;
        if (data[1] == kRoute) {
            route(from, data);
            return true;
        }
        if (data.size() < kHeader || data.size() > kHeader + kMaxDatagram) {
            count(&PeerRelayStats::dropped);
            return true;
        }
        PublicKey key{};
        std::memcpy(key.data(), data.data() + 2, key.size());
        const Byte* payload = data.data() + kHeader;
        const std::size_t size = data.size() - kHeader;
        if (data[1] == kForward) {
            forward(from, key, payload, size);
        } else if (data[1] == kDeliver) {
            if (config.next_hop && !allows(key, node.public_key())) {
                count(&PeerRelayStats::refused);
            } else {
                deliver(from, from, key, payload, size);
            }
        } else {
            count(&PeerRelayStats::dropped);
        }
        return true;
    }

    static std::vector<Byte> route_frame(Byte hops, const PublicKey& source, const PublicKey& destination, const Byte* data,
                                         std::size_t size) {
        std::vector<Byte> out(kRouteHeader + size);
        out[0] = kMagic;
        out[1] = kRoute;
        out[2] = hops;
        std::memcpy(out.data() + 3, source.data(), source.size());
        std::memcpy(out.data() + 35, destination.data(), destination.size());
        if (size != 0) std::memcpy(out.data() + kRouteHeader, data, size);
        return out;
    }

    // A datagram on its way over several nodes: for this one, or for the next. Its source is what the nodes before say; a
    // false one leads nowhere, since the session inside is pinned to the key it names.
    void route(PeerHandle from, std::span<const Byte> data) {
        if (data.size() <= kRouteHeader || data.size() > kRouteHeader + kMaxDatagram || !config.next_hop) {
            return count(&PeerRelayStats::dropped);
        }
        PublicKey source{};
        PublicKey destination{};
        std::memcpy(source.data(), data.data() + 3, source.size());
        std::memcpy(destination.data(), data.data() + 35, destination.size());
        if (source == node.public_key() || source == destination ||
            !allows(source, destination)) {
            return count(&PeerRelayStats::refused);
        }
        const Byte* payload = data.data() + kRouteHeader;
        const std::size_t size = data.size() - kRouteHeader;
        if (destination == node.public_key()) return deliver(PeerHandle{}, from, source, payload, size);
        if (!config.allow_forwarding || data[2] <= 1 || !within_rate(from)) return count(&PeerRelayStats::refused);
        const auto next = hop_to(destination);
        if (!next || *next == from) return count(&PeerRelayStats::refused);
        const auto out = route_frame(static_cast<Byte>(data[2] - 1), source, destination, payload, size);
        if (node.send_to(*next, out, SendFlags::None, config.channel)) {
            std::lock_guard lock(mutex);
            ++counters.forwarded;
            counters.forwarded_bytes += size;
        } else {
            count(&PeerRelayStats::dropped);
        }
    }

    void forward(PeerHandle from, const PublicKey& destination, const Byte* payload, std::size_t size) {
        const auto source = node.peer_identity(from);
        if (!config.allow_forwarding || !source || size == 0 || destination == source.value() ||
            !allows(source.value(), destination)) {
            return count(&PeerRelayStats::refused);
        }
        const auto target = peer_with(destination);
        if (!target || *target == from || !within_rate(from)) return count(&PeerRelayStats::refused);
        // The source of the datagram is the identity of the session it came in on, whatever the sender wrote.
        const auto out = frame(kDeliver, source.value(), payload, size);
        if (node.send_to(*target, out, SendFlags::None, config.channel)) {
            std::lock_guard lock(mutex);
            ++counters.forwarded;
            counters.forwarded_bytes += size;
        } else {
            count(&PeerRelayStats::dropped);
        }
    }

    void deliver(PeerHandle via, PeerHandle from, const PublicKey& source, const Byte* payload, std::size_t size) {
        if (size == 0) return count(&PeerRelayStats::dropped);
        std::shared_ptr<Route> route;
        {
            std::lock_guard lock(mutex);
            route = find(source, via);
            if (!route) {
                const auto held = std::count_if(routes.begin(), routes.end(), [&](const auto& other) {
                    return other->incoming && other->from == from;
                });
                if (!config.accept_tunnels || (config.max_tunnels_per_peer != 0 &&
                                               static_cast<std::size_t>(held) >= config.max_tunnels_per_peer)) {
                    ++counters.dropped;
                    return;
                }
                auto made = make(source, via);
                if (!made) {
                    ++counters.dropped;
                    return;
                }
                route = made.value();
                route->incoming = true;
                route->from = from;
            }
            route->used = std::chrono::steady_clock::now();
            ++counters.received_through;
        }
        // To the node from the route's own address: the node sees a UDP peer at that loopback endpoint.
        (void)net::send_to(route->socket, payload, size, loopback(node.port()));
    }

    void run() {
        std::vector<Byte> buffer(2048);
        std::vector<net::PollFd> fds;
        std::vector<std::shared_ptr<Route>> polled;
        while (running.load()) {
            fds.clear();
            polled.clear();
            fds.push_back(net::make_poll(wake_rx, POLLIN));
            {
                std::lock_guard lock(mutex);
                if (config.tunnel_idle_timeout.count() > 0) {
                    const auto now = std::chrono::steady_clock::now();
                    drop([&](const auto& route) { return route.incoming && now - route.used > config.tunnel_idle_timeout; });
                }
                polled = routes;
            }
            for (const auto& route : polled) fds.push_back(net::make_poll(route->socket, POLLIN));
            (void)net::poll(fds.data(), fds.size(), 1'000'000);
            if (!running.load()) break;

            for (int i = 0; i < 64; ++i) {  // the wake bytes
                Endpoint from;
                if (net::recv_from(wake_rx, buffer.data(), buffer.size(), from).status != net::IoStatus::Ok) break;
            }
            if (polled.empty()) continue;  // no tunnel yet: the node may not even be started (its port is not set)
            const Endpoint node_endpoint = loopback(node.port());
            for (const auto& route : polled) {
                for (int n = 0; n < 256; ++n) {
                    Endpoint from;
                    const auto got = net::recv_from(route->socket, buffer.data(), buffer.size(), from);
                    if (got.status != net::IoStatus::Ok) break;
                    if (!(from == node_endpoint) || got.bytes == 0 || got.bytes > kMaxDatagram) continue;
                    {
                        std::lock_guard lock(mutex);
                        route->used = std::chrono::steady_clock::now();
                    }
                    if (!route->via.valid()) {
                        const auto next = hop_to(route->peer);
                        if (!next) continue;
                        const auto out = route_frame(config.max_hops, node.public_key(), route->peer, buffer.data(), got.bytes);
                        if (node.send_to(*next, out, SendFlags::None, config.channel)) count(&PeerRelayStats::sent_through);
                        continue;
                    }
                    const auto out = frame(kForward, route->peer, buffer.data(), got.bytes);
                    if (node.send_to(route->via, out, SendFlags::None, config.channel)) count(&PeerRelayStats::sent_through);
                }
            }
        }
    }
};

PeerRelay::PeerRelay(Node& node, PeerRelayConfig config) : impl_(std::make_unique<Impl>(node, std::move(config))) {
    (void)impl_->start();
}

PeerRelay::~PeerRelay() { impl_->stop(); }

bool PeerRelay::handle(PeerHandle from, std::span<const std::uint8_t> data, const MessageInfo& info) {
    if (info.channel != impl_->config.channel) return false;
    return impl_->handle(from, data);
}

Result<PeerHandle> PeerRelay::connect(PeerHandle via, const PublicKey& target, const ConnectOptions& options) {
    if (!impl_->running.load()) return Error::NotRunning;
    if (target == impl_->node.public_key()) return Error::InvalidArgument;
    if (const auto identity = impl_->node.peer_identity(via); !identity) return identity.error();
    Endpoint local;
    {
        std::lock_guard lock(impl_->mutex);
        auto route = impl_->find(target, via);
        if (!route) {
            auto made = impl_->make(target, via);
            if (!made) return made.error();
            route = made.value();
        }
        local = route->local;
    }
    ConnectOptions through = options;
    through.transport = Transport::Udp;
    through.hole_punch = true;  // both ends handshake at the same time
    through.expected_key = target;
    return impl_->node.connect(local, through);
}

Result<PeerHandle> PeerRelay::connect(const PublicKey& target, const ConnectOptions& options) {
    if (!impl_->running.load()) return Error::NotRunning;
    if (!impl_->config.next_hop || target == impl_->node.public_key()) return Error::InvalidArgument;
    Endpoint local;
    {
        std::lock_guard lock(impl_->mutex);
        auto route = impl_->find(target, PeerHandle{});
        if (!route) {
            auto made = impl_->make(target, PeerHandle{});
            if (!made) return made.error();
            route = made.value();
        }
        local = route->local;
    }
    ConnectOptions through = options;
    through.transport = Transport::Udp;
    through.hole_punch = true;
    through.expected_key = target;
    return impl_->node.connect(local, through);
}

void PeerRelay::forget(const PublicKey& target) {
    std::lock_guard lock(impl_->mutex);
    impl_->drop([&](const auto& route) { return !route.via.valid() && route.peer == target; });
}

bool PeerRelay::owns(const Endpoint& endpoint) const {
    std::lock_guard lock(impl_->mutex);
    return std::any_of(impl_->routes.begin(), impl_->routes.end(), [&](const auto& route) { return route->local == endpoint; });
}

Result<Endpoint> PeerRelay::endpoint_for(PeerHandle via, const PublicKey& target) {
    if (!impl_->running.load()) return Error::NotRunning;
    if (target == impl_->node.public_key()) return Error::InvalidArgument;
    if (const auto identity = impl_->node.peer_identity(via); !identity) return identity.error();
    std::lock_guard lock(impl_->mutex);
    auto route = impl_->find(target, via);
    if (!route) {
        auto made = impl_->make(target, via);
        if (!made) return made.error();
        route = made.value();
    }
    return route->local;
}

bool PeerRelay::is_tunneled(PeerHandle peer) const { return via(peer).has_value(); }

std::optional<PeerHandle> PeerRelay::via(PeerHandle peer) const {
    const auto remote = impl_->node.remote_endpoint(peer);
    if (!remote) return std::nullopt;
    std::lock_guard lock(impl_->mutex);
    for (const auto& route : impl_->routes) {
        if (route->local == remote.value()) return route->via;
    }
    return std::nullopt;
}

void PeerRelay::peer_gone(PeerHandle peer) {
    std::lock_guard lock(impl_->mutex);
    impl_->drop([&](const auto& route) { return route.via == peer; });
    impl_->windows.erase(peer);
}

PeerRelayStats PeerRelay::stats() const {
    std::lock_guard lock(impl_->mutex);
    PeerRelayStats out = impl_->counters;
    out.tunnels = impl_->routes.size();
    return out;
}

}  // namespace zephyr
