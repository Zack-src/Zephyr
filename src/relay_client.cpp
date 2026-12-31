#include "relay_client.hpp"

#include <algorithm>

namespace zephyr {

namespace wire = relay_wire;

namespace {

constexpr auto kRefresh = std::chrono::seconds(10);
constexpr auto kRetry = std::chrono::milliseconds(200);

Endpoint loopback(std::uint16_t port, bool v6 = false) {
    if (v6) {
        std::array<Byte, 16> address{};
        address[15] = 1;
        return Endpoint::from_ipv6(address, port);
    }
    Endpoint endpoint;
    endpoint.address = {127, 0, 0, 1};
    endpoint.port = port;
    return endpoint;
}

}  // namespace

RelayClient::RelayClient(const Identity& identity, const Endpoint& relay, std::uint16_t node_port, bool accept_incoming,
                         bool node_v6)
    : identity_(identity), relay_(relay), node_(loopback(node_port, node_v6)), accept_incoming_(accept_incoming) {}

RelayClient::~RelayClient() { stop(); }

Result<void> RelayClient::start(std::chrono::milliseconds timeout) {
    if (running_.load()) return Error::AlreadyRunning;
    // The socket that reaches the relay is of the relay's family (an IPv6 relay needs an IPv6 socket).
    auto opened = net::open_udp(relay_.v6);
    if (!opened) return opened.error();
    net::Socket socket = std::move(opened.value());
    if (auto r = net::set_nonblocking(socket); !r) return r;
    Endpoint any = relay_.v6 ? Endpoint::from_ipv6({}, 0) : Endpoint{};  // port 0, any address
    if (auto r = net::bind(socket, any); !r) return r;
    const auto port = net::local_port(socket);
    if (!port) return port.error();
    socket_ = std::move(socket);
    wake_target_ = loopback(port.value(), relay_.v6);
    next_register_ = std::chrono::steady_clock::now();
    running_ = true;
    thread_ = std::thread([this] { run(); });

    std::unique_lock lock(mutex_);
    if (!registered_cv_.wait_for(lock, timeout, [&] { return registered_; })) {
        lock.unlock();
        stop();
        return Error::Timeout;
    }
    return {};
}

void RelayClient::stop() {
    if (!running_.exchange(false)) return;
    wake();
    if (thread_.joinable()) thread_.join();
    std::lock_guard lock(mutex_);
    routes_.clear();
    socket_.reset();
}

void RelayClient::wake() {
    const Byte byte = 0;
    (void)net::send_to(socket_, &byte, 1, wake_target_);
}

Result<Endpoint> RelayClient::route(const PublicKey& peer) {
    if (!running_.load()) return Error::NotRunning;
    std::lock_guard lock(mutex_);
    for (const auto& route : routes_) {
        if (route->peer == peer) return route->local;
    }
    auto made = make_route(peer);
    if (!made) return made.error();
    return made.value()->local;
}

bool RelayClient::is_route(const Endpoint& endpoint) const {
    std::lock_guard lock(mutex_);
    return std::any_of(routes_.begin(), routes_.end(), [&](const auto& route) { return route->local == endpoint; });
}

Result<RelayClient::Route*> RelayClient::make_route(const PublicKey& peer) {
    if (routes_.size() >= max_routes_) return Error::WouldBlock;
    auto opened = net::open_udp(node_.v6);  // the routes talk to the node on loopback, in its family
    if (!opened) return opened.error();
    auto route = std::make_unique<Route>();
    route->peer = peer;
    route->socket = std::move(opened.value());
    if (auto r = net::set_nonblocking(route->socket); !r) return r.error();
    if (auto r = net::bind(route->socket, loopback(0, node_.v6)); !r) return r.error();
    const auto port = net::local_port(route->socket);
    if (!port) return port.error();
    route->local = loopback(port.value(), node_.v6);
    routes_.push_back(std::move(route));
    wake();  // the loop polls the new socket from now on
    return routes_.back().get();
}

// Anybody registered at the relay can make a listening node open a route. Once they are all taken, those whose session
// must be over by now make room; otherwise the node could never be reached by a new peer again.
void RelayClient::drop_silent_routes() {
    if (routes_.size() < max_routes_) return;
    const auto now = std::chrono::steady_clock::now();
    std::erase_if(routes_, [&](const auto& route) { return now - route->used > route_silence_; });
}

void RelayClient::send_register() {
    last_register_ = std::chrono::steady_clock::now();
    const auto packet = wire::encode_register(identity_, cookie_, relay_);
    (void)net::send_to(socket_, packet.data(), packet.size(), relay_);
}

void RelayClient::handle_relay(const Byte* data, std::size_t size) {
    if (!wire::is_relay(data, size)) return;
    switch (wire::kind_of(data)) {
        case wire::Kind::Challenge: {
            if (size != wire::kHeader + wire::kCookieSize) return;
            std::memcpy(cookie_.data(), data + wire::kHeader, cookie_.size());
            send_register();  // again, with the cookie
            return;
        }
        case wire::Kind::Registered: {
            {
                std::lock_guard lock(mutex_);
                registered_ = true;
            }
            registered_cv_.notify_all();
            next_register_ = std::chrono::steady_clock::now() + kRefresh;
            return;
        }
        case wire::Kind::Unregistered: {
            // The relay does not know this address any more: the node moved to another network, or the registration
            // expired. Register again now, not at the next refresh (the retry delay bounds how often).
            if (size != wire::kHeader) return;
            const auto now = std::chrono::steady_clock::now();
            if (now - last_register_ >= kRetry) {
                next_register_ = now;
            }
            return;
        }
        case wire::Kind::Data: {
            if (size <= wire::kDataHeader) return;
            PublicKey source{};
            std::memcpy(source.data(), data + wire::kHeader, source.size());
            std::lock_guard lock(mutex_);
            Route* route = nullptr;
            for (const auto& candidate : routes_) {
                if (candidate->peer == source) route = candidate.get();
            }
            if (route == nullptr) {
                if (!accept_incoming_.load()) return;
                auto made = make_route(source);
                if (!made) return;
                route = made.value();
            }
            route->used = std::chrono::steady_clock::now();
            (void)net::send_to(route->socket, data + wire::kDataHeader, size - wire::kDataHeader, node_);
            ++in_;
            return;
        }
        default: return;
    }
}

void RelayClient::run() {
    std::vector<Byte> buffer(2048);
    std::vector<net::PollFd> fds;
    std::vector<Route*> polled;
    while (running_.load()) {
        fds.clear();
        polled.clear();
        fds.push_back(net::make_poll(socket_, POLLIN));
        {
            std::lock_guard lock(mutex_);
            drop_silent_routes();  // here, where no pointer to a route is held
            for (const auto& route : routes_) {
                fds.push_back(net::make_poll(route->socket, POLLIN));
                polled.push_back(route.get());
            }
        }
        // Until registered, retry quickly; then refresh every kRefresh (it also keeps the NAT mapping open).
        const auto now = std::chrono::steady_clock::now();
        const auto until = std::max(std::chrono::microseconds(0),
                                    std::chrono::duration_cast<std::chrono::microseconds>(next_register_ - now));
        const int timeout_us = static_cast<int>(std::min<long long>(until.count(), 1'000'000));
        (void)net::poll(fds.data(), fds.size(), timeout_us);
        if (!running_.load()) break;

        for (int i = 0; i < 256; ++i) {
            Endpoint from;
            const auto got = net::recv_from(socket_, buffer.data(), buffer.size(), from);
            if (got.status != net::IoStatus::Ok) break;
            if (from == relay_) handle_relay(buffer.data(), got.bytes);  // anything else, the wake byte included, is dropped
        }
        for (std::size_t i = 0; i < polled.size(); ++i) {
            Route* route = polled[i];
            for (int n = 0; n < 256; ++n) {
                Endpoint from;
                const auto got = net::recv_from(route->socket, buffer.data(), buffer.size(), from);
                if (got.status != net::IoStatus::Ok) break;
                if (!(from == node_) || got.bytes == 0 || got.bytes > wire::kMaxPayload) continue;
                bool registered = false;
                {
                    std::lock_guard lock(mutex_);
                    registered = registered_;
                    route->used = std::chrono::steady_clock::now();
                }
                if (!registered) continue;
                const auto packet = wire::encode_data(route->peer, buffer.data(), got.bytes);
                (void)net::send_to(socket_, packet.data(), packet.size(), relay_);
                ++out_;
            }
        }
        if (std::chrono::steady_clock::now() >= next_register_) {
            send_register();
            next_register_ = std::chrono::steady_clock::now() + kRetry;  // moved to kRefresh by Registered
        }
    }
}

}  // namespace zephyr
