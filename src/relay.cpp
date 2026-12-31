#include "zephyr/relay.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <map>
#include <mutex>
#include <optional>
#include <thread>
#include <unordered_map>

#include "monocypher.h"
#include "platform/net.hpp"
#include "relay_wire.hpp"
#include "source_key.hpp"

namespace zephyr {

namespace wire = relay_wire;

namespace {

using Clock = RelayServer::Clock;

std::uint32_t ip_of(const Endpoint& endpoint) { return source_key(endpoint); }

struct Source {
    double tokens = 0.0;
    Clock::time_point last{};
};

struct Client {
    PublicKey key{};
    std::uint32_t source = 0;
    Clock::time_point expires{};
};

}  // namespace

struct RelayServer::Impl {
    explicit Impl(RelayConfig c) : config(c) {
        random_bytes(secret);
        if (config.cookie_period.count() <= 0) config.cookie_period = std::chrono::seconds(30);
        if (config.rate_per_second <= 0.0) config.rate_per_second = 1.0;
        if (config.burst < 1.0) config.burst = 1.0;
    }

    RelayConfig config;
    std::array<Byte, 32> secret{};
    std::optional<Clock::time_point> epoch;
    Clock::time_point last_sweep{};
    RelayStats stats;
    std::unordered_map<std::uint32_t, Source> sources;
    std::map<Endpoint, Client> by_address;
    std::map<PublicKey, Endpoint> by_key;
    std::unordered_map<std::uint32_t, std::size_t> clients_per_source;

    std::uint64_t bucket(Clock::time_point now) const {
        const auto since = now - *epoch;
        return since.count() <= 0 ? 0 : static_cast<std::uint64_t>(since / config.cookie_period);
    }

    wire::Cookie cookie(std::uint64_t period, const Endpoint& from, const PublicKey& key) const {
        std::vector<Byte> input;
        for (int shift = 56; shift >= 0; shift -= 8) input.push_back(static_cast<Byte>(period >> shift));
        input.push_back(from.v6 ? 6 : 4);
        input.insert(input.end(), from.address.begin(), from.address.end());
        input.insert(input.end(), from.address6.begin(), from.address6.end());
        input.push_back(static_cast<Byte>(from.port >> 8));
        input.push_back(static_cast<Byte>(from.port));
        input.insert(input.end(), key.begin(), key.end());
        wire::Cookie out{};
        crypto_blake2b_keyed(out.data(), out.size(), secret.data(), secret.size(), input.data(), input.size());
        return out;
    }

    bool cookie_valid(Clock::time_point now, const Endpoint& from, const PublicKey& key, const wire::Cookie& given) const {
        const std::uint64_t current = bucket(now);
        if (crypto_verify16(cookie(current, from, key).data(), given.data()) == 0) return true;
        return current > 0 && crypto_verify16(cookie(current - 1, from, key).data(), given.data()) == 0;
    }

    bool admit(std::uint32_t ip, Clock::time_point now) {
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

    void drop(std::map<Endpoint, Client>::iterator client) {
        const auto count = clients_per_source.find(client->second.source);
        if (count != clients_per_source.end() && --count->second == 0) clients_per_source.erase(count);
        const auto key = by_key.find(client->second.key);
        if (key != by_key.end() && key->second == client->first) by_key.erase(key);
        by_address.erase(client);
    }

    std::uint16_t ttl_seconds() const {
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(config.client_ttl).count();
        return static_cast<std::uint16_t>(std::clamp<long long>(seconds, 0, 65535));
    }

    void handle(BufferView datagram, const Endpoint& from, Clock::time_point now, std::vector<RelayDatagram>& out) {
        if (!epoch) {
            epoch = now;
            last_sweep = now;
        }
        if (now - last_sweep >= std::chrono::seconds(1)) expire(now);
        ++stats.received;

        // Cheapest check first: nothing is parsed or verified for a source over its rate.
        const std::uint32_t ip = ip_of(from);
        if (!admit(ip, now)) {
            ++stats.rate_limited;
            return;
        }
        if (!wire::is_relay(datagram.data(), datagram.size())) {
            ++stats.malformed;
            return;
        }
        switch (wire::kind_of(datagram.data())) {
            case wire::Kind::Register: register_client(datagram, from, ip, now, out); return;
            case wire::Kind::Data: forward(datagram, from, now, out); return;
            default: ++stats.malformed; return;
        }
    }

    void register_client(BufferView datagram, const Endpoint& from, std::uint32_t ip, Clock::time_point now,
                         std::vector<RelayDatagram>& out) {
        if (datagram.size() != wire::kRegisterSize) {
            ++stats.malformed;
            return;
        }
        const Byte* body = datagram.data() + wire::kHeader;
        wire::Cookie given{};
        PublicKey key{};
        Signature signature{};
        std::memcpy(given.data(), body, given.size());
        std::memcpy(key.data(), body + given.size(), key.size());
        const Byte* server = body + given.size() + key.size();
        std::memcpy(signature.data(), server + wire::kServerSize, signature.size());

        // Stateless until the source proves it receives at the address it claims.
        if (!cookie_valid(now, from, key, given)) {
            ++stats.challenges;
            auto challenge = wire::start(wire::Kind::Challenge);
            const auto fresh = cookie(bucket(now), from, key);
            challenge.insert(challenge.end(), fresh.begin(), fresh.end());
            out.push_back({from, std::move(challenge)});
            return;
        }
        if (!config.public_addresses.empty() &&
            std::none_of(config.public_addresses.begin(), config.public_addresses.end(), [&](const Endpoint& own) {
                return std::memcmp(wire::server_bytes(own).data(), server, wire::kServerSize) == 0;
            })) {
            ++stats.wrong_server;
            return;
        }
        if (!verify_signature(key, BufferView(datagram.data(), datagram.size() - signature.size()), signature)) {
            ++stats.bad_signature;
            return;
        }

        const auto known = by_address.find(from);
        const bool same_key = known != by_address.end() && known->second.key == key;
        if (!same_key) {
            // A new registration (or a new key at this address).
            if (known != by_address.end()) drop(known);
            const auto count = clients_per_source.find(ip);
            if (by_address.size() >= config.max_clients ||
                (count != clients_per_source.end() && count->second >= config.max_clients_per_source)) {
                ++stats.rejected;
                return;
            }
            // The key moved to another address (NAT rebinding, a new socket): the old address stops receiving.
            const auto elsewhere = by_key.find(key);
            if (elsewhere != by_key.end()) {
                const auto old = by_address.find(elsewhere->second);
                if (old != by_address.end()) drop(old);
            }
            by_address[from] = Client{key, ip, now + config.client_ttl};
            by_key[key] = from;
            ++clients_per_source[ip];
            ++stats.registered;
        } else {
            known->second.expires = now + config.client_ttl;
            ++stats.refreshed;
        }

        auto registered = wire::start(wire::Kind::Registered);
        registered.push_back(static_cast<Byte>(ttl_seconds() >> 8));
        registered.push_back(static_cast<Byte>(ttl_seconds()));
        wire::put_endpoint(registered, from);
        out.push_back({from, std::move(registered)});
    }

    void forward(BufferView datagram, const Endpoint& from, Clock::time_point now, std::vector<RelayDatagram>& out) {
        if (datagram.size() <= wire::kDataHeader || datagram.size() > wire::kDataHeader + wire::kMaxPayload) {
            ++stats.malformed;
            return;
        }
        const auto source = by_address.find(from);
        if (source == by_address.end() || source->second.expires <= now) {
            ++stats.unregistered_source;
            // Tell it (5 bytes for a datagram of 38 or more): a node that changed network registers again at once.
            out.push_back({from, wire::start(wire::Kind::Unregistered)});
            return;
        }
        PublicKey destination{};
        std::memcpy(destination.data(), datagram.data() + wire::kHeader, destination.size());
        const auto target = by_key.find(destination);
        if (target == by_key.end()) {
            ++stats.unknown_destination;
            return;
        }
        const auto client = by_address.find(target->second);
        if (client == by_address.end() || client->second.expires <= now) {
            ++stats.unknown_destination;
            return;
        }
        // Same size as received: the destination key becomes the source key.
        const std::size_t payload = datagram.size() - wire::kDataHeader;
        out.push_back({target->second,
                       wire::encode_data(source->second.key, datagram.data() + wire::kDataHeader, payload)});
        ++stats.forwarded;
        stats.forwarded_bytes += payload;
    }

    void expire(Clock::time_point now) {
        last_sweep = now;
        for (auto client = by_address.begin(); client != by_address.end();) {
            const auto next = std::next(client);
            if (client->second.expires <= now) {
                ++stats.expired;
                drop(client);
            }
            client = next;
        }
        // A bucket that has refilled is the same as no entry.
        const double refill = config.burst / config.rate_per_second;
        std::erase_if(sources, [&](const auto& entry) {
            return std::chrono::duration<double>(now - entry.second.last).count() >= refill;
        });
    }
};

RelayServer::RelayServer(RelayConfig config) : impl_(std::make_unique<Impl>(config)) {}
RelayServer::~RelayServer() = default;

void RelayServer::handle(BufferView datagram, const Endpoint& from, Clock::time_point now,
                         std::vector<RelayDatagram>& out) {
    impl_->handle(datagram, from, now, out);
}

void RelayServer::expire(Clock::time_point now) {
    if (!impl_->epoch) impl_->epoch = now;
    impl_->expire(now);
}

std::size_t RelayServer::clients() const noexcept { return impl_->by_address.size(); }
std::size_t RelayServer::state_entries() const noexcept {
    return impl_->by_address.size() + impl_->by_key.size() + impl_->sources.size();
}
const RelayStats& RelayServer::stats() const noexcept { return impl_->stats; }

// --- RelayService -----------------------------------------------------------------------------------------------------

struct RelayService::Impl {
    explicit Impl(RelayConfig config) : server(config) {}

    mutable std::mutex mutex;  // guards server
    RelayServer server;
    net::Socket socket;
    std::thread thread;
    std::atomic<bool> running{false};
    std::uint16_t port = 0;

    void run() {
        std::vector<Byte> buffer(2048);
        std::vector<RelayDatagram> out;
        while (running.load()) {
            net::PollFd fd = net::make_poll(socket, POLLIN);
            const int ready = net::poll(&fd, 1, 100'000);
            {
                std::lock_guard lock(mutex);
                if (ready > 0) {
                    for (int i = 0; i < 256; ++i) {
                        Endpoint from;
                        const auto got = net::recv_from(socket, buffer.data(), buffer.size(), from);
                        if (got.status != net::IoStatus::Ok) break;
                        server.handle(BufferView(buffer.data(), got.bytes), from, RelayServer::Clock::now(), out);
                    }
                } else {
                    server.expire(RelayServer::Clock::now());
                }
            }
            for (const auto& datagram : out) {
                (void)net::send_to(socket, datagram.data.data(), datagram.data.size(), datagram.to);
            }
            out.clear();
        }
    }
};

RelayService::RelayService(RelayConfig config) : impl_(std::make_unique<Impl>(config)) {}

RelayService::~RelayService() { stop(); }

Result<void> RelayService::start(std::uint16_t port, const std::string& bind_address) {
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

void RelayService::stop() {
    if (!impl_->running.exchange(false)) return;
    if (impl_->thread.joinable()) impl_->thread.join();
    impl_->socket.reset();
}

std::uint16_t RelayService::port() const noexcept { return impl_->port; }

RelayStats RelayService::stats() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->server.stats();
}

std::size_t RelayService::clients() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->server.clients();
}

}  // namespace zephyr
