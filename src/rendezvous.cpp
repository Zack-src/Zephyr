#include "zephyr/rendezvous.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <iterator>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <set>
#include <unordered_map>

#include "monocypher.h"
#include "platform/net.hpp"
#include "rendezvous_wire.hpp"
#include "source_key.hpp"
#include "zephyr/crypto/identity.hpp"
#include "zephyr/invitation.hpp"

namespace zephyr {

namespace wire = rendezvous_wire;

namespace {

using Clock = RendezvousServer::Clock;

std::uint32_t ip_of(const Endpoint& endpoint) { return source_key(endpoint); }

struct NonceHash {
    std::size_t operator()(const wire::Nonce& nonce) const noexcept {
        std::uint64_t value = 0;
        std::memcpy(&value, nonce.data(), sizeof(value));  // random bytes: any eight of them hash well
        return static_cast<std::size_t>(value);
    }
};

struct Source {
    double tokens = 0.0;
    Clock::time_point last{};
};

struct Room {
    PublicKey key{};
    std::optional<PublicKey> expect;  // the key it wants to meet
    Endpoint local;                   // its address on its own network
    Endpoint local6;                  // its IPv6 address
    std::optional<PublicKey> audience;  // the only key its invitation lets it meet
    Endpoint endpoint;
    wire::Nonce nonce{};
    std::uint32_t source = 0;
    Clock::time_point created{};
    Clock::time_point refreshed{};
};

// What is remembered of a pair for a few seconds after its introduction, so that a side that missed both copies of its
// introduction (it keeps registering) is told again.
struct Introduced {
    Endpoint peer;
    PublicKey peer_key{};
    Endpoint peer_local;
    Endpoint peer_local6;
    Clock::time_point until{};
};

std::string introduced_id(const std::string& room, const PublicKey& key) {
    std::string id = room;
    id.push_back(char(0));  // a room name has no control characters, so no longer room name can forge this id
    id.append(reinterpret_cast<const char*>(key.data()), key.size());
    return id;
}

}  // namespace

struct RendezvousServer::Impl {
    explicit Impl(RendezvousConfig c) : config(c) {
        random_bytes(secret);
        if (config.cookie_period.count() <= 0) config.cookie_period = std::chrono::seconds(30);
        if (config.rate_per_second <= 0.0) config.rate_per_second = 1.0;
        if (config.burst < 1.0) config.burst = 1.0;
    }

    RendezvousConfig config;
    std::array<Byte, 32> secret{};
    std::optional<Clock::time_point> epoch;
    Clock::time_point last_sweep{};
    RendezvousStats stats;
    std::unordered_map<std::uint32_t, Source> sources;
    std::unordered_map<std::string, Room> rooms;
    std::unordered_map<std::uint32_t, std::size_t> rooms_per_source;
    std::unordered_map<std::string, Introduced> introduced;  // (room, key) -> the peer it was introduced to
    std::unordered_map<wire::Nonce, Clock::time_point, NonceHash> nonces;  // used nonce -> forgotten at
    std::set<std::uint64_t> revoked_ids;
    std::set<PublicKey> revoked_holders;

    std::uint64_t now_unix() const { return config.unix_time ? config.unix_time() : zephyr::unix_now(); }

    std::uint64_t bucket(Clock::time_point now) const {
        const auto since = now - *epoch;
        return since.count() <= 0 ? 0 : static_cast<std::uint64_t>(since / config.cookie_period);
    }

    wire::Cookie cookie(std::uint64_t period, const Endpoint& from, const wire::Register& message) const {
        wire::Writer input;
        input.u32(static_cast<std::uint32_t>(period >> 32));
        input.u32(static_cast<std::uint32_t>(period));
        input.endpoint(from);
        input.bytes(message.key);
        input.u8(static_cast<Byte>(message.room.size()));
        input.bytes(reinterpret_cast<const Byte*>(message.room.data()), message.room.size());
        wire::Cookie out{};
        crypto_blake2b_keyed(out.data(), out.size(), secret.data(), secret.size(), input.data().data(),
                             input.data().size());
        return out;
    }

    bool cookie_valid(Clock::time_point now, const Endpoint& from, const wire::Register& message) const {
        const std::uint64_t current = bucket(now);
        if (crypto_verify16(cookie(current, from, message).data(), message.cookie.data()) == 0) return true;
        return current > 0 && crypto_verify16(cookie(current - 1, from, message).data(), message.cookie.data()) == 0;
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

    void drop_room(std::unordered_map<std::string, Room>::iterator room) {
        const auto count = rooms_per_source.find(room->second.source);
        if (count != rooms_per_source.end() && --count->second == 0) rooms_per_source.erase(count);
        rooms.erase(room);
    }

    std::uint16_t ttl_seconds() const {
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(config.room_ttl).count();
        return static_cast<std::uint16_t>(std::clamp<long long>(seconds, 0, 65535));
    }

    static void push(std::vector<RendezvousDatagram>& out, const Endpoint& to, std::vector<Byte> data) {
        out.push_back({to, std::move(data)});
    }

    void introduce(std::vector<RendezvousDatagram>& out, const Endpoint& to, const wire::Nonce& nonce,
                   const Endpoint& peer, const PublicKey& key, const Endpoint& peer_local,
                   const Endpoint& peer_local6) {
        wire::Writer message(wire::Type::Introduce);
        message.bytes(nonce);
        message.endpoint(peer);
        message.bytes(key);
        const auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(config.start_delay).count();
        message.u32(static_cast<std::uint32_t>(std::clamp<long long>(delay, 0, 60'000)));
        message.u16(config.probe_port);
        message.endpoint(peer_local);
        message.endpoint(peer_local6);
        // No state is kept once the pair is introduced, so a lost introduction cannot be sent again later: send it
        // twice now. The copy is ignored by a client that already has the first.
        push(out, to, message.data());
        push(out, to, std::move(message.data()));
    }

    void handle(BufferView datagram, const Endpoint& from, Clock::time_point now, std::vector<RendezvousDatagram>& out,
                bool on_probe_port) {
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

        wire::Reader in(datagram.data(), datagram.size());
        const auto type = in.header();
        if (on_probe_port) {
            // Only a Probe, padded so that its answer is smaller than it: no amplification.
            wire::Nonce nonce{};
            if (!type || *type != wire::Type::Probe || datagram.size() < wire::kMinProbe || !in.bytes(nonce)) {
                ++stats.malformed;
                return;
            }
            wire::Writer observed(wire::Type::Observed);
            observed.bytes(nonce);
            observed.endpoint(from);
            out.push_back({from, std::move(observed.data()), true});
            ++stats.probes;
            return;
        }
        if (!type || *type != wire::Type::Register) {
            ++stats.malformed;
            return;
        }
        const auto message = wire::decode_register(in);
        if (!message) {
            ++stats.malformed;
            return;
        }

        // Stateless until the source proves it receives at the address it claims.
        if (!cookie_valid(now, from, *message)) {
            ++stats.challenges;
            wire::Writer challenge(wire::Type::Challenge);
            challenge.bytes(message->nonce);
            challenge.bytes(cookie(bucket(now), from, *message));
            challenge.endpoint(from);
            push(out, from, std::move(challenge.data()));
            return;
        }
        if (!config.public_addresses.empty() && std::find(config.public_addresses.begin(), config.public_addresses.end(),
                                                          message->server) == config.public_addresses.end()) {
            ++stats.wrong_server;
            wire::Writer reject(wire::Type::Reject);
            reject.bytes(message->nonce);
            reject.u8(static_cast<Byte>(wire::Reason::WrongServer));
            push(out, from, std::move(reject.data()));
            return;
        }
        if (!verify_signature(message->key, BufferView(datagram.data(), message->signed_size), message->signature)) {
            ++stats.bad_signature;
            return;
        }
        if (nonces.contains(message->nonce)) {
            ++stats.replays;
            return;
        }
        if (nonces.size() >= config.max_nonces) {
            ++stats.nonces_full;
            return;
        }
        // A cookie is valid for at most two periods: past that, the replay is refused by the cookie.
        nonces.emplace(message->nonce, now + 2 * config.cookie_period + std::chrono::seconds(1));

        // Access control: with trusted issuers, no invitation (or a bad one) means no room.
        std::optional<PublicKey> audience;
        if (!config.trusted_issuers.empty()) {
            const auto invitation = Invitation::decode(BufferView(message->invite.data(), message->invite.size()));
            const bool valid = invitation &&
                               invitation->check(config.trusted_issuers, message->key, now_unix(), message->room) ==
                                   InvitationStatus::Valid &&
                               !revoked_ids.contains(invitation->id) && !revoked_holders.contains(message->key);
            if (!valid) {
                ++stats.invitations_refused;
                wire::Writer reject(wire::Type::Reject);
                reject.bytes(message->nonce);
                reject.u8(static_cast<Byte>(wire::Reason::InvitationRejected));
                push(out, from, std::move(reject.data()));
                return;
            }
            if (!std::all_of(invitation->audience.begin(), invitation->audience.end(), [](Byte b) { return b == 0; })) {
                audience = invitation->audience;
            }
        }

        auto room = rooms.find(message->room);
        if (room != rooms.end() && room->second.key != message->key) {
            // Each side that named the key it expects must meet exactly that key. Otherwise the newcomer is turned
            // away and the room keeps waiting for the right one.
            if ((room->second.expect && *room->second.expect != message->key) ||
                (message->expect && *message->expect != room->second.key)) {
                ++stats.key_mismatches;
                wire::Writer reject(wire::Type::Reject);
                reject.bytes(message->nonce);
                reject.u8(static_cast<Byte>(wire::Reason::KeyMismatch));
                push(out, from, std::move(reject.data()));
                return;
            }
            // An invitation that names an audience lets its holder meet that key only.
            if ((room->second.audience && *room->second.audience != message->key) ||
                (audience && *audience != room->second.key)) {
                ++stats.peers_not_allowed;
                wire::Writer reject(wire::Type::Reject);
                reject.bytes(message->nonce);
                reject.u8(static_cast<Byte>(wire::Reason::PeerNotAllowed));
                push(out, from, std::move(reject.data()));
                return;
            }
            introduce(out, room->second.endpoint, room->second.nonce, from, message->key, message->local, message->local6);
            introduce(out, from, message->nonce, room->second.endpoint, room->second.key, room->second.local,
                      room->second.local6);
            ++stats.introductions;
            if (config.introduction_memory.count() > 0 && introduced.size() + 2 <= config.max_rooms) {
                const auto until = now + config.introduction_memory;
                introduced[introduced_id(message->room, room->second.key)] = {from, message->key, message->local, message->local6, until};
                introduced[introduced_id(message->room, message->key)] = {room->second.endpoint, room->second.key,
                                                                         room->second.local, room->second.local6, until};
            }
            drop_room(room);
            return;
        }

        if (room == rooms.end()) {
            // Already introduced a moment ago: this side missed its introduction. Tell it again.
            const auto again = introduced.find(introduced_id(message->room, message->key));
            if (again != introduced.end() && again->second.until > now) {
                introduce(out, from, message->nonce, again->second.peer, again->second.peer_key,
                          again->second.peer_local, again->second.peer_local6);
                ++stats.reintroductions;
                return;
            }
            std::optional<wire::Reason> refusal;
            const auto count = rooms_per_source.find(ip);
            if (rooms.size() >= config.max_rooms) {
                refusal = wire::Reason::TooManyRooms;
            } else if (count != rooms_per_source.end() && count->second >= config.max_rooms_per_source) {
                refusal = wire::Reason::TooManyForSource;
            }
            if (refusal) {
                ++stats.rejected;
                wire::Writer reject(wire::Type::Reject);
                reject.bytes(message->nonce);
                reject.u8(static_cast<Byte>(*refusal));
                push(out, from, std::move(reject.data()));
                return;
            }
            Room created;
            created.key = message->key;
            created.expect = message->expect;
            created.local = message->local;
            created.local6 = message->local6;
            created.audience = audience;
            created.source = ip;
            created.created = now;
            room = rooms.emplace(message->room, created).first;
            ++rooms_per_source[ip];
            ++stats.registered;
        } else {
            // The same key again: a refresh. The address may have changed (NAT rebinding); the cookie proved it.
            if (room->second.source != ip) {
                const auto old = rooms_per_source.find(room->second.source);
                if (old != rooms_per_source.end() && --old->second == 0) rooms_per_source.erase(old);
                ++rooms_per_source[ip];
                room->second.source = ip;
            }
            ++stats.refreshed;
        }
        room->second.expect = message->expect;
        room->second.local = message->local;
        room->second.local6 = message->local6;
        room->second.audience = audience;
        room->second.endpoint = from;
        room->second.nonce = message->nonce;
        room->second.refreshed = now;

        wire::Writer registered(wire::Type::Registered);
        registered.bytes(message->nonce);
        registered.endpoint(from);
        registered.u16(ttl_seconds());
        registered.u16(config.probe_port);
        push(out, from, std::move(registered.data()));
    }

    void expire(Clock::time_point now) {
        last_sweep = now;
        for (auto room = rooms.begin(); room != rooms.end();) {
            const auto next = std::next(room);
            if (now - room->second.refreshed > config.room_ttl || now - room->second.created > config.room_max_lifetime) {
                ++stats.rooms_expired;
                drop_room(room);
            }
            room = next;
        }
        std::erase_if(introduced, [&](const auto& entry) { return entry.second.until <= now; });
        std::erase_if(nonces, [&](const auto& entry) { return entry.second <= now; });
        // A bucket that has refilled is the same as no entry.
        const double refill = config.burst / config.rate_per_second;
        std::erase_if(sources, [&](const auto& entry) {
            return std::chrono::duration<double>(now - entry.second.last).count() >= refill;
        });
    }
};

RendezvousServer::RendezvousServer(RendezvousConfig config) : impl_(std::make_unique<Impl>(config)) {}
RendezvousServer::~RendezvousServer() = default;

void RendezvousServer::handle(BufferView datagram, const Endpoint& from, Clock::time_point now,
                              std::vector<RendezvousDatagram>& out, bool on_probe_port) {
    impl_->handle(datagram, from, now, out, on_probe_port);
}

void RendezvousServer::expire(Clock::time_point now) {
    if (!impl_->epoch) impl_->epoch = now;
    impl_->expire(now);
}

std::size_t RendezvousServer::rooms() const noexcept { return impl_->rooms.size(); }

std::size_t RendezvousServer::state_entries() const noexcept {
    return impl_->rooms.size() + impl_->introduced.size() + impl_->nonces.size() + impl_->sources.size();
}

const RendezvousStats& RendezvousServer::stats() const noexcept { return impl_->stats; }

void RendezvousServer::set_probe_port(std::uint16_t port) noexcept { impl_->config.probe_port = port; }
void RendezvousServer::revoke_invitation(std::uint64_t id) { impl_->revoked_ids.insert(id); }
void RendezvousServer::revoke_holder(const PublicKey& key) { impl_->revoked_holders.insert(key); }
std::uint16_t RendezvousServer::probe_port() const noexcept { return impl_->config.probe_port; }

// --- RendezvousService ----------------------------------------------------------------------------------------------

struct RendezvousService::Impl {
    explicit Impl(RendezvousConfig config) : server(config) {}

    mutable std::mutex mutex;  // guards server
    RendezvousServer server;
    net::Socket socket;
    net::Socket probe_socket;  // second port: answers Probe messages (symmetric NAT detection)
    std::thread thread;
    std::atomic<bool> running{false};
    std::uint16_t port = 0;

    void run() {
        std::vector<Byte> buffer(2048);
        std::vector<RendezvousDatagram> out;
        while (running.load()) {
            net::PollFd fds[2];
            fds[0] = net::make_poll(socket, POLLIN);
            const bool probing = probe_socket.valid();
            if (probing) fds[1] = net::make_poll(probe_socket, POLLIN);
            const int ready = net::poll(fds, probing ? 2 : 1, 100'000);
            std::lock_guard lock(mutex);
            if (ready > 0) {
                for (int i = 0; i < 256; ++i) {
                    Endpoint from;
                    const auto got = net::recv_from(socket, buffer.data(), buffer.size(), from);
                    if (got.status != net::IoStatus::Ok) break;
                    server.handle(BufferView(buffer.data(), got.bytes), from, Clock::now(), out);
                }
                for (int i = 0; probing && i < 256; ++i) {
                    Endpoint from;
                    const auto got = net::recv_from(probe_socket, buffer.data(), buffer.size(), from);
                    if (got.status != net::IoStatus::Ok) break;
                    server.handle(BufferView(buffer.data(), got.bytes), from, Clock::now(), out, true);
                }
            } else {
                server.expire(Clock::now());
            }
            for (const auto& datagram : out) {
                net::Socket& from = datagram.from_probe_port ? probe_socket : socket;
                (void)net::send_to(from, datagram.data.data(), datagram.data.size(), datagram.to);
            }
            out.clear();
        }
    }
};

RendezvousService::RendezvousService(RendezvousConfig config) : impl_(std::make_unique<Impl>(config)) {}

RendezvousService::~RendezvousService() { stop(); }

Result<void> RendezvousService::start(std::uint16_t port, const std::string& bind_address) {
    if (impl_->running.load()) return Error::AlreadyRunning;
    auto base = Endpoint::parse(Endpoint::join(bind_address, port));
    if (!base) return Error::InvalidArgument;
    auto opened = net::open_udp(base->v6);
    if (!opened) return opened.error();
    net::Socket socket = std::move(opened.value());
    if (auto r = net::set_exclusive_address(socket); !r) return r;
    if (auto r = net::set_nonblocking(socket); !r) return r;
    if (auto r = net::bind(socket, *base); !r) return r;
    const auto bound = net::local_port(socket);
    if (!bound) return bound.error();
    // The probe port: the next port when it is free, any port otherwise. Without it, clients cannot test their NAT.
    impl_->probe_socket.reset();
    std::uint16_t probe_port = 0;
    for (const std::uint16_t wanted : {static_cast<std::uint16_t>(bound.value() + 1), static_cast<std::uint16_t>(0)}) {
        if (wanted == 0 && bound.value() == 65535) continue;
        auto second = net::open_udp(base->v6);
        if (!second) continue;
        net::Socket probe = std::move(second.value());
        auto where = *base;
        where.port = wanted;
        if (!net::set_exclusive_address(probe) || !net::set_nonblocking(probe) || !net::bind(probe, where)) continue;
        const auto probe_bound = net::local_port(probe);
        if (!probe_bound) continue;
        probe_port = probe_bound.value();
        impl_->probe_socket = std::move(probe);
        break;
    }
    impl_->server.set_probe_port(probe_port);
    impl_->socket = std::move(socket);
    impl_->port = bound.value();
    impl_->running = true;
    impl_->thread = std::thread([this] { impl_->run(); });
    return {};
}

void RendezvousService::stop() {
    if (!impl_->running.exchange(false)) return;
    if (impl_->thread.joinable()) impl_->thread.join();
    impl_->socket.reset();
    impl_->probe_socket.reset();
}

std::uint16_t RendezvousService::port() const noexcept { return impl_->port; }

std::uint16_t RendezvousService::probe_port() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->server.probe_port();
}

RendezvousStats RendezvousService::stats() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->server.stats();
}

void RendezvousService::revoke_invitation(std::uint64_t id) {
    std::lock_guard lock(impl_->mutex);
    impl_->server.revoke_invitation(id);
}

void RendezvousService::revoke_holder(const PublicKey& key) {
    std::lock_guard lock(impl_->mutex);
    impl_->server.revoke_holder(key);
}

std::size_t RendezvousService::rooms() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->server.rooms();
}

}  // namespace zephyr
