#include <algorithm>
#include <bit>
#include <cstring>

#include "monocypher.h"
#include "node_impl.hpp"
#include "rendezvous_wire.hpp"
#include "zephyr/core/endian.hpp"

namespace zephyr::detail {

namespace {

constexpr auto kLeftPathQuiet = std::chrono::seconds(1);  // see handle_datagram
constexpr std::uint32_t kStunCookie = 0x2112A442;
constexpr std::uint16_t kStunBindingRequest = 0x0001;
constexpr std::uint16_t kStunBindingSuccess = 0x0101;
constexpr std::uint16_t kStunMappedAddress = 0x0001;
constexpr std::uint16_t kStunXorMappedAddress = 0x0020;

std::uint16_t load_be16(const Byte* in) { return static_cast<std::uint16_t>((in[0] << 8) | in[1]); }

std::uint32_t load_be32(const Byte* in) {
    return (static_cast<std::uint32_t>(in[0]) << 24) | (static_cast<std::uint32_t>(in[1]) << 16) |
           (static_cast<std::uint32_t>(in[2]) << 8) | in[3];
}

void store_be16(Byte* out, std::uint16_t v) {
    out[0] = static_cast<Byte>(v >> 8);
    out[1] = static_cast<Byte>(v);
}

void store_be32(Byte* out, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) out[i] = static_cast<Byte>(v >> (24 - 8 * i));
}

bool is_handshake(PacketKind kind) {
    return kind == PacketKind::HandshakeInit || kind == PacketKind::HandshakeResponse ||
           kind == PacketKind::HandshakeFinish || kind == PacketKind::ResumeInit || kind == PacketKind::ResumeResponse ||
           kind == PacketKind::HandshakeRetry;
}

// May a packet of new data go out? With congestion control: fewer packets in flight than the window, and room left in
// the ring for retransmissions. Without: the fixed window, counted over the indices in use as it always was.
bool window_open(const Reliability& rel) {
    if (!rel.cc.enabled()) return rel.sent.can_launch(kReliableWindow);
    return rel.sent.size() < rel.cc.window() && rel.sent.can_launch(kSentRing - kRetransmitRoom);
}

}  // namespace

// When a blocking poll was woken by one datagram and the previous wakeup held only one too, the next recvfrom
// would almost surely return WouldBlock: skip it and let poll report the next datagram.
// Acks owed during a batch are sent once, before the next dispatch or at the end of the batch (G3): a burst behind a
// hole, whose datagrams deliver nothing until the hole is filled, costs one ack instead of one per datagram, and no
// ack waits for application callbacks. Events are still dispatched as soon as a datagram produced some, so a single
// message does not wait for the recvfrom that ends the batch.
void NodeImpl::read_udp(bool waited) {
    const bool probe = !(waited && udp_single_);
    std::size_t read = 0;
    bool settled = false;
    rx_batch_ = true;
    while (running_ && read < kUdpReadBudget) {
        Endpoint from;
        const auto result = net::recv_from(udp_, udp_rx_.data(), udp_rx_.size(), from);
        if (result.status != net::IoStatus::Ok) {
            udp_single_ = read == 1;
            settled = true;
            break;
        }
        ++read;
        if (result.bytes != 0) handle_datagram(udp_rx_.data(), result.bytes, from);
        if (events_pending_.load(std::memory_order_relaxed)) {
            flush_acks();
            dispatch_events();
        }
        if (!probe) {
            settled = true;
            break;
        }
    }
    if (!settled) udp_single_ = false;
    rx_batch_ = false;
    flush_acks();
    if (events_pending_.load(std::memory_order_relaxed)) dispatch_events();
}

void NodeImpl::flush_acks() {
    if (ack_now_.empty()) return;
    for (const PeerId id : ack_now_) {
        const std::shared_ptr<Peer> peer = share_peer(id);
        if (!peer) continue;
        SendLock sending(peer->send_mutex);
        Scope scope(*this, loop_outbox_);
        if (peer->phase == Peer::Phase::Established && peer->reliability.ack_now) send_ack(*peer);
    }
    ack_now_.clear();
    execute(loop_outbox_);
}

void NodeImpl::handle_datagram(Byte* data, std::size_t size, const Endpoint& from) {
    if (size >= 20 && (data[0] & 0xC0) == 0 && load_be32(data + 4) == kStunCookie) {
        std::lock_guard lock(mutex_);
        bump(stats_.datagrams_received);
        handle_stun(data, size);
        return;
    }
    if (rendezvous_wire::is_rendezvous(data, size)) {
        bump(stats_.datagrams_received);
        handle_rendezvous(data, size, from);
        return;
    }
    if (size == 12 && data[0] == 'Z') {
        std::lock_guard lock(mutex_);
        if (handle_hairpin(data, size)) return;
    }
    if (size < kHeaderSize || size > kMaxDatagram + kFrameOverhead) return;

    const auto header = decode_header(BufferView(data, size));
    if (!header || header->length != size - kHeaderSize) return;

    bump(stats_.datagrams_received);
    const bool handshake = is_handshake(header->kind);
    Peer* sealed = nullptr;
    if (!handshake) {
        // Sealed packets only need the peer: look it up in the directory instead of taking mutex_ twice.
        std::shared_lock directory(peers_mutex_);
        sealed = find_udp_peer(from);
    } else {
        std::lock_guard lock(mutex_);
        Scope scope(*this, loop_outbox_);
        Peer* peer = find_udp_peer(from);
        const bool init = header->kind == PacketKind::HandshakeInit;
        if (init || header->kind == PacketKind::HandshakeFinish) {
            if (const auto it = udp_restarts_.find(from); it != udp_restarts_.end()) {
                Peer* restart = find_peer(it->second);
                if (restart != nullptr && restart->phase == Peer::Phase::Handshaking) peer = restart;
            }
        }

        if (header->kind == PacketKind::HandshakeInit || header->kind == PacketKind::ResumeInit) {
            const std::size_t expected = header->kind == PacketKind::HandshakeInit ? Handshake::kInitSize : Resumption::kInitSize;
            const auto responder = [&]() -> Peer* {
                if (header->length != expected) return nullptr;
                if (peer == nullptr) {
                    bool proven = false;
                    if (!admit_init(*header, data + kHeaderSize, from, proven)) return nullptr;
                    Peer& created = create_peer(Transport::Udp, from, false);
                    created.address_proven = proven;
                    start_responder(created);
                    return &created;
                }
                if (peer->phase == Peer::Phase::Established) {
                    bool proven = false;
                    if (!init || !admit_init(*header, data + kHeaderSize, from, proven)) return nullptr;
                    const PeerId current = peer->id;
                    Peer& restart = create_peer(Transport::Udp, from, false);
                    {
                        std::unique_lock directory(peers_mutex_);
                        udp_peers_[from] = current;  // the session keeps the address until the new one is proven
                    }
                    udp_restarts_[from] = restart.id;
                    restart.address_proven = proven;
                    start_responder(restart);
                    return &restart;
                }
                if (peer->initiator) {
                    if (header->kind == PacketKind::ResumeInit || !peer->handshake || peer->keys_ready) return nullptr;
                    const auto& ours = peer->handshake->ephemeral_public();
                    if (std::memcmp(ours.data(), data + kHeaderSize, ours.size()) <= 0) return nullptr;
                    // Simultaneous open: this end answers instead, on the terms connect() was given (its key, its
                    // protection). An init on other terms cannot be the peer this end is looking for.
                    const std::uint8_t offer = data[kHeaderSize + ours.size()];
                    if ((offer & responder_suites(*peer)) == 0 ||
                        ((offer & Handshake::kPskFlag) != 0) != (key_of(*peer) != nullptr)) {
                        return nullptr;
                    }
                    peer->initiator = false;
                    start_responder(*peer);
                }
                return peer;
            }();
            if (responder != nullptr) {
                SendLock sending(responder->send_mutex);
                on_handshake(*responder, *header, data + kHeaderSize);
            }
        } else if (peer != nullptr) {
            SendLock sending(peer->send_mutex);
            if (header->length <= kHandshakeMaxBody) on_handshake(*peer, *header, data + kHeaderSize);
        }
    }

    // An authenticated packet from an address nobody is known at may be a session that moved (Wi-Fi to 4G, a new NAT
    // port): find the session it belongs to.
    if (sealed == nullptr && !handshake) sealed = find_migrating_peer(from, *header, data);

    // The receive state is the loop thread's own, and the loop alone reaps peers: open without the lock.
    if (sealed != nullptr) {
        const Opened opened = open_sealed(*sealed, *header, data, nullptr);
        // Data and acks of an established session, from where it lives, only touch that session: its lock is enough.
        // Everything else (the first packet, control packets, a new address, a failure) goes through mutex_.
        const bool plain_traffic = opened == Opened::Ok && !sealed->promoted && sealed->remote == from &&
                                   sealed->phase == Peer::Phase::Established &&
                                   (header->kind == PacketKind::Data || header->kind == PacketKind::Ack);
        if (plain_traffic) {
            SendLock sending(sealed->send_mutex);
            Scope scope(*this, loop_outbox_);
            if (sealed->phase == Peer::Phase::Established) {
                sealed->last_rx = now();
                on_packet(*sealed, *header, data + kHeaderSize, header->length - kTagSize);
            }
        } else {
            std::lock_guard lock(mutex_);
            SendLock sending(sealed->send_mutex);
            Scope scope(*this, loop_outbox_);
            rx_from_ = from;
            on_opened(*sealed, *header, opened, data + kHeaderSize, nullptr);
            if (opened == Opened::Ok && !(sealed->remote == from) && sealed->phase == Peer::Phase::Established) {
                // Packets still on their way over the path just left must not take the session back to it. A challenge is
                // not one of those: it is how the peer says that it is using that path.
                const bool straggler = header->kind != PacketKind::PathChallenge && from == sealed->left_path &&
                                       now() - sealed->left_at < kLeftPathQuiet;
                if (!straggler) path_seen(*sealed, from);
            }
        }
        if (rx_pending_.peer != nullptr) deliver_pending();
    }
    execute(loop_outbox_);
}

Handshake::Cookie NodeImpl::handshake_cookie(const Endpoint& from, const Byte* ephemeral, std::uint64_t period) const {
    std::array<Byte, 8 + 1 + 16 + 2 + 32> input{};
    store_le64(input.data(), period);
    input[8] = from.v6 ? 6 : 4;
    if (from.v6) std::memcpy(input.data() + 9, from.address6.data(), from.address6.size());
    else std::memcpy(input.data() + 9, from.address.data(), from.address.size());
    store_le16(input.data() + 25, from.port);
    std::memcpy(input.data() + 27, ephemeral, 32);
    Handshake::Cookie out{};
    crypto_blake2b_keyed(out.data(), out.size(), cookie_secret_.data(), cookie_secret_.size(), input.data(), input.size());
    return out;
}

// Whether an init from an address without a peer gets a place. Under load it must carry a cookie; without one it is
// answered from here, nothing is kept, and the answer is smaller than the init.
bool NodeImpl::admit_init(const PacketHeader& header, const Byte* body, const Endpoint& from, bool& proven) {
    const std::uint64_t period = static_cast<std::uint64_t>(Clock::now().time_since_epoch() / kCookiePeriod);
    if (header.kind == PacketKind::HandshakeInit) {
        const Byte* given = body + Handshake::kCookieAt;
        proven = crypto_verify16(given, handshake_cookie(from, body, period).data()) == 0 ||
                 crypto_verify16(given, handshake_cookie(from, body, period - 1).data()) == 0;
    }
    const std::size_t pending = pending_handshakes();
    if (handshakes_crowded(pending) && !proven) {
        std::array<Byte, kHeaderSize + Handshake::kRetrySize> packet{};
        PacketHeader answer;
        std::size_t size = 0;
        if (header.kind == PacketKind::HandshakeInit) {
            answer.kind = PacketKind::HandshakeRetry;
            const auto cookie = handshake_cookie(from, body, period);
            std::memcpy(packet.data() + kHeaderSize, cookie.data(), cookie.size());
            size = cookie.size();
        } else {
            answer.kind = PacketKind::ResumeResponse;  // the ticket is refused: the full handshake, with a cookie, follows
        }
        std::array<Byte, 32> ephemeral{};
        std::memcpy(ephemeral.data(), body, ephemeral.size());
        const auto echo = Handshake::echo_of(ephemeral);
        std::memcpy(packet.data() + kHeaderSize + size, echo.data(), echo.size());
        size += echo.size();
        answer.length = static_cast<std::uint32_t>(size);
        encode_header(answer, packet.data());
        net::send_to(udp_, packet.data(), kHeaderSize + size, from);
        bump(stats_.handshake_retries);
        return false;
    }
    return pending < config_.max_pending_handshakes && (!handshakes_crowded(pending) || source_has_room(from));
}

Result<Endpoint> NodeImpl::discover_public_endpoint(const Endpoint& server, std::chrono::milliseconds timeout) {
    std::future<Result<Endpoint>> pending;
    {
        std::lock_guard lock(mutex_);
        if (!running_) return Error::NotRunning;
        if (stun_) return Error::WouldBlock;

        stun_.emplace();
        random_bytes(stun_->transaction);
        pending = stun_->promise.get_future();

        std::array<Byte, 20> request{};
        store_be16(request.data(), kStunBindingRequest);
        store_be16(request.data() + 2, 0);
        store_be32(request.data() + 4, kStunCookie);
        std::memcpy(request.data() + 8, stun_->transaction.data(), 12);
        net::send_to(udp_, request.data(), request.size(), server);
    }

    if (pending.wait_for(timeout) != std::future_status::ready) {
        std::lock_guard lock(mutex_);
        stun_.reset();
        return Error::Timeout;
    }
    auto result = pending.get();
    if (result && config_.nat_keepalive_interval.count() > 0) {
        std::lock_guard lock(mutex_);
        stun_keepalive_server_ = server;
        stun_keepalive_next_ = Clock::now() + config_.nat_keepalive_interval;
    }
    return result;
}

// Between the STUN lookup and the connect, the NAT mapping the person is about to paste would expire after ~30 s of
// silence. While there is no UDP peer, a binding request to the same server (from the same socket) renews it. Once a
// session exists its own traffic does the job. Called from housekeeping with mutex_ held.
void NodeImpl::keep_nat_mapping_alive(Clock::time_point now) {
    if (!stun_keepalive_server_ || now < stun_keepalive_next_) return;
    if (!udp_peers_.empty()) {
        stun_keepalive_server_.reset();
        return;
    }
    std::array<Byte, 20> request{};
    store_be16(request.data(), kStunBindingRequest);
    store_be32(request.data() + 4, kStunCookie);
    random_bytes(MutableBufferView(request.data() + 8, 12));
    net::send_to(udp_, request.data(), request.size(), *stun_keepalive_server_);
    stun_keepalive_next_ = now + config_.nat_keepalive_interval;
    bump(stats_.nat_keepalives);
}

// A hairpin probe is "ZHP1" and an 8-byte token (12 bytes, shorter than any packet header, so it cannot be mistaken
// for traffic). Returns true when the datagram was one. Called with mutex_ held.
bool NodeImpl::handle_hairpin(const Byte* data, std::size_t size) {
    if (size != 12 || std::memcmp(data, "ZHP1", 4) != 0) return false;
    if (hairpin_ && std::memcmp(data + 4, hairpin_->token.data(), 8) == 0) {
        hairpin_->promise.set_value(true);
        hairpin_.reset();
    }
    return true;
}

Result<bool> NodeImpl::test_hairpin(const Endpoint& own_public, std::chrono::milliseconds timeout) {
    std::future<bool> pending;
    std::array<Byte, 12> probe{};
    {
        std::lock_guard lock(mutex_);
        if (!running_) return Error::NotRunning;
        if (hairpin_) return Error::WouldBlock;
        hairpin_.emplace();
        random_bytes(hairpin_->token);
        pending = hairpin_->promise.get_future();
        std::memcpy(probe.data(), "ZHP1", 4);
        std::memcpy(probe.data() + 4, hairpin_->token.data(), 8);
        net::send_to(udp_, probe.data(), probe.size(), own_public);
    }
    const bool back = pending.wait_for(timeout) == std::future_status::ready;
    std::lock_guard lock(mutex_);
    hairpin_.reset();
    return back;
}

std::vector<Endpoint> NodeImpl::local_endpoints() const {
    std::vector<Endpoint> out;
    if (const auto address = net::primary_local_address(); address) {
        Endpoint endpoint;
        endpoint.address = address.value();
        endpoint.port = port_;
        out.push_back(endpoint);
    }
    if (config_.enable_ipv6) {
        if (const auto address = net::primary_local_address6(); address) {
            out.push_back(Endpoint::from_ipv6(address.value(), port_));
        }
    }
    return out;
}

void NodeImpl::handle_stun(const Byte* data, std::size_t size) {
    if (!stun_ || load_be16(data) != kStunBindingSuccess) return;
    if (std::memcmp(data + 8, stun_->transaction.data(), 12) != 0) return;

    const std::size_t length = std::min<std::size_t>(load_be16(data + 2), size - 20);
    std::size_t offset = 20;
    std::optional<Endpoint> mapped;
    while (offset + 4 <= 20 + length) {
        const std::uint16_t type = load_be16(data + offset);
        const std::size_t value_size = load_be16(data + offset + 2);
        const Byte* value = data + offset + 4;
        if (offset + 4 + value_size > 20 + length) break;

        if ((type == kStunXorMappedAddress || type == kStunMappedAddress) && value_size >= 20 && value[1] == 0x02) {
            std::uint16_t port = load_be16(value + 2);
            std::array<Byte, 16> bytes{};
            std::memcpy(bytes.data(), value + 4, 16);
            if (type == kStunXorMappedAddress) {
                // XOR-ed with the magic cookie then the transaction id (RFC 5389, 15.2)
                port ^= static_cast<std::uint16_t>(kStunCookie >> 16);
                std::array<Byte, 16> mask{};
                store_be32(mask.data(), kStunCookie);
                std::memcpy(mask.data() + 4, data + 8, 12);
                for (std::size_t i = 0; i < 16; ++i) bytes[i] ^= mask[i];
            }
            mapped = Endpoint::from_ipv6(bytes, port);
            if (type == kStunXorMappedAddress) break;
        } else if ((type == kStunXorMappedAddress || type == kStunMappedAddress) && value_size >= 8 && value[1] == 0x01) {
            Endpoint endpoint;
            std::uint16_t port = load_be16(value + 2);
            std::uint32_t address = load_be32(value + 4);
            if (type == kStunXorMappedAddress) {
                port ^= static_cast<std::uint16_t>(kStunCookie >> 16);
                address ^= kStunCookie;
            }
            endpoint.port = port;
            store_be32(endpoint.address.data(), address);
            mapped = endpoint;
            if (type == kStunXorMappedAddress) break;
        }
        offset += 4 + ((value_size + 3) & ~std::size_t{3});
    }

    auto promise = std::move(stun_->promise);
    stun_.reset();
    if (mapped) {
        promise.set_value(*mapped);
    } else {
        promise.set_value(Error::StunFailed);
    }
}

// --- Rendezvous (F1) -------------------------------------------------------------------------------------------------

// Loop thread: hands the server's datagrams to the thread blocked in rendezvous(). Anything else is dropped.
void NodeImpl::handle_rendezvous(const Byte* data, std::size_t size, const Endpoint& from) {
    std::lock_guard lock(rendezvous_mutex_);
    if (!rendezvous_server_ || rendezvous_inbox_.size() >= 64) return;
    const bool from_probe_port = rendezvous_probe_port_ != 0 && from.address == rendezvous_server_->address &&
                                 from.port == rendezvous_probe_port_;
    if (*rendezvous_server_ != from && !from_probe_port) return;
    rendezvous_inbox_.emplace_back(data, data + size);
    rendezvous_cv_.notify_all();
}

// Sends a signed registration every retry interval (it also keeps the room and the NAT mapping alive), answers a
// challenge at once with the cookie it carries, and returns at the introduction. The answers must come from the server's
// address and echo one of the nonces this call sent.
Result<RendezvousResult> NodeImpl::rendezvous(const Endpoint& server, std::string_view room,
                                              const RendezvousOptions& options) {
    namespace wire = rendezvous_wire;
    using SteadyClock = std::chrono::steady_clock;
    if (!wire::valid_room(room)) return Error::InvalidArgument;
    if (!running_) return Error::NotRunning;
    {
        std::lock_guard lock(rendezvous_mutex_);
        if (rendezvous_server_) return Error::WouldBlock;
        rendezvous_server_ = server;
        rendezvous_probe_port_ = 0;
        rendezvous_inbox_.clear();
    }
    struct Release {
        NodeImpl& self;
        ~Release() {
            std::lock_guard lock(self.rendezvous_mutex_);
            self.rendezvous_server_.reset();
            self.rendezvous_probe_port_ = 0;
            self.rendezvous_inbox_.clear();
        }
    } release{*this};

    const auto retry = std::max(options.retry_interval, std::chrono::milliseconds(50));
    const auto deadline = SteadyClock::now() + options.timeout;
    wire::Cookie cookie{};
    std::deque<wire::Nonce> sent;  // the latest ones: the server answers the room's latest registration
    std::optional<Endpoint> observed;
    std::optional<Endpoint> probe_server;  // the server's second port
    std::optional<Endpoint> observed_by_probe;
    std::deque<wire::Nonce> probe_nonces;
    int probes_sent = 0;
    auto next_send = SteadyClock::now();
    auto next_probe = SteadyClock::now();
    // The introduction, once received. The reply is held back for a moment while a probe is still unanswered (the
    // second to arrive in a room never got a Registered, so it probes only now); the start delay covers the wait.
    std::optional<RendezvousResult> introduced;
    SteadyClock::time_point introduced_wait_until{};

    const auto probe_now = [&]() -> bool {
        if (!probe_server || observed_by_probe || probes_sent >= 10) return true;
        wire::Nonce probe{};
        random_bytes(probe);
        sent.push_back(probe);
        probe_nonces.push_back(probe);
        wire::Writer message(wire::Type::Probe);
        message.bytes(probe);
        message.data().resize(std::max(message.data().size(), wire::kMinProbe));
        std::shared_lock io(io_mutex_);
        if (!running_) return false;
        (void)net::send_to(udp_, message.data().data(), message.data().size(), *probe_server);
        ++probes_sent;
        return true;
    };

    for (;;) {
        const auto now = SteadyClock::now();
        if (options.cancelled && options.cancelled()) return Error::Closed;
        if (!running_) return Error::NotRunning;
        if (introduced && (observed_by_probe || !probe_server || now >= introduced_wait_until)) {
            if (observed && observed_by_probe) {
                introduced->symmetric_nat = observed->address != observed_by_probe->address ||
                                            observed->port != observed_by_probe->port;
            }
            return *introduced;
        }
        if (now >= deadline) return Error::Timeout;
        if (probe_server && !observed_by_probe && now >= next_probe) {
            if (!probe_now()) return Error::NotRunning;
            next_probe = now + std::chrono::milliseconds(50);
        }
        if (!introduced && now >= next_send) {
            wire::Nonce nonce{};
            random_bytes(nonce);
            sent.push_back(nonce);
            if (sent.size() > 32) sent.pop_front();
            Endpoint local;   // this node's address on its own network, for a peer behind the same router
            Endpoint local6;  // and its IPv6 one, which a dual-stack peer can reach without any NAT
            for (const Endpoint& address : local_endpoints()) {
                Endpoint& slot = address.v6 ? local6 : local;
                if (slot.port == 0) slot = address;
            }
            const auto packet =
                wire::encode_register(identity_, nonce, cookie, room, options.expected_peer, local, local6, options.invitation,
                                      server);
            {
                std::shared_lock io(io_mutex_);
                if (!running_) return Error::NotRunning;
                (void)net::send_to(udp_, packet.data(), packet.size(), server);
            }
            next_send = now + retry;
        }

        std::vector<Byte> packet;
        {
            std::unique_lock lock(rendezvous_mutex_);
            const auto wake = std::min({introduced ? deadline : next_send, deadline, now + std::chrono::milliseconds(50)});
            rendezvous_cv_.wait_until(lock, wake, [&] { return !rendezvous_inbox_.empty(); });
            if (rendezvous_inbox_.empty()) continue;
            packet = std::move(rendezvous_inbox_.front());
            rendezvous_inbox_.pop_front();
        }
        const auto received = SteadyClock::now();

        wire::Reader in(packet.data(), packet.size());
        const auto type = in.header();
        wire::Nonce nonce{};
        if (!type || !in.bytes(nonce) || std::find(sent.begin(), sent.end(), nonce) == sent.end()) continue;

        switch (*type) {
            case wire::Type::Challenge: {
                wire::Cookie fresh{};
                Endpoint seen;
                if (!in.bytes(fresh) || !in.endpoint(seen) || !in.done()) break;
                cookie = fresh;
                observed = seen;
                next_send = received;  // register again now, with the cookie
                break;
            }
            case wire::Type::Registered: {
                Endpoint seen;
                std::uint16_t ttl = 0;
                std::uint16_t probe_port = 0;
                if (!in.endpoint(seen) || !in.u16(ttl) || !in.u16(probe_port) || !in.done()) break;
                observed = seen;
                if (probe_port != 0 && !probe_server) {
                    Endpoint second = server;
                    second.port = probe_port;
                    probe_server = second;
                    {
                        std::lock_guard lock(rendezvous_mutex_);
                        rendezvous_probe_port_ = probe_port;
                    }
                    next_probe = received;
                }
                break;
            }
            case wire::Type::Observed: {
                Endpoint seen;
                if (!in.endpoint(seen) || !in.done() ||
                    std::find(probe_nonces.begin(), probe_nonces.end(), nonce) == probe_nonces.end()) {
                    break;
                }
                observed_by_probe = seen;
                break;
            }
            case wire::Type::Introduce: {
                RendezvousResult result;
                std::uint32_t delay_ms = 0;
                std::uint16_t probe_port = 0;
                if (introduced) break;  // the second copy
                if (!in.endpoint(result.peer) || !in.bytes(result.peer_key) || !in.u32(delay_ms) ||
                    !in.u16(probe_port) || !in.endpoint(result.peer_local) || !in.endpoint(result.peer_local6) || !in.done()) {
                    break;
                }
                if (result.peer_key == identity_.public_key()) break;
                result.public_endpoint = observed.value_or(Endpoint{});
                result.start_at = received + std::chrono::milliseconds(std::min<std::uint32_t>(delay_ms, 60'000));
                if (probe_port != 0 && !probe_server) {
                    Endpoint second = server;
                    second.port = probe_port;
                    probe_server = second;
                    {
                        std::lock_guard lock(rendezvous_mutex_);
                        rendezvous_probe_port_ = probe_port;
                    }
                    next_probe = received;
                }
                introduced = result;
                // The peers start connecting at start_at: a probe that is not back well before it is not worth waiting for.
                introduced_wait_until = received + std::min(std::chrono::milliseconds(delay_ms) / 2,
                                                            std::chrono::milliseconds(300));
                break;
            }
            case wire::Type::Reject: {
                Byte reason = 0;
                if (!in.u8(reason) || !in.done()) break;
                if (reason == static_cast<Byte>(wire::Reason::KeyMismatch)) return Error::RendezvousPeerMismatch;
                if (reason == static_cast<Byte>(wire::Reason::InvitationRejected)) return Error::InvitationRejected;
                if (reason == static_cast<Byte>(wire::Reason::PeerNotAllowed)) return Error::PeerNotAllowed;
                return Error::RendezvousRejected;
            }
            default:
                break;
        }
    }
}

// --- Connection migration ---------------------------------------------------------------------------------------------

// The established UDP session that `frame` authenticates under, when it came from an address no session is known at.
// Nothing is committed: the real open happens afterwards. A token bucket bounds the trial decryptions an attacker's
// stream of random packets can cost.
Peer* NodeImpl::find_migrating_peer(const Endpoint& from, const PacketHeader& header, Byte* frame) {
    if (!config_.allow_migration || header.length < kTagSize || header.length > kMaxDatagram + kFrameOverhead) {
        return nullptr;
    }
    const auto now = Clock::now();
    const double rate = std::max(config_.migration_attempts_per_second, 1.0);
    if (migration_refill_ == Clock::time_point{}) {
        migration_tokens_ = rate;
    } else {
        migration_tokens_ = std::min(rate, migration_tokens_ + std::chrono::duration<double>(now - migration_refill_).count() * rate);
    }
    migration_refill_ = now;
    if (migration_tokens_ < 1.0) return nullptr;
    migration_tokens_ -= 1.0;

    if (migration_scratch_.size() < header.length) migration_scratch_.resize(kMaxDatagram + kFrameOverhead);
    const std::size_t size = header.length - kTagSize;
    std::lock_guard lock(mutex_);  // path_probe
    std::shared_lock directory(peers_mutex_);
    for (const auto& entry : peers_) {
        Peer* candidate = entry.second.get();
        // Without protection any packet opens, so opening one does not say whose it is: such a session only moves to an
        // address this node chose to probe (probe_path).
        if (candidate->keys_ready && candidate->rx().keys.suite() == CipherSuite::None &&
            !(candidate->path_probe && candidate->path_probe->to == from)) {
            continue;
        }
        if (candidate->transport != Transport::Udp || candidate->phase != Peer::Phase::Established ||
            !candidate->keys_ready || header.sequence < candidate->rx().start ||
            !candidate->rx().window.accepts(header.sequence)) {
            continue;
        }
        Byte* body = frame + kHeaderSize;
        if (candidate->rx().keys.open(header.sequence, BufferView(frame, kHeaderSize), body, size, body + size,
                               migration_scratch_.data(), false)) {
            return candidate;
        }
    }
    return nullptr;
}

// A packet of `peer` authenticated from `from`, which is not where the peer is. Ask `from` to prove it receives.
void NodeImpl::path_seen(Peer& peer, const Endpoint& from) {
    if (!config_.allow_migration || peer.transport != Transport::Udp) return;
    if (peer.path_probe && peer.path_probe->to == from) {
        // Still validating this address: ask again, not more than every 100 ms (the challenge may have been lost).
        if (now() - peer.path_probe->sent < 100ms) return;
        peer.path_probe->sent = now();
        send_path_packet(peer, PacketKind::PathChallenge, peer.path_probe->token, from);
        return;
    }
    Peer::PathProbe probe;
    probe.to = from;
    random_bytes(probe.token);
    probe.sent = now();
    peer.path_probe = probe;
    send_path_packet(peer, PacketKind::PathChallenge, probe.token, from);
}

Result<void> NodeImpl::probe_path(PeerHandle handle, const Endpoint& candidate) {
    if (candidate.v6 && !config_.enable_ipv6) return Error::InvalidArgument;
    Outbox& box = local_outbox();
    Result<void> result = Error::NotRunning;
    {
        std::lock_guard lock(mutex_);
        Scope scope(*this, box);
        result = [&]() -> Result<void> {
            if (!running_) return Error::NotRunning;
            Peer* peer = find_peer(handle.id);
            if (peer == nullptr) return Error::PeerNotFound;
            if (peer->phase != Peer::Phase::Established) return Error::PeerNotReady;
            if (peer->transport != Transport::Udp || !config_.allow_migration || peer->remote == candidate) {
                return Error::InvalidArgument;
            }
            SendLock sending(peer->send_mutex);
            path_seen(*peer, candidate);
            wake();
            return {};
        }();
    }
    execute(box);
    return result;
}

// A small sealed packet to `to`, which is not the peer's usual address: what is already staged for the usual address
// goes first, and the packet leaves in a batch of its own.
void NodeImpl::send_path_packet(Peer& peer, PacketKind kind, const std::array<Byte, 8>& token, const Endpoint& to) {
    close_packet(peer);
    push_batch(peer);
    peer.send_override = to;
    if (kind == PacketKind::PathChallenge) {
        // Padded to the datagram size the session uses: an answer proves that the new path carries our datagrams, not
        // only that it receives (a session cannot shrink its packets once they are cut: see mtu.cpp).
        std::vector<Byte> body(std::max<std::size_t>(token.size(), payload_limit(peer)), 0);
        std::memcpy(body.data(), token.data(), token.size());
        send_sealed(peer, kind, 0, body.data(), body.size());
    } else {
        send_sealed(peer, kind, 0, token.data(), token.size());
    }
    close_packet(peer);
    push_batch(peer);
    peer.send_override.reset();
    if (kind == PacketKind::PathChallenge) bump(stats_.path_challenges);
}

void NodeImpl::on_path_challenge(Peer& peer, const Byte* body, std::size_t size) {
    if (size < 8 || size > kMaxDatagramPayload) return violation(peer);  // the token, then padding
    std::array<Byte, 8> token{};
    std::memcpy(token.data(), body, 8);
    // Answered from here, to the address the challenge came from (this is the proof the challenger is waiting for).
    send_path_packet(peer, PacketKind::PathResponse, token, rx_from_);
}

void NodeImpl::on_path_response(Peer& peer, const Byte* body, std::size_t size) {
    if (size != 8) return violation(peer);
    if (!peer.path_probe || peer.path_probe->to != rx_from_ || std::memcmp(peer.path_probe->token.data(), body, 8) != 0) {
        return;  // unsolicited, stale, or from another address than the one challenged
    }
    migrate(peer, peer.path_probe->to);
}

// The session now lives at `to`. Called with mutex_ held.
void NodeImpl::migrate(Peer& peer, const Endpoint& to) {
    const Endpoint previous = peer.remote;
    peer.path_probe.reset();
    {
        std::unique_lock directory(peers_mutex_);
        const auto taken = udp_peers_.find(to);
        if (taken != udp_peers_.end() && taken->second != peer.id) return;  // another session is already there
        const auto old = udp_peers_.find(previous);
        if (old != udp_peers_.end() && old->second == peer.id) udp_peers_.erase(old);
        udp_peers_[to] = peer.id;
        peer.remote = to;
    }
    peer.left_path = previous;
    peer.left_at = now();
    bump(stats_.migrations);
    Event event;
    event.kind = Event::Kind::Migrated;
    event.peer = PeerHandle{peer.id};
    event.endpoint = to;
    event.previous = previous;
    emit(std::move(event));
}

// --- Relay (F2) ------------------------------------------------------------------------------------------------------

// Starts the relay client for `relay`, or reuses the one running. One relay per node.
static Result<RelayClient*> ensure_relay(NodeImpl& self, std::unique_ptr<RelayClient>& slot, const Endpoint& relay,
                                         bool accept_incoming, std::uint16_t node_port,
                                         std::chrono::milliseconds timeout) {
    if (slot) {
        if (!(slot->relay() == relay)) return Error::InvalidArgument;
        if (accept_incoming) slot->accept_incoming(true);
        return slot.get();
    }
    auto client = std::make_unique<RelayClient>(self.identity(), relay, node_port, accept_incoming, self.node_loopback_v6());
    if (auto started = client->start(timeout); !started) return started.error();
    slot = std::move(client);
    return slot.get();
}

Result<void> NodeImpl::relay_listen(const Endpoint& relay) {
    if (!running_) return Error::NotRunning;
    std::lock_guard lock(relay_mutex_);
    auto client = ensure_relay(*this, relay_, relay, true, port_, config_.relay_registration_timeout);
    if (!client) return client.error();
    return {};
}

Result<PeerHandle> NodeImpl::connect_via_relay(const Endpoint& relay, const PublicKey& peer_key,
                                               const ConnectOptions& options) {
    if (!running_) return Error::NotRunning;
    if (peer_key == identity_.public_key()) return Error::InvalidArgument;
    Endpoint local;
    {
        std::lock_guard lock(relay_mutex_);
        auto client = ensure_relay(*this, relay_, relay, false, port_, config_.relay_registration_timeout);
        if (!client) return client.error();
        auto route = client.value()->route(peer_key);
        if (!route) return route.error();
        local = route.value();
    }
    ConnectOptions through = options;
    through.transport = Transport::Udp;
    through.hole_punch = true;  // both sides handshake at the same time
    through.expected_key = peer_key;
    return connect(local, through);
}

bool NodeImpl::is_relayed(PeerHandle handle) const {
    const auto remote = remote_endpoint(handle);
    if (!remote) return false;
    std::lock_guard lock(relay_mutex_);
    return relay_ && relay_->is_route(remote.value());
}

// --- Staging (B3) ---------------------------------------------------------------------------------------------------

// Room for one more packet at the end of the peer's batch. Marks the peer so its packets go out when the lock scope
// ends (or, for a Deferred send, when the loop or flush() gets to them).
Byte* NodeImpl::reserve_slot(Peer& peer) {
    OutBatch& out = peer.stage.out;
    if (out.buffer && (out.count >= kMaxFragments || out.used + kMaxDatagram + kFrameOverhead > out.buffer.capacity())) {
        push_batch(peer);
    }
    if (!out.buffer) out.buffer = pool_.acquire(kMaxFragments * kMaxDatagram);
    mark_staged(peer, deferring());
    return out.buffer.data() + out.used;
}

void NodeImpl::open_packet(Peer& peer) {
    Staging& stage = peer.stage;
    if (stage.open) return;
    reserve_slot(peer);
    stage.open = true;
    stage.open_size = 0;
    stage.eliciting = false;
    stage.any_message = false;
    stage.to_end = false;
    stage.chunks.clear();
}

std::size_t NodeImpl::packet_room(const Peer& peer) const noexcept {
    const std::size_t limit = payload_limit(peer);
    return peer.stage.open ? limit - peer.stage.open_size : limit;
}

Byte* NodeImpl::packet_cursor(Peer& peer) noexcept {
    return peer.stage.out.buffer.data() + peer.stage.out.used + kHeaderSize + peer.stage.open_size;
}

// Appends the header of a MESSAGE frame to the open packet, which has room for the whole frame, and returns where its
// payload goes.
Byte* NodeImpl::begin_frame(Peer& peer, const frames::Message& message) {
    Staging& stage = peer.stage;
    Byte* payload = frames::write_message(packet_cursor(peer), message);
    stage.open_size += frames::message_overhead(message.flags, message.length) + message.length;
    if (stage.any_message) bump(stats_.messages_packed);
    stage.any_message = true;
    if (message.flags & frames::flags::kToEnd) stage.to_end = true;
    mark_staged(peer, deferring());
    return payload;
}

// Closes the open packet: adds the ack owed to the peer when it fits, reserves the packet number and stages the packet
// for sealing. A packet that carries reliable pieces becomes the newest in flight.
void NodeImpl::close_packet(Peer& peer) {
    Staging& stage = peer.stage;
    if (!stage.open) return;
    Reliability& rel = peer.reliability;
    bool ack = false;
    if (rel.ack_pending && !rel.received.empty() && !stage.to_end) {
        std::uint64_t delay = 0;
        if (now() > rel.largest_received_at) {
            delay = static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(now() - rel.largest_received_at).count());
        }
        const std::size_t size = frames::ack_size(rel.received.data(), rel.received.size(), delay);
        if (size <= packet_room(peer)) {
            frames::write_ack(packet_cursor(peer), rel.received.data(), rel.received.size(), delay);
            stage.open_size += size;
            rel.ack_pending = false;
            rel.ack_now = false;
            rel.unacked = 0;
            ack = true;
        }
    }
    stage.open = false;
    if (stage.open_size == 0) return;

    std::uint8_t flags = 0;
    if (stage.eliciting) flags |= header_flags::kReliable;
    if (ack) flags |= header_flags::kAckIncluded;
    const PacketKind kind = stage.any_message ? PacketKind::Data : PacketKind::Ack;
    if (ack) bump(kind == PacketKind::Ack ? stats_.acks_sent : stats_.acks_piggybacked);
    Byte* frame = stage.out.buffer.data() + stage.out.used;
    const std::uint64_t number = encode_sealed(peer, kind, flags, 0, frame, stage.open_size);
    batch_stage(peer, kHeaderSize + stage.open_size + kTagSize, stage.open_size, number, true);
    if (!stage.eliciting) return;

    SentPacket& packet = rel.sent.launch(number, now());
    packet.chunks.swap(stage.chunks);
    stage.chunks.clear();
    for (const std::uint64_t id : packet.chunks) {
        if (!rel.retired(id)) rel.chunk(id).carrier = packet.index;
    }
    rel.last_eliciting = now();
    stage.launched = true;
}

void NodeImpl::batch_stage(Peer& peer, std::size_t size, std::size_t body, std::uint64_t sequence, bool seal) {
    OutBatch& out = peer.stage.out;
    StagedFrame& frame = out.frames[out.count];
    frame.offset = static_cast<std::uint32_t>(out.used);
    frame.size = static_cast<std::uint16_t>(size);
    frame.body = static_cast<std::uint16_t>(body);
    frame.sequence = sequence;
    frame.seal = seal;
    frame.drop = false;
    out.used += size;
    ++out.count;
}

// Hands the closed packets of a peer over for sealing and sending. The open packet, if any, must be closed first.
void NodeImpl::push_batch(Peer& peer) {
    OutBatch& out = peer.stage.out;
    if (out.count == 0) return;
    out.peer = peer.shared_from_this();
    // Still under the lock that reserved the sequences: the packets are the peer's latest, within two epochs.
    if (peer.tx.ready()) {
        std::size_t first = 0;
        while (first + 1 < out.count && !out.frames[first].seal) ++first;
        out.keys = peer.tx.keys_for(out.frames[first].sequence);
    }
    out.to = peer.send_override ? *peer.send_override : peer.remote;
    out.generation = io_generation_;
    account(out);
    if (Context* c = context()) {
        c->outbox->datagrams.push_back(std::move(out));
    } else {
        transmit(out);
    }
    out.peer.reset();
    out.keys = {};
    out.buffer.release();
    out.used = 0;
    out.count = 0;
    out.lossy = false;
}

// A thread other than the loop that launched ack-eliciting packets makes sure the loop wakes up for their probe
// timer: the loop may be asleep with a timeout computed before them.
void NodeImpl::flush_peer(Peer& peer) {
    close_packet(peer);
    push_batch(peer);
    if (peer.stage.launched) {
        peer.stage.launched = false;
        if (!on_loop_thread()) advance_wakeup(reliability_deadline(peer));
    }
}

void NodeImpl::mark_staged(Peer& peer, bool deferred) {
    Staging& stage = peer.stage;
    Context* c = context();
    if (deferred || c == nullptr) {
        if (stage.deferred) return;
        stage.deferred = true;
        {
            std::lock_guard lock(deferred_mutex_);
            deferred_peers_.push_back(peer.id);
        }
        if (!on_loop_thread()) wake();
        return;
    }
    if (stage.listed) return;
    stage.listed = true;
    c->staged.push_back(&peer);
}

void NodeImpl::flush_staged() {
    Context* c = context();
    // flush_peer stages nothing new, so the list does not grow while it is walked.
    for (Peer* peer : c->staged) {
        SendLock sending(peer->send_mutex);
        peer->stage.listed = false;
        flush_peer(*peer);
    }
    c->staged.clear();
}

// The loop sends Deferred packets at its next pass. During a flood of Deferred messages that would close a small
// packet at every pass, so a packet less than half full stays open for up to kDeferredCoalesce after the previous
// drain of that peer (the closed packets go out at once). The first Deferred send after a quiet period goes out at
// the next pass, as before; flush() always sends everything. Called with mutex_ held.
void NodeImpl::drain_deferred(bool coalesce) {
    std::vector<PeerId> waiting;
    {
        std::lock_guard lock(deferred_mutex_);
        waiting.swap(deferred_peers_);
    }
    std::size_t kept = 0;
    for (const PeerId id : waiting) {
        Peer* peer = find_peer(id);
        if (peer == nullptr) continue;
        SendLock sending(peer->send_mutex);
        Staging& stage = peer->stage;
        if (!stage.deferred) continue;
        if (coalesce && stage.open && stage.open_size < payload_limit(*peer) / 2 &&
            now() - stage.drained_at < kDeferredCoalesce) {
            if (stage.out.count != 0) {
                // The open packet moves to a fresh buffer, so the closed ones can leave.
                const std::size_t bytes = kHeaderSize + stage.open_size;
                std::array<Byte, 2048> held;
                std::memcpy(held.data(), stage.out.buffer.data() + stage.out.used, bytes);
                stage.open = false;
                push_batch(*peer);
                stage.out.buffer = pool_.acquire(kMaxFragments * kMaxDatagram);
                std::memcpy(stage.out.buffer.data(), held.data(), bytes);
                stage.open = true;
            }
            waiting[kept++] = id;
            continue;
        }
        stage.deferred = false;
        stage.drained_at = now();
        flush_peer(*peer);
    }
    if (kept != 0) {
        std::lock_guard lock(deferred_mutex_);
        deferred_peers_.insert(deferred_peers_.end(), waiting.begin(), waiting.begin() + static_cast<std::ptrdiff_t>(kept));
    }
}

Clock::time_point NodeImpl::deferred_deadline() const {
    std::vector<PeerId> waiting;
    {
        std::lock_guard lock(deferred_mutex_);
        if (deferred_peers_.empty()) return Clock::time_point::max();
        waiting = deferred_peers_;
    }
    Clock::time_point next = Clock::time_point::max();
    for (const PeerId id : waiting) {
        if (const Peer* peer = find_peer(id)) {
            SendLock sending(peer->send_mutex);
            if (peer->stage.deferred) next = std::min(next, peer->stage.drained_at + kDeferredCoalesce);
        }
    }
    return next;
}

namespace {

// End of the run of packets that starts at first: packets of the first one's size, then at most one shorter. A run
// goes out in one segmentation-offload call.
std::size_t run_end(const OutBatch& batch, std::size_t first, std::size_t last) {
    const std::size_t segment = batch.frames[first].size;
    std::size_t end = first + 1;
    while (end < last && batch.frames[end].size == segment) ++end;
    if (end < last && batch.frames[end].size < segment) ++end;
    return end;
}

// The system calls a chunk of a batch turns into, in order. A run of equal-size packets is one segmentation-offload
// call when the system has it. Every other packet is a call of its own, except that where sendmmsg exists the
// neighbouring ones (packets of different sizes) go out together in one call. account() counts the calls and transmit()
// makes them from the same plan.
struct SendCall {
    std::size_t begin;
    std::size_t end;
    bool offload;  // one segmented send of [begin, end); otherwise [begin, end) are separate datagrams
};

template <class Visit>
void plan_calls(const OutBatch& batch, std::size_t first, std::size_t last, bool offload, Visit&& visit) {
    std::size_t pending = first;  // start of the datagrams waiting to be sent together
    const auto flush = [&](std::size_t end) {
        if (end <= pending) return;
        if (net::kHasSendMany) {
            visit(SendCall{pending, end, false});
        } else {
            for (std::size_t i = pending; i < end; ++i) visit(SendCall{i, i + 1, false});
        }
    };
    for (std::size_t run = first; run < last;) {
        const std::size_t end = run_end(batch, run, last);
        if (end - run > 1 && offload) {
            flush(run);
            visit(SendCall{run, end, true});
            pending = end;
        }
        run = end;
    }
    flush(last);
}

}  // namespace

// Statistics and simulated loss are settled under the lock, so transmit() touches nothing shared.
void NodeImpl::account(OutBatch& batch) {
    bump(stats_.datagrams_sent, batch.count);
    const double loss = loss_.load(std::memory_order_relaxed);
    if (loss > 0.0 || conditioner_.active()) {
        batch.lossy = true;
        bump(stats_.send_calls, batch.count);
        std::uniform_real_distribution<double> dice(0.0, 1.0);
        std::lock_guard rng(loss_mutex_);
        for (std::size_t i = 0; i < batch.count; ++i) batch.frames[i].drop = loss > 0.0 && dice(loss_rng_) < loss;
        return;
    }
    const bool offload = segmented_.offload_available();
    for (std::size_t first = 0; first < batch.count; first += kPipelineChunk) {
        const std::size_t last = std::min(batch.count, first + kPipelineChunk);
        plan_calls(batch, first, last, offload, [&](const SendCall& call) {
            if (call.offload) bump(stats_.offloaded_batches);
            bump(stats_.send_calls);
        });
    }
}

// Seals and sends a batch without the lock. Chunks of kPipelineChunk packets go out as soon as they are sealed, so
// the receiver starts opening the first ones while the rest are still being sealed.
void NodeImpl::transmit(OutBatch& batch) {
    Byte* base = batch.buffer.data();
    const SealKeys& cipher = batch.keys;
    for (std::size_t first = 0; first < batch.count; first += kPipelineChunk) {
        const std::size_t last = std::min(batch.count, first + kPipelineChunk);
        for (std::size_t i = first; i < last; ++i) {
            const StagedFrame& frame = batch.frames[i];
            if (!frame.seal || frame.drop) continue;
            Byte* bytes = base + frame.offset;
            Byte* body = bytes + kHeaderSize;
            cipher.seal(frame.sequence, BufferView(bytes, kHeaderSize), body, frame.body, body, body + frame.body);
        }
        if (batch.lossy) {
            for (std::size_t i = first; i < last; ++i) {
                const StagedFrame& frame = batch.frames[i];
                if (!frame.drop) conditioner_.submit(udp_, base + frame.offset, frame.size, batch.to);
            }
            continue;
        }
        plan_calls(batch, first, last, segmented_.offload_available(), [&](const SendCall& call) {
            const StagedFrame& head = batch.frames[call.begin];
            const StagedFrame& tail = batch.frames[call.end - 1];
            net::IoResult sent;
            std::size_t datagrams = call.end - call.begin;
            if (const double refusal = refusal_.load(std::memory_order_relaxed); refusal > 0.0) {
                thread_local std::mt19937 dice{std::random_device{}()};
                if (std::uniform_real_distribution<double>(0.0, 1.0)(dice) < refusal) sent.status = net::IoStatus::WouldBlock;
            }
            if (sent.status == net::IoStatus::WouldBlock) {
                sent.bytes = 0;
            } else if (call.offload) {
                sent = segmented_.send(udp_, base + head.offset, tail.offset + tail.size - head.offset, head.size, batch.to);
                sent.bytes = sent.status == net::IoStatus::Ok ? datagrams : 0;
            } else if (datagrams == 1) {
                sent = net::send_to(udp_, base + head.offset, head.size, batch.to);
                sent.bytes = sent.status == net::IoStatus::Ok ? 1 : 0;
            } else {
                std::array<net::DatagramRef, kPipelineChunk> refs;
                for (std::size_t i = 0; i < datagrams; ++i) {
                    const StagedFrame& frame = batch.frames[call.begin + i];
                    refs[i] = {base + frame.offset, frame.size};
                }
                sent = net::send_many(udp_, refs.data(), datagrams, batch.to);
            }
            if (sent.status == net::IoStatus::WouldBlock) note_refused(batch.peer, batch.to, datagrams - sent.bytes);
        });
    }
}

// The socket's send buffer was full: these datagrams were not sent. Counted for the node and the peer, and reported
// to the application as Error::WouldBlock through on_error, at most once per kRefusalReportInterval, so a flood does
// not become a flood of events.
void NodeImpl::note_refused(const std::shared_ptr<Peer>& peer, const Endpoint& to, std::size_t datagrams) {
    bump(stats_.send_refused, datagrams);
    if (peer) peer->refused.fetch_add(datagrams, std::memory_order_relaxed);
    const std::int64_t now = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count();
    std::int64_t last = last_refusal_report_ns_.load(std::memory_order_relaxed);
    constexpr std::int64_t interval = std::chrono::duration_cast<std::chrono::nanoseconds>(kRefusalReportInterval).count();
    if (now - last < interval || !last_refusal_report_ns_.compare_exchange_strong(last, now)) return;
    Event event;
    event.kind = Event::Kind::Failed;
    event.peer = peer ? PeerHandle{peer->id} : PeerHandle{};
    event.error = Error::WouldBlock;
    event.endpoint = to;
    emit(std::move(event));
    if (!on_loop_thread()) wake();  // the loop delivers events: do not leave this one until the next timer
}

// --- Sending messages -----------------------------------------------------------------------------------------------

namespace {

// A message too large for a packet of its own starts in the room left in the open packet, when that is at least
// kMinHeadPiece, then fills whole packets (B4). Returns the size of that head piece, or 0.
std::size_t head_piece(std::size_t room) {
    const std::size_t overhead = frames::message_overhead(frames::flags::kReliable | frames::flags::kFragment, room);
    return room >= overhead + kMinHeadPiece ? room - overhead : 0;
}

std::size_t piece_count(std::size_t size, std::size_t head, std::size_t full) {
    return (head != 0 ? 1 : 0) + (size - head + full - 1) / full;
}

}  // namespace

Result<void> NodeImpl::send_udp(Peer& peer, const MessageSource& source, std::size_t original_size, bool compressed,
                                SendFlags flags, std::uint8_t channel) {
    if (original_size > config_.max_udp_message_size || original_size > config_.max_message_size) {
        return Error::MessageTooLarge;
    }
    const std::size_t size = source.size();
    const std::size_t piece = full_piece(peer);
    const std::size_t limit = payload_limit(peer);
    if ((size + piece - 1) / piece > kMaxFragments) return Error::MessageTooLarge;

    const bool reliable = has_flag(flags, SendFlags::Reliable);
    std::uint8_t frame_flags = compressed ? frames::flags::kCompressed : 0;
    if (reliable) {
        frame_flags |= frames::flags::kReliable;
        if (has_flag(flags, SendFlags::Unordered)) frame_flags |= frames::flags::kUnordered;
    } else if (has_flag(flags, SendFlags::Sequenced)) {
        frame_flags |= frames::flags::kSequenced;
    }

    set_deferring(has_flag(flags, SendFlags::Deferred));
    if (!reliable) {
        send_unreliable(peer, source, frame_flags, channel);
        set_deferring(false);
        return {};
    }

    Reliability& rel = peer.reliability;
    std::size_t head = 0;
    std::size_t count = 1;
    if (frames::message_overhead(frame_flags, size) + size > limit &&
        frames::message_overhead(frame_flags | frames::flags::kToEnd, size) + size <= limit) {
        frame_flags |= frames::flags::kToEnd;  // fits a packet of its own without its length field
    } else if (frames::message_overhead(frame_flags, size) + size > limit) {
        frame_flags |= frames::flags::kFragment;
        // The head piece is cut to the open packet only when it goes into it now: nothing waits to be sent first.
        const bool idle = rel.resend.empty() && !rel.unsent();
        if (idle && peer.stage.open && (peer.stage.eliciting || window_open(rel))) {
            head = head_piece(packet_room(peer));
        }
        count = piece_count(size, head, piece);
    }
    if (rel.chunks.size() + count > kMaxChunks || rel.stored_bytes + size > kMaxStoredBytes) {
        set_deferring(false);
        return Error::WouldBlock;
    }

    const bool unordered = (frame_flags & frames::flags::kUnordered) != 0;
    const std::uint32_t id = unordered ? rel.next_unordered[channel]++ : rel.next_ordered[channel]++;
    const Byte* data = store_message(rel, source, rel.chunk_end() + count);
    rel.stored_bytes += size;
    std::size_t offset = 0;
    const std::uint64_t first_chunk = rel.chunk_end();
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t length = count == 1 ? size : i == 0 && head != 0 ? head : std::min(piece, size - offset);
        OutChunk& chunk = rel.chunks.push_back();
        chunk.data = data != nullptr ? data + offset : nullptr;
        chunk.id = id;
        chunk.offset = static_cast<std::uint32_t>(offset);
        chunk.length = static_cast<std::uint16_t>(length);
        chunk.index = static_cast<std::uint16_t>(i);
        chunk.count = static_cast<std::uint16_t>(count);
        chunk.channel = channel;
        chunk.flags = frame_flags;
        offset += length;
        if (rel.lanes) rel.lanes->push(channel, first_chunk + i);
    }
    fill(peer);
    set_deferring(false);
    return {};
}

void NodeImpl::send_unreliable(Peer& peer, const MessageSource& source, std::uint8_t flags, std::uint8_t channel) {
    const std::size_t size = source.size();
    frames::Message message;
    message.flags = flags;
    message.channel = channel;
    message.id = peer.unreliable.next_message++;

    const std::size_t limit = payload_limit(peer);
    const std::size_t whole = frames::message_overhead(flags, size) + size;
    if (whole > limit &&
        frames::message_overhead(flags | frames::flags::kToEnd, size) + size <= limit) {
        // A packet of its own, without the length field.
        close_packet(peer);
        open_packet(peer);
        message.flags |= frames::flags::kToEnd;
        message.length = static_cast<std::uint32_t>(size);
        source.copy(0, size, begin_frame(peer, message));
        close_packet(peer);
        return;
    }
    if (whole <= limit) {
        if (packet_room(peer) < whole) close_packet(peer);
        open_packet(peer);
        message.length = static_cast<std::uint32_t>(size);
        source.copy(0, size, begin_frame(peer, message));
        return;
    }

    message.flags |= frames::flags::kFragment;
    const std::size_t head = peer.stage.open ? head_piece(packet_room(peer)) : 0;
    const std::size_t full = full_piece(peer);
    const std::size_t count = piece_count(size, head, full);
    message.count = static_cast<std::uint16_t>(count);
    std::size_t offset = 0;
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t length = i == 0 && head != 0 ? head : std::min(full, size - offset);
        message.index = static_cast<std::uint16_t>(i);
        message.offset = static_cast<std::uint32_t>(offset);
        message.length = static_cast<std::uint32_t>(length);
        if (packet_room(peer) < frames::message_overhead(message.flags, length) + length) close_packet(peer);
        open_packet(peer);
        source.copy(offset, length, begin_frame(peer, message));
        offset += length;
    }
}

// --- Reliable pieces (B2, H2) ---------------------------------------------------------------------------------------

// Copies a reliable message once; its pieces point into the copy until they are retired. end: the id after its last
// piece, so the block is released once every piece in it is retired.
const Byte* NodeImpl::store_message(Reliability& rel, const MessageSource& source, std::uint64_t end) {
    const std::size_t size = source.size();
    if (size == 0) return nullptr;
    if (rel.store.empty() || rel.store.back().buffer.capacity() - rel.store.back().used < size) {
        rel.store.emplace_back().buffer = pool_.acquire(size);
    }
    ChunkStore& block = rel.store.back();
    Byte* out = block.buffer.data() + block.used;
    source.copy(0, size, out);
    block.used += size;
    block.end = end;
    return out;
}

void NodeImpl::retire_chunks(Reliability& rel) {
    while (!rel.chunks.empty() && rel.chunks.front().acked) {
        rel.stored_bytes -= rel.chunks.front().length;
        rel.chunks.pop_front();
    }
    while (!rel.store.empty() && rel.store.front().end <= rel.chunks.base()) {
        if (rel.store.size() == 1) {
            rel.store.front().used = 0;  // kept for the next messages
            break;
        }
        rel.store.pop_front();
    }
}

// Frames waiting pieces into the open packet, pieces of lost or probed packets first, while the window has room. A
// piece that does not fit the open packet closes it and starts the next one.
void NodeImpl::fill(Peer& peer) {
    Reliability& rel = peer.reliability;
    Staging& stage = peer.stage;
    while (true) {
        while (!rel.resend.empty() && (rel.retired(rel.resend.front()) || rel.chunk(rel.resend.front()).acked)) {
            if (!rel.retired(rel.resend.front())) rel.chunk(rel.resend.front()).queued = false;
            rel.resend.pop_front();
        }
        const bool resend = !rel.resend.empty();
        if (!resend && !rel.unsent()) return;
        std::uint8_t lane = 0;
        if (!resend && rel.lanes) {
            std::shared_lock table(lane_mutex_);
            lane = rel.lanes->pick(lane_table_);
        }
        const std::uint64_t id = resend ? rel.resend.front() : rel.lanes ? rel.lanes->front(lane) : rel.next_unsent;
        OutChunk& chunk = rel.chunk(id);
        const std::size_t need = frames::message_overhead(chunk.flags, chunk.length) + chunk.length;
        const bool to_end = (chunk.flags & frames::flags::kToEnd) != 0;
        if (stage.open && (packet_room(peer) < need || stage.to_end || (to_end && stage.open_size != 0))) {
            close_packet(peer);
        }
        if (!(stage.open && stage.eliciting)) {
            // New data and retransmissions both wait for room in the window; only a probe may go past it.
            const bool room = window_open(rel) || (resend && !rel.cc.enabled() && rel.sent.can_launch(kSentRing - 1));
            if (room && !rel.cc.pace(now(), rel.srtt)) {
                rel.cc.mark_limited();
                return;
            }
            if (!room && !(resend && rel.sent.can_launch(kSentRing - 1) && rel.cc.take_probe_credit())) {
                rel.cc.mark_limited();
                return;
            }
        }

        open_packet(peer);
        frames::Message message;
        message.flags = chunk.flags;
        message.channel = chunk.channel;
        message.id = chunk.id;
        message.index = chunk.index;
        message.count = chunk.count;
        message.offset = chunk.offset;
        message.length = chunk.length;
        Byte* payload = begin_frame(peer, message);
        if (chunk.length != 0) std::memcpy(payload, chunk.data, chunk.length);
        if (chunk.carrier == OutChunk::kUnsent) chunk.first_sent = now();
        chunk.carrier = OutChunk::kInOpenPacket;
        stage.chunks.push_back(id);
        stage.eliciting = true;
        if (resend) {
            chunk.queued = false;
            rel.resend.pop_front();
        } else if (rel.lanes) {
            std::shared_lock table(lane_mutex_);
            rel.lanes->pop(lane, chunk.length, lane_table_);
        } else {
            ++rel.next_unsent;
        }
        if (to_end) close_packet(peer);
    }
}

void NodeImpl::requeue(Reliability& rel, std::uint64_t id, bool front) {
    if (rel.retired(id)) return;
    OutChunk& chunk = rel.chunk(id);
    if (chunk.acked || chunk.queued) return;
    chunk.queued = true;
    if (front) {
        rel.resend.push_front(id);
    } else {
        rel.resend.push_back(id);
    }
}

// A lost packet leaves the window; its pieces that no newer packet carries are framed again.
void NodeImpl::lose(Peer& peer, SentPacket& packet) {
    Reliability& rel = peer.reliability;
    bool any = false;
    for (const std::uint64_t id : packet.chunks) {
        if (rel.retired(id)) continue;
        const OutChunk& chunk = rel.chunk(id);
        if (chunk.acked || chunk.queued || chunk.carrier != packet.index) continue;
        requeue(rel, id, false);
        any = true;
    }
    rel.lost.push_back({packet.number, packet.index, packet.sent_at});
    if (rel.lost.size() > kLostRecords) rel.lost.pop_front();
    rel.sent.release(packet);
    if (any) bump(stats_.fast_retransmissions);
}

// --- Acknowledgments ------------------------------------------------------------------------------------------------

bool NodeImpl::record_received(Peer& peer, std::uint64_t number) {
    Reliability& rel = peer.reliability;
    auto& ranges = rel.received;
    const bool expected = ranges.empty() ? number == 0 : number == ranges[0].high + 1;
    if (ranges.empty() || number > ranges[0].high) rel.largest_received_at = now();

    // ranges is descending: find the first range that starts at or below number.
    std::size_t i = 0;
    while (i < ranges.size() && ranges[i].low > number) ++i;
    if (i < ranges.size() && number <= ranges[i].high) return false;
    const bool joins_below = i < ranges.size() && ranges[i].high + 1 == number;
    const bool joins_above = i > 0 && number + 1 == ranges[i - 1].low;
    if (!joins_below && !joins_above && ranges.size() == frames::kMaxAckRanges && rel.ack_pending) {
        // The oldest range is about to be dropped: report it first, or the sender would never hear of its packets
        // (many gaps, from lost unreliable packets for example, between two acks).
        send_ack(peer);
    }
    if (joins_below && joins_above) {
        ranges[i - 1].low = ranges[i].low;
        ranges.erase(ranges.begin() + static_cast<std::ptrdiff_t>(i));
    } else if (joins_below) {
        ranges[i].high = number;
    } else if (joins_above) {
        ranges[i - 1].low = number;
    } else {
        ranges.insert(ranges.begin() + static_cast<std::ptrdiff_t>(i), frames::AckRange{number, number});
    }
    while (ranges.size() > frames::kMaxAckRanges) ranges.pop_back();
    while (ranges.size() > 1 && ranges.back().high + kAckHistory < ranges[0].high) ranges.pop_back();
    return expected;
}

// An ack goes out at once: in the open packet when it fits, or in a packet of its own.
void NodeImpl::send_ack(Peer& peer) {
    Reliability& rel = peer.reliability;
    if (!rel.ack_pending || rel.received.empty()) return;
    close_packet(peer);
    if (rel.ack_pending) {
        open_packet(peer);
        close_packet(peer);
    }
    mark_staged(peer, false);
}

void NodeImpl::schedule_ack(Peer& peer, bool immediate) {
    Reliability& rel = peer.reliability;
    ++rel.unacked;
    if (!rel.ack_pending) {
        rel.ack_pending = true;
        rel.ack_deadline = now() + kAckDelay;
    }
    if (immediate || rel.unacked >= kAckEvery) {
        if (!rx_batch_) {
            send_ack(peer);
            return;
        }
        if (!rel.ack_now) {
            rel.ack_now = true;
            ack_now_.push_back(peer.id);
        }
    }
}

// Bytes acknowledged per second, from spans of at least one round trip (at least 1 ms) so a burst of acks is not read
// as a rate. The first span only sets the origin.
void NodeImpl::update_delivery_rate(Reliability& rel, Clock::time_point now) {
    if (rel.rate_stamp == Clock::time_point{}) {
        rel.rate_stamp = now;
        rel.rate_bytes = 0;
        return;
    }
    const Clock::duration span = now - rel.rate_stamp;
    if (span < std::max<Clock::duration>(rel.srtt, 1ms)) return;
    const double sample = static_cast<double>(rel.rate_bytes) / std::chrono::duration<double>(span).count();
    rel.delivery_rate = rel.delivery_rate == 0.0 ? sample : rel.delivery_rate * 0.75 + sample * 0.25;
    rel.rate_bytes = 0;
    rel.rate_stamp = now;
}

void NodeImpl::update_rtt(Peer& peer, Clock::duration sample) {
    Reliability& rel = peer.reliability;
    rel.latest_rtt = sample;
    if (!rel.has_rtt) {
        rel.srtt = sample;
        rel.rttvar = sample / 2;
        rel.has_rtt = true;
    } else {
        const Clock::duration delta = rel.srtt > sample ? rel.srtt - sample : sample - rel.srtt;
        rel.rttvar = (rel.rttvar * 3 + delta) / 4;
        rel.srtt = (rel.srtt * 7 + sample) / 8;
    }
    // Probe timeout (RFC 9002): srtt + max(4 rttvar, 1 ms) + the peer's ack delay.
    const Clock::duration variance = std::max<Clock::duration>(1ms, rel.rttvar * 4);
    rel.rto = std::clamp<Clock::duration>(rel.srtt + variance + kAckDelay, config_.reliable_min_rto, kMaxRto);
}

// The first probe after the last send is a tail probe (RFC 8985): 2 srtt plus the peer's ack delay, so a lost last
// packet is repaired about one round trip after its ack was due rather than after the full probe timeout. Later
// probes wait for the probe timeout, doubled each time.
Clock::duration NodeImpl::probe_delay(const Reliability& rel) const {
    if (rel.probes == 0) {
        if (!rel.has_rtt) return rel.rto;
        return std::min<Clock::duration>(rel.rto, rel.srtt * 2 + kAckDelay + kTailProbeSlack);
    }
    const unsigned shift = std::min(rel.probes - 1, 5u);
    return std::min<Clock::duration>(rel.rto * (1 << shift), 2s);
}

Clock::time_point NodeImpl::reliability_deadline(const Peer& peer) const {
    const Reliability& rel = peer.reliability;
    Clock::time_point next = Clock::time_point::max();
    if (rel.ack_pending) next = std::min(next, rel.ack_deadline);
    if (rel.cc.paced_until() != Clock::time_point{} && (!rel.resend.empty() || rel.unsent())) {
        next = std::min(next, rel.cc.paced_until());
    }
    if (rel.loss_armed) {
        next = std::min(next, rel.loss_time);
    } else if (!rel.sent.empty()) {
        next = std::min(next, rel.last_eliciting + probe_delay(rel));
    }
    return next;
}

// A packet declared lost that the peer then acknowledges was not lost, only late. Its pieces were framed again for
// nothing and, worse, the loss was counted as a sign of congestion: on a path that reorders, CUBIC would keep cutting
// the window for packets that arrive. So the loss is taken back (the window it cost is restored), and the thresholds
// grow to cover the lateness seen (RFC 9002 6.1.1, 6.1.2): by how many packets it was overtaken, and for how long.
void NodeImpl::spurious_losses(Peer& peer, const frames::Ack& ack, Clock::time_point now) {
    Reliability& rel = peer.reliability;
    for (auto it = rel.lost.begin(); it != rel.lost.end();) {
        bool acknowledged = false;
        for (std::size_t r = 0; r < ack.count && !acknowledged; ++r) {
            acknowledged = it->number >= ack.ranges[r].low && it->number <= ack.ranges[r].high;
        }
        if (!acknowledged) {
            ++it;
            continue;
        }
        const std::uint64_t overtaken = rel.largest_acked > it->index ? rel.largest_acked - it->index : 0;
        rel.reorder_threshold = static_cast<unsigned>(std::min<std::uint64_t>(
            std::max<std::uint64_t>(rel.reorder_threshold, overtaken + 1), kMaxReorderThreshold));
        const Clock::duration lateness = now - it->sent_at;
        const Clock::duration base = rel.has_rtt ? std::max(rel.srtt, rel.latest_rtt) : Clock::duration::zero();
        if (lateness > base) rel.reorder_extra = std::min<Clock::duration>(std::max(rel.reorder_extra, lateness - base), kMaxReorderExtra);
        rel.reorder_seen_at = now;
        rel.cc.on_spurious_loss(it->index);
        bump(stats_.spurious_losses);
        it = rel.lost.erase(it);
    }
}

// Every packet number is used once, so an ack names the transmission that arrived and the round trip sample is
// never ambiguous. Only the packets in the ranges are visited: the ring is searched for the first one of each range.
void NodeImpl::on_ack(Peer& peer, const frames::Ack& ack) {
    if (peer.transport != Transport::Udp) return violation(peer);
    Reliability& rel = peer.reliability;
    SentWindow& sent = rel.sent;
    const auto now = this->now();
    bump(stats_.acks_received);

    std::uint64_t largest = rel.largest_acked;
    bool progress = false;
    const std::size_t in_flight = sent.size();
    std::uint32_t grown = 0;  // acknowledged packets sent after the last window reduction
    for (std::size_t r = 0; r < ack.count && !sent.empty(); ++r) {
        const frames::AckRange& range = ack.ranges[r];
        for (std::uint64_t index = sent.lower_bound(range.low); index != sent.next(); ++index) {
            SentPacket& packet = sent.slot(index);
            if (packet.number > range.high) break;
            if (!packet.live || packet.index != index) continue;
            if (packet.number == ack.ranges[0].high) {
                Clock::duration sample = now - packet.sent_at;
                const auto delay = std::chrono::microseconds(std::min<std::uint64_t>(ack.delay_us, 0xFFFFFFFF));
                if (sample > delay) sample -= delay;
                update_rtt(peer, sample);
                rel.cc.on_rtt(sample, now, index, sent.next());
            }
            if (index >= rel.cc.recovery_end()) ++grown;
            for (const std::uint64_t id : packet.chunks) {
                if (rel.retired(id)) continue;
                OutChunk& chunk = rel.chunk(id);
                if (!chunk.acked) rel.rate_bytes += chunk.length;
                chunk.acked = true;
            }
            largest = std::max(largest, index);
            sent.release(packet);
            progress = true;
        }
    }
    if (!rel.lost.empty()) spurious_losses(peer, ack, now);
    if (progress) {
        rel.any_acked = true;
        rel.largest_acked = largest;
        rel.probes = 0;
        rel.cc.on_acked(grown, in_flight, now, rel.srtt);
        update_delivery_rate(rel, now);
        retire_chunks(rel);
    }

    detect_losses(peer, now);
    fill(peer);
}

// A packet is lost when 3 or more ack-eliciting packets sent after it were acknowledged, or when one was and it is
// older than 9/8 of the round trip (QUIC, RFC 9002). Send indices are compared, and every transmission has its own,
// so a retransmission is judged against what was sent after it. The ring is in send order, so the walk stops at the
// first packet still in time and arms the loss timer for it.
void NodeImpl::detect_losses(Peer& peer, Clock::time_point now) {
    Reliability& rel = peer.reliability;
    rel.loss_armed = false;
    if (!rel.any_acked) return;
    // Reordering seen long ago is forgotten, so a path that stopped reordering gets its fast recovery back.
    if (rel.reorder_seen_at != Clock::time_point{} && now - rel.reorder_seen_at > kReorderMemory) {
        rel.reorder_threshold = kFastRetransmitThreshold;
        rel.reorder_extra = Clock::duration::zero();
        rel.reorder_seen_at = Clock::time_point{};
    }
    const Clock::duration loss_delay =
        (rel.has_rtt ? std::max(rel.srtt, rel.latest_rtt) * 9 / 8 + 50us : 10ms) + rel.reorder_extra;
    while (SentPacket* packet = rel.sent.oldest_live()) {
        if (packet->index >= rel.largest_acked) break;
        const bool by_count = rel.largest_acked - packet->index >= rel.reorder_threshold;
        if (!by_count && now - packet->sent_at < loss_delay) {
            rel.loss_armed = true;
            rel.loss_time = packet->sent_at + loss_delay;
            break;
        }
        if (rel.cc.on_loss(packet->index, rel.sent.next(), rel.srtt)) bump(stats_.congestion_events);
        lose(peer, *packet);
    }
}

void NodeImpl::reliability_timers(Peer& peer, Clock::time_point now) {
    Reliability& rel = peer.reliability;
    if (rel.ack_pending && now >= rel.ack_deadline) send_ack(peer);
    if (rel.cc.paced_until() != Clock::time_point{} && now >= rel.cc.paced_until()) {
        rel.cc.clear_pacing();
        fill(peer);
        close_packet(peer);
    }
    if (rel.loss_armed) {
        if (now >= rel.loss_time) {
            detect_losses(peer, now);
            fill(peer);
        }
    } else if (!rel.sent.empty() && now - rel.last_eliciting >= probe_delay(rel)) {
        probe(peer, now);
    }
}

// The probe frames again the pieces of the newest packet in flight: once it is acknowledged, loss detection finds the
// others. When a tail probe went unanswered, the pieces of the packet sent longest ago, the most likely to be lost,
// go with it. The probed packets stay in flight: an ack for them still counts.
void NodeImpl::probe(Peer& peer, Clock::time_point now) {
    Reliability& rel = peer.reliability;
    if (!rel.chunks.empty() && rel.chunks.front().carrier != OutChunk::kUnsent &&
        now - rel.chunks.front().first_sent > config_.idle_timeout) {
        rel.expired = true;  // closing needs mutex_: run_reliability_timers does it
        return;
    }
    const auto outstanding = [&](const SentPacket& packet) {
        return std::any_of(packet.chunks.begin(), packet.chunks.end(),
                           [&](std::uint64_t id) { return !rel.retired(id) && !rel.chunk(id).acked; });
    };
    SentPacket* last = nullptr;
    for (std::uint64_t index = rel.sent.next(); index != rel.sent.oldest() && last == nullptr;) {
        --index;
        SentPacket* packet = rel.sent.find(index);
        if (packet != nullptr && outstanding(*packet)) last = packet;
    }
    if (last == nullptr) {
        // Every piece in flight was acknowledged through other packets: nothing is left to protect. The window is
        // empty now, and with nothing in flight no timer and no ack would ever call fill() again: the waiting pieces
        // must go now, or the session stalls with its backlog until the idle timeout.
        while (SentPacket* packet = rel.sent.oldest_live()) rel.sent.release(*packet);
        fill(peer);
        close_packet(peer);
        return;
    }

    const bool tail_probe = rel.probes == 0;
    ++rel.probes;
    // Three probes in a row went unanswered: not a lost packet but a path that stopped carrying anything.
    if (rel.probes == 3) {
        rel.cc.on_persistent(rel.sent.next());
        bump(stats_.congestion_events);
    }
    bump(stats_.retransmissions);
    if (tail_probe) bump(stats_.tail_probes);
    rel.cc.grant_probe_credit();
    for (auto it = last->chunks.rbegin(); it != last->chunks.rend(); ++it) requeue(rel, *it, true);
    if (SentPacket* first = rel.sent.oldest_live(); !tail_probe && first != last && outstanding(*first)) {
        bump(stats_.retransmissions);
        for (auto it = first->chunks.rbegin(); it != first->chunks.rend(); ++it) requeue(rel, *it, true);
    }
    // Probes may use the whole ring; when even that is full, the oldest packet is given up as lost.
    if (!rel.sent.can_launch(kSentRing - 1)) {
        if (SentPacket* oldest = rel.sent.oldest_live()) lose(peer, *oldest);
    }
    fill(peer);
    close_packet(peer);
}

OutChunk& ChunkRing::push_back() {
    if (size_ == slots_.size()) {
        std::vector<OutChunk> grown(std::max<std::size_t>(64, slots_.size() * 2));
        const std::uint64_t mask = grown.size() - 1;
        for (std::uint64_t id = base_; id != base_ + size_; ++id) grown[id & mask] = slots_[id & mask_];
        slots_.swap(grown);
        mask_ = mask;
    }
    OutChunk& chunk = slots_[(base_ + size_) & mask_];
    chunk = OutChunk{};
    ++size_;
    return chunk;
}

// --- Sent window ----------------------------------------------------------------------------------------------------

SentPacket& SentWindow::launch(std::uint64_t number, Clock::time_point now) {
    if (!slots_) slots_ = std::make_unique<std::array<SentPacket, kSentRing>>();
    const std::uint64_t index = next_++;
    SentPacket& packet = slot(index);
    packet.number = number;
    packet.index = index;
    packet.sent_at = now;
    packet.chunks.clear();
    packet.live = true;
    ++count_;
    return packet;
}

void SentWindow::release(SentPacket& packet) noexcept {
    packet.live = false;
    packet.chunks.clear();
    --count_;
    while (oldest_ != next_ && !slot(oldest_).live) ++oldest_;
}

SentPacket* SentWindow::newest_live() noexcept {
    for (std::uint64_t index = next_; index != oldest_;) {
        --index;
        if (SentPacket* packet = find(index)) return packet;
    }
    return nullptr;
}

std::uint64_t SentWindow::lower_bound(std::uint64_t number) noexcept {
    std::uint64_t low = oldest_;
    std::uint64_t high = next_;
    while (low < high) {
        const std::uint64_t middle = low + (high - low) / 2;
        if (slot(middle).number < number) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    return low;
}

}  // namespace zephyr::detail
