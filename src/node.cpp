#include <algorithm>
#include <cstring>

#include "node_impl.hpp"

#ifdef _WIN32
#include <timeapi.h>
#pragma comment(lib, "winmm.lib")
#endif

namespace zephyr {

Node::Node(NodeConfig config) : impl_(std::make_unique<detail::NodeImpl>(std::move(config))) {}
Node::~Node() = default;

void Node::on_peer_connected(PeerCallback callback) { impl_->set_on_connected(std::move(callback)); }
void Node::on_peer_disconnected(DisconnectCallback callback) { impl_->set_on_disconnected(std::move(callback)); }
void Node::on_message(MessageCallback callback) { impl_->set_on_message(std::move(callback)); }
void Node::on_error(ErrorCallback callback) { impl_->set_on_error(std::move(callback)); }
void Node::on_authenticate(AuthCallback callback) { impl_->set_on_authenticate(std::move(callback)); }

Result<void> Node::start() { return impl_->start(); }
void Node::stop() { impl_->stop(); }
bool Node::running() const noexcept { return impl_->running(); }

Result<PeerHandle> Node::connect(const Endpoint& endpoint, const ConnectOptions& options) {
    return impl_->connect(endpoint, options);
}

Result<PeerHandle> Node::connect(std::string_view address, const ConnectOptions& options) {
    auto endpoint = Endpoint::parse(address);
    if (!endpoint) return endpoint.error();
    return impl_->connect(endpoint.value(), options);
}

void Node::disconnect(PeerHandle peer) { impl_->disconnect(peer); }

Result<void> Node::send_to(PeerHandle peer, std::span<const std::uint8_t> data, SendFlags flags,
                           std::uint8_t channel) {
    const BufferView parts[1] = {data};
    return impl_->send(peer, parts, flags, channel);
}

Result<void> Node::send_to(PeerHandle peer, std::span<const std::span<const std::uint8_t>> parts, SendFlags flags,
                           std::uint8_t channel) {
    return impl_->send(peer, parts, flags, channel);
}

std::size_t Node::broadcast(std::span<const std::uint8_t> data, SendFlags flags, std::uint8_t channel) {
    const BufferView parts[1] = {data};
    return impl_->broadcast(parts, flags, channel);
}

void Node::flush() { impl_->flush(); }

std::size_t Node::poll(std::size_t max_events) { return impl_->poll(max_events); }

Result<Endpoint> Node::discover_public_endpoint(const Endpoint& stun_server, std::chrono::milliseconds timeout) {
    return impl_->discover_public_endpoint(stun_server, timeout);
}

std::uint16_t Node::port() const noexcept { return impl_->port(); }
const PublicKey& Node::public_key() const noexcept { return impl_->public_key(); }
std::vector<PeerHandle> Node::peers() const { return impl_->peers(); }
Result<Endpoint> Node::remote_endpoint(PeerHandle peer) const { return impl_->remote_endpoint(peer); }
Result<PublicKey> Node::peer_identity(PeerHandle peer) const { return impl_->peer_identity(peer); }
NodeStats Node::stats() const { return impl_->stats(); }

}  // namespace zephyr

namespace zephyr::detail {

void MessageSource::copy(std::size_t offset, std::size_t length, Byte* out) const noexcept {
    for (const BufferView part : parts_) {
        if (length == 0) return;
        if (offset >= part.size()) {
            offset -= part.size();
            continue;
        }
        const std::size_t take = std::min(length, part.size() - offset);
        std::memcpy(out, part.data() + offset, take);
        out += take;
        length -= take;
        offset = 0;
    }
}

NodeImpl::NodeImpl(NodeConfig config)
    : config_(std::move(config)),
      identity_(config_.identity ? *config_.identity : Identity()),
      pool_(config_.buffer_size, config_.initial_buffers),
      datagram_pool_(kMaxDatagram + 64, 64) {
    std::array<Byte, 4> seed{};
    random_bytes(seed);
    std::uint32_t value = 0;
    std::memcpy(&value, seed.data(), sizeof(value));
    loss_rng_.seed(value);
}

NodeImpl::~NodeImpl() { stop(); }

void NodeImpl::update_callbacks(const std::function<void(Callbacks&)>& change) {
    std::lock_guard lock(callbacks_mutex_);
    auto next = std::make_shared<Callbacks>(*callbacks_);
    change(*next);
    callbacks_ = std::move(next);
}

void NodeImpl::set_on_connected(Node::PeerCallback callback) {
    update_callbacks([&](Callbacks& c) { c.connected = std::move(callback); });
}

void NodeImpl::set_on_disconnected(Node::DisconnectCallback callback) {
    update_callbacks([&](Callbacks& c) { c.disconnected = std::move(callback); });
}

void NodeImpl::set_on_message(Node::MessageCallback callback) {
    update_callbacks([&](Callbacks& c) { c.message = std::move(callback); });
}

void NodeImpl::set_on_error(Node::ErrorCallback callback) {
    update_callbacks([&](Callbacks& c) { c.error = std::move(callback); });
}

void NodeImpl::set_on_authenticate(Node::AuthCallback callback) {
    std::lock_guard lock(mutex_);
    on_authenticate_ = std::move(callback);
}

Result<void> NodeImpl::bind_sockets(const Endpoint& base) {
    const auto attempt = [&](std::uint16_t port) -> Result<void> {
        auto tcp = net::open_tcp();
        if (!tcp) return tcp.error();
        net::Socket listener = std::move(tcp.value());
        (void)net::set_reuse_address(listener);
        if (auto r = net::set_nonblocking(listener); !r) return r;
        Endpoint endpoint = base;
        endpoint.port = port;
        if (auto r = net::bind(listener, endpoint); !r) return r;
        const auto bound = net::local_port(listener);
        if (!bound) return bound.error();

        auto udp = net::open_udp();
        if (!udp) return udp.error();
        net::Socket datagram = std::move(udp.value());
        if (auto r = net::set_exclusive_address(datagram); !r) return r;
        if (auto r = net::set_nonblocking(datagram); !r) return r;
        endpoint.port = bound.value();
        if (auto r = net::bind(datagram, endpoint); !r) return r;
        if (auto r = net::listen(listener, 128); !r) return r;

        listener_ = std::move(listener);
        udp_ = std::move(datagram);
        port_ = bound.value();
        return {};
    };

    if (base.port != 0) return attempt(base.port);

    constexpr std::uint32_t first = 49152;
    constexpr std::uint32_t span = 65535 - first + 1;
    for (int i = 0; i < 64; ++i) {
        std::array<Byte, 4> noise{};
        random_bytes(noise);
        std::uint32_t value = 0;
        std::memcpy(&value, noise.data(), sizeof(value));
        if (attempt(static_cast<std::uint16_t>(first + value % span))) return {};
    }
    return attempt(0);
}

Result<void> NodeImpl::start() {
    std::lock_guard lifecycle(lifecycle_mutex_);
    if (running_) return Error::AlreadyRunning;
    if (thread_.joinable()) thread_.join();

    {
        std::lock_guard lock(mutex_);
        if (auto r = net::initialize(); !r) return r;

        const auto bind_endpoint = Endpoint::resolve(config_.bind_address, config_.port);
        if (!bind_endpoint) return bind_endpoint.error();
        if (auto r = bind_sockets(bind_endpoint.value()); !r) return r;

        auto wake = net::open_udp();
        if (!wake) return wake.error();
        wake_socket_ = std::move(wake.value());
        if (auto r = net::set_nonblocking(wake_socket_); !r) return r;
        Endpoint loopback;
        loopback.address = {127, 0, 0, 1};
        if (auto r = net::bind(wake_socket_, loopback); !r) return r;
        const auto wake_port = net::local_port(wake_socket_);
        if (!wake_port) return wake_port.error();
        wake_endpoint_ = loopback;
        wake_endpoint_.port = wake_port.value();
        wake_pending_ = false;

        running_ = true;
    }

    thread_ = std::thread([this] { run(); });
    return {};
}

void NodeImpl::stop() {
    if (on_loop_thread()) {
        running_ = false;
        return;
    }
    std::lock_guard lifecycle(lifecycle_mutex_);
    running_ = false;
    wake();
    if (thread_.joinable()) thread_.join();
}

void NodeImpl::wake() {
    std::lock_guard lock(mutex_);
    if (!wake_socket_.valid() || wake_pending_.exchange(true)) return;
    const Byte byte = 0;
    net::send_to(wake_socket_, &byte, 1, wake_endpoint_);
}

void NodeImpl::drain_wake() {
    wake_pending_ = false;
    std::array<Byte, 64> sink{};
    Endpoint from;
    while (net::recv_from(wake_socket_, sink.data(), sink.size(), from).status == net::IoStatus::Ok) {
    }
}

int NodeImpl::poll_timeout(Clock::time_point now) const {
    if (!deferred_.empty()) return 0;
    Clock::time_point next = now + 1s;
    const auto consider = [&](Clock::time_point at) { next = std::min(next, at); };

    for (const auto& [id, peer] : peers_) {
        if (peer->phase == Peer::Phase::Closing) continue;
        if (peer->phase != Peer::Phase::Established) {
            consider(peer->created + config_.handshake_timeout);
            if (peer->transport == Transport::Udp && !peer->handshake_packet.empty()) {
                consider(peer->last_handshake_tx + (peer->punch ? 100ms : 300ms));
            }
            continue;
        }
        consider(peer->last_rx + config_.idle_timeout);
        consider(peer->last_tx + config_.keepalive_interval);
        if (peer->transport != Transport::Udp) continue;
        const Reliability& rel = peer->reliability;
        if (rel.ack_pending) consider(rel.ack_deadline);
        for (const auto& [sequence, entry] : rel.inflight) consider(entry.last_sent + retransmit_timeout(*peer, entry));
        if (!peer->unreliable.assemblies.empty()) consider(now + 250ms);
    }

    const auto wait = std::chrono::ceil<std::chrono::milliseconds>(next - now).count();
    return static_cast<int>(std::clamp<long long>(wait, 0, 1000));
}

void NodeImpl::emit(Event&& event) {
    std::lock_guard lock(events_mutex_);
    events_.push_back(std::move(event));
    events_pending_.store(true, std::memory_order_relaxed);
}

void NodeImpl::invoke(Event& event, const Callbacks& callbacks) {
    switch (event.kind) {
        case Event::Kind::Connected:
            if (callbacks.connected) callbacks.connected(event.peer);
            return;
        case Event::Kind::Disconnected:
            if (callbacks.disconnected) callbacks.disconnected(event.peer, event.error);
            return;
        case Event::Kind::Failed:
            if (callbacks.error) callbacks.error(event.endpoint, event.error);
            return;
        case Event::Kind::Message:
            if (callbacks.message) callbacks.message(event.peer, BufferView(event.data.data(), event.size), event.info);
            return;
    }
}

void NodeImpl::dispatch_events() {
    {
        std::lock_guard lock(events_mutex_);
        events_pending_.store(false, std::memory_order_relaxed);
        if (events_.empty()) return;
        dispatching_.swap(events_);
    }

    if (config_.dispatch == DispatchMode::Manual) {
        std::lock_guard lock(inbox_mutex_);
        for (Event& event : dispatching_) {
            if (event.kind == Event::Kind::Message && inbox_.size() >= config_.max_pending_events) continue;
            inbox_.push_back(std::move(event));
        }
        dispatching_.clear();
        return;
    }

    std::shared_ptr<const Callbacks> callbacks;
    {
        std::lock_guard lock(callbacks_mutex_);
        callbacks = callbacks_;
    }
    for (Event& event : dispatching_) invoke(event, *callbacks);
    dispatching_.clear();
}

std::size_t NodeImpl::poll(std::size_t max_events) {
    if (config_.dispatch != DispatchMode::Manual) return 0;
    std::vector<Event> taken;
    {
        std::lock_guard lock(inbox_mutex_);
        const std::size_t count = std::min(max_events, inbox_.size());
        taken.reserve(count);
        for (std::size_t i = 0; i < count; ++i) {
            taken.push_back(std::move(inbox_.front()));
            inbox_.pop_front();
        }
    }
    std::shared_ptr<const Callbacks> callbacks;
    {
        std::lock_guard lock(callbacks_mutex_);
        callbacks = callbacks_;
    }
    for (Event& event : taken) invoke(event, *callbacks);
    return taken.size();
}

void NodeImpl::run() {
    loop_thread_id_ = std::this_thread::get_id();
#ifdef _WIN32
    if (config_.high_resolution_timers) timeBeginPeriod(1);
#endif
    std::vector<net::PollFd> fds;
    std::vector<PeerId> owners;

    while (running_) {
        int timeout = 0;
        {
            std::lock_guard lock(mutex_);
            fds.clear();
            owners.clear();
            fds.push_back(net::make_poll(wake_socket_, POLLIN));
            fds.push_back(net::make_poll(listener_, POLLIN));
            fds.push_back(net::make_poll(udp_, POLLIN));
            for (const auto& [id, peer] : peers_) {
                if (peer->transport != Transport::Tcp || !peer->socket.valid()) continue;
                short events = POLLIN;
                if (peer->phase == Peer::Phase::Connecting) {
                    events = POLLOUT;
                } else if (!peer->tx_queue.empty()) {
                    events |= POLLOUT;
                }
                fds.push_back(net::make_poll(peer->socket, events));
                owners.push_back(id);
            }
            timeout = poll_timeout(Clock::now());
        }

        net::poll(fds.data(), fds.size(), timeout);

        {
            std::unique_lock lock(mutex_);
            if (!running_) break;
            if (fds[0].revents & POLLIN) drain_wake();
            drain_deferred();
            if (fds[1].revents & POLLIN) accept_tcp();
            const auto hand_off = [&] {
                if (!events_pending_.load(std::memory_order_relaxed)) return;
                lock.unlock();
                dispatch_events();
                lock.lock();
            };
            if (fds[2].revents & POLLIN) {
                std::size_t budget = 0;
                while (running_ && budget < kUdpReadBudget) {
                    udp_drained_ = false;
                    budget += read_udp(kUdpReadBatch);
                    hand_off();
                    if (udp_drained_) break;
                }
            }
            for (std::size_t i = 0; i < owners.size(); ++i) {
                if (Peer* peer = find_peer(owners[i])) service_tcp(*peer, fds[i + 3].revents);
                hand_off();
            }
            housekeeping(Clock::now());
            reap();
        }
        dispatch_events();
    }

    {
        std::lock_guard lock(mutex_);
        shutdown();
    }
    dispatch_events();
#ifdef _WIN32
    if (config_.high_resolution_timers) timeEndPeriod(1);
#endif
}

void NodeImpl::shutdown() {
    drain_deferred();
    id_scratch_.clear();
    for (const auto& [id, peer] : peers_) id_scratch_.push_back(id);
    for (const PeerId id : id_scratch_) {
        if (Peer* peer = find_peer(id)) close_peer(*peer, Error::Closed);
    }
    batch_ = UdpBatch{};
    peers_.clear();
    udp_peers_.clear();
    dead_.clear();
    deferred_.clear();
    if (stun_) {
        stun_->promise.set_value(Error::NotRunning);
        stun_.reset();
    }
    listener_.reset();
    udp_.reset();
    wake_socket_.reset();
    running_ = false;
}

Peer& NodeImpl::create_peer(Transport transport, const Endpoint& remote, bool initiator) {
    auto owned = std::make_unique<Peer>(PeerId{next_peer_id_++}, transport, remote, initiator);
    Peer& peer = *owned;
    if (transport == Transport::Tcp) peer.rx_buffer = pool_.acquire();
    if (transport == Transport::Udp) udp_peers_[remote] = peer.id;
    peers_.emplace(peer.id, std::move(owned));
    return peer;
}

Peer* NodeImpl::find_peer(PeerId id) const {
    const auto it = peers_.find(id);
    return it == peers_.end() ? nullptr : it->second.get();
}

Peer* NodeImpl::find_udp_peer(const Endpoint& endpoint) const {
    const auto it = udp_peers_.find(endpoint);
    if (it == udp_peers_.end()) return nullptr;
    Peer* peer = find_peer(it->second);
    return peer != nullptr && peer->phase != Peer::Phase::Closing ? peer : nullptr;
}

std::size_t NodeImpl::pending_handshakes() const {
    return static_cast<std::size_t>(std::count_if(peers_.begin(), peers_.end(), [](const auto& entry) {
        return entry.second->phase != Peer::Phase::Established && entry.second->phase != Peer::Phase::Closing;
    }));
}

void NodeImpl::close_peer(Peer& peer, Error reason) {
    if (peer.phase == Peer::Phase::Closing) return;
    if (batch_.peer == &peer) batch_flush();
    if (peer.transport == Transport::Udp && peer.phase == Peer::Phase::Established && reason != Error::Timeout) {
        send_sealed(peer, PacketKind::Close, 0, nullptr, 0);
    }
    if (peer.transport == Transport::Tcp && peer.phase == Peer::Phase::Established) flush_tcp(peer, true);

    peer.phase = Peer::Phase::Closing;
    peer.close_reason = reason;
    peer.socket.reset();
    dead_.push_back(peer.id);

    Event event;
    event.peer = PeerHandle{peer.id};
    event.error = reason;
    event.endpoint = peer.remote;
    if (peer.announced) {
        event.kind = Event::Kind::Disconnected;
        emit(std::move(event));
    } else if (peer.initiator) {
        event.kind = Event::Kind::Failed;
        emit(std::move(event));
    }
}

void NodeImpl::reap() {
    for (const PeerId id : dead_) {
        const auto it = peers_.find(id);
        if (it == peers_.end()) continue;
        if (batch_.peer == it->second.get()) batch_ = UdpBatch{};
        if (it->second->transport == Transport::Udp) {
            const auto mapped = udp_peers_.find(it->second->remote);
            if (mapped != udp_peers_.end() && mapped->second == id) udp_peers_.erase(mapped);
        }
        peers_.erase(it);
    }
    dead_.clear();
}

void NodeImpl::announce(Peer& peer) {
    peer.announced = true;
    Event event;
    event.kind = Event::Kind::Connected;
    event.peer = PeerHandle{peer.id};
    emit(std::move(event));
}

void NodeImpl::establish(Peer& peer) {
    peer.phase = Peer::Phase::Established;
    peer.handshake.reset();
    peer.handshake_packet.clear();
    peer.last_rx = Clock::now();
    if (peer.handshake_rtt) seed_rtt(peer, *peer.handshake_rtt);
    announce(peer);
}

bool NodeImpl::is_trusted(const Peer& peer, const PublicKey& key) const {
    if (peer.expected_key) return *peer.expected_key == key;
    if (std::find(config_.trusted_peers.begin(), config_.trusted_peers.end(), key) != config_.trusted_peers.end()) {
        return true;
    }
    if (on_authenticate_) return on_authenticate_(key, peer.remote);
    return config_.security_level == SecurityLevel::Standard;
}

void NodeImpl::housekeeping(Clock::time_point now) {
    id_scratch_.clear();
    for (const auto& [id, peer] : peers_) id_scratch_.push_back(id);

    for (const PeerId id : id_scratch_) {
        Peer* peer = find_peer(id);
        if (peer == nullptr || peer->phase == Peer::Phase::Closing) continue;

        if (peer->transport == Transport::Tcp && !peer->tx_queue.empty() && peer->phase != Peer::Phase::Connecting) {
            flush_tcp(*peer);
            if (peer->phase == Peer::Phase::Closing) continue;
        }

        if (peer->phase != Peer::Phase::Established) {
            if (now - peer->created > config_.handshake_timeout) {
                close_peer(*peer, Error::Timeout);
                continue;
            }
            if (peer->transport == Transport::Udp && !peer->handshake_packet.empty()) {
                const auto interval = peer->punch ? 100ms : 300ms;
                if (now - peer->last_handshake_tx >= interval) {
                    transmit_datagram(*peer, peer->handshake_packet.data(), peer->handshake_packet.size());
                    peer->last_handshake_tx = now;
                    ++peer->handshake_retransmits;
                }
            }
            continue;
        }

        if (now - peer->last_rx > config_.idle_timeout) {
            close_peer(*peer, Error::Timeout);
            continue;
        }
        if (now - peer->last_tx > config_.keepalive_interval) send_sealed(*peer, PacketKind::Ping, 0, nullptr, 0);
        if (peer->transport != Transport::Udp) continue;

        Reliability& rel = peer->reliability;
        if (rel.ack_pending && now >= rel.ack_deadline) send_ack(*peer);
        retransmit_due(*peer, now);
        if (peer->phase == Peer::Phase::Closing) continue;
        expire_assemblies(*peer, now);
    }
}

void NodeImpl::seed_rtt(Peer& peer, Clock::duration sample) {
    Reliability& rel = peer.reliability;
    if (rel.has_rtt) return;
    update_rtt(peer, sample);
}

Result<PeerHandle> NodeImpl::connect(const Endpoint& endpoint, const ConnectOptions& options) {
    std::lock_guard lock(mutex_);
    if (!running_) return Error::NotRunning;

    if (options.transport == Transport::Udp) {
        if (Peer* existing = find_udp_peer(endpoint)) {
            if (existing->phase == Peer::Phase::Established || existing->initiator) return Error::AlreadyConnected;
            existing->punch = options.hole_punch;
            existing->expected_key = options.expected_key;
            return PeerHandle{existing->id};
        }
        Peer& peer = create_peer(Transport::Udp, endpoint, true);
        peer.punch = options.hole_punch;
        peer.expected_key = options.expected_key;
        start_handshake(peer);
        wake();
        return PeerHandle{peer.id};
    }

    auto opened = net::open_tcp();
    if (!opened) return opened.error();
    net::Socket socket = std::move(opened.value());
    if (auto r = net::set_nonblocking(socket); !r) return r.error();
    (void)net::set_nodelay(socket);

    auto state = net::connect(socket, endpoint);
    if (!state) return state.error();

    Peer& peer = create_peer(Transport::Tcp, endpoint, true);
    peer.expected_key = options.expected_key;
    peer.socket = std::move(socket);
    if (state.value() == net::ConnectState::Connected) {
        peer.phase = Peer::Phase::Handshaking;
        start_handshake(peer);
    } else {
        peer.phase = Peer::Phase::Connecting;
    }
    wake();
    return PeerHandle{peer.id};
}

void NodeImpl::disconnect(PeerHandle handle) {
    {
        std::lock_guard lock(mutex_);
        if (Peer* peer = find_peer(handle.id)) close_peer(*peer, Error::Closed);
    }
    wake();
}

Result<void> NodeImpl::send(PeerHandle handle, std::span<const BufferView> parts, SendFlags flags,
                            std::uint8_t channel) {
    std::lock_guard lock(mutex_);
    Peer* peer = find_peer(handle.id);
    if (peer == nullptr || peer->phase == Peer::Phase::Closing) return Error::PeerNotFound;
    if (peer->phase != Peer::Phase::Established) return Error::PeerNotReady;
    return peer->transport == Transport::Tcp ? send_tcp(*peer, parts, flags) : send_udp(*peer, parts, flags, channel);
}

std::size_t NodeImpl::broadcast(std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel) {
    std::lock_guard lock(mutex_);
    std::vector<PeerId> targets;
    for (const auto& [id, peer] : peers_) {
        if (peer->phase == Peer::Phase::Established) targets.push_back(id);
    }
    std::size_t delivered = 0;
    for (const PeerId id : targets) {
        if (send(PeerHandle{id}, parts, flags, channel)) ++delivered;
    }
    return delivered;
}

void NodeImpl::flush() {
    std::lock_guard lock(mutex_);
    if (!running_) return;
    drain_deferred();
    for (const auto& [id, peer] : peers_) {
        if (peer->transport == Transport::Tcp && !peer->tx_queue.empty() && peer->phase != Peer::Phase::Connecting &&
            peer->phase != Peer::Phase::Closing) {
            flush_tcp(*peer);
        }
    }
}

std::vector<PeerHandle> NodeImpl::peers() const {
    std::lock_guard lock(mutex_);
    std::vector<PeerHandle> out;
    for (const auto& [id, peer] : peers_) {
        if (peer->phase == Peer::Phase::Established) out.push_back(PeerHandle{id});
    }
    return out;
}

Result<Endpoint> NodeImpl::remote_endpoint(PeerHandle handle) const {
    std::lock_guard lock(mutex_);
    const Peer* peer = find_peer(handle.id);
    if (peer == nullptr) return Error::PeerNotFound;
    return peer->remote;
}

NodeStats NodeImpl::stats() const {
    std::lock_guard lock(mutex_);
    return stats_;
}

Result<PublicKey> NodeImpl::peer_identity(PeerHandle handle) const {
    std::lock_guard lock(mutex_);
    const Peer* peer = find_peer(handle.id);
    if (peer == nullptr) return Error::PeerNotFound;
    if (peer->phase != Peer::Phase::Established) return Error::PeerNotReady;
    return peer->identity;
}

}  // namespace zephyr::detail
