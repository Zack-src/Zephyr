#include <algorithm>
#include <cstring>
#include <set>

#include "node_impl.hpp"
#include "source_key.hpp"
#include "zephyr/pipeline/compression.hpp"
#include "zephyr/core/endian.hpp"

#ifdef __linux__
#include <sys/eventfd.h>
#include <sys/prctl.h>
#include <sys/timerfd.h>
#include <unistd.h>
#endif

#ifdef _WIN32
#include <timeapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "winmm.lib")
#endif
#endif

namespace zephyr {

Node::Node(NodeConfig config) : impl_(std::make_unique<detail::NodeImpl>(std::move(config))) {}
Node::~Node() {
    // Destroyed by one of its own callbacks: the network thread is under our feet. It takes the node over.
    if (impl_ && impl_->orphan()) (void)impl_.release();
}

void Node::on_peer_connected(PeerCallback callback) { impl_->set_on_connected(std::move(callback)); }
void Node::on_peer_disconnected(DisconnectCallback callback) { impl_->set_on_disconnected(std::move(callback)); }
void Node::on_message(MessageCallback callback) { impl_->set_on_message(std::move(callback)); }
void Node::on_peer_migrated(MigrationCallback callback) { impl_->set_on_migrated(std::move(callback)); }
void Node::on_error(ErrorCallback callback) { impl_->set_on_error(std::move(callback)); }
void Node::on_authenticate(AuthCallback callback) { impl_->set_on_authenticate(std::move(callback)); }

Result<void> Node::start() { return impl_->start(); }
void Node::stop() { impl_->stop(); }
bool Node::running() const noexcept { return impl_->running(); }

Result<PeerHandle> Node::connect(const Endpoint& endpoint, const ConnectOptions& options) {
    return impl_->connect(endpoint, options);
}

Result<PeerHandle> Node::connect(std::string_view address, const ConnectOptions& options) {
    // A name can have several addresses, IPv6 and IPv4 (Happy Eyeballs). Without IPv6 on this node only IPv4 ones count.
    auto all = Endpoint::parse_all(address);
    if (!all) return all.error();
    std::vector<Endpoint> usable;
    for (const Endpoint& endpoint : all.value()) {
        if (!endpoint.v6 || impl_->ipv6_enabled()) usable.push_back(endpoint);
    }
    if (usable.empty()) return Error::ResolveFailed;
    if (usable.size() == 1) return impl_->connect(usable.front(), options);
    // UDP: one handshake per address at the same time, the first to complete wins.
    if (options.transport == Transport::Udp) return impl_->connect_candidates(usable, options);
    // TCP: one connection per address at once, the first whose handshake completes wins (see connect_candidates).
    return impl_->connect_candidates(usable, options);
}

void Node::disconnect(PeerHandle peer) { impl_->disconnect(peer); }
void Node::disconnect(PeerHandle peer, std::chrono::milliseconds linger) { impl_->disconnect(peer, linger); }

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

Result<RendezvousResult> Node::rendezvous(const Endpoint& server, std::string_view room,
                                          const RendezvousOptions& options) {
    return impl_->rendezvous(server, room, options);
}

namespace {

std::vector<Byte> labelled(std::span<const std::uint8_t> statement) {
    static constexpr char kLabel[] = "zephyr9s";  // the handshake signs "zephyr9r" and "zephyr9i"
    std::vector<Byte> out(sizeof(kLabel) - 1 + statement.size());
    std::memcpy(out.data(), kLabel, sizeof(kLabel) - 1);
    if (!statement.empty()) std::memcpy(out.data() + sizeof(kLabel) - 1, statement.data(), statement.size());
    return out;
}

}  // namespace

Signature Node::sign(std::span<const std::uint8_t> statement) const { return impl_->sign(labelled(statement)); }
bool verify_statement(const PublicKey& key, std::span<const std::uint8_t> statement, const Signature& signature) {
    return verify_signature(key, labelled(statement), signature);
}
void Node::set_indirect(const Endpoint& endpoint, bool indirect) { impl_->set_indirect(endpoint, indirect); }

std::uint16_t Node::port() const noexcept { return impl_->port(); }
const PublicKey& Node::public_key() const noexcept { return impl_->public_key(); }
std::vector<PeerHandle> Node::peers() const { return impl_->peers(); }
Result<PeerHandle> Node::connect_candidates(std::span<const Endpoint> candidates, const ConnectOptions& options) {
    return impl_->connect_candidates(candidates, options);
}
Result<void> Node::relay_listen(const Endpoint& relay) { return impl_->relay_listen(relay); }
Result<PeerHandle> Node::connect_via_relay(const Endpoint& relay, const PublicKey& peer_key,
                                           const ConnectOptions& options) {
    return impl_->connect_via_relay(relay, peer_key, options);
}
bool Node::is_relayed(PeerHandle peer) const { return impl_->is_relayed(peer); }
Result<Endpoint> Node::remote_endpoint(PeerHandle peer) const { return impl_->remote_endpoint(peer); }
Result<void> Node::probe_path(PeerHandle peer, const Endpoint& candidate) { return impl_->probe_path(peer, candidate); }
Result<void> Node::rekey(PeerHandle peer) { return impl_->rekey(peer); }
Result<PublicKey> Node::peer_identity(PeerHandle peer) const { return impl_->peer_identity(peer); }
Result<PeerStats> Node::peer_stats(PeerHandle peer) const { return impl_->peer_stats(peer); }
Result<void> Node::set_lane(std::uint8_t channel, Lane lane) { return impl_->set_lane(channel, lane); }
Lane Node::lane(std::uint8_t channel) const { return impl_->lane(channel); }
std::chrono::microseconds Node::clock_now() const noexcept { return impl_->clock_now(); }
Result<void> Node::sync_clock(PeerHandle peer, unsigned exchanges) { return impl_->sync_clock(peer, exchanges); }
Result<PeerClock> Node::peer_clock(PeerHandle peer) const { return impl_->peer_clock(peer); }
NodeStats Node::stats() const { return impl_->stats(); }

void Node::set_udp_loss_simulation(double probability) { impl_->set_udp_loss_simulation(probability); }
void Node::set_send_refusal_simulation(double probability) { impl_->set_send_refusal_simulation(probability); }
void Node::set_network_conditions(const NetworkConditions& conditions) { impl_->set_network_conditions(conditions); }
Result<bool> Node::test_hairpin(const Endpoint& own_public, std::chrono::milliseconds timeout) {
    return impl_->test_hairpin(own_public, timeout);
}
std::vector<Endpoint> Node::local_endpoints() const { return impl_->local_endpoints(); }

Endpoint choose_peer_endpoint(const Endpoint& own_public, const Endpoint& peer_public, const Endpoint& peer_local) {
    if (own_public.address == peer_public.address && peer_local.port != 0) return peer_local;
    return peer_public;
}

}  // namespace zephyr

namespace zephyr::detail {

NodeStats AtomicStats::load() const noexcept {
    const auto get = [](const std::atomic<std::uint64_t>& counter) { return counter.load(std::memory_order_relaxed); };
    NodeStats out;
    out.datagrams_sent = get(datagrams_sent);
    out.datagrams_received = get(datagrams_received);
    out.send_calls = get(send_calls);
    out.offloaded_batches = get(offloaded_batches);
    out.acks_sent = get(acks_sent);
    out.acks_piggybacked = get(acks_piggybacked);
    out.messages_queued = get(messages_queued);
    out.messages_packed = get(messages_packed);
    out.acks_received = get(acks_received);
    out.retransmissions = get(retransmissions);
    out.fast_retransmissions = get(fast_retransmissions);
    out.spurious_losses = get(spurious_losses);
    out.tail_probes = get(tail_probes);
    out.messages_delivered = get(messages_delivered);
    out.decryption_failures = get(decryption_failures);
    out.key_updates = get(key_updates);
    out.key_exchanges = get(key_exchanges);
    out.key_exchange_failures = get(key_exchange_failures);
    out.nat_keepalives = get(nat_keepalives);
    out.handshake_retries = handshake_retries.load(std::memory_order_relaxed);
    out.sessions_resumed = sessions_resumed.load(std::memory_order_relaxed);
    out.migrations = get(migrations);
    out.mtu_probes = get(mtu_probes);
    out.path_challenges = get(path_challenges);
    out.congestion_events = get(congestion_events);
    out.send_refused = get(send_refused);
    out.messages_dropped = get(messages_dropped);
    out.callback_errors = get(callback_errors);
    return out;
}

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

thread_local NodeImpl::Context* NodeImpl::current_ = nullptr;

NodeImpl::Scope::Scope(NodeImpl& node, Outbox& box) : node_(node) {
    context_.owner = &node;
    context_.outbox = &box;
    context_.now = Clock::now();
    context_.previous = current_;
    current_ = &context_;
}

NodeImpl::Scope::~Scope() {
    node_.flush_staged();
    current_ = context_.previous;
}

Outbox& NodeImpl::local_outbox() {
    thread_local Outbox box;
    return box;
}

NodeImpl::NodeImpl(NodeConfig config)
    : config_(std::move(config)),
      identity_(config_.identity ? *config_.identity : Identity()),
      pool_(config_.buffer_size, config_.initial_buffers),
      datagram_pool_(kMaxDatagram + 64, 64, kDatagramPoolCache) {
    random_bytes(cookie_secret_);
    std::array<Byte, 4> seed{};
    random_bytes(seed);
    std::uint32_t value = 0;
    std::memcpy(&value, seed.data(), sizeof(value));
    loss_rng_.seed(value);
    loss_.store(config_.udp_loss_simulation, std::memory_order_relaxed);
    conditioner_.set(config_.network);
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

void NodeImpl::set_on_migrated(Node::MigrationCallback callback) {
    update_callbacks([&](Callbacks& c) { c.migrated = std::move(callback); });
}

void NodeImpl::set_on_error(Node::ErrorCallback callback) {
    update_callbacks([&](Callbacks& c) { c.error = std::move(callback); });
}

void NodeImpl::set_on_authenticate(Node::AuthCallback callback) {
    std::lock_guard lock(mutex_);
    on_authenticate_ = std::move(callback);
}

Result<void> NodeImpl::bind_sockets(const Endpoint& requested) {
    const bool ipv6 = config_.enable_ipv6;
    Endpoint base = requested;
    if (ipv6) {
        if (!net::ipv6_available()) return Error::SocketFailure;
        // "0.0.0.0" asks for every address: with IPv6 that is "::", which takes IPv4 peers too.
        if (!base.v6 && base.address == std::array<Byte, 4>{}) base = Endpoint::from_ipv6({}, base.port);
    } else if (base.v6) {
        return Error::InvalidArgument;  // an IPv6 bind address needs NodeConfig::enable_ipv6
    }
    node_loopback_v6_ = ipv6 && base.v6 && base.is_loopback();
    const auto attempt = [&](std::uint16_t port) -> Result<void> {
        auto tcp = net::open_tcp(ipv6);
        if (!tcp) return tcp.error();
        net::Socket listener = std::move(tcp.value());
        (void)net::set_reuse_address(listener);
        if (auto r = net::set_nonblocking(listener); !r) return r;
        Endpoint endpoint = base;
        endpoint.port = port;
        if (auto r = net::bind(listener, endpoint); !r) return r;
        const auto bound = net::local_port(listener);
        if (!bound) return bound.error();

        auto udp = net::open_udp(ipv6);
        if (!udp) return udp.error();
        net::Socket datagram = std::move(udp.value());
        if (auto r = net::set_exclusive_address(datagram); !r) return r;
        if (auto r = net::set_nonblocking(datagram); !r) return r;
        net::set_dont_fragment(datagram);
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
    // Also from a callback that just called stop(): the thread cannot join itself.
    if (running_ || thread_.get_id() == std::this_thread::get_id()) return Error::AlreadyRunning;
    if (thread_.joinable()) thread_.join();

    {
        std::lock_guard lock(mutex_);
        if (auto r = net::initialize(); !r) return r;

        const auto bind_endpoint = Endpoint::resolve(config_.bind_address, config_.port);
        if (!bind_endpoint) return bind_endpoint.error();
        if (auto r = bind_sockets(bind_endpoint.value()); !r) return r;

#ifdef __linux__
        // An eventfd costs one write(2) to signal and no socket pair or loopback datagram.
        const int wake_fd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wake_fd < 0) return Error::SocketFailure;
        {
            std::lock_guard wake_lock(wake_mutex_);
            wake_socket_ = net::Socket(wake_fd);
            wake_pending_ = false;
        }
        const int timer_fd = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
        if (timer_fd < 0) return Error::SocketFailure;
        {
            std::lock_guard deadline_lock(wake_deadline_mutex_);
            timer_socket_ = net::Socket(timer_fd);
            loop_wake_at_ = {};
        }
#elif defined(_WIN32)
        // A manual-reset event, signalled with SetEvent and waited on next to the sockets: no loopback datagram.
        {
            std::lock_guard wake_lock(wake_mutex_);
            net::close_wake_event(wake_event_);
            wake_event_ = net::create_wake_event();
            if (!wake_event_) return Error::SocketFailure;
            wake_pending_ = false;
        }
#else
        auto wake = net::open_udp();
        if (!wake) return wake.error();
        if (auto r = net::set_nonblocking(wake.value()); !r) return r;
        Endpoint loopback;
        loopback.address = {127, 0, 0, 1};
        if (auto r = net::bind(wake.value(), loopback); !r) return r;
        const auto wake_port = net::local_port(wake.value());
        if (!wake_port) return wake_port.error();
        {
            std::lock_guard wake_lock(wake_mutex_);
            wake_socket_ = std::move(wake.value());
            wake_endpoint_ = loopback;
            wake_endpoint_.port = wake_port.value();
            wake_pending_ = false;
        }
#endif

        running_ = true;
    }

    thread_ = std::thread([this] {
        run();
        if (orphaned_) delete this;
    });
    return {};
}

bool NodeImpl::orphan() {
    if (thread_.get_id() != std::this_thread::get_id()) return false;
    orphaned_ = true;  // no callback from here on: what they capture may be gone with the node
    running_ = false;
    thread_.detach();
    return true;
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
    std::lock_guard lock(wake_mutex_);
#ifdef _WIN32
    if (!wake_event_ || wake_pending_.exchange(true)) return;
    net::signal_wake_event(wake_event_);
#else
    if (!wake_socket_.valid() || wake_pending_.exchange(true)) return;
#ifdef __linux__
    const std::uint64_t one = 1;
    [[maybe_unused]] const auto written = ::write(wake_socket_.get(), &one, sizeof(one));
#else
    const Byte byte = 0;
    net::send_to(wake_socket_, &byte, 1, wake_endpoint_);
#endif
#endif
}

// Serialized with wake(): otherwise a wake could set the flag, then lose its byte to this drain, and every later
// wake would be skipped while the loop sleeps.
void NodeImpl::drain_wake() {
    std::lock_guard lock(wake_mutex_);
    wake_pending_ = false;
#ifdef __linux__
    std::uint64_t counter = 0;
    [[maybe_unused]] const auto bytes = ::read(wake_socket_.get(), &counter, sizeof(counter));
#elif defined(_WIN32)
    net::reset_wake_event(wake_event_);
#else
    std::array<Byte, 64> sink{};
    Endpoint from;
    while (net::recv_from(wake_socket_, sink.data(), sink.size(), from).status == net::IoStatus::Ok) {
    }
#endif
}

// A reliable send from an application thread creates a probe deadline that the loop, already asleep with a timeout
// computed before the send, does not know about: without this, a lost datagram whose ack never comes waits for the
// next packet or keepalive. The timerfd costs one syscall per burst and does not wake the loop before the deadline.
void NodeImpl::advance_wakeup(Clock::time_point deadline) {
    std::lock_guard lock(wake_deadline_mutex_);
    if (deadline >= loop_wake_at_) return;
    loop_wake_at_ = deadline;
#ifdef __linux__
    if (timer_socket_.valid()) {
        // steady_clock is CLOCK_MONOTONIC on Linux. A zero it_value would disarm, so stay at 1 ns at least.
        const auto since = std::max<std::chrono::nanoseconds>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(deadline.time_since_epoch()), 1ns);
        itimerspec spec{};
        spec.it_value.tv_sec = static_cast<time_t>(since.count() / 1'000'000'000);
        spec.it_value.tv_nsec = static_cast<long>(since.count() % 1'000'000'000);
        if (::timerfd_settime(timer_socket_.get(), TFD_TIMER_ABSTIME, &spec, nullptr) == 0) return;
    }
#endif
    wake();
}

int NodeImpl::poll_timeout(Clock::time_point now) const {
    if (queued_entries_.load(std::memory_order_relaxed) != 0) return 0;
    Clock::time_point next = now + 1s;
    const auto consider = [&](Clock::time_point at) { next = std::min(next, at); };
    consider(deferred_deadline());
    if (stun_keepalive_server_) consider(stun_keepalive_next_);

    for (const auto& [id, peer] : peers_) {
        if (peer->phase == Peer::Phase::Closing) continue;
        // A lingering close is looked at often: what frees its last bytes (a TCP flush) need not wake the loop.
        if (peer->close_by) consider((std::min)(*peer->close_by, now + 5ms));
        if (peer->phase != Peer::Phase::Established) {
            consider(peer->created + config_.handshake_timeout);
            if (peer->transport == Transport::Udp && !peer->handshake_packet.empty()) {
                consider(peer->last_handshake_tx + (peer->punch ? 100ms : 300ms));
            }
            continue;
        }
        consider(peer->last_rx + config_.idle_timeout);
        SendLock sending;
        if (peer->transport == Transport::Udp) sending = SendLock(peer->send_mutex);
        consider(peer->last_tx + config_.keepalive_interval);
        if (peer->transport != Transport::Udp) continue;
        consider(reliability_deadline(*peer));
        consider(mtu_deadline(*peer));
        if (!peer->unreliable.assemblies.empty()) consider(now + 250ms);
    }

    const auto wait = std::chrono::ceil<std::chrono::microseconds>(next - now).count();
    return static_cast<int>(std::clamp<long long>(wait, 0, 1'000'000));
}

void NodeImpl::emit(Event&& event) {
    std::lock_guard lock(events_mutex_);
    events_.push_back(std::move(event));
    events_pending_.store(true, std::memory_order_relaxed);
}

// close_peer sets the phase before it emits Disconnected, so checking it under events_mutex_ keeps a message from
// landing behind the end of its session.
void NodeImpl::emit_message(const Peer& peer, Event&& event) {
    std::lock_guard lock(events_mutex_);
    if (peer.phase != Peer::Phase::Established) return;
    events_.push_back(std::move(event));
    events_pending_.store(true, std::memory_order_relaxed);
}

void NodeImpl::invoke(Event& event, const Callbacks& callbacks) {
    if (orphaned_) return;
    try {
        run_callback(event, callbacks);
    } catch (...) {
        bump(stats_.callback_errors);
    }
}

void NodeImpl::run_callback(Event& event, const Callbacks& callbacks) {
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
        case Event::Kind::Migrated:
            if (callbacks.migrated) callbacks.migrated(event.peer, event.previous, event.endpoint);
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
        std::vector<PeerId> overrun;  // peers that lost a reliable message: their sessions end
        {
            std::lock_guard lock(inbox_mutex_);
            for (Event& event : dispatching_) {
                if (event.kind == Event::Kind::Message) {
                    // Nothing more of such a peer is delivered: the application must not see a hole in a stream.
                    if (std::find(overrun.begin(), overrun.end(), event.peer.id) != overrun.end()) continue;
                    if (inbox_.size() >= config_.max_pending_events) {
                        if (event.info.reliable) {
                            overrun.push_back(event.peer.id);
                        } else {
                            bump(stats_.messages_dropped);
                        }
                        continue;
                    }
                }
                inbox_.push_back(std::move(event));
            }
        }
        dispatching_.clear();
        if (overrun.empty()) return;
        {
            std::lock_guard lock(mutex_);
            Scope scope(*this, loop_outbox_);
            for (const PeerId id : overrun) {
                if (Peer* peer = find_peer(id)) close_peer(*peer, Error::WouldBlock);
            }
        }
        execute(loop_outbox_);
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
#elif defined(__linux__)
    // ppoll already takes microseconds, but the kernel may extend each sleep by the thread's timer slack (50 us by
    // default), which is a tenth of a tail probe on loopback. Only the loop thread is changed.
    if (config_.high_resolution_timers) (void)prctl(PR_SET_TIMERSLACK, 1000UL, 0UL, 0UL, 0UL);
#endif
    std::vector<net::PollFd> fds;
    std::vector<Peer*> owners;
    // wake, listener, UDP and, on Linux, the timer; TCP peers follow.
#ifdef __linux__
    constexpr std::size_t kFixedPolls = 4;
#else
    constexpr std::size_t kFixedPolls = 3;
#endif

    while (running_) {
        int timeout = 0;
        {
            std::lock_guard lock(mutex_);
            fds.clear();
            owners.clear();
#ifdef _WIN32
            // Slot 0 stays so the indices match; the wake event is waited on by net::poll, not polled.
            fds.push_back(net::make_poll(udp_, 0));
#else
            fds.push_back(net::make_poll(wake_socket_, POLLIN));
#endif
            fds.push_back(net::make_poll(listener_, POLLIN));
            fds.push_back(net::make_poll(udp_, POLLIN));
#ifdef __linux__
            fds.push_back(net::make_poll(timer_socket_, POLLIN));
#endif
            for (const auto& [id, peer] : peers_) {
                if (peer->transport != Transport::Tcp || !peer->socket.valid() ||
                    peer->phase == Peer::Phase::Closing) {
                    continue;
                }
                short events = POLLIN;
                if (peer->phase == Peer::Phase::Connecting) {
                    events = POLLOUT;
                } else if (peer->ready_bytes > 0 && !peer->flushing) {
                    events |= POLLOUT;
                }
                fds.push_back(net::make_poll(peer->socket, events));
                owners.push_back(peer.get());
            }
            // A sender that launches packets while the deadlines are being read must not compare against the previous
            // sleep: until the new one is known, any deadline of theirs wakes the loop.
            {
                std::lock_guard deadline_lock(wake_deadline_mutex_);
                loop_wake_at_ = Clock::time_point::max();
            }
            const auto now = Clock::now();
            timeout = poll_timeout(now);
            {
                std::lock_guard deadline_lock(wake_deadline_mutex_);
                loop_wake_at_ = (std::min)(loop_wake_at_, now + std::chrono::microseconds(timeout));
            }
        }

        if (timeout > 0 && config_.spin_before_sleep.count() > 0) {
            const auto until = Clock::now() + config_.spin_before_sleep;
            while (Clock::now() < until) {
                if (net::poll(fds.data(), fds.size(), 0) != 0) {
                    timeout = 0;
                    break;
                }
            }
        }

        const auto polled = Clock::now();
#ifdef _WIN32
        net::poll(fds.data(), fds.size(), timeout, wake_event_, config_.high_resolution_timers);
#else
        net::poll(fds.data(), fds.size(), timeout);
#endif
        const bool waited = timeout > 0 && Clock::now() - polled >= kPollWaited;
        if (!running_) break;

#ifdef _WIN32
        if (wake_pending_.load(std::memory_order_relaxed)) drain_wake();
#else
        if (fds[0].revents & POLLIN) drain_wake();
#endif
#ifdef __linux__
        if (fds[3].revents & POLLIN) {
            std::uint64_t expirations = 0;
            [[maybe_unused]] const auto bytes = ::read(timer_socket_.get(), &expirations, sizeof(expirations));
        }
#endif
        drain_queue();
        {
            std::lock_guard lock(mutex_);
            Scope scope(*this, loop_outbox_);
            drain_deferred(true);
            if (fds[1].revents & POLLIN) accept_tcp();
        }
        execute(loop_outbox_);

        if (fds[2].revents & POLLIN) read_udp(waited);
        for (std::size_t i = 0; i < owners.size() && running_; ++i) {
            service_tcp(*owners[i], fds[i + kFixedPolls].revents);
            if (events_pending_.load(std::memory_order_relaxed)) dispatch_events();
        }

        run_reliability_timers();
        {
            std::lock_guard lock(mutex_);
            Scope scope(*this, loop_outbox_);
            housekeeping(now());
        }
        execute(loop_outbox_);
        {
            std::lock_guard lock(mutex_);
            reap();
        }
        dispatch_events();
        // Acks read above may have made room for blocked entries: retry them before deciding how long to sleep.
        if (blocked_peers_.load(std::memory_order_relaxed) != 0) drain_queue();
    }

    shutdown();
    dispatch_events();
#ifdef _WIN32
    if (config_.high_resolution_timers) timeEndPeriod(1);
#endif
}

void NodeImpl::shutdown() {
    {
        std::lock_guard relay_lock(relay_mutex_);
        relay_.reset();
    }
    {
        std::lock_guard lock(mutex_);
        Scope scope(*this, loop_outbox_);
        drain_deferred();
        id_scratch_.clear();
        for (const auto& [id, peer] : peers_) id_scratch_.push_back(id);
        for (const PeerId id : id_scratch_) {
            if (Peer* peer = find_peer(id)) close_peer(*peer, Error::Closed);
        }
    }
    execute(loop_outbox_);
    {
        // Every peer is closing: nothing can block any more, and what waited is dropped with the session.
        std::lock_guard drain(drain_mutex_);
        blocked_sends_.clear();
        blocked_peers_ = 0;
    }

    std::unique_lock io(io_mutex_);
    std::lock_guard lock(mutex_);
    ++io_generation_;
    {
        std::lock_guard deferred_lock(deferred_mutex_);
        deferred_peers_.clear();
    }
    std::unordered_map<PeerId, std::shared_ptr<Peer>> closed;
    {
        std::unique_lock directory(peers_mutex_);
        closed.swap(peers_);
        udp_peers_.clear();
    }
    udp_restarts_.clear();
    closed.clear();
    dead_.clear();
    {
        std::lock_guard queue_lock(queue_mutex_);
        queue_.clear();
        queued_entries_ = 0;
        queued_bytes_ = 0;
    }
    if (stun_) {
        stun_->promise.set_value(Error::NotRunning);
        stun_.reset();
    }
    listener_.reset();
    conditioner_.stop();
    udp_.reset();
    {
        std::lock_guard deadline_lock(wake_deadline_mutex_);
        timer_socket_.reset();
    }
    {
        std::lock_guard wake_lock(wake_mutex_);
        wake_socket_.reset();
#ifdef _WIN32
        net::close_wake_event(wake_event_);
        wake_event_ = nullptr;
#endif
    }
    running_ = false;
}

void NodeImpl::execute(Outbox& box) {
    const bool loop = on_loop_thread();
    while (!box.empty()) {
        if (!box.datagrams.empty()) {
            std::shared_lock<std::shared_mutex> io;
            if (!loop) io = std::shared_lock(io_mutex_);
            for (OutBatch& batch : box.datagrams) {
                if (batch.generation == io_generation_) transmit(batch);
            }
            box.datagrams.clear();
        }
        while (!box.flushes.empty()) {
            const std::shared_ptr<Peer> peer = std::move(box.flushes.back());
            box.flushes.pop_back();
            drive_flush(*peer, box);
        }
    }
}

Peer& NodeImpl::create_peer(Transport transport, const Endpoint& remote, bool initiator) {
    auto owned = std::make_shared<Peer>(PeerId{next_peer_id_++}, transport, remote, initiator);
    Peer& peer = *owned;
    peer.reliability.cc = Congestion(config_.congestion_control, config_.pacing, config_.congestion_loss_tolerance);
    peer.rekey_every = config_.rekey_interval;
    peer.fresh_every = config_.fresh_keys_interval;
    if (config_.lanes && transport == Transport::Udp) {
        peer.reliability.lanes = std::make_unique<LaneScheduler>(config_.lane_starvation_limit);
    }
    if (transport == Transport::Tcp) peer.rx_buffer = pool_.acquire();
    std::unique_lock directory(peers_mutex_);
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

bool NodeImpl::handshakes_crowded(std::size_t pending) const noexcept {
    return pending >= std::min(config_.handshake_cookie_threshold, config_.max_pending_handshakes / 2);
}

// Counts proven addresses only: a flood that spoofs an address must not use up the share of its owner.
bool NodeImpl::source_has_room(const Endpoint& from) const {
    const std::uint32_t source = source_key(from);
    const auto held = std::count_if(peers_.begin(), peers_.end(), [&](const auto& entry) {
        const Peer& peer = *entry.second;
        return peer.address_proven && peer.phase != Peer::Phase::Established && peer.phase != Peer::Phase::Closing &&
               source_key(peer.remote) == source;
    });
    return static_cast<std::size_t>(held) < config_.max_pending_handshakes_per_source;
}

void NodeImpl::set_indirect(const Endpoint& endpoint, bool indirect) {
    std::lock_guard lock(mutex_);
    if (indirect) {
        indirect_.insert(endpoint);
    } else if (std::none_of(peers_.begin(), peers_.end(), [&](const auto& entry) { return entry.second->remote == endpoint; })) {
        indirect_.erase(endpoint);  // a session still ending there must not start to count
    }
}

// Whether connect() may start one more attempt: every node with a session counts once, and so does every attempt under
// way (a group of addresses is one attempt), unless it is for a node that is already counted.
bool NodeImpl::room_for_attempt(const ConnectOptions& options) const {
    if (config_.max_peers == 0) return true;
    std::set<PublicKey> nodes;
    std::set<std::uint32_t> groups;
    std::size_t attempts = 0;
    for (const auto& [id, peer] : peers_) {
        if (peer->phase == Peer::Phase::Established && !indirect_.contains(peer->remote)) nodes.insert(peer->identity);
    }
    for (const auto& [id, peer] : peers_) {
        if (peer->phase == Peer::Phase::Established || peer->phase == Peer::Phase::Closing ||
            !(peer->initiator || peer->wanted) || indirect_.contains(peer->remote)) {
            continue;
        }
        if (peer->expected_key && nodes.contains(*peer->expected_key)) continue;
        if (peer->group == 0 || groups.insert(peer->group).second) ++attempts;
    }
    if (options.expected_key && nodes.contains(*options.expected_key)) return true;
    return nodes.size() + attempts < config_.max_peers;
}

// Called when a handshake is complete, before the session is announced to either end. True: the node has all the peers it
// takes, and the other end was told so.
bool NodeImpl::refuse_if_full(Peer& peer) {
    if (config_.max_peers == 0 || indirect_.contains(peer.remote)) return false;
    std::set<PublicKey> nodes;
    Peer* oldest = nullptr;
    std::size_t same = 0;
    for (const auto& [id, other] : peers_) {
        if (id == peer.id || other->phase != Peer::Phase::Established || indirect_.contains(other->remote)) continue;
        // The session this one is about to replace (same address: see udp_restarts_) takes no place of its own.
        if (peer.transport == Transport::Udp && other->transport == Transport::Udp && other->remote == peer.remote) continue;
        nodes.insert(other->identity);
        if (other->identity != peer.identity) continue;
        ++same;
        if (oldest == nullptr || other->id < oldest->id) oldest = other.get();
    }
    if (same == 0 && nodes.size() >= config_.max_peers) {
        const Byte reason = static_cast<Byte>(CloseReason::TooManyPeers);
        send_sealed(peer, PacketKind::Close, 0, &reason, 1);
        if (peer.transport == Transport::Tcp) {
            peer.final_flush = true;
            request_flush(peer);
        }
        close_peer(peer, Error::TooManyPeers);
        return true;
    }
    if (same >= 2) close_peer(*oldest, Error::Closed);
    return false;
}

void NodeImpl::close_peer(Peer& peer, Error reason) {
    if (peer.phase == Peer::Phase::Closing) return;
    SendLock sending;
    if (peer.transport == Transport::Udp) sending = SendLock(peer.send_mutex);
    if (peer.transport == Transport::Udp) {
        if (peer.phase == Peer::Phase::Established && reason != Error::Timeout) {
            send_sealed(peer, PacketKind::Close, 0, nullptr, 0);
        }
        flush_peer(peer);
    }
    if (peer.transport == Transport::Tcp && peer.phase == Peer::Phase::Established) {
        peer.final_flush = true;
        request_flush(peer);
    }

    // A TCP socket closes with its Peer, once the last thread writing to it lets go.
    peer.phase = Peer::Phase::Closing;
    peer.close_reason = reason;
    dead_.push_back(peer.id);

    // An attempt of a group that fails while another one is still going has nothing to report: the group reports
    // once, when its last attempt ends.
    if (!peer.quiet && peer.group != 0 && !peer.announced) {
        for (const auto& [id, other] : peers_) {
            if (id != peer.id && other->group == peer.group && other->phase != Peer::Phase::Closing) {
                peer.quiet = true;
                break;
            }
        }
    }

    Event event;
    event.peer = PeerHandle{peer.id};
    event.error = reason;
    event.endpoint = peer.remote;
    if (peer.quiet) {
        // a candidate that lost to another address of the same peer: nothing to report
    } else if (peer.announced) {
        event.kind = Event::Kind::Disconnected;
        emit(std::move(event));
    } else if (peer.initiator || peer.wanted) {
        event.kind = Event::Kind::Failed;
        emit(std::move(event));
    }
}

void NodeImpl::reap() {
    for (const PeerId id : dead_) {
        const auto it = peers_.find(id);
        if (it == peers_.end()) continue;
        if (const auto restart = udp_restarts_.find(it->second->remote);
            restart != udp_restarts_.end() && restart->second == id) {
            udp_restarts_.erase(restart);
        }
        std::shared_ptr<Peer> doomed;
        {
            std::unique_lock directory(peers_mutex_);
            if (it->second->transport == Transport::Udp) {
                const auto mapped = udp_peers_.find(it->second->remote);
                if (mapped != udp_peers_.end() && mapped->second == id) udp_peers_.erase(mapped);
            }
            doomed = std::move(it->second);
            peers_.erase(it);
        }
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
    // The other end tried several addresses with one ephemeral key (connect_candidates): this path won, and the other
    // attempts answering it end here.
    if (peer.transport == Transport::Udp && !peer.initiator && peer.handshake && peer.handshake->has_remote_ephemeral()) {
        for (const auto& [id, other] : peers_) {
            if (id == peer.id || other->transport != Transport::Udp || other->initiator ||
                other->phase != Peer::Phase::Handshaking || !other->handshake ||
                !other->handshake->has_remote_ephemeral() ||
                other->handshake->remote_ephemeral() != peer.handshake->remote_ephemeral()) {
                continue;
            }
            other->quiet = true;
            close_peer(*other, Error::Closed);
        }
    }
    if (const auto it = udp_restarts_.find(peer.remote); it != udp_restarts_.end() && it->second == peer.id) {
        udp_restarts_.erase(it);
        if (Peer* previous = find_udp_peer(peer.remote); previous != nullptr && previous != &peer) {
            close_peer(*previous, Error::Closed);
        }
        std::unique_lock directory(peers_mutex_);
        udp_peers_[peer.remote] = peer.id;
    }
    peer.phase = Peer::Phase::Established;
    peer.handshake.reset();
    peer.handshake_packet.clear();
    if (peer.resumed) bump(stats_.sessions_resumed);
    peer.last_rx = now();
    if (peer.handshake_rtt) seed_rtt(peer, *peer.handshake_rtt);
    init_mtu(peer);
    announce(peer);
    if (peer.group != 0) {
        // The first address of a group that completes wins; the other attempts end quietly.
        for (const auto& [id, other] : peers_) {
            if (id == peer.id || other->group != peer.group || other->phase == Peer::Phase::Closing) continue;
            other->quiet = true;
            close_peer(*other, Error::Closed);
        }
    }
}

bool NodeImpl::is_trusted(const Peer& peer, const PublicKey& key) {
    if (peer.expected_key) return *peer.expected_key == key;
    if (std::find(config_.trusted_peers.begin(), config_.trusted_peers.end(), key) != config_.trusted_peers.end()) {
        return true;
    }
    if (on_authenticate_) {
        try {
            return on_authenticate_(key, peer.remote);
        } catch (...) {
            bump(stats_.callback_errors);
            return false;
        }
    }
    return config_.security_level == SecurityLevel::Standard;
}

// An ack that is due, a loss timer or a probe: the work of one session, under that session's lock only.
void NodeImpl::run_reliability_timers() {
    timer_peers_.clear();
    {
        std::shared_lock directory(peers_mutex_);
        for (const auto& [id, peer] : peers_) {
            if (peer->transport == Transport::Udp && peer->phase == Peer::Phase::Established) timer_peers_.push_back(peer);
        }
    }
    for (const std::shared_ptr<Peer>& peer : timer_peers_) {
        bool expired = false;
        {
            SendLock sending(peer->send_mutex);
            Scope scope(*this, loop_outbox_);
            if (peer->phase != Peer::Phase::Established) continue;
            reliability_timers(*peer, now());
            expired = peer->reliability.expired;
        }
        if (expired) {
            std::lock_guard lock(mutex_);
            SendLock sending(peer->send_mutex);
            Scope scope(*this, loop_outbox_);
            close_peer(*peer, Error::Timeout);
        }
    }
    timer_peers_.clear();
    execute(loop_outbox_);
}

void NodeImpl::housekeeping(Clock::time_point now) {
    keep_nat_mapping_alive(now);
    id_scratch_.clear();
    for (const auto& [id, peer] : peers_) id_scratch_.push_back(id);

    for (const PeerId id : id_scratch_) {
        Peer* peer = find_peer(id);
        if (peer == nullptr || peer->phase == Peer::Phase::Closing) continue;
        SendLock sending;
        if (peer->transport == Transport::Udp) sending = SendLock(peer->send_mutex);

        if (peer->close_by && (now >= *peer->close_by || drained(*peer))) {
            close_peer(*peer, Error::Closed);
            continue;
        }

        if (peer->transport == Transport::Tcp && peer->ready_bytes > 0 && peer->phase != Peer::Phase::Connecting) {
            request_flush(*peer);
        }

        if (peer->phase != Peer::Phase::Established) {
            if (now - peer->created > config_.handshake_timeout) {
                close_peer(*peer, Error::Timeout);
                continue;
            }
            // Only the end that wants the session repeats by itself. A responder answers each repeated init instead: the
            // address of an init is not proven, and repeating to it would make this node an amplifier. (A resumption is
            // answered only to the holder of a ticket, once per ticket.)
            const bool repeats = peer->initiator || peer->wanted || peer->resumption != nullptr;
            if (peer->transport == Transport::Udp && repeats && !peer->handshake_packet.empty()) {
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
        // Keys are ratcheted every epoch; a session that reaches the end of its sequence space is closed, never wrapped.
        if (peer->tx.exhausted()) {
            close_peer(*peer, Error::Closed);
            continue;
        }
        if (config_.clock_sync_interval.count() > 0 && now >= peer->next_clock_sync) {
            request_clock(*peer);
            // A few quick exchanges first, so the estimate does not wait for a full interval.
            const Clock::duration quick = std::min<Clock::duration>(200ms, config_.clock_sync_interval);
            peer->next_clock_sync = now + (peer->clock.count() < 4 ? quick : Clock::duration(config_.clock_sync_interval));
        }
        if (now - peer->last_tx > config_.keepalive_interval) send_sealed(*peer, PacketKind::Ping, 0, nullptr, 0);
        fresh_keys_tick(*peer, now);
        if (peer->phase == Peer::Phase::Closing) continue;
        if (peer->transport != Transport::Udp) continue;

        mtu_tick(*peer, now);
        expire_assemblies(*peer, now);
    }
}

void NodeImpl::seed_rtt(Peer& peer, Clock::duration sample) {
    Reliability& rel = peer.reliability;
    if (rel.has_rtt) return;
    update_rtt(peer, sample);
}

namespace {

// The key policy an outgoing connection asks for. 0 packets per key: the protocol default.
KeyPolicy key_policy_of(const ConnectOptions& options) {
    KeyPolicy policy;
    policy.per_message = options.per_message_keys;
    if (options.rekey_after_packets != 0) {
        unsigned shift = 0;
        while (shift < 62 && (std::uint64_t{1} << shift) < options.rekey_after_packets) ++shift;
        policy.shift = shift;
    }
    return policy;
}

// UDP cannot go below the replay window; a stream may.
bool key_policy_fits(const ConnectOptions& options) {
    if (options.rekey_after_packets == 0 || options.transport == Transport::Tcp) return true;
    return key_policy_of(options).shift.value_or(kRekeyShift) >= kMinRekeyShift;
}

}  // namespace

Result<PeerHandle> NodeImpl::connect_candidates(std::span<const Endpoint> given, const ConnectOptions& options) {
    if (!protection_allowed(options.protection) || !key_policy_fits(options)) return Error::InvalidArgument;
    if (given.empty()) return Error::InvalidArgument;
    std::vector<Endpoint> candidates;  // IPv6 addresses only count when this node has IPv6
    for (const Endpoint& endpoint : given) {
        if (!endpoint.v6 || config_.enable_ipv6) candidates.push_back(endpoint);
    }
    if (candidates.empty()) return Error::InvalidArgument;
    Outbox& box = local_outbox();
    Result<PeerHandle> result = Error::NotRunning;
    {
        std::lock_guard lock(mutex_);
        Scope scope(*this, box);
        result = [&]() -> Result<PeerHandle> {
            if (!running_) return Error::NotRunning;
            if (!room_for_attempt(options)) return Error::TooManyPeers;
            const std::uint32_t group = next_group_++;
            std::optional<PeerHandle> first;
            Result<PeerHandle> failure = Error::ConnectFailed;
            // The other end got here first on one of these addresses: answer it there and start nothing. It tries the
            // others itself, and if both ends initiated on some paths each could pick a different winner.
            if (options.transport == Transport::Udp) {
                for (const Endpoint& endpoint : candidates) {
                    Peer* inbound = find_udp_peer(endpoint);
                    if (inbound == nullptr || inbound->phase == Peer::Phase::Established || inbound->initiator ||
                        inbound->wanted || !matches_options(*inbound, options)) {
                        continue;
                    }
                    adopt_inbound(*inbound, options);
                    return PeerHandle{inbound->id};
                }
            }
            for (const Endpoint& endpoint : candidates) {
                if (options.transport == Transport::Tcp) {
                    // One connection per address, all started now; the first whose handshake completes wins.
                    auto started = start_tcp(endpoint, options, group);
                    if (!started) {
                        failure = started;
                        continue;
                    }
                    if (!first) first = started.value();
                    continue;
                }
                if (find_udp_peer(endpoint) != nullptr) continue;  // a duplicate, or already talking to it
                const PeerHandle started = start_udp(endpoint, options, group);
                if (!first) first = started;
            }
            if (!first) return options.transport == Transport::Tcp ? failure : Result<PeerHandle>(Error::AlreadyConnected);
            wake();
            return *first;
        }();
    }
    execute(box);
    return result;
}

// Opens a TCP connection to the endpoint (mutex_ held). group: see connect_candidates, 0 when alone.
Result<PeerHandle> NodeImpl::start_tcp(const Endpoint& endpoint, const ConnectOptions& options, std::uint32_t group) {
    if (endpoint.v6 && !config_.enable_ipv6) return Error::InvalidArgument;
    auto opened = net::open_tcp(config_.enable_ipv6);
    if (!opened) return opened.error();
    net::Socket socket = std::move(opened.value());
    if (auto r = net::set_nonblocking(socket); !r) return r.error();
    (void)net::set_nodelay(socket);

    auto state = net::connect(socket, endpoint);
    if (!state) return state.error();

    Peer& peer = create_peer(Transport::Tcp, endpoint, true);
    peer.expected_key = options.expected_key;
    peer.protection = options.protection;
    peer.psk = options.pre_shared_key;
    peer.key_policy = key_policy_of(options);
    if (options.rekey_interval.count() > 0) peer.rekey_every = options.rekey_interval;
    if (options.fresh_keys_interval.count() > 0) peer.fresh_every = options.fresh_keys_interval;
    peer.group = group;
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

PeerHandle NodeImpl::start_udp(const Endpoint& endpoint, const ConnectOptions& options, std::uint32_t group) {
    Peer& peer = create_peer(Transport::Udp, endpoint, true);
    peer.wanted = true;
    peer.punch = options.hole_punch;
    peer.expected_key = options.expected_key;
    peer.protection = options.protection;
    peer.psk = options.pre_shared_key;
    peer.key_policy = key_policy_of(options);
    if (options.rekey_interval.count() > 0) peer.rekey_every = options.rekey_interval;
    if (options.fresh_keys_interval.count() > 0) peer.fresh_every = options.fresh_keys_interval;
    peer.group = group;
    start_handshake(peer);
    wake();
    return PeerHandle{peer.id};
}

// Whether an inbound handshake already answered is what connect() with these options would have led to.
bool NodeImpl::matches_options(const Peer& peer, const ConnectOptions& options) const noexcept {
    const std::array<Byte, 32>* psk = options.pre_shared_key ? &*options.pre_shared_key : node_psk();
    const std::uint8_t suites = suites_for(options.protection, config_.enable_aes_gcm, config_.enable_aegis);
    if (peer.resumed) {
        return psk == nullptr && peer.resumption && (suites & suite_bit(peer.resumption->suite())) != 0 &&
               (!options.expected_key || *options.expected_key == peer.identity);
    }
    return peer.handshake && peer.handshake->has_remote_ephemeral() && peer.handshake->uses_key(psk) &&
           (suites & suite_bit(peer.handshake->suite())) != 0;
}

Result<PeerHandle> NodeImpl::connect(const Endpoint& endpoint, const ConnectOptions& options) {
    if (!protection_allowed(options.protection) || !key_policy_fits(options)) return Error::InvalidArgument;
    if (endpoint.v6 && !config_.enable_ipv6) return Error::InvalidArgument;  // this node cannot reach IPv6
    Outbox& box = local_outbox();
    Result<PeerHandle> result = Error::NotRunning;
    {
        std::lock_guard lock(mutex_);
        Scope scope(*this, box);
        result = [&]() -> Result<PeerHandle> {
            if (!running_) return Error::NotRunning;

            if (options.transport == Transport::Udp) {
                if (Peer* existing = find_udp_peer(endpoint)) {
                    if (existing->phase == Peer::Phase::Established || existing->initiator || existing->wanted) {
                        return Error::AlreadyConnected;
                    }
                    if (!matches_options(*existing, options)) {
                        // The other end came first, on terms that are not the ones asked for here (no key, another
                        // protection...): that attempt cannot stand for this one.
                        close_peer(*existing, Error::HandshakeFailed);
                        existing = nullptr;
                    }
                    if (!indirect_.contains(endpoint) && !room_for_attempt(options)) return Error::TooManyPeers;
                    if (existing == nullptr) return start_udp(endpoint, options, 0);
                    adopt_inbound(*existing, options);
                    return PeerHandle{existing->id};
                }
                if (!indirect_.contains(endpoint) && !room_for_attempt(options)) return Error::TooManyPeers;
                return start_udp(endpoint, options, 0);
            }

            if (!room_for_attempt(options)) return Error::TooManyPeers;
            return start_tcp(endpoint, options, 0);
        }();
    }
    execute(box);
    return result;
}

// An attempt the other end started, taken as the one connect() asked for.
void NodeImpl::adopt_inbound(Peer& peer, const ConnectOptions& options) {
    peer.wanted = true;
    peer.punch = options.hole_punch;
    peer.expected_key = options.expected_key;
    peer.protection = options.protection;
    peer.psk = options.pre_shared_key;
    peer.key_policy = key_policy_of(options);
    if (options.rekey_interval.count() > 0) peer.rekey_every = options.rekey_interval;
    if (options.fresh_keys_interval.count() > 0) peer.fresh_every = options.fresh_keys_interval;
}

void NodeImpl::disconnect(PeerHandle handle) {
    Outbox& box = local_outbox();
    {
        std::lock_guard lock(mutex_);
        Scope scope(*this, box);
        if (Peer* peer = find_peer(handle.id)) {
            SendLock sending(peer->send_mutex);
            close_peer(*peer, Error::Closed);
        }
    }
    execute(box);
    wake();
}

void NodeImpl::disconnect(PeerHandle handle, std::chrono::milliseconds linger) {
    bool lingering = false;
    {
        std::lock_guard lock(mutex_);
        Peer* peer = find_peer(handle.id);
        if (peer == nullptr || peer->phase == Peer::Phase::Closing) return;
        if (peer->phase == Peer::Phase::Established && linger.count() > 0) {
            peer->close_by = now() + linger;
            lingering = true;
        }
    }
    if (!lingering) return disconnect(handle);  // no session yet, or nothing to wait for
    wake();
}

// Under mutex_ and, for UDP, the peer's send_mutex: whether everything given to send() has left (and, over UDP, has been
// acknowledged). Queued and blocked entries are not told apart by peer: another peer's can hold the close back.
bool NodeImpl::drained(const Peer& peer) const {
    if (queued_entries_.load() != 0 || blocked_peers_.load() != 0) return false;
    if (peer.transport == Transport::Tcp) return peer.queued_bytes == 0;
    return peer.reliability.chunks.empty();
}

Result<void> NodeImpl::send(PeerHandle handle, std::span<const BufferView> parts, SendFlags flags,
                            std::uint8_t channel) {
    std::size_t total = 0;
    for (const BufferView part : parts) total += part.size();

    bool queued = has_flag(flags, SendFlags::Queued);
    if (!queued && !has_flag(flags, SendFlags::Inline)) {
        queued = config_.send_mode == SendMode::Queued ||
                 (config_.send_mode == SendMode::Auto && total >= config_.queue_threshold);
    }
    // While earlier messages wait in the queue, a direct send would overtake them.
    if (queued || queued_entries_.load(std::memory_order_acquire) != 0) {
        return enqueue(handle, parts, total, flags, channel);
    }
    // Nor may it overtake the entries of a peer that blocked; that check costs a look-up only while one is blocked.
    if (blocked_peers_.load(std::memory_order_acquire) != 0 && peer_queue_blocked(handle.id)) return Error::WouldBlock;
    return send_now(handle, parts, flags, channel);
}

bool NodeImpl::peer_queue_blocked(PeerId id) const {
    return read_peer(id, [](const Peer* peer) {
        return peer != nullptr && peer->queue_blocked.load(std::memory_order_acquire);
    });
}

Result<void> NodeImpl::enqueue(PeerHandle handle, std::span<const BufferView> parts, std::size_t total, SendFlags flags,
                               std::uint8_t channel) {
    if (total > config_.max_message_size) return Error::MessageTooLarge;
    // A look-up in the peer directory, not mutex_: the render thread never waits for the network thread here. The
    // phase can still change right after; the network thread then reports the error through on_error.
    const Error state = read_peer(handle.id, [](const Peer* peer) {
        if (peer == nullptr) return Error::PeerNotFound;
        const Peer::Phase phase = peer->phase.load(std::memory_order_acquire);
        if (phase == Peer::Phase::Closing) return Error::PeerNotFound;
        if (phase != Peer::Phase::Established) return Error::PeerNotReady;
        return peer->queue_blocked.load(std::memory_order_acquire) ? Error::WouldBlock : Error::None;
    });
    if (state != Error::None) return state;
    if (queued_bytes_.load(std::memory_order_relaxed) + total > config_.max_queued_bytes) return Error::WouldBlock;

    QueuedSend item;
    item.peer = handle.id;
    item.flags = flags;
    item.channel = channel;
    item.size = total;
    item.data = total <= datagram_pool_.block_size() ? datagram_pool_.acquire(total) : pool_.acquire(total);
    std::size_t at = 0;
    for (const BufferView part : parts) {
        if (!part.empty()) std::memcpy(item.data.data() + at, part.data(), part.size());
        at += part.size();
    }

    queued_bytes_.fetch_add(total, std::memory_order_relaxed);
    bool was_empty = false;
    {
        std::lock_guard lock(queue_mutex_);
        was_empty = queue_.empty();
        queued_entries_.fetch_add(1, std::memory_order_release);
        queue_.push_back(std::move(item));
    }
    bump(stats_.messages_queued);
    if (was_empty) wake();
    return {};
}

// Runs on the network thread, and on a thread calling flush(). The messages go through the same path as a direct
// send, a group at a time.
void NodeImpl::drain_queue() {
    if (queued_entries_.load(std::memory_order_acquire) == 0 && blocked_peers_.load(std::memory_order_acquire) == 0) {
        return;
    }
    std::lock_guard drain(drain_mutex_);
    retry_blocked();
    constexpr std::size_t kGroup = 64;
    for (std::size_t budget = 512; budget > 0;) {
        drain_group_.clear();
        {
            std::lock_guard lock(queue_mutex_);
            while (!queue_.empty() && drain_group_.size() < std::min(kGroup, budget)) {
                drain_group_.push_back(std::move(queue_.front()));
                queue_.pop_front();
            }
        }
        if (drain_group_.empty()) return;
        budget -= drain_group_.size();
        send_queued(drain_group_);
    }
}

// The entry leaves the shared queue for its peer's own; the peer refuses new sends from now on. The flag and the count
// are published before the entry leaves queued_entries_, so a direct sender that sees the queue empty sees them too.
void NodeImpl::block_queued(QueuedSend&& item) {
    // Empty: just blocked (send_queued may have put the empty list there to hold back the rest of its group).
    const auto it = blocked_sends_.try_emplace(item.peer).first;
    if (it->second.empty()) {
        blocked_peers_.fetch_add(1, std::memory_order_release);
        read_peer(item.peer, [](const Peer* peer) {
            if (peer != nullptr) peer->queue_blocked.store(true, std::memory_order_release);
            return 0;
        });
    }
    queued_bytes_.fetch_sub(item.size, std::memory_order_relaxed);
    it->second.push_back(std::move(item));
    queued_entries_.fetch_sub(1, std::memory_order_release);
}

// Each blocked peer's entries go in order until one meets no room again. Any other outcome (sent, or the peer gone)
// ends the entry as a queued one would. A peer whose entries are all gone takes sends again.
void NodeImpl::retry_blocked() {
    for (auto it = blocked_sends_.begin(); it != blocked_sends_.end();) {
        std::deque<QueuedSend>& entries = it->second;
        while (!entries.empty()) {
            QueuedSend& item = entries.front();
            const BufferView part(item.data.data(), item.size);
            const Result<void> result =
                send_now(PeerHandle{item.peer}, std::span<const BufferView>(&part, 1), item.flags, item.channel);
            if (result.error() == Error::WouldBlock) break;
            if (!result) report_queued_failure(item.peer, result.error());
            entries.pop_front();
        }
        if (!entries.empty()) {
            ++it;
            continue;
        }
        read_peer(it->first, [](const Peer* peer) {
            if (peer != nullptr) peer->queue_blocked.store(false, std::memory_order_release);
            return 0;
        });
        blocked_peers_.fetch_sub(1, std::memory_order_release);
        it = blocked_sends_.erase(it);
    }
}

// Consecutive entries for UDP peers are staged under one lock scope, so their messages share packets (B3): the packets
// close at the end of the group, not of each entry. Compressed entries are compressed first, all of them outside the
// lock, so they are staged the same way; TCP entries go through send_now one by one. Entries are only accounted for
// once their packets went out, so a direct send of the same thread, which waits for an empty queue, cannot overtake them.
void NodeImpl::send_queued(std::vector<QueuedSend>& group) {
    std::vector<Result<void>> results(group.size());

    // Compression of the group: one look at the peers under the lock (which entries to try), then the work without it.
    struct Packed {
        bool ready = false;      // a UDP entry whose compression is done (or not wanted): staged with the others
        bool attempted = false;  // compress_gate said to try
        PooledBuffer buffer;
        std::optional<std::size_t> size;
    };
    std::vector<Packed> packed(group.size());
    const auto wants_compression = [&](const QueuedSend& item) {
        return has_flag(item.flags, SendFlags::Compress) && config_.enable_compression &&
               item.size >= kMinCompressSize && item.size <= config_.max_message_size;
    };
    bool any = false;
    for (const QueuedSend& item : group) any = any || has_flag(item.flags, SendFlags::Compress);
    if (any) {
        {
            std::lock_guard lock(mutex_);
            for (std::size_t k = 0; k < group.size(); ++k) {
                if (!has_flag(group[k].flags, SendFlags::Compress)) continue;
                Peer* peer = find_peer(group[k].peer);
                if (peer == nullptr || peer->transport != Transport::Udp || peer->phase != Peer::Phase::Established ||
                    blocked_sends_.contains(group[k].peer)) {
                    continue;  // sent one by one, as before
                }
                packed[k].ready = true;
                SendLock sending(peer->send_mutex);
                packed[k].attempted = wants_compression(group[k]) && compress_gate(*peer);
            }
        }
        for (std::size_t k = 0; k < group.size(); ++k) {
            if (!packed[k].attempted) continue;
            const std::size_t total = group[k].size;
            packed[k].buffer = total + 4 <= datagram_pool_.block_size() ? datagram_pool_.acquire(total + 4) : pool_.acquire(total + 4);
            packed[k].size = compress_message(MessageSource(BufferView(group[k].data.data(), total)),
                                              packed[k].buffer.data(), total + 4);
        }
    }
    const auto stageable = [&](std::size_t k) {
        return !has_flag(group[k].flags, SendFlags::Compress) || packed[k].ready;
    };

    std::size_t i = 0;
    while (i < group.size()) {
        const std::size_t start = i;
        if (stageable(i)) {
            Outbox& box = local_outbox();
            {
                std::lock_guard lock(mutex_);
                Scope scope(*this, box);
                for (; i < group.size() && stageable(i); ++i) {
                    QueuedSend& item = group[i];
                    if (blocked_sends_.contains(item.peer)) {  // waits behind the peer's blocked entries
                        results[i] = Error::WouldBlock;
                        continue;
                    }
                    Peer* peer = find_peer(item.peer);
                    if (peer != nullptr && peer->transport == Transport::Tcp && peer->phase == Peer::Phase::Established) {
                        break;
                    }
                    if (peer == nullptr || peer->phase == Peer::Phase::Closing) {
                        results[i] = Error::PeerNotFound;
                    } else if (peer->phase != Peer::Phase::Established) {
                        results[i] = Error::PeerNotReady;
                    } else {
                        SendLock sending(peer->send_mutex);
                        const MessageSource original(BufferView(item.data.data(), item.size));
                        const MessageSource compressed(
                            BufferView(packed[i].buffer.data(), packed[i].size.value_or(0)));
                        if (packed[i].attempted) compress_feedback(*peer, packed[i].size.has_value());
                        results[i] = send_udp(*peer, packed[i].size ? compressed : original, item.size,
                                              packed[i].size.has_value(), item.flags, item.channel);
                    }
                    // A later entry of this group for the same peer must not get a room this one did not.
                    if (results[i].error() == Error::WouldBlock) blocked_sends_.try_emplace(item.peer);
                }
            }
            execute(box);
        }
        if (i == start) {
            if (blocked_sends_.contains(group[i].peer)) {
                results[i] = Error::WouldBlock;
            } else {
                const BufferView part(group[i].data.data(), group[i].size);
                results[i] = send_now(PeerHandle{group[i].peer}, std::span<const BufferView>(&part, 1),
                                      group[i].flags, group[i].channel);
            }
            ++i;
        }
        for (std::size_t k = start; k < i; ++k) {
            if (results[k].error() == Error::WouldBlock) {
                block_queued(std::move(group[k]));
            } else {
                finish_queued(group[k], results[k]);
            }
        }
    }
}

void NodeImpl::finish_queued(QueuedSend& item, const Result<void>& result) {
    queued_bytes_.fetch_sub(item.size, std::memory_order_relaxed);
    queued_entries_.fetch_sub(1, std::memory_order_release);
    if (!result) report_queued_failure(item.peer, result.error());
}

void NodeImpl::report_queued_failure(PeerId peer, Error error) {
    Event event;
    event.kind = Event::Kind::Failed;
    event.peer = PeerHandle{peer};
    event.error = error;
    event.endpoint = read_peer(peer, [](const Peer* p) { return p ? p->remote : Endpoint{}; });
    emit(std::move(event));
}

// A message to a UDP session: under that session's lock only.
Result<void> NodeImpl::send_now_udp(const std::shared_ptr<Peer>& peer, std::span<const BufferView> parts,
                                    SendFlags flags, std::uint8_t channel) {
    std::size_t total = 0;
    for (const BufferView part : parts) total += part.size();
    const MessageSource original(parts, total);

    PooledBuffer packed;
    std::optional<std::size_t> packed_size;
    bool attempted = false;
    if (has_flag(flags, SendFlags::Compress) && config_.enable_compression && total >= kMinCompressSize &&
        total <= config_.max_message_size) {
        {
            SendLock sending(peer->send_mutex);
            attempted = compress_gate(*peer);
        }
        if (attempted) {
            packed = total + 4 <= datagram_pool_.block_size() ? datagram_pool_.acquire(total + 4) : pool_.acquire(total + 4);
            packed_size = compress_message(original, packed.data(), total + 4);
        }
    }
    const MessageSource compressed(BufferView(packed.data(), packed_size.value_or(0)));
    const MessageSource& source = packed_size ? compressed : original;

    Outbox& box = local_outbox();
    Result<void> result;
    {
        SendLock sending(peer->send_mutex);
        Scope scope(*this, box);
        const Peer::Phase phase = peer->phase;
        if (phase == Peer::Phase::Closing) {
            result = Error::PeerNotFound;
        } else if (phase != Peer::Phase::Established) {
            result = Error::PeerNotReady;
        } else {
            if (attempted) compress_feedback(*peer, packed_size.has_value());
            result = send_udp(*peer, source, total, packed_size.has_value(), flags, channel);
        }
    }
    execute(box);
    return result;
}

Result<void> NodeImpl::send_now(PeerHandle handle, std::span<const BufferView> parts, SendFlags flags,
                                std::uint8_t channel) {
    if (const std::shared_ptr<Peer> peer = share_peer(handle.id); peer && peer->transport == Transport::Udp) {
        return send_now_udp(peer, parts, flags, channel);
    }
    std::size_t total = 0;
    for (const BufferView part : parts) total += part.size();
    const MessageSource original(parts, total);

    // Compression runs outside the lock: only the decision to try and its outcome touch the peer.
    PooledBuffer packed;
    std::optional<std::size_t> packed_size;
    bool attempted = false;
    if (has_flag(flags, SendFlags::Compress) && config_.enable_compression && total >= kMinCompressSize &&
        total <= config_.max_message_size) {
        {
            std::lock_guard lock(mutex_);
            Peer* peer = find_peer(handle.id);
            attempted = peer != nullptr && compress_gate(*peer);
        }
        if (attempted) {
            packed = total + 4 <= datagram_pool_.block_size() ? datagram_pool_.acquire(total + 4) : pool_.acquire(total + 4);
            packed_size = compress_message(original, packed.data(), total + 4);
        }
    }
    const MessageSource compressed(BufferView(packed.data(), packed_size.value_or(0)));
    const MessageSource& source = packed_size ? compressed : original;

    Outbox& box = local_outbox();
    Result<void> result;
    TcpSend tcp;
    {
        std::lock_guard lock(mutex_);
        Scope scope(*this, box);
        Peer* peer = find_peer(handle.id);
        if (peer == nullptr || peer->phase == Peer::Phase::Closing) {
            result = Error::PeerNotFound;
        } else if (peer->phase != Peer::Phase::Established) {
            result = Error::PeerNotReady;
        } else {
            if (attempted) compress_feedback(*peer, packed_size.has_value());
            result = total > config_.max_message_size ? Result<void>(Error::MessageTooLarge)
                                                      : stage_tcp(*peer, source, packed_size.has_value(), channel, tcp);
        }
    }
    if (tcp.ticket != nullptr) finish_tcp(tcp, source, flags, box);
    execute(box);
    return result;
}

std::size_t NodeImpl::broadcast(std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel) {
    std::vector<PeerId> targets;
    {
        std::shared_lock directory(peers_mutex_);
        for (const auto& [id, peer] : peers_) {
            if (peer->phase == Peer::Phase::Established) targets.push_back(id);
        }
    }
    std::size_t delivered = 0;
    for (const PeerId id : targets) {
        if (send(PeerHandle{id}, parts, flags, channel)) ++delivered;
    }
    return delivered;
}

void NodeImpl::flush() {
    // Entries of a blocked peer wait for room (blocked_sends_): flush() does not wait for them, since it may run on the
    // network thread (from a callback), the one that reads the acks that make room.
    while (queued_entries_.load(std::memory_order_acquire) != 0 && running_) drain_queue();
    Outbox& box = local_outbox();
    {
        std::lock_guard lock(mutex_);
        if (!running_) return;
        Scope scope(*this, box);
        drain_deferred();
        for (const auto& [id, peer] : peers_) {
            if (peer->transport == Transport::Tcp && peer->ready_bytes > 0 &&
                peer->phase != Peer::Phase::Connecting && peer->phase != Peer::Phase::Closing) {
                request_flush(*peer);
            }
        }
    }
    execute(box);
}

std::vector<PeerHandle> NodeImpl::peers() const {
    std::shared_lock directory(peers_mutex_);
    std::vector<PeerHandle> out;
    for (const auto& [id, peer] : peers_) {
        if (peer->phase == Peer::Phase::Established) out.push_back(PeerHandle{id});
    }
    return out;
}

Result<Endpoint> NodeImpl::remote_endpoint(PeerHandle handle) const {
    return read_peer(handle.id, [](const Peer* peer) -> Result<Endpoint> {
        if (peer == nullptr) return Error::PeerNotFound;
        return peer->remote;
    });
}

NodeStats NodeImpl::stats() const { return stats_.load(); }

// identity is written before the phase becomes Established and never after, so the acquire load orders the read.
Result<PublicKey> NodeImpl::peer_identity(PeerHandle handle) const {
    return read_peer(handle.id, [](const Peer* peer) -> Result<PublicKey> {
        if (peer == nullptr) return Error::PeerNotFound;
        if (peer->phase.load(std::memory_order_acquire) != Peer::Phase::Established) return Error::PeerNotReady;
        return peer->identity;
    });
}

Result<void> NodeImpl::rekey(PeerHandle handle) {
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
            SendLock sending(peer->send_mutex);
            if (!start_fresh_keys(*peer) && peer->fresh.phase == Peer::FreshKeys::Phase::Idle) return Error::InvalidArgument;
            return {};
        }();
    }
    execute(box);
    return result;
}

// The reliability state belongs to mutex_, so this waits for the network thread like an inline send does.
Result<PeerStats> NodeImpl::peer_stats(PeerHandle handle) const {
    std::shared_ptr<Peer> peer;
    {
        std::shared_lock directory(peers_mutex_);
        const auto it = peers_.find(handle.id);
        if (it == peers_.end()) return Error::PeerNotFound;
        peer = it->second;
    }
    if (peer->phase.load(std::memory_order_acquire) != Peer::Phase::Established) return Error::PeerNotReady;
    std::lock_guard lock(mutex_);
    SendLock sending(peer->send_mutex);
    PeerStats out;
    out.key_exchanges = peer->fresh.count;
    out.silent_for = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - peer->last_rx);
    if (peer->tx.ready()) {
        const CipherSuite suite = peer->tx.suite();
        out.protection = suite == CipherSuite::None ? Protection::None
                         : suite == CipherSuite::AuthOnly ? Protection::Authenticated : Protection::Encrypted;
    }
    if (peer->transport != Transport::Udp) return out;  // TCP leaves RTT, loss and windows to the kernel
    const Reliability& rel = peer->reliability;
    if (rel.has_rtt) {
        out.rtt = std::chrono::duration_cast<std::chrono::microseconds>(rel.srtt);
        out.rtt_variation = std::chrono::duration_cast<std::chrono::microseconds>(rel.rttvar);
        out.latest_rtt = std::chrono::duration_cast<std::chrono::microseconds>(rel.latest_rtt);
    }
    out.min_rtt = std::chrono::duration_cast<std::chrono::microseconds>(rel.cc.min_rtt());
    out.loss_rate = rel.cc.loss_rate();
    out.congestion_window = rel.cc.window();
    out.packets_in_flight = static_cast<std::uint32_t>(rel.sent.size());
    out.delivery_rate = static_cast<std::uint64_t>(rel.delivery_rate);
    out.congestion_events = rel.cc.events();
    out.path_mtu = peer->mtu.load(std::memory_order_relaxed);
    out.send_refused = peer->refused.load(std::memory_order_relaxed);
    return out;
}

// --- Lanes and clock synchronization -----------------------------------------------------------------------------------

Result<void> NodeImpl::set_lane(std::uint8_t channel, Lane lane) {
    if (!config_.lanes) return Error::InvalidArgument;
    std::unique_lock lock(lane_mutex_);
    lane_table_[channel] = lane;
    return {};
}

Lane NodeImpl::lane(std::uint8_t channel) const {
    std::shared_lock lock(lane_mutex_);
    return lane_table_[channel];
}

namespace {

std::int64_t clock_us() noexcept {
    return std::chrono::duration_cast<std::chrono::microseconds>(Clock::now().time_since_epoch()).count();
}

}  // namespace

std::chrono::microseconds NodeImpl::clock_now() const noexcept { return std::chrono::microseconds(clock_us()); }

void NodeImpl::request_clock(Peer& peer) {
    Byte body[8];
    store_le64(body, static_cast<std::uint64_t>(clock_us()));
    send_sealed(peer, PacketKind::ClockRequest, 0, body, sizeof(body));
}

void NodeImpl::on_clock_request(Peer& peer, const Byte* body, std::size_t size) {
    if (size != 8) return violation(peer);
    Byte reply[24];
    std::memcpy(reply, body, 8);
    store_le64(reply + 8, static_cast<std::uint64_t>(clock_us()));   // t1
    store_le64(reply + 16, static_cast<std::uint64_t>(clock_us()));  // t2, right before sealing
    send_sealed(peer, PacketKind::ClockReply, 0, reply, sizeof(reply));
}

void NodeImpl::on_clock_reply(Peer& peer, const Byte* body, std::size_t size) {
    const std::int64_t t3 = clock_us();
    if (size != 24) return violation(peer);
    peer.clock.add(static_cast<std::int64_t>(load_le64(body)), static_cast<std::int64_t>(load_le64(body + 8)),
                   static_cast<std::int64_t>(load_le64(body + 16)), t3);
}

Result<void> NodeImpl::sync_clock(PeerHandle handle, unsigned exchanges) {
    if (exchanges == 0 || exchanges > 16) return Error::InvalidArgument;
    Outbox& box = local_outbox();
    {
        std::lock_guard lock(mutex_);
        Scope scope(*this, box);
        Peer* peer = find_peer(handle.id);
        if (peer == nullptr) return Error::PeerNotFound;
        if (peer->phase != Peer::Phase::Established) return Error::PeerNotReady;
        SendLock sending(peer->send_mutex);
        for (unsigned i = 0; i < exchanges; ++i) request_clock(*peer);
    }
    execute(box);
    wake();
    return {};
}

Result<PeerClock> NodeImpl::peer_clock(PeerHandle handle) const {
    std::shared_ptr<Peer> peer;
    {
        std::shared_lock directory(peers_mutex_);
        const auto it = peers_.find(handle.id);
        if (it == peers_.end()) return Error::PeerNotFound;
        peer = it->second;
    }
    if (peer->phase.load(std::memory_order_acquire) != Peer::Phase::Established) return Error::PeerNotReady;
    std::lock_guard lock(mutex_);
    return peer->clock.estimate();
}

}  // namespace zephyr::detail
