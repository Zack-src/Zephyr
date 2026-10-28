#pragma once

#include <array>
#include <atomic>
#include <bitset>
#include <chrono>
#include <deque>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <shared_mutex>
#include <thread>
#include <unordered_map>
#include <vector>

#include "platform/net.hpp"
#include "zephyr/core/buffer_pool.hpp"
#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/node.hpp"
#include "zephyr/pipeline/header.hpp"

namespace zephyr::detail {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

inline constexpr std::size_t kMaxDatagram = 1400;
inline constexpr std::size_t kMaxDatagramPayload = kMaxDatagram - kHeaderSize - kTagSize;
inline constexpr std::size_t kReliablePrefix = 6;
inline constexpr std::size_t kFragmentPrefix = 8;
inline constexpr std::size_t kAckBitmapBytes = 32;
inline constexpr std::size_t kAckBlockSize = 12 + kAckBitmapBytes;
inline constexpr std::size_t kFragmentChunk = kMaxDatagramPayload - kReliablePrefix - kFragmentPrefix;
inline constexpr std::size_t kMaxFragments = 64;
inline constexpr std::uint32_t kReliableWindow = 256;
inline constexpr std::size_t kReliableBacklog = 8192;
inline constexpr std::size_t kMaxAssemblies = 32;
inline constexpr unsigned kFastRetransmitThreshold = 3;
inline constexpr unsigned kAckEvery = 16;
inline constexpr std::size_t kMinCompressSize = 128;
inline constexpr std::size_t kFrameOverhead = 64;
inline constexpr std::size_t kMaxGather = 16;
inline constexpr std::size_t kHandshakeMaxBody = 256;
inline constexpr std::size_t kUdpReadBudget = 256;
inline constexpr std::size_t kPipelineChunk = 8;
inline constexpr std::size_t kDatagramPoolCache = kReliableBacklog + kReliableWindow + 1024;
inline constexpr auto kAckDelay = 250us;
// Added to 2 srtt + kAckDelay for the tail probe, to absorb scheduling jitter.
inline constexpr auto kTailProbeSlack = 100us;
inline constexpr auto kInitialRto = 200ms;
inline constexpr auto kMaxRto = 1000ms;
inline constexpr auto kAssemblyTimeout = 1000ms;
inline constexpr auto kDirectFlushSpacing = 50us;
inline constexpr auto kPollWaited = 10us;

// A TCP send block. Bytes [0, ready) are sealed and may be written, [ready, used) are reserved by senders that
// are still sealing outside the lock, [0, sent) are already written to the socket.
struct TxBlock {
    PooledBuffer buffer;
    std::size_t used = 0;
    std::size_t ready = 0;
    std::size_t sent = 0;
};

struct TxTicket {
    TxBlock* block = nullptr;
    std::size_t begin = 0;
    std::size_t end = 0;
    bool done = false;
};

struct Datagram {
    PooledBuffer inner;
    std::size_t size = 0;
    std::uint8_t flags = 0;
    std::uint8_t channel = 0;
    std::uint16_t packed = 0;  // messages inside when flags has kPacked
};

struct SentPacket {
    static constexpr std::uint16_t kNone = 0xFFFF;

    Datagram datagram;
    Clock::time_point first_sent;
    Clock::time_point last_sent;
    std::uint64_t order = 0;        // transmission number of the last send, counted per peer
    std::uint64_t first_order = 0;  // transmission number of the first send
    std::uint32_t sequence = 0;
    std::uint16_t retries = 0;
    std::uint16_t prev = kNone;
    std::uint16_t next = kNone;
    bool live = false;
};

// Reliable datagrams in flight. A ring indexed by sequence number (the window keeps every live sequence within
// kReliableWindow of the oldest), whose live slots are also linked in transmission order: the list head is the
// datagram sent longest ago, the tail the one sent last. Acks, loss detection and probes therefore touch only the
// datagrams they act on, never the whole window.
class SentWindow {
public:
    bool empty() const noexcept { return count_ == 0; }
    std::size_t size() const noexcept { return count_; }
    std::uint32_t oldest() const noexcept { return oldest_; }
    std::uint32_t next() const noexcept { return next_; }
    bool can_launch() const noexcept { return next_ - oldest_ < kReliableWindow; }

    SentPacket* find(std::uint32_t sequence) noexcept {
        if (sequence - oldest_ >= next_ - oldest_) return nullptr;
        SentPacket& slot = (*slots_)[sequence % kReliableWindow];
        return slot.live && slot.sequence == sequence ? &slot : nullptr;
    }
    SentPacket* head() noexcept { return at(head_); }
    SentPacket* tail() noexcept { return at(tail_); }
    const SentPacket* tail() const noexcept { return tail_ == SentPacket::kNone ? nullptr : &(*slots_)[tail_]; }
    SentPacket* after(const SentPacket& packet) noexcept { return at(packet.next); }

    // Takes the next sequence number; the caller must have checked can_launch().
    SentPacket& launch(Datagram&& datagram);
    // Moves a packet to the tail with a new transmission number, before it is sent (again).
    void sent(SentPacket& packet, Clock::time_point now) noexcept;
    void release(SentPacket& packet) noexcept;

private:
    static constexpr std::uint16_t index_of(std::uint32_t sequence) noexcept {
        return static_cast<std::uint16_t>(sequence % kReliableWindow);
    }
    SentPacket* at(std::uint16_t index) noexcept { return index == SentPacket::kNone ? nullptr : &(*slots_)[index]; }
    void unlink(SentPacket& packet) noexcept;

    std::unique_ptr<std::array<SentPacket, kReliableWindow>> slots_;
    std::uint32_t oldest_ = 0;
    std::uint32_t next_ = 0;
    std::uint64_t transmissions_ = 0;
    std::size_t count_ = 0;
    std::uint16_t head_ = SentPacket::kNone;
    std::uint16_t tail_ = SentPacket::kNone;
};

struct Assembly {
    PooledBuffer buffer;
    std::size_t size = 0;
    std::uint16_t count = 0;
    std::uint16_t received = 0;
    std::bitset<kMaxFragments> have;
    std::uint8_t flags = 0;
    std::uint8_t channel = 0;
    std::uint64_t sequence = 0;
    Clock::time_point created;

    bool complete() const noexcept { return count != 0 && received == count; }
};

struct ChannelRx {
    std::uint32_t next = 0;
    std::map<std::uint32_t, Assembly> ordered;
    std::map<std::uint32_t, Assembly> unordered;
};

struct Reliability {
    std::array<std::uint32_t, 256> next_ordered{};
    std::array<std::uint32_t, 256> next_unordered{};
    SentWindow sent;
    std::deque<Datagram> backlog;
    // Transmission number of the last-sent datagram that was acknowledged: loss detection compares send order, so a
    // retransmission is judged against what was sent after it, as a new packet number would be in QUIC.
    std::uint64_t largest_acked_order = 0;
    bool any_acked = false;
    bool has_rtt = false;
    Clock::duration srtt{};
    Clock::duration rttvar{};
    Clock::duration latest_rtt{};
    Clock::duration rto = kInitialRto;
    // Loss timer: the earliest time a datagram behind the largest acknowledged one passes the time threshold.
    bool loss_armed = false;
    Clock::time_point loss_time;
    // Probes sent since the last ack that acknowledged something: the first is a tail probe, the next ones wait for
    // the full probe timeout, doubled each time.
    unsigned probes = 0;

    std::uint32_t floor = 0;
    std::set<std::uint32_t> above;
    std::uint32_t largest_received = 0;
    bool any_received = false;
    Clock::time_point largest_received_at;
    bool ack_pending = false;
    // An ack is due now, and is sent once the current receive batch has been processed.
    bool ack_now = false;
    unsigned unacked = 0;
    Clock::time_point ack_deadline;
    std::unordered_map<std::uint8_t, ChannelRx> channels;
};

struct Unreliable {
    std::uint32_t next_message = 0;
    std::map<std::uint32_t, Assembly> assemblies;
    std::array<std::uint32_t, 256> last_sequenced{};
    std::bitset<256> has_sequenced;
};

// Peers are shared so that a thread sealing or writing outside the node lock keeps its peer alive. The loop
// thread alone erases peers (reap) and alone touches the receive state (rx, window, rx_*).
struct Peer : std::enable_shared_from_this<Peer> {
    enum class Phase : std::uint8_t { Connecting, Handshaking, Established, Closing };

    Peer(PeerId peer_id, Transport peer_transport, const Endpoint& peer_remote, bool is_initiator)
        : id(peer_id), transport(peer_transport), remote(peer_remote), initiator(is_initiator) {}

    PeerId id;
    Transport transport;
    Endpoint remote;
    bool initiator;
    bool punch = false;
    std::atomic<Phase> phase{Phase::Handshaking};
    bool announced = false;
    bool keys_ready = false;
    Error close_reason = Error::Closed;
    std::optional<PublicKey> expected_key;
    PublicKey identity{};

    Clock::time_point created = Clock::now();
    Clock::time_point last_rx = created;
    Clock::time_point last_tx = created;
    Clock::time_point last_handshake_tx = created;
    Clock::time_point handshake_sent_at = created;
    unsigned handshake_retransmits = 0;
    std::optional<Clock::duration> handshake_rtt;

    std::optional<Handshake> handshake;
    std::vector<Byte> handshake_packet;
    SendKeys tx;
    ReceiveKeys rx;
    ReplayWindow window;
    std::uint64_t rx_expected = 0;
    std::uint64_t failed_opens = 0;  // packets that failed authentication, over the session (integrity limit)

    net::Socket socket;
    PooledBuffer rx_buffer;
    std::size_t rx_begin = 0;
    std::size_t rx_end = 0;
    std::size_t rx_need = 0;
    std::deque<TxBlock> tx_queue;
    std::deque<TxTicket> tx_tickets;
    std::size_t queued_bytes = 0;
    std::size_t ready_bytes = 0;
    bool flushing = false;
    bool final_flush = false;
    Clock::time_point last_direct_flush{};

    unsigned compress_failures = 0;
    unsigned compress_skip = 0;

    Reliability reliability;
    Unreliable unreliable;
};

struct StunPending {
    std::array<Byte, 12> transaction{};
    std::promise<Result<Endpoint>> promise;
};

struct Event {
    enum class Kind : std::uint8_t { Connected, Disconnected, Message, Failed };

    Kind kind = Kind::Message;
    PeerHandle peer;
    Error error = Error::None;
    Endpoint endpoint;
    MessageInfo info;
    PooledBuffer data;
    std::size_t size = 0;
};

struct QueuedSend {
    PeerId peer{};
    SendFlags flags = SendFlags::None;
    std::uint8_t channel = 0;
    PooledBuffer data;
    std::size_t size = 0;
};

// NodeStats with atomic counters, so stats() reads them without the node lock. Each counter is exact; the set is
// not one consistent snapshot.
struct AtomicStats {
    std::atomic<std::uint64_t> datagrams_sent{0};
    std::atomic<std::uint64_t> datagrams_received{0};
    std::atomic<std::uint64_t> send_calls{0};
    std::atomic<std::uint64_t> offloaded_batches{0};
    std::atomic<std::uint64_t> acks_sent{0};
    std::atomic<std::uint64_t> acks_piggybacked{0};
    std::atomic<std::uint64_t> messages_queued{0};
    std::atomic<std::uint64_t> messages_packed{0};
    std::atomic<std::uint64_t> acks_received{0};
    std::atomic<std::uint64_t> retransmissions{0};
    std::atomic<std::uint64_t> fast_retransmissions{0};
    std::atomic<std::uint64_t> tail_probes{0};
    std::atomic<std::uint64_t> messages_delivered{0};
    std::atomic<std::uint64_t> decryption_failures{0};
    std::atomic<std::uint64_t> key_updates{0};

    NodeStats load() const noexcept;
};

inline void bump(std::atomic<std::uint64_t>& counter, std::uint64_t amount = 1) noexcept {
    counter.fetch_add(amount, std::memory_order_relaxed);
}

struct Callbacks {
    Node::PeerCallback connected;
    Node::DisconnectCallback disconnected;
    Node::MessageCallback message;
    Node::ErrorCallback error;
};

// A datagram written under the lock: its header is encoded and its body is still plaintext when seal is set.
struct StagedFrame {
    std::uint32_t offset = 0;
    std::uint16_t size = 0;
    std::uint16_t body = 0;
    std::uint64_t sequence = 0;
    bool seal = false;
    bool drop = false;
};

// Consecutive datagrams to one peer, sealed and sent after the lock is released. Every frame but the last has
// the size of the first, so a chunk of them goes out in one segmentation-offload call.
struct OutBatch {
    std::shared_ptr<Peer> peer;
    SealKeys keys;  // captured under the lock, together with the frames' sequences
    Endpoint to;
    PooledBuffer buffer;
    std::size_t used = 0;
    std::size_t segment = 0;
    std::size_t count = 0;
    std::uint64_t generation = 0;
    bool lossy = false;
    std::array<StagedFrame, kMaxFragments> frames;
};

struct UdpBatch {
    Peer* peer = nullptr;
    bool deferred = false;
    bool sealed_short = false;
    OutBatch out;
};

// I/O staged by a thread while it holds the node lock, run by the same thread once the lock is released.
struct Outbox {
    std::vector<OutBatch> datagrams;
    std::vector<std::shared_ptr<Peer>> flushes;

    bool empty() const noexcept { return datagrams.empty() && flushes.empty(); }
};

enum class Opened : std::uint8_t { Ok, Violation, Failed };

class MessageSource {
public:
    MessageSource(std::span<const BufferView> parts, std::size_t size) : parts_(parts), size_(size) {}
    explicit MessageSource(BufferView single) : own_{single}, parts_(own_), size_(single.size()) {}
    MessageSource(const MessageSource&) = delete;
    MessageSource& operator=(const MessageSource&) = delete;

    std::size_t size() const noexcept { return size_; }
    std::optional<BufferView> contiguous() const noexcept {
        if (parts_.size() == 1) return parts_[0];
        return std::nullopt;
    }
    void copy(std::size_t offset, std::size_t length, Byte* out) const noexcept;

private:
    std::array<BufferView, 1> own_{};
    std::span<const BufferView> parts_;
    std::size_t size_ = 0;
};

// Locking model. mutex_ guards the protocol state: the peer tables and every Peer field except the receive state,
// which only the loop thread touches. A thread holding mutex_ never seals, opens or calls the socket API for data:
// it stages that work into its Outbox (Scope installs it) and runs it with execute() once the lock is released.
// io_mutex_ is held shared by other threads while they write to udp_, and exclusively by shutdown() before it
// closes the socket. peers_ changes only under both mutex_ and peers_mutex_ (exclusive), so a thread that only needs
// to look a peer up (its phase, which is atomic, its endpoint, which never changes, or its identity once the phase
// reads Established) takes peers_mutex_ shared instead of mutex_ (read_peer). Statistics are atomic counters.
// Lock order: drain_mutex_, then io_mutex_, then mutex_, then peers_mutex_ and the pool, event and wake mutexes.
class NodeImpl {
public:
    explicit NodeImpl(NodeConfig config);
    ~NodeImpl();

    void set_on_connected(Node::PeerCallback callback);
    void set_on_disconnected(Node::DisconnectCallback callback);
    void set_on_message(Node::MessageCallback callback);
    void set_on_error(Node::ErrorCallback callback);
    void set_on_authenticate(Node::AuthCallback callback);

    Result<void> start();
    void stop();
    bool running() const noexcept { return running_; }

    Result<PeerHandle> connect(const Endpoint& endpoint, const ConnectOptions& options);
    void disconnect(PeerHandle handle);
    Result<void> send(PeerHandle handle, std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel);
    Result<void> send_now(PeerHandle handle, std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel);
    Result<void> enqueue(PeerHandle handle, std::span<const BufferView> parts, std::size_t total, SendFlags flags,
                         std::uint8_t channel);
    void drain_queue();
    std::size_t broadcast(std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel);
    void flush();
    std::size_t poll(std::size_t max_events);
    Result<Endpoint> discover_public_endpoint(const Endpoint& server, std::chrono::milliseconds timeout);

    std::uint16_t port() const noexcept { return port_; }
    const PublicKey& public_key() const noexcept { return identity_.public_key(); }
    std::vector<PeerHandle> peers() const;
    Result<Endpoint> remote_endpoint(PeerHandle handle) const;
    Result<PublicKey> peer_identity(PeerHandle handle) const;
    NodeStats stats() const;

private:
    // Installs an outbox and refreshes now_ for code running under mutex_. Leaving the scope closes the open
    // datagram batch into that outbox.
    class Scope {
    public:
        Scope(NodeImpl& node, Outbox& box) noexcept;
        ~Scope();
        Scope(const Scope&) = delete;
        Scope& operator=(const Scope&) = delete;

    private:
        NodeImpl& node_;
        Outbox* previous_;
    };

    struct TcpSend {
        std::shared_ptr<Peer> peer;
        SealKeys keys;
        TxTicket* ticket = nullptr;
        Byte* frame = nullptr;
        std::size_t size = 0;
        std::uint64_t sequence = 0;
        bool idle = false;
    };

    static Outbox& local_outbox();

    Result<void> bind_sockets(const Endpoint& base);
    void run();
    void shutdown();
    void wake();
    void drain_wake();
    // Microseconds until the next timer.
    int poll_timeout(Clock::time_point now) const;
    // Under mutex_, from a thread other than the loop: makes the loop wake up by deadline if it sleeps longer.
    void advance_wakeup(Clock::time_point deadline);
    bool on_loop_thread() const noexcept { return std::this_thread::get_id() == loop_thread_id_.load(); }

    void update_callbacks(const std::function<void(Callbacks&)>& change);
    void emit(Event&& event);
    void dispatch_events();
    static void invoke(Event& event, const Callbacks& callbacks);

    Peer& create_peer(Transport transport, const Endpoint& remote, bool initiator);
    Peer* find_peer(PeerId id) const;
    // Runs read on the peer (or nullptr) without mutex_. read may only use the fields named in the locking model.
    template <class Read>
    auto read_peer(PeerId id, Read&& read) const {
        std::shared_lock lock(peers_mutex_);
        return read(static_cast<const Peer*>(find_peer(id)));
    }
    Peer* find_udp_peer(const Endpoint& endpoint) const;
    std::size_t pending_handshakes() const;
    void close_peer(Peer& peer, Error reason);
    void reap();
    void announce(Peer& peer);
    void establish(Peer& peer);
    bool is_trusted(const Peer& peer, const PublicKey& key) const;
    void housekeeping(Clock::time_point now);
    void seed_rtt(Peer& peer, Clock::duration sample);

    void execute(Outbox& box);
    void transmit(OutBatch& batch);
    void account(OutBatch& batch);

    void start_handshake(Peer& peer);
    void on_handshake(Peer& peer, const PacketHeader& header, const Byte* body);
    Opened open_sealed(Peer& peer, const PacketHeader& header, Byte* frame, Byte* plain);
    void on_opened(Peer& peer, const PacketHeader& header, Opened opened, Byte* body, PooledBuffer* owned);
    void on_data(Peer& peer, const PacketHeader& header, Byte* body, std::size_t size, PooledBuffer* owned);
    void on_ack(Peer& peer, const Byte* block);
    void violation(Peer& peer);
    void deliver(Peer& peer, std::uint8_t flags, std::uint8_t channel, std::uint64_t sequence, const Byte* data,
                 std::size_t size, PooledBuffer* owned = nullptr);

    bool compress_gate(Peer& peer);
    void compress_feedback(Peer& peer, bool packed);
    std::optional<std::size_t> compress_message(const MessageSource& source, Byte* out, std::size_t capacity);
    void send_plain(Peer& peer, PacketKind kind, const Byte* body, std::size_t size);
    void send_sealed(Peer& peer, PacketKind kind, std::uint8_t flags, const Byte* body, std::size_t size);
    std::uint64_t encode_sealed(Peer& peer, PacketKind kind, std::uint8_t flags, std::uint8_t channel, Byte* frame,
                                std::size_t body_size);
    void transmit_datagram(Peer& peer, const Byte* data, std::size_t size);

    void accept_tcp();
    void service_tcp(Peer& peer, short events);
    void read_tcp(Peer& peer);
    void process_frames(Peer& peer);
    void handle_frame(Peer& peer, Byte* frame, const PacketHeader& header);
    void ensure_rx_space(Peer& peer);
    TxTicket& reserve_tx(Peer& peer, std::size_t size);
    void complete_tx(Peer& peer, TxTicket& ticket);
    void request_flush(Peer& peer);
    void drive_flush(Peer& peer, Outbox& box);
    void consume_tx(Peer& peer, std::size_t bytes);
    Result<void> stage_tcp(Peer& peer, const MessageSource& source, bool compressed, TcpSend& out);
    void finish_tcp(TcpSend& job, const MessageSource& source, SendFlags flags, Outbox& box);

    void read_udp(bool waited);
    void handle_datagram(Byte* data, std::size_t size, const Endpoint& from);
    void handle_stun(const Byte* data, std::size_t size);
    Result<void> send_udp(Peer& peer, const MessageSource& source, std::size_t original_size, bool compressed,
                          SendFlags flags, std::uint8_t channel);
    Byte* batch_slot(Peer& peer, bool deferred);
    void batch_commit(Peer& peer, PacketKind kind, std::uint8_t flags, std::uint8_t channel, std::size_t plain_size);
    void batch_stage(Peer& peer, std::size_t size, std::size_t body, std::uint64_t sequence, bool seal);
    void batch_flush();
    void reset_batch() noexcept;
    void drain_deferred();
    std::size_t write_ack_block(Peer& peer, Byte* out);
    void launch_reliable(Peer& peer, Datagram&& datagram, bool allow_ack);
    void transmit_reliable(Peer& peer, SentPacket& packet, bool allow_ack);
    bool can_launch(const Reliability& rel) const;
    bool try_pack(Reliability& rel, std::uint8_t channel, std::uint8_t flags, std::uint32_t cseq,
                  const MessageSource& source);
    void pump_backlog(Peer& peer);
    void send_ack(Peer& peer);
    void schedule_ack(Peer& peer, bool immediate);
    void flush_acks();
    void update_rtt(Peer& peer, Clock::duration sample);
    Clock::duration probe_delay(const Reliability& rel) const;
    // Earliest timer of a UDP peer's reliability state (ack delay, loss timer, probe), or time_point::max().
    Clock::time_point reliability_deadline(const Peer& peer) const;
    void detect_losses(Peer& peer, Clock::time_point now);
    void reliability_timers(Peer& peer, Clock::time_point now);
    void receive_fragment(Assembly& assembly, std::uint16_t index, std::uint16_t count, const Byte* chunk,
                          std::size_t size, std::uint8_t flags, std::uint8_t channel, std::uint64_t sequence);
    void expire_assemblies(Peer& peer, Clock::time_point now);

    NodeConfig config_;
    Identity identity_;
    BufferPool pool_;
    BufferPool datagram_pool_;

    mutable std::recursive_mutex mutex_;
    std::shared_mutex io_mutex_;
    // Hand-off queue (C1). queue_mutex_ only guards the deque; drain_mutex_ makes one thread at a time pop and process,
    // so entries are sent in the order they were queued. Lock order: drain_mutex_ before io_mutex_ and mutex_.
    std::mutex queue_mutex_;
    std::deque<QueuedSend> queue_;
    std::mutex drain_mutex_;
    std::atomic<std::size_t> queued_entries_{0};
    std::atomic<std::size_t> queued_bytes_{0};
    std::mutex wake_mutex_;
    std::mutex lifecycle_mutex_;
    std::thread thread_;
    std::atomic<std::thread::id> loop_thread_id_{};
    std::atomic<bool> running_{false};
    std::atomic<bool> wake_pending_{false};
    std::uint16_t port_ = 0;

    net::Socket listener_;
    net::Socket udp_;
    net::Socket wake_socket_;
    Endpoint wake_endpoint_;
    // Linux: a timerfd in the loop's poll set, armed by senders whose new deadline is earlier than loop_wake_at_, the
    // time the loop planned to wake up (both under mutex_). Elsewhere such a sender wakes the loop instead.
    net::Socket timer_socket_;
    Clock::time_point loop_wake_at_{};
    net::SegmentedSender segmented_;
    std::uint64_t io_generation_ = 0;

    mutable std::shared_mutex peers_mutex_;
    std::unordered_map<PeerId, std::shared_ptr<Peer>> peers_;
    std::map<Endpoint, PeerId> udp_peers_;
    std::vector<PeerId> dead_;
    std::vector<PeerId> id_scratch_;
    std::mt19937 loss_rng_;
    std::uint64_t next_peer_id_ = 1;

    Outbox* outbox_ = nullptr;
    Clock::time_point now_{};
    Outbox loop_outbox_;

    std::array<Byte, 2048> udp_rx_{};
    std::array<Byte, 2048> udp_tx_{};
    UdpBatch batch_;
    // Set by the loop thread while it processes a receive batch: acks due during it are sent once at its end.
    bool rx_batch_ = false;
    std::vector<PeerId> ack_now_;
    bool sending_deferred_ = false;
    std::vector<OutBatch> deferred_;
    std::optional<StunPending> stun_;

    AtomicStats stats_;
    bool udp_single_ = false;
    std::atomic<bool> events_pending_{false};
    std::mutex events_mutex_;
    std::vector<Event> events_;
    std::vector<Event> dispatching_;
    std::mutex inbox_mutex_;
    std::deque<Event> inbox_;
    std::mutex callbacks_mutex_;
    std::shared_ptr<const Callbacks> callbacks_ = std::make_shared<Callbacks>();
    Node::AuthCallback on_authenticate_;
};

}  // namespace zephyr::detail
