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
inline constexpr unsigned kAckEvery = 4;
inline constexpr std::size_t kMinCompressSize = 128;
inline constexpr std::size_t kFrameOverhead = 64;
inline constexpr std::size_t kMaxGather = 16;
inline constexpr std::size_t kHandshakeMaxBody = 256;
inline constexpr std::size_t kUdpReadBatch = 32;
inline constexpr std::size_t kUdpReadBudget = 256;
inline constexpr auto kAckDelay = 1ms;
inline constexpr auto kInitialRto = 200ms;
inline constexpr auto kMaxRto = 1000ms;
inline constexpr auto kAssemblyTimeout = 1000ms;
inline constexpr auto kDirectFlushSpacing = 50us;

struct TxBlock {
    PooledBuffer buffer;
    std::size_t used = 0;
    std::size_t sent = 0;
};

struct Datagram {
    PooledBuffer inner;
    std::size_t size = 0;
    std::uint8_t flags = 0;
    std::uint8_t channel = 0;
};

struct Inflight {
    Datagram datagram;
    Clock::time_point first_sent;
    Clock::time_point last_sent;
    unsigned retries = 0;
    unsigned timeouts = 0;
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
    std::uint32_t next_rseq = 0;
    std::array<std::uint32_t, 256> next_ordered{};
    std::array<std::uint32_t, 256> next_unordered{};
    std::map<std::uint32_t, Inflight> inflight;
    std::deque<Datagram> backlog;
    std::uint32_t largest_acked = 0;
    bool any_acked = false;
    bool has_rtt = false;
    Clock::duration srtt{};
    Clock::duration rttvar{};
    Clock::duration rto = kInitialRto;

    std::uint32_t floor = 0;
    std::set<std::uint32_t> above;
    std::uint32_t largest_received = 0;
    bool any_received = false;
    Clock::time_point largest_received_at;
    bool ack_pending = false;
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

struct Peer {
    enum class Phase : std::uint8_t { Connecting, Handshaking, Established, Closing };

    Peer(PeerId peer_id, Transport peer_transport, const Endpoint& peer_remote, bool is_initiator)
        : id(peer_id), transport(peer_transport), remote(peer_remote), initiator(is_initiator) {}

    PeerId id;
    Transport transport;
    Endpoint remote;
    bool initiator;
    bool punch = false;
    Phase phase = Phase::Handshaking;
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
    CipherState tx;
    CipherState rx;
    ReplayWindow window;
    std::uint64_t rx_expected = 0;

    net::Socket socket;
    PooledBuffer rx_buffer;
    std::size_t rx_begin = 0;
    std::size_t rx_end = 0;
    std::size_t rx_need = 0;
    std::deque<TxBlock> tx_queue;
    std::size_t queued_bytes = 0;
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

struct Built {
    std::size_t size = 0;
    std::uint8_t flags = 0;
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

struct Callbacks {
    Node::PeerCallback connected;
    Node::DisconnectCallback disconnected;
    Node::MessageCallback message;
    Node::ErrorCallback error;
};

struct Outgoing {
    Endpoint to;
    PooledBuffer data;
    std::size_t size = 0;
    std::size_t segment = 0;
};

struct UdpBatch {
    Peer* peer = nullptr;
    bool deferred = false;
    PooledBuffer buffer;
    std::size_t used = 0;
    std::size_t segment = 0;
    std::size_t count = 0;
    bool sealed_short = false;
};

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
    Result<void> bind_sockets(const Endpoint& base);
    void run();
    void shutdown();
    void wake();
    void drain_wake();
    int poll_timeout(Clock::time_point now) const;
    bool on_loop_thread() const noexcept { return std::this_thread::get_id() == loop_thread_id_.load(); }

    void update_callbacks(const std::function<void(Callbacks&)>& change);
    void emit(Event&& event);
    void dispatch_events();
    static void invoke(Event& event, const Callbacks& callbacks);

    Peer& create_peer(Transport transport, const Endpoint& remote, bool initiator);
    Peer* find_peer(PeerId id) const;
    Peer* find_udp_peer(const Endpoint& endpoint) const;
    std::size_t pending_handshakes() const;
    void close_peer(Peer& peer, Error reason);
    void reap();
    void announce(Peer& peer);
    void establish(Peer& peer);
    bool is_trusted(const Peer& peer, const PublicKey& key) const;
    void housekeeping(Clock::time_point now);
    void seed_rtt(Peer& peer, Clock::duration sample);

    void start_handshake(Peer& peer);
    void on_handshake(Peer& peer, const PacketHeader& header, const Byte* body);
    void on_sealed(Peer& peer, const PacketHeader& header, Byte* frame);
    void on_data(Peer& peer, const PacketHeader& header, Byte* body, std::size_t size);
    void on_ack(Peer& peer, const Byte* block);
    void dispatch(Peer& peer, Byte* frame, const PacketHeader& header);
    void violation(Peer& peer);
    void deliver(Peer& peer, std::uint8_t flags, std::uint8_t channel, std::uint64_t sequence, const Byte* data,
                 std::size_t size);

    std::optional<std::size_t> try_compress(Peer& peer, const MessageSource& source, SendFlags flags, Byte* out,
                                            std::size_t capacity);
    Result<Built> build_inner(Peer& peer, std::span<const BufferView> parts, SendFlags flags, Byte* out,
                              std::size_t capacity);
    void send_plain(Peer& peer, PacketKind kind, const Byte* body, std::size_t size);
    void send_sealed(Peer& peer, PacketKind kind, std::uint8_t flags, const Byte* body, std::size_t size);
    std::size_t seal_in_place(Peer& peer, PacketKind kind, std::uint8_t flags, std::uint8_t channel, Byte* frame,
                              std::size_t body_size);
    void transmit_datagram(Peer& peer, const Byte* data, std::size_t size);

    void accept_tcp();
    void service_tcp(Peer& peer, short events);
    void read_tcp(Peer& peer);
    void process_frames(Peer& peer);
    void ensure_rx_space(Peer& peer);
    Byte* reserve_tx(Peer& peer, std::size_t size);
    void commit_tx(Peer& peer, std::size_t size);
    void flush_tcp(Peer& peer, bool final_attempt = false);
    Result<void> send_tcp(Peer& peer, std::span<const BufferView> parts, SendFlags flags);

    std::size_t read_udp(std::size_t max_datagrams);
    void handle_datagram(Byte* data, std::size_t size, const Endpoint& from);
    void handle_stun(const Byte* data, std::size_t size);
    Result<void> send_udp(Peer& peer, std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel);
    Byte* batch_slot(Peer& peer, bool deferred);
    void batch_commit(Peer& peer, PacketKind kind, std::uint8_t flags, std::uint8_t channel, std::size_t plain_size);
    void batch_flush();
    void send_outgoing(Outgoing& outgoing);
    void drain_deferred();
    std::size_t write_ack_block(Peer& peer, Byte* out);
    void launch_reliable(Peer& peer, Datagram&& datagram, bool allow_ack);
    void transmit_reliable(Peer& peer, Inflight& entry, bool allow_ack);
    bool can_launch(const Reliability& rel) const;
    void pump_backlog(Peer& peer);
    void send_ack(Peer& peer);
    void schedule_ack(Peer& peer, bool immediate);
    void update_rtt(Peer& peer, Clock::duration sample);
    Clock::duration retransmit_timeout(const Peer& peer, const Inflight& entry) const;
    void retransmit_due(Peer& peer, Clock::time_point now);
    void receive_fragment(Assembly& assembly, std::uint16_t index, std::uint16_t count, const Byte* chunk,
                          std::size_t size, std::uint8_t flags, std::uint8_t channel, std::uint64_t sequence);
    void expire_assemblies(Peer& peer, Clock::time_point now);

    NodeConfig config_;
    Identity identity_;
    BufferPool pool_;
    BufferPool datagram_pool_;

    mutable std::recursive_mutex mutex_;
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
    net::SegmentedSender segmented_;

    std::unordered_map<PeerId, std::unique_ptr<Peer>> peers_;
    std::map<Endpoint, PeerId> udp_peers_;
    std::vector<PeerId> dead_;
    std::vector<PeerId> id_scratch_;
    std::mt19937 loss_rng_;
    std::uint64_t next_peer_id_ = 1;

    std::array<Byte, 2048> udp_rx_{};
    std::array<Byte, 2048> udp_tx_{};
    PooledBuffer gather_scratch_;
    PooledBuffer message_scratch_;
    UdpBatch batch_;
    bool sending_deferred_ = false;
    std::vector<Outgoing> deferred_;
    std::optional<StunPending> stun_;

    NodeStats stats_;
    bool udp_drained_ = false;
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
