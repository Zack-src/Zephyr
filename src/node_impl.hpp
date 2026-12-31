#pragma once

#include <array>
#include <atomic>
#include <bitset>
#include <chrono>
#include <condition_variable>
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

#include "conditioner.hpp"
#include "clocksync.hpp"
#include "congestion.hpp"
#include "lanes.hpp"
#include "platform/net.hpp"
#include "relay_client.hpp"
#include "zephyr/core/buffer_pool.hpp"
#include "zephyr/crypto/cipher.hpp"
#include "zephyr/crypto/handshake.hpp"
#include "zephyr/node.hpp"
#include "zephyr/pipeline/frames.hpp"
#include "zephyr/pipeline/header.hpp"

namespace zephyr::detail {

using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

// The largest datagram a receiver accepts (NodeConfig::max_datagram is capped here). What a sender uses is the
// size of its path (Peer::mtu), 1200 to this.
inline constexpr std::size_t kMaxDatagram = 1472;
inline constexpr std::size_t kBaseDatagram = 1200;    // every path carries it: where discovery starts
inline constexpr std::size_t kLegacyDatagram = 1400;  // without discovery, and through a relay
// Plaintext of a sealed packet: its frames, at the largest datagram.
inline constexpr std::size_t kMaxDatagramPayload = kMaxDatagram - kHeaderSize - kTagSize;
// The largest piece of a fragmented message: one MESSAGE frame that fills an empty packet.
inline constexpr std::size_t kFullPiece =
    kMaxDatagramPayload - frames::message_overhead(frames::flags::kReliable | frames::flags::kFragment, kMaxDatagramPayload);
// A message that does not fit in a packet of its own starts in the room left in the open packet when there is at
// least this much, then fills whole packets.
inline constexpr std::size_t kMinHeadPiece = 256;
// Packets a sender batches before a send call; also bounds the size of a message: kMaxFragments full pieces.
inline constexpr std::size_t kMaxFragments = 64;
// At most one on_error(WouldBlock) report per this interval when the socket refuses datagrams.
inline constexpr std::chrono::milliseconds kRefusalReportInterval{250};
// Ack-eliciting packets in flight for new data: the congestion window (up to Congestion::kMaxWindow), or this fixed
// number when congestion control is off. Retransmissions and probes may go up to kSentRing - 1; new data keeps
// kRetransmitRoom slots of the ring free for them.
inline constexpr std::uint32_t kReliableWindow = Congestion::kFixedWindow;
inline constexpr std::uint32_t kSentRing = 4096;
inline constexpr std::uint32_t kRetransmitRoom = 512;
// Reliable pieces, and bytes of reliable messages, a sender holds per peer (waiting, in flight, or acknowledged
// behind an older unacknowledged one). Past either, send() returns WouldBlock.
inline constexpr std::size_t kMaxChunks = 65536;
inline constexpr std::size_t kMaxStoredBytes = 16 * 1024 * 1024;
// Messages a receiver holds ahead of the next one it can deliver, per channel and ordering: more than a sender can
// have outstanding.
inline constexpr std::uint32_t kMaxReceiveAhead = 2 * kMaxChunks;
// What a session may make its receiver hold: messages ahead of their turn, incomplete ones, and the numbers of the
// unordered ones already delivered. An honest sender cannot have more than kMaxChunks pieces and kMaxStoredBytes
// outstanding; the slack covers a message whose first pieces were already acknowledged, and buffers sized for full
// pieces (at most about three times the bytes of the smallest fragmented messages). A peer that goes past either is
// not honest, and its session ends: dropping instead would stall it, its packets being acknowledged already.
inline constexpr std::size_t kMaxHeldPieces = kMaxChunks + 2 * frames::kMaxPieces;
inline constexpr std::size_t kMaxHeldBytes = 4 * kMaxStoredBytes;
// Received packet numbers older than this behind the largest are no longer acknowledged: the sender has long since
// declared them lost by its packet threshold.
inline constexpr std::uint64_t kAckHistory = 4096;
inline constexpr std::size_t kMaxAssemblies = 32;
inline constexpr unsigned kFastRetransmitThreshold = 3;
// Reordering tolerance: how far the packet threshold may grow, how much time may be added to the loss delay, how long
// reordering stays remembered, and how many recent losses are kept to recognise a late acknowledgment.
inline constexpr unsigned kMaxReorderThreshold = 64;
inline constexpr auto kMaxReorderExtra = 20ms;
inline constexpr auto kReorderMemory = 2000ms;
inline constexpr std::size_t kLostRecords = 64;
inline constexpr unsigned kAckEvery = 16;
inline constexpr std::size_t kMinCompressSize = 128;
inline constexpr std::size_t kFrameOverhead = 64;
inline constexpr std::size_t kMaxGather = 16;
inline constexpr std::size_t kHandshakeMaxBody = 256;
// Handshake cookies are good for the period they were made in and the next one.
inline constexpr auto kCookiePeriod = std::chrono::seconds(10);
inline constexpr std::size_t kUdpReadBudget = 256;
inline constexpr std::size_t kPipelineChunk = 8;
inline constexpr std::size_t kDatagramPoolCache = 8192 + kReliableWindow + 1024;
inline constexpr auto kAckDelay = 250us;
// Added to 2 srtt + kAckDelay for the tail probe, to absorb scheduling jitter.
inline constexpr auto kTailProbeSlack = 100us;
inline constexpr auto kInitialRto = 200ms;
inline constexpr auto kMaxRto = 1000ms;
inline constexpr auto kAssemblyTimeout = 1000ms;
// An unauthenticated handshake answered this long ago may be replaced by another one from the same address.
inline constexpr auto kHandshakeReplaceAfter = 1000ms;
// Answers to control packets may go this far past NodeConfig::max_send_queue_bytes before a TCP session is closed.
inline constexpr std::size_t kControlQueueSlack = 64 * 1024;
inline constexpr auto kDirectFlushSpacing = 50us;
// How long the loop may keep a Deferred packet less than half full open during a flood (see drain_deferred).
inline constexpr auto kDeferredCoalesce = 50us;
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

// A piece of a reliable message kept until it is acknowledged (H2): the plaintext of one MESSAGE frame, whole message
// or fragment. A lost packet's pieces are framed again into new packets; a packet is never resent as it was.
struct OutChunk {
    static constexpr std::uint64_t kUnsent = ~std::uint64_t{0};
    static constexpr std::uint64_t kInOpenPacket = kUnsent - 1;

    const Byte* data = nullptr;
    // Send index (SentPacket::index) of the newest packet carrying it, or kUnsent / kInOpenPacket.
    std::uint64_t carrier = kUnsent;
    Clock::time_point first_sent{};
    std::uint32_t id = 0;  // channel counter of the message
    std::uint32_t offset = 0;
    std::uint16_t length = 0;
    std::uint16_t index = 0;
    std::uint16_t count = 1;
    std::uint8_t channel = 0;
    std::uint8_t flags = 0;  // frames::flags
    bool acked = false;
    bool queued = false;  // waiting in Reliability::resend
};

// Memory of the pieces, appended in piece order and released from the front once all its pieces are retired.
struct ChunkStore {
    PooledBuffer buffer;
    std::size_t used = 0;
    std::uint64_t end = 0;  // id after the last piece stored in it
};

// An ack-eliciting packet in flight. Packets carry their packet number (the header sequence) and a send index:
// consecutive over the peer's ack-eliciting packets, in send order, so loss detection compares send order.
struct SentPacket {
    std::uint64_t number = 0;
    std::uint64_t index = 0;
    Clock::time_point sent_at;
    std::vector<std::uint64_t> chunks;  // ids of the pieces it carries
    bool live = false;
};

// Ack-eliciting packets in flight, in a ring indexed by send index. Released slots keep their packet number, so the
// numbers of [oldest, next) increase with the index and an ack range is found by binary search. The oldest index is
// always a live packet (or next when the ring is empty).
class SentWindow {
public:
    bool empty() const noexcept { return count_ == 0; }
    std::size_t size() const noexcept { return count_; }
    std::uint64_t oldest() const noexcept { return oldest_; }
    std::uint64_t next() const noexcept { return next_; }
    // A new packet may be launched while the indices in use stay under limit.
    bool can_launch(std::uint64_t limit) const noexcept { return next_ - oldest_ < limit; }

    SentPacket& slot(std::uint64_t index) noexcept { return (*slots_)[index % kSentRing]; }
    SentPacket* find(std::uint64_t index) noexcept {
        if (index - oldest_ >= next_ - oldest_) return nullptr;
        SentPacket& packet = slot(index);
        return packet.live && packet.index == index ? &packet : nullptr;
    }
    SentPacket* oldest_live() noexcept { return find(oldest_); }
    SentPacket* newest_live() noexcept;
    // First index in [oldest, next) whose packet number is at least number.
    std::uint64_t lower_bound(std::uint64_t number) noexcept;

    // Takes the next index; the caller must have checked can_launch(kSentRing).
    SentPacket& launch(std::uint64_t number, Clock::time_point now);
    void release(SentPacket& packet) noexcept;

private:
    std::unique_ptr<std::array<SentPacket, kSentRing>> slots_;
    std::uint64_t oldest_ = 0;
    std::uint64_t next_ = 0;
    std::size_t count_ = 0;
};

// Pieces by id. Ids are consecutive, so a piece lives at id & mask in a ring whose capacity (a power of two) grows
// to hold every live piece; retiring the oldest is a counter increment, and nothing is allocated per piece.
class ChunkRing {
public:
    bool empty() const noexcept { return size_ == 0; }
    std::size_t size() const noexcept { return size_; }
    std::uint64_t base() const noexcept { return base_; }
    std::uint64_t end() const noexcept { return base_ + size_; }
    OutChunk& operator[](std::uint64_t id) noexcept { return slots_[id & mask_]; }
    OutChunk& front() noexcept { return slots_[base_ & mask_]; }
    OutChunk& push_back();
    void pop_front() noexcept {
        ++base_;
        --size_;
    }

private:
    std::vector<OutChunk> slots_;
    std::uint64_t mask_ = 0;
    std::uint64_t base_ = 0;
    std::size_t size_ = 0;
};

// A message being put together from pieces (or a whole message received ahead of its turn, count 1).
struct Assembly {
    PooledBuffer buffer;
    std::size_t capacity = 0;
    std::size_t size = 0;
    std::uint16_t count = 0;
    std::uint16_t received = 0;
    std::bitset<frames::kMaxPieces> have;
    // Start and end of each piece, checked once all are in: pieces must tile the message exactly.
    std::vector<std::uint32_t> bounds;
    std::uint8_t flags = 0;
    std::uint8_t channel = 0;
    std::uint64_t sequence = 0;
    Clock::time_point created;

    bool complete() const noexcept { return count != 0 && received == count; }
    bool tiled() const noexcept;
};

// Orders 32-bit counters around the wrap: a is before b when b - a, read as signed, is positive. Valid while the
// counters in one container are less than 2^31 apart (kMaxReceiveAhead keeps them far closer).
struct WrapLess {
    bool operator()(std::uint32_t a, std::uint32_t b) const noexcept { return static_cast<std::int32_t>(a - b) < 0; }
};

struct ChannelRx {
    std::uint32_t next = 0;
    std::map<std::uint32_t, Assembly> ordered;
    // Unordered messages: every counter below floor was delivered, done holds those delivered above it.
    std::uint32_t unordered_floor = 0;
    std::set<std::uint32_t, WrapLess> unordered_done;
    std::map<std::uint32_t, Assembly> unordered;
};

struct Reliability {
    // Sending side.
    std::array<std::uint32_t, 256> next_ordered{};
    std::array<std::uint32_t, 256> next_unordered{};
    SentWindow sent;
    // Pieces by id, retired from the front once acknowledged.
    ChunkRing chunks;
    std::uint64_t next_unsent = 0;  // id of the first piece never sent
    std::deque<std::uint64_t> resend;  // pieces of lost or probed packets, to frame again first
    std::deque<ChunkStore> store;
    std::size_t stored_bytes = 0;  // bytes of the pieces not retired yet
    // Send index of the newest acknowledged packet.
    std::uint64_t largest_acked = 0;
    bool any_acked = false;
    bool expired = false;  // probe(): a piece stayed unacknowledged past the idle timeout; the loop closes the session
    bool has_rtt = false;
    Clock::duration srtt{};
    Clock::duration rttvar{};
    Clock::duration latest_rtt{};
    Clock::duration rto = kInitialRto;
    // Loss timer: the earliest time a packet behind the largest acknowledged one passes the time threshold.
    bool loss_armed = false;
    Clock::time_point loss_time;
    // Probes sent since the last ack that acknowledged something: the first is a tail probe, the next ones wait for
    // the full probe timeout, doubled each time.
    unsigned probes = 0;
    Clock::time_point last_eliciting{};  // when the newest ack-eliciting packet was sent
    Congestion cc;
    // Reordering seen on this path (RFC 9002 6.1.1): a packet declared lost that is acknowledged afterwards was only
    // late. The count and time thresholds then grow to cover it, and fall back after a quiet while.
    struct LostRecord {
        std::uint64_t number;
        std::uint64_t index;
        Clock::time_point sent_at;
    };
    std::deque<LostRecord> lost;  // the newest packets declared lost, a few dozen at most
    unsigned reorder_threshold = kFastRetransmitThreshold;
    Clock::duration reorder_extra{};
    Clock::time_point reorder_seen_at{};
    std::unique_ptr<LaneScheduler> lanes;  // NodeConfig::lanes: orders the pieces that never went out
    // Delivery rate: bytes of pieces newly acknowledged, measured over spans of at least one round trip (F3).
    std::uint64_t rate_bytes = 0;
    Clock::time_point rate_stamp{};
    double delivery_rate = 0.0;  // bytes per second, smoothed

    // Pieces that never went out?
    bool unsent() const noexcept { return lanes ? !lanes->empty() : next_unsent != chunks.end(); }

    OutChunk& chunk(std::uint64_t id) noexcept { return chunks[id]; }
    bool retired(std::uint64_t id) const noexcept { return id < chunks.base(); }
    std::uint64_t chunk_end() const noexcept { return chunks.end(); }

    // Receiving side: packet numbers received (all sealed packets), disjoint and descending.
    std::vector<frames::AckRange> received;
    Clock::time_point largest_received_at;
    bool ack_pending = false;
    // An ack is due now, and is sent once the current receive batch has been processed.
    bool ack_now = false;
    unsigned unacked = 0;
    Clock::time_point ack_deadline;
    std::array<std::unique_ptr<ChannelRx>, 256> channels;
    std::size_t held_pieces = 0;  // see kMaxHeldPieces and kMaxHeldBytes
    std::size_t held_bytes = 0;
    bool overrun = false;  // past one of them: deliver_pending closes the session
    ChannelRx& channel(std::uint8_t id) {
        if (!channels[id]) channels[id] = std::make_unique<ChannelRx>();
        return *channels[id];
    }
};

struct Unreliable {
    std::uint32_t next_message = 0;
    std::map<std::uint32_t, Assembly> assemblies;
    std::array<std::uint32_t, 256> last_sequenced{};
    std::bitset<256> has_sequenced;
};

struct Peer;

// A packet written under the lock: its header is encoded and its body is still plaintext when seal is set.
struct StagedFrame {
    std::uint32_t offset = 0;
    std::uint16_t size = 0;
    std::uint16_t body = 0;
    std::uint64_t sequence = 0;
    bool seal = false;
    bool drop = false;
};

// Consecutive packets to one peer, sealed and sent after the lock is released. Runs of packets of one size (the last
// may be shorter) go out in one segmentation-offload call.
struct OutBatch {
    std::shared_ptr<Peer> peer;
    SealKeys keys;  // captured under the lock, together with the packets' sequences
    Endpoint to;
    PooledBuffer buffer;
    std::size_t used = 0;
    std::size_t count = 0;
    std::uint64_t generation = 0;
    bool lossy = false;
    std::array<StagedFrame, kMaxFragments> frames;
};

// Packets of one UDP peer being written under the lock (B3): the closed ones in out, and at most one open packet,
// written in place at out.used, behind room for its header. Frames are added to the open packet until it is full;
// it is closed then, at the end of the send call (or of the group of queued sends), by flush() or the loop for a
// Deferred send, or before a control packet. Closing reserves its packet number, adds an ack frame when one is owed
// and fits, and records it as in flight when it carries reliable pieces.
struct Staging {
    OutBatch out;
    bool open = false;
    std::size_t open_size = 0;  // plaintext bytes of the open packet
    bool eliciting = false;     // the open packet carries reliable pieces
    bool any_message = false;
    bool to_end = false;    // the open packet ends with a frame without length: nothing may follow it
    bool launched = false;  // ack-eliciting packets were closed since the last flush
    std::vector<std::uint64_t> chunks;  // pieces in the open packet
    bool listed = false;    // in NodeImpl::staged_: flushed when the current lock scope ends
    bool deferred = false;  // in NodeImpl::deferred_peers_: flushed by the loop or flush()
    Clock::time_point drained_at{};  // last time the loop sent this peer's Deferred packets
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
    // Connection migration: the address being validated, and where the next packet goes when it is not the usual one.
    struct PathProbe {
        Endpoint to;
        std::array<Byte, 8> token{};
        Clock::time_point sent{};
    };
    std::optional<PathProbe> path_probe;
    // The address the last migration left, and when: what still arrives from there was sent before the peer moved.
    Endpoint left_path{};
    Clock::time_point left_at{};
    // Path MTU discovery (B5): the datagram size this session sends, and the search for a larger one.
    std::atomic<std::uint32_t> mtu{static_cast<std::uint32_t>(kBaseDatagram)};
    std::atomic<std::uint64_t> refused{0};  // datagrams the socket refused (send buffer full)
    struct MtuSearch {
        bool active = false;
        std::uint32_t low = 0;      // the largest size that went through
        std::uint32_t high = 0;     // below this size, still to try (exclusive): sizes from it up failed
        std::uint32_t probing = 0;  // the size in flight, 0 = none
        std::uint32_t id = 0;
        unsigned attempts = 0;      // of the current size
        bool tried_top = false;     // the largest size allowed has been tried (and failed)
        Clock::time_point sent{};
        Clock::time_point next{};   // when the next probe may leave
    } mtu_search;
    std::optional<Endpoint> send_override;
    bool punch = false;
    bool wanted = false;  // asked for by connect(), whichever end turned out to initiate: its options apply
    std::uint32_t group = 0;  // connect_candidates: attempts of one group end when one of them completes
    bool quiet = false;       // closed without events (a candidate that lost)
    std::atomic<Phase> phase{Phase::Handshaking};
    // Queued sends for this peer wait in NodeImpl::blocked_sends_ (it had no room): new sends to it are refused with
    // Error::WouldBlock until they are gone, so none overtakes them. Read without the node lock.
    mutable std::atomic<bool> queue_blocked{false};
    bool announced = false;
    bool keys_ready = false;
    Error close_reason = Error::Closed;
    std::optional<PublicKey> expected_key;
    Protection protection = Protection::Encrypted;
    std::optional<std::array<Byte, 32>> psk;
    KeyPolicy key_policy;
    Clock::duration rekey_every{};      // rotation by time of the sending key (0: off)
    Clock::time_point epoch_started{};  // when the sending key in use started
    PublicKey identity{};

    Clock::time_point created = Clock::now();
    Clock::time_point last_rx = created;
    Clock::time_point last_tx = created;
    Clock::time_point last_handshake_tx = created;
    Clock::time_point handshake_sent_at = created;
    unsigned handshake_retransmits = 0;
    std::optional<Clock::duration> handshake_rtt;

    std::optional<Handshake> handshake;
    Handshake::Cookie cookie{};    // initiator: the address cookie the responder asked for
    bool address_proven = false;  // responder: the source is known to receive at its address (TCP, or a valid cookie)
    std::vector<Byte> handshake_packet;
    // Session resumption: the exchange under way (or just finished, for a repeated message), whether a ticket is owed
    // to the peer, and the secret a ticket of this session stands for.
    std::unique_ptr<Resumption> resumption;
    bool resumed = false;
    bool wants_ticket = false;
    Handshake::Secret resumption_secret{};
    SendKeys tx;
    // Receiving side, one set of keys per key generation (a fresh key exchange starts a new one at a sequence number).
    // rx_sets[rx_index] is the one in use. During an exchange the other holds the next keys (alt == Next: sequences from
    // its start on belong to them, once the peer's first packet under them opens) and, afterwards, the old ones (alt ==
    // Old, for late datagrams, until kRekeyGrace has passed). A stream swaps at the commit packet instead.
    struct RxSet {
        ReceiveKeys keys;
        ReplayWindow window;
        std::uint64_t expected = 0;  // stream: the next sequence
        std::uint64_t start = 0;     // first sequence these keys protect
    };
    enum class Alt : std::uint8_t { None, Next, Old };
    RxSet rx_sets[2];
    unsigned rx_index = 0;
    Alt alt = Alt::None;
    Clock::time_point alt_since{};
    bool promoted = false;  // the peer's first packet under the new keys was just opened (loop thread)
    RxSet& rx() noexcept { return rx_sets[rx_index]; }
    RxSet& other_rx() noexcept { return rx_sets[rx_index ^ 1U]; }

    // Fresh key exchange (Rekey). The initiator starts it (the responder asks); one at a time.
    struct FreshKeys {
        // Initiator: Offered (init sent) -> Committing (UDP: reply read, commit being sent) -> Switched (sending under
        // the new keys, waiting for the peer's first packet under its own) -> Idle. Responder: Prepared (replied) ->
        // Acked (UDP: commit read and acknowledged, waiting for the first packet under the new keys) -> Idle.
        enum class Phase : std::uint8_t { Idle, Offered, Committing, Switched, Prepared, Acked } phase = Phase::Idle;
        std::optional<Rekey> rekey;
        std::vector<Byte> packet;       // the last message sent, sent again when lost
        PacketKind packet_kind = PacketKind::RekeyInit;
        Clock::time_point sent{};
        unsigned attempts = 0;
        std::uint64_t send_from = 0;    // first sequence this end sends under the new keys (UDP)
        std::uint64_t receive_from = 0; // first sequence the peer sends under them
        std::uint64_t ahead = 65536;    // sequences between the announcement and the switch; grows if it was too short
        std::uint64_t count = 0;        // exchanges completed
        bool wanted = false;            // asked for while one was under way / responder: asked of the initiator
        Clock::time_point asked{};
        Clock::time_point started{};    // when the keys in use began (automatic renewal)
    } fresh;
    Clock::duration fresh_every{};  // automatic renewal by time (0: off)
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

    std::optional<Clock::time_point> close_by;  // disconnect() with a linger: close once drained, or then
    Reliability reliability;
    Unreliable unreliable;
    Staging stage;

    ClockEstimator clock;
    Clock::time_point next_clock_sync{};

    // UDP: guards the sending state of the session (see the locking model): Reliability except its reassembly, stage,
    // tx, last_tx, epoch_started, unreliable.next_message, the compression counters, send_override, and writes of remote.
    mutable std::recursive_mutex send_mutex;
};

using SendLock = std::unique_lock<std::recursive_mutex>;

struct StunPending {
    std::array<Byte, 12> transaction{};
    std::promise<Result<Endpoint>> promise;
};

struct HairpinPending {
    std::array<Byte, 8> token{};
    std::promise<bool> promise;
};

struct Event {
    enum class Kind : std::uint8_t { Connected, Disconnected, Message, Failed, Migrated };

    Kind kind = Kind::Message;
    PeerHandle peer;
    Error error = Error::None;
    Endpoint endpoint;
    Endpoint previous;  // Migrated: the address the session left (endpoint is the new one)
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
std::atomic<std::uint64_t> spurious_losses{0};
    std::atomic<std::uint64_t> tail_probes{0};
    std::atomic<std::uint64_t> messages_delivered{0};
    std::atomic<std::uint64_t> decryption_failures{0};
    std::atomic<std::uint64_t> key_updates{0};
    std::atomic<std::uint64_t> key_exchanges{0};
    std::atomic<std::uint64_t> key_exchange_failures{0};
    std::atomic<std::uint64_t> nat_keepalives{0};
    std::atomic<std::uint64_t> handshake_retries{0};
    std::atomic<std::uint64_t> sessions_resumed{0};
    std::atomic<std::uint64_t> migrations{0};
    std::atomic<std::uint64_t> mtu_probes{0};
    std::atomic<std::uint64_t> path_challenges{0};
    std::atomic<std::uint64_t> congestion_events{0};
    std::atomic<std::uint64_t> send_refused{0};
    std::atomic<std::uint64_t> messages_dropped{0};
    std::atomic<std::uint64_t> callback_errors{0};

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
    Node::MigrationCallback migrated;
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

// Locking model.
//  - mutex_ guards the peer tables and the control state of every peer: handshake, key exchanges, migration, MTU search,
//    clock, and all of a TCP session.
//  - Peer::send_mutex guards the sending state of one UDP session. send() to a UDP peer, the processing of the acks it
//    sends us, loss detection and retransmission take it and never mutex_, so they run in parallel between peers and
//    with everything mutex_ does for other peers. Control code that touches that state takes mutex_, then send_mutex.
//  - Lock order: drain_mutex_, io_mutex_, mutex_, send_mutex, then the leaves (peers_mutex_, deferred_mutex_,
//    wake_deadline_mutex_, lane_mutex_, loss_mutex_, the pool, event and wake mutexes). A thread holding a send_mutex
//    never takes mutex_, and takes a second send_mutex only if it already holds mutex_.
//  - The receive state (keys, replay windows, reassembly of messages: Reliability::channels and Unreliable's receiving
//    fields) belongs to the loop thread and needs no lock. Received messages are decompressed without any.
// A thread holding mutex_ or a send_mutex never seals, opens or calls the socket API for data: it stages that work into
// the Outbox of its Scope and runs it with execute() once the locks are released. UDP packets are written in the peer's
// Staging; the end of the Scope closes the peers it touched into the Outbox, and Deferred stagings (deferred_peers_)
// wait for the loop or flush(). io_mutex_ is held shared by other threads while they write to udp_, and exclusively by
// shutdown() before it closes the socket. peers_ changes only under both mutex_ and peers_mutex_ (exclusive), so a
// thread that only needs to look a peer up (its phase, which is atomic, or its identity once the phase reads
// Established) takes peers_mutex_ shared instead of mutex_ (read_peer). Statistics are atomic counters.
class NodeImpl {
public:
    explicit NodeImpl(NodeConfig config);
    ~NodeImpl();

    void set_on_connected(Node::PeerCallback callback);
    void set_on_disconnected(Node::DisconnectCallback callback);
    void set_on_message(Node::MessageCallback callback);
    void set_on_error(Node::ErrorCallback callback);
    void set_on_migrated(Node::MigrationCallback callback);
    void set_on_authenticate(Node::AuthCallback callback);

    Result<void> start();
    void stop();
    bool orphan();  // true: called on the network thread, which now owns this object
    bool running() const noexcept { return running_; }

    Result<PeerHandle> connect(const Endpoint& endpoint, const ConnectOptions& options);
    void disconnect(PeerHandle handle);
    void disconnect(PeerHandle handle, std::chrono::milliseconds linger);
    bool drained(const Peer& peer) const;
    Result<void> send(PeerHandle handle, std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel);
    Result<void> send_now(PeerHandle handle, std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel);
    Result<void> enqueue(PeerHandle handle, std::span<const BufferView> parts, std::size_t total, SendFlags flags,
                         std::uint8_t channel);
    void drain_queue();
    void retry_blocked();                                   // under drain_mutex_
    void block_queued(QueuedSend&& item);                   // under drain_mutex_
    bool peer_queue_blocked(PeerId peer) const;
    // Sends a group of queued entries; consecutive UDP entries share one lock scope, so their messages share packets.
    void send_queued(std::vector<QueuedSend>& group);
    Result<void> send_now_udp(const std::shared_ptr<Peer>& peer, std::span<const BufferView> parts, SendFlags flags,
                              std::uint8_t channel);
    void finish_queued(QueuedSend& item, const Result<void>& result);
    void report_queued_failure(PeerId peer, Error error);
    std::size_t broadcast(std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel);
    void flush();
    std::size_t poll(std::size_t max_events);
    Result<Endpoint> discover_public_endpoint(const Endpoint& server, std::chrono::milliseconds timeout);
    Result<RendezvousResult> rendezvous(const Endpoint& server, std::string_view room, const RendezvousOptions& options);
    Result<PeerHandle> connect_candidates(std::span<const Endpoint> candidates, const ConnectOptions& options);
    PeerHandle start_udp(const Endpoint& endpoint, const ConnectOptions& options, std::uint32_t group);
    Result<PeerHandle> start_tcp(const Endpoint& endpoint, const ConnectOptions& options, std::uint32_t group);
    bool ipv6_enabled() const noexcept { return config_.enable_ipv6; }
    bool node_loopback_v6() const noexcept { return node_loopback_v6_; }
    Result<void> relay_listen(const Endpoint& relay);
    Result<PeerHandle> connect_via_relay(const Endpoint& relay, const PublicKey& peer_key, const ConnectOptions& options);
    bool is_relayed(PeerHandle handle) const;
    void set_udp_loss_simulation(double probability) { loss_.store(probability, std::memory_order_relaxed); }
    void set_send_refusal_simulation(double probability) { refusal_.store(probability, std::memory_order_relaxed); }
    void set_network_conditions(const NetworkConditions& conditions) { conditioner_.set(conditions); }
    Result<bool> test_hairpin(const Endpoint& own_public, std::chrono::milliseconds timeout);
    std::vector<Endpoint> local_endpoints() const;

    std::uint16_t port() const noexcept { return port_; }
    const PublicKey& public_key() const noexcept { return identity_.public_key(); }
    const Identity& identity() const noexcept { return identity_; }
    Signature sign(BufferView statement) const { return identity_.sign(statement); }
    void set_indirect(const Endpoint& endpoint, bool indirect);
    std::vector<PeerHandle> peers() const;
    Result<Endpoint> remote_endpoint(PeerHandle handle) const;
    Result<void> probe_path(PeerHandle handle, const Endpoint& candidate);
Result<void> rekey(PeerHandle handle);
    Result<PublicKey> peer_identity(PeerHandle handle) const;
    Result<PeerStats> peer_stats(PeerHandle handle) const;
    Result<void> set_lane(std::uint8_t channel, Lane lane);
    Lane lane(std::uint8_t channel) const;
    std::chrono::microseconds clock_now() const noexcept;
    Result<void> sync_clock(PeerHandle handle, unsigned exchanges);
    Result<PeerClock> peer_clock(PeerHandle handle) const;
    NodeStats stats() const;

private:
    // What the calling thread is in the middle of: where its packets go, the time it works at, the peers it staged
    // packets for. One per Scope, found through current_.
    struct Context {
        const NodeImpl* owner = nullptr;
        Outbox* outbox = nullptr;
        Clock::time_point now{};
        std::vector<Peer*> staged;
        bool deferring = false;  // set while send_udp stages a Deferred message
        Context* previous = nullptr;
    };
    static thread_local Context* current_;
    Context* context() const noexcept {
        for (Context* c = current_; c != nullptr; c = c->previous) {
            if (c->owner == this) return c;
        }
        return nullptr;
    }
    Clock::time_point now() const noexcept {
        const Context* c = context();
        return c != nullptr ? c->now : Clock::now();
    }
    bool deferring() const noexcept {
        const Context* c = context();
        return c != nullptr && c->deferring;
    }
    void set_deferring(bool value) noexcept {
        if (Context* c = context()) c->deferring = value;
    }

    // Installs a Context for code that holds mutex_ or a peer's send_mutex. Leaving the scope closes the packets staged
    // during it (flush_staged) into the outbox; Deferred ones stay open.
    class Scope {
    public:
        Scope(NodeImpl& node, Outbox& box);
        ~Scope();
        Scope(const Scope&) = delete;
        Scope& operator=(const Scope&) = delete;

    private:
        NodeImpl& node_;
        Context context_;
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
    // Connection migration (see NodeConfig::allow_migration). The loop thread owns migration_tokens_ and rx_from_.
    Peer* find_migrating_peer(const Endpoint& from, const PacketHeader& header, Byte* frame);
    void path_seen(Peer& peer, const Endpoint& from);
    void send_path_packet(Peer& peer, PacketKind kind, const std::array<Byte, 8>& token, const Endpoint& to);
    void on_path_challenge(Peer& peer, const Byte* body, std::size_t size);
    void on_path_response(Peer& peer, const Byte* body, std::size_t size);
    void migrate(Peer& peer, const Endpoint& to);
    double migration_tokens_ = 0.0;
    Clock::time_point migration_refill_{};
    Endpoint rx_from_;  // the source address of the datagram being processed (loop thread)
    std::vector<Byte> migration_scratch_;
    bool node_loopback_v6_ = false;  // the node listens on ::1 only: the relay client reaches it there
    void run();
    void shutdown();
    void wake();
    void drain_wake();
    // Microseconds until the next timer.
    int poll_timeout(Clock::time_point now) const;
    // Path MTU discovery (B5), UDP.
    std::size_t datagram_size(const Peer& peer) const noexcept { return peer.mtu.load(std::memory_order_relaxed); }
    std::size_t payload_limit(const Peer& peer) const noexcept { return datagram_size(peer) - kHeaderSize - kTagSize; }
    std::size_t full_piece(const Peer& peer) const noexcept;
    void init_mtu(Peer& peer);
    std::uint32_t next_mtu_id_ = 1;
    void mtu_tick(Peer& peer, Clock::time_point now);
    Clock::time_point mtu_deadline(const Peer& peer) const;
    void send_mtu_probe(Peer& peer, Clock::time_point now);
    void on_mtu_probe(Peer& peer, const Byte* body, std::size_t size);
    void on_mtu_reply(Peer& peer, const Byte* body, std::size_t size);
    // Under mutex_, from a thread other than the loop: makes the loop wake up by deadline if it sleeps longer.
    void advance_wakeup(Clock::time_point deadline);
    bool on_loop_thread() const noexcept { return std::this_thread::get_id() == loop_thread_id_.load(); }

    void update_callbacks(const std::function<void(Callbacks&)>& change);
    void emit(Event&& event);
    // A message of an established peer, from the loop thread without mutex_: dropped if the peer is closing.
    void emit_message(const Peer& peer, Event&& event);
    // A compressed TCP message, inflated by handle_frame before it takes mutex_, for the deliver that follows.
    struct Inflated {
        enum class State : std::uint8_t { None, Ok, Failed } state = State::None;
        std::size_t size = 0;
    } rx_inflated_;
    void dispatch_events();
    void invoke(Event& event, const Callbacks& callbacks);
    static void run_callback(Event& event, const Callbacks& callbacks);

    Peer& create_peer(Transport transport, const Endpoint& remote, bool initiator);
    Peer* find_peer(PeerId id) const;
    // Runs read on the peer (or nullptr) without mutex_. read may only use the fields named in the locking model.
    template <class Read>
    auto read_peer(PeerId id, Read&& read) const {
        std::shared_lock lock(peers_mutex_);
        return read(static_cast<const Peer*>(find_peer(id)));
    }
    Peer* find_udp_peer(const Endpoint& endpoint) const;
    std::shared_ptr<Peer> share_peer(PeerId id) const {
        std::shared_lock lock(peers_mutex_);
        const auto it = peers_.find(id);
        return it == peers_.end() ? nullptr : it->second;
    }
    std::size_t pending_handshakes() const;
    // NodeConfig::max_peers (mutex_ held).
    bool room_for_attempt(const ConnectOptions& options) const;
    bool refuse_if_full(Peer& peer);
    // Admission of a new inbound handshake (mutex_ held).
    bool handshakes_crowded(std::size_t pending) const noexcept;
    bool source_has_room(const Endpoint& from) const;
    Handshake::Cookie handshake_cookie(const Endpoint& from, const Byte* ephemeral, std::uint64_t period) const;
    bool admit_init(const PacketHeader& header, const Byte* body, const Endpoint& from, bool& proven);
    void close_peer(Peer& peer, Error reason);
    void reap();
    void announce(Peer& peer);
    void establish(Peer& peer);
    void adopt_inbound(Peer& peer, const ConnectOptions& options);
    bool is_trusted(const Peer& peer, const PublicKey& key);
    void housekeeping(Clock::time_point now);
    void seed_rtt(Peer& peer, Clock::duration sample);
    void request_clock(Peer& peer);
    void on_clock_request(Peer& peer, const Byte* body, std::size_t size);
    void on_clock_reply(Peer& peer, const Byte* body, std::size_t size);

    void execute(Outbox& box);
    void transmit(OutBatch& batch);
    void note_refused(const std::shared_ptr<Peer>& peer, const Endpoint& to, std::size_t datagrams);
    void account(OutBatch& batch);

    void start_handshake(Peer& peer);
    void start_responder(Peer& peer);
    std::uint8_t responder_suites(const Peer& peer) const noexcept;
    const std::array<Byte, 32>* key_of(const Peer& peer) const noexcept { return peer.psk ? &*peer.psk : node_psk(); }
    bool matches_options(const Peer& peer, const ConnectOptions& options) const noexcept;
    // Session resumption (NodeConfig::session_resumption), all under mutex_.
    bool start_resumption(Peer& peer);
    void on_resume_init(Peer& peer, BufferView body);
    void on_resume_response(Peer& peer, BufferView body);
    void install_resumed_keys(Peer& peer);
    void issue_ticket(Peer& peer);
    void on_ticket(Peer& peer, const Byte* body, std::size_t size);
    struct HeldTicket {
        TicketKeeper::Ticket ticket{};
        Handshake::Secret secret{};
        PublicKey responder{};
    };
    std::map<std::pair<Endpoint, Transport>, HeldTicket> held_tickets_;
    TicketKeeper ticket_keeper_;
    std::set<Endpoint> indirect_;  // Node::set_indirect
    std::array<Byte, 32> cookie_secret_{};  // of the handshake cookies, drawn by the constructor
    // Fresh key exchange inside a session (see Rekey). The initiator starts it; the responder asks.
    bool start_fresh_keys(Peer& peer);
    void retire_old_keys(Peer& peer);
    void on_rekey_request(Peer& peer);
    void on_rekey_init(Peer& peer, const Byte* body, std::size_t size);
    void on_rekey_reply(Peer& peer, const Byte* body, std::size_t size);
    void on_rekey_commit(Peer& peer, const Byte* body, std::size_t size);
    void on_rekey_commit_ack(Peer& peer, const Byte* body, std::size_t size);
    void prepare_next_keys(Peer& peer, std::uint64_t from);
    void switch_sending_keys(Peer& peer, std::uint64_t from);
    void finish_fresh_keys(Peer& peer);
    void abandon_fresh_keys(Peer& peer, bool failed);
    void send_fresh(Peer& peer, PacketKind kind, const Byte* body, std::size_t size);
    void fresh_keys_tick(Peer& peer, Clock::time_point now);
    // Suites this node accepts as the responder, and may offer for a protection as the initiator.
    std::uint8_t accepted_suites() const noexcept;
    const std::array<Byte, 32>* node_psk() const noexcept { return config_.pre_shared_key ? &*config_.pre_shared_key : nullptr; }
    bool protection_allowed(Protection protection) const noexcept;
    void on_handshake(Peer& peer, const PacketHeader& header, const Byte* body);
    Opened open_sealed(Peer& peer, const PacketHeader& header, Byte* frame, Byte* plain);
    void on_opened(Peer& peer, const PacketHeader& header, Opened opened, Byte* body, PooledBuffer* owned);
    void on_data(Peer& peer, const PacketHeader& header, Byte* body, std::size_t size, PooledBuffer* owned);
    void on_packet(Peer& peer, const PacketHeader& header, const Byte* body, std::size_t size);
    // The message frames of the packet on_packet just read. Loop thread, without mutex_.
    void deliver_pending();
    // Loss timers, probes and delayed acks of every UDP session. Loop thread, without mutex_.
    void run_reliability_timers();
    std::vector<std::shared_ptr<Peer>> timer_peers_;
    // Set by on_packet (under mutex_) when rx_messages_ waits for deliver_pending.
    struct PendingMessages {
        Peer* peer = nullptr;
        std::uint64_t sequence = 0;
        bool eliciting = false;
        bool expected = false;
    } rx_pending_;
    void on_message(Peer& peer, const frames::Message& message, std::uint64_t sequence, bool& duplicate);
    void on_ack(Peer& peer, const frames::Ack& ack);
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
    Result<void> stage_tcp(Peer& peer, const MessageSource& source, bool compressed, std::uint8_t channel, TcpSend& out);
    void finish_tcp(TcpSend& job, const MessageSource& source, SendFlags flags, Outbox& box);

    void read_udp(bool waited);
    void handle_datagram(Byte* data, std::size_t size, const Endpoint& from);
    void handle_stun(const Byte* data, std::size_t size);
    void handle_rendezvous(const Byte* data, std::size_t size, const Endpoint& from);
    bool handle_hairpin(const Byte* data, std::size_t size);
    void keep_nat_mapping_alive(Clock::time_point now);
    Result<void> send_udp(Peer& peer, const MessageSource& source, std::size_t original_size, bool compressed,
                          SendFlags flags, std::uint8_t channel);
    // Staging (B3), under mutex_.
    Byte* reserve_slot(Peer& peer);
    void open_packet(Peer& peer);
    std::size_t packet_room(const Peer& peer) const noexcept;
    Byte* packet_cursor(Peer& peer) noexcept;
    Byte* begin_frame(Peer& peer, const frames::Message& message);
    void close_packet(Peer& peer);
    void batch_stage(Peer& peer, std::size_t size, std::size_t body, std::uint64_t sequence, bool seal);
    void push_batch(Peer& peer);
    void flush_peer(Peer& peer);
    void mark_staged(Peer& peer, bool deferred);
    void flush_staged();
    void drain_deferred(bool coalesce = false);
    // When the loop must drain Deferred packets it holds open (time_point::max() when none).
    Clock::time_point deferred_deadline() const;
    void send_unreliable(Peer& peer, const MessageSource& source, std::uint8_t flags, std::uint8_t channel);
    void send_ack(Peer& peer);
    void schedule_ack(Peer& peer, bool immediate);
    void spurious_losses(Peer& peer, const frames::Ack& ack, Clock::time_point now);
    // Records a received packet number for acks; true when it is the next one expected.
    bool record_received(Peer& peer, std::uint64_t number);
    void flush_acks();
    // Reliable pieces (B2, H2).
    const Byte* store_message(Reliability& rel, const MessageSource& source, std::uint64_t end);
    void retire_chunks(Reliability& rel);
    void fill(Peer& peer);
    void requeue(Reliability& rel, std::uint64_t id, bool front);
    void lose(Peer& peer, SentPacket& packet);
    void update_rtt(Peer& peer, Clock::duration sample);
    void update_delivery_rate(Reliability& rel, Clock::time_point now);
    Clock::duration probe_delay(const Reliability& rel) const;
    // Earliest timer of a UDP peer's reliability state (ack delay, loss timer, probe), or time_point::max().
    Clock::time_point reliability_deadline(const Peer& peer) const;
    void detect_losses(Peer& peer, Clock::time_point now);
    void reliability_timers(Peer& peer, Clock::time_point now);
    void probe(Peer& peer, Clock::time_point now);
    // Adds a piece to an assembly; false when it is a duplicate or does not belong to it.
    bool receive_piece(Assembly& assembly, const frames::Message& message, std::uint8_t flags, std::uint64_t sequence);
    void expire_assemblies(Peer& peer, Clock::time_point now);

    NodeConfig config_;
    Identity identity_;
    BufferPool pool_;
    BufferPool datagram_pool_;
    BufferPool assembly_pool_{kMaxDatagram + 64, 0, 64};  // messages in pieces: blocks of about their size

    mutable std::recursive_mutex mutex_;
    std::shared_mutex io_mutex_;
    // Hand-off queue (C1). queue_mutex_ only guards the deque; drain_mutex_ makes one thread at a time pop and process,
    // so entries are sent in the order they were queued. Lock order: drain_mutex_ before io_mutex_ and mutex_.
    std::mutex queue_mutex_;
    std::deque<QueuedSend> queue_;
    std::mutex drain_mutex_;
    std::atomic<std::size_t> queued_entries_{0};
    std::vector<QueuedSend> drain_group_;  // under drain_mutex_
    // Entries the network thread could not hand over because their peer had no room (Error::WouldBlock: the reliable
    // store of a UDP peer, the send queue of a TCP peer). They leave the shared queue for one of their own per peer,
    // later entries for that peer join them in order, and every drain retries them first. A queued send is thus never
    // dropped for lack of room, and a peer that drains slowly (or not at all, until its idle timeout) holds up no other
    // peer. While a peer has entries here, sends to it are refused (Peer::queue_blocked), so the backlog stays bounded
    // by what was queued when it blocked. Out of queued_entries_ and queued_bytes_. Under drain_mutex_.
    std::unordered_map<PeerId, std::deque<QueuedSend>> blocked_sends_;
    std::atomic<std::size_t> blocked_peers_{0};  // blocked_sends_.size(), read without drain_mutex_
    std::atomic<std::size_t> queued_bytes_{0};
    std::mutex wake_mutex_;
    std::mutex lifecycle_mutex_;
    std::thread thread_;
    std::atomic<bool> orphaned_{false};  // the Node is gone: the thread deletes this when its loop ends
    std::atomic<std::thread::id> loop_thread_id_{};
    std::atomic<bool> running_{false};
    std::atomic<bool> wake_pending_{false};
    std::uint16_t port_ = 0;

    net::Socket listener_;
    net::Socket udp_;
    net::Socket wake_socket_;
    Endpoint wake_endpoint_;
#ifdef _WIN32
    net::WakeEvent wake_event_ = nullptr;  // Windows: replaces the loopback wake socket (under wake_mutex_)
#endif
    // Linux: a timerfd in the loop's poll set, armed by senders whose new deadline is earlier than loop_wake_at_, the
    // time the loop planned to wake up (both under mutex_). Elsewhere such a sender wakes the loop instead.
    net::Socket timer_socket_;
    std::mutex wake_deadline_mutex_;  // loop_wake_at_ and the arming of timer_socket_
    Clock::time_point loop_wake_at_{};
    net::SegmentedSender segmented_;
    std::atomic<std::uint64_t> io_generation_{0};

    mutable std::shared_mutex peers_mutex_;
    std::unordered_map<PeerId, std::shared_ptr<Peer>> peers_;
    std::map<Endpoint, PeerId> udp_peers_;
    // A handshake from an address that has a session: its sender may have restarted on the same port. It runs beside the
    // session, which it replaces only once complete. One per address.
    std::map<Endpoint, PeerId> udp_restarts_;
    std::vector<PeerId> dead_;
    std::vector<PeerId> id_scratch_;
    std::mutex loss_mutex_;
    std::mt19937 loss_rng_;
    std::uint64_t next_peer_id_ = 1;
    std::uint32_t next_group_ = 1;

    Outbox loop_outbox_;

    std::array<Byte, 2048> udp_rx_{};
    std::array<Byte, 2048> udp_tx_{};
    // Peers holding Deferred packets.
    mutable std::mutex deferred_mutex_;
    std::vector<PeerId> deferred_peers_;
    // Set by the loop thread while it processes a receive batch: acks due during it are sent once at its end.
    bool rx_batch_ = false;
    std::vector<PeerId> ack_now_;
    // Frames of the packet being handled (on_packet, loop thread under mutex_).
    std::vector<frames::Message> rx_messages_;
    std::vector<frames::Ack> rx_acks_;
    std::optional<StunPending> stun_;
    // Node::rendezvous: the loop thread queues the server's datagrams here for the waiting caller.
    std::mutex rendezvous_mutex_;
    std::condition_variable rendezvous_cv_;
    std::optional<Endpoint> rendezvous_server_;
    // Relay client (F2): the loopback routes that carry relayed sessions. relay_mutex_ is a leaf lock.
    mutable std::mutex relay_mutex_;
    std::unique_ptr<RelayClient> relay_;
    std::uint16_t rendezvous_probe_port_ = 0;  // the server's second port (Probe/Observed), once Registered said it
    std::deque<std::vector<Byte>> rendezvous_inbox_;
    // NAT keep-alive: after a STUN lookup, binding requests go to the same server until a UDP session starts (mutex_).
    std::optional<Endpoint> stun_keepalive_server_;
    Clock::time_point stun_keepalive_next_{};
    std::optional<HairpinPending> hairpin_;
    Conditioner conditioner_;
    std::atomic<double> loss_{0.0};
    std::atomic<double> refusal_{0.0};                  // simulated socket refusals (Node::set_send_refusal_simulation)
    std::atomic<std::int64_t> last_refusal_report_ns_{0};

    mutable std::shared_mutex lane_mutex_;
    LaneScheduler::Table lane_table_{};  // under lane_mutex_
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
