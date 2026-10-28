#include <algorithm>
#include <bit>
#include <cstring>

#include "node_impl.hpp"
#include "zephyr/core/endian.hpp"

namespace zephyr::detail {

namespace {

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
           kind == PacketKind::HandshakeFinish;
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
    {
        std::lock_guard lock(mutex_);
        Scope scope(*this, loop_outbox_);
        for (const PeerId id : ack_now_) {
            Peer* peer = find_peer(id);
            if (peer != nullptr && peer->phase == Peer::Phase::Established && peer->reliability.ack_now) {
                send_ack(*peer);
            }
        }
        ack_now_.clear();
    }
    execute(loop_outbox_);
}

void NodeImpl::handle_datagram(Byte* data, std::size_t size, const Endpoint& from) {
    if (size >= 20 && (data[0] & 0xC0) == 0 && load_be32(data + 4) == kStunCookie) {
        std::lock_guard lock(mutex_);
        bump(stats_.datagrams_received);
        handle_stun(data, size);
        return;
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

        if (header->kind == PacketKind::HandshakeInit) {
            const auto responder = [&]() -> Peer* {
                if (header->length != Handshake::kInitSize) return nullptr;
                if (peer == nullptr) {
                    if (pending_handshakes() >= config_.max_pending_handshakes) return nullptr;
                    Peer& created = create_peer(Transport::Udp, from, false);
                    created.handshake.emplace(Handshake::Role::Responder, identity_, supported_suites(config_.enable_aes_gcm));
                    return &created;
                }
                if (peer->phase == Peer::Phase::Established) return nullptr;
                if (peer->initiator) {
                    if (!peer->handshake || peer->keys_ready) return nullptr;
                    const auto& ours = peer->handshake->ephemeral_public();
                    if (std::memcmp(ours.data(), data + kHeaderSize, ours.size()) <= 0) return nullptr;
                    peer->initiator = false;
                    peer->handshake.emplace(Handshake::Role::Responder, identity_, supported_suites(config_.enable_aes_gcm));
                    peer->handshake_packet.clear();
                }
                return peer;
            }();
            if (responder != nullptr) on_handshake(*responder, *header, data + kHeaderSize);
        } else if (peer != nullptr) {
            if (header->length <= kHandshakeMaxBody) on_handshake(*peer, *header, data + kHeaderSize);
        }
    }

    // The receive state is the loop thread's own, and the loop alone reaps peers: open without the lock.
    if (sealed != nullptr) {
        const Opened opened = open_sealed(*sealed, *header, data, nullptr);
        std::lock_guard lock(mutex_);
        Scope scope(*this, loop_outbox_);
        on_opened(*sealed, *header, opened, data + kHeaderSize, nullptr);
    }
    execute(loop_outbox_);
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
    return pending.get();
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

        if ((type == kStunXorMappedAddress || type == kStunMappedAddress) && value_size >= 8 && value[1] == 0x01) {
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

Byte* NodeImpl::batch_slot(Peer& peer, bool deferred) {
    if (batch_.peer != &peer || batch_.deferred != deferred || batch_.sealed_short ||
        batch_.out.count >= kMaxFragments) {
        batch_flush();
    }
    if (!batch_.out.buffer) batch_.out.buffer = pool_.acquire(kMaxFragments * kMaxDatagram);
    batch_.peer = &peer;
    batch_.deferred = deferred;
    return batch_.out.buffer.data() + batch_.out.used;
}

void NodeImpl::batch_commit(Peer& peer, PacketKind kind, std::uint8_t flags, std::uint8_t channel,
                            std::size_t plain_size) {
    Byte* frame = batch_.out.buffer.data() + batch_.out.used;
    const std::uint64_t sequence = encode_sealed(peer, kind, flags, channel, frame, plain_size);
    batch_stage(peer, kHeaderSize + plain_size + kTagSize, plain_size, sequence, true);
}

void NodeImpl::batch_stage(Peer& peer, std::size_t size, std::size_t body, std::uint64_t sequence, bool seal) {
    OutBatch& out = batch_.out;
    if (out.count > 0 && size > out.segment) {
        const bool deferred = batch_.deferred;
        std::memcpy(udp_tx_.data(), out.buffer.data() + out.used, size);
        batch_flush();
        out.buffer = pool_.acquire(kMaxFragments * kMaxDatagram);
        batch_.peer = &peer;
        batch_.deferred = deferred;
        std::memcpy(out.buffer.data(), udp_tx_.data(), size);
    }
    if (out.count == 0) out.segment = size;
    if (size < out.segment) batch_.sealed_short = true;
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

void NodeImpl::reset_batch() noexcept {
    batch_.peer = nullptr;
    batch_.deferred = false;
    batch_.sealed_short = false;
    batch_.out.peer.reset();
    batch_.out.keys = {};
    batch_.out.used = 0;
    batch_.out.segment = 0;
    batch_.out.count = 0;
    batch_.out.lossy = false;
}

void NodeImpl::batch_flush() {
    if (batch_.out.count == 0 || batch_.peer == nullptr) {
        reset_batch();
        return;
    }
    batch_.out.peer = batch_.peer->shared_from_this();
    // Still under the lock that reserved the sequences: the frames are the peer's latest, within two epochs.
    if (batch_.peer->tx.ready()) {
        std::size_t first = 0;
        while (first + 1 < batch_.out.count && !batch_.out.frames[first].seal) ++first;
        batch_.out.keys = batch_.peer->tx.keys_for(batch_.out.frames[first].sequence);
    }
    batch_.out.to = batch_.peer->remote;
    batch_.out.generation = io_generation_;
    account(batch_.out);
    const bool deferred = batch_.deferred;
    if (deferred) {
        deferred_.push_back(std::move(batch_.out));
    } else if (outbox_ != nullptr) {
        outbox_->datagrams.push_back(std::move(batch_.out));
    } else {
        transmit(batch_.out);
    }
    reset_batch();
    if (deferred && !on_loop_thread()) wake();
}

// Statistics and simulated loss are settled under the lock, so transmit() touches nothing shared.
void NodeImpl::account(OutBatch& batch) {
    bump(stats_.datagrams_sent, batch.count);
    if (config_.udp_loss_simulation > 0.0) {
        batch.lossy = true;
        bump(stats_.send_calls, batch.count);
        std::uniform_real_distribution<double> dice(0.0, 1.0);
        for (std::size_t i = 0; i < batch.count; ++i) batch.frames[i].drop = dice(loss_rng_) < config_.udp_loss_simulation;
        return;
    }
    for (std::size_t first = 0; first < batch.count; first += kPipelineChunk) {
        const std::size_t chunk = std::min(kPipelineChunk, batch.count - first);
        if (chunk > 1 && segmented_.offload_available()) {
            bump(stats_.offloaded_batches);
            bump(stats_.send_calls);
        } else {
            bump(stats_.send_calls, chunk);
        }
    }
}

// Seals and sends a batch without the lock. Chunks of kPipelineChunk datagrams go out as soon as they are
// sealed, so the receiver starts opening the first ones while the rest are still being sealed.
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
                if (!frame.drop) net::send_to(udp_, base + frame.offset, frame.size, batch.to);
            }
            continue;
        }
        const StagedFrame& tail = batch.frames[last - 1];
        const std::size_t offset = batch.frames[first].offset;
        segmented_.send(udp_, base + offset, tail.offset + tail.size - offset, batch.segment, batch.to);
    }
}

void NodeImpl::drain_deferred() {
    if (deferred_.empty()) return;
    for (OutBatch& out : deferred_) {
        if (outbox_ != nullptr) {
            outbox_->datagrams.push_back(std::move(out));
        } else {
            transmit(out);
        }
    }
    deferred_.clear();
}

Result<void> NodeImpl::send_udp(Peer& peer, const MessageSource& source, std::size_t original_size, bool compressed,
                                SendFlags flags, std::uint8_t channel) {
    if (original_size > config_.max_udp_message_size || original_size > config_.max_message_size) {
        return Error::MessageTooLarge;
    }

    const bool reliable = has_flag(flags, SendFlags::Reliable);
    const bool unordered = reliable && has_flag(flags, SendFlags::Unordered);
    const bool sequenced = !reliable && has_flag(flags, SendFlags::Sequenced);
    const bool deferred = has_flag(flags, SendFlags::Deferred);
    const std::size_t size = source.size();

    const std::size_t prefix = reliable ? kReliablePrefix : 0;
    const std::size_t single_capacity = kMaxDatagramPayload - prefix - (sequenced ? kFragmentPrefix : 0);
    const bool fragmented = size > single_capacity;
    const std::size_t count = fragmented ? (size + kFragmentChunk - 1) / kFragmentChunk : 1;
    if (count > kMaxFragments) return Error::MessageTooLarge;
    const bool fragment_header = fragmented || sequenced;

    std::uint8_t base_flags = 0;
    if (compressed) base_flags |= header_flags::kCompressed;
    if (sequenced) base_flags |= header_flags::kSequenced;
    if (fragment_header) base_flags |= header_flags::kFragment;

    sending_deferred_ = deferred;
    if (reliable) {
        Reliability& rel = peer.reliability;
        if (rel.backlog.size() + count > kReliableBacklog) {
            sending_deferred_ = false;
            return Error::WouldBlock;
        }
        base_flags |= header_flags::kReliable;
        if (unordered) base_flags |= header_flags::kUnordered;
        const std::uint32_t cseq = unordered ? rel.next_unordered[channel]++ : rel.next_ordered[channel]++;
        if (count == 1 && !fragment_header && !unordered && try_pack(rel, channel, base_flags, cseq, source)) {
            batch_flush();
            sending_deferred_ = false;
            return {};
        }

        for (std::size_t i = 0; i < count; ++i) {
            const std::size_t offset = i * kFragmentChunk;
            const std::size_t length = fragmented ? std::min(kFragmentChunk, size - offset) : size;
            Datagram datagram;
            datagram.inner = datagram_pool_.acquire();
            datagram.flags = base_flags;
            datagram.channel = channel;
            Byte* out = datagram.inner.data();
            store_le32(out, 0);
            store_le16(out + 4, static_cast<std::uint16_t>(cseq));
            std::size_t at = kReliablePrefix;
            if (fragment_header) {
                store_le32(out + at, cseq);
                store_le16(out + at + 4, static_cast<std::uint16_t>(i));
                store_le16(out + at + 6, static_cast<std::uint16_t>(count));
                at += kFragmentPrefix;
            }
            source.copy(offset, length, out + at);
            datagram.size = at + length;
            if (!rel.backlog.empty() || !can_launch(rel)) {
                rel.backlog.push_back(std::move(datagram));
            } else {
                launch_reliable(peer, std::move(datagram), count == 1);
            }
        }
        batch_flush();
        sending_deferred_ = false;
        if (!on_loop_thread()) advance_wakeup(reliability_deadline(peer));
        return {};
    }

    const std::uint32_t message = peer.unreliable.next_message++;
    for (std::size_t i = 0; i < count; ++i) {
        const std::size_t offset = i * kFragmentChunk;
        const std::size_t length = fragmented ? std::min(kFragmentChunk, size - offset) : size;
        Byte* plain = batch_slot(peer, deferred) + kHeaderSize;
        std::uint8_t packet_flags = base_flags;
        std::size_t at = 0;
        const std::size_t needed = (fragment_header ? kFragmentPrefix : 0) + length;
        if (count == 1 && peer.reliability.ack_pending && needed + kAckBlockSize <= kMaxDatagramPayload) {
            at += write_ack_block(peer, plain);
            packet_flags |= header_flags::kAckIncluded;
            bump(stats_.acks_piggybacked);
        }
        if (fragment_header) {
            store_le32(plain + at, message);
            store_le16(plain + at + 4, static_cast<std::uint16_t>(i));
            store_le16(plain + at + 6, static_cast<std::uint16_t>(count));
            at += kFragmentPrefix;
        }
        source.copy(offset, length, plain + at);
        batch_commit(peer, PacketKind::Data, packet_flags, channel, at + length);
    }
    batch_flush();
    sending_deferred_ = false;
    return {};
}

std::size_t NodeImpl::write_ack_block(Peer& peer, Byte* out) {
    Reliability& rel = peer.reliability;
    store_le32(out, rel.floor);
    store_le32(out + 4, rel.largest_received);
    std::uint32_t delay = 0;
    if (rel.any_received) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(now_ - rel.largest_received_at);
        delay = static_cast<std::uint32_t>(std::clamp<long long>(elapsed.count(), 0, 0xFFFFFFFF));
    }
    store_le32(out + 8, delay);
    Byte* bitmap = out + 12;
    std::memset(bitmap, 0, kAckBitmapBytes);
    for (const std::uint32_t received : rel.above) {
        const std::uint32_t bit = received - rel.floor - 1;
        if (bit < kAckBitmapBytes * 8) bitmap[bit / 8] |= static_cast<Byte>(1u << (bit % 8));
    }
    rel.ack_pending = false;
    rel.ack_now = false;
    rel.unacked = 0;
    return kAckBlockSize;
}

void NodeImpl::send_ack(Peer& peer) {
    std::array<Byte, kAckBlockSize> block{};
    write_ack_block(peer, block.data());
    send_sealed(peer, PacketKind::Ack, 0, block.data(), block.size());
    bump(stats_.acks_sent);
}

void NodeImpl::schedule_ack(Peer& peer, bool immediate) {
    Reliability& rel = peer.reliability;
    ++rel.unacked;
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
    if (!rel.ack_pending) {
        rel.ack_pending = true;
        rel.ack_deadline = now_ + kAckDelay;
    }
}

bool NodeImpl::can_launch(const Reliability& rel) const { return rel.sent.can_launch(); }

void NodeImpl::launch_reliable(Peer& peer, Datagram&& datagram, bool allow_ack) {
    SentPacket& packet = peer.reliability.sent.launch(std::move(datagram));
    store_le32(packet.datagram.inner.data(), packet.sequence);
    packet.first_sent = now_;
    transmit_reliable(peer, packet, allow_ack);
}

void NodeImpl::transmit_reliable(Peer& peer, SentPacket& packet, bool allow_ack) {
    Byte* plain = batch_slot(peer, sending_deferred_) + kHeaderSize;
    std::uint8_t flags = packet.datagram.flags;
    std::size_t at = 0;
    if (allow_ack && peer.reliability.ack_pending && packet.datagram.size + kAckBlockSize <= kMaxDatagramPayload) {
        at += write_ack_block(peer, plain);
        flags |= header_flags::kAckIncluded;
        bump(stats_.acks_piggybacked);
    }
    std::memcpy(plain + at, packet.datagram.inner.data(), packet.datagram.size);
    batch_commit(peer, PacketKind::Data, flags, packet.datagram.channel, at + packet.datagram.size);
    peer.reliability.sent.sent(packet, now_);
}

// Adds a small ordered reliable message to the datagram queued last, when it is the next message of the same channel
// and fits. Only datagrams still waiting in the backlog are touched: once launched a datagram is resent as it is.
bool NodeImpl::try_pack(Reliability& rel, std::uint8_t channel, std::uint8_t flags, std::uint32_t cseq,
                        const MessageSource& source) {
    if (rel.backlog.empty() || flags != header_flags::kReliable) return false;
    Datagram& tail = rel.backlog.back();
    if (tail.channel != channel || (tail.flags & ~header_flags::kPacked) != header_flags::kReliable) return false;

    const std::size_t length = source.size();
    const bool packed = (tail.flags & header_flags::kPacked) != 0;
    const std::size_t grown = tail.size + (packed ? 0 : 2) + 2 + length;
    if (grown > kMaxDatagramPayload) return false;

    Byte* inner = tail.inner.data();
    const auto first = static_cast<std::uint16_t>(load_le16(inner + 4));
    const std::uint16_t held = packed ? tail.packed : 1;
    if (static_cast<std::uint16_t>(cseq) != static_cast<std::uint16_t>(first + held)) return false;

    if (!packed) {
        std::memmove(inner + kReliablePrefix + 2, inner + kReliablePrefix, tail.size - kReliablePrefix);
        store_le16(inner + kReliablePrefix, static_cast<std::uint16_t>(tail.size - kReliablePrefix));
        tail.size += 2;
        tail.flags |= header_flags::kPacked;
    }
    store_le16(inner + tail.size, static_cast<std::uint16_t>(length));
    source.copy(0, length, inner + tail.size + 2);
    tail.size += 2 + length;
    tail.packed = static_cast<std::uint16_t>(held + 1);
    bump(stats_.messages_packed);
    return true;
}

void NodeImpl::pump_backlog(Peer& peer) {
    Reliability& rel = peer.reliability;
    while (!rel.backlog.empty() && can_launch(rel)) {
        Datagram next = std::move(rel.backlog.front());
        rel.backlog.pop_front();
        launch_reliable(peer, std::move(next), true);
    }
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
// datagram is resent about one round trip after its ack was due rather than after the full probe timeout. Later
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
    if (rel.loss_armed) {
        next = std::min(next, rel.loss_time);
    } else if (const SentPacket* last = rel.sent.tail()) {
        next = std::min(next, last->last_sent + probe_delay(rel));
    }
    return next;
}

void NodeImpl::on_ack(Peer& peer, const Byte* block) {
    if (peer.transport != Transport::Udp) return violation(peer);
    Reliability& rel = peer.reliability;
    SentWindow& sent = rel.sent;
    const std::uint32_t floor = load_le32(block);
    const std::uint32_t largest = load_le32(block + 4);
    const auto delay = std::chrono::microseconds(load_le32(block + 8));
    const Byte* bitmap = block + 12;
    const auto now = now_;
    bump(stats_.acks_received);

    if (const SentPacket* packet = sent.find(largest); packet != nullptr && packet->retries == 0) {
        Clock::duration sample = now - packet->first_sent;
        if (sample > delay) sample -= delay;
        update_rtt(peer, sample);
    }

    // Only the datagrams this ack covers are visited: those below its floor, then one per bit set in its bitmap.
    std::uint64_t largest_order = rel.largest_acked_order;
    bool progress = false;
    // An ack does not say which transmission of a resent datagram arrived. Crediting the last one would make every
    // datagram sent before it look lost when the ack was really for an earlier copy (a receiver that stalled while
    // probes went out), so a resent datagram counts with its first transmission: never early, at worst a probe later.
    const auto acknowledge = [&](SentPacket& packet) {
        largest_order = std::max(largest_order, packet.retries == 0 ? packet.order : packet.first_order);
        sent.release(packet);
        progress = true;
    };
    for (std::uint32_t sequence = sent.oldest();
         sequence != sent.next() && static_cast<std::int32_t>(sequence - floor) < 0; ++sequence) {
        if (SentPacket* packet = sent.find(sequence)) acknowledge(*packet);
    }
    for (std::size_t word = 0; word < kAckBitmapBytes / 8 && !sent.empty(); ++word) {
        std::uint64_t bits = load_le64(bitmap + word * 8);
        while (bits != 0) {
            const auto bit = static_cast<std::uint32_t>(std::countr_zero(bits));
            bits &= bits - 1;
            if (SentPacket* packet = sent.find(floor + 1 + static_cast<std::uint32_t>(word * 64) + bit)) {
                acknowledge(*packet);
            }
        }
    }
    if (progress) {
        rel.any_acked = true;
        rel.largest_acked_order = largest_order;
        rel.probes = 0;
    }

    detect_losses(peer, now);
    pump_backlog(peer);
    batch_flush();
}

// A datagram is lost when 3 or more datagrams sent after it were acknowledged, or when one was and it is older than
// 9/8 of the round trip (QUIC, RFC 9002). Send order is compared, not sequence numbers, so a retransmission waits for
// what was sent after it. The list is in send order, so the walk stops at the first datagram still in time and arms
// the loss timer for it.
void NodeImpl::detect_losses(Peer& peer, Clock::time_point now) {
    Reliability& rel = peer.reliability;
    rel.loss_armed = false;
    if (!rel.any_acked) return;
    const Clock::duration loss_delay = rel.has_rtt ? std::max(rel.srtt, rel.latest_rtt) * 9 / 8 + 50us : 10ms;
    sending_deferred_ = false;
    for (SentPacket* packet = rel.sent.head(); packet != nullptr && packet->order < rel.largest_acked_order;) {
        SentPacket* following = rel.sent.after(*packet);
        const bool by_count = rel.largest_acked_order - packet->order >= kFastRetransmitThreshold;
        if (!by_count && now - packet->last_sent < loss_delay) {
            rel.loss_armed = true;
            rel.loss_time = packet->last_sent + loss_delay;
            break;
        }
        ++packet->retries;
        bump(stats_.fast_retransmissions);
        transmit_reliable(peer, *packet, false);
        packet = following;
    }
}

void NodeImpl::reliability_timers(Peer& peer, Clock::time_point now) {
    Reliability& rel = peer.reliability;
    if (rel.ack_pending && now >= rel.ack_deadline) send_ack(peer);
    sending_deferred_ = false;
    if (rel.loss_armed) {
        if (now >= rel.loss_time) detect_losses(peer, now);
    } else if (SentPacket* last = rel.sent.tail(); last != nullptr && now - last->last_sent >= probe_delay(rel)) {
        if (const SentPacket* oldest = rel.sent.find(rel.sent.oldest());
            oldest != nullptr && now - oldest->first_sent > config_.idle_timeout) {
            batch_flush();
            return close_peer(peer, Error::Timeout);
        }
        // The probe is the datagram sent last: once it is acknowledged, loss detection finds the others. When a tail
        // probe went unanswered, the datagram sent longest ago, the most likely to be lost, is resent with it.
        const bool tail_probe = rel.probes == 0;
        ++rel.probes;
        SentPacket* first = rel.sent.head();
        ++last->retries;
        bump(stats_.retransmissions);
        if (tail_probe) bump(stats_.tail_probes);
        transmit_reliable(peer, *last, false);
        if (!tail_probe && first != last) {
            ++first->retries;
            bump(stats_.retransmissions);
            transmit_reliable(peer, *first, false);
        }
    }
    batch_flush();
}

SentPacket& SentWindow::launch(Datagram&& datagram) {
    if (!slots_) slots_ = std::make_unique<std::array<SentPacket, kReliableWindow>>();
    const std::uint32_t sequence = next_++;
    const std::uint16_t index = index_of(sequence);
    SentPacket& packet = (*slots_)[index];
    packet.datagram = std::move(datagram);
    packet.sequence = sequence;
    packet.retries = 0;
    packet.live = true;
    packet.prev = tail_;
    packet.next = SentPacket::kNone;
    if (tail_ != SentPacket::kNone) {
        (*slots_)[tail_].next = index;
    } else {
        head_ = index;
    }
    tail_ = index;
    ++count_;
    return packet;
}

void SentWindow::sent(SentPacket& packet, Clock::time_point now) noexcept {
    const std::uint16_t index = index_of(packet.sequence);
    if (tail_ != index) {
        unlink(packet);
        packet.prev = tail_;
        if (tail_ != SentPacket::kNone) {
            (*slots_)[tail_].next = index;
        } else {
            head_ = index;
        }
        tail_ = index;
    }
    packet.order = ++transmissions_;
    if (packet.retries == 0) packet.first_order = packet.order;
    packet.last_sent = now;
}

void SentWindow::unlink(SentPacket& packet) noexcept {
    if (packet.prev != SentPacket::kNone) {
        (*slots_)[packet.prev].next = packet.next;
    } else {
        head_ = packet.next;
    }
    if (packet.next != SentPacket::kNone) {
        (*slots_)[packet.next].prev = packet.prev;
    } else {
        tail_ = packet.prev;
    }
    packet.prev = SentPacket::kNone;
    packet.next = SentPacket::kNone;
}

void SentWindow::release(SentPacket& packet) noexcept {
    unlink(packet);
    packet.live = false;
    packet.datagram = Datagram{};
    --count_;
    while (oldest_ != next_ && !(*slots_)[index_of(oldest_)].live) ++oldest_;
}

}  // namespace zephyr::detail
