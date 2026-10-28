#include <algorithm>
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

}  // namespace

std::size_t NodeImpl::read_udp(std::size_t max_datagrams) {
    std::size_t processed = 0;
    while (processed < max_datagrams) {
        Endpoint from;
        const auto result = net::recv_from(udp_, udp_rx_.data(), udp_rx_.size(), from);
        if (result.status != net::IoStatus::Ok) {
            udp_drained_ = true;
            break;
        }
        ++processed;
        if (result.bytes == 0) continue;
        ++stats_.datagrams_received;
        handle_datagram(udp_rx_.data(), result.bytes, from);
        if (events_pending_.load(std::memory_order_relaxed)) break;
    }
    return processed;
}

void NodeImpl::handle_datagram(Byte* data, std::size_t size, const Endpoint& from) {
    if (size >= 20 && (data[0] & 0xC0) == 0 && load_be32(data + 4) == kStunCookie) {
        handle_stun(data, size);
        return;
    }
    if (size < kHeaderSize || size > kMaxDatagram + kFrameOverhead) return;

    const auto header = decode_header(BufferView(data, size));
    if (!header || header->length != size - kHeaderSize) return;

    Peer* peer = find_udp_peer(from);

    if (header->kind == PacketKind::HandshakeInit) {
        if (header->length != Handshake::kInitSize) return;
        if (peer == nullptr) {
            if (pending_handshakes() >= config_.max_pending_handshakes) return;
            peer = &create_peer(Transport::Udp, from, false);
            peer->handshake.emplace(Handshake::Role::Responder, identity_);
        } else if (peer->phase == Peer::Phase::Established) {
            return;
        } else if (peer->initiator) {
            if (!peer->handshake || peer->keys_ready) return;
            const auto& ours = peer->handshake->ephemeral_public();
            if (std::memcmp(ours.data(), data + kHeaderSize, ours.size()) <= 0) return;
            peer->initiator = false;
            peer->handshake.emplace(Handshake::Role::Responder, identity_);
            peer->handshake_packet.clear();
        }
        on_handshake(*peer, *header, data + kHeaderSize);
        return;
    }

    if (peer != nullptr) dispatch(*peer, data, *header);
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
    if (batch_.peer != &peer || batch_.deferred != deferred || batch_.sealed_short || batch_.count >= kMaxFragments) {
        batch_flush();
    }
    if (!batch_.buffer) batch_.buffer = pool_.acquire(kMaxFragments * kMaxDatagram);
    batch_.peer = &peer;
    batch_.deferred = deferred;
    return batch_.buffer.data() + batch_.used;
}

void NodeImpl::batch_commit(Peer& peer, PacketKind kind, std::uint8_t flags, std::uint8_t channel,
                            std::size_t plain_size) {
    Byte* frame = batch_.buffer.data() + batch_.used;
    const std::size_t size = seal_in_place(peer, kind, flags, channel, frame, plain_size);
    if (batch_.count > 0 && size > batch_.segment) {
        std::memcpy(udp_tx_.data(), frame, size);
        batch_flush();
        if (!batch_.buffer) batch_.buffer = pool_.acquire(kMaxFragments * kMaxDatagram);
        batch_.peer = &peer;
        frame = batch_.buffer.data();
        std::memcpy(frame, udp_tx_.data(), size);
    }
    if (batch_.count == 0) batch_.segment = size;
    if (size < batch_.segment) batch_.sealed_short = true;
    batch_.used += size;
    ++batch_.count;
}

void NodeImpl::batch_flush() {
    if (batch_.count == 0 || batch_.peer == nullptr) {
        batch_.peer = nullptr;
        batch_.used = 0;
        batch_.count = 0;
        batch_.segment = 0;
        batch_.sealed_short = false;
        return;
    }
    Outgoing outgoing{batch_.peer->remote, std::move(batch_.buffer), batch_.used, batch_.segment};
    const bool deferred = batch_.deferred;
    batch_.peer = nullptr;
    batch_.used = 0;
    batch_.count = 0;
    batch_.segment = 0;
    batch_.sealed_short = false;

    if (deferred) {
        deferred_.push_back(std::move(outgoing));
        if (!on_loop_thread()) wake();
        return;
    }
    send_outgoing(outgoing);
    batch_.buffer = std::move(outgoing.data);
}

void NodeImpl::send_outgoing(Outgoing& outgoing) {
    const std::size_t segments = (outgoing.size + outgoing.segment - 1) / outgoing.segment;
    stats_.datagrams_sent += segments;
    if (config_.udp_loss_simulation > 0.0) {
        stats_.send_calls += segments;
        std::uniform_real_distribution<double> dice(0.0, 1.0);
        for (std::size_t offset = 0; offset < outgoing.size; offset += outgoing.segment) {
            const std::size_t length = std::min(outgoing.segment, outgoing.size - offset);
            if (dice(loss_rng_) < config_.udp_loss_simulation) continue;
            net::send_to(udp_, outgoing.data.data() + offset, length, outgoing.to);
        }
        return;
    }
    segmented_.send(udp_, outgoing.data.data(), outgoing.size, outgoing.segment, outgoing.to);
    if (segments > 1 && segmented_.offload_available()) {
        ++stats_.offloaded_batches;
        ++stats_.send_calls;
    } else {
        stats_.send_calls += segments;
    }
}

void NodeImpl::drain_deferred() {
    if (deferred_.empty()) return;
    for (Outgoing& outgoing : deferred_) send_outgoing(outgoing);
    deferred_.clear();
}

Result<void> NodeImpl::send_udp(Peer& peer, std::span<const BufferView> parts, SendFlags flags, std::uint8_t channel) {
    std::size_t total = 0;
    for (const BufferView part : parts) total += part.size();
    if (total > config_.max_udp_message_size || total > config_.max_message_size) return Error::MessageTooLarge;

    const bool reliable = has_flag(flags, SendFlags::Reliable);
    const bool unordered = reliable && has_flag(flags, SendFlags::Unordered);
    const bool sequenced = !reliable && has_flag(flags, SendFlags::Sequenced);
    const bool deferred = has_flag(flags, SendFlags::Deferred);

    const MessageSource original(parts, total);
    std::size_t packed_size = 0;
    bool compressed = false;
    if (has_flag(flags, SendFlags::Compress) && config_.enable_compression) {
        if (!message_scratch_ || message_scratch_.capacity() < total + 4) message_scratch_ = pool_.acquire(total + 4);
        if (const auto packed = try_compress(peer, original, flags, message_scratch_.data(), total + 4)) {
            packed_size = *packed;
            compressed = true;
        }
    }
    const MessageSource packed(BufferView(message_scratch_ ? message_scratch_.data() : nullptr, packed_size));
    const MessageSource& source = compressed ? packed : original;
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
            ++stats_.acks_piggybacked;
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
        const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - rel.largest_received_at);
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
    rel.unacked = 0;
    return kAckBlockSize;
}

void NodeImpl::send_ack(Peer& peer) {
    std::array<Byte, kAckBlockSize> block{};
    write_ack_block(peer, block.data());
    send_sealed(peer, PacketKind::Ack, 0, block.data(), block.size());
    ++stats_.acks_sent;
}

void NodeImpl::schedule_ack(Peer& peer, bool immediate) {
    Reliability& rel = peer.reliability;
    ++rel.unacked;
    if (immediate || rel.unacked >= kAckEvery) {
        send_ack(peer);
        return;
    }
    if (!rel.ack_pending) {
        rel.ack_pending = true;
        rel.ack_deadline = Clock::now() + kAckDelay;
    }
}

bool NodeImpl::can_launch(const Reliability& rel) const {
    if (rel.inflight.empty()) return true;
    return static_cast<std::uint32_t>(rel.next_rseq - rel.inflight.begin()->first) < kReliableWindow;
}

void NodeImpl::launch_reliable(Peer& peer, Datagram&& datagram, bool allow_ack) {
    Reliability& rel = peer.reliability;
    const std::uint32_t sequence = rel.next_rseq++;
    store_le32(datagram.inner.data(), sequence);
    Inflight& entry = rel.inflight.emplace(sequence, Inflight{std::move(datagram), {}, {}, 0, 0}).first->second;
    entry.first_sent = Clock::now();
    transmit_reliable(peer, entry, allow_ack);
}

void NodeImpl::transmit_reliable(Peer& peer, Inflight& entry, bool allow_ack) {
    Byte* plain = batch_slot(peer, sending_deferred_) + kHeaderSize;
    std::uint8_t flags = entry.datagram.flags;
    std::size_t at = 0;
    if (allow_ack && peer.reliability.ack_pending && entry.datagram.size + kAckBlockSize <= kMaxDatagramPayload) {
        at += write_ack_block(peer, plain);
        flags |= header_flags::kAckIncluded;
        ++stats_.acks_piggybacked;
    }
    std::memcpy(plain + at, entry.datagram.inner.data(), entry.datagram.size);
    batch_commit(peer, PacketKind::Data, flags, entry.datagram.channel, at + entry.datagram.size);
    entry.last_sent = Clock::now();
}

void NodeImpl::pump_backlog(Peer& peer) {
    Reliability& rel = peer.reliability;
    while (!rel.backlog.empty() && can_launch(rel)) {
        Datagram next = std::move(rel.backlog.front());
        rel.backlog.pop_front();
        launch_reliable(peer, std::move(next), false);
    }
}

void NodeImpl::update_rtt(Peer& peer, Clock::duration sample) {
    Reliability& rel = peer.reliability;
    if (!rel.has_rtt) {
        rel.srtt = sample;
        rel.rttvar = sample / 2;
        rel.has_rtt = true;
    } else {
        const Clock::duration delta = rel.srtt > sample ? rel.srtt - sample : sample - rel.srtt;
        rel.rttvar = (rel.rttvar * 3 + delta) / 4;
        rel.srtt = (rel.srtt * 7 + sample) / 8;
    }
    const Clock::duration variance = std::max<Clock::duration>(1ms, rel.rttvar * 4);
    rel.rto = std::clamp<Clock::duration>(rel.srtt + variance + kAckDelay, config_.reliable_min_rto, kMaxRto);
}

Clock::duration NodeImpl::retransmit_timeout(const Peer& peer, const Inflight& entry) const {
    const unsigned shift = std::min(entry.timeouts, 5u);
    return std::min<Clock::duration>(peer.reliability.rto * (1 << shift), 2s);
}

void NodeImpl::on_ack(Peer& peer, const Byte* block) {
    if (peer.transport != Transport::Udp) return violation(peer);
    Reliability& rel = peer.reliability;
    const std::uint32_t floor = load_le32(block);
    const std::uint32_t largest = load_le32(block + 4);
    const auto delay = std::chrono::microseconds(load_le32(block + 8));
    const Byte* bitmap = block + 12;
    const auto now = Clock::now();
    ++stats_.acks_received;

    if (const auto it = rel.inflight.find(largest); it != rel.inflight.end() && it->second.retries == 0) {
        Clock::duration sample = now - it->second.first_sent;
        if (sample > delay) sample -= delay;
        update_rtt(peer, sample);
    }

    for (auto it = rel.inflight.begin(); it != rel.inflight.end();) {
        const auto distance = static_cast<std::int64_t>(static_cast<std::int32_t>(it->first - floor));
        bool acknowledged = distance < 0;
        if (distance >= 1 && distance <= static_cast<std::int64_t>(kAckBitmapBytes * 8)) {
            const auto bit = static_cast<std::size_t>(distance - 1);
            acknowledged = (bitmap[bit / 8] >> (bit % 8)) & 1U;
        }
        it = acknowledged ? rel.inflight.erase(it) : std::next(it);
    }

    if (!rel.any_acked || static_cast<std::int32_t>(largest - rel.largest_acked) > 0) {
        rel.any_acked = true;
        rel.largest_acked = largest;
    }

    const Clock::duration guard = rel.has_rtt ? rel.srtt + rel.srtt / 4 + 1ms : kInitialRto;
    sending_deferred_ = false;
    for (auto& [sequence, entry] : rel.inflight) {
        if (static_cast<std::int32_t>(rel.largest_acked - sequence) < static_cast<std::int32_t>(kFastRetransmitThreshold)) {
            continue;
        }
        if (now - entry.last_sent < guard) continue;
        ++entry.retries;
        ++stats_.fast_retransmissions;
        transmit_reliable(peer, entry, false);
    }
    pump_backlog(peer);
    batch_flush();
}

void NodeImpl::retransmit_due(Peer& peer, Clock::time_point now) {
    sending_deferred_ = false;
    for (auto& [sequence, entry] : peer.reliability.inflight) {
        if (now - entry.last_sent < retransmit_timeout(peer, entry)) continue;
        if (now - entry.first_sent > config_.idle_timeout) {
            batch_flush();
            return close_peer(peer, Error::Timeout);
        }
        ++entry.timeouts;
        ++entry.retries;
        ++stats_.retransmissions;
        transmit_reliable(peer, entry, false);
    }
    batch_flush();
}

}  // namespace zephyr::detail
