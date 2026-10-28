#include <algorithm>
#include <cstring>

#include "node_impl.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/pipeline/compression.hpp"

namespace zephyr::detail {

void NodeImpl::start_handshake(Peer& peer) {
    peer.handshake.emplace(Handshake::Role::Initiator, identity_, supported_suites(config_.enable_aes_gcm));
    const auto init = peer.handshake->init();
    send_plain(peer, PacketKind::HandshakeInit, init.data(), init.size());
}

void NodeImpl::violation(Peer& peer) {
    if (peer.transport == Transport::Tcp) close_peer(peer, Error::ProtocolViolation);
}

void NodeImpl::on_handshake(Peer& peer, const PacketHeader& header, const Byte* body) {
    const BufferView view(body, header.length);
    const auto now = Clock::now();

    switch (header.kind) {
        case PacketKind::HandshakeInit: {
            if (peer.initiator || peer.phase != Peer::Phase::Handshaking || !peer.handshake) return violation(peer);
            if (peer.handshake->has_remote_ephemeral()) {
                const bool same = view.size() == Handshake::kInitSize &&
                                  std::memcmp(view.data(), peer.handshake->remote_ephemeral().data(), 32) == 0;
                if (same && peer.transport == Transport::Udp && !peer.handshake_packet.empty()) {
                    transmit_datagram(peer, peer.handshake_packet.data(), peer.handshake_packet.size());
                    ++peer.handshake_retransmits;
                } else {
                    violation(peer);
                }
                return;
            }
            const auto response = peer.handshake->respond(view);
            if (!response) return close_peer(peer, Error::HandshakeFailed);
            send_plain(peer, PacketKind::HandshakeResponse, response->data(), response->size());
            return;
        }

        case PacketKind::HandshakeResponse: {
            if (!peer.initiator || peer.phase != Peer::Phase::Handshaking || !peer.handshake) return violation(peer);
            if (peer.keys_ready) {
                if (peer.transport == Transport::Udp && !peer.handshake_packet.empty()) {
                    transmit_datagram(peer, peer.handshake_packet.data(), peer.handshake_packet.size());
                }
                return;
            }
            if (peer.handshake_retransmits == 0) peer.handshake_rtt = now - peer.handshake_sent_at;
            const auto finish = peer.handshake->finish_initiator(view);
            if (!finish) {
                return close_peer(peer, finish.error() == Error::AuthenticationFailed ? Error::AuthenticationFailed
                                                                                       : Error::HandshakeFailed);
            }
            peer.identity = peer.handshake->peer_identity();
            if (!is_trusted(peer, peer.identity)) return close_peer(peer, Error::UntrustedPeer);
            peer.tx.init(peer.handshake->keys().send, peer.handshake->suite());
            peer.rx.init(peer.handshake->keys().receive, peer.handshake->suite());
            peer.keys_ready = true;
            send_plain(peer, PacketKind::HandshakeFinish, finish->data(), finish->size());
            return;
        }

        case PacketKind::HandshakeFinish: {
            if (peer.initiator) return violation(peer);
            if (peer.phase == Peer::Phase::Established) {
                send_sealed(peer, PacketKind::HandshakeDone, 0, nullptr, 0);
                return;
            }
            if (peer.phase != Peer::Phase::Handshaking || !peer.handshake || !peer.handshake->has_remote_ephemeral()) {
                return violation(peer);
            }
            const auto verified = peer.handshake->finish_responder(view);
            if (!verified) return close_peer(peer, verified.error());
            peer.identity = peer.handshake->peer_identity();
            if (!is_trusted(peer, peer.identity)) return close_peer(peer, Error::UntrustedPeer);
            if (peer.handshake_retransmits == 0) peer.handshake_rtt = now - peer.handshake_sent_at;
            peer.tx.init(peer.handshake->keys().send, peer.handshake->suite());
            peer.rx.init(peer.handshake->keys().receive, peer.handshake->suite());
            peer.keys_ready = true;
            send_sealed(peer, PacketKind::HandshakeDone, 0, nullptr, 0);
            establish(peer);
            return;
        }

        default:
            return;
    }
}

// Runs on the loop thread without the lock: keys, replay window and stream counter belong to that thread.
// The body is opened in place, or into plain when given. The key is the one of the epoch the sequence falls in
// (see ReceiveKeys): a replayed packet is refused by the window or the stream counter before any key is tried, and
// the previous epoch's key is wiped as soon as the window no longer accepts any of its sequences.
Opened NodeImpl::open_sealed(Peer& peer, const PacketHeader& header, Byte* frame, Byte* plain) {
    if (!peer.keys_ready || header.length < kTagSize) return Opened::Violation;
    const bool stream = peer.transport == Transport::Tcp;

    if (stream ? header.sequence != peer.rx_expected : !peer.window.accepts(header.sequence)) {
        return Opened::Violation;
    }

    Byte* body = frame + kHeaderSize;
    const std::size_t size = header.length - kTagSize;
    if (!peer.rx.open(header.sequence, BufferView(frame, kHeaderSize), body, size, body + size,
                      plain != nullptr ? plain : body, stream)) {
        return Opened::Failed;
    }

    if (stream) {
        peer.rx_expected += sequence_units(header.length);
        peer.rx.retire(peer.rx_expected);
    } else {
        peer.window.commit(header.sequence);
        peer.rx.retire(peer.window.lowest_acceptable());
    }
    return Opened::Ok;
}

void NodeImpl::on_opened(Peer& peer, const PacketHeader& header, Opened opened, Byte* body, PooledBuffer* owned) {
    if (peer.phase == Peer::Phase::Closing) return;
    const bool stream = peer.transport == Transport::Tcp;
    if (opened == Opened::Violation) return violation(peer);
    if (opened == Opened::Failed) {
        // A forged datagram costs an attacker nothing and may come from a spoofed address, so a UDP session is only
        // closed past the integrity limit of its suite, where forgeries could start to succeed. A stream cannot lose
        // a frame, so TCP closes at once.
        bump(stats_.decryption_failures);
        ++peer.failed_opens;
        if (stream || peer.failed_opens > integrity_limit(peer.rx.suite())) close_peer(peer, Error::DecryptionFailed);
        return;
    }

    const std::size_t size = header.length - kTagSize;
    peer.last_rx = now_;
    if (peer.phase == Peer::Phase::Handshaking && peer.initiator) establish(peer);
    if (peer.phase != Peer::Phase::Established) return;

    switch (header.kind) {
        case PacketKind::Data:
            on_data(peer, header, body, size, owned);
            return;
        case PacketKind::Ack:
            if (stream || size != kAckBlockSize) return violation(peer);
            on_ack(peer, body);
            return;
        case PacketKind::Close:
            close_peer(peer, Error::Closed);
            return;
        case PacketKind::Ping:
        case PacketKind::HandshakeDone:
            return;
        default:
            violation(peer);
            return;
    }
}

void NodeImpl::on_data(Peer& peer, const PacketHeader& header, Byte* body, std::size_t size, PooledBuffer* owned) {
    const std::uint8_t flags = header.flags;
    const std::uint8_t channel = header.channel;

    if (peer.transport == Transport::Tcp) {
        if ((flags & ~header_flags::kCompressed) != 0) return violation(peer);
        deliver(peer, flags, channel, header.sequence, body, size, owned);
        return;
    }

    std::size_t offset = 0;
    if (flags & header_flags::kAckIncluded) {
        if (size < kAckBlockSize) return;
        on_ack(peer, body);
        if (peer.phase != Peer::Phase::Established) return;
        offset = kAckBlockSize;
    }

    const bool reliable = (flags & header_flags::kReliable) != 0;
    std::uint32_t cseq = 0;
    if (reliable) {
        if (size < offset + kReliablePrefix) return;
        const std::uint32_t rseq = load_le32(body + offset);
        cseq = load_le16(body + offset + 4);
        offset += kReliablePrefix;

        Reliability& rel = peer.reliability;
        const auto distance = static_cast<std::int32_t>(rseq - rel.floor);
        if (distance < 0 || rel.above.contains(rseq)) return schedule_ack(peer, true);
        if (distance > static_cast<std::int32_t>(2 * kReliableWindow)) return;

        const bool in_order = distance == 0;
        if (in_order) {
            ++rel.floor;
            while (!rel.above.empty() && *rel.above.begin() == rel.floor) {
                rel.above.erase(rel.above.begin());
                ++rel.floor;
            }
        } else {
            rel.above.insert(rseq);
        }
        if (!rel.any_received || static_cast<std::int32_t>(rseq - rel.largest_received) > 0) {
            rel.any_received = true;
            rel.largest_received = rseq;
            rel.largest_received_at = now_;
        }
        schedule_ack(peer, !in_order);
    }

    std::uint32_t message = reliable ? cseq : 0;
    std::uint16_t index = 0;
    std::uint16_t count = 1;
    if (flags & header_flags::kFragment) {
        if (size < offset + kFragmentPrefix) return;
        message = load_le32(body + offset);
        index = load_le16(body + offset + 4);
        count = load_le16(body + offset + 6);
        offset += kFragmentPrefix;
        if (count == 0 || count > kMaxFragments || index >= count) return;
        if (count > 1 && index + 1 < count && size - offset != kFragmentChunk) return;
    }

    const Byte* chunk = body + offset;
    const std::size_t chunk_size = size - offset;
    const std::uint8_t message_flags = flags & (header_flags::kCompressed | header_flags::kReliable);

    if (flags & header_flags::kPacked) {
        constexpr std::uint8_t kForbidden = header_flags::kFragment | header_flags::kUnordered |
                                            header_flags::kCompressed | header_flags::kSequenced;
        if (!reliable || (flags & kForbidden) != 0) return;
        ChannelRx& rx = peer.reliability.channels[channel];
        const Byte* cursor = chunk;
        const Byte* const end = chunk + chunk_size;
        for (std::uint32_t k = 0; cursor != end && peer.phase == Peer::Phase::Established; ++k) {
            if (end - cursor < 2) return;
            const std::size_t length = load_le16(cursor);
            cursor += 2;
            if (static_cast<std::size_t>(end - cursor) < length) return;
            const auto ahead = static_cast<std::int16_t>(static_cast<std::uint16_t>(cseq + k - rx.next));
            if (ahead == 0) {
                deliver(peer, message_flags, channel, header.sequence, cursor, length);
                ++rx.next;
            } else if (ahead > 0) {
                receive_fragment(rx.ordered[rx.next + static_cast<std::uint32_t>(ahead)], 0, 1, cursor, length,
                                 message_flags, channel, header.sequence);
            }
            cursor += length;
        }
        while (peer.phase == Peer::Phase::Established) {
            const auto next = rx.ordered.find(rx.next);
            if (next == rx.ordered.end() || !next->second.complete()) break;
            Assembly done = std::move(next->second);
            rx.ordered.erase(next);
            ++rx.next;
            deliver(peer, done.flags, channel, done.sequence, done.buffer.data(), done.size);
        }
        return;
    }

    if (reliable) {
        ChannelRx& rx = peer.reliability.channels[channel];
        if (flags & header_flags::kUnordered) {
            if (count == 1) return deliver(peer, message_flags, channel, header.sequence, chunk, chunk_size);
            Assembly& assembly = rx.unordered[cseq];
            receive_fragment(assembly, index, count, chunk, chunk_size, message_flags, channel, header.sequence);
            if (assembly.complete()) {
                Assembly done = std::move(assembly);
                rx.unordered.erase(cseq);
                deliver(peer, done.flags, channel, done.sequence, done.buffer.data(), done.size);
            }
            return;
        }

        const auto ahead = static_cast<std::int16_t>(static_cast<std::uint16_t>(cseq - rx.next));
        if (ahead < 0) return;
        const std::uint32_t ordered_key = rx.next + static_cast<std::uint32_t>(ahead);
        if (ahead == 0 && count == 1) {
            deliver(peer, message_flags, channel, header.sequence, chunk, chunk_size);
            ++rx.next;
        } else {
            Assembly& assembly = rx.ordered[ordered_key];
            receive_fragment(assembly, index, count, chunk, chunk_size, message_flags, channel, header.sequence);
        }
        while (peer.phase == Peer::Phase::Established) {
            const auto next = rx.ordered.find(rx.next);
            if (next == rx.ordered.end() || !next->second.complete()) break;
            Assembly done = std::move(next->second);
            rx.ordered.erase(next);
            ++rx.next;
            deliver(peer, done.flags, channel, done.sequence, done.buffer.data(), done.size);
        }
        return;
    }

    Unreliable& unreliable = peer.unreliable;
    const bool sequenced = (flags & header_flags::kSequenced) != 0;
    const auto stale = [&] {
        return sequenced && unreliable.has_sequenced[channel] &&
               static_cast<std::int32_t>(message - unreliable.last_sequenced[channel]) <= 0;
    };
    const auto accept = [&] {
        if (!sequenced) return;
        unreliable.has_sequenced[channel] = true;
        unreliable.last_sequenced[channel] = message;
        for (auto it = unreliable.assemblies.begin(); it != unreliable.assemblies.end();) {
            const bool older = it->second.channel == channel && (it->second.flags & header_flags::kSequenced) != 0 &&
                               static_cast<std::int32_t>(it->first - message) < 0;
            it = older ? unreliable.assemblies.erase(it) : std::next(it);
        }
    };

    if (stale()) return;
    if (count == 1) {
        accept();
        return deliver(peer, message_flags, channel, header.sequence, chunk, chunk_size);
    }

    auto found = unreliable.assemblies.find(message);
    if (found == unreliable.assemblies.end()) {
        if (unreliable.assemblies.size() >= kMaxAssemblies) {
            const auto oldest = std::min_element(unreliable.assemblies.begin(), unreliable.assemblies.end(),
                                                 [](const auto& a, const auto& b) { return a.second.created < b.second.created; });
            unreliable.assemblies.erase(oldest);
        }
        found = unreliable.assemblies.emplace(message, Assembly{}).first;
    }
    Assembly& assembly = found->second;
    receive_fragment(assembly, index, count, chunk, chunk_size,
                     static_cast<std::uint8_t>(message_flags | (sequenced ? header_flags::kSequenced : 0)), channel,
                     header.sequence);
    if (!assembly.complete()) return;
    Assembly done = std::move(assembly);
    unreliable.assemblies.erase(found);
    if (stale()) return;
    accept();
    deliver(peer, done.flags & message_flags, channel, done.sequence, done.buffer.data(), done.size);
}

void NodeImpl::receive_fragment(Assembly& assembly, std::uint16_t index, std::uint16_t count, const Byte* chunk,
                                std::size_t size, std::uint8_t flags, std::uint8_t channel, std::uint64_t sequence) {
    if (assembly.count == 0) {
        assembly.count = count;
        assembly.flags = flags;
        assembly.channel = channel;
        assembly.sequence = sequence;
        assembly.created = now_;
        assembly.buffer = count == 1 ? datagram_pool_.acquire(size) : pool_.acquire(count * kFragmentChunk);
    }
    if (assembly.count != count || assembly.have[index]) return;
    if (count > 1 && size > kFragmentChunk) return;
    std::memcpy(assembly.buffer.data() + static_cast<std::size_t>(index) * kFragmentChunk, chunk, size);
    assembly.have[index] = true;
    ++assembly.received;
    if (index + 1 == count) assembly.size = static_cast<std::size_t>(index) * kFragmentChunk + size;
    if (count == 1) assembly.size = size;
}

void NodeImpl::expire_assemblies(Peer& peer, Clock::time_point now) {
    auto& assemblies = peer.unreliable.assemblies;
    for (auto it = assemblies.begin(); it != assemblies.end();) {
        it = now - it->second.created > kAssemblyTimeout ? assemblies.erase(it) : std::next(it);
    }
}

// owned, when given, already holds the uncompressed message: it is handed over instead of copied.
void NodeImpl::deliver(Peer& peer, std::uint8_t flags, std::uint8_t channel, std::uint64_t sequence,
                       const Byte* data, std::size_t size, PooledBuffer* owned) {
    Event event;
    event.kind = Event::Kind::Message;
    event.peer = PeerHandle{peer.id};
    event.info.transport = peer.transport;
    event.info.reliable = peer.transport == Transport::Tcp || (flags & header_flags::kReliable) != 0;
    event.info.compressed = (flags & header_flags::kCompressed) != 0;
    event.info.channel = channel;
    event.info.sequence = sequence;

    if (event.info.compressed) {
        if (size < 4) return violation(peer);
        const std::size_t original = load_le32(data);
        if (original > config_.max_message_size) return violation(peer);
        event.data = original <= datagram_pool_.block_size() ? datagram_pool_.acquire(original) : pool_.acquire(original);
        const auto inflated = compression::decompress(BufferView(data + 4, size - 4), MutableBufferView(event.data.data(), original));
        if (!inflated || inflated.value() != original) {
            if (peer.transport == Transport::Tcp) close_peer(peer, Error::DecompressionFailed);
            return;
        }
        event.size = original;
    } else if (owned != nullptr && *owned) {
        event.data = std::move(*owned);
        event.size = size;
    } else {
        event.data = size <= datagram_pool_.block_size() ? datagram_pool_.acquire(size) : pool_.acquire(size);
        if (size != 0) std::memcpy(event.data.data(), data, size);
        event.size = size;
    }
    bump(stats_.messages_delivered);
    emit(std::move(event));
}

bool NodeImpl::compress_gate(Peer& peer) {
    if (peer.compress_skip == 0) return true;
    --peer.compress_skip;
    return false;
}

void NodeImpl::compress_feedback(Peer& peer, bool packed) {
    if (packed) {
        peer.compress_failures = 0;
        return;
    }
    peer.compress_failures = std::min(peer.compress_failures + 1, 6u);
    peer.compress_skip = (1u << peer.compress_failures) - 1;
}

// Thread-safe: touches no node state besides the pools.
std::optional<std::size_t> NodeImpl::compress_message(const MessageSource& source, Byte* out, std::size_t capacity) {
    const std::size_t total = source.size();
    if (total < 5 || capacity < 5) return std::nullopt;

    BufferView input;
    PooledBuffer gathered;
    if (const auto single = source.contiguous()) {
        input = *single;
    } else {
        gathered = total <= datagram_pool_.block_size() ? datagram_pool_.acquire(total) : pool_.acquire(total);
        source.copy(0, total, gathered.data());
        input = BufferView(gathered.data(), total);
    }

    const std::size_t budget = std::min(total - 5, capacity - 4);
    const auto packed = compression::compress(input, MutableBufferView(out + 4, budget));
    if (!packed) return std::nullopt;
    store_le32(out, static_cast<std::uint32_t>(total));
    return 4 + packed.value();
}

// Writes the header of a sealed frame and reserves its nonce. The body is sealed later, possibly unlocked.
std::uint64_t NodeImpl::encode_sealed(Peer& peer, PacketKind kind, std::uint8_t flags, std::uint8_t channel,
                                      Byte* frame, std::size_t body_size) {
    PacketHeader header;
    header.kind = kind;
    header.flags = flags;
    header.channel = channel;
    header.length = static_cast<std::uint32_t>(body_size + kTagSize);
    const std::uint64_t epoch = peer.tx.epoch();
    header.sequence = peer.tx.next_sequence(sequence_units(header.length));
    if (peer.tx.epoch() != epoch) [[unlikely]] bump(stats_.key_updates, peer.tx.epoch() - epoch);
    encode_header(header, frame);
    peer.last_tx = now_;
    return header.sequence;
}

void NodeImpl::send_plain(Peer& peer, PacketKind kind, const Byte* body, std::size_t size) {
    PacketHeader header;
    header.kind = kind;
    header.length = static_cast<std::uint32_t>(size);
    const std::size_t total = kHeaderSize + size;
    peer.handshake_sent_at = Clock::now();
    peer.handshake_retransmits = 0;

    if (peer.transport == Transport::Tcp) {
        TxTicket& ticket = reserve_tx(peer, total);
        Byte* frame = ticket.block->buffer.data() + ticket.begin;
        encode_header(header, frame);
        std::memcpy(frame + kHeaderSize, body, size);
        complete_tx(peer, ticket);
        return;
    }

    encode_header(header, udp_tx_.data());
    std::memcpy(udp_tx_.data() + kHeaderSize, body, size);
    peer.handshake_packet.assign(udp_tx_.begin(), udp_tx_.begin() + static_cast<std::ptrdiff_t>(total));
    transmit_datagram(peer, peer.handshake_packet.data(), total);
    peer.last_handshake_tx = peer.handshake_sent_at;
}

// Small control frames. On TCP they are sealed right away, under the lock, to keep the stream in order.
void NodeImpl::send_sealed(Peer& peer, PacketKind kind, std::uint8_t flags, const Byte* body, std::size_t size) {
    if (peer.transport == Transport::Tcp) {
        TxTicket& ticket = reserve_tx(peer, kHeaderSize + size + kTagSize);
        Byte* frame = ticket.block->buffer.data() + ticket.begin;
        Byte* sealed = frame + kHeaderSize;
        if (size != 0) std::memcpy(sealed, body, size);
        const std::uint64_t sequence = encode_sealed(peer, kind, flags, 0, frame, size);
        peer.tx.seal(sequence, BufferView(frame, kHeaderSize), sealed, size, sealed, sealed + size);
        complete_tx(peer, ticket);
        return;
    }
    Byte* frame = batch_slot(peer, false);
    if (size != 0) std::memcpy(frame + kHeaderSize, body, size);
    batch_commit(peer, kind, flags, 0, size);
}

void NodeImpl::transmit_datagram(Peer& peer, const Byte* data, std::size_t size) {
    std::memcpy(batch_slot(peer, false), data, size);
    batch_stage(peer, size, size, 0, false);
}

}  // namespace zephyr::detail
