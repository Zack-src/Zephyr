#include <algorithm>
#include <cstring>

#include "node_impl.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/pipeline/compression.hpp"

namespace zephyr::detail {

std::uint8_t NodeImpl::accepted_suites() const noexcept {
    std::uint8_t mask = supported_suites(config_.enable_aes_gcm);
    if (config_.security_level == SecurityLevel::Strict) return mask;
    if (config_.allow_authenticated_only) mask |= suite_bit(CipherSuite::AuthOnly);
    if (config_.allow_unprotected) mask |= suite_bit(CipherSuite::None);
    return mask;
}

bool NodeImpl::protection_allowed(Protection protection) const noexcept {
    switch (protection) {
        case Protection::Encrypted: return true;
        case Protection::Authenticated: return config_.security_level != SecurityLevel::Strict && config_.allow_authenticated_only;
        case Protection::None: return config_.security_level != SecurityLevel::Strict && config_.allow_unprotected;
    }
    return false;
}

void NodeImpl::start_handshake(Peer& peer) {
    peer.handshake.emplace(Handshake::Role::Initiator, identity_, suites_for(peer.protection, config_.enable_aes_gcm),
                           peer.psk ? &*peer.psk : node_psk(), peer.key_policy);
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
            // A datagram session cannot renew keys faster than its replay window (see KeyPolicy).
            if (peer.transport == Transport::Udp && peer.handshake->key_policy().shift &&
                *peer.handshake->key_policy().shift < kMinRekeyShift) {
                return close_peer(peer, Error::HandshakeFailed);
            }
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
            peer.tx.init(peer.handshake->keys().send, peer.handshake->suite(), peer.handshake->key_policy());
            peer.rx.init(peer.handshake->keys().receive, peer.handshake->suite(), peer.handshake->key_policy());
            peer.keys_ready = true;
            peer.epoch_started = now;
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
            peer.tx.init(peer.handshake->keys().send, peer.handshake->suite(), peer.handshake->key_policy());
            peer.rx.init(peer.handshake->keys().receive, peer.handshake->suite(), peer.handshake->key_policy());
            peer.keys_ready = true;
            peer.epoch_started = now;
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

    // A stream expects the next sequence, or the first one of the next epoch: the sender rotated by time and skipped the
    // rest of its epoch. Either way the packet must open with the key of its epoch.
    const bool next_epoch_start = stream && header.sequence > peer.rx_expected &&
                                  header.sequence == ((peer.rx_expected >> peer.rx.shift()) + 1) << peer.rx.shift();
    if (stream ? header.sequence != peer.rx_expected && !next_epoch_start : !peer.window.accepts(header.sequence)) {
        return Opened::Violation;
    }

    Byte* body = frame + kHeaderSize;
    const std::size_t size = header.length - kTagSize;
    if (!peer.rx.open(header.sequence, BufferView(frame, kHeaderSize), body, size, body + size,
                      plain != nullptr ? plain : body, stream)) {
        return Opened::Failed;
    }

    if (stream) {
        peer.rx_expected = header.sequence + sequence_units(header.length);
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
            if (stream) return on_data(peer, header, body, size, owned);
            on_packet(peer, header, body, size);
            return;
        case PacketKind::Ack:
            if (stream) return violation(peer);
            on_packet(peer, header, body, size);
            return;
        case PacketKind::Close:
            close_peer(peer, Error::Closed);
            return;
        case PacketKind::ClockRequest:
            if (!stream) record_received(peer, header.sequence);
            return on_clock_request(peer, body, size);
        case PacketKind::ClockReply:
            if (!stream) record_received(peer, header.sequence);
            return on_clock_reply(peer, body, size);
        case PacketKind::PathChallenge:
            if (stream) return violation(peer);
            record_received(peer, header.sequence);
            return on_path_challenge(peer, body, size);
        case PacketKind::PathResponse:
            if (stream) return violation(peer);
            record_received(peer, header.sequence);
            return on_path_response(peer, body, size);
        case PacketKind::MtuProbe:
            if (stream) return violation(peer);
            record_received(peer, header.sequence);
            return on_mtu_probe(peer, body, size);
        case PacketKind::MtuReply:
            if (stream) return violation(peer);
            record_received(peer, header.sequence);
            return on_mtu_reply(peer, body, size);
        case PacketKind::Ping:
        case PacketKind::HandshakeDone:
            // Every packet number goes into the acks, so the ranges stay whole between ack-eliciting packets.
            if (!stream) record_received(peer, header.sequence);
            return;
        default:
            violation(peer);
            return;
    }
}

// TCP: one message per frame, in stream order.
void NodeImpl::on_data(Peer& peer, const PacketHeader& header, Byte* body, std::size_t size, PooledBuffer* owned) {
    if ((header.flags & ~header_flags::kCompressed) != 0) return violation(peer);
    deliver(peer, header.flags, header.channel, header.sequence, body, size, owned);
}

// UDP: the body is a list of frames (see zephyr/pipeline/frames.hpp). A malformed packet is dropped whole, before any
// of its frames is used or its number acknowledged. Its number is recorded before its frames are handled, so the
// packets they make (an ack frees the window, for example) already acknowledge it.
void NodeImpl::on_packet(Peer& peer, const PacketHeader& header, const Byte* body, std::size_t size) {
    // One pass reads the frames; acks are handled before messages (they touch the sending side only).
    bool eliciting = false;
    rx_messages_.clear();
    rx_acks_.clear();
    frames::Reader reader(body, size);
    while (reader.next()) {
        if (reader.kind() == frames::Kind::Ack) {
            rx_acks_.push_back(reader.ack());
            continue;
        }
        if (header.kind != PacketKind::Data) return;
        eliciting |= (reader.message().flags & frames::flags::kReliable) != 0;
        rx_messages_.push_back(reader.message());
    }
    if (reader.failed()) return;

    const bool expected = record_received(peer, header.sequence);
    for (const frames::Ack& ack : rx_acks_) {
        if (peer.phase != Peer::Phase::Established) return;
        on_ack(peer, ack);
    }
    bool duplicate = false;
    for (const frames::Message& message : rx_messages_) {
        if (peer.phase != Peer::Phase::Established) return;
        on_message(peer, message, header.sequence, duplicate);
    }
    // A packet out of order, or a piece received before, asks for an ack at once: the sender may be repairing a loss.
    if (eliciting && peer.phase == Peer::Phase::Established) schedule_ack(peer, !expected || duplicate);
}

namespace {

// Message flags of a frame, as deliver() and MessageInfo know them.
std::uint8_t delivery_flags(std::uint8_t frame_flags) {
    std::uint8_t out = 0;
    if (frame_flags & frames::flags::kCompressed) out |= header_flags::kCompressed;
    if (frame_flags & frames::flags::kReliable) out |= header_flags::kReliable;
    return out;
}

}  // namespace

bool Assembly::tiled() const noexcept {
    if (count <= 1) return true;
    std::uint32_t at = 0;
    for (std::size_t i = 0; i < count; ++i) {
        if (bounds[2 * i] != at) return false;
        at = bounds[2 * i + 1];
    }
    return at == size;
}

// Reliable messages are deduplicated per message, never per packet: a piece may come again in any later packet.
// Ordered ones wait for their turn by channel counter, unordered ones are delivered at once and remembered until the
// floor passes them. sequence is the packet number, reported as MessageInfo::sequence.
void NodeImpl::on_message(Peer& peer, const frames::Message& message, std::uint64_t sequence, bool& duplicate) {
    const std::uint8_t flags = delivery_flags(message.flags);
    const std::uint8_t channel = message.channel;
    const bool fragment = (message.flags & frames::flags::kFragment) != 0;

    if (message.flags & frames::flags::kReliable) {
        ChannelRx& rx = peer.reliability.channel(channel);
        if (message.flags & frames::flags::kUnordered) {
            const std::uint32_t ahead = message.id - rx.unordered_floor;
            if (static_cast<std::int32_t>(ahead) < 0 || rx.unordered_done.contains(message.id)) {
                duplicate = true;
                return;
            }
            if (ahead >= kMaxReceiveAhead) return;
            if (!fragment) {
                deliver(peer, flags, channel, sequence, message.data, message.length);
            } else {
                Assembly& assembly = rx.unordered[message.id];
                if (!receive_piece(assembly, message, message.flags, sequence)) {
                    duplicate = true;
                    return;
                }
                if (!assembly.complete()) return;
                Assembly done = std::move(assembly);
                rx.unordered.erase(message.id);
                if (done.tiled()) deliver(peer, flags, channel, done.sequence, done.buffer.data(), done.size);
            }
            if (message.id == rx.unordered_floor) {
                ++rx.unordered_floor;
                while (!rx.unordered_done.empty() && *rx.unordered_done.begin() == rx.unordered_floor) {
                    rx.unordered_done.erase(rx.unordered_done.begin());
                    ++rx.unordered_floor;
                }
            } else {
                rx.unordered_done.insert(message.id);
            }
            return;
        }

        const std::uint32_t ahead = message.id - rx.next;
        if (static_cast<std::int32_t>(ahead) < 0) {
            duplicate = true;
            return;
        }
        if (ahead >= kMaxReceiveAhead) return;
        if (ahead == 0 && !fragment) {
            deliver(peer, flags, channel, sequence, message.data, message.length);
            ++rx.next;
        } else if (!receive_piece(rx.ordered[message.id], message, message.flags, sequence)) {
            duplicate = true;
            return;
        }
        while (peer.phase == Peer::Phase::Established) {
            const auto next = rx.ordered.find(rx.next);
            if (next == rx.ordered.end() || !next->second.complete()) break;
            Assembly done = std::move(next->second);
            rx.ordered.erase(next);
            ++rx.next;
            if (done.tiled()) {
                deliver(peer, delivery_flags(done.flags), channel, done.sequence, done.buffer.data(), done.size);
            }
        }
        return;
    }

    Unreliable& unreliable = peer.unreliable;
    const bool sequenced = (message.flags & frames::flags::kSequenced) != 0;
    const std::uint32_t id = message.id;
    const auto stale = [&] {
        return sequenced && unreliable.has_sequenced[channel] &&
               static_cast<std::int32_t>(id - unreliable.last_sequenced[channel]) <= 0;
    };
    const auto accept = [&] {
        if (!sequenced) return;
        unreliable.has_sequenced[channel] = true;
        unreliable.last_sequenced[channel] = id;
        for (auto it = unreliable.assemblies.begin(); it != unreliable.assemblies.end();) {
            const bool older = it->second.channel == channel && (it->second.flags & frames::flags::kSequenced) != 0 &&
                               static_cast<std::int32_t>(it->first - id) < 0;
            it = older ? unreliable.assemblies.erase(it) : std::next(it);
        }
    };

    if (stale()) return;
    if (!fragment) {
        accept();
        return deliver(peer, flags, channel, sequence, message.data, message.length);
    }

    auto found = unreliable.assemblies.find(id);
    if (found == unreliable.assemblies.end()) {
        if (unreliable.assemblies.size() >= kMaxAssemblies) {
            const auto oldest = std::min_element(unreliable.assemblies.begin(), unreliable.assemblies.end(),
                                                 [](const auto& a, const auto& b) { return a.second.created < b.second.created; });
            unreliable.assemblies.erase(oldest);
        }
        found = unreliable.assemblies.emplace(id, Assembly{}).first;
    }
    Assembly& assembly = found->second;
    if (!receive_piece(assembly, message, message.flags, sequence) || !assembly.complete()) return;
    Assembly done = std::move(assembly);
    unreliable.assemblies.erase(found);
    if (stale()) return;
    accept();
    if (done.tiled()) deliver(peer, flags, channel, done.sequence, done.buffer.data(), done.size);
}

bool NodeImpl::receive_piece(Assembly& assembly, const frames::Message& message, std::uint8_t flags,
                             std::uint64_t sequence) {
    const bool fragment = (message.flags & frames::flags::kFragment) != 0;
    const std::uint16_t count = fragment ? message.count : 1;
    const std::uint16_t index = fragment ? message.index : 0;
    const std::size_t offset = fragment ? message.offset : 0;
    if (assembly.count == 0) {
        assembly.count = count;
        assembly.flags = flags;
        assembly.channel = message.channel;
        assembly.sequence = sequence;
        assembly.created = now_;
        assembly.capacity = count == 1 ? message.length : count * kFullPiece;
        assembly.buffer = assembly.capacity <= datagram_pool_.block_size() ? datagram_pool_.acquire(assembly.capacity)
                                                                           : pool_.acquire(assembly.capacity);
        if (count > 1) assembly.bounds.assign(2 * static_cast<std::size_t>(count), 0);
    }
    if (assembly.count != count || assembly.have[index]) return false;
    if ((count == 1 && offset != 0) || offset + message.length > assembly.capacity) return false;
    if (count > 1 && message.length > kFullPiece) return false;
    if (message.length != 0) std::memcpy(assembly.buffer.data() + offset, message.data, message.length);
    assembly.have[index] = true;
    ++assembly.received;
    if (count > 1) {
        assembly.bounds[2 * static_cast<std::size_t>(index)] = static_cast<std::uint32_t>(offset);
        assembly.bounds[2 * static_cast<std::size_t>(index) + 1] = static_cast<std::uint32_t>(offset + message.length);
    }
    if (index + 1 == count) assembly.size = offset + message.length;
    return true;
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
    // Rotation by time: after the interval, the first packet starts a new epoch (the old key is wiped at once).
    if (peer.rekey_every.count() > 0 && now_ - peer.epoch_started >= peer.rekey_every) [[unlikely]] peer.tx.rotate();
    header.sequence = peer.tx.next_sequence(sequence_units(header.length));
    if (peer.tx.epoch() != epoch) [[unlikely]] {
        bump(stats_.key_updates, peer.tx.epoch() - epoch);
        peer.epoch_started = now_;
    }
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
    // UDP: a packet of its own, after the open packet, so it never overtakes the frames written before it.
    close_packet(peer);
    Byte* frame = reserve_slot(peer);
    if (size != 0) std::memcpy(frame + kHeaderSize, body, size);
    const std::uint64_t sequence = encode_sealed(peer, kind, flags, 0, frame, size);
    batch_stage(peer, kHeaderSize + size + kTagSize, size, sequence, true);
}

void NodeImpl::transmit_datagram(Peer& peer, const Byte* data, std::size_t size) {
    close_packet(peer);
    std::memcpy(reserve_slot(peer), data, size);
    batch_stage(peer, size, size, 0, false);
}

}  // namespace zephyr::detail
