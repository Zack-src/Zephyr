#include <algorithm>
#include <cstring>

#include "node_impl.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/pipeline/compression.hpp"

namespace zephyr::detail {

void NodeImpl::accept_tcp() {
    for (int i = 0; i < 32; ++i) {
        auto accepted = net::accept(listener_);
        if (!accepted) return;
        const std::size_t pending = pending_handshakes();
        if (pending >= config_.max_pending_handshakes) continue;
        if (handshakes_crowded(pending) && !source_has_room(accepted.value().remote)) continue;

        net::Socket socket = std::move(accepted.value().socket);
        if (!net::set_nonblocking(socket) || !net::set_nodelay(socket)) continue;

        Peer& peer = create_peer(Transport::Tcp, accepted.value().remote, false);
        peer.socket = std::move(socket);
        peer.address_proven = true;
        peer.phase = Peer::Phase::Handshaking;
        start_responder(peer);
    }
}

// Loop thread, without the lock.
void NodeImpl::service_tcp(Peer& peer, short events) {
    if (peer.phase == Peer::Phase::Closing || events == 0) return;

    if (peer.phase == Peer::Phase::Connecting) {
        if ((events & (POLLOUT | POLLERR | POLLHUP)) == 0) return;
        {
            std::lock_guard lock(mutex_);
            Scope scope(*this, loop_outbox_);
            if (peer.phase == Peer::Phase::Connecting) {
                if (net::pending_error(peer.socket) != 0) {
                    close_peer(peer, Error::ConnectFailed);
                } else {
                    peer.phase = Peer::Phase::Handshaking;
                    start_handshake(peer);
                    request_flush(peer);
                }
            }
        }
        execute(loop_outbox_);
        return;
    }

    if ((events & (POLLIN | POLLERR | POLLHUP)) != 0) read_tcp(peer);
    if (peer.phase != Peer::Phase::Closing && (events & POLLOUT) != 0) drive_flush(peer, loop_outbox_);
    execute(loop_outbox_);
}

void NodeImpl::ensure_rx_space(Peer& peer) {
    const std::size_t pending = peer.rx_end - peer.rx_begin;
    const std::size_t wanted = std::max(peer.rx_need, pending + 4096);
    if (peer.rx_begin + wanted <= peer.rx_buffer.capacity()) return;

    if (peer.rx_begin > 0) {
        std::memmove(peer.rx_buffer.data(), peer.rx_buffer.data() + peer.rx_begin, pending);
        peer.rx_begin = 0;
        peer.rx_end = pending;
    }
    if (wanted > peer.rx_buffer.capacity()) {
        PooledBuffer larger = pool_.acquire(wanted);
        std::memcpy(larger.data(), peer.rx_buffer.data(), pending);
        peer.rx_buffer = std::move(larger);
    }
}

void NodeImpl::read_tcp(Peer& peer) {
    for (int i = 0; i < 4 && peer.phase != Peer::Phase::Closing; ++i) {
        ensure_rx_space(peer);
        const std::size_t room = peer.rx_buffer.capacity() - peer.rx_end;
        const auto result = net::recv(peer.socket, peer.rx_buffer.data() + peer.rx_end, room);
        if (result.status == net::IoStatus::WouldBlock) return;
        if (result.status != net::IoStatus::Ok) {
            std::lock_guard lock(mutex_);
            Scope scope(*this, loop_outbox_);
            close_peer(peer, result.status == net::IoStatus::Closed ? Error::Closed : Error::SocketFailure);
            return;
        }

        peer.rx_end += result.bytes;
        process_frames(peer);
        if (result.bytes < room) return;
    }
}

void NodeImpl::process_frames(Peer& peer) {
    while (peer.phase != Peer::Phase::Closing) {
        const std::size_t available = peer.rx_end - peer.rx_begin;
        if (available < kHeaderSize) break;

        Byte* frame = peer.rx_buffer.data() + peer.rx_begin;
        const auto header = decode_header(BufferView(frame, kHeaderSize));
        // Before the session has keys, the only frames are handshake frames: cap the length at kHandshakeMaxBody so a
        // pre-auth peer cannot make ensure_rx_space allocate up to max_message_size (a cheap memory-exhaustion vector).
        const std::size_t limit = peer.keys_ready ? config_.max_message_size + kFrameOverhead : kHandshakeMaxBody;
        if (!header || header->length > limit) {
            std::lock_guard lock(mutex_);
            Scope scope(*this, loop_outbox_);
            return close_peer(peer, Error::ProtocolViolation);
        }

        const std::size_t total = kHeaderSize + header->length;
        if (available < total) {
            peer.rx_need = total;
            break;
        }
        peer.rx_need = 0;
        handle_frame(peer, frame, *header);
        peer.rx_begin += total;
    }
    if (peer.rx_begin == peer.rx_end) peer.rx_begin = peer.rx_end = 0;
}

// Opens the frame without the lock. Plain data is decrypted straight into the buffer handed to the application.
void NodeImpl::handle_frame(Peer& peer, Byte* frame, const PacketHeader& header) {
    switch (header.kind) {
        case PacketKind::HandshakeInit:
        case PacketKind::HandshakeResponse:
        case PacketKind::HandshakeFinish:
        case PacketKind::ResumeInit:
        case PacketKind::ResumeResponse: {
            std::lock_guard lock(mutex_);
            Scope scope(*this, loop_outbox_);
            if (header.length > kHandshakeMaxBody) return violation(peer);
            on_handshake(peer, header, frame + kHeaderSize);
            return;
        }
        default:
            break;
    }

    PooledBuffer owned;
    const std::size_t size = header.length >= kTagSize ? header.length - kTagSize : 0;
    if (header.kind == PacketKind::Data && header.flags == 0 && size != 0 && peer.keys_ready) {
        owned = size <= datagram_pool_.block_size() ? datagram_pool_.acquire(size) : pool_.acquire(size);
    }
    const Opened opened = open_sealed(peer, header, frame, owned ? owned.data() : nullptr);
    rx_inflated_ = {};
    if (opened == Opened::Ok && header.kind == PacketKind::Data && header.flags == header_flags::kCompressed && size >= 4) {
        // Before the lock: a thread calling send() does not wait for a large message to be inflated.
        const Byte* body = frame + kHeaderSize;
        const std::size_t original = load_le32(body);
        if (original <= config_.max_message_size && compression::plausible(size - 4, original)) {
            owned = original <= datagram_pool_.block_size() ? datagram_pool_.acquire(original) : pool_.acquire(original);
            const auto inflated = compression::decompress(BufferView(body + 4, size - 4), MutableBufferView(owned.data(), original));
            const bool ok = inflated && inflated.value() == original;
            rx_inflated_ = {ok ? Inflated::State::Ok : Inflated::State::Failed, original};
        }
    }
    std::lock_guard lock(mutex_);
    Scope scope(*this, loop_outbox_);
    on_opened(peer, header, opened, owned ? owned.data() : frame + kHeaderSize, owned ? &owned : nullptr);
}

TxTicket& NodeImpl::reserve_tx(Peer& peer, std::size_t size) {
    if (peer.tx_queue.empty() || peer.tx_queue.back().buffer.capacity() - peer.tx_queue.back().used < size) {
        TxBlock block;
        block.buffer = pool_.acquire(size);
        peer.tx_queue.push_back(std::move(block));
    }
    TxBlock& tail = peer.tx_queue.back();
    peer.tx_tickets.push_back(TxTicket{&tail, tail.used, tail.used + size, false});
    tail.used += size;
    peer.queued_bytes += size;
    return peer.tx_tickets.back();
}

// Frames become writable in reservation order, whatever order their senders finish sealing in.
void NodeImpl::complete_tx(Peer& peer, TxTicket& ticket) {
    ticket.done = true;
    while (!peer.tx_tickets.empty() && peer.tx_tickets.front().done) {
        const TxTicket& front = peer.tx_tickets.front();
        front.block->ready = front.end;
        peer.ready_bytes += front.end - front.begin;
        peer.tx_tickets.pop_front();
    }
}

void NodeImpl::request_flush(Peer& peer) {
    if (Context* c = context()) c->outbox->flushes.push_back(peer.shared_from_this());
}

void NodeImpl::consume_tx(Peer& peer, std::size_t bytes) {
    peer.queued_bytes -= std::min(peer.queued_bytes, bytes);
    peer.ready_bytes -= std::min(peer.ready_bytes, bytes);
    while (!peer.tx_queue.empty()) {
        TxBlock& front = peer.tx_queue.front();
        const std::size_t take = std::min(bytes, front.ready - front.sent);
        front.sent += take;
        bytes -= take;
        if (front.sent != front.used) break;
        peer.tx_queue.pop_front();
    }
}

// Writes the sealed part of the queue, without the lock. One thread at a time owns the socket for writing; a
// thread that finds it owned leaves, and the owner picks up its frames before letting go.
void NodeImpl::drive_flush(Peer& peer, Outbox& box) {
    std::array<BufferView, kMaxGather> parts;
    std::size_t offered = 0;
    net::IoResult result;
    bool owner = false;
    for (;;) {
        std::size_t count = 0;
        {
            std::lock_guard lock(mutex_);
            Scope scope(*this, box);
            if (owner) {
                if (result.status == net::IoStatus::Ok) consume_tx(peer, result.bytes);
                if (result.status != net::IoStatus::Ok || result.bytes < offered) {
                    peer.flushing = false;
                    if (result.status == net::IoStatus::Failed) {
                        if (!peer.final_flush) close_peer(peer, Error::SocketFailure);
                    } else if (!on_loop_thread()) {
                        // The socket is full: the loop may be polling without POLLOUT for this peer.
                        wake();
                    }
                    return;
                }
            } else {
                if (peer.flushing) return;
                peer.flushing = true;
                owner = true;
            }

            const Peer::Phase phase = peer.phase;
            const bool writable = phase == Peer::Phase::Handshaking || phase == Peer::Phase::Established ||
                                  (phase == Peer::Phase::Closing && peer.final_flush);
            offered = 0;
            if (writable && peer.socket.valid()) {
                for (const TxBlock& block : peer.tx_queue) {
                    if (count == kMaxGather) break;
                    if (block.ready > block.sent) {
                        parts[count] = BufferView(block.buffer.data() + block.sent, block.ready - block.sent);
                        offered += parts[count].size();
                        ++count;
                    }
                    if (block.ready < block.used) break;
                }
            }
            if (count == 0) {
                peer.flushing = false;
                return;
            }
        }
        result = net::sendv(peer.socket, std::span<const BufferView>(parts.data(), count));
    }
}

// Under the lock: reserves the frame and its nonce. finish_tcp() seals it once the lock is released.
Result<void> NodeImpl::stage_tcp(Peer& peer, const MessageSource& source, bool compressed, std::uint8_t channel,
                                  TcpSend& out) {
    const std::size_t size = source.size();
    const std::size_t total = kHeaderSize + size + kTagSize;
    if (peer.queued_bytes + total > config_.max_send_queue_bytes) return Error::WouldBlock;

    out.idle = peer.queued_bytes == 0;
    out.ticket = &reserve_tx(peer, total);
    out.frame = out.ticket->block->buffer.data() + out.ticket->begin;
    out.size = size;
    out.sequence = encode_sealed(peer, PacketKind::Data, compressed ? header_flags::kCompressed : 0, channel, out.frame, size);
    out.keys = peer.tx.keys_for(out.sequence);
    out.peer = peer.shared_from_this();
    return {};
}

void NodeImpl::finish_tcp(TcpSend& job, const MessageSource& source, SendFlags flags, Outbox& box) {
    Peer& peer = *job.peer;
    Byte* body = job.frame + kHeaderSize;
    const BufferView header(job.frame, kHeaderSize);
    if (const auto single = source.contiguous(); single && single->data() != nullptr) {
        job.keys.seal(job.sequence, header, single->data(), job.size, body, body + job.size);
    } else {
        source.copy(0, job.size, body);
        job.keys.seal(job.sequence, header, body, job.size, body, body + job.size);
    }

    std::lock_guard lock(mutex_);
    Scope scope(*this, box);
    complete_tx(peer, *job.ticket);
    if (peer.phase == Peer::Phase::Closing && !peer.final_flush) return;
    if (has_flag(flags, SendFlags::LowLatency)) {
        request_flush(peer);
    } else if (has_flag(flags, SendFlags::Deferred)) {
        if (!on_loop_thread()) wake();
    } else if (job.idle && now() - peer.last_direct_flush >= kDirectFlushSpacing) {
        peer.last_direct_flush = now();
        request_flush(peer);
    } else if (!on_loop_thread()) {
        wake();
    }
}

}  // namespace zephyr::detail
