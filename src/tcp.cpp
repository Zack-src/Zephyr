#include <algorithm>
#include <cstring>

#include "node_impl.hpp"

namespace zephyr::detail {

void NodeImpl::accept_tcp() {
    for (int i = 0; i < 32; ++i) {
        auto accepted = net::accept(listener_);
        if (!accepted) return;
        if (pending_handshakes() >= config_.max_pending_handshakes) continue;

        net::Socket socket = std::move(accepted.value().socket);
        if (!net::set_nonblocking(socket) || !net::set_nodelay(socket)) continue;

        Peer& peer = create_peer(Transport::Tcp, accepted.value().remote, false);
        peer.socket = std::move(socket);
        peer.phase = Peer::Phase::Handshaking;
        peer.handshake.emplace(Handshake::Role::Responder, identity_);
    }
}

void NodeImpl::service_tcp(Peer& peer, short events) {
    if (peer.phase == Peer::Phase::Closing || events == 0) return;

    if (peer.phase == Peer::Phase::Connecting) {
        if ((events & (POLLOUT | POLLERR | POLLHUP)) == 0) return;
        if (net::pending_error(peer.socket) != 0) return close_peer(peer, Error::ConnectFailed);
        peer.phase = Peer::Phase::Handshaking;
        start_handshake(peer);
        return;
    }

    if ((events & (POLLIN | POLLERR | POLLHUP)) != 0) read_tcp(peer);
    if (peer.phase != Peer::Phase::Closing && (events & POLLOUT) != 0) flush_tcp(peer);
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
        if (result.status == net::IoStatus::Closed) return close_peer(peer, Error::Closed);
        if (result.status == net::IoStatus::Failed) return close_peer(peer, Error::SocketFailure);

        peer.rx_end += result.bytes;
        peer.last_rx = Clock::now();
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
        if (!header || header->length > config_.max_message_size + kFrameOverhead) {
            return close_peer(peer, Error::ProtocolViolation);
        }

        const std::size_t total = kHeaderSize + header->length;
        if (available < total) {
            peer.rx_need = total;
            break;
        }
        peer.rx_need = 0;
        dispatch(peer, frame, *header);
        peer.rx_begin += total;
    }
    if (peer.rx_begin == peer.rx_end) peer.rx_begin = peer.rx_end = 0;
}

Byte* NodeImpl::reserve_tx(Peer& peer, std::size_t size) {
    if (peer.tx_queue.empty() || peer.tx_queue.back().buffer.capacity() - peer.tx_queue.back().used < size) {
        TxBlock block;
        block.buffer = pool_.acquire(size);
        peer.tx_queue.push_back(std::move(block));
    }
    TxBlock& tail = peer.tx_queue.back();
    return tail.buffer.data() + tail.used;
}

void NodeImpl::commit_tx(Peer& peer, std::size_t size) {
    peer.tx_queue.back().used += size;
    peer.queued_bytes += size;
}

void NodeImpl::flush_tcp(Peer& peer, bool final_attempt) {
    while (final_attempt || peer.phase == Peer::Phase::Handshaking || peer.phase == Peer::Phase::Established) {
        while (!peer.tx_queue.empty() && peer.tx_queue.front().sent == peer.tx_queue.front().used) {
            peer.tx_queue.pop_front();
        }
        if (peer.tx_queue.empty() || !peer.socket.valid()) return;

        std::array<BufferView, kMaxGather> parts;
        std::size_t count = 0;
        std::size_t offered = 0;
        for (const TxBlock& block : peer.tx_queue) {
            if (count == kMaxGather) break;
            if (block.used == block.sent) continue;
            parts[count] = BufferView(block.buffer.data() + block.sent, block.used - block.sent);
            offered += parts[count].size();
            ++count;
        }

        const auto result = net::sendv(peer.socket, std::span<const BufferView>(parts.data(), count));
        if (result.status == net::IoStatus::WouldBlock) return;
        if (result.status != net::IoStatus::Ok) {
            if (!final_attempt) close_peer(peer, Error::SocketFailure);
            return;
        }

        std::size_t remaining = result.bytes;
        peer.queued_bytes -= std::min(peer.queued_bytes, remaining);
        while (remaining > 0 && !peer.tx_queue.empty()) {
            TxBlock& front = peer.tx_queue.front();
            const std::size_t available = front.used - front.sent;
            if (remaining >= available) {
                remaining -= available;
                peer.tx_queue.pop_front();
            } else {
                front.sent += remaining;
                remaining = 0;
            }
        }
        if (result.bytes < offered) return;
    }
}

Result<void> NodeImpl::send_tcp(Peer& peer, std::span<const BufferView> parts, SendFlags flags) {
    std::size_t total = 0;
    for (const BufferView part : parts) total += part.size();
    if (total > config_.max_message_size) return Error::MessageTooLarge;

    const std::size_t bound = kHeaderSize + total + kTagSize;
    if (peer.queued_bytes + bound > config_.max_send_queue_bytes) return Error::WouldBlock;

    const bool idle = peer.queued_bytes == 0;
    Byte* frame = reserve_tx(peer, bound);
    const auto built = build_inner(peer, parts, flags, frame + kHeaderSize, total);
    if (!built) return built.error();

    const std::size_t size = seal_in_place(peer, PacketKind::Data, built->flags, 0, frame, built->size);
    commit_tx(peer, size);

    if (has_flag(flags, SendFlags::LowLatency)) {
        flush_tcp(peer);
        return {};
    }
    if (has_flag(flags, SendFlags::Deferred)) {
        if (!on_loop_thread()) wake();
        return {};
    }
    const auto now = Clock::now();
    if (idle && now - peer.last_direct_flush >= kDirectFlushSpacing) {
        peer.last_direct_flush = now;
        flush_tcp(peer);
    } else if (!on_loop_thread()) {
        wake();
    }
    return {};
}

}  // namespace zephyr::detail
