// Path MTU discovery (roadmap B5), UDP.
//
// A session starts with datagrams of NodeConfig::min_datagram bytes (1200: every path carries them) and looks for the
// largest size the path carries, up to NodeConfig::max_datagram. A probe is a sealed packet (PacketKind::MtuProbe) padded
// to the size being tried; the peer answers with the size it received (PacketKind::MtuReply). The sockets forbid
// fragmentation (net::set_dont_fragment), so a datagram larger than the path is dropped, not split into pieces that
// would hide the limit. The first size tried is the largest one allowed; when it does not come back after two tries the
// search halves the gap between the largest size that went through and the smallest that failed, down to 8 bytes.
//
// Probes are not ack-eliciting and not reliable: a lost one is just sent again, and it takes no part in the loss and
// congestion machinery. The session size only grows, so a piece already cut for the packets of the session never has to
// be cut again.

#include <algorithm>
#include <chrono>
#include <vector>

#include "node_impl.hpp"
#include "zephyr/core/endian.hpp"

namespace zephyr::detail {

namespace {

constexpr std::uint32_t kStopGap = 8;  // the search stops when the sizes still to try are this close
constexpr unsigned kTries = 2;         // a size is given up on after this many probes without a reply

}  // namespace

std::size_t NodeImpl::full_piece(const Peer& peer) const noexcept {
    const std::size_t limit = payload_limit(peer);
    return limit - frames::message_overhead(frames::flags::kReliable | frames::flags::kFragment, limit);
}

// Called when a UDP session is established (mutex_ held).
void NodeImpl::init_mtu(Peer& peer) {
    if (peer.transport != Transport::Udp) return;
    const std::size_t largest = std::clamp<std::size_t>(config_.max_datagram, 576, kMaxDatagram);
    bool relayed = false;
    {
        std::lock_guard lock(relay_mutex_);
        relayed = relay_ && relay_->is_route(peer.remote);
    }
    // Through a relay the route to the node is loopback, which carries anything: a probe would prove nothing about the
    // path to the relay, so such a session keeps the size it always had.
    if (!config_.mtu_discovery || relayed) {
        peer.mtu.store(static_cast<std::uint32_t>(std::min(kLegacyDatagram, largest)), std::memory_order_relaxed);
        peer.mtu_search = {};
        return;
    }
    const std::size_t base = std::clamp<std::size_t>(config_.min_datagram, 576, largest);
    // An IPv6 header is 20 bytes longer than an IPv4 one: the same Ethernet frame carries 20 bytes less.
    const std::size_t top = peer.remote.v6 ? std::min<std::size_t>(largest, 1452) : largest;
    peer.mtu.store(static_cast<std::uint32_t>(base), std::memory_order_relaxed);
    Peer::MtuSearch& search = peer.mtu_search;
    search = {};
    search.low = static_cast<std::uint32_t>(base);
    search.high = static_cast<std::uint32_t>(top) + 1;
    search.active = search.high - 1 > search.low;
    search.next = now() + 10ms;
}

namespace {

// The size to try next: the top first, then the middle of what is left.
std::uint32_t candidate(const Peer::MtuSearch& search, bool tried_top) {
    if (!tried_top) return search.high - 1;
    return search.low + (search.high - search.low) / 2;
}

}  // namespace

Clock::time_point NodeImpl::mtu_deadline(const Peer& peer) const {
    const Peer::MtuSearch& search = peer.mtu_search;
    if (!search.active) return Clock::time_point::max();
    if (search.probing == 0) return search.next;
    const Reliability& rel = peer.reliability;
    const auto wait = std::max<Clock::duration>(150ms, rel.has_rtt ? 3 * rel.srtt : Clock::duration(0));
    return search.sent + wait;
}

void NodeImpl::send_mtu_probe(Peer& peer, Clock::time_point now) {
    Peer::MtuSearch& search = peer.mtu_search;
    // search.high is the first size known to fail, or past the top while the top has not been tried.
    const bool tried_top = search.tried_top;
    const std::uint32_t size = candidate(search, tried_top);
    if (search.probing != size) {
        search.probing = size;
        search.attempts = 0;
    }
    ++search.attempts;
    search.id = next_mtu_id_++;
    search.sent = now;
    std::vector<Byte> body(size - kHeaderSize - kTagSize, 0);
    store_le32(body.data(), search.id);
    send_sealed(peer, PacketKind::MtuProbe, 0, body.data(), body.size());
    bump(stats_.mtu_probes);
}

void NodeImpl::mtu_tick(Peer& peer, Clock::time_point now) {
    Peer::MtuSearch& search = peer.mtu_search;
    if (!search.active) return;
    if (search.probing == 0) {
        if (now < search.next) return;
        send_mtu_probe(peer, now);
        return;
    }
    if (now < mtu_deadline(peer)) return;
    if (search.attempts < kTries) {
        send_mtu_probe(peer, now);  // the same size again
        return;
    }
    // Two probes of this size without a reply: the path does not carry it.
    search.high = search.probing;
    search.probing = 0;
    search.attempts = 0;
    search.tried_top = true;
    search.next = now;
    if (search.high - search.low <= kStopGap) search.active = false;
}

void NodeImpl::on_mtu_probe(Peer& peer, const Byte* body, std::size_t size) {
    if (size < 4) return violation(peer);
    // The datagram that carried it, counted from the sizes we know: header, body, tag.
    const std::uint32_t received = static_cast<std::uint32_t>(kHeaderSize + size + kTagSize);
    std::array<Byte, 6> reply{};
    std::memcpy(reply.data(), body, 4);
    store_le16(reply.data() + 4, static_cast<std::uint16_t>(received));
    send_sealed(peer, PacketKind::MtuReply, 0, reply.data(), reply.size());
}

void NodeImpl::on_mtu_reply(Peer& peer, const Byte* body, std::size_t size) {
    if (size != 6) return violation(peer);
    Peer::MtuSearch& search = peer.mtu_search;
    if (!search.active || search.probing == 0 || load_le32(body) != search.id || load_le16(body + 4) != search.probing) {
        return;  // late, or for a size already given up on
    }
    peer.mtu.store(search.probing, std::memory_order_relaxed);
    search.low = search.probing;
    const bool reached_top = search.probing == search.high - 1;
    search.probing = 0;
    search.attempts = 0;
    search.next = now();
    if (reached_top || search.high - search.low <= kStopGap) search.active = false;
}

}  // namespace zephyr::detail
