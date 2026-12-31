#include <algorithm>
#include <cstring>

#include "node_impl.hpp"
#include "zephyr/core/endian.hpp"
#include "zephyr/pipeline/compression.hpp"

namespace zephyr::detail {

std::uint8_t NodeImpl::accepted_suites() const noexcept {
    std::uint8_t mask = supported_suites(config_.enable_aes_gcm, config_.enable_aegis);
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
    peer.resumption.reset();
    if (start_resumption(peer)) return;
    const std::array<Byte, 32>* psk = peer.psk ? &*peer.psk : node_psk();
    std::uint8_t offer = suites_for(peer.protection, config_.enable_aes_gcm, config_.enable_aegis);
    if (config_.session_resumption && peer.protection == Protection::Encrypted && psk == nullptr) {
        offer |= Handshake::kTicketFlag;
    }
    peer.handshake.emplace(Handshake::Role::Initiator, identity_, offer, psk, peer.key_policy);
    if (peer.group != 0 && peer.transport == Transport::Udp) {
        for (const auto& [id, other] : peers_) {
            if (id == peer.id || other->group != peer.group || !other->initiator || !other->handshake) continue;
            peer.handshake->share_ephemeral(*other->handshake);
            break;
        }
    }
    const auto init = peer.handshake->init(peer.cookie);
    send_plain(peer, PacketKind::HandshakeInit, init.data(), init.size());
}

// The suites this end accepts when it answers: those of the connection asked for, or whatever the node allows.
std::uint8_t NodeImpl::responder_suites(const Peer& peer) const noexcept {
    return peer.wanted ? suites_for(peer.protection, config_.enable_aes_gcm, config_.enable_aegis) : accepted_suites();
}

void NodeImpl::start_responder(Peer& peer) {
    peer.handshake.emplace(Handshake::Role::Responder, identity_, responder_suites(peer), key_of(peer));
    peer.handshake_packet.clear();
}

bool NodeImpl::start_resumption(Peer& peer) {
    if (!config_.session_resumption || peer.protection != Protection::Encrypted || peer.psk || node_psk() != nullptr ||
        peer.punch || peer.group != 0) {
        return false;
    }
    const auto found = held_tickets_.find({peer.remote, peer.transport});
    if (found == held_tickets_.end()) return false;
    const HeldTicket held = found->second;
    held_tickets_.erase(found);  // good once, whatever comes of it
    if (!is_trusted(peer, held.responder)) return false;
    peer.identity = held.responder;
    peer.handshake.reset();
    peer.resumption = std::make_unique<Resumption>(held.secret, held.ticket,
                                                   supported_suites(config_.enable_aes_gcm, config_.enable_aegis),
                                                   peer.key_policy);
    const auto& init = peer.resumption->init();
    send_plain(peer, PacketKind::ResumeInit, init.data(), init.size());
    return true;
}

void NodeImpl::install_resumed_keys(Peer& peer) {
    const Resumption& resumption = *peer.resumption;
    peer.tx.init(resumption.keys().send, resumption.suite(), resumption.key_policy());
    peer.rx().keys.init(resumption.keys().receive, resumption.suite(), resumption.key_policy());
    peer.resumption_secret = resumption.next_secret();
    peer.keys_ready = true;
    peer.resumed = true;
    peer.epoch_started = peer.fresh.started = Clock::now();
}

void NodeImpl::on_resume_init(Peer& peer, BufferView body) {
    if (peer.initiator || body.size() != Resumption::kInitSize) return violation(peer);
    if (peer.phase != Peer::Phase::Handshaking) return violation(peer);
    if (peer.resumption) {
        // Our answer was lost: the same one again. Anything else on this attempt is not the initiator we answered.
        if (std::memcmp(body.data(), peer.resumption->init().data(), body.size()) == 0 &&
            peer.transport == Transport::Udp && !peer.handshake_packet.empty()) {
            transmit_datagram(peer, peer.handshake_packet.data(), peer.handshake_packet.size());
            ++peer.handshake_retransmits;
        } else {
            violation(peer);
        }
        return;
    }
    if (!peer.handshake || peer.handshake->has_remote_ephemeral()) return violation(peer);

    const auto refuse = [&] {
        std::array<Byte, 32> ephemeral{};
        std::memcpy(ephemeral.data(), body.data(), ephemeral.size());
        const auto echo = Handshake::echo_of(ephemeral);
        send_plain(peer, PacketKind::ResumeResponse, echo.data(), echo.size());
        // Nothing to repeat: the initiator goes on with a full handshake, on this same peer.
        peer.handshake_packet.clear();
    };
    if (!config_.session_resumption || node_psk() != nullptr) return refuse();
    const auto now = Clock::now();
    const auto contents = ticket_keeper_.read(Resumption::ticket_of(body.data()), now);
    if (!contents) return refuse();
    auto resumption = std::make_unique<Resumption>(contents->secret);
    if (!resumption->authentic(body) || !ticket_keeper_.spend(*contents, now)) return refuse();
    const auto response = resumption->respond(body, accepted_suites());
    if (!response) return refuse();
    if (peer.transport == Transport::Udp && resumption->key_policy().shift &&
        *resumption->key_policy().shift < kMinRekeyShift) {
        return close_peer(peer, Error::HandshakeFailed);
    }
    if (!is_trusted(peer, contents->initiator)) return close_peer(peer, Error::UntrustedPeer);
    peer.identity = contents->initiator;
    peer.resumption = std::move(resumption);
    peer.handshake.reset();
    peer.wants_ticket = true;
    install_resumed_keys(peer);
    // Established by the initiator's first packet that opens (on_opened): the init alone could be a replay.
    send_plain(peer, PacketKind::ResumeResponse, response->data(), response->size());
}

void NodeImpl::on_resume_response(Peer& peer, BufferView body) {
    if (!peer.initiator) return violation(peer);
    if (!peer.resumption) {
        if (peer.transport == Transport::Tcp) violation(peer);  // UDP: a late copy of a refusal already acted on
        return;
    }
    if (peer.keys_ready) {
        // The responder repeats its answer until it hears from us under the new keys.
        if (peer.transport == Transport::Udp && peer.phase == Peer::Phase::Established) {
            send_sealed(peer, PacketKind::Ping, 0, nullptr, 0);
        }
        return;
    }
    if (!peer.resumption->answered_by(body)) return violation(peer);  // UDP: not from our responder, ignored
    if (body.size() == Resumption::kRefusalSize) return start_handshake(peer);  // the full handshake
    if (peer.handshake_retransmits == 0) peer.handshake_rtt = Clock::now() - peer.handshake_sent_at;
    const auto finished = peer.resumption->finish(body);
    if (!finished) return close_peer(peer, finished.error());
    install_resumed_keys(peer);
    if (refuse_if_full(peer)) return;
    send_sealed(peer, PacketKind::Ping, 0, nullptr, 0);
    establish(peer);
}

void NodeImpl::issue_ticket(Peer& peer) {
    if (!peer.wants_ticket || !config_.session_resumption || node_psk() != nullptr ||
        peer.phase != Peer::Phase::Established) {
        return;
    }
    peer.wants_ticket = false;
    const auto ticket = ticket_keeper_.issue(peer.resumption_secret, peer.identity, Clock::now() + config_.ticket_lifetime);
    send_sealed(peer, PacketKind::Ticket, 0, ticket.data(), ticket.size());
}

void NodeImpl::on_ticket(Peer& peer, const Byte* body, std::size_t size) {
    if (!peer.initiator || size != TicketKeeper::kTicketSize) return violation(peer);
    if (!config_.session_resumption || peer.protection != Protection::Encrypted || peer.psk || node_psk() != nullptr) return;
    constexpr std::size_t kMaxHeld = 256;
    if (held_tickets_.size() >= kMaxHeld) held_tickets_.erase(held_tickets_.begin());
    HeldTicket& held = held_tickets_[{peer.remote, peer.transport}];
    std::memcpy(held.ticket.data(), body, size);
    held.secret = peer.resumption_secret;
    held.responder = peer.identity;
}

void NodeImpl::violation(Peer& peer) {
    if (peer.transport == Transport::Tcp) close_peer(peer, Error::ProtocolViolation);
}

void NodeImpl::on_handshake(Peer& peer, const PacketHeader& header, const Byte* body) {
    const BufferView view(body, header.length);
    const auto now = Clock::now();

    switch (header.kind) {
        case PacketKind::ResumeInit:
            return on_resume_init(peer, view);
        case PacketKind::ResumeResponse:
            return on_resume_response(peer, view);

        case PacketKind::HandshakeRetry: {
            // The responder is busy and wants proof of our address: the same init, with the cookie it made.
            if (peer.transport == Transport::Tcp) return violation(peer);
            if (!peer.initiator || peer.phase != Peer::Phase::Handshaking || !peer.handshake || peer.keys_ready ||
                view.size() != Handshake::kRetrySize || !Handshake::answers(view, peer.handshake->ephemeral_public()) ||
                std::memcmp(view.data(), peer.cookie.data(), peer.cookie.size()) == 0) {
                return;
            }
            std::memcpy(peer.cookie.data(), view.data(), peer.cookie.size());
            const auto init = peer.handshake->init(peer.cookie);
            send_plain(peer, PacketKind::HandshakeInit, init.data(), init.size());
            return;
        }

        case PacketKind::HandshakeInit: {
            if (peer.initiator || peer.phase != Peer::Phase::Handshaking || !peer.handshake) return violation(peer);
            if (peer.handshake->has_remote_ephemeral()) {
                const bool same = view.size() == Handshake::kInitSize &&
                                  std::memcmp(view.data(), peer.handshake->remote_ephemeral().data(), 32) == 0;
                if (same && peer.transport == Transport::Udp && !peer.handshake_packet.empty()) {
                    transmit_datagram(peer, peer.handshake_packet.data(), peer.handshake_packet.size());
                    ++peer.handshake_retransmits;
                    return;
                }
                // Another init from the same address: the first one may have been spoofed, or its sender started over. It
                // had its chance to finish; an honest initiator, which repeats its init, is not kept waiting longer.
                if (peer.transport == Transport::Tcp || now - peer.handshake_sent_at < kHandshakeReplaceAfter) {
                    return violation(peer);
                }
                start_responder(peer);
                peer.created = now;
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
            // Not made by someone who saw our init: forged from elsewhere, it must not end the attempt.
            if (!Handshake::answers(view, peer.handshake->ephemeral_public())) return violation(peer);
            if (peer.handshake_retransmits == 0) peer.handshake_rtt = now - peer.handshake_sent_at;
            const auto finish = peer.handshake->finish_initiator(view);
            if (!finish) {
                return close_peer(peer, finish.error() == Error::AuthenticationFailed ? Error::AuthenticationFailed
                                                                                       : Error::HandshakeFailed);
            }
            peer.identity = peer.handshake->peer_identity();
            if (!is_trusted(peer, peer.identity)) return close_peer(peer, Error::UntrustedPeer);
            peer.tx.init(peer.handshake->keys().send, peer.handshake->suite(), peer.handshake->key_policy());
            peer.rx().keys.init(peer.handshake->keys().receive, peer.handshake->suite(), peer.handshake->key_policy());
            peer.resumption_secret = peer.handshake->resumption_secret();
            peer.keys_ready = true;
            peer.epoch_started = peer.fresh.started = now;
            send_plain(peer, PacketKind::HandshakeFinish, finish->data(), finish->size());
            return;
        }

        case PacketKind::HandshakeFinish: {
            if (peer.initiator) return violation(peer);
            if (peer.phase == Peer::Phase::Established) {
                if (peer.transport == Transport::Tcp) return violation(peer);  // nothing is lost on a stream
                send_sealed(peer, PacketKind::HandshakeDone, 0, nullptr, 0);
                return;
            }
            if (peer.phase != Peer::Phase::Handshaking || !peer.handshake || !peer.handshake->has_remote_ephemeral()) {
                return violation(peer);
            }
            const auto verified = peer.handshake->finish_responder(view);
            if (!verified) {
                // A datagram's source is not proven: a forged finish must not end the attempt of an honest initiator.
                if (peer.transport == Transport::Tcp) close_peer(peer, verified.error());
                return;
            }
            peer.identity = peer.handshake->peer_identity();
            if (!is_trusted(peer, peer.identity)) return close_peer(peer, Error::UntrustedPeer);
            if (peer.handshake_retransmits == 0) peer.handshake_rtt = now - peer.handshake_sent_at;
            peer.tx.init(peer.handshake->keys().send, peer.handshake->suite(), peer.handshake->key_policy());
            peer.rx().keys.init(peer.handshake->keys().receive, peer.handshake->suite(), peer.handshake->key_policy());
            peer.resumption_secret = peer.handshake->resumption_secret();
            peer.wants_ticket = peer.handshake->ticket_requested() && !node_psk() &&
                                (peer.handshake->suite() == CipherSuite::ChaCha20Poly1305 ||
                                 peer.handshake->suite() == CipherSuite::Aes256Gcm ||
                                 peer.handshake->suite() == CipherSuite::Aegis128L);
            peer.keys_ready = true;
            peer.epoch_started = peer.fresh.started = now;
            if (refuse_if_full(peer)) return;
            send_sealed(peer, PacketKind::HandshakeDone, 0, nullptr, 0);
            establish(peer);
            issue_ticket(peer);
            return;
        }

        default:
            return;
    }
}

// Runs on the loop thread without the lock: keys, replay window and stream counter belong to that thread.
// The body is opened in place, or into plain when given. The key is the one of the epoch the sequence falls in
// (see ReceiveKeys): a replayed packet is refused by the window or the stream counter before any key is tried, and
// the previous epoch's key is wiped as soon as the window no longer accepts any of its sequences. After a fresh key
// exchange a datagram from the switch sequence on is tried with the next keys first (and with the ones in use if they
// do not open it: the peer may not have switched yet), and one that opens makes them the keys in use. A stream swaps
// at the commit packet instead.
Opened NodeImpl::open_sealed(Peer& peer, const PacketHeader& header, Byte* frame, Byte* plain) {
    if (!peer.keys_ready || header.length < kTagSize) return Opened::Violation;
    const bool stream = peer.transport == Transport::Tcp;
    Byte* body = frame + kHeaderSize;
    const std::size_t size = header.length - kTagSize;

    const auto attempt = [&](Peer::RxSet& set) {
        // A stream expects the next sequence, or the first one of the next epoch: the sender rotated by time and
        // skipped the rest of its epoch. Either way the packet must open with the key of its epoch.
        const bool next_epoch_start = stream && header.sequence > set.expected &&
                                      header.sequence == ((set.expected >> set.keys.shift()) + 1) << set.keys.shift();
        if (stream ? header.sequence != set.expected && !next_epoch_start : !set.window.accepts(header.sequence)) {
            return Opened::Violation;
        }
        if (!set.keys.open(header.sequence, BufferView(frame, kHeaderSize), body, size, body + size,
                           plain != nullptr ? plain : body, stream)) {
            return Opened::Failed;
        }
        if (stream) {
            set.expected = header.sequence + sequence_units(header.length);
            set.keys.retire(set.expected);
        } else {
            set.window.commit(header.sequence);
            set.keys.retire(set.window.lowest_acceptable());
        }
        return Opened::Ok;
    };

    if (!stream && peer.alt != Peer::Alt::None) {
        Peer::RxSet& other = peer.other_rx();
        if (peer.alt == Peer::Alt::Next && header.sequence >= other.start) {
            if (attempt(other) == Opened::Ok) {
                peer.rx_index ^= 1U;
                peer.alt = Peer::Alt::Old;
                peer.alt_since = Clock::now();
                peer.promoted = true;
                return Opened::Ok;
            }
        } else if (peer.alt == Peer::Alt::Old && header.sequence < peer.rx().start) {
            return attempt(other);
        }
    }
    return attempt(peer.rx());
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
        if (stream || peer.failed_opens > integrity_limit(peer.rx().keys.suite())) close_peer(peer, Error::DecryptionFailed);
        return;
    }

    // Answers to a peer that asks and never reads: send() stops at the limit, control packets get a little more.
    if (stream && peer.queued_bytes > config_.max_send_queue_bytes + kControlQueueSlack) {
        return close_peer(peer, Error::ProtocolViolation);
    }

    const std::size_t size = header.length - kTagSize;
    peer.last_rx = now();
    const auto close_error = [&] {
        return size == 1 && body[0] == static_cast<Byte>(CloseReason::TooManyPeers) ? Error::TooManyPeers : Error::Closed;
    };
    if (peer.phase == Peer::Phase::Handshaking && (peer.initiator || peer.resumed)) {
        if (header.kind == PacketKind::Close) return close_peer(peer, close_error());  // refused: never a session
        if (refuse_if_full(peer)) return;
        establish(peer);
        issue_ticket(peer);
    }
    if (peer.phase != Peer::Phase::Established) return;
    // The peer sends under the new keys, so it holds ours as well: the exchange is over for the receiving side, and the
    // responder, which was waiting for this proof, now sends under the new keys too.
    if (peer.promoted) {
        peer.promoted = false;
        if (peer.fresh.phase == Peer::FreshKeys::Phase::Acked) {
            switch_sending_keys(peer, peer.fresh.send_from);
            finish_fresh_keys(peer);
        } else if (peer.fresh.phase == Peer::FreshKeys::Phase::Switched) {
            finish_fresh_keys(peer);
        }
    }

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
            close_peer(peer, close_error());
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
        case PacketKind::RekeyRequest:
            if (!stream) record_received(peer, header.sequence);
            return on_rekey_request(peer);
        case PacketKind::RekeyInit:
            if (!stream) record_received(peer, header.sequence);
            return on_rekey_init(peer, body, size);
        case PacketKind::RekeyReply:
            if (!stream) record_received(peer, header.sequence);
            return on_rekey_reply(peer, body, size);
        case PacketKind::RekeyCommit:
            if (!stream) record_received(peer, header.sequence);
            return on_rekey_commit(peer, body, size);
        case PacketKind::RekeyCommitAck:
            if (stream) return violation(peer);
            record_received(peer, header.sequence);
            return on_rekey_commit_ack(peer, body, size);
        case PacketKind::Ticket:
            if (!stream) record_received(peer, header.sequence);
            return on_ticket(peer, body, size);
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

// ---- Fresh key exchange ------------------------------------------------------------------------------------------
// The two ends first agree on keys (RekeyInit, RekeyReply: signed ephemeral keys, sealed with the keys in use), then on
// where each direction switches to them, so a receiver knows which keys a packet needs from its sequence number alone.
//  - Stream: the initiator sends RekeyCommit, the last packet under its old keys, and seals the rest with the new ones;
//    the responder does the same when it reads the commit. A stream cannot reorder, so that says it all.
//  - Datagrams: the initiator announces the sequence it will switch at (RekeyCommit), the responder acknowledges and
//    announces its own (RekeyCommitAck), and both retransmit while the old keys are in use. The initiator switches when
//    the acknowledgment arrives (the responder then holds the new keys), the responder when a packet from the
//    initiator opens with them (the initiator then holds its own announced sequence). Nothing is sealed under new keys
//    before the other end can open it, and an announcement the counter has already passed is dropped and made again
//    with more room.

namespace {

constexpr auto kFreshRetry = std::chrono::milliseconds(400);
constexpr unsigned kFreshAttempts = 7;
constexpr auto kFreshPatience = std::chrono::seconds(10);  // how long a responder waits for the other end
constexpr auto kRekeyGrace = std::chrono::seconds(3);      // old receive keys outlive the switch (late datagrams)
constexpr std::uint64_t kMaxAhead = std::uint64_t{1} << 28;

using Phase = Peer::FreshKeys::Phase;

}  // namespace

// The keys of the generation before the one in use, kept for late datagrams: a new exchange does not wait for them.
void NodeImpl::retire_old_keys(Peer& peer) {
    if (peer.alt != Peer::Alt::Old) return;
    peer.other_rx().keys.wipe();
    peer.alt = Peer::Alt::None;
}

void NodeImpl::send_fresh(Peer& peer, PacketKind kind, const Byte* body, std::size_t size) {
    peer.fresh.packet.assign(body, body + size);
    peer.fresh.packet_kind = kind;
    peer.fresh.sent = now();
    send_sealed(peer, kind, 0, body, size);
}

void NodeImpl::finish_fresh_keys(Peer& peer) {
    auto& fresh = peer.fresh;
    fresh.rekey.reset();
    fresh.packet.clear();
    fresh.phase = Phase::Idle;
    if (!peer.initiator) fresh.wanted = false;
    fresh.started = now();
}

// Gives up on an exchange before the sending keys changed (or after, for a responder that never heard back).
void NodeImpl::abandon_fresh_keys(Peer& peer, bool failed) {
    if (peer.alt == Peer::Alt::Next) {
        peer.other_rx().keys.wipe();
        peer.alt = Peer::Alt::None;
    }
    peer.fresh.rekey.reset();
    peer.fresh.packet.clear();
    peer.fresh.phase = Phase::Idle;
    peer.fresh.started = now();  // try again after another interval, not at once
    if (failed) bump(stats_.key_exchange_failures);
}

bool NodeImpl::start_fresh_keys(Peer& peer) {
    if (peer.phase != Peer::Phase::Established || !peer.keys_ready || peer.tx.suite() == CipherSuite::None) return false;
    if (!peer.initiator) {
        // Only the connecting side starts it: ask, and ask again until it happens (see fresh_keys_tick).
        peer.fresh.wanted = true;
        peer.fresh.attempts = 0;
        peer.fresh.asked = now();
        send_sealed(peer, PacketKind::RekeyRequest, 0, nullptr, 0);
        return true;
    }
    if (peer.fresh.phase != Phase::Idle) {
        // One under way is as good as the one asked for, unless it is over for the sending side already: then the
        // peer has not yet sent under its new keys, and the next one waits for that.
        if (peer.fresh.phase == Phase::Switched) peer.fresh.wanted = true;
        return true;
    }
    // Not retire_old_keys: this may run on the thread that called rekey(), and the receiving keys belong to the loop
    // thread, which reads them without a lock. prepare_next_keys reuses the old generation's slot when the reply comes.
    peer.fresh.wanted = false;
    peer.fresh.rekey.emplace(Handshake::Role::Initiator, identity_, peer.identity,
                             static_cast<unsigned>(peer.fresh.count + 1));
    const auto init = peer.fresh.rekey->init();
    peer.fresh.phase = Phase::Offered;
    peer.fresh.attempts = 1;
    send_fresh(peer, PacketKind::RekeyInit, init.data(), init.size());
    return true;
}

void NodeImpl::on_rekey_request(Peer& peer) {
    if (!peer.initiator) return violation(peer);
    start_fresh_keys(peer);
}

// The receiving keys of the new generation, from the sequence the peer switches at. Kept beside the ones in use.
void NodeImpl::prepare_next_keys(Peer& peer, std::uint64_t from) {
    Peer::RxSet& next = peer.other_rx();
    next.keys.init(peer.fresh.rekey->keys().receive, peer.tx.suite(), peer.tx.policy(), from);
    next.window = ReplayWindow{};
    next.expected = from;
    next.start = from;
    peer.alt = Peer::Alt::Next;
    peer.alt_since = now();
}

void NodeImpl::switch_sending_keys(Peer& peer, std::uint64_t from) {
    peer.tx.renew(peer.fresh.rekey->keys().send, from);
    peer.epoch_started = now();
    ++peer.fresh.count;
    bump(stats_.key_exchanges);
}

void NodeImpl::on_rekey_init(Peer& peer, const Byte* body, std::size_t size) {
    if (peer.initiator || size != Rekey::kInitSize) return violation(peer);
    auto& fresh = peer.fresh;
    if (fresh.rekey && (fresh.phase == Phase::Prepared || fresh.phase == Phase::Acked) &&
        std::memcmp(body + 1, fresh.rekey->initiator_ephemeral().data(), 32) == 0) {
        // The reply was lost: the same one again.
        if (fresh.phase == Phase::Prepared) send_sealed(peer, PacketKind::RekeyReply, 0, fresh.packet.data(), fresh.packet.size());
        return;
    }
    if (peer.tx.suite() == CipherSuite::None) return;
    // A new exchange replaces one that went nowhere.
    if (fresh.phase == Phase::Prepared || fresh.phase == Phase::Acked) abandon_fresh_keys(peer, false);
    if (fresh.phase != Phase::Idle) return;
    retire_old_keys(peer);
    fresh.rekey.emplace(Handshake::Role::Responder, identity_, peer.identity, body[0]);
    const auto reply = fresh.rekey->respond(BufferView(body, size));
    if (!reply) {
        fresh.rekey.reset();
        bump(stats_.key_exchange_failures);
        if (peer.transport == Transport::Tcp) close_peer(peer, Error::AuthenticationFailed);
        return;
    }
    fresh.phase = Phase::Prepared;
    send_fresh(peer, PacketKind::RekeyReply, reply->data(), reply->size());
}

void NodeImpl::on_rekey_reply(Peer& peer, const Byte* body, std::size_t size) {
    auto& fresh = peer.fresh;
    if (!peer.initiator || size != Rekey::kReplySize) return violation(peer);
    if (fresh.phase != Phase::Offered || !fresh.rekey) return;  // a repeated reply
    if (!fresh.rekey->finish(BufferView(body, size))) {
        bump(stats_.key_exchange_failures);
        if (peer.transport == Transport::Tcp) close_peer(peer, Error::AuthenticationFailed);
        return;
    }
    if (peer.transport == Transport::Tcp) {
        // The commit is the last packet under the old keys; everything after it is sealed with the new ones.
        send_sealed(peer, PacketKind::RekeyCommit, 0, nullptr, 0);
        switch_sending_keys(peer, peer.tx.counter());
        fresh.phase = Phase::Switched;
        return;
    }
    fresh.send_from = peer.tx.counter() + fresh.ahead;
    fresh.phase = Phase::Committing;
    fresh.attempts = 1;
    std::array<Byte, 8> announce{};
    store_le64(announce.data(), fresh.send_from);
    send_fresh(peer, PacketKind::RekeyCommit, announce.data(), announce.size());
}

// Stream: the peer's last packet under its old keys; its next packet is the first under the new ones. Datagrams: the
// sequence the peer switches at, to be acknowledged with ours.
void NodeImpl::on_rekey_commit(Peer& peer, const Byte* body, std::size_t size) {
    auto& fresh = peer.fresh;
    if (!fresh.rekey) return peer.transport == Transport::Tcp ? violation(peer) : void();
    if (peer.transport == Transport::Tcp) {
        if (size != 0 || (fresh.phase != Phase::Prepared && fresh.phase != Phase::Switched)) return violation(peer);
        const std::uint64_t from = peer.rx().expected;
        Peer::RxSet& next = peer.other_rx();
        next.keys.init(fresh.rekey->keys().receive, peer.tx.suite(), peer.tx.policy(), from);
        next.window = ReplayWindow{};
        next.expected = from;
        next.start = from;
        peer.rx_index ^= 1U;
        peer.other_rx().keys.wipe();
        if (fresh.phase == Phase::Prepared) {
            send_sealed(peer, PacketKind::RekeyCommit, 0, nullptr, 0);
            switch_sending_keys(peer, peer.tx.counter());
        }
        finish_fresh_keys(peer);
        return;
    }
    if (size != 8 || peer.initiator) return;
    const std::uint64_t from = load_le64(body);
    if (fresh.phase == Phase::Acked && from == fresh.receive_from) {
        send_sealed(peer, PacketKind::RekeyCommitAck, 0, fresh.packet.data(), fresh.packet.size());  // lost: again
        return;
    }
    if (fresh.phase != Phase::Prepared) return;
    fresh.receive_from = from;
    fresh.send_from = peer.tx.counter() + fresh.ahead;
    prepare_next_keys(peer, from);
    fresh.phase = Phase::Acked;
    std::array<Byte, 8> announce{};
    store_le64(announce.data(), fresh.send_from);
    send_fresh(peer, PacketKind::RekeyCommitAck, announce.data(), announce.size());
}

void NodeImpl::on_rekey_commit_ack(Peer& peer, const Byte* body, std::size_t size) {
    auto& fresh = peer.fresh;
    if (!peer.initiator || size != 8) return;
    if (fresh.phase != Phase::Committing || !fresh.rekey) return;  // a repeated acknowledgment
    if (peer.tx.counter() > fresh.send_from) {
        // The announced sequence went by before the answer came: announce a later one.
        fresh.ahead = (std::min)(fresh.ahead * 4, kMaxAhead);
        abandon_fresh_keys(peer, false);
        fresh.wanted = true;
        return;
    }
    fresh.receive_from = load_le64(body);
    prepare_next_keys(peer, fresh.receive_from);
    switch_sending_keys(peer, fresh.send_from);
    fresh.phase = Phase::Switched;
    // The first packet under the new keys, so the responder switches without waiting for traffic.
    send_sealed(peer, PacketKind::Ping, 0, nullptr, 0);
}

void NodeImpl::fresh_keys_tick(Peer& peer, Clock::time_point now) {
    auto& fresh = peer.fresh;
    if (peer.alt == Peer::Alt::Old && now - peer.alt_since >= kRekeyGrace) retire_old_keys(peer);
    switch (fresh.phase) {
        case Phase::Idle:
            if (peer.initiator && (fresh.wanted || (peer.fresh_every.count() > 0 && now - fresh.started >= peer.fresh_every))) {
                start_fresh_keys(peer);
            } else if (!peer.initiator && fresh.wanted && now - fresh.asked >= std::chrono::seconds(1)) {
                // The request may have been lost; give up after a few tries.
                if (++fresh.attempts > 5) {
                    fresh.wanted = false;
                    fresh.attempts = 0;
                } else {
                    fresh.asked = now;
                    send_sealed(peer, PacketKind::RekeyRequest, 0, nullptr, 0);
                }
            }
            break;
        case Phase::Offered:
        case Phase::Committing:
            if (peer.transport == Transport::Udp && now - fresh.sent >= kFreshRetry * fresh.attempts) {
                if (fresh.attempts >= kFreshAttempts) {
                    abandon_fresh_keys(peer, true);
                } else if (fresh.phase == Phase::Committing && peer.tx.counter() > fresh.send_from) {
                    fresh.ahead = (std::min)(fresh.ahead * 4, kMaxAhead);
                    abandon_fresh_keys(peer, false);
                    fresh.wanted = true;
                } else {
                    ++fresh.attempts;
                    fresh.sent = now;
                    send_sealed(peer, fresh.packet_kind, 0, fresh.packet.data(), fresh.packet.size());
                }
            }
            break;
        case Phase::Prepared:
        case Phase::Acked:
            if (peer.transport == Transport::Udp && now - fresh.sent >= kFreshPatience) {
                // The initiator never went on: forget the new keys.
                abandon_fresh_keys(peer, true);
            }
            break;
        case Phase::Switched:
            break;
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
    if (rx_messages_.empty()) {
        if (eliciting && peer.phase == Peer::Phase::Established) schedule_ack(peer, !expected);
        return;
    }
    rx_pending_ = {&peer, header.sequence, eliciting, expected};
}

// Reassembly and delivery touch the loop thread's own state only, so they run without mutex_: a thread calling send()
// does not wait for the copies of a large message being put together.
void NodeImpl::deliver_pending() {
    const PendingMessages pending = rx_pending_;
    rx_pending_ = {};
    Peer& peer = *pending.peer;
    bool duplicate = false;
    for (const frames::Message& message : rx_messages_) {
        if (peer.phase != Peer::Phase::Established) return;
        on_message(peer, message, pending.sequence, duplicate);
        if (peer.reliability.overrun) {
            std::lock_guard lock(mutex_);
            Scope scope(*this, loop_outbox_);
            return close_peer(peer, Error::ProtocolViolation);
        }
    }
    if (!pending.eliciting) return;
    // A packet out of order, or a piece received before, asks for an ack at once: the sender may be repairing a loss.
    SendLock sending(peer.send_mutex);
    Scope scope(*this, loop_outbox_);
    if (peer.phase == Peer::Phase::Established) schedule_ack(peer, !pending.expected || duplicate);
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

namespace {

// Takes room for `pieces` and `bytes` more in what a session holds (kMaxHeldPieces); false, and overrun, past the limit.
bool hold(Reliability& rel, std::size_t pieces, std::size_t bytes) {
    if (rel.held_pieces + pieces > kMaxHeldPieces || rel.held_bytes + bytes > kMaxHeldBytes) {
        rel.overrun = true;
        return false;
    }
    rel.held_pieces += pieces;
    rel.held_bytes += bytes;
    return true;
}

void let_go(Reliability& rel, std::size_t pieces, std::size_t bytes) {
    rel.held_pieces -= std::min(rel.held_pieces, pieces);
    rel.held_bytes -= std::min(rel.held_bytes, bytes);
}

std::uint16_t pieces_of(const frames::Message& message) {
    return (message.flags & frames::flags::kFragment) != 0 ? message.count : std::uint16_t{1};
}

std::size_t capacity_for(const frames::Message& message) {
    const std::size_t pieces = pieces_of(message);
    return pieces == 1 ? message.length : pieces * kFullPiece;
}

// The assembly of the message in `table`, made and accounted for if this is its first piece; null past the limit.
Assembly* assembly_for(Reliability& rel, std::map<std::uint32_t, Assembly>& table, const frames::Message& message) {
    if (const auto found = table.find(message.id); found != table.end()) return &found->second;
    if (!hold(rel, pieces_of(message), capacity_for(message))) return nullptr;
    return &table[message.id];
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
        Reliability& rel = peer.reliability;
        ChannelRx& rx = rel.channel(channel);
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
                Assembly* const slot = assembly_for(rel, rx.unordered, message);
                if (slot == nullptr) return;
                Assembly& assembly = *slot;
                if (!receive_piece(assembly, message, message.flags, sequence)) {
                    duplicate = true;
                    return;
                }
                if (!assembly.complete()) return;
                Assembly done = std::move(assembly);
                rx.unordered.erase(message.id);
                let_go(rel, done.count, done.capacity);
                if (done.tiled()) deliver(peer, flags, channel, done.sequence, done.buffer.data(), done.size);
            }
            if (message.id == rx.unordered_floor) {
                ++rx.unordered_floor;
                while (!rx.unordered_done.empty() && *rx.unordered_done.begin() == rx.unordered_floor) {
                    rx.unordered_done.erase(rx.unordered_done.begin());
                    let_go(rel, 1, 0);
                    ++rx.unordered_floor;
                }
            } else if (hold(rel, 1, 0)) {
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
            // Pieces of the same message sent before (no honest sender does both) would never be looked at again.
            if (const auto stale = rx.ordered.find(message.id); stale != rx.ordered.end()) {
                let_go(rel, stale->second.count, stale->second.capacity);
                rx.ordered.erase(stale);
            }
            ++rx.next;
        } else {
            Assembly* const slot = assembly_for(rel, rx.ordered, message);
            if (slot == nullptr) return;
            if (!receive_piece(*slot, message, message.flags, sequence)) {
                duplicate = true;
                return;
            }
        }
        while (peer.phase == Peer::Phase::Established) {
            const auto next = rx.ordered.find(rx.next);
            if (next == rx.ordered.end() || !next->second.complete()) break;
            Assembly done = std::move(next->second);
            rx.ordered.erase(next);
            let_go(rel, done.count, done.capacity);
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
    const std::uint16_t count = pieces_of(message);
    const std::uint16_t index = fragment ? message.index : 0;
    const std::size_t offset = fragment ? message.offset : 0;
    if (assembly.count == 0) {
        assembly.count = count;
        assembly.flags = flags;
        assembly.channel = message.channel;
        assembly.sequence = sequence;
        assembly.created = Clock::now();
        assembly.capacity = capacity_for(message);
        assembly.buffer = assembly.capacity <= datagram_pool_.block_size() ? datagram_pool_.acquire(assembly.capacity)
                                                                           : assembly_pool_.acquire(assembly.capacity);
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

    if (event.info.compressed && rx_inflated_.state != Inflated::State::None) {
        // TCP: handle_frame did it already, into owned.
        const Inflated done = rx_inflated_;
        rx_inflated_ = {};
        if (done.state == Inflated::State::Failed) return close_peer(peer, Error::DecompressionFailed);
        event.data = std::move(*owned);
        event.size = done.size;
    } else if (event.info.compressed) {
        // UDP: this runs without mutex_ (see deliver_pending).
        if (size < 4) return violation(peer);
        const std::size_t original = load_le32(data);
        if (original > config_.max_message_size || !compression::plausible(size - 4, original)) return violation(peer);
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
    emit_message(peer, std::move(event));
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
    peer.compress_failures = (std::min)(peer.compress_failures + 1, 6u);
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

    const std::size_t budget = (std::min)(total - 5, capacity - 4);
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
    if (peer.rekey_every.count() > 0 && now() - peer.epoch_started >= peer.rekey_every) [[unlikely]] peer.tx.rotate();
    header.sequence = peer.tx.next_sequence(sequence_units(header.length));
    if (peer.tx.epoch() != epoch) [[unlikely]] {
        bump(stats_.key_updates, peer.tx.epoch() - epoch);
        peer.epoch_started = now();
    }
    encode_header(header, frame);
    peer.last_tx = now();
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
