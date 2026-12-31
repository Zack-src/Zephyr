# Zephyr protocol and design reference

This document describes how Zephyr works on the wire and why. It is a reference, not a plan: the open work is in
[ROADMAP.md](ROADMAP.md). Protocol version: **9**. Versions do not mix: a
packet of another version is dropped.

Every session is encrypted and mutually authenticated with Ed25519 identities. Keys are pinned by the application
(`expected_key`, `trusted_peers`) or by a rendezvous server.

## 1. Handshake

Three messages, plus a `HandshakeDone` packet. Each side has an Ed25519 identity and makes an ephemeral X25519 key pair.

- **Init** (153 B): ephemeral key, **mask of the cipher suites offered** and flags, key policy, address cookie (below),
  zeros up to the size of the response.
- **Response** (153 B): ephemeral key, the strongest common suite, `sealed(identity key, signature)`, echo of the init.
- **Finish** (112 B): `sealed(identity key, signature)`. The responder confirms with `HandshakeDone`.
- Offer and choice are part of both signed transcripts and of the key derivation. Stripping AES-GCM from the offer, or
  rewriting the choice, makes the handshake fail (`AuthenticationFailed`). An offer without ChaCha20-Poly1305, or with no
  common suite, is refused.

Key schedule (BLAKE2b, each use with its own label):

```
transcript = H(initiator ephemeral, responder ephemeral, offer, key policy, suite)
master     = H[pre-shared key or none](X25519 shared point, transcript)
seal key   = H[master](role)                                  XChaCha20-Poly1305, one message per key
signature  = Ed25519(role, transcript, responder identity, initiator identity)    the responder signs zeros for the last
session    = H[master](initiator identity, responder identity)                    one key per direction
```

**Identities are bound to the session (protocol 9).** Before, identity and signature travelled in clear and the signature
covered the ephemeral keys only: somebody in the middle could replace the initiator's finish with one of its own, and the
responder took the initiator's session for the attacker's (an unknown key share; nothing could be read, but what the
initiator did was attributed to the attacker). Now a finish can only be made by an end that knows the shared point,
the initiator signs the responder's identity too, and different identities give different session keys. Identities are
no longer visible to somebody who only listens. Whoever connects still learns the responder's, and an active attacker who
answers in its place learns nothing about the initiator unless the initiator accepts the attacker's identity. The price
is about 60 µs per handshake: the shared point must be computed before the signature can be checked.

**Echo.** The response, the retry and the answers to a resumption end with 8 bytes of a hash of the init's ephemeral key.
Only someone who saw the init can make them. On UDP an answer without it is ignored: writing the responder's address on
a datagram is not enough to end a connection attempt.

**Address cookie.** A UDP source address is not proven. From `NodeConfig::handshake_cookie_threshold` pending handshakes
on (32, at most half of `max_pending_handshakes`), an init from an unknown address is answered with a `HandshakeRetry`
(24 B: cookie and echo) and nothing is kept; the initiator sends the same init again with the cookie. A cookie is a MAC of
the address, the port and the ephemeral key under a secret of the node, good for 10 to 20 seconds. A `ResumeInit` is
refused instead, and the full handshake follows. In the same conditions one source (IPv4 address, IPv6 /64) holds at most
`max_pending_handshakes_per_source` (64) places, on both transports. No answer to an unproven address is larger than the
packet that caused it. Number of established sessions: not limited by the library.

The initiator can send data after one round trip plus its own step; the responder knows the initiator holds the keys
after 1.5 round trips.

CPU cost per step (protocol 8, i7-11390H, one core, release, `zephyr_bench --filter micro`): 581 µs for both sides together. A
signature costs about 35 µs, a verification about 105 µs. Verification is the largest single cost.

The ephemeral public keys are computed with the constant-time fixed-base multiplication (same bytes as the Montgomery
ladder, half the time), and the initiator checks the responder's signature on a second core while it derives the keys
and signs. On an i9-13900K (MSVC, release) this took both sides together from about 400 µs to about 300 µs.

### Session resumption

Off by default (`NodeConfig::session_resumption`, both ends). The initiator sets bit `0x40` of its offer; a responder
that sees it sends a `Ticket` packet (128 B, sealed) once the session is established.

- A ticket is the resumption secret, the initiator's identity and an expiry, sealed with XChaCha20-Poly1305 under a key
  drawn when the node is created. The responder keeps nothing per ticket until one is used.
- The next connection to the same address sends `ResumeInit` (ephemeral key, offer, key policy, ticket, 16-byte MAC under
  the secret) and gets `ResumeResponse` (ephemeral key, suite, 16-byte confirmation, echo). Keys come from the secret, a fresh
  X25519 shared point and both messages. No signatures.
- The initiator is established after one round trip (the full handshake takes two). The responder is established by the
  initiator's first packet that opens. There is no 0-RTT data: a replayed `ResumeInit` delivers nothing.
- A ticket is used once on each side. `is_trusted` / `on_authenticate` run again. An unknown, expired or spent ticket is
  answered by a refusal (the echo alone) and the initiator goes on with the full handshake on the same attempt.
- Not used with a pre-shared key, a protection other than `Encrypted`, hole punching or `connect_candidates`.

## 2. Cipher suites

| Id | Suite | Use |
|---|---|---|
| `0x01` | ChaCha20-Poly1305 | Always available. The fallback. |
| `0x02` | AES-256-GCM | Offered only when the CPU has AES-NI and PCLMULQDQ (CPUID), or the ARMv8 AES and PMULL instructions (Linux: `getauxval`; Windows: `IsProcessorFeaturePresent`; Apple: always). Checked at run time. |
| `0x05` | AEGIS-128L | draft-irtf-cfrg-aegis-aead-18, 128-bit tag, key = first 16 bytes of the session key, nonce = 8 zero bytes then the sequence. Same hardware as AES-GCM. Offered and accepted only with `NodeConfig::enable_aegis`; preferred when both ends set it. |

(`0x03` and `0x04` are the two levels without encryption, see section 6.)

AES-GCM is an own implementation (`src/crypto/aes_gcm.cpp`), not a vendored library. The functions carry
`__attribute__((target(...)))`; there is no global `-maes`. There is no software AES fallback: without hardware AES,
ChaCha20 is used. `NodeConfig::enable_aes_gcm` (default true) forces ChaCha20.

Key material is prepared once per session (`CipherState::init`): the AES key schedule and the powers of H are expanded
then, and wiped in the destructor. A small-message path handles messages up to 48 bytes with up to 32 bytes of
associated data.

Measured on loopback (single runs, read the order of magnitude): seal 32 B, 67 ns with AES-GCM, 536 ns with
ChaCha20; seal 1,400 B, 503 ns against 3,944 ns.

With VAES and VPCLMULQDQ (checked at run time), messages of 256 bytes or more go through a 256-bit path that handles
eight blocks per iteration; the output is identical. On an i9-13900K: 16 KiB about 2x faster, 1,400 B about 30 % faster.
A 512-bit path is compiled in with `-DZEPHYR_AVX512=ON` (CMake, off by default) and used where the CPU has AVX-512F,
AVX-512BW, VAES and VPCLMULQDQ. Its output was checked under Intel SDE (Ice Lake server, Sapphire Rapids); it has not
been timed on hardware, which is why it is opt-in.

The ARMv8 path is the same code with the intrinsics mapped to NEON (`src/crypto/aes_gcm_neon.hpp`), for Linux, macOS and
Windows (MSVC). The Linux build passes the test vectors under qemu, and the machine code MSVC produces for ARM64, run
under qemu, gives the same bytes as AES-NI for AES-GCM and AEGIS over 1,412 cases. Neither has been run or timed on ARM
hardware.

AEGIS-128L seals faster than AES-GCM (about 25 % on the same machine) and opens slower: nothing may be written before
the tag is checked, which costs a copy up to 4 KiB and a second pass above.

## 3. Packets and frames

### Header (unchanged since protocol 5)

18 bytes: `magic(2) version(1) kind(1) flags(1) channel(1) length(4) sequence(8)`, then the sealed body and a 16-byte
tag. The header is the associated data of the AEAD.

The header `flags` only summarise a UDP packet: `kReliable` when it carries reliable frames (it is ack-eliciting),
`kAckIncluded` when it carries an ACK frame. Packet kinds include `Data`, `Ack`, `Ping`, `Close`, `HandshakeDone`,
`ClockRequest` / `ClockReply`, `PathChallenge` / `PathResponse`, `MtuProbe` / `MtuReply`.

### Frames (UDP `Data` and `Ack` packets)

The body is a list of frames read to its end. A malformed frame drops the whole packet before any frame is used or its
number acknowledged.

| Frame | Encoding |
|---|---|
| ACK | `0x40`, largest acknowledged (varint), ack delay in µs (varint), range count, first range, then per extra range `gap, range` (varints). QUIC's encoding (RFC 9000, 19.3). At most 16 ranges. |
| MESSAGE | `0x80 \| flags`, channel (u8), `[id u32]`, `[index u16, count u16, offset u32]`, `[length varint]`, payload. |

Message flags: `Reliable 0x01`, `Unordered 0x02` (reliable only), `Sequenced 0x04` (unreliable only), `Compressed 0x08`
(LZ4, with the original size first), `Fragment 0x10`, `ToEnd 0x20`.

- `ToEnd` has no length field: the payload runs to the end of the packet. It is used for a message that fills a packet
  of its own (1,351 to 1,360 B) and would not fit with its length field.
- The id is present for reliable, sequenced and fragment messages: the channel counter of a reliable message (ordered
  and unordered counters are separate, 32 bits on the wire), the message number of an unreliable one.
- Varints are QUIC's (1, 2, 4 or 8 bytes). Fixed integers are little endian.

Limits: a fragment piece of at most 1,350 B, 64 full pieces per message (about 84 KiB). Packet size: PMTU discovery is on
by default (`NodeConfig::mtu_discovery = true`). A UDP session starts with 1,200 B datagrams (`min_datagram`), probes
larger sizes with padded packets (`MtuProbe` / `MtuReply`, not ack-eliciting), and grows to the largest size that
arrives (1,472 B on IPv4 Ethernet). Relayed sessions keep 1,400 B. The size only grows. With discovery off, packets are
1,400 B (1,366 B of frames).

TCP keeps one message per `Data` frame, with `Compressed` only.

## 4. Reliability

- **Packet number = header sequence.** Reserved when a packet is closed, unique per direction, never reused. A
  retransmission is a new packet with a new number and new nonce.
- **Pieces.** A reliable message is copied once into the sender's store and cut into pieces (the whole message, or its
  fragments). A packet in flight records the ids of the pieces it carries. On ack, its pieces are done. On loss, the
  pieces that no newer packet carries go back to a resend queue and are framed into new packets before any new piece.
- **Windows.** 256 ack-eliciting packets in flight for new data, up to 511 for retransmissions and probes. At most
  65,536 pieces and 16 MiB of reliable messages per peer waiting or in flight; beyond that `send_to` returns
  `WouldBlock`. The receiver holds its peer to it: a session that makes it keep more than 65,792 pieces (every piece of
  an incomplete message counts, and every unordered message delivered ahead of a missing one), or 64 MiB of buffers for
  them, is closed with `ProtocolViolation`.
- **Loss detection (RACK-style).** A packet is lost when 3 packets sent after it were acknowledged, or when one was and
  it is older than 9/8 of the RTT (loss timer). Thresholds compare send order, so every transmission has its own number
  and an ack names the transmission that arrived: RTT samples are never ambiguous.
- **Tail probe and PTO.** One probe timer per peer. The first expiry resends the newest packet with unacknowledged
  pieces, after `min(PTO, 2·srtt + ack delay + 100 µs)`. Later expiries wait for `srtt + max(4·rttvar, 1 ms) + ack
  delay`, doubled up to 2 s. A datagram unacknowledged for `idle_timeout` closes the session.
- **Acks.** Delayed by 250 µs or every 16 ack-eliciting packets. Immediate on a gap or a duplicate piece. Sent once per
  receive batch, and piggybacked when they fit.
- **Receiver.** Every sealed packet number goes into a list of up to 16 received ranges. Before the oldest range is
  dropped, an ack that still carries it is sent, so the sender never declares a packet lost that arrived. Ranges more than
  4,096 numbers behind the largest are dropped. Reliable messages are deduplicated per message: ordered ones by channel
  counter, unordered ones by a floor and a set of counters. A fragmented message is delivered only if its pieces tile
  it exactly.
- **Packing.** Each UDP peer has one open packet written in place. Frames go into it until the next one does not fit.
  It is closed at the end of `send_to()` (one packet per isolated message, so no added latency), at the end of a queued
  group, by `flush()`, and before a control packet. `Deferred` sends keep it open.

Measured effect of packing (loopback, `--filter throughput`, median of 5 pairs): 40 B unreliable queued flood 232 K →
1.72 M msg/s; 40 B reliable queued flood 657 K → 1.57 M msg/s. The `Deferred` reliable 40 B flood is the one regression
(0.74×), see the roadmap.

## 5. Congestion control

Implemented in `src/congestion.hpp`, hooked in `src/udp.cpp`. `NodeConfig::congestion_control` (default on). With it off,
the window is a fixed 256 packets.

- Slow start from 32 packets, doubled each round trip. It leaves on the first loss, on a delay increase (HyStart: a
  round's minimum RTT 4 to 16 ms above the previous round's), or at a threshold.
- Then CUBIC (RFC 9438) with a Reno-friendly floor. One reduction (×0.7) per round trip.
- A loss reduces the window only when the round trip has grown (a queue is filling: `srtt > min_rtt + max(2 ms,
  min_rtt/8)`) or when more than 2 % of the last ~256 packets were lost. An isolated loss on a clear path (Wi-Fi, mobile)
  is repaired without cutting the window. Without this rule, 0.5 % random loss dropped throughput from 23 to 1.4 MiB/s.
- The window grows only while the sender fills it. Maximum 2,048 packets.
- Three unanswered probes do not lower the slow-start threshold (RFC 9002), so the window grows back exponentially.
- Retransmissions wait for room in the window, except two probe packets per probe timeout.

Results through `zephyr_netem` (2 s cases, reliable 1,200 B): 12 ms RTT and 500 Mbit/s: 23–26 MiB/s fixed, 50–54 with
the controller. 40 ms RTT and 200 Mbit/s: 7–8 fixed, 20–23 with the controller (link 23.8).

Known limits: no pacing in the default path, no restart from a small window after a long idle time, the window is per
peer. `NodeConfig::pacing` exists (token bucket) but is off: on Windows the timer granularity (about 1 ms) defeats it.
`NodeStats::congestion_events` counts reductions. `peer_stats(peer)` exposes smoothed, minimum and latest RTT, RTT
variation, recent loss rate, window, packets in flight, delivery rate, and `send_refused`.

## 6. Keys, rekeying and integrity

- **Key policy.** The initiator may ask for two things (byte 33 of the init message, signed and mixed into the keys like
  the offer): *per-message keys* and a shorter epoch (`ConnectOptions::per_message_keys`, `rekey_after_packets`). With
  per-message keys a packet with sequence *n* is sealed with MK(n) = BLAKE2b(key = epoch key, `"zephyr/mk"` ‖ n): one key
  per packet, derived one way from the epoch key and unrelated to the other packets' keys, so breaking one message's key
  exposes that message only; the derivation depends on the sequence alone, so loss, duplication and reordering change
  nothing. The epoch shift (default 22) can be lowered to 9 on UDP (the replay window) and to 0 on a stream, where every
  packet then has a new epoch key and the previous one is wiped: a stolen device state exposes the packets of the
  current epoch only. The responder takes what is asked, except an epoch shorter than the window on UDP
  (`HandshakeFailed`). Measured (loopback, 20,000 messages of 16 to 1,200 bytes): per-message keys cost about 15 % of
  TCP throughput, and a new epoch key for every packet about 15 % more.
- **Rotation by time.** `NodeConfig::rekey_interval` or `ConnectOptions::rotate_every(duration)`: after that long with the
  current key, the sender's next packet starts the next epoch (`SendKeys::rotate`: the counter jumps to the epoch
  boundary and the old key is wiped as soon as no frame in flight uses it). Nothing is negotiated and no message
  announces it: the receiver derives the key from the sequence, as for any epoch, and a stream accepts the first
  sequence of the next epoch where it expected the next one (the packet must still authenticate under that epoch's
  key). Each end rotates what it sends on its own schedule.
- **Pre-shared key.** `NodeConfig::pre_shared_key` (or `ConnectOptions::pre_shared_key` for one connection) is 32 bytes both
  ends hold beforehand. It keys the BLAKE2b that derives the session keys, so the key exchange alone is not enough to
  read or join a session. The identities are sealed under it too, so a different key fails at the response, before
  either side is established. Bit 7 of the offer byte says the initiator uses
  one: an end with a key refuses an offer without the flag and the other way round (`HandshakeFailed`). It works with
  every protection level below.
- **Protection levels.** A connection chooses what the session does to its data (`ConnectOptions::protection`): `Encrypted`
  (AES-256-GCM or ChaCha20-Poly1305, the default), `Authenticated` (suite 3, `AuthOnly`: data readable, 16-byte keyed
  BLAKE2b tag over nonce, header and data) or `None` (suite 4: data as is, zero tag, nothing checked). The initiator
  offers exactly the suites of its level; the responder accepts the suites `NodeConfig` allows
  (`allow_authenticated_only`, `allow_unprotected`, never under `SecurityLevel::Strict`). The offer and the choice are
  signed and mixed into the keys as before, so neither side can be talked down, and a refused level ends the handshake
  (`HandshakeFailed`) instead of falling back to encryption. The handshake authenticates both identities in all three
  levels. The terms of `connect()` (key, protection, expected identity) also hold when the other end's init came first or
  wins the simultaneous open. The packet format is the same in every level (the tag field stays 16 bytes). Measured on one core:
  ChaCha20-Poly1305 650 MiB/s, `AuthOnly` 1,400 MiB/s, hardware AES-GCM 4,900 MiB/s, `None` a copy. On a CPU with AES,
  `Encrypted` is faster than `Authenticated`; `Authenticated` only wins without AES hardware.

- **Nonce.** 4 zero bytes followed by the 64-bit sequence. One key per direction. A retransmission gets a new sequence,
  so a nonce is never reused.
- **Epochs.** Each direction's sequence space is cut into epochs of 2^22 units. Epoch *e* is sealed with K(e), and
  K(e+1) = BLAKE2b(key = K(e), `"zephyr/ku"` ‖ e+1 ‖ suite). A frame takes `1 + length / 64 KiB` units, so one key
  protects at most about 2^22 frames and 2^38 bytes. Both suites rekey on the same schedule (one rule is simpler, and it
  gives forward secrecy inside a session).
- **Why implicit.** The epoch is implied by the authenticated sequence number. There is no key-update message and no
  key-phase bit, so there is nothing to lose, reorder, replay or forge, and both sides switch at the same packet. The
  cost is that the epoch length is a protocol constant.
- **Sender.** The sequence is reserved under the node lock; the frame is sealed later, outside it. Each epoch's key is an
  immutable reference-counted `CipherState`, wiped when the last holder drops it.
- **Receiver (UDP).** Holds the previous key, the current one and the three after it (`ReceiveKeys::kLookahead`). The
  previous key is kept only while the replay window can still accept one of its sequences. A packet of any epoch held
  is checked with that epoch's key, and the ratchet moves forward, by several epochs at once if need be, only when its
  tag authenticates; a packet four or more epochs ahead is refused without trying. The future keys are derived when the
  ratchet moves, never on a packet's behalf, so a forged packet costs one tag check whatever epoch it claims. Holding
  them costs no secrecy: they follow from the current key anyway.
- **Receiver (TCP).** The sequence must equal the expected one, which advances by the frame's units. A large frame can
  skip whole epochs; the skipped keys are derived on the way.
- **Replay.** The window runs over the global sequence, which never restarts, so anti-replay works across epochs.
- **Wrap.** A session reaching 2^62 units is closed with `Error::Closed`, never wrapped.
- **Failed decryptions.** `NodeStats::decryption_failures` counts authenticated-looking packets that fail. Packets refused
  by the replay window are not counted. A TCP session closes at the first failure. A UDP session closes with
  `Error::DecryptionFailed` past the integrity limit of its suite (2^52 for AES-GCM, 2^36 for ChaCha20-Poly1305, RFC 9001
  section 6.6). Lower thresholds were rejected on purpose: a forged datagram needs only the peer's address, so a small
  threshold would let an off-path attacker cut any session cheaply.
- **Lost epochs (A8).** A UDP receiver that loses up to two whole epochs in a row (about 8.4 M datagrams) catches up on
  the first packet that authenticates after the gap (`udp_receiver_catches_up_after_losing_whole_epochs`). Losing more
  would need 12.6 M datagrams lost in a row inside `idle_timeout` (30 s), over 400 K datagrams/s with none arriving:
  the session then ends by its idle timeout, as any dead path does. Before, losing one whole epoch had that effect.
  Cost: two more key states per UDP peer (about 740 bytes).

- **Fresh key exchange (protocol 8).** `Node::rekey(peer)` or `fresh_keys_every(duration)` runs a new X25519 exchange
  inside the session, so a key stolen from it (an epoch key, or every message key) opens nothing sent under the next
  keys, and nothing sent before can be read by the keys that follow: they depend on ephemeral secrets that were never on the
  wire. Messages, all sealed with the keys in use:
  `RekeyInit` (exchange number, ephemeral key, Ed25519 signature, which also covers both identities) and `RekeyReply` (the same, the signature covering
  both ephemeral keys), giving a key per direction, `BLAKE2b("zephyr/rk" || DH || both ephemeral keys || number)`;
  signatures stop anyone holding only session keys from standing in the middle. Only the connecting side starts an
  exchange (`RekeyRequest` asks it to, from the other end). A receiver must know from a packet's sequence number which
  keys it needs, so both ends agree on where each direction switches (`RekeyCommit`, `RekeyCommitAck`):
  a stream has the commit as its last packet under the old keys; datagrams announce the sequence they switch at
  (counter plus 65536, more if that went by before the answer came), acknowledge, retransmit while the old keys are in
  use, and switch when the acknowledgment arrives (initiator) or when a packet from the initiator opens with the new keys
  (responder). The sequence continues across the switch, so packet numbers, loss detection and acknowledgments are
  unaffected; the chain of epochs restarts from the new key at the announced sequence. A datagram from that sequence
  on is tried with the next keys first and the current ones second; the old keys stay for late datagrams for 3 seconds.
  Frames the sending side reserved before the switch keep the key of their own sequence. Not available without
  encryption keys (`Protection::None`); an authenticated-only session renews its MAC keys the same way.
  Limit: a datagram sender that goes more than three epochs past the announced sequence before the acknowledgment
  arrives (epochs shorter than the traffic of one round trip) cannot be followed; the default epoch (2^22) makes that
  unreachable.

Test hooks: `zephyr::testing::set_rekey_shift()` and `set_integrity_limit()` (`zephyr/crypto/cipher.hpp`), process-wide,
for tests only.

## 7. Migration and path validation

A UDP session follows its peer to a new address (`find_migrating_peer` in the node implementation):

1. An authenticated packet from an address no session is known at is trial-decrypted against the established UDP
   sessions, without committing anything (rate limited, `NodeConfig::migration_attempts_per_second`).
2. If it matches, the node sends a `PathChallenge` (8 random bytes, sealed) to that address. Nothing else goes there.
3. Only the `PathResponse` that comes back from that address moves the session. `on_peer_migrated` fires.

Replayed packets are refused by the window before any key is tried. Forged packets fail authentication. A spoofed source
cannot answer the challenge. For one second after a migration, traffic from the address just left is not challenged
(packets sent before the peer moved would take the session back there); a `PathChallenge` from it still is. The challenge is padded to the session's datagram size, so a session does not move to a path
that cannot carry its datagrams. Sessions never shrink their datagrams.

A session without protection (`Protection::None`) does not follow its peer by itself: any packet opens in it, so opening
one proves nothing about the sender. It only moves to an address given to `Node::probe_path`.

If both peers move at once, neither can reach the other's new address by itself. The application learns the new
addresses (for example by meeting again through the rendezvous server) and calls `Node::probe_path(peer, address)`.

Relayed sessions do not migrate: the relay client's socket follows the current interface, and the relay answers data from
an unknown address with an `Unregistered` notice, so the client registers again at once.

## 8. Clock synchronisation

NTP-style exchanges (`ClockRequest`, `ClockReply`), best of the last 8 by round trip. See [LANES_AND_CLOCK.md](LANES_AND_CLOCK.md).

## 9. Rendezvous, relay, STUN and invitations

All three services run in `zephyr_rendezvous` or in an application, on separate UDP ports, and share the socket layout
below. Their wire formats start with a magic that is neither a Zephyr packet nor a STUN message, so they can share a port.

- **Rendezvous** (`include/zephyr/rendezvous.hpp`, `src/rendezvous*.cpp`). A peer registers `(room, key)` from its own
  session socket, so the server sees the NAT mapping the session uses. Once two keys are in a room, each receives the
  other's address and key with a common start time (500 ms after the introduction). The server also reports the public
  port seen on a second UDP port, which detects symmetric NAT. Registrations are signed (Ed25519) with a fresh nonce,
  checked against a stateless cookie before any state exists (no amplification), and rate limited per source IP.
  A registration also names, under the signature, the server address the client sends it to. A server started with
  `RendezvousConfig::public_addresses` (`zephyr_rendezvous --public HOST`) refuses one signed for another address:
  without that, a hostile server can pass on here what its clients sign for it and take their place in a room (it cannot
  complete a handshake as them). The relay does the same (`RelayConfig::public_addresses`). A server cannot tell its public
  address by itself, so without the list nothing is refused.
  `RendezvousOptions::expected_peer` refuses a room held by another key. Invitations (below) can be required.
- **Relay** (`include/zephyr/relay.hpp`, `src/relay*.cpp`). Forwards opaque, already encrypted datagrams in a 37-byte
  envelope naming the destination key. It keeps no session state, only a key-to-address table. The client presents each
  remote peer as a loopback UDP endpoint, so the handshake and everything above it run end to end unchanged. Limits: a
  token bucket per source IP (5,000 datagrams/s by default), signed registrations expiring after 40 s, at most 8 keys
  per source IP.

  Cost, measured on loopback (`zephyr_bench --filter relay`, Windows, three runs, 2026-12-01). A relayed datagram makes
  four UDP hops instead of one: node → its `RelayClient` thread → relay → the other `RelayClient` → node. Each hop is a
  thread wake-up, so a round trip pays six more of them:

  | | direct | relayed (limits lifted) |
  |---|---|---|
  | Round trip p50, 40 B and 1,200 B, unreliable or reliable | 24 to 28 µs | 80 to 94 µs |
  | Round trip p99 | 37 to 92 µs | 130 to 260 µs |
  | Reliable flood (`Queued`), 40 B | 2.6 M msg/s | 2.2 to 2.4 M msg/s |
  | Reliable flood (`Queued`), 1,200 B | 395 MiB/s | 196 MiB/s, nothing lost |
  | Unreliable flood, 1,200 B | 290 MiB/s | 195 to 205 MiB/s, 1.5 to 6 % lost in the hops |

  On a real path the relay's own detour (tens of milliseconds) dwarfs the ~60 µs of local hops, and the relay process,
  one thread with one `sendto` per datagram, is the throughput limit. With the default limits the relay forwards 5,000
  datagrams per second per source IP: about 7 MB/s for a peer sending 1,400-byte datagrams, far above a game's state
  updates (a few hundred datagrams per second), but a bulk transfer is cut to that rate (4.5 MiB/s on loopback, where
  both peers share 127.0.0.1 and so one bucket). Raise `RelayConfig::rate_per_second` on a relay meant for bulk.

  This bench found a real bug: a `Reliable | Queued` message that reached a peer whose reliable store was full was
  dropped by the network thread after `send_to` had returned `Ok` (91 % of a relayed flood was lost). Such a message now
  moves to a queue of its peer's own, retried on every pass of the loop, and sends to that peer are refused with
  `WouldBlock` until it is empty (`queued_reliable_sends_are_never_dropped_when_the_peer_store_is_full`). A first
  version put the message back at the front of the shared queue: a peer that stopped answering then starved every
  other peer until its idle timeout (`a_blocked_peer_does_not_hold_up_queued_sends_to_the_others`).
- **Peer limit** (`NodeConfig::max_peers`). Counted by identity, when a handshake completes: an address proves nothing before
  that. The refused end gets a sealed `Close` whose one-byte body is the reason (1: too many peers; an empty body is an
  ordinary close) and never announces a session. Tunnels (`Node::set_indirect`) do not count.
- **Routed tunnels** (`PeerRelayConfig::next_hop`). Frame `E7 03`, hops left (1), source key (32), destination key (32), then
  the datagram. Each node asks `next_hop` where to send it, never back to where it came from, and drops it when the hops run
  out. The keys in the envelope are only claims: the session inside is authenticated end to end and pinned to the key.
- **Mesh** (`include/zephyr/mesh.hpp`). Channel 251, reliable. `Hello`: network tag (16-byte BLAKE2b of the name), limit, and the keys of
  all known members. Both ends compute the union of the two lists and accept the link if it fits the lower limit; otherwise the
  smaller side is told `NetworkFull`. `Record`: the member's age, then its signed statement (key, increasing number, left
  flag, keys of its direct peers), flooded to every link. The signature covers the network tag. A link is used for routing when
  both its ends state it; paths are the shortest in hops. Statements repeat every 10 s and expire after 35 s.
  Two newcomers accepted at once at two ends: among members less than 5 s old the largest key gives way everywhere, whatever the
  order of arrival, and is sent `Full`. This is cooperative: a member that lies can invent members and fill the network, or let
  others in through itself, though honest members carry nothing for a key that is not a member. Two groups that merge within
  those 5 s, or a link slower than that, can leave the two sides with different lists.
- **STUN** (`include/zephyr/stun_server.hpp`). Binding requests only, rate limited per IP.
- **Invitations** (`include/zephyr/invitation.hpp`). The issuer's Ed25519 signature over the holder's key, an optional
  audience key, an optional room, a validity window and an id; at most 253 bytes. A rendezvous server configured with
  trusted issuers refuses registrations without a valid invitation for their key. Short lives replace revocation lists;
  revocation by id or holder is possible on the server.
- **LAN discovery** (`include/zephyr/lan_discovery.hpp`). UDP broadcast on port 41999, an announcement every 2 s with the
  public key, port and a name of at most 32 bytes. Announcements are hints; the key is pinned by the connection.

## 10. Lanes and clock

See [LANES_AND_CLOCK.md](LANES_AND_CLOCK.md).

## 11. Concurrency model

- `mutex_` (recursive) guards the peer tables and the control state of the sessions: handshake, key exchanges,
  migration, MTU search, clock, and all of a TCP session.
- Each UDP session has a `send_mutex` for its sending state: congestion window, pieces in flight, the packet being
  written, sending keys. `send_to` on a UDP peer, the processing of its acks, loss detection and retransmission take
  that lock and not `mutex_`, so sessions do not wait for each other. Control code that touches this state takes
  `mutex_` first, then `send_mutex`.
- Code holding either stages its I/O into the outbox of its thread; the sealing and the syscalls run after the locks are
  released.
- `io_mutex_` (shared) is held by threads using the UDP socket, and exclusively by `shutdown()`.
- `peers_mutex_` (shared mutex) guards the peer tables: read with a shared lock for lookups, written under both `mutex_`
  and the exclusive lock.
- `drain_mutex_` serializes the send queue (`SendFlags::Queued`) so one thread at a time processes it, which keeps order.
- `wake_mutex_` serializes `wake()` and `drain_wake()`. Without it a wake-up can be lost and the loop sleeps until its
  timeout.
- Lock order: `drain_mutex_` → `io_mutex_` → `mutex_` → `send_mutex` → leaves (`peers_mutex_`, pools, events, wake,
  deferred list, wake deadline). A thread holding a `send_mutex` never takes `mutex_`, and takes a second `send_mutex`
  only if it already holds `mutex_`.
- The network thread owns the receive state and is the only thread that reaps peers. It reassembles and decompresses
  UDP messages under no lock. A message of a peer that another thread closed meanwhile is dropped under `events_mutex_`,
  so `Disconnected` stays the last event of a session.
- Statistics are atomic counters: each counter is exact, but a snapshot is not consistent across counters.

## 12. Wake-up and timers

- Linux: `ppoll` with microsecond timeouts, a 1 µs timer slack, a timerfd armed by senders, and an `eventfd` to wake the
  loop when a queued send arrives.
- Windows: `WSAPoll` for sockets, plus a high-resolution waitable timer and a manual-reset event waited on together
  (`net::poll` in `src/platform/net.cpp`). `NodeConfig::high_resolution_timers` (default on).
- A sender whose new deadline is earlier than the loop's planned wake-up arms the timer or wakes the loop (the loop
  publishes its planned wake-up time).

## 13. Measurement notes

- Use the same CPU domain for all stacks (`--ccd` in the benchmarks). Without pinning, the ±30 % spread hides gains of
  that size.
- Windows timer resolution is 15.6 ms by default. The library does not change it; the benchmarks request 1 ms.
- Loopback has no propagation delay or jitter, and is dominated by the OS below about 20 µs. Use it to check behaviour,
  not to judge a network. The emulators (`zephyr_netem`, the built-in conditioner) model links; the real path decides.
- Run-to-run noise is large on this kind of machine. Read p99 values as ranges over several interleaved runs.
