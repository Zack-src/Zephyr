# Zephyr optimization plan v2 and feature roadmap

Status: **Phase 2, workstream B applied** (B1–B4 and H2, protocol 5; B5 not done; see "Phase 2 progress, workstream B and H2"). **Phase 3, workstream D partly applied** (D2 done, D1 and D4 partly, D3 not done; see "Phase 3 progress, workstream D"). **Phase 3, workstream C applied** (see "Phase 3 progress, workstream C"). **Phase 0 applied** (measurement protocol, K1–K7). **Phase 1, workstream A applied** (A1–A4 and A8; ARM64 AES not done; see "Phase 1 progress" and "Phase 1 progress, A8"). **Phase 1, workstream E applied on Linux** (E1, E3, E5 done; E2 done differently; E4 done on Linux, not on Windows; see "Phase 1 progress, workstream E, completed"). Later phases are proposed, not applied.

Sources:

- the comparison in `docs/COMPARISON.md` (`bench/results/compare/median.csv`);
- four analyses: AEAD speed, msquic and ENet internals, a profile of Zephyr's hot paths (section J), and a feature gap review.

Every gain below is an **estimate** unless it is marked *measured*.

## 1. Goal and limits

The goal is to beat ENet, QUIC (msquic), WebRTC and TCP + TLS on every metric of `zephyr_compare`, while keeping encryption and mutual authentication on by default.

Limits to keep in mind:

- **ENet encrypts nothing.** Where its cost is just a syscall plus a copy, as in the 40 B unreliable round trip (20.5 µs, against 21.0 µs for Zephyr), Zephyr can at best tie. With AES-GCM at about 50 ns per small message, a tie is realistic.
- **Loopback figures are dominated by the OS.** Below about 20 µs round trip, the cost is mostly `sendto`, `poll` and thread wakeups. Further gains come from batching and avoiding wakeups, not from protocol logic.
- **The 1,000-object frame target is QUIC's 104 µs.** The analyses project 100–140 µs after workstreams A to D. Going clearly below needs receive batching (G) and zero-copy (H) as well.

## 2. Why the others are faster

| Metric where Zephyr loses | Best | Zephyr | Main cause | Workstream |
|---|---|---|---|---|
| Scene, 1,000 objects, p50 | QUIC 104 µs | 272 µs | Each of the 24 datagrams is sealed and opened with scalar ChaCha20-Poly1305: about 89 µs to seal (*measured*), the same again to open, plus one syscall per datagram. | A, B, D |
| Bulk, 64 KiB reliable | QUIC 475 MiB/s | 167 MiB/s | Two causes. The cipher caps every Zephyr path at about 400 MiB/s: TCP spends 94% of its time in the AEAD (*measured*). UDP stays well below that cap because of per-datagram costs: copies, the lock, one syscall per datagram, acks. | A, B, D, G, H |
| Reliable 40 B throughput | QUIC 3.6 M/s | 208 K/s | One datagram, one AEAD and one syscall per message. QUIC packs about 29 messages into each packet. | B |
| Send cost on the caller, 1,000 objects | QUIC 18 µs | 169 µs | The caller does compression, framing, sealing and the syscall itself. msquic only queues the data. | C, D |
| Reliable, 1% loss, p99 | QUIC 1.7 ms | 4.3 ms | Fast retransmit requires `srtt·1.25 + 1 ms` since the last send, so at 240 FPS it practically never triggers. Recovery then waits for the 5 ms minimum RTO, rounded to WSAPoll's millisecond timeout. | E |
| Scene, 100 objects | ENet 41 µs | 53 µs | Locks (4 per message), 3 copies, and the cipher's fixed cost of about 264 ns per message (*measured*). | A, C, D, H |
| Unreliable 5% loss, p99 | ENet 90 µs | 111 µs | Same causes as the row above. | A, D |
| Connection | ENet 912 µs | 983 µs | Handshake round trips and the cost of the signatures. ENet has no cryptography to do. | I |

**Correction to `docs/COMPARISON.md`:** it said AES-NI explains the gap with TLS. That is wrong.

- Mbed TLS AES-GCM measured 2.2 ns/B, the same as Monocypher (*measured*). That is why Zephyr TCP and TLS are level, at 372 and 357 MiB/s.
- QUIC uses a fast AES-GCM, so the cipher does explain the gap with QUIC.
- Zephyr UDP also loses to per-datagram costs.

## 3. Workstreams

Each item lists what to do, the expected gain, the risk, and how to check it.

### A. Fast AEAD with cipher suite negotiation

| Cipher | Seal 32 B | Seal 1,400 B | Bulk |
|---|---|---|---|
| Monocypher ChaCha20-Poly1305 (today) | 401 ns | 3,403 ns | 420 MiB/s |
| libsodium AES-256-GCM, state cached | 51 ns | 287 ns | 6,055 MiB/s |
| libsodium AEGIS-128L | 42 ns | 200 ns | 8,238 MiB/s |
| BCrypt AES-128-GCM | 103 ns | 212 ns | 14,170 MiB/s |

*Measured* in a standalone benchmark on the 7900X3D, sealing only.

- [x] **A1. Negotiate a cipher suite in the handshake.**
  - `0x01`: ChaCha20-Poly1305. Always available, and the fallback.
  - `0x02`: AES-256-GCM, offered only when the CPU has hardware AES.
  - Each side sends an ordered list. The chosen suite is the first entry of the initiator's list that the responder supports.
  - Mix the chosen id into the signed transcript so it cannot be downgraded.
  - The protocol version goes up to 3.
- [x] **A2. ~~Vendor libsodium~~ Own AES-NI implementation** (done differently, see "Phase 1 progress"). Original text: vendor libsodium 1.0.20's AES-GCM code** (ISC licence, C intrinsics, builds with MSVC):
  - `aead_aes256gcm_aesni.c` for x86-64, and `aead_aes256gcm_armcrypto.c` for ARM64;
  - replace sodium's internal helpers with Zephyr's own;
  - do not use Mbed TLS GCM, which is no faster than what Zephyr has today.
- [x] **A3. Detect CPU features at runtime.**
  - x86: CPUID for AES and PCLMUL; VAES and VPCLMULQDQ, confirmed with XGETBV.
  - ARM64: `IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)` on Windows; `getauxval(AT_HWCAP) & HWCAP_AES` on Linux.
  - With GCC and Clang, mark only the relevant functions with `__attribute__((target("aes,pclmul,ssse3")))`. Never pass `-maes` globally.
- [x] **A4. Prepare cipher state once per session.**
  - Expand the AES key and precompute the powers of H in `CipherState::init`, and wipe them in the destructor. Gain: about 50 ns per message (*measured*).
  - For ChaCha, stop copying and re-initializing the context for every packet.
- [x] **A5. Add `seal_batch()` / `open_batch()`** that skip per-call setup. *Done differently: a batch API would only have hoisted a suite test and the nonce (a few ns), so the per-call costs were attacked where they are, in `aes_gcm.cpp`: the 304-byte context copy on every call is gone (read in place), and a message of up to 48 bytes with up to 32 bytes of associated data takes a small-message path (the tag mask and the keystream blocks go through AES together, four blocks in one pass; the 2 + 3 + 1 GHASH blocks are hashed in groups of four with one reduction each instead of one per block). `zephyr_bench --filter micro`, AES-256-GCM, 3 runs each: 32 B seal 67 → 51 ns and open 66 → 51 ns (about 24 %); 256 B 110 → 105 ns; 1,400 B unchanged (the general path). Test: `aes_gcm_small_message_path_matches_reference_vectors_at_every_boundary` (72 combinations of sizes 0-64 and associated data 0-33, tags and cipher text from Python's `cryptography`/OpenSSL, in place, damaged tag, cipher text and associated data). ChaCha20-Poly1305 is untouched.*
- [ ] **A6. Optional: AEGIS-128L as suite `0x03`.** It is the fastest cipher measured. It needs a 128-bit nonce, which means a wire change, and it is still a CFRG draft.
- [ ] **A7. Later: a VAES/AVX-512 path.** Either from SymCrypt (MIT) or written with intrinsics. Estimated 130–160 ns at 1,400 B.
- [x] **A8. Security requirements, all mandatory** (done, see "Phase 1 progress, A8"; the rekey uses a 2^22 epoch, the integrity limit is RFC 9001's):
  - Nonce = 32 bits of zero, or a direction tag, followed by the 64-bit counter. Separate keys per direction.
  - Never reuse a counter. A retransmission gets a new counter.
  - When the counter wraps, rekey or close the session.
  - Rekey with an HKDF/BLAKE2b ratchet before 2^23 packets on AES-GCM (RFC 9001 limit). At 100 K packets per second, that is reached in about 84 s.
  - Count failed decryptions, and close the session past the integrity limit.
  - Never fall back to software AES or table-based GHASH. Without hardware AES, use ChaCha20.
  - Check the tag in constant time before releasing any plaintext.

Expected gain: the 1,200 B round trip goes from 34 to about 22 µs, and sealing a 32 KiB frame from 89 to about 7 µs (*measured* for sealing alone). The 1,000-object frame should drop to about 110–130 µs.

### B. Pack several messages into each datagram

- [x] **B1. New packet format.** (done, protocol 5; see "Phase 2 progress, workstream B and H2" for the wire format)
  - A packet is the header followed by one AEAD over a list of frames.
  - A frame is `type, channel, flags, varint length, [rseq/cseq], payload`.
  - ACK becomes a frame type too.
- [x] **B2. Reliability per packet number** instead of per datagram. (done; the packet number is the header sequence)
  - A ring of sent packets records which frames each packet carried.
  - Lost frames go back into the queue and are sent again inside new packets. Old datagrams are never resent as-is.
- [x] **B3. One open packet per peer.** (done, without an `end_frame()` call: there is no such API)
  - It closes when it reaches the MTU, on `flush()` or on a new `end_frame()`, or at the end of `send()`.
  - Closing at the end of `send()` keeps today's latency as the default. `Deferred` keeps the packet open.
- [x] **B4. Fragments fill the MTU.** Fragments of a large message share packets with small messages. (done)
- [x] **B5. PMTU discovery.** Start at 1,200 B and probe up to the path MTU, with 1,472 B the maximum on IPv4 Ethernet. *Done (protocol 6, `src/mtu.cpp`, `NodeConfig::mtu_discovery`, `min_datagram`, `max_datagram`, `PeerStats::path_mtu`): probe packets padded to the size being tried (`PacketKind::MtuProbe`/`MtuReply`, not ack-eliciting, outside the loss machinery), sockets with the don't-fragment bit, the largest size first then a binary search down to 8 bytes, two tries per size; the size only grows. Relayed sessions keep 1,400. Migration challenges are padded to the session size, so a session does not move to a path that cannot carry its datagrams. Tests: `tests/test_mtu.cpp`, `tests/test_migration.cpp`. Tried on a real LAN: 1,472 after one probe.*

Expected gain: 40 B reliable throughput from 208 K to over 2 M msg/s, and the receiver decrypts once for about 25 messages.

Risk: one lost packet loses several messages, and retransmission logic gets more complex.

### C. Hand sends off to the I/O thread

- [x] **C1. `send()` copies into a pooled buffer and pushes onto a queue.**
  - The queue is an MPSC queue, or one SPSC ring per producing thread.
  - The I/O thread is woken only when the queue goes from empty to non-empty.
  - Compression, framing, sealing and USO all move to the I/O thread.
- [x] **C2. A lighter wakeup.**
  - Replace the loopback wake socket with `PostQueuedCompletionStatus` (IOCP) on Windows and eventfd on Linux.
  - Spin for a short time before blocking.
- [x] **C3. Two send modes.**
  - Queued, to protect the render thread.
  - Inline, for the lowest single-message latency, as today.
  - Choose a default per message size: inline below about 1 KiB, queued above.
- [x] **C4. Backpressure becomes asynchronous.**
  - `WouldBlock` is reported from the queue budget.
  - Peer errors arrive as events.

Expected gain: the cost on the render thread drops from 35–169 µs to 1–5 µs, mostly the 32 KiB memcpy.

Risk: 5–15 µs of thread wakeup if the loop is sleeping, which C2 and the spin are meant to hide.

### D. Remove the global recursive mutex

- [~] **D1. The I/O thread owns all peer state.** `connect`, `disconnect` and `send` become queued commands. *Partly:* a `Queued` send is already a command (C1) and no longer takes the node lock at all; `connect`, `disconnect` and inline sends still run on the caller under `mutex_`.
- [x] **D2. Statistics and peer state are read through atomics or snapshots.** *Done:* atomic counters, and a peer directory under a reader-writer lock (see "Phase 3 progress, workstream D").
- [ ] **D3. Events go out through an SPSC ring,** replacing the `events_`/`inbox_` deques and the `events_mutex_` and `callbacks_mutex_` locks. *Not done*, see below.
- [~] **D4. Never decrypt a receive batch while holding a lock that `send()` needs.** This removes the send p99 spikes. *Decryption:* done since K1 (phase 0); UDP packets are now also matched to their peer without `mutex_`. *Not done:* decompression (`deliver`) and the protocol work that follows a packet (acks, reassembly, retransmissions) still run under `mutex_`.

Risk: a large refactor. It should land after C, with the full test suite as the safety net.

### E. QUIC-style loss detection and acknowledgments

- [x] **E1. Declare a packet lost on either condition:**
  - it is 3 or more packets behind the largest acknowledged packet;
  - it is older than `9/8 · max(srtt, latest_rtt)`.

  Drop the "since last send" condition.
- [x] **E2. PTO instead of a minimum RTO.** (done, with a tail probe before the PTO; see "workstream E, completed")
  - `PTO = srtt + max(4·rttvar, 1 ms) + peer_max_ack_delay`, doubling on each expiry.
  - On expiry, send a tail probe: the newest unacknowledged frame, or a PING.
  - Remove the 5 ms floor as the main recovery mechanism.
- [x] **E3. Faster acknowledgments.** (done: 250 µs, immediate acks coalesced per receive batch; "one ack every 2 packets" not adopted, see below)
  - The ack delay goes down to about 0.25 ms, or one ack every 2 packets.
  - Send one ack per receive batch, not a synchronous `send_ack` for each packet.
- [x] **E4. Precise timers.** (Linux: microsecond `ppoll`, 1 µs timer slack, a timerfd armed by senders, O(1) deadlines per peer. Windows: a high-resolution waitable timer next to the socket events, see "Windows: E4 and C2" below. No heap or timer wheel.)
  - A high-resolution waitable timer (`CreateWaitableTimerEx` with the `HIGH_RESOLUTION` flag) on Windows, timerfd on Linux.
  - A min-heap or timer wheel, instead of millisecond WSAPoll timeouts.
- [x] **E5. Stop scanning the whole in-flight `std::map`** on every ack and in every `poll_timeout`. Use a ring indexed by sequence number, plus a heap of deadlines.

Expected gain: p99 at 1% loss from 4.3 to about 1.2–1.8 ms.

Risk: spurious retransmissions when packets are reordered.

### F. Congestion control and pacing

- [x] **F1. A congestion window**, replacing the fixed window of 256 packets. *Done: `src/congestion.hpp`, see "F1 progress" below.* Pacing (F2) is not done.
- [~] **F2. Pacing, turned off when srtt is under 1 ms** (msquic does the same, which covers loopback and LAN). *Implemented but off by default (`NodeConfig::pacing`, `--pacing` in the probes), because it does not pay off, see "F2 progress" below.*
- [x] **F3. Bandwidth estimation exposed in `PeerStats`:** RTT, loss, cwnd, estimated rate. *Done:* `Node::peer_stats(peer)` returns smoothed/min/latest RTT, RTT variation, loss rate (last ~256 packets), congestion window, packets in flight, delivery rate (bytes acknowledged per second, smoothed over spans of at least one RTT) and congestion events. Zero on TCP. It takes `mutex_`, so it may wait for the network thread like an inline send. Test: `peer_stats_report_the_udp_path_and_stay_zero_on_tcp` (86 tests).
- [x] **F4. Never drop unreliable packets silently** the way ENet throttles them. Signal backpressure to the application instead. *Done: when the OS refuses a datagram (send buffer full) it is counted in `NodeStats::send_refused` and `PeerStats::send_refused`, and reported through `on_error(endpoint, Error::WouldBlock)`, at most once per 250 ms. The send call itself still succeeds for unreliable messages: the message may be in a batch with others, and a reliable one is repaired by retransmission. `Node::set_send_refusal_simulation(p)` makes a test see this on loopback, where a real refusal almost never happens. Not done: a per-message result for `Inline` unreliable sends.*

### G. Receive in batches

- [~] **G0. Redo the lost receive-batching work** *(measured again before rewriting it, and not rewritten: on a Linux VM with 8 cores, `zephyr_bench --filter recv` shows `recvfrom` at 8.75 µs per successful call in isolation but only 5.9% of the CPU samples of the whole flood (`perf`: `sendto` 22%, `recvfrom` 5.9%, `ppoll` 2.7%); a `recvmmsg` that removed all of it would give less than 6% on the receiver, and the loss in that case (82%) comes from the sender flooding a receive buffer capped by `net.core.rmem_max`, not from the cost of the calls. Same conclusion as P2.4 in `docs/PERFORMANCE_PLAN.md`. To be reconsidered with a real network card and a receiver that is the bottleneck.)* The original text: (an uncommitted prototype was lost in a worktree cleanup): batched UDP receive (G1/G2) and fewer copies (H1/H3), with the `bench` cases and the `tests/test_features.cpp` test that went with it.
- [ ] **G1. Windows:** URO with `WSARecvMsg` and `UDP_COALESCED_INFO`, or RIO.
- [ ] **G2. Linux:** `recvmmsg` with `UDP_GRO`. Keep a fallback to one datagram per call.
- [~] **G3. Process a whole batch, then acknowledge once, then dispatch.** This works together with E3. *Partly done with E3:* acks owed during a batch are sent once, before the next dispatch or at the end of the batch; dispatch is not deferred to the end of the batch (it cost about 0.5 µs of round trip, see "workstream E, completed"). No `recvmmsg` yet (G2).

Expected gain: 2–3× unreliable throughput, with little effect on round trip.

### H. Fewer copies

Today reliable payloads are copied twice, into `Datagram.inner` and then into the batch buffer. Delivery adds a third copy in `deliver`.

- [ ] **H1. `Node::acquire_buffer()`** so the application writes directly into a send buffer.
- [x] **H2. Keep plaintext frames for retransmission** (works with B2) instead of copies of whole `Datagram`s. (done with B2: one copy of each reliable message, pieces point into it)
- [ ] **H3. Deliver views straight into the receive buffer** in callback mode. In manual mode, hand over refcounted receive buffers.

Expected gain: 2–5 µs per 32 KiB frame.

### I. Faster connection setup

- [x] **I1. Measure the handshake step by step:** round trips, signatures and verifications. *Done: `zephyr_bench --filter micro` prints the CPU cost per step (i7-11390H, one core, release): new `Handshake` (ephemeral key pair) 73 µs, `respond` 110 µs (1 X25519, 1 signature), `finish_initiator` 218 µs (1 verification, 1 X25519, 1 signature), `finish_responder` 108 µs (1 verification); 581 µs for both sides. A verification costs about 105 µs, a signature about 35 µs. On the wire: init, response, finish, done, so the initiator can send data after 1 round trip plus its own step and the responder knows the initiator holds the keys after 1.5. Verification is the largest single cost, which is what I2 would attack.*
- [ ] **I2. Ed25519 verification:** use a faster implementation, or verify on the I/O thread in parallel with the next step.
- [ ] **I3. Optional: session resumption** from a ticket, with 0.5 RTT of data.

### J. Results from profiling Zephyr

**Method:**

- VSDiagnostics sampling at 4 kHz with kernel stacks, on a `/O2 /Ob2` build.
- rdtsc timers around the AEAD, syscalls, copies, the pool and the mutex.
- Microbenchmarks, plus a raw UDP ping-pong to give a floor.

Sampling and instrumentation agree within about 10%. Absolute values vary by about ±30% between runs.

The 7900X3D has two CCDs, and which one a thread runs on changes results a lot: a scene send takes 236 µs on CCD0 and 151 µs on CCD1. Two busy threads sharing a core double the TCP AEAD cost.

**A. Scene, 32 KiB in 24 fragments**

| Thread | Time per frame | Breakdown |
|---|---|---|
| Sender | 150–180 µs | Seal 93.5 µs (54%). One `WSASendMsg` with USO, 78 µs (45%). Copies, pool and clock under 2 µs. |
| Receiver | 121 µs | Open 95.5 µs (79%). 25 `recvfrom`, 18.3 µs. Everything else under 3 µs. |

There is no pipelining: the sender seals all 24 fragments, then sends one USO burst, then the receiver decrypts them one after another.

**B. Flood of 40 B reliable messages, 140–212 K msg/s**

The client network thread is at 99% of a core, about 6.8 µs per message:

- `WSASendMsg`: 4.2 µs. Each ack makes `pump_backlog` send about 4 datagrams.
- AEAD: 0.96 µs.
- `on_ack`: 0.85 µs, mostly two scans of the whole `std::map`.

On the server:

- standalone acks (`kAckEvery = 4`) cost 1.9 µs per message, 36% of its time;
- `recvfrom` and the AEAD cost about 1 µs each.

Two further costs:

- The application thread waits 6.4 µs per message on `mutex_`, because the network thread holds it 99% of the time, including during syscalls.
- 28% of the application thread's samples are heap work and page faults. The pool caches 1,024 blocks of 1,464 B, but the backlog can reach 8,192.

**C. Unreliable 1,200 B ping-pong, p50 33.5–40 µs**

The floor with raw sockets and the same thread layout is 18 µs. About 80% of the 15.5 µs above that floor is the AEAD (4 × 3–5 µs).

The other costs:

- the mutex is contended on 99% of sends, about 1.5 µs;
- half of the `recvfrom` calls return WouldBlock.

**D. TCP bulk, 64 KiB messages, 210–370 MB/s**

- The AEAD takes 94% of the time on both sides.
- The client network thread waits **271 µs per message** on the mutex, because the application thread holds it through the whole seal.

**Top 10 hotspots, mapped to the workstreams**

| # | Hotspot | Location | Workstream |
|---|---|---|---|
| 1 | Monocypher ChaCha20-Poly1305: 380–440 MB/s, and 449 ns even for 46 B | `src/crypto/cipher.cpp:26–44`, `session.cpp:118` and `:413` | A |
| 2 | Loopback send syscalls | `net.cpp:284` and `:314` | B, C |
| 3 | One datagram, one AEAD and one syscall per small reliable message | `udp.cpp:282–306` | B |
| 4 | A standalone ack every 4 packets | `udp.cpp:360–367`, `session.cpp:441` | E3, K3 |
| 5 | The global `recursive_mutex` held during AEAD and syscalls | `node.cpp:363` and `:619` | K1, D |
| 6 | O(window) work on `std::map`: 2 scans per ack, 1 scan per loop pass, one allocation per insert | `udp.cpp:389` and `:453–478`, `node.cpp:250` | E5 |
| 7 | One `recvfrom` per datagram, plus an extra WouldBlock call | `udp.cpp:35–51` | G, K4 |
| 8 | Fragments are not pipelined | `udp.cpp:313–334` | K2 |
| 9 | Pool too small for the backlog | `buffer_pool.cpp:60–69`, `node.cpp:92` | K5 |
| 10 | Extra copies, under 3% everywhere | `node.cpp:73`, `session.cpp:346` | H |

Small costs: `Clock::now` takes 17 ns, under 1% everywhere; `std::function` 1 ns; the event queue 0.1–0.4 µs per message; an uncontended lock 6 ns.

**What the profile changes in the plan**

- AES-GCM goes through BCrypt in 254 ns for 1,366 B (*measured*). BCrypt's ChaCha20-Poly1305 is only 1.45× faster than Monocypher, so it is not an option. libsodium's AES-GCM (A2) stays the choice, because it has no per-call cost on the CNG side.
- Phase 1 gets a set of quick wins, workstream K below, that need no protocol change.

### K. Quick wins from the profile, no wire change

- [x] **K1. Take the AEAD and syscalls out of the global lock.**
  - Reserve the sequence number and the window slot under the lock, then seal and send outside it.
  - Hold per-peer TX state under its own small lock.
  - This removes the 271 µs per message wait on TCP, the 6.4 µs per message wait in the flood, and about 1.5 µs per round trip. It is the first step before C and D.
  - *Done (phase 0).* The lock now only guards protocol state. A thread that holds it stages its I/O into an outbox (datagrams with their header and nonce, TCP frames reserved in the send queue) and seals and sends after releasing it. The loop thread opens packets and calls `recvfrom`/`recv` without the lock, since the receive state is its own. TCP frames become writable in reservation order, so concurrent senders keep the stream ordered, and one thread at a time owns the socket for writing. Peers are `shared_ptr`s so a thread sealing outside the lock keeps its peer alive. No per-peer lock was needed.
- [x] **K2. Pipeline fragmented sends.**
  - Flush the USO batch every 6–8 fragments so the receiver starts decrypting while the sender seals the rest.
  - Estimated: −30% scene latency even with today's cipher.
  - *Done:* batches are sealed and sent in chunks of 8 datagrams (`kPipelineChunk`).
- [x] **K3. Fewer standalone acks during floods.**
  - Ack every 16 packets, or once per RTT, and piggyback acks on data more often.
  - Keep immediate acks on holes so E stays fast.
  - Estimated: −25% CPU in the flood.
  - *Done:* `kAckEvery` = 16, and messages launched from the backlog may carry an ack. Holes are still acked at once.
- [x] **K4. Skip the extra `recvfrom` that only returns WouldBlock.**
  - *Done:* when a blocking poll was woken by a single datagram and the previous wakeup held only one too, the loop goes back to poll instead of probing.
- [x] **K5. Size the datagram pool to the backlog,** or keep tiny payloads inline in a slab ring. This removes the 28% of heap work and page faults on the application thread.
  - *Done:* the datagram pool caches up to backlog + window + 1,024 blocks.
- [x] **K6. Seal straight from the user buffer into the TX frame, and decrypt straight into the event buffer.** About 3–4% on TCP.
  - *Done for TCP,* in both directions, for uncompressed single-part messages. Not done for UDP: datagrams are still copied into the batch buffer before sealing, and reliable fragments are still reassembled by copy.
- [x] **K7. Read the clock once per loop pass or per send call.** Under 1%.
  - *Done:* the clock is read once each time the lock is taken (`now_`).

**Phase 0 results** (*measured*, `zephyr_bench`, pinned to CCD 0, three before/after pairs run interleaved, median of each side; raw files in `bench/results/phase0/`, which git ignores):

| Metric | Before | After | Change |
|---|---|---|---|
| TCP 1,200 B flood | 130 K msg/s | 164 K msg/s | +26% |
| TCP 16 KiB flood | 12.3 K msg/s | 14.8 K msg/s | +21% |
| TCP 40 B flood | 778 K msg/s | 879 K msg/s | +13% |
| UDP unreliable 1,200 B flood | 75.9 K msg/s | 84.0 K msg/s | +11% |
| UDP reliable 40 B flood | 112 K msg/s | 119 K msg/s | +7% |
| Scene duplex UDP, p50 / p99 | 125 / 306 µs | 31 / 134 µs | −75% / −56% |
| Scene duplex TCP, p50 / p99 | 124 / 305 µs | 68 / 176 µs | −45% / −42% |
| Scene 1,000 objects, one fragmented message (`udp-frag`), p50 | 384 µs | 301 µs | −22% |
| `udp-frag+deferred`, render-thread cost | 247 µs | 35 µs | −86% |
| Connection, p50 | 918 / 884 µs (TCP / UDP) | 801 / 829 µs | −13% / −6% |
| UDP round trip, p50 | | | +1 to +4% |

Caveats:

- Run-to-run noise stays large even when pinned: the machine alternates between a fast and a slow state, about 60% apart, and p99 values under loss are bimodal (about 4 ms or 16 ms). Single runs are not enough to judge a p99.
- `udp-frag+deferred` now seals on the loop thread, so its latency went up (p50 +21%) while the render-thread cost fell by 86%. That is the intended trade-off of `Deferred`.
- An interleaved A/B on round trips alone shows p50 1–4% slower on UDP. With no contention, the new structure only adds fixed cost: two lock acquisitions per datagram, the outbox, `shared_ptr` reference counts, and a pooled batch buffer per send. Reusing the batch buffer and taking the lock once per received datagram are the obvious next steps.
- Pitfall met during K1: once `wake()` no longer takes the node lock, `drain_wake()` must still be serialized with it (`wake_mutex_`). Otherwise a wakeup can be lost, and the loop sleeps until its 1 s poll timeout. This stalled TCP floods in about a third of the runs before it was fixed.
- `zephyr_compare` has not been rerun yet.

Behaviour changes visible to users (documented in the README):

- `Deferred` on UDP now leaves sealing to the loop thread as well as the syscall. On TCP the caller still seals, and only the write is deferred.
- `send()`, `send_to()` and `broadcast()` may be called from several threads at once. On TCP each thread's messages stay in order; `broadcast()` no longer holds the lock while sending to each peer.
- Closing a TCP peer no longer resets its socket at once: the last queued frames are flushed (`final_flush`), and the socket closes when the `Peer` is destroyed.

Tests: the suite now has 46 tests (43 + 3), all passing in Release and Debug. The new ones in `tests/test_features.cpp` cover concurrency: `tcp_concurrent_senders_keep_each_thread_in_order`, `udp_concurrent_reliable_senders_with_loss_and_echo` (5% loss, echo) and `disconnect_and_stop_while_threads_are_sending`.

Locking model after phase 0 (also in the comment block of `src/node_impl.hpp`):

- `mutex_` (recursive) guards protocol state only. Code holding it stages I/O into an `Outbox` through a `Scope`, and `execute()` seals and sends after the lock is released.
- `io_mutex_` (shared) is held shared by other threads while they use the UDP socket, and exclusively by `shutdown()`; `io_generation_` drops batches staged before a shutdown.
- `wake_mutex_` serializes `wake()` and `drain_wake()`.
- Lock order: `io_mutex_` → `mutex_` → pools, events, wake.
- The loop thread owns the receive state (rx buffers, window, reassembly) and is the only thread that reaps peers.

**Phase 1 progress** (workstream A, Linux, i7-11390H, loopback only)

Done:

- **A1.** The initiator sends a mask of offered suites (init: 33 B); the responder picks the strongest common suite and returns its id (response: 129 B). Offer and choice are in both signed transcripts and in the key derivation, so stripping AES from the offer or rewriting the choice makes the handshake fail (`AuthenticationFailed`). An offer without ChaCha20-Poly1305, or with nothing in common, is refused. Protocol version 3. `NodeConfig::enable_aes_gcm` (default true) can force ChaCha20-Poly1305.
- **A2, differently from the plan.** `src/crypto/aes_gcm.cpp` is an own AES-256-GCM on AES-NI + PCLMULQDQ (4-block aggregated GHASH, 4-way CTR), not libsodium's code: nothing had to be downloaded, and it can be checked against OpenSSL here. Verified against OpenSSL tags for sizes 0 to 4096 (`tests/test_core.cpp`), including in-place use and tampering. It is not interleaved (CTR pass, then GHASH pass) and does not use VAES yet (A7).
- **A3.** CPUID check at run time (AES, PCLMULQDQ, SSSE3, SSE4.1); only the functions of `aes_gcm.cpp` carry `__attribute__((target(...)))`, no global `-maes`. There is no software fallback: without hardware AES, `supported_suites()` offers ChaCha20-Poly1305 only. ARM64 is not implemented yet (stubs, so ChaCha is used there).
- **A4.** `CipherState::init` expands the key and the powers of H once per session. ChaCha still re-initializes its context per packet.
- **A8, done:** nonce is 4 zero bytes + 64-bit counter, one key per direction, a retransmission gets a new counter; the tag is checked in constant time before any plaintext is written; no software AES.
- **A8, done since:** rekeying (BLAKE2b ratchet) and counting failed decryptions against the integrity limit; see "Phase 1 progress, A8" below. Until then a session was closed (`Error::Closed`) once 2^32 packets were sealed under one key.
- **A3 on ARM64, not done:** `aes_gcm.cpp` has no ARMv8 Crypto Extensions path (no ARM64 hardware here to test it on), so ARM64 machines negotiate ChaCha20-Poly1305. To do: `vaeseq`/`vaesmcq` + `vmull_p64` GHASH, detected with `getauxval(AT_HWCAP) & HWCAP_AES` / `HWCAP_PMULL` on Linux and `PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE` on Windows, checked against the same OpenSSL vectors.

Measured (*measured*, `zephyr_bench --quick`, single run each, same machine, loopback; noise is large, so read the order of magnitude):

| Metric | ChaCha20-Poly1305 | AES-256-GCM |
|---|---|---|
| seal 32 B | 536 ns | 85 ns |
| seal 1,400 B | 3,944 ns | 503 ns |
| seal 16 KiB | 39.7 µs | 4.9 µs |
| bulk | 0.4 GiB/s | 3.0 GiB/s |
| TCP round trip 1,200 B, p50 (whole stack) | 21.9 µs | 12.2–17.4 µs |
| UDP+lz4 round trip 1,200 B, p50 | 22.4 µs | 11.8 µs |

`zephyr_compare` has still not been rerun (it is not in this checkout).

Linux notes:

- `bench/zephyr_bench.cpp` did not compile with GCC 13 (`-Werror=range-loop-construct`); fixed.
- Tests and the benchmark now listen on `127.0.0.1` only (`ZEPHYR_DEFAULT_BIND_ADDRESS`, set by the Makefile for `tests/` and `bench/`). The library default stays `0.0.0.0`. The single-socket CCD pinning has no effect on this machine (one L3 domain).
- Tests: 51 (46 + 5), all passing in Release, and in Debug with ASan + UBSan. LeakSanitizer reports 21 bytes in `Probe` (`tests/test_node.cpp`); the same report exists on the commit before this work.

**Phase 1 progress, A8: key update and integrity limit** (Linux, i7-11390H, loopback only; protocol version 4)

Design: **the key epoch is implied by the sequence number**, and each epoch's key comes from the previous one through a one-way ratchet.

- Each direction's 64-bit sequence space is cut into epochs of 2^22 *sequence units*. Epoch *e* is sealed with K(e), and K(e+1) = BLAKE2b(key = K(e), `"zephyr/ku"` ‖ e+1 ‖ suite). K(0) is the handshake's directional key. The header does not change shape: the sequence is already in it, in the nonce, and in the associated data.
- A frame takes `1 + length / 64 KiB` units, so one key protects at most about 2^22 frames and 2^38 bytes (2^22 × 64 KiB, plus one frame). That stays under the AES-GCM limits: RFC 9001's 2^23 packets, and about 2^-60 confidentiality advantage by draft-irtf-cfrg-aead-limits. Without the units, a TCP session of 16 MiB messages would put 2^46 bytes under one key. UDP datagrams always take one unit. ChaCha20-Poly1305 rekeys on the same schedule; it does not need it for its limits, but one rule for both suites is simpler and gives both forward secrecy within a session.
- **Why not an explicit key-update message or a key-phase bit (QUIC)?** Both need a state machine: when the sender may update again (QUIC waits for an ack in the new phase), and how the receiver tells a late packet of the old phase from one of the next phase. A message can be lost, reordered or replayed. With the epoch implied by the authenticated sequence there is nothing to lose or forge, and both sides switch at the same packet without talking. The cost: the epoch length is a protocol constant, hence the version bump. A one-bit key phase would also not handle the byte limit on TCP, where the receiver must know the next sequence exactly; the units do.
- **Sender.** The sequence is reserved under the node lock (K1) and the frame is sealed later, outside it, possibly by another thread. Each epoch's key is therefore an immutable, reference-counted `CipherState`. `SendKeys::next_sequence` ratchets when a frame starts a new epoch (one predictable branch per frame). A UDP batch captures the keys it needs (current, plus previous only when one of its frames is older) when it is closed, still under the lock that reserved its sequences; a TCP send captures the current key with its sequence. A key is wiped when the last holder drops it. The batch already took one reference count per batch (the peer), so this adds one more; nothing per datagram.
- **Receiver UDP.** `ReceiveKeys` holds the current epoch's key, the next one (derived in advance), and the previous one. The previous key is kept only while the replay window can still accept one of its sequences, then wiped. With epochs at least as long as the window (512, enforced), a datagram the window accepts is never older than the previous epoch. The ratchet moves forward only when a packet of the next epoch authenticates; a packet two epochs ahead is refused without trying. So a forged "key update" (a packet claiming the next epoch) fails authentication and moves nothing, and the ratchet never goes back.
- **Receiver TCP.** The sequence must equal the expected one, which now advances by the frame's units. A large frame can jump over whole epochs; the receiver derives the skipped keys on the way, which cannot be abused because the sequence was fixed in advance.
- **Replay.** The window and the stream counter run over the global sequence, which never restarts, so anti-replay works across epochs unchanged. A packet from an old epoch is refused by the window before any key is tried. There is no negotiation in the rekey, so nothing to downgrade, and protocol 3 peers are refused by the header check.
- **Wrap.** A session that reaches 2^62 units (centuries at any rate) is closed with `Error::Closed`, never wrapped.
- **No lost or duplicated reliable messages.** A retransmission takes a new sequence, so it is sealed with whatever key is current. The reliability layer never sees the epoch change.
- **Limitation.** A UDP receiver that loses a whole epoch in a row (2^22 consecutive datagrams) cannot open the next one. The session then stops receiving and ends at the idle timeout. On a real path that means minutes of total loss, after which the idle timeout (30 s by default) has already closed it.

Failed decryptions:

- `NodeStats::decryption_failures` counts received packets of established sessions that fail authentication: forged, corrupted, or for a key the session no longer holds. Packets refused by the replay window are not counted (no key was tried).
- **Policy.** A TCP session is closed at the first failure, as before: a stream cannot lose a frame. A UDP session is closed with `Error::DecryptionFailed` once its count exceeds the integrity limit of its suite, over the session's lifetime and across all keys: 2^52 for AES-GCM and 2^36 for ChaCha20-Poly1305 (RFC 9001, section 6.6). Lower thresholds were rejected on purpose. A forged datagram only needs the peer's address and port, so a threshold of a few hundred would let an off-path attacker cut any session cheaply. Below the integrity limit, forgeries have negligible odds and are simply dropped. Rate limiting the opens is left out for the same reason: it would drop the legitimate packets too.

Test hook: `zephyr::testing::set_rekey_shift()` and `set_integrity_limit()` in `zephyr/crypto/cipher.hpp`. They are process-wide, read when a session installs its keys, and only for tests: both ends must use the same epoch length, which holds in one process. Tests use epochs of 512 packets.

Tests (12 new, in `tests/test_rekey.cpp`; 70 in all). The network tests run through a UDP relay on 127.0.0.1 that can drop, delay (reorder), record and inject datagrams.

- Key schedule:
  - both sides ratchet in step over 20 epochs;
  - each epoch's key is distinct and deterministic;
  - a packet sealed under the old key and claiming the next epoch is refused without moving the receiver;
  - the previous key is kept exactly while the window needs it;
  - a packet two epochs ahead is refused;
  - a stream follows frames that skip epochs;
  - keys captured before a ratchet still seal their epoch;
  - integrity limits and the hook, and a protocol 3 header is refused.
- `udp_rekey_under_loss_and_reordering_keeps_reliable_messages_in_order`: 6,000 reliable messages, 5% loss and reordering both ways, at least 11 key updates, order and content checked, no failed decryption.
- `udp_rekey_with_reordering_loses_no_datagram_late_across_an_epoch`: 5,000 unreliable datagrams with reordering and no loss. All of them arrive, including the ones delayed past an epoch boundary (the relay counts them, more than 0), so the previous key works.
- `tcp_rekey_keeps_order_with_frames_that_skip_whole_epochs`: small frames, 70 KiB, 1 MiB and one 36 MiB frame (577 units, jumps an epoch), in both directions.
- `concurrent_senders_keep_their_order_across_rekeys_on_both_transports`: 4 threads mixing queued, inline and deferred sends, TCP and UDP with 5% loss. This is the sealing-outside-the-lock case, also run under TSan.
- `replayed_and_forged_packets_after_rekey_are_rejected`. After 5 or more key updates:
  - every recorded datagram is replayed: nothing is delivered and nothing is counted as failed;
  - a forged next-epoch packet and an epoch-0 packet moved into the current epoch both fail, and are counted;
  - the session goes on in order.
- `udp_session_is_closed_past_the_integrity_limit`: with a limit of 8, eight forged datagrams leave the session up, and the ninth closes it with `DecryptionFailed`.

Hot-path cost. The hot path gains one compare and branch per frame on each side (the epoch check), plus one reference-count increment per UDP batch or TCP message for the captured key. A ratchet costs one BLAKE2b and one AES key expansion per epoch.

Measured with `zephyr_bench --quick --filter micro|rtt`: 6 passes of each binary, interleaved (3 with the old one first, 3 with the new one first), under the shared bench lock. Another agent was using the machine meanwhile (load average 3–4), so the medians spread by up to 1.5×. Even `raw-udp`, which runs identical code in both binaries, moved by 4–8% between them. The minimum is the uncontended run:

| Metric | Before, min / median | After, min / median |
|---|---|---|
| seal 32 B, ChaCha20-Poly1305 | 389 / 637 ns | 370 / 574 ns |
| seal 32 B, AES-256-GCM | 68 / 104 ns | 67 / 97 ns |
| seal 1,400 B, AES-256-GCM | 435 / 660 ns | 423 / 699 ns |
| raw UDP round trip 40 B (no Zephyr) | 6.8 / 9.8 µs | 6.9 / 10.6 µs |
| UDP round trip 40 B, loop | 9.0 / 13.7 µs | 9.0 / 16.8 µs |
| UDP reliable round trip 40 B, loop | 13.0 / 14.5 µs | 9.5 / 16.2 µs |
| TCP round trip 40 B, app | 13.7 / 20.6 µs | 13.7 / 21.8 µs |
| TCP round trip 1,200 B, loop | 15.6 / 20.0 µs | 12.2 / 24.6 µs |

The minima are equal. The medians are higher by about as much as the raw socket baseline moved, so on this machine the two cannot be told apart. A cost below about 5% of a round trip cannot be ruled out. Rerun on a quiet machine before trusting the medians.

Not done for A8:

- A **UDP receiver that loses a whole epoch** in a row cannot catch up (see the limitation above). Deriving up to a few epochs ahead on a valid tag would fix it, at the cost of letting forged packets buy a few extra key derivations.
- **ARM64 hardware AES** (see A3 above).
- **Windows**: the test relay in `tests/test_rekey.cpp` uses Winsock under `_WIN32`, but it was only compiled and run on Linux. *Now built and run on Windows/MSVC, see "Windows: E4 and C2".*

**Phase 1 progress, workstream E** (Linux, loopback, no wire change)

- **E1 done.** `on_ack` marks a packet lost when it is 3 or more packets behind the largest acknowledged one, or behind it at all and older than `9/8 · max(srtt, latest_rtt)` (+50 µs). The "since last send" guard of `srtt·1.25 + 1 ms` is gone; a packet already resent waits for the time threshold again, so one ack cannot trigger it twice.
- **E2 partly.** The timeout is now `srtt + max(4·rttvar, 1 ms) + ack delay` with the floor `reliable_min_rto` lowered from 5 ms to 1 ms (now a `std::chrono::microseconds`). Expired packets are still all resent; there is no dedicated tail probe or PING.
- **E3 partly.** Ack delay 1 ms → 250 µs. Acks are still sent per received packet rather than once per receive batch (that comes with G3).
- **E4 partly.** Timers are in microseconds: `net::poll` takes microseconds and uses `ppoll` on Linux. Windows used to round up to the millisecond (`WSAPoll`); it now uses a high-resolution waitable timer, see "Windows: E4 and C2". No heap or timer wheel.
- **E5 not done.** The in-flight `std::map` is still scanned on every ack and every `poll_timeout`.

Measured (`zephyr_bench --quick --filter scene-loss`, 100 objects @ 240 FPS, three runs after, one run before; p99 is bimodal so read the range):

| Metric | Before | After |
|---|---|---|
| udp-rel, 1% loss, p99 | 4.4 ms | 0.2–1.6 ms |
| udp-rel, 5% loss, p99 | 8.4 ms | 1.7–3.3 ms |
| udp-rel, 1% loss, late frames | 3.2% | 0.0% |
| udp-rel, 5% loss, late frames | 11.3% | 0.2–0.9% |

The 1.7 ms target at 1% loss is reached on this machine. The remaining tail comes from a lost last packet of a frame, which only the timeout can recover (about 1.3 ms).

**Phase 1 progress, workstream E, completed** (Linux, i7-11390H, loopback only, no wire change)

Done:

- **E5.** The in-flight `std::map` is gone. `SentWindow` (`src/node_impl.hpp`) is a ring of 256 slots indexed by sequence number (the window keeps every live sequence within 256 of the oldest), allocated on the first reliable send, and its live slots are also linked in transmission order. An ack visits only what it covers: the slots below its floor, then one per bit set in its bitmap (`countr_zero` over four 64-bit words). Loss detection walks the list from the datagram sent longest ago and stops at the first one still in time. `poll_timeout` and the maintenance pass read three per-peer deadlines (ack delay, loss timer, probe) in O(1) instead of one per datagram in flight. No heap of deadlines was needed: with one probe timer per peer (RFC 9002) there is no per-datagram deadline left to order, and `poll_timeout` was already O(peers) for keepalives.
- **E1, refined.** Thresholds now compare send order, not sequence numbers: each transmission gets a number, so a retransmission is judged against what was sent after it, as a new packet number would be in QUIC, instead of the old "already resent, wait for the time threshold again" rule. A loss timer resends a datagram once it passes the time threshold, without waiting for another ack (before, a datagram one or two behind the last acked one waited for the next frame's ack or for the timeout). An ack of a datagram sent several times counts with its first transmission: crediting the last one made every datagram sent before a probe look lost when the ack was for an earlier copy (found by the new stalled-receiver test: 59 spurious retransmissions out of 65 datagrams).
- **E2, tail probe.** One probe timer per peer, from the last transmission. The first expiry is a tail probe (RFC 8985): it resends the datagram sent last after `min(PTO, 2·srtt + ack delay + 100 µs)` (about 0.4 ms on loopback instead of 1.3 ms). The next expiries wait for the PTO, `srtt + max(4·rttvar, 1 ms) + ack delay` (floor `reliable_min_rto`), doubled each time up to 2 s, and resend the datagram sent last and the one sent longest ago. An ack that acknowledges something resets the backoff. Expired datagrams are no longer all resent at once. A datagram unacknowledged for `idle_timeout` closes the session, as before. `NodeStats::tail_probes` counts the tail probes (also included in `retransmissions`). No PING probe: there is always a datagram in flight to resend.
- **A sleeping loop missed the probe timer** (a bug of the old code too). A reliable send from an application thread created a deadline that the network thread, asleep with a timeout computed before the send (often the 5 s keepalive), did not know about. When the datagram and the ack both went missing, the repair waited for the next packet or keepalive: in the scene benchmark, for the next frame (about 4.2 ms, the "late" frames). The loop now publishes the time it plans to wake up (`loop_wake_at_`, under `mutex_`); a sender whose new deadline is earlier arms a timerfd in the loop's poll set (Linux, one `timerfd_settime` per burst, no early wakeup) or wakes the loop (elsewhere).
- **E3 / G3-lite.** Immediate acks (hole, duplicate, every 16th packet) are no longer sent per datagram: during a receive batch the peer is marked, and one ack goes out before the next dispatch of events or at the end of the batch. A burst behind a hole, whose datagrams deliver nothing until the hole is filled, costs one ack instead of one per datagram. Dispatching only at the end of the batch was tried and dropped: it put the `recvfrom` that ends the batch in front of every callback, +0.5 µs (5%) on the `loop` round trips, measured in 3 interleaved pairs. "One ack every 2 packets" was not adopted: the 250 µs delayed ack plus every-16 (K3) stay, and the tail probe accounts for the ack delay.
- **E4, Linux.** Besides microsecond `ppoll` and the O(1) deadlines, the network thread sets its timer slack to 1 µs (`PR_SET_TIMERSLACK`, when `high_resolution_timers` is on; the default 50 µs is an eighth of a tail probe on loopback).

Not done:

- **E4, Windows.** `WSAPoll` still rounds timeouts up to the millisecond, so a tail probe there waits at least 1 ms. Options, not coded: a high-resolution waitable timer (`CreateWaitableTimerExW` with `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`, Windows 10 1803+) waited together with the sockets, which `WSAPoll` cannot do, so it means `WSAEventSelect` + `WaitForMultipleObjectsEx` (64 handles at most) or moving the loop to IOCP (`GetQueuedCompletionStatusEx` with a high-resolution timer posting a completion, which is also C2's wake-up). On non-Linux platforms the "sleeping loop" fix falls back to `wake()`, one loopback datagram per burst. None of the new code was built on Windows here; the relay tests are compiled out there (`#ifndef _WIN32`, POSIX sockets).
- **G3 in full** (`recvmmsg`, dispatch after the batch) and G2.

Measured (*measured*, interleaved before/after pairs, before = commit 7335549; the machine was not idle and alternates between a fast and a slow state, so read the ranges):

`zephyr_bench --filter scene-loss` (100 objects in 3 reliable messages @ 240 FPS, 2 s, about 1,440 samples per run), 4 pairs, values of each run:

| Metric | Before | After |
|---|---|---|
| udp-rel, 1% loss, p99 | 1,437 / 1,645 / 2,971 / 1,460 µs | 258 / 197 / 244 / 249 µs |
| udp-rel, 5% loss, p99 | 1,741 / 1,554 / 4,768 / 1,723 µs | 643 / 534 / 582 / 484 µs |
| udp-rel, 5% loss, max | 4,443–6,803 µs | 1,042–3,525 µs |
| udp-rel, 5% loss, late frames | 0.3–1.9% | 0.0% |
| udp-rel, p50 (1% / 5%) | 43–73 / 33–75 µs | 31–49 / 33–48 µs |

These 4 pairs were run before the last change (dispatch per datagram, see E3); 2 more pairs with the final code: 1% loss p99 1,567 / 1,550 µs → 286 / 192 µs, 5% loss p99 1,752 / 3,642 µs → 637 / 686 µs, late frames 0.7–1.0% → 0.0%. An earlier series of 4 pairs, before the sleeping-loop and Karn fixes, gave 1%: 256–1,549 µs and 5%: 596–1,771 µs, with a max stuck at 4.2–4.5 ms (the next frame). A scratch harness (same traffic, 6 s, 4,320 samples, 3 pairs) agrees: 1% loss p99 1,396–1,417 µs → 164–195 µs, 5% loss p99 1,460–4,042 µs → 480–647 µs; at 5% about one frame in 30 needs a tail probe.

Against the plan's targets: the p99 at 1% loss (target 1.7 ms, QUIC 1.7 ms) is about 0.25 ms, at 5% about 0.5–0.65 ms.

No regression found without loss:

- `--quick --filter rtt`, 3 + 5 interleaved pairs after the final change: the `loop` round trips (network thread only) are unchanged (udp/loop/40 9.0 → 9.1 µs, udp-rel/loop/40 9.5 → 9.5 µs, all UDP `loop` cases within ±3%). The `app` cases are bimodal on both sides (clusters around 10 and 12 µs); the mean change of the medians over the 24 `app` cases is +1.2%, with single cases from −12% to +17% (udp-rel/app/1200: 11.6–15.2 µs before, 11.9–14.0 µs after). A reliable send from an application thread now costs one `timerfd_settime` when the loop sleeps longer than the new probe deadline, typically once per burst.
- `--quick --filter throughput`, 3 pairs: no change beyond the noise (UDP reliable 40 B 242–261 K → 249–258 K msg/s, reliable 1,200 B 197–278 K → 296–374 K msg/s; mean change of the UDP medians +5%).
- No-loss reliable scene in the scratch harness, 2 pairs: p99 121–432 µs before, 148–150 µs after, with 5–6 spurious tail probes per 960 frames (one duplicate datagram each).

Tests: 64 (58 + 6), in `tests/test_features.cpp`, through a relay on 127.0.0.1 that drops, holds (reorders) or forwards each datagram by kind and rank, so the loss is deterministic:

- `udp_lost_last_datagram_of_a_burst_is_resent_by_a_tail_probe`;
- `udp_loss_is_repaired_when_the_sender_hears_nothing_after_a_burst` (the last datagram and the only ack are lost; fails on the old code, which waited for the 5 s keepalive);
- `udp_hole_is_repaired_by_loss_detection_without_a_probe` (one datagram behind: the time threshold, through the loss timer);
- `udp_burst_behind_a_hole_is_acknowledged_once_per_receive_batch` (65 messages, the receiver stalled 150 ms, the first of the burst lost: at most 16 acks, the old code sent one per out-of-order datagram; it also caught the Karn bug above);
- `udp_reliable_delivery_survives_a_fixed_pattern_of_loss_and_reordering` (3,000 messages of 8 B to 3 KB, ordered and unordered channels, every 11th reliable datagram dropped, every 7th overtaken, every 5th ack dropped: exact content, order, once each, through many turns of the ring and a full backlog);
- `udp_sender_backs_off_and_times_out_when_nothing_comes_back` (everything dropped: exactly one tail probe, 3 to 60 probes in the 1 s `idle_timeout`, then `Error::Timeout`).

All 64 pass 10 times in a row in Release, 3 times in Debug with ASan + UBSan (no report), and 10 times with ThreadSanitizer (`setarch -R`), which reports nothing.

**Phase 2 progress, B-lite: packing queued small reliable messages** (Linux, loopback; superseded by protocol 5, see "Phase 2 progress, workstream B and H2" below: the `kPacked` flag no longer exists)

A restricted form of B that keeps per-datagram reliability, so the ack and retransmission code is unchanged:

- When a small ordered reliable message has to wait in the backlog (the window of 256 datagrams is full) and the datagram queued last belongs to the same channel, is the previous message of that channel, and has room, the message is appended to it instead of taking a datagram of its own. A new header flag `kPacked` marks such a datagram: after the 6-byte reliable prefix come repeated `(length16, payload)`, and message *k* has channel counter *first + k*. A datagram that was already launched is never modified, so a retransmission is still the same bytes.
- No added latency: a message that can be sent at once is sent at once. Only messages that were queued anyway share datagrams. Compressed, fragmented, unordered, sequenced and unreliable messages are not packed.
- The receiver delivers each inner message through the same ordered path (duplicates, holes and reordering handled per message). `NodeStats::messages_packed` counts the messages added to a queued datagram.
- Test: `small_reliable_messages_are_packed_and_stay_ordered_under_loss` (6,000 messages of 8 to 200 B on two channels, 50% loss on the sender, 10% on the receiver, order and content checked per channel, `messages_packed > 0`). Tests: 52, all passing in Release and in Debug with ASan + UBSan.

Measured (`zephyr_bench --quick --filter throughput`, two runs): reliable 40 B flood 223 K → 236–238 K msg/s (+6%), and the 18 K backpressure refusals of the flood are gone. The gain is small because the flood is now limited by the cost of the `send()` call on the caller (lock, copy, queue), not by datagrams; that cost belongs to C and D. The 2 M msg/s target of B needs C and D first, or a packet open at the sender (B1 to B3 in full).

**Check before phase 2: are small messages from an application thread slower since rekeying and E?** Earlier runs suggested `udp/app/40` and `udp-rel/app/40` (`--filter rtt`) 4–20% slower on 8327f8a (rekeying) and d16a9ab (E) than on 7335549, but they were taken in the machine's slow state. Re-measured on a quiet machine (load average about 1): 7335549, 8327f8a, d16a9ab and a3239e3 built from `git archive`, 16 passes of `--quick --filter rtt` with the order rotated each pass, plus 5 full-length passes. p50 in the fast state (raw UDP round trip under 8 µs, 9 runs each), and p50 divided by the raw UDP p50 of the same run (median and quartiles over 16 runs):

| Case | 7335549 | 8327f8a | d16a9ab | a3239e3 |
|---|---|---|---|---|
| udp/app/40, fast state | 9.44 µs | 9.72 µs | 9.76 µs | 9.75 µs |
| udp/app/40, ratio to raw | 1.38 [1.35–1.46] | 1.44 [1.37–1.72] | 1.38 [1.32–1.49] | 1.43 [1.39–1.50] |
| udp-rel/app/40, fast state | 10.77 µs | 10.74 µs | 10.63 µs | 10.24 µs |
| udp-rel/app/40, ratio to raw | 1.58 [1.45–1.73] | 1.57 [1.49–1.75] | 1.48 [1.43–1.65] | 1.51 [1.46–1.62] |
| udp/loop/40, fast state | 9.22 µs | 9.05 µs | 9.07 µs | 9.25 µs |

In the full-length passes the machine switched to its slow state after the first pass (raw UDP 6.8 → 10.6 µs for every binary), and the four binaries were then level (udp/app/40 14–18 µs, udp-rel/app/40 16–19 µs each). Conclusion: no regression is measurable. `udp/app/40` may be up to 3% (0.3 µs) slower since 8327f8a, well inside the spread between runs; `udp-rel/app/40` is not slower (a3239e3 is the fastest). The reported 4–20% came from the two machine states. The candidate causes (the `shared_ptr` capture of the key per batch, `timerfd_settime` per burst, the atomic counters) cost tens of nanoseconds per send at most; nothing was changed for this.

**Phase 2 progress, workstream B and H2: packets of frames, reliability per packet number** (Linux, i7-11390H, loopback only; protocol version 5)

Done: B1, B2, B3, B4 and H2. Not done: B5 (PMTU discovery). The wire changed once, for all of them.

*Wire format (UDP).* The 18-byte header is unchanged: `magic(2) version(1) kind(1) flags(1) channel(1) length(4) sequence(8)`, then the sealed body and the 16-byte tag; the header is the associated data. The body of a `Data` or `Ack` packet is a list of frames read until its end (`include/zephyr/pipeline/frames.hpp`, `src/pipeline/frames.cpp`):

| Frame | Encoding |
|---|---|
| ACK | `0x40`, largest acknowledged (varint), ack delay in µs (varint), extra range count (varint), first range (varint), then per extra range `gap (varint), range (varint)`: QUIC's encoding (RFC 9000, 19.3). At most 16 ranges (measured: raising the limit to 64 changes nothing, see "ACK range limit" below). |
| MESSAGE | `0x80 \| flags`, channel (u8), `[id u32]`, `[index u16, count u16, offset u32]`, `[length (varint)]`, payload. Flags: `Reliable 0x01`, `Unordered 0x02` (reliable only), `Sequenced 0x04` (unreliable only), `Compressed 0x08`, `Fragment 0x10`, `ToEnd 0x20`: no length field, the payload runs to the end of the packet (like a QUIC STREAM frame without LEN). The sender uses `ToEnd` only for a message that fills a packet of its own and would not fit with its length field (1,359–1,360 B reliable, up to 1,364 B unreliable): without it these were fragmented into two packets, and the 42-object messages of the scene benchmark (1,360 B, which fitted one datagram in protocol 4) took two packets each. The id is present when the message is reliable, sequenced or a fragment: the channel counter of a reliable message (ordered and unordered counters are separate, 32 bits on the wire), the message number of an unreliable one. Index, count (1 to 128) and byte offset are present for a fragment; pieces may have any size, and the piece of index count − 1 ends the message. |

Varints are QUIC's (1, 2, 4 or 8 bytes, the two high bits give the length); fixed integers are little endian. A compressed message is `original size (u32)` then the LZ4 data, as before. On UDP the header flags only summarize the packet: `kReliable` when it carries reliable frames (it is ack-eliciting), `kAckIncluded` when it carries an ACK frame; the header channel is 0. `Ping`, `Close` and `HandshakeDone` packets have an empty body, TCP frames are unchanged (one message per `Data` frame, `kCompressed` only). A packet with a malformed frame is dropped whole, before any frame is used or its number acknowledged. Protocol 4 peers are refused by the header check. Constants: packets of at most 1,400 B (1,366 B of frames), a full fragment piece of 1,350 B.

*Packet number and A8.* The packet number is the header sequence: reserved under the node lock when the packet is closed, unique per direction, never reused (a retransmission is a new packet). So nothing changes for the AEAD nonce, the replay window (512 packet numbers), or the key epoch, which is still derived from the sequence (2^22 packets per key on UDP, one unit per datagram): the frames of a lost packet are framed again into a new packet, sealed with whatever key the new number falls in. A packet that is lost at the end of an epoch has its frames resent under the next key (tested). The receiver dedups by message, never by packet, so a replayed packet is still refused by the window before any key is tried and a resent frame is delivered once.

*Sending side.*

- **B3, staging.** Each UDP peer has a `Staging` (`src/node_impl.hpp`): the packets closed since the last flush, plus at most one open packet written in place, under `mutex_`. Frames go into the open packet until the next one does not fit; then it is closed. It is also closed at the end of `send_to()` (the lock scope ends: one packet per isolated message, the latency of before), at the end of a group of up to 64 `Queued` entries drained by the network thread or `flush()` (consecutive UDP entries without compression share one lock scope), by the loop and `flush()` for `Deferred` sends (the open packet stays open between `Deferred` calls; during a flood the loop keeps a packet less than half full open for up to 50 µs after its previous drain of that peer, `kDeferredCoalesce`, otherwise it closed a small packet at every pass: about 14 messages per packet instead of 26 in the 40 B `Deferred` flood), and before a control packet (`Ping`, `Close`). Closing adds the ack owed to the peer when it fits, reserves the packet number, and stages the packet for sealing outside the lock as before. A batch of packets goes out as runs of equal size (the last of a run may be shorter), one segmentation-offload call per run.
- **B2/H2, pieces.** A reliable message is copied once into a per-peer store, and cut into pieces (`OutChunk`): the whole message, or its fragments. Pieces are framed into packets in order, while the window has room: 256 ack-eliciting packets in flight for new pieces, up to 511 for retransmissions and probes. A packet in flight (`SentPacket`, in a ring indexed by send index) records the ids of the pieces it carries. When it is acknowledged its pieces are; when it is declared lost it leaves the ring and its pieces that no newer packet carries go back to a resend queue, framed again before any new piece. A piece is retired, and its memory released from the front of the store, once acknowledged; pieces live in a ring indexed by id (`ChunkRing`), so nothing is allocated per message. At most 65,536 pieces and 16 MiB of reliable messages per peer (waiting, in flight, or acknowledged behind an older one), beyond which `send_to` returns `WouldBlock` (the old backlog limit was 8,192 datagrams; a first limit of 16,384 pieces throttled the 40 B floods, whose acks take a few milliseconds under load).
- **B4.** A message too large for a packet of its own starts in the room left in the open packet (when at least 256 B are left, and, for a reliable one, when nothing waits before it), then fills whole packets (1,350 B pieces); the last piece leaves its room to the next messages. A message that fits in a packet but not in the open one closes it and starts the next one (not split). The size limit is unchanged: 64 full pieces.
- **E, unchanged guarantees.** Loss detection compares send indices (consecutive over the ack-eliciting packets, in send order): a packet is lost when 3 packets sent after it were acknowledged, or when one was and it is older than 9/8 RTT (loss timer). Every transmission has its own packet number, so an ack names the transmission that arrived: the RTT sample is never ambiguous and the "first transmission" rule (Karn) of workstream E is no longer needed. Probes: the tail probe frames again the pieces of the newest packet in flight that still has unacknowledged ones; later probes also those of the oldest. Probed packets stay in flight (an ack for them still counts).

*Receiving side.* Every sealed packet number goes into a list of up to 16 received ranges (acks cover non-eliciting packets too, so a lost unreliable packet is just a gap). Before the oldest range is dropped, the receiver sends an ack that still carries it: without this, a receive batch with more gaps than an ack has ranges made the sender declare 48 packets lost that had arrived (test below). Ranges more than 4,096 packet numbers behind the largest are dropped too. Acks are still delayed (250 µs, or every 16 ack-eliciting packets), immediate on a gap or a duplicate piece, once per receive batch, and piggybacked when they fit. A packet's frames are read in one pass into a scratch list (a malformed one drops the packet), then acks are handled, then messages; per-channel receive state is an array indexed by channel, not a hash map (a first version parsed every packet twice, validation then handling, and looked the channel up in a hash map per message: in a `perf` profile of the 40 B `Deferred` flood these were the main new costs of the receive side). Reliable messages are deduplicated per message: ordered ones by channel counter (behind the next expected, or a piece already held), unordered ones by a floor and the set of counters delivered above it. Fragment pieces are placed by offset; a message is delivered only if its pieces tile it exactly.

*Statistics.* `messages_packed` now counts the messages or pieces that shared a packet with an earlier one; `retransmissions` and `fast_retransmissions` count packets whose reliable frames were framed again (probes, losses).

Measured (*measured*, interleaved passes against a3239e3 built with the same benchmark source, loopback, single runs of `--quick`; the machine alternates between a fast and a slow state, so ranges are given):

`--filter throughput`, 5 interleaved pairs, msg/s, median [range]. The `+queued` and `+deferred` cases are new in the benchmark (same source for both binaries):

| Case | a3239e3 | Protocol 5 | Change |
|---|---|---|---|
| udp+queued/40 | 232 K [217–240 K] | 1.72 M [1.49–1.83 M] | ×7.4 |
| udp-rel+queued/40 | 657 K [603–670 K] | 1.57 M [1.38–1.58 M] | ×2.4 |
| udp+queued/1200 | 188 K [170–201 K] | 399 K [387–412 K] | ×2.1 |
| udp-rel+queued/1200 | 284 K [210–302 K] | 391 K [376–394 K] | ×1.4 |
| udp-rel+deferred/40 | 4.41 M [3.56–4.72 M] | 3.27 M [3.25–3.75 M] | ×0.74 |
| udp-rel+deferred/1200 | 392 K [273–404 K] | 418 K [398–435 K] | ×1.07 |
| udp/40, udp-rel/40 (inline) | 300 K, 255 K | 299 K, 373 K | unchanged (both bimodal: a full window makes the inline reliable flood pack, up to 4.4 M in 2 of 5 runs) |
| udp/1200, udp-rel/1200 (inline) | 240 K, 325 K | 238 K, 209 K | unchanged (bimodal) |

The 40 B `Queued` floods, which B-lite could not pack (its packing needed a full window, and each queued entry closed its datagram), now put about 27 messages in each packet. The `Deferred` reliable 40 B flood is the one regression: B-lite reached it through its backlog (a full window, then datagrams of about 28 messages appended to in place, no work for the loop until an ack), while protocol 5 frames each piece once into the open packet, and keeps per-piece state (store, ring, ack, retirement). A first version reached only 0.27× of a3239e3; three fixes found by `perf` brought it to about 0.75–0.9× (a scratch flood driver, 1 s runs alternated: 3.0–4.0 M against 3.7–5.7 M msg/s, one run each above 6.9 M): the receive side parses each packet once (it parsed twice) and indexes channels by array (hash map before), pieces live in a ring (a `std::deque` allocated and freed every 10 pieces), the limit of 16,384 pieces became 65,536 pieces and 16 MiB (the flood was throttled waiting for acks), and the loop keeps a half-empty `Deferred` packet open up to 50 µs during a flood (it closed one at every pass, 14 messages per packet instead of 26). What remains is CPU per message on all three threads, with no single hot spot.

`--quick --filter rtt`, 10 interleaved pairs, all in the machine's slow state (raw UDP 40 B about 10 µs): p50 divided by the raw UDP p50 of the same run, median [quartiles]. No regression on the application-thread cases (geometric mean of the 24 `app` medians: ×0.99); the `loop` cases are 0–5% higher. An earlier series of 12 pairs, partly in the fast state, gave minima 0.4–3% higher on the `loop` cases (0.05–0.3 µs) and the same on `app`.

| Case | a3239e3 | Protocol 5 |
|---|---|---|
| udp/app/40 | 1.49 [1.43–1.59] | 1.41 [1.31–1.50] |
| udp-rel/app/40 | 1.58 [1.51–1.75] | 1.58 [1.46–1.59] |
| udp/loop/40 | 1.36 [1.31–1.45] | 1.40 [1.13–1.45] |
| udp-rel/loop/40 | 1.42 [1.39–1.53] | 1.49 [1.28–1.53] |
| udp/app/1200 | 1.82 [1.67–1.88] | 1.71 [1.53–1.79] |
| udp-rel/app/1200 | 1.90 [1.76–2.07] | 1.81 [1.73–2.09] |
| udp-rel/loop/1200 | 1.70 [1.62–1.88] | 1.72 [1.68–2.14] |

`--filter scene-loss` (full length, 3 interleaved pairs, twice): p99 unchanged (udp-rel at 1% loss 171–294 µs before, 210–273 µs after; at 5% loss 475–570 µs before, 518–561 µs after; plain and fragmented unreliable within ±10%). **p50 of `udp-rel` under loss is higher**: at 5% loss 35.4–36.5 µs before, 42.5–45.5 µs after in this series, 36.2–39.7 µs before and 39.9–47.2 µs after in the first one; at 1% loss level in this series (35.1–39.8 against 35.1–36.1 µs), +10% in the first. **Cause found and fixed afterwards** (commit 4fdea92): the scene sends messages of 42 objects, 1,360 B, sized to fill one protocol 4 datagram (6-byte reliable prefix). With an 8-byte frame header they no longer fitted, so each was fragmented into two packets: twice the packets, and a frame late if either was lost. Such messages now go alone in a packet with a `ToEnd` frame (no length field). After the fix, 4 more pairs, all in the machine's slow state (every p50 about 3× higher, for both binaries): udp-rel p50 at 1% loss 81–104 µs before, 75–107 µs after; at 5% loss 101–114 µs before, 107–118 µs after; p99 within the run-to-run spread (5% loss 823–998 µs before, 866–960 µs after). The fast-state comparison remains to be rerun.

The same review found a real bug of the first protocol 5 commit, fixed in 4fdea92: a reliable message of 1,351 to 1,358 B (one packet, but longer than a fragment piece) was cut to its first 1,350 B, and delivered so. No test sent such sizes; `udp_messages_that_fill_a_packet_are_not_fragmented` now does (it fails on the old code). `--quick --filter scene` (3 pairs) was too noisy to compare: cases whose code did not change, such as TCP, moved by up to ×2 between the two binaries.

Tests: 85 (76 + 9). New ones:

- `tests/test_core.cpp`: `a_frame_without_length_runs_to_the_end_of_the_packet`, `frame_varints_round_trip_at_every_length_boundary`, `message_and_ack_frames_round_trip_in_one_packet` (every flag combination, then an ACK of 4 ranges, in one body), `malformed_frames_are_refused` (truncations at every byte, unknown types and flags, unordered without reliable, sequenced with reliable, bad piece counts and indices, acks below zero or with too many ranges, nothing read after a bad frame).
- `tests/test_rekey.cpp`: the protocol-version test now also refuses protocol 4.
- `tests/test_features.cpp`, through the deterministic relay on 127.0.0.1 (now also reporting packet numbers and sizes). The client's network thread is held inside a callback while the application stages messages, and `flush()` sends them from the application thread, so the packing is exact:
  - `udp_messages_that_fill_a_packet_are_not_fragmented`: messages of 1,351 to 1,360 B, of all four kinds, take exactly one packet each and arrive whole, the first reliable one after a loss.
  - `udp_deferred_messages_and_fragments_share_packets_and_survive_loss`: 3 small messages, one of 5,000 B, 3 small ones, `Deferred`: exactly 5 packets (10 datagrams before), 5 packed frames; then the same burst with the first and third packets dropped, both multi-frame and carrying pieces of the large message: everything arrives once, in order.
  - `udp_queued_messages_of_all_kinds_share_packets_and_keep_their_semantics`: 800 `Queued` messages, ordered and unordered reliable, sequenced and plain unreliable, small and fragmented, in at most a few dozen packets; every kind arrives whole, in order but for unordered, with the right `MessageInfo::reliable`.
  - `udp_lost_unreliable_packets_leave_gaps_that_resend_no_reliable_packet`: every unreliable packet dropped, a stalled receiver reads a burst with 64 gaps behind a hole; at most the one lost packet is declared lost (48 spurious losses without the range rule above).
  - `udp_pieces_lost_at_the_end_of_an_epoch_are_resent_under_the_next_key`: epochs of 512 packets, the relay drops the reliable packet that ends each epoch; 8,000 queued messages arrive in order, at least 3 key updates, no failed decryption.

All 85 pass 10 times in a row in Release, 3 times with ASan + UBSan (no report) and 3 times with ThreadSanitizer (`setarch -R`, no warning), on the final code. The 4 network tests were also checked against the code they protect: without the "send the oldest range before dropping it" rule, `udp_lost_unreliable_packets_leave_gaps_that_resend_no_reliable_packet` fails in every run (48 spurious losses); the packing counts of `udp_deferred_messages_and_fragments_share_packets_and_survive_loss` are exact (5 packets, 5 packed frames).

Not done:

- **B5, PMTU discovery.** Packets stay at 1,400 B. The packet size is a constant (`kMaxDatagram`), so B5 means making it per peer, probing with padded packets (a PADDING frame type would be needed) and falling back on loss.
- **Inline floods are not packed.** Each `send_to()` closes its packet, so a flood of `Inline` small messages still costs one syscall per message, unless the window is full (pieces then wait and are packed when acks free it). Packing such a flood needs `Queued` or `Deferred`, or a future explicit `end_frame()`.
- **Not measured:** `zephyr_compare` (not in this checkout), Windows (none of the new code was built there; the relay tests are POSIX only).

**Phase 3 progress, workstream C: hand sends off to the network thread** (Linux, loopback)

- **C1.** `SendFlags::Queued` (or `NodeConfig::send_mode`): `send()` checks the peer, reserves budget, copies the message into a pooled buffer and pushes it on a queue; the network thread pops it and runs the same code as a direct send (compression, framing, sealing, syscalls, USO). The queue is a `std::deque` under a small mutex rather than a lock-free MPSC ring: the critical section is a pointer move, and `drain_mutex_` makes one thread at a time pop and process, which is what keeps the order. A lock-free ring is a possible later step if the mutex ever shows up in a profile. The loop drains at most 512 entries per pass and does not sleep while the queue is not empty.
- **Order.** While anything is queued, a direct send is queued as well, so it cannot overtake an earlier queued message of the same thread. Once the queue is empty, direct sends are direct again.
- **C2.** On Linux the wakeup is an `eventfd` (one `write(2)`, no socket pair, no loopback datagram), signalled only when the queue goes from empty to non-empty. Other platforms keep the loopback datagram. `NodeConfig::spin_before_sleep` (default 0, off) makes the loop poll with a zero timeout for that long before it sleeps. It is implemented and covered by a test, but not measured: it costs a core while idle, so it stays opt-in. On Windows it is a manual-reset event waited on next to the sockets (see "Windows: E4 and C2"); an IOCP was not used.
- **C3.** `SendMode::Inline` (default, unchanged behaviour), `Queued`, `Auto` (inline below `queue_threshold` = 1 KiB, queued above), plus per-message `Queued` and `Inline` flags. The default stays `Inline` rather than the plan's "inline below 1 KiB, queued above": switching to `Auto` adds a thread hop to every large message, which is a latency regression for applications that did not ask for it.
- **C4.** `WouldBlock` comes from the queue budget (`max_queued_bytes`, 16 MiB) and is immediate. `MessageTooLarge`, `PeerNotFound` and `PeerNotReady` are also returned at once. Errors found later by the network thread (peer gone, UDP backlog full) arrive as `on_error` events with the peer's endpoint.

Measured (`zephyr_bench --quick --filter scene`, 240 FPS, two runs; send = time the render thread spends in `send_to` per frame; latency p50 = sender clock to receiver callback):

| Case | Send cost, direct | Send cost, queued | Latency p50, direct | Latency p50, queued |
|---|---|---|---|---|
| UDP, 1 fragmented message, 1,000 objects | 176 / 49 µs | 18–21 µs | 289 / 88 µs | 112–132 µs |
| UDP, 24 messages, 1,000 objects | 273 / 97 µs | 26 µs | 28 / 21 µs | 83–92 µs |
| TCP, 1,000 objects | 33 / 47 µs | 18–20 µs | 79 / 77 µs | 97–105 µs |
| UDP, 1 fragmented message, 100 objects | 72 / 12 µs | 4–5 µs | 177 / 43 µs | 71–97 µs |
| UDP, 24 messages... 100 objects (`udp`) | 16 / 60 µs | 4–6 µs | 32 / 46 µs | 51–81 µs |

The render thread cost is down by 2.5× to 10×, but the target of under 15 µs at 1,000 objects is not reached: what remains is the 32 KiB copy, the peer check under the node lock, and the pool. The end-to-end latency goes up by tens of microseconds, the thread hop the plan predicted (5–15 µs plus the cost of doing the work on one thread).

Not done: D (the global recursive mutex still guards the peer check in `enqueue`; done since, see workstream D). Not measured: the 40 B reliable flood with `Queued`.

Correction (found during D): the "send cost" of `zephyr_bench` timed the whole frame loop, including building the frame (about 4,000 `sin`/`cos` at 1,000 objects), not only `send_to`. The figures above therefore overstate the cost of `send_to`; the benchmark now times only the library calls (see workstream D).

Tests: 56 (52 + 4: `queued_sends_keep_each_thread_in_order_on_both_transports`, `queued_sends_report_a_full_queue_and_reject_bad_requests_at_once`, `queued_sends_survive_disconnect_and_stop`, `auto_send_mode_keeps_order_between_inline_and_queued_messages`), all passing in Release, in Debug with ASan + UBSan (no leak report any more), and with ThreadSanitizer (`setarch -R`, needed on this kernel for TSan to start). TSan reports no race in library code; 3 reports remain in the test `scene_frame_larger_than_a_datagram_is_fragmented`, which reads a callback's state without a lock. The earlier `Probe` races and the 21-byte leak were test bugs (the probe was destroyed while the network thread still called it); `~Probe` now stops the node first.

**Phase 3 progress, workstream D: the global mutex off the send path** (Linux, i7-11390H, loopback only)

Done:

- **D2, peer state.** `peers_` and `udp_peers_` only change while holding both `mutex_` and a new `peers_mutex_` (`std::shared_mutex`, exclusive: `create_peer`, `reap`, `shutdown`). A thread that only needs to look a peer up takes `peers_mutex_` shared instead of `mutex_` (`read_peer`): the phase is atomic, the endpoint never changes, and the identity is written before the phase becomes `Established` and never after (acquire load). Readers hold it for one hash look-up and take no other lock under it. Users: `enqueue` (the `Queued` path no longer takes `mutex_` at all), `peers()`, `remote_endpoint()`, `peer_identity()`, `broadcast()`'s target list, and the endpoint of an asynchronous error.
- **D2, statistics.** `NodeStats` counters are `std::atomic` (relaxed `fetch_add`), and `stats()` reads them without a lock. Each counter is exact, the set is no longer one consistent snapshot. `messages_queued` now counts only sends accepted into the queue (it used to count `WouldBlock` refusals too).
- **D4, receive side.** A sealed UDP packet is matched to its peer through the directory: the loop takes `mutex_` once per datagram instead of twice (item 2 of the old "Where to resume"). Decryption was already outside every lock (K1).
- **Benchmark fix.** The scene "send cost" now sums only the time spent in `send_to` and `flush` (see the correction under workstream C).

Not done, and why:

- **D1** (connect, disconnect and inline sends as commands for the I/O thread) is the large refactor; it is not needed for the `Queued` target, whose path no longer touches `mutex_`. An inline send still stages under `mutex_` and so can still wait for the loop thread.
- **D3.** Events are not produced by a single thread (the loop, but also `disconnect()`, `flush()` and `close_peer` on caller threads), so an SPSC ring does not fit as such, and the render thread does not touch `events_mutex_` or `callbacks_mutex_` on the `Queued` path. Left as is.
- **D4, rest.** `deliver` decompresses under `mutex_`, and acks, reassembly and retransmissions run under it too.
- The kernel wake-up. Measured breakdown of one 32 KiB `Queued` send while the loop sleeps (temporary instrumentation, averages over 480 frames): peer check 0.2–0.8 µs (before D), pool 0.2–0.7 µs, copy 2.6–2.8 µs, queue push 0.3–0.5 µs, wake 1.1–4.8 µs. The wake is the `eventfd` `write(2)` that wakes the sleeping loop thread (2.5–4.4 µs inside the syscall; `wake_mutex_` itself is uncontended, 0.05–0.1 µs). Only `spin_before_sleep` avoids it.

Measured (*measured*; the machine alternated between a fast and a slow state during these runs, so the ranges matter more than the medians):

`zephyr_bench --quick --filter scene`, 3 interleaved pairs (baseline = commit f8cd096 library with the fixed benchmark), 240 FPS, send = time in `send_to` per frame, median of the 3 medians [the 3 values]:

| Case | Send p50 before | Send p50 after | Send p99 before | Send p99 after |
|---|---|---|---|---|
| UDP, 1 fragmented message, 1,000 objects, `Queued` | 8.8 [10, 6, 9] µs | 11.0 [11, 11, 6] µs | 16.7 µs | 19.6 µs |
| TCP, 1,000 objects, `Queued` | 9.9 [9, 10, 11] µs | 10.7 [10, 11, 14] µs | 19.6 µs | 20.2 µs |
| UDP, 24 messages, 1,000 objects, `Queued` | 23.5 [24, 25, 17] µs | 16.6 [13, 18, 17] µs | 58.1 [56, 58, 58] µs | 31.7 [30, 34, 32] µs |
| UDP, 1 fragmented message, 1,000 objects, inline | 135 µs | 127 µs | 193 µs | 189 µs |
| TCP low latency, 1,000 objects, inline | 88 µs | 89 µs | 142 µs | 150 µs |

Latencies (sender clock to receiver callback) did not change beyond the noise in any scene case. In the slow state the old benchmark, which included building the frame, reported 46–53 µs for the first row: building the frame was most of the 18–26 µs quoted under workstream C.

A scratch harness (send-only timing, 3 interleaved pairs, 480 frames each) where the receiving node is also flooded with 1,200 B reliable messages, so its network thread holds `mutex_` most of the time:

| Case, `Queued`, under an incoming flood | p50 before | p50 after | p99 before | p99 after |
|---|---|---|---|---|
| UDP, 24 messages, 1,000 objects | 12.6 / 21.3 / 24.2 µs | 11.6 / 11.3 / 12.4 µs | 34 / 58 / 64 µs | 21 / 23 / 28 µs |
| UDP, 1 fragmented message, 1,000 objects | 2.3 / 4.5 / 4.0 µs | 4.6 / 4.7 / 5.0 µs | 12.4 / 11.8 / 11.7 µs | 8.6 / 8.7 / 13.7 µs |
| TCP, 1,000 objects | 5.4 / 5.4 / 5.1 µs | 5.0 / 4.7 / 4.9 µs | 10.3 / 9.8 / 9.2 µs | 9.7 / 11.6 / 9.2 µs |

No regression found on the inline paths: `--filter rtt`, 6 interleaved pairs, mean change of the per-case medians +2.0%, every case inside the run-to-run spread (values cluster around two levels, e.g. 10 and 12 µs); a targeted UDP reliable 40 B round trip (5 pairs) gave p50 10.2–13.4 µs before and 10.3–10.6 µs after, unreliable 9.4–11.1 µs and 9.5–9.7 µs. `--filter throughput`, 3 pairs: no change beyond the noise (UDP 40 B 306 K → 323 K msg/s, reliable 40 B 245 K → 258 K, inside the spread).

Against the target: the cost of `send_to` for one 1,000-object message in `Queued` mode is under 15 µs at p50 (5–11 µs), but it already was once measured without the frame building; p99 is still 17–20 µs, dominated by the kernel wake-up. With 24 messages per frame, p50 11–17 µs and p99 about 30 µs. What D changed is that a `Queued` send no longer waits for a busy network thread: the p99 under contention is halved.

Tests: 58 (56 + 2): `queued_send_and_queries_do_not_wait_for_the_node_lock` (the server's authentication callback blocks its network thread under `mutex_`; a `Queued` send, `stats()`, `peers()`, `remote_endpoint()` and `peer_identity()` must still return at once; it fails on the previous code) and `queued_sends_and_queries_race_with_connect_and_disconnect` (12 TCP and UDP clients connect and leave, some during the handshake, while 3 threads send `Queued` to every listed peer and read identities, endpoints and statistics; only documented errors, counters never decrease, every connection gets its disconnection). The teardown of the rendezvous scenario tests now stops each node before its members are destroyed: that was the source of the 3 ThreadSanitizer reports in `scene_frame_larger_than_a_datagram_is_fragmented`.

One test became unstable under ThreadSanitizer: `small_reliable_messages_are_packed_and_stay_ordered_under_loss` failed once in about 27 full runs on `messages_packed > 0` (never on the previous code in 20 runs). A copy of the test printing the counters showed why: with one lock acquisition fewer per received ack, the sender's network thread sometimes keeps up with the slowed-down sender under TSan, the window never fills, and nothing is queued, so nothing is packed (2 runs out of 6 with 0 or 2,143 packed instead of about 5,000; Release is unaffected, 4,800–5,200 packed in every run). Delivery and order stayed correct in every run. The test relied on timing for its precondition; the receiver now also stalls its network thread for 100 ms in its first callback, so no acks come back for a while and the window fills whatever the speeds (30 TSan runs of that test without a failure).

All 58 tests pass 12 times in a row in Release, 3 times in Debug with ASan + UBSan, and 10 times with ThreadSanitizer, which reports nothing (3 warnings before, all from the teardown of `scene_frame_larger_than_a_datagram_is_fragmented`).

Locking model after D (also in `src/node_impl.hpp`): as after phase 0, plus `peers_mutex_` (shared for look-ups without `mutex_`, exclusive together with `mutex_` for changes to the peer tables). Lock order: `drain_mutex_` → `io_mutex_` → `mutex_` → `peers_mutex_`, pools, events, wake. `drain_wake()` stays serialized with `wake()` (the K1 pitfall).

**Where to resume**

0. Phase 2 (B1–B4, H2) is done, protocol 5; see "Phase 2 progress, workstream B and H2". Next for B: B5 (PMTU discovery: per-peer packet size, padded probes, a PADDING frame), packing `Inline` floods (an explicit `end_frame()`, or keeping the packet open while the window is full), `sendmmsg` for runs of packets of different sizes, the remaining per-message cost of the `Deferred` reliable 40 B flood (0.74× the B-lite figure of a3239e3 in `zephyr_bench`, see the measurements), and a fast-state rerun of `scene-loss` after the `ToEnd` fix (the +10–20% p50 of `udp-rel` came from 1,360 B messages split in two packets). Then: the rest of D if a profile asks for it (D1 for connect/disconnect/inline sends, decompression out of `mutex_`, then D3), then the 40 B flood with `Queued`. The `Queued` send cost is now mostly the kernel wake-up of the sleeping loop, so a lighter wake-up (or a measured `spin_before_sleep`) matters more than further lock work for that metric. Also phase 1: E is finished on Linux (see "workstream E, completed"); what remains of it is the Windows timer (high-resolution waitable timer or IOCP, E4) and an unverified Windows build of the new code. Then A5, A7, and ARM64 AES (A3).
1. Finish the phase 0 checklist: rebuild `build/compare` against the new library, run `zephyr_compare --repeat 3`, and update `docs/COMPARISON.md` and the dashboard.
2. Optional, before phase 1: remove the UDP round-trip fixed cost (reuse the batch buffer instead of taking one from the pool per send; the lock is now taken once per received datagram, see D).
3. Optional: K6 for UDP (see above).
4. Phase 1 is applied except rekeying (A8), A5–A7 and the Windows part of E4; the p99 under 1% loss is now about 0.25 ms on Linux loopback.

Note: `bench/compare/` and `bench/results/` match the `bench/*/` rule of `.gitignore`. The `--ccd` option of `zephyr_compare` (`bench/compare/main.cpp`) and the raw phase 0 CSVs therefore exist only on this machine and are not in the repository.

### Windows: E4 and C2

Windows 11 / MSVC, loopback, `zephyr_bench --quick --ccd 0`, before = commit de991f7.

- **E4.** `net::poll(fds, count, timeout_us, wake, high_resolution)` (Windows overload in `src/platform/net.cpp`) first runs `WSAPoll` with a zero timeout; only when nothing is ready and the timeout is above zero does it select `FD_READ|FD_ACCEPT|FD_WRITE|FD_CONNECT|FD_CLOSE` on a per-thread event with `WSAEventSelect`, arm a per-thread `CreateWaitableTimerEx(..., CREATE_WAITABLE_TIMER_HIGH_RESOLUTION)` timer and `WaitForMultipleObjects` on socket event, wake event and timer, then `WSAPoll` again (zero timeout) to fill `revents`. The timer is used when `NodeConfig::high_resolution_timers` is on (default); without it, or before Windows 10 1803, the wait is `WaitForMultipleObjects` with a millisecond timeout (rounded up as before). Sockets stay selected after a wait, since selecting again at the next wait re-arms them (cancelling cost one system call per socket per sleep and made latency worse: scene `tcp/1obj@240` p50 32-39 us before, 71 us with cancelling, 44 us without). Linux code paths are untouched.
- **C2.** The loopback wake socket is gone on Windows: `NodeImpl::wake()` is `SetEvent` on a manual-reset event waited on by `net::poll`; `drain_wake()` is `ResetEvent`, under the same `wake_mutex_` as `wake()`, so the lost-wake rule of the K1 pitfall still holds. This is an event, not an IOCP: the loop already waits on sockets with `WSAPoll`/events, so a completion port would only add a second queue to wait on. Slot 0 of the poll array is kept (a `events = 0` entry on the UDP socket) so the indices of `run()` do not change.
- **No heap or timer wheel**, as on Linux.

Measured (single `--quick` runs, same machine, noisy; before = 2 runs, after = 2 runs, with the final build re-run on `rtt`, `scene` and `scene-loss` only):

| Metric (`scene-loss`, 100 objects @ 240 FPS) | Before | After |
|---|---|---|
| `udp-rel`, 1% loss, latency p99 | 1.02 - 1.10 ms | 0.10 - 0.54 ms (3 runs) |
| `udp-rel`, 5% loss, latency p99 | 1.57 - 2.01 ms | 0.91 - 0.99 ms |
| `udp-rel`, 1% / 5% loss, latency p50 | 16 - 25 us | 21 - 32 us |

Round trips (`rtt`, 40 B, p50): before 20 - 46 us (udp/app 21 - 36), after 24 - 28 us (udp/app 28); throughput lines moved within the run-to-run noise (tcp/1200 727k - 1114k msg/s after against 1025k - 1046k before). Windows scheduling noise is large, so read the loss p99 as the signal: it halves, as predicted for E4 on Linux. The pre-change rounding to a whole millisecond made every sleep end on a millisecond boundary, which the 250 us ack delay and the 1 ms PTO floor could not use.

Tests: 91 of 91 pass on MSVC Release, including the relay tests of `tests/test_rekey.cpp` (the Winsock `UdpRelay`, `udp_rekey_under_loss_and_reordering_keeps_reliable_messages_in_order`, the replay/forgery tests), which now compile and run on Windows. The final build (without the per-wait cancel) ran the suite once, 91 of 91; the stress runs below were on the build that still cancelled. Known flake, **not caused by this change**: `small_reliable_messages_are_packed_and_stay_ordered_under_loss` and `udp_rekey_under_loss_...` occasionally miss their 60 s wait when the machine is loaded (4 parallel loops of both tests: 4 failures in 480 runs on the old `WSAPoll` code, 0 in 480 on the new code). Cause not investigated; the wait is reliable-UDP recovery under 50% simulated loss with a doubling timeout.

### F1 progress: congestion window

Measured first on a real path (two PCs behind home routers, 12.5 ms round trip, hole punched): reliable throughput was 22
to 25 MiB/s whatever the message size, while the same path carried about 90 MiB/s in an unreliable burst. The cause
was the fixed window: 256 packets / 12.5 ms = 20 500 packets/s, which is what `1200B-rel` delivered (20 159 msg/s).

*What was built* (`src/congestion.hpp`, hooks in `src/udp.cpp`): slow start from 32 packets that also leaves on a delay
increase (HyStart: a round's minimum round trip 4 to 16 ms above the previous round's), then CUBIC in packets with the
Reno-friendly floor; one reduction (x0.7) per round trip; the window grows only while the sender fills it; maximum
2 048 packets (under the 4 MiB socket buffers); `NodeConfig::congestion_control = false` restores the fixed 256 for
comparison (`--no-cc` in the probes). The sent ring grew from 512 to 4 096 slots (new data keeps 512 free for
retransmissions); `NodeStats::congestion_events` counts reductions.

*Three problems found by measuring, each fixed:*

1. **Plain loss-based CUBIC collapses on random loss**: 0.5 % loss gave 1.4 MiB/s against 23 with the fixed window. A
   loss now reduces the window only when the round trip has grown (`srtt > min_rtt + max(2 ms, min_rtt / 8)`, a queue is
   filling) or when more than 2 % of the last ~256 packets were lost (BBR-style tolerance). Result: 29 MiB/s.
2. **Persistent congestion set the threshold too low**: three unanswered probes cut the window to 4 *and* set ssthresh
   to 0.7 x the (small) window, so the window crawled in congestion avoidance (+40 packets/s, 12 MiB/s). The threshold
   is now left alone (RFC 9002), so the window grows back exponentially.
3. **Retransmissions were not limited by the window**, so a lost packet was resent into a still-full queue, lost again,
   and cut the window again (168 -> 118 -> 83 -> 58 in a row). They now wait for room, except two probe packets per
   probe timeout (`grant_probe_credit`).

*Results* through `zephyr_netem` (a UDP link emulator, `probe/netem.cpp`), reliable throughput, fixed window against the
controller, 2 s cases:

| Emulated link | Fixed 256 | Congestion control |
|---|---|---|
| 12 ms RTT, 500 Mbit/s, 512 KB queue | 23 to 26 MiB/s | 50 to 54 |
| 40 ms RTT, 200 Mbit/s, 512 KB queue | 7 to 8 | 20 to 23 (link: 23.8) |
| 12 ms RTT, 300 Mbit/s, 0.5 % random loss | 23 | 29 |
| 12 ms RTT, 150 Mbit/s, 256 KB queue | 17 | 17 (link-limited, same) |
| 12 ms RTT, 150 Mbit/s, shallow 48 KB queue | 17 | 9 to 15 |
| Loopback | 212 / 354 / 430 | 214 / 353 / 452 (no change) |

*Known limits:* no pacing (a window that opens releases a burst, which is why HyStart can fire early and why a very
shallow queue costs throughput: CUBIC saws between 0.7 W and W, and on a 12 ms path its time-based growth takes seconds
to return to W); no restart from a small window after a long idle period; the window is per peer, not shared. The
emulator measures the controller, not any real network: a congestion controller is only validated by running it on the
real path.

### F2 progress: pacing (opt-in, not a win)

*What was built* (`Congestion::pace`, hooks in `fill()` and `reliability_timers()` of `src/udp.cpp`): a token bucket in packets, rate 2 x window / srtt in slow start and 1.25 x window / srtt afterwards, burst of 10 packets or 2 ms of sending at the current rate if larger. A packet refused by the pacer arms a per-peer deadline (`paced_until`, read by `reliability_deadline`); probes are not paced. Inactive below 1 ms of round trip, without a round trip sample, and with congestion control off.

*Measured* (`zephyr_netem` + `zephyr_probe --udp --duration 2000 --no-reverse`, Windows, MSVC, `1200B-rel`, MiB/s, sender only, single runs so read the order of magnitude):

| Emulated link | No pacing | Pacing |
|---|---|---|
| 12 ms RTT, 150 Mbit/s, 48 KB queue | 9.3 | 9.6 |
| 12 ms RTT, 500 Mbit/s, 512 KB queue | 54.6 | 10.5 |
| 40 ms RTT, 200 Mbit/s, 512 KB queue | 20.3 | 12.1 |

On 300 ms cases (`--quick`) the shallow queue looked better with pacing (9.6 to 15.4) and the 500 Mbit/s link was unchanged (53), but that disappeared on 2 s cases, so the short result was a start-up effect. Trying slow-start 4x and congestion-avoidance 2x recovered the 40 ms case (20.3) but lost the shallow-queue gain; 4x and 1.25x collapsed to 2.8 to 9.5.

*Why it stays off:* a paced window is released by timer wakeups, and the loop's timer granularity is about 1 ms on Windows (E4 not done there), so the pacer cannot spread packets finer than that and the burst allowance has to absorb it. Pacing at 1.25 x window / srtt also fights the congestion window's own growth (srtt includes queueing delay). It probably needs finer timers (E4 on Windows, already fine on Linux) and a rate from a bandwidth estimate rather than window / srtt, and has to be measured on Linux and on a real path. Not measured on Linux.

Tests: 5 unit tests in `tests/test_congestion.cpp` (burst and spacing, refill after idle, burst scaling with the rate, off below 1 ms / without sample / without congestion control, off unless asked for). The integration tests run on loopback, where pacing is inactive, so the hook in `fill()` is exercised only by the netem runs above.

### Measurement protocol

- [x] Pin threads to the same CCD (`SetThreadAffinityMask`, the same for every stack) in `zephyr_bench` and `zephyr_compare`. Otherwise the ±30% spread hides gains of that size.
- [x] Report which CCD each run used.
- *Done:* `--ccd N|none` (default 0) in both tools pins the whole process to one L3 domain (`bench/affinity.hpp`), so every thread, including those of the other stacks, inherits it. The CCD is printed, and `zephyr_bench` writes it to the CSV as `meta,affinity,ccd`.

## 4. Order of work

| Phase | Content | Why first |
|---|---|---|
| 0 | Measurement protocol (CCD pinning), then K1–K7 | No protocol change, low risk. Removes the lock waits and makes the following gains measurable. |
| 1 | A1–A4 and A8, then E1–E5 | Biggest measured gain. Independent of the rest. Fixes the 1% loss p99. |
| 2 | B1–B4 together with H2 | Unlocks small-message throughput. The protocol changes once, together with A. |
| 3 | C1–C4, then D1–D4 | Render-thread cost and p99 spikes. The riskiest refactor. |
| 4 | G, H1, H3, F | Bulk and unreliable throughput, and behaviour on real networks. |
| 5 | B5, I, A5–A7 | Refinements. |

After each phase:

- run all tests (85 since phase 2 / B) in Release, in Debug with ASan + UBSan, and with TSan in Release and Debug;
- run `zephyr_bench --repeat 3` against the previous phase;
- run `zephyr_compare` (3 passes, median) and update `docs/COMPARISON.md` and the dashboard.

Add these tests along the way:

- AEAD test vectors;
- negotiation and downgrade attempts;
- rekeying;
- wrapping of packet numbers;
- packing with loss;
- the send queue under backpressure.

## 5. Feature roadmap

Priorities come from the friend's use case (central server, then direct exchange between peers) and from what would make Zephyr usable in other kinds of projects.

| # | Feature | Purpose |
|---|---|---|
| F1 | UDP rendezvous plus a reference signaling server (`zephyr_rendezvous`). It brokers the exchange of public addresses and coordinates `connect` timing. *Done (loopback-tested, not yet on a VPS): `include/zephyr/rendezvous.hpp`, `Node::rendezvous`, see `docs/TODO_RENDEZVOUS.md`.* | Makes hole punching usable without writing a signaling layer. |
| F2 | Relay fallback, DERP-style. The relay only forwards encrypted traffic. | Connects peers when hole punching fails, behind symmetric NAT or CGNAT. |
| F3 | IPv6 and dual-stack, with Happy Eyeballs. *Done on loopback (`NodeConfig::enable_ipv6`), see `docs/TODO_RENDEZVOUS.md`.* | Many mobile and CGNAT networks need it. |
| F4 | Built-in network conditioner: latency, jitter, loss, duplication, reordering, bandwidth. **Done:** `NodeConfig::network` (`NetworkConditions`), `Node::set_network_conditions`, `Node::set_udp_loss_simulation`; probe options in `docs/TEST_REEL.md`. | Testing games under real conditions. It extends `udp_loss_simulation`. |
| F5 | Congestion control, pacing, bandwidth estimation and `PeerStats` (workstream F). | Behaviour on the internet, and adapting quality. |
| F6 | Channel priorities and weights ("lanes"). Implemented, opt-in (`NodeConfig::lanes`), see `docs/LANES_AND_CLOCK.md`. | Voice and input ahead of bulk transfers. |
| F7 | Message packing and PMTU discovery (workstream B). | Performance. |
| F8 | Stable C ABI, plus C#/Unity, Python and Rust bindings. *Done: `include/zephyr/zephyr_c.h`, `src/c_api.cpp`, the shared library `zephyr_c`, and the bindings of `bindings/` (C, Python with ctypes, C# P/Invoke, Rust), each tested on loopback; see `bindings/README.md`.* | Use outside C++. |
| F9 | Signed, expiring access tokens issued by the central server; rekeying; TOFU and revocation. *Invitations done for the rendezvous server (`Invitation`, `zephyr_invite`), see `docs/TODO_RENDEZVOUS.md`.* | Lets the auth server control who can connect to whom. |
| F10 | LAN discovery and connection migration (address change, Wi-Fi to 4G). *Migration done on loopback (`NodeConfig::allow_migration`) and LAN discovery done (`LanDiscovery`, tried on a real LAN), see `docs/TODO_RENDEZVOUS.md`.* | Usability on LAN and on mobile. |

Just outside the top 10:

- **Streams and file transfer** with resume and flow control.
- **Lightweight RPC** with request IDs and timeouts.
- **Clock synchronization** between peers, for interpolation and lag compensation. Implemented (`Node::sync_clock`, `Node::peer_clock`), see `docs/LANES_AND_CLOCK.md`.
- **An AES-GCM backend.** Covered by workstream A.
- **A WebRTC or WebTransport gateway** to reach browsers.
- **Coroutine adapters** (`co_await node.receive()`).
- **An optional `zephyr/extras` module:** quantization of positions and rotations, delta compression against the last acknowledged state, snapshot interpolation.
- **Quality:**
  - fuzzing of the parsers (header, fragments, acks, handshake). *Done: `fuzz/targets.hpp`, `tests/test_fuzz.cpp` on every build, libFuzzer programs with clang (`-DZEPHYR_BUILD_FUZZERS=ON`), see `docs/FUZZING.md`; not done: the handling of a packet after decryption;*
  - Linux and macOS CI, and checking the Makefile there. *Done: `.github/workflows/ci.yml` (Linux with g++ and clang, Makefile and CMake, Windows, macOS, libFuzzer); the workflow has not run on GitHub yet, and macOS has never been tried;*
  - sanitizers. *Done: ASan and UBSan clean on Linux, TSan clean with GCC 13 (`docs/FUZZING.md`).*

## 6. Success criteria

Each metric in `docs/COMPARISON.md` should beat the best competitor, measured with the same protocol: median of 3 passes, same machine, same relay.

For rows where the leader is ENet, which does not encrypt, a tie within measurement noise counts as reached.

| Metric | Target |
|---|---|
| Scene, 1,000 objects, p50 | under 100 µs |
| Send cost on the caller, 1,000 objects | under 15 µs |
| Reliable 40 B throughput | over 3.6 M msg/s |
| Bulk, 64 KiB | over 475 MiB/s |
| Reliable, 1% loss, p99 | under 1.7 ms |
| Scene, 100 objects, p50 | 41 µs or less |
| Unreliable, 5% loss, p99 | 90 µs or less |
| Connection | 912 µs or less |

## ACK range limit

Question: does the limit of 16 ranges per ACK frame hurt a reliable transfer under loss and reordering? Measured on loopback
with `udp_loss_simulation` and the network conditioner on both nodes (3 ms latency, 1 ms jitter, 4 ms reorder delay),
4,000 reliable messages of 1,000 B, once with `kMaxAckRanges` 16 (as shipped) and once rebuilt with 64:

| Loss | Reorder | Limit 16: time, retransmissions | Limit 64: time, retransmissions |
|---|---|---|---|
| 5 % | 10 % | 7.73 s, 21 | 7.59 s, 27 |
| 10 % | 30 % | 11.24 s, 31 | 11.19 s, 22 |
| 20 % | 30 % | 14.91 s, 147 | 14.66 s, 138 |
| 30 % | 50 % | 25.47 s, 469 | 28.54 s, 530 |

Every run delivered all 4,000 messages. The differences are within the run-to-run noise (single runs, shared machine), and
the larger limit is not better at the worst point. The receiver already sends an ack before the oldest range would be
dropped (`record_received`), which is why the limit does not lose information. **Conclusion: keep 16.** Not measured:
paths with much longer round trips than 5 ms, where more gaps are outstanding at once.

## Reusing the batch buffer (tried, not kept)

Idea: keep the 90 KB batch buffer with the peer after a send instead of returning it to the pool and taking it back at
the next send (two lock round trips). Measured with an `Inline` unreliable 40 B send loop to a local server (15 runs of
20,000 sends, interleaved old/new, release build): median 2.40 µs per send for both, runs within 2.24-2.60 µs. A pool
round trip is tens of nanoseconds against a `sendmsg` of about 2 µs, so the gain is under the noise (below 2 %). The change
needed a release of the buffer in `housekeeping()` to keep quiet peers from holding 90 KB each, so it was reverted. It may
matter on a machine where the pool mutex is contended; measure there first.

## sendmmsg for packets of different sizes

A batch goes out as runs: equal-size packets (then at most one shorter) in one segmentation-offload call, and every other
packet in a call of its own. On Linux the packets that are not part of an offload run now leave together in one
`sendmmsg` (`net::send_many`, up to 64 datagrams per call; elsewhere it sends them one by one). `account()` and
`transmit()` use the same plan (`plan_calls`), so `NodeStats::send_calls` counts the real calls.

Measured on loopback with a flush of 8 packets of growing sizes (750-1,100 B), 15 runs of 200 flushes, old and new
interleaved: system calls 24,004 → 3,004 for 24,004 datagrams; time per flush median 106 µs → 103 µs (runs 100-108 µs
both). Loopback delivers each datagram inside the `sendmsg` call, so the saved entry costs are a small part of it: the
gain shows on the call count, much less on the clock. It should matter more with a real NIC or with mitigations that
make a system call expensive. Test: `a_batch_of_packets_of_different_sizes_goes_out_in_fewer_system_calls`.
