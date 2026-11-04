# Zephyr — Performance analysis and improvement plan

Status: **applied, and replaced by `docs/OPTIMIZATION_PLAN_V2.md`**, which is the plan to follow and holds the later measurements. This file is kept as the record of the first analysis.

Original status: **applied**. Sections 0 to 6 are the original analysis and plan. §7 gives what was done for each item and the measured before/after.

## 0. Context and method

Target use case: an application authenticates its users against a central server. The server relays to each client the identity (Ed25519 public key) and the address of the other clients, then the PCs exchange **directly** a constantly changing state (positions/rotations of 3D objects) at high frequency (60–240 FPS), which must stay in sync on both machines.

What was added:

| File | Role |
|---|---|
| `tests/test_scenario.cpp` | End-to-end test of the use case: TCP rendezvous server, authenticated registration, distribution of keys and addresses, direct UDP connection (simultaneous hole punch + key pinning), 32-object scene at 120 FPS, final state check. Also checks that the server relays **no** data. |
| `bench/zephyr_bench.cpp` | Benchmark: primitives, connection, RTT (vs raw sockets), throughput, scene sync (N objects × FPS), scene under loss, bidirectional scene with application work. CSV export and `--compare` mode for the before/after. |
| `bench/results/baseline.{csv,txt}` | Reference measurement (the "before"). |

Measurement machine: AMD Ryzen 9 7900X3D (12C/24T), 32 GB, Windows 11 Pro 26300, MSVC 19.44 `/O2`, Release build. Both nodes run in the same process, over **loopback 127.0.0.1**.

Limitations to keep in mind when reading:

- Loopback has no propagation latency or jitter. Absolute values are a floor; what matters is the overhead the lib adds and how it behaves under stress.
- Packet loss is simulated (`NodeConfig::udp_loss_simulation`, UDP only). TCP loss can't be simulated on loopback.
- Both peers share the same CPU.
- Run-to-run noise is about ±15% on percentiles, and much more on pathological cases (e.g. `udp-rel/loss5%`: p50 = 1.2 s on one run, 0.4 s on another). Compare several runs before drawing a conclusion from a small gap.
- Windows only for now. The Makefile and the Linux path are not measured.
- No profiler was used. Costs were attributed by comparing targeted measurements (raw sockets vs Zephyr, cipher alone, callback with and without work) and by reading the code. That is reliable for the large items, but it can miss a smaller hot spot. §6 therefore adds a profiler pass before each phase, and §3 gives the confidence level of each diagnosis.
- The bench raises the Windows timer resolution to 1 ms (`timeBeginPeriod(1)`, `bench/zephyr_bench.cpp:942`); the library does not. An application that doesn't do it runs with the default 15.6 ms resolution, so everything timer-driven (retransmissions, handshake retries, keepalives) is coarser than measured here. See G11.

## 1. Summary

**In ideal conditions, the lib is already well within a frame's budget.** With 100 objects at 240 FPS over UDP, the one-way latency is 26 µs median and 72 µs p99, for a budget of 4,167 µs per frame. The overhead compared to raw sockets is about 5 µs per round trip.

The real problems are elsewhere, in order of impact for the use case:

1. **Reliable UDP collapses as soon as there's loss.** At 1% loss, p99 reaches 146 ms. At 5%, the queue never drains and the median latency goes from 0.4 to 1.2 s. On the internet that makes the mode unusable for real-time.
2. **Received-message callbacks block sends.** If the application spends 500 µs in `on_message`, the render thread's `send_to` call goes up to 1.6 ms p99, i.e. 38% of a frame at 240 FPS. This comes from the global lock.
3. **Per-datagram cost on the render thread.** 1,000 objects means 24 datagrams per frame, i.e. 357–410 µs spent in `send_to` per frame (9–10% of the budget at 240 FPS). It's almost entirely the Windows `sendto` system call (7.6 µs each). On top of that, a UDP message is capped at 1.3 KiB, so the application has to split its frames itself.
4. **Startup bug.** Under Windows, `Node::start()` can fail in bursts when Hyper-V, WSL or Docker reserve port ranges. Demonstrated and reproduced (see G8).
5. **Bulk throughput is capped at ~220 MiB/s by the crypto.** Secondary for scene sync, important for file transfer.
6. **Missing feature for the target architecture.** The current rendezvous goes over TCP and doesn't give the NAT's UDP mapping, so hole punching only works without NAT (see F1).
7. **Timers are coarse.** The network loop wakes at most every 25 ms when it has work pending, and every 200 ms otherwise, instead of at the next deadline. Without the 1 ms timer resolution the bench sets, Windows rounds that up further. Any faster retransmission (P1.3) will be limited by this (G11).

### What matters most in production

Over the internet, the round trip between two PCs is typically 10 to 80 ms, about a thousand times what the library adds (a few µs). Shaving microseconds won't be what the users notice. Three things dominate the experience, and the plan puts them first:

1. **Loss handling that doesn't block** (P1.2, P1.3, P1.6). A single lost packet must not freeze the scene for 150 ms.
2. **A direct connection that works behind home routers** (F1). Without it, the target architecture doesn't work outside a LAN.
3. **Less data per frame** (quantization on the application side, §5). Bandwidth and packet count drive loss and latency on real links far more than CPU does.

The CPU items (G2, G3, G12) still matter, because they eat into the frame budget of the render thread, but they come after.

## 2. Measured results (baseline)

Full figures are in `bench/results/baseline.txt`. Below, the excerpts that matter.

### 2.1 Primitives (single thread)

| Operation | Cost |
|---|---|
| AEAD seal/open 32 B | 578 ns (fixed per-message cost) |
| AEAD 1,400 B | 3.8 µs (350 MiB/s) |
| AEAD 16–256 KiB | 385–397 MiB/s (ceiling) |
| LZ4 on transforms (floats) | 130 ns – 2 µs, **ratio 1.00 (no gain)** |
| LZ4 on repetitive data 1 KiB | 151 ns, ratio 0.03 |
| Full handshake (both sides, CPU) | 519 µs |
| `connect()` → `on_peer_connected` | ~725 µs (TCP and UDP) |
| Raw `sendto` syscall (UDP, Windows) | **7.6 µs** |

### 2.2 Round trip (RTT p50 / p99, 40 B, sent from an application thread)

| Config | p50 | p99 | Comment |
|---|---|---|---|
| raw UDP sockets | 20.2 µs | 56 µs | floor |
| raw TCP sockets | 21.7 µs | 59 µs | floor |
| `udp` | 26.2 µs | 82 µs | +6 µs vs raw |
| `tcp+lowlat` | 28.3 µs | 83 µs | +7 µs vs raw |
| `tcp` (default) | 40.4 µs | 112 µs | +12 µs: wake-up of the network thread |
| `udp-rel` | 40.7 µs | 110 µs | +14 µs: one ack datagram per message |

### 2.3 Throughput (one-way, application thread)

| Config | 40 B | 1,200 B | ≥ 16 KiB |
|---|---|---|---|
| `tcp` (batching by the loop) | 767 K msg/s | 149 MiB/s | 215–222 MiB/s |
| `tcp+lowlat` (one syscall per message) | 83 K msg/s | 71 MiB/s | 198–222 MiB/s |
| `tcp+lz4`, compressible data 256 KiB | — | — | 3.2 GB/s (useful payload) |
| `udp` | 124 K msg/s | 94 MiB/s | n/a (> 1.3 KiB impossible) |
| `udp-rel` | 95 K msg/s | 76 MiB/s | n/a |
| raw UDP | 131 K msg/s | — | — |

### 2.4 Scene sync (one-way latency p50 / p99, render-thread cost per frame)

| Config | 100 obj @ 240 FPS | 1,000 obj @ 240 FPS |
|---|---|---|
| `udp` | 26 / 72 µs, send 54 µs | 25 / 74 µs, **send 357 µs** |
| `udp-rel` | 37 / 90 µs, send 56 µs | 26 / 162 µs, send 408 µs |
| `tcp+lowlat` | 62 / 110 µs, send 46 µs | 213 / 366 µs, send 129 µs |
| `tcp` | 91 / 147 µs, send 39 µs | 258 / 418 µs, send 125 µs |
| `tcp+lowlat+lz4` | 59 / 119 µs | 217 / 494 µs (LZ4 gains nothing) |

All runs deliver 100% of updates on loopback. The same code runs slower at 60 FPS than at 240 FPS (e.g. `udp` 1 obj: 75 µs vs 32 µs). That's the CPU/OS wake-up cost after 16 ms asleep, not the lib (see G9).

### 2.5 Scene under loss (100 obj @ 240 FPS)

| Config | Loss | Latency p50 / p99 | Updates delivered | Complete frames |
|---|---|---|---|---|
| `udp` | 1% | 26 µs / 76 µs | 99.0% | 95.8% |
| `udp` | 5% | 27 µs / 77 µs | 95.3% | 86.7% |
| `udp-rel` | 1% | 65 µs / **146 ms** | 100% | 100% |
| `udp-rel` | 5% | **0.4–1.2 s / 0.6–1.6 s** | 100% (when it finishes) | 100% |

### 2.6 Bidirectional scene, with application work in `on_message`

| Config | Work per update | Latency p99 | Render-thread `send_to` p99 |
|---|---|---|---|
| `udp` | 0 µs | 140 µs | 133 µs |
| `udp` | 100 µs | 387 µs | 418 µs |
| `udp` | 500 µs | 1,581 µs | **1,609 µs** |
| `tcp+lowlat` | 500 µs | 611 µs | 592 µs |

## 3. Identified bottlenecks

Each point gives the measured symptom, the cause in the code and the impact on the use case.

How sure each diagnosis is:

| Level | Meaning | Bottlenecks |
|---|---|---|
| Measured, cause confirmed | The symptom is in the bench and the cause is located in the code; the numbers match the mechanism | G1, G2, G3, G4, G5, G6, G7, G8 |
| Cause confirmed, impact not measured | The mechanism is visible in the code, but no bench case isolates it yet | G11, G12 |
| Plausible | The symptom is measured but the cause is inferred, not proven | G9 |
| Not measured | Read from the code only | G10 |

### G1 — Reliable UDP under loss: head-of-line blocking, fixed RTO, partial SACK (critical)

- **Symptom:** see 2.5. As soon as there's loss, latency jumps from tens of µs to hundreds of ms. At 5% loss the queue builds up faster than it drains.
- **Causes:**
  - Strictly ordered delivery: a lost packet blocks delivery of all the following ones until it's retransmitted (`src/session.cpp`, `on_data`).
  - Fixed 150 ms RTO with no RTT estimate (`src/node_impl.hpp:38`), while the RTT is ~40 µs on loopback and 10–80 ms on the internet.
  - Exponential backoff per packet, up to 2 s (`src/udp.cpp:230`).
  - SACK limited to 32 packets after the cumulative ack (`src/udp.cpp:202`, `:218`): packets received beyond that are never acknowledged and get retransmitted for nothing.
  - No fast retransmit. Fixed window of 128 packets (`src/node_impl.hpp:30`): during a stall the window fills in ~180 ms at 720 datagrams/s, then everything piles up in the backlog.
- **Impact:** the mode is unusable for state sync over the internet. And even when repaired, ordered delivery is the wrong semantics for positions: an old position has no value once a newer one has arrived.

### G2 — User callbacks under the global lock (critical in bidirectional use)

- **Symptom:** see 2.6. The time spent in `on_message` passes almost entirely into the p99 of the render thread's `send_to`.
- **Cause:** a single `recursive_mutex` (`src/node_impl.hpp:210`) is held by the network loop for all event processing (`src/node.cpp:214`), including the `on_message` call (`src/session.cpp:211`). `send_to` takes the same lock (`src/node.cpp:417`). On UDP, `read_udp` processes up to 128 datagrams in one go under that lock, which explains why UDP suffers more than TCP (3 messages per frame instead of 1).
- **Impact:** any processing on the receiver side (scene update, rendering) creates jitter on the receiver's own sends. In bidirectional use, each PC slows the other down.

### G3 — Per-datagram cost on the render thread, and no fragmentation

- **Symptom:** UDP 1,000 objects = 24 datagrams per frame, so send = 357–410 µs per frame (p99 up to 980 µs). Raw `sendto` alone costs 7.6 µs, Zephyr 8.0 µs per datagram.
- **Causes:**
  - The `sendto` syscall is made synchronously in the calling thread (`src/session.cpp:306`). There's no batching (USO/GSO, `sendmmsg`).
  - Messages are capped at `kMaxDatagram = 1400` (`src/node_impl.hpp:28`): the application must split and reassemble itself, and handle partially received frames (86.7% complete frames at 5% loss, even though 95.3% of updates arrived).
- **Impact:** about 10% of the frame budget for a large scene, plus extra complexity in the application.

### G4 — Default TCP from an application thread: wake-up cost, or one syscall per message

- **Symptom:** `tcp` default RTT 40 µs vs 28 µs with `LowLatency`. Conversely, `LowLatency` divides small-message throughput by 9 (83 K vs 767 K msg/s).
- **Cause:** without `LowLatency`, each send wakes the loop through a loopback UDP socket (`src/node.cpp:162`), then the loop rebuilds its `pollfd` list. With `LowLatency`, every message does its own syscall.
- **Impact:** you have to choose between latency and efficiency, when what a render loop wants is "accumulate during the frame, send once at the end of the frame".

### G5 — Ack for every reliable datagram

- **Symptom:** `udp-rel` RTT +14 µs vs `udp`. Throughput 95 K vs 124 K msg/s.
- **Cause:** `send_ack` is called on every received datagram (`src/session.cpp:161-186`). Each data packet costs an extra syscall on the receiver side and an extra decrypt on the sender side.

### G6 — Crypto: fixed cost ~0.6 µs per message, ceiling ~390 MiB/s

- **Symptom:** TCP throughput plateaus at 215–224 MiB/s whatever the message size and the flush mode. With compressible data (so little data to encrypt), throughput climbs to 3.2–3.6 GB/s: that confirms the cipher is the limit.
- **Cause:** portable Monocypher, no SIMD (`src/crypto/cipher.cpp:29`). XChaCha20 (24-byte nonce) also computes an HChaCha20 for every message.
- **Impact:** **negligible for the scene** (720 datagrams/s × 0.6 µs ≈ 0.04% of a core). Significant for file transfer.

### G7 — LZ4 is useless on transforms

- **Symptom:** ratio 1.00 on float positions/quaternions, yet each attempt costs 130 ns to 2 µs.
- **Cause:** compression is attempted on every message ≥ 64 B (`src/node_impl.hpp:34`), with no memory of past failures.
- **Impact:** small, but it's pure waste. The real bandwidth gain is on the application side (quantization and delta encoding, see recommendations).

### G8 — Bug: random `start()` failures under Windows (blocking for distribution)

- **Symptom:** `Node::start()` returns `SocketFailure`. In isolation, 2 starts out of 1,500 fail. During one bench run, **all** starts failed for minutes.
- **Cause:** with `port = 0`, the lib binds TCP to a port chosen by the OS, then binds UDP to **the same number with no fallback** (`src/node.cpp`, `NodeImpl::start`). Windows hands out TCP ports sequentially (observed 51872, 51873, …), and Hyper-V/WSL/Docker reserve UDP-only ranges (on this machine: `50142-50241`, `62531-62930`; see `netsh int ipv4 show excludedportrange protocol=udp`). When the counter lands in such a range, the UDP bind fails. The closed TCP port is then handed back on the next attempt, so every start fails until something else on the system moves the counter forward.
- **Impact:** a user with WSL or Docker installed can be unable to launch the application for several minutes.

### G9 — Thread wake-up latency (OS/CPU)

- **Symptom:** same 1-object scene, 75 µs at 60 FPS vs 32 µs at 240 FPS. In the RTT, the "loop" mode (network thread already awake) of `udp-rel` drops below the raw socket (18 µs vs 20 µs).
- **Cause:** a thread asleep for a long time wakes up on a cold core (C-states, frequency). It's not a lib problem, but the lib could offer a short active polling before going back to sleep.

### G10 — Scalability (not measured, low priority for 2 PCs)

- `poll()` rebuilt on every iteration, and housekeeping that walks all peers on every iteration (`src/node.cpp:177`, `:330`): O(number of peers).
- TCP messages > 256 KiB allocated outside the pool (`src/core/buffer_pool.cpp:39`). No visible effect in the throughput (1 MiB ≈ 256 KiB).

### G11 — Timer granularity: the loop doesn't wake at the next deadline

- **Cause:** `poll_timeout()` returns a fixed 25 ms while a handshake or a reliable packet is pending, and 200 ms otherwise (`src/node.cpp:177-182`). Retransmissions, handshake retries and keepalives are only checked when the loop happens to wake. On Windows, the poll timeout is also rounded to the system timer resolution: 15.6 ms by default, 1 ms only if the process calls `timeBeginPeriod(1)`, which the bench does and the library doesn't.
- **Symptom today:** hidden. The 150 ms RTO is much larger than 25 ms, and the bench runs at 1 ms resolution.
- **Impact:** it becomes the limit as soon as P1.3 lowers the RTO. A retransmission due after 10 ms would in practice leave after 25 to 31 ms. P1.3 can't reach its target without fixing this first.

### G12 — Receive side: one system call per datagram

- **Cause:** `read_udp` calls `recvfrom` once per datagram, up to 128 per wake-up (`src/udp.cpp:36-38`), and `read_tcp` does up to 4 `recv` per event (`src/tcp.cpp:57`). There's no batching: no URO on Windows (`UDP_RECV_MAX_COALESCED_SIZE`), no `recvmmsg` on Linux.
- **Symptom today:** not isolated. A 1,000-object frame means 24 receive calls on the network thread. If a receive call costs about what a send call costs (7.6 µs, not measured), that's roughly 180 µs of network-thread time per frame.
- **Impact:** it doesn't hit the render thread directly, but the network thread holds the global lock while it reads (G2), so it adds to the time the render thread can wait in `send_to`. It also caps the packet rate one peer can receive.

### Missing features for the target architecture (not perf)

- **F1 — UDP rendezvous.** The scenario test builds the direct address from the IP seen by the server over TCP plus the port announced by the client. That only works without NAT. Behind a NAT, the server must learn each client's public UDP mapping (a registration datagram sent to the server's UDP port, or STUN on the node's own socket via `discover_public_endpoint`) and redistribute it, then both sides punch at the same time (already supported and tested).
- **F2 — Fallback relay through the server** when the NAT is symmetric (hole punching impossible).
- **F3 — IPv6.**

## 4. Improvement plan

Effort: S = < ½ day, M = 1–2 days, L = 3+ days. Estimated gains are **estimates to validate by measurement**. The "verification" column says which bench metric must move.

### Phase 0 — Blocking fix

| # | Change | Bottleneck | Effort | Verification |
|---|---|---|---|---|
| P0.0 | **Close the measurement gaps, then re-record the baseline.** Add to the bench: a receive-cost case (raw `recvfrom` and Zephyr receive per datagram, network-thread time per frame), a `--native-timers` option that skips `timeBeginPeriod(1)` so the default Windows resolution is measured too, a retransmission-timing case (time from a dropped packet to its repair), and an N-peer case for G10. Without these, P1.6 and P2.4 would have no "before". | G10, G11, G12 | S | New rows in `baseline.csv`; existing rows unchanged within noise |
| P0.1 | `start()`: if the UDP bind on the TCP port fails, close and retry with a new port (up to N attempts, picking a random port in the dynamic range instead of `bind(0)` so the same port isn't handed back). Add a test that occupies a UDP port to force the conflict. | G8 | S | No more `link setup failed`; new test green; `start()` loop with 0 failures |

### Phase 1 — Real time (direct impact on the use case)

| # | Change | Bottleneck | Effort | Target (estimate) |
|---|---|---|---|---|
| P1.1 | **Callbacks outside the lock.** The loop collects received messages into a queue (pool buffers), releases the lock, then dispatches. Optionally `NodeConfig::dispatch = Manual` plus `node.poll(handler)`, called by the application at the start of a frame (SPSC queue, deterministic, no cross-thread synchronization in the callback). | G2 | M | `scene-duplex udp/work500us` send p99 < 150 µs (close to `work0us`) |
| P1.6 | **Deadline-driven timers.** `poll_timeout()` returns the time until the next real deadline (retransmission, handshake retry, keepalive, ack delay), kept in a min-heap or a small timer wheel, instead of a fixed 25/200 ms. On Windows, raise the timer resolution while the node runs (`timeBeginPeriod(1)`, or a high-resolution waitable timer), made optional in `NodeConfig`. Prerequisite for P1.3. | G11 | S | Retransmission-timing case: repair delay ≈ RTO (±2 ms) with and without `--native-timers` |
| P1.2 | **"Latest state wins" unreliable channel.** `SendFlags::Sequenced` plus a channel number: the receiver drops any message older than the last one delivered on that channel. This is the semantics positions need; today the application has to do it itself. | G1 (semantics) | S | New test: reordered or late messages are never delivered |
| P1.3 | **Rewrite UDP reliability:** RTT estimate (SRTT/RTTVAR, RFC 6298, RTO floor ~10 ms), fast retransmit on SACK holes, 64-bit SACK plus ranges, no blind per-packet backoff, independent reliable channels (one loss only blocks its channel), optional `ReliableUnordered` mode. | G1 | L | `udp-rel/loss1%` p99 < 5 ms on loopback; `loss5%` with no queue growth (p50 < 1 ms) |
| P1.4 | **Delayed and piggybacked acks:** at most one ack per ~1 ms or per N packets, attached to outgoing data when there is some. | G5 | S (with P1.3) | `udp-rel` RTT ≈ `udp`; `udp-rel/40` throughput ≥ 115 K msg/s |
| P1.5 | **UDP fragmentation:** messages up to ~64 KiB. In unreliable mode, a message missing a fragment is dropped whole. In reliable mode, the message is reassembled. The application sends one message per frame. | G3 | M | 1,000-object scene sent in one `send_to`; `complete_frames` is then the only failure indicator |

### Phase 2 — Render-thread CPU cost

| # | Change | Bottleneck | Effort | Target (estimate) |
|---|---|---|---|---|
| P2.1 | **Batched UDP sends:** Windows USO (`UDP_SEND_MSG_SIZE` via `WSASendMsg`, Win10 2004+), Linux GSO (`UDP_SEGMENT`) or `sendmmsg`, with a loop fallback. Pairs naturally with P1.5 (fragments of equal size). | G3 | M | `scene udp/1000obj@240` send p50 357 µs → < 80 µs |
| P2.2 | **Optional deferred send** (`SendFlags::Deferred`): the frame is encrypted and queued, and the network thread does the syscalls. The render thread only pays encryption plus a copy (~1 µs per datagram), at the cost of +10–20 µs latency. | G3 | M | 1,000-object send p50 < 50 µs; latency p50 +≤ 20 µs |
| P2.3 | **`node.flush()` / end-of-frame batch:** sends without `LowLatency` accumulate (no wake-up), and `flush()` empties everything with one gathered syscall per peer. Removes the latency-vs-efficiency trade-off. | G4 | S | `tcp` RTT ≈ `tcp+lowlat`; small-message throughput ≈ batched `tcp` |
| P2.4 | **Batched UDP receive:** Windows URO (`UDP_RECV_MAX_COALESCED_SIZE`, Win11) or Linux `recvmmsg` / GRO, with the current loop as fallback. Pairs with P2.1 on the sending side. | G12 | M | Receive-cost case: network-thread time per 1,000-object frame halved or better |

### Phase 3 — Bulk throughput (file transfer; secondary for the scene)

| # | Change | Bottleneck | Effort | Target (estimate) |
|---|---|---|---|---|
| P3.1 | Switch the AEAD to IETF ChaCha20-Poly1305 (12-byte nonce, no per-message HChaCha20). Make the crypto backend pluggable: libsodium (AVX2) or AES-256-GCM via the OS (BCrypt / AES-NI). Requires a protocol version bump. | G6 | M | aead/32 < 450 ns; bulk ×3 to ×10 depending on the backend; TCP throughput ≥ 600 MiB/s |
| P3.2 | Adaptive compression: turn LZ4 off for a peer/channel after K useless attempts, threshold raised to 128 B. | G7 | S | No CPU cost on `+lz4` configs over transforms |
| P3.3 | Configurable pool block sizes, no allocation for messages > 256 KiB. | G10 | S | `tcp/1M` ≥ `tcp/256K` |

### Phase 4 — Scalability (only if the application grows to many peers)

IOCP / epoll instead of `poll`, timer wheel instead of the O(n) walk, incremental `pollfd` list. First add an N-peer bench case.

### Features to plan next to it

F1 (UDP rendezvous) is the prerequisite for using the target architecture over the internet. F2 and F3 come after.

### Suggested order

P0.0 → P0.1 → P1.1 → P1.6 → P1.2 → P1.3 + P1.4 → P1.5 → P2.3 → P2.1 / P2.2 / P2.4 → P3.x. Each step is measured on its own (see §6) so gains aren't mixed together.

- P0.0 comes first because it changes the baseline: every later step is compared against it.
- P1.6 must land before P1.3, otherwise the faster retransmissions are limited by the 25 ms loop (G11).
- F1 doesn't depend on the performance work. It can be done at any point after P0.1, and must be done before any test across real networks.

## 5. Recommendations for the application (without touching the lib)

These apply right now to your friend's project:

1. **Positions and rotations over unreliable `udp`**, with a frame number in the message and "latest state wins" on the receiver side, as in `tests/test_scenario.cpp`. Keep `Reliable` (or TCP) for **events** that must not be lost (spawn, deletion, chat, …).
2. **One message per frame**, not one per object, at most 42 objects of 32 B per datagram today (until P1.5).
3. **Keep `on_message` short:** copy the data and hand it over to the application thread (until P1.1).
4. **No `Compress` on transforms.** Quantize instead: position as 3 × 16 bits relative to the scene bounds, quaternion as "smallest three" on 32 bits. That brings an object from 32 B down to ~12 B (≈2.5× less bandwidth and fewer datagrams), and better still with deltas against the last acknowledged state.
5. For TCP, use `SendFlags::LowLatency` (or `flush()` after P2.3).

## 6. Before/after procedure

```
cmake --build build/cmake --config Release
build/cmake/bench/Release/zephyr_bench --csv bench/results/after-<step>.csv
build/cmake/bench/Release/zephyr_bench --compare bench/results/baseline.csv bench/results/after-<step>.csv
```

- `--filter scene-duplex` (or `rtt`, `scene-loss`, …) lets you re-measure only what a step affects.
- Run each measurement at least twice and keep the median, given the noise (§0).
- Before measuring under Windows, check that the TCP port counter isn't in a reserved range (G8) as long as P0.1 isn't applied.
- The test suite (`zephyr_tests`, 43 tests including the scenario) must stay green at every step.
- Before each phase, take one profiler capture of the bench cases that phase targets (Visual Studio Performance Profiler or WPR/WPA on Windows, `perf` on Linux). It confirms the bottleneck is where §3 says before spending the effort, and it catches the smaller hot spots the comparative method can miss.
- Once the work is done on loopback, measure at least once between two real machines (LAN, then over the internet behind routers) to check that the gains still matter next to real network latency.

## 7. Results after applying the plan

### 7.1 How it was measured

- The original code was kept as a copy and built with the **same** benchmark as the new code. New cases that use new features are compiled only for the new code (`ZEPHYR_HAS_*` in `zephyr/version.hpp`).
- 3 rounds, alternating before and after, full mode. The median of the 3 runs is kept for every metric.
  - Files: `bench/results/before.csv`, `bench/results/after.csv`, the 6 raw runs in `bench/results/runs/`, and `bench/results/compare.txt` (output of `--compare`).
- Same machine as §0. No game or heavy process was running during this last measurement. An earlier measurement taken while a game was running showed the same trends with more noise.
- The "before" build needed 3 retries in one of its 3 rounds because of G8 (start failures). The "after" build needed none.
- No profiler capture was taken, contrary to §6. Bottlenecks were confirmed instead with internal counters (`Node::stats()`) and small targeted probes that were built against both versions of the library. That is how the issues listed in §7.4 were found.

### 7.2 Status of each item

| # | Status | What was done |
|---|---|---|
| P0.0 | Done | Bench cases `recv`, `repair`, `peers`, option `--repeat`, cases for the new features |
| P0.1 | Done | Random port in the dynamic range with up to 64 attempts; `SO_EXCLUSIVEADDRUSE` on TCP and UDP under Windows (see §7.4) |
| P1.1 | Done | Event queue, callbacks invoked outside the lock, dispatched as soon as a datagram produced one; `DispatchMode::Manual` + `Node::poll()` |
| P1.6 | Done | `poll()` timeout = next real deadline (retransmissions, ack delay, handshake, keepalive); `timeBeginPeriod(1)` while the node runs (`high_resolution_timers`) |
| P1.2 | Done | `SendFlags::Sequenced` and 256 channels |
| P1.3 | Done | RFC 6298 RTO seeded by the handshake RTT, fast retransmit after 3 newer acked packets, 256-bit SACK, packet number separate from per-channel order number, `Unordered`, backoff only on real timeouts |
| P1.4 | Done | Acks delayed up to 1 ms or 4 packets, immediate on a hole, piggybacked on outgoing data |
| P1.5 | Done | UDP messages up to 64 KiB (64 fragments), dropped whole when a fragment is missing in unreliable mode |
| P2.1 | Done | USO under Windows (`UDP_SEND_MSG_SIZE`), `UDP_SEGMENT` under Linux (not tested), automatic fallback |
| P2.2 | Done | `SendFlags::Deferred` |
| P2.3 | Done | `Node::flush()`; an isolated TCP message is written directly, a burst is grouped by the loop |
| P2.4 | **Not done** | P0.0 measured `recvfrom` at 0.6–0.9 µs, not 7.6 µs as G12 assumed. Receive-side batching is not worth it |
| P3.1 | Partly | IETF ChaCha20-Poly1305 (no per-message HChaCha20). The pluggable backend (libsodium, AES-GCM) was not done |
| P3.2 | Done | LZ4 skipped for a growing number of messages after useless attempts; threshold 128 B |
| P3.3 | Done | Buffers larger than a pool block are recycled by power-of-two size class |
| Phase 4 | **Not needed** | `peers` measures 32 peers without degradation (p99 56–63 µs) |
| F1–F3 | Not done | Functional work, outside this performance pass |

Also added: `Node::stats()` (datagrams, system calls, offloaded batches, acks, retransmissions), and an anti-replay window widened from 64 to 512 packets.

The wire protocol is now version 2, incompatible with version 1, so both ends must run the same library.

### 7.3 Before / after (median of 3 runs)

**Goals of the plan**

| Metric | Before | After | Target |
|---|---|---|---|
| Reliable UDP, 1% loss, scene p50 / p99 | 15.8 ms / 155 ms | **49 µs / 15.7 ms** | p99 < 5 ms: **missed** (see below) |
| Reliable UDP, 5% loss, scene p50 / p99 | 314 ms / 912 ms | **94 µs / 31 ms** | no queue growth: **met** |
| Reliable UDP, 10% loss, 500 msg/s, p50 / p99 | 527 ms / 1.28 s | **31 µs / 8.1 ms** | |
| Same, with default Windows timers, p99 | 1.96 s | **8.1 ms** | repair ≈ RTO with and without precise timers: **met** |
| Send p99 with 500 µs of work in `on_message`, UDP | 6,210 µs | **148 µs** | < 150 µs: **met** |
| Same with TCP | 1,609 µs | **145 µs** | |
| Reliable UDP round trip p50 / p99 (40 B) | 42.6 / 108 µs | **27.9 / 76 µs** | ≈ unreliable UDP: **met** (26.6 / 77) |
| Reliable UDP throughput, 40 B | 91 K msg/s | **118 K msg/s** (+29%) | ≥ 115 K: **met** |
| 1,000-object frame, render-thread send cost | 391 µs (24 calls) | 276 µs (1 fragmented message, USO), 257 µs with `Deferred` | < 80 µs: **missed** (see below) |
| AEAD 32 B | 574 ns | **451 ns** (−21%) | < 450 ns: met within noise |
| Bulk TCP throughput | ~217 MiB/s | ~213 MiB/s | ≥ 600 MiB/s: **not attempted** (no new crypto backend) |
| Start failures under Windows | 3 retries in 3 rounds | **0** | |

**Other notable changes**

- Default TCP: median latency of a 100-object scene 161 → 91 µs (−43%); round trip p99 114 → 85 µs.
- Unreliable UDP scene, 100 objects: p50 36 → 34 µs, p99 115 → 97 µs. Under 1% loss, p99 107 → 89 µs.
- Fragmented and sequenced scene of 100 objects under 5% loss: 85.8% complete frames, and no stale frame is ever delivered.
- LZ4 on 1,200 B messages: +24% throughput, thanks to the adaptive skipping.

**Why two targets were missed**

- *Reliable UDP p99 under loss (15.7 ms instead of < 5 ms).* The median repair takes ~4 ms, because a lost packet waits for the minimum RTO (5 ms) unless 3 newer packets get acknowledged first. At 3 datagrams per frame that's often not the case. The p99 adds the cases where the retransmission itself is lost, and those wait twice as long. Lowering `reliable_min_rto` or sending a NACK as soon as a hole is seen would cut this further. On a real link the RTO is driven by the RTT anyway.
- *Render-thread cost of a 1,000-object frame (257–276 µs instead of < 80 µs).* The bench figure includes building the frame, i.e. computing 1,000 transforms.
  - The target assumed ~1 µs per datagram. The encryption of a 1.4 KiB datagram alone costs ~3.7 µs (§2.1), so 24 of them cost ~90 µs before any system call.
  - USO is used (checked with `stats().offloaded_batches`), but on loopback Windows still processes each segment, so it saves little. A real network card with hardware USO should do better; that is not measured.
  - `Deferred` gains only ~20 µs in the bench. A separate probe that times only the send calls measured 246 µs → 141 µs with `Deferred`. **This gap is not explained yet** and needs a profiler.
  - Going lower needs a faster cipher (the part of P3.1 not done), or quantization to send fewer datagrams (§5).

### 7.4 Regressions and issues found along the way

Fixed before the final measurement:

1. **Callback delay when several datagrams arrive together.** The first version of the event queue dispatched only after the whole loop iteration, which added 4–7 µs to the median of bursts. Events are now handed off as soon as a datagram produced one.
2. **Reliable messages of 1,359–1,362 B were split in two datagrams.** The reliable prefix had grown to 8 bytes. The per-channel order number is now 16 bits on the wire (reconstructed from the next expected value; covered by a test that crosses the wrap), so the payload limit is back to 1,360 B.
3. **Datagrams stolen by another socket.** With random ports, a node's UDP port could coincide with another socket bound to `127.0.0.1` on the same port, which Windows lets take over the traffic without `SO_EXCLUSIVEADDRUSE`. This showed up as one UDP handshake in ~10 timing out with 32 peers, and is fixed (0 failures in 60 rounds of 32 peers).

Remaining, consistent across the 3 runs:

| Metric | Before | After | Explanation |
|---|---|---|---|
| TCP throughput, 40 B messages | 811 K msg/s | 696 K msg/s (−14%) | P2.3 writes an isolated message directly; in a flood some messages go out alone. `SendFlags::Deferred` gives back the old batching |
| Render-thread cost, TCP, 1 object per frame | 4 µs | 28 µs | Same cause: the system call is now made by the caller, in exchange for a latency 77–93 → 44–66 µs |
| Bulk TCP 256 KiB – 1 MiB | 198–267 MiB/s | 185–222 MiB/s | Very noisy before; probably the direct write of large messages by the caller. Not investigated further |
| Send cost, reliable UDP at 60 FPS (3 datagrams per frame) | 85–94 µs | 115–147 µs | Not explained yet. The loop now sleeps until the next real deadline instead of waking every 25 ms, and the most likely cause is colder caches and CPU states at 60 FPS. To be confirmed with a profiler |
| One-way latency p50, bidirectional scene, 500 µs of work per message | 0.6–2.0 ms | 2.6 ms | The receiver spends 1.5 ms of each 4.2 ms frame in callbacks. Before, the blocked sender slowed itself down; now sends are no longer blocked, so messages wait in the receiver's queue instead. Moving the work out of the callback (§5, point 3) or `DispatchMode::Manual` removes it |

### 7.5 What is left

- Profile the points left unexplained above: reliable UDP at 60 FPS, bulk TCP, and the small gain of `Deferred` in the bench.
- A faster cipher backend (P3.1, second half): the main remaining cost on the render thread for large frames, and the bulk throughput limit.
- Measure between two real machines, as planned in §6.
- F1: UDP rendezvous, so the direct connection works behind home routers.
