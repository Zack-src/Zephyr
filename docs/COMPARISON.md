# Zephyr compared with conventional P2P stacks

> **Snapshot, not current.** These figures were measured before the optimisation work of protocol 4 to 6 (AES-GCM,
> packing, congestion control, lock-free send path). They are kept as the reference the success criteria in
> [ROADMAP.md](ROADMAP.md) were written against. The tool `zephyr_compare` (`bench/compare/`) is **not in the repository**
> at the moment; re-running the comparison means restoring it first (see the roadmap).

`bench/compare/` builds `zephyr_compare`. It runs the same scenarios against six stacks:

- Zephyr UDP;
- Zephyr TCP;
- ENet 1.3.18;
- QUIC with msquic 2.6.2 (OpenSSL flavour);
- WebRTC data channels with libdatachannel 0.24.5 (DTLS via Mbed TLS);
- TCP + TLS 1.3 with Mbed TLS 3.6.6.

Results are in `bench/results/compare/`: `median.csv`, the 3 raw passes, and `summary.txt`.

```
cmake -S bench/compare -B build/compare
cmake --build build/compare --config Release
build/compare/Release/zephyr_compare --csv results.csv [--quick] [--only NAME] [--filter rtt|throughput|scene|loss|connect]
```

The dependencies are downloaded at configure time (CMake `FetchContent`, plus the msquic NuGet package). Windows only for now; the library itself still has no dependency.

## Method

- Both peers run in one process on loopback, on a Ryzen 9 7900X3D with Windows 11 and MSVC, Release. Median of 3 full passes.
- Each stack is used the usual way, with no tuning:

| Stack | Unreliable messages | Reliable messages |
|---|---|---|
| Zephyr UDP | `Sequenced` | `Reliable` |
| ENet | unreliable sequenced with unreliable fragments | reliable channel |
| QUIC | datagrams, at most ~1.2 KiB each, so large frames are split by the harness | one bidirectional stream with length-prefixed messages |
| WebRTC | unordered channel with no retransmission | ordered reliable channel |
| TCP + TLS 1.3 | none | length-prefixed messages over TLS 1.3 with `TCP_NODELAY` |

- Loss is injected by the same in-process UDP relay for every UDP stack, Zephyr included. TCP cannot lose packets on loopback, so the TCP stacks have no loss scenario.
- Security is not identical across stacks:
  - ENet encrypts nothing.
  - TLS, QUIC and DTLS use a self-signed server certificate that the client does not validate.
  - Zephyr authenticates both sides with their Ed25519 identities.
- The process opts out of Windows power throttling and asks for 1 ms timers. A first series without that opt-out gave inconsistent passes, because Windows ignored the timer request once the machine was idle. That series is discarded.
- One open failed: in the third pass, QUIC at 5% loss did not open within 10 s (`stream timeout`). Its 5% loss figures are the median of 2 passes. This is more likely a weakness of the integration's readiness check under loss than of msquic.

## Results (median of 3 passes)

| Metric | Zephyr UDP | Zephyr TCP | ENet | QUIC | WebRTC | TCP + TLS |
|---|---|---|---|---|---|---|
| Connection + handshake | 983 µs | 1.0 ms | **912 µs** | 3.8 ms | 7.1 ms | 3.4 ms |
| Round trip, reliable, 40 B, p50 / p99 | **23 / 50 µs** | 23 / 41 µs | 30 / 62 µs | 40 / 91 µs | 59 / 90 µs | 24 / 46 µs |
| Round trip, unreliable, 40 B, p50 | 21 µs | – | **20 µs** | 38 µs | 59 µs | – |
| Reliable throughput, 40 B messages | 208 K/s | 132 K/s | 187 K/s | **3.6 M/s** | 252 K/s | 117 K/s |
| Reliable throughput, 64 KiB messages | 167 MiB/s | 372 MiB/s | 200 MiB/s | **475 MiB/s** | 85 MiB/s | 357 MiB/s |
| Unreliable throughput, 1,200 B | **140 MiB/s, 0% loss** | – | 93 MiB/s, 55% dropped | 8 MiB/s | 47 MiB/s | – |
| Scene, 100 objects, p50 / p99 | 53 / 79 µs | 47 / 81 µs | **41 / 66 µs** | 54 / 104 µs | 122 / 176 µs | 44 / 76 µs |
| Scene, 1,000 objects, p50 | 272 µs | 200 µs | 150 µs | **104 µs** | 519 µs | 153 µs |
| Send time on the caller, 1,000 objects | 169 µs | 114 µs | 133 µs | **18 µs** | 164 µs | 117 µs |
| Reliable, 1% loss, p99 | 4.3 ms | – | 5.5 ms | **1.7 ms** | 4.4 ms | – |
| Reliable, 5% loss, p99 | **4.4 ms** | – | 10.0 ms | 6.4 ms | 177 ms | – |
| Unreliable, 5% loss, p99 | 111 µs | – | **90 µs** | 10.6 ms | 15.6 ms | – |

Scene rows use the unreliable mode when the stack has one, and the reliable mode otherwise.

## Reading

**Where Zephyr leads**

- **Encrypted connection setup:** about 1 ms, versus 3.4–7.1 ms for TLS, QUIC and WebRTC. Only ENet, which encrypts nothing, is on par.
- **Small-message round trip:** the lowest reliable latency of all the stacks, and equal to ENet in unreliable mode.
- **Unreliable throughput:** it sends 1.2 KiB datagrams at 140 MiB/s without losing any. ENet throttles and drops most of them, and QUIC datagrams top out at 8 MiB/s.
- **Reliable delivery under heavy loss:** at 5% loss, its p99 is 4.4 ms, versus 6.4 ms for QUIC, 10 ms for ENet and 177 ms for WebRTC.

**Where it is behind, and why**

- **Large frames:** a 1,000-object scene takes 272 µs, versus 104–153 µs for QUIC, ENet and TLS.
  - Each 1.4 KiB datagram is encrypted with portable ChaCha20-Poly1305 (~3.7 µs at the time; AES-GCM is now used on AES-NI machines). QUIC and TLS use AES-GCM with AES-NI, and ENet does no encryption.
  - Each datagram also costs one `sendto`.
- **Bulk throughput:** 167 MiB/s versus 357–475 MiB/s for TLS and QUIC.
  - The cipher caps every Zephyr path at about 400 MiB/s. Zephyr TCP spends 94% of its time in it and reaches 372 MiB/s, level with TLS, whose Mbed TLS AES-GCM is no faster per byte.
  - QUIC's AES-GCM is much faster, which is why it leads.
  - Zephyr UDP stays far below the cap because of per-datagram costs: copies, the lock, one syscall per datagram.
- **Many small reliable messages:** QUIC packs many small messages into each packet (3.6 M msg/s). Zephyr sends one datagram per message.
- **Cost on the calling thread:** msquic only queues the data and does the work on its own threads, so it costs 18 µs on the caller versus 169 µs. Zephyr can do something similar with `SendFlags::Deferred`, but this benchmark uses the defaults.
- **Reliable delivery at 1% loss:** QUIC's p99 (1.7 ms) is better. Its loss detection does not wait for a 5 ms minimum timeout the way Zephyr's does.

**What this suggests for Zephyr, in order of impact on the use case**

1. **A faster cipher.** AES-256-GCM through AES-NI, or a SIMD ChaCha20. This is the main cause of the gap on large frames, and the cap on bulk throughput. Mbed TLS AES-GCM measured 2.2 ns/B, the same as Monocypher, which is why Zephyr TCP and TLS are level. The rest of the UDP gap comes from per-datagram costs. Progress since then, and what is still open: [PROTOCOL.md](PROTOCOL.md) (section 2) and [ROADMAP.md](ROADMAP.md).
2. **Packing several small messages into one datagram,** within a frame.
3. **Optional worker-thread sending as the default for large messages,** to keep the render thread free like msquic does.
4. **Time-based loss detection (RACK-style) and a lower minimum RTO,** to improve the p99 under light loss.

**For the friend's application**

- ENet is fastest but sends everything in clear text. Zephyr gives comparable small-scene latency with encryption and mutual authentication.
- QUIC is the strongest alternative for large frames and bulk transfer, but it is slower to connect and much weaker for unreliable traffic under loss.
- WebRTC is slowest on every metric here, and its reliable mode degrades badly under loss. Its strength is browser support and built-in NAT traversal, which this benchmark doesn't measure.
