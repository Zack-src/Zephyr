# Fuzzing

Every function that reads bytes from the network is a target in `fuzz/targets.hpp`:

| Target | What it feeds |
| --- | --- |
| `header` | the packet header (`decode_header`, with an encode/decode round trip) |
| `frames_body` | the frames of a sealed packet (`frames::Reader`): bounds of every payload, piece numbers, ack ranges |
| `handshake` | the three handshake messages, to a responder and to an initiator |
| `rendezvous` | the rendezvous wire format and `RendezvousServer::handle` (with and without invitations required, on the main and on the probe port) |
| `relay` | `RelayServer::handle`, after a real client registered, from a stranger and from that client |
| `stun` | `StunServer::handle` |
| `invitation` | `Invitation::decode`, `check`, `from_hex`, and the round trip |
| `endpoint_text` | `Endpoint::parse` on numeric text (a name would be looked up on the network) |
| `codecs` | delta and snapshot decoding, `BitReader`, quaternions, decompression |
| `helpers` | `Rpc`, `RouteMonitor` and `Introductions`: sequences of messages from a peer |
| `transfer` | `FileTransfer`: sequences of messages from a peer that offers files; a file already there must not change and nothing may appear outside the directory |
| `mesh` | libFuzzer only: a live `Mesh` and a peer that sends it raw messages and properly signed statements of invented members; it must never count more members than its limit |
| `unauthenticated` | libFuzzer only, POSIX only: unsealed handshake, resumption and probe datagrams to a live node, from changing addresses |
| `tcp_session` | libFuzzer only, POSIX only: the sealed kinds, compressed messages and raw garbage on a real TCP session |
| `session_frames` | libFuzzer only, POSIX only: a live node and a raw peer with a real session; the input is sealed with the session keys, so the node sees it after decryption (kind and flags from byte 0, frames from the rest) |

A target must not crash, hang, leak or read out of bounds, whatever it is given. It also checks what it can: a parsed
payload lies inside the input, a header or an invitation survives encode/decode, an ack has descending disjoint ranges.

## On every build: `tests/test_fuzz.cpp`

`zephyr_tests fuzz` feeds each target mutations of valid inputs (bit flips, extreme bytes, truncation, extension,
splices, duplicated slices, runs of 0xFF that look like varints) and random bytes; then it sends garbage datagrams to a
live node, to the rendezvous, relay, STUN and LAN discovery services, and checks that they still do their job.

```
ZEPHYR_FUZZ_ITERATIONS=250000 ZEPHYR_FUZZ_SEED=11 zephyr_tests fuzz_every
```

The default is 300 mutations per target and per seed (about 2 s). A long run before a release, with ASan and UBSan:

```
make tests BUILD=asan CXXFLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1" \
    CFLAGS="-fsanitize=address,undefined -g -O1" SYSLIBS="-pthread -fsanitize=address,undefined"
ZEPHYR_FUZZ_ITERATIONS=250000 build/make/asan/bin/zephyr_tests fuzz_every
```

Done once on Linux (g++ 11): 250,000 mutations per target, 2 million executions in all, no report.

## Coverage-guided: libFuzzer

With clang:

```
cmake -S . -B build/fuzz -DZEPHYR_BUILD_FUZZERS=ON -DCMAKE_CXX_COMPILER=clang++ \
      -DCMAKE_CXX_FLAGS="-fsanitize=fuzzer-no-link,address,undefined" -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build/fuzz
mkdir -p corpus/frames && build/fuzz/fuzz/zephyr_fuzz_frames_body corpus/frames -max_total_time=600
```

One program per target (`zephyr_fuzz_header`, `_frames_body`, `_handshake`, `_rendezvous`, `_relay`, `_stun`, `_invitation`,
`_endpoint_text`, `_codecs`, `_helpers`, `_transfer`, `_mesh`; on POSIX `_session_frames`, `_unauthenticated`, `_tcp_session`). A crash leaves a `crash-...` file: copy it into the corpus of the unit test as a regression.
The CI workflow (`.github/workflows/ci.yml`) builds them and runs each for a minute. The flags matter: without
`fuzzer-no-link` the library itself is not instrumented and the coverage of the live-node targets stays near zero.

Done once on Linux (clang 19, ASan and UBSan, seeded with the corpora of the unit test): 2 to 15 minutes per target, 350
million executions in all, no report. After protocol 9, the seven targets it touched again: 1 to 10 minutes each, 66 million
executions, no report. `mesh`: one minute, 75 thousand executions (every one goes through a live session), no report.

## What this does not reach

- The handling of a packet after decryption is covered by one test, not by a libFuzzer target:
  `a_session_peer_that_seals_hostile_frames_cannot_hurt_the_node` (`tests/test_hardening.cpp`) does the handshake with a
  node through the public crypto API, then seals 6,000 random, mostly well-formed packets (acks naming packets never
  sent, fragments with inconsistent pieces, random channels and ids) and checks that nothing is counted as forged, some
  frames were delivered, and an honest client still works. Under ASan and UBSan it reaches `on_ack`, fragment assembly
  and the ordering code. The `session_frames` libFuzzer target covers the same path with coverage guidance (60 s under ASan and UBSan: 1.3 M executions, no report).
- The registration of the rendezvous server is signed: a mutation of a valid one fails the signature check unless it
  falls in the part before the signature and the signature is valid by chance. Unsigned parts (the cookie challenge,
  the probe port, the field parsing) are reached; what comes after a valid signature is reached by libFuzzer only if it
  finds a way to forge one, that is, never. The unit tests of the server cover that part.
- `LanDiscovery` is fed through its socket (the test above), not as a function.
