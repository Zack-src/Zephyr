# TODO: path optimization (routing through other peers)

Status: **idea, not started.** Nothing in this document is implemented.

## Idea

When several peers are connected to the same user, the library can optionally route traffic through another peer if that is a better path than the direct one.

Example with three users A, B and C, where B and C are both connected to A:

- A to B: 50 ms
- A to C: 100 ms
- B to C: 30 ms

Direct A to C costs 100 ms. A to B to C costs 50 + 30 = 80 ms, so the relayed path is 20 ms faster.

This is overlay routing, a known technique (RON from MIT, Skype relays, application-level multicast trees). It is applicable, but the gain is usually modest, so it must be opt-in and stable.

## Two goals that conflict

| Mode | Goal | Effect |
|---|---|---|
| `Latency` | Shorter end-to-end delay | Picks the lowest-latency path, even through one intermediate peer. |
| `Bandwidth` | Offload the uplink of a peer that broadcasts to many | A sends once to B and B forwards (a relay tree). Almost always adds latency. |

So the option is a mode, not a boolean. Proposed API (names are not final):

```cpp
NodeConfig config;
config.path_optimization = PathOptimization::Latency;  // Off by default
config.allow_relay = true;                             // accept to forward for other peers
node.on_route_changed([](PeerHandle peer, Route route) { ... });
node.send_to(peer, data, SendFlags::Direct);           // force the direct path
```

## Hard parts

1. **End-to-end encryption.** Today every session is encrypted link by link. If B decrypted and re-encrypted, B would see everything and would have to be trusted. The relay must be a tunnel: A and C keep their own session, and B only forwards opaque datagrams. This is the same mechanism as the relay fallback F2, so the code is shared.
2. **Cost and exposure for B.** B pays the upload, and C learns B's existence and IP address. A peer must consent (`allow_relay`), and the application may want to restrict who can be a relay.
3. **Stability.** Use hysteresis (switch only for a gain of at least 20% and 10 ms), at most one intermediate peer (RON found that one is almost always enough), and an automatic fallback to the direct path when the relay fails.
4. **Reliability.** Retransmissions stay end to end, so the relay keeps no state.
5. **Abuse.** A relay can drop or delay traffic. Detect it with the end-to-end loss and RTT, and fall back to the direct path.

## What is missing

| # | Step | Depends on | Notes |
|---|---|---|---|
| 1 | Expose `PeerStats` (RTT, loss, estimated rate) | Roadmap F5/F3 | The smoothed RTT and loss already exist inside `Reliability`; they are not public. |
| 2 | Introductions: A tells B about C so they can connect | Roadmap F1 | Hole punching already exists. |
| 3 | Exchange of measurements, so A knows the A-B, A-C and B-C RTTs | 1 and 2 | A small control message, sent every few seconds and on change. |
| 4 | Relay tunnel (opaque datagram forwarding) | Roadmap F2 | Needs a routing header: destination and origin peer ids, a hop limit of 1 to prevent loops. |
| 5 | Route selection and hysteresis | 1 to 4 | A shortest path on the RTT matrix, then the switch rules above. |
| 6 | `Bandwidth` mode (relay tree) | 5 | Needs an uplink estimate per peer. Do it after `Latency` works. |

Nothing in the current architecture blocks this. The work is in steps 2 to 4.

## Tests to write

- Three nodes with a simulated RTT matrix: the chosen route is the expected one.
- The relay goes away: traffic falls back to the direct path without losing reliable messages.
- No flapping when two paths are within the hysteresis threshold.
- A relay cannot read or modify the tunnelled payload (tampering is detected end to end).
- `allow_relay = false` refuses to forward.
- Loop prevention: a packet with an exhausted hop limit is dropped.
