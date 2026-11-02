# Lanes (channel priorities) and peer clock synchronization

Both features are opt-in. With the default `NodeConfig`, the send path and the wire format of an ordinary session are
unchanged.

## Lanes (roadmap F6)

Purpose: voice and input must not wait behind a bulk transfer when the path is congested.

```cpp
zephyr::NodeConfig config;
config.lanes = true;                    // default false
config.lane_starvation_limit = 16;      // default 16, 0 = strict priority
zephyr::Node node(config);

node.set_lane(/*channel*/ 1, {.priority = 0, .weight = 1});   // bulk
node.set_lane(/*channel*/ 2, {.priority = 8, .weight = 1});   // voice, input
node.send_to(peer, voice_frame, zephyr::SendFlags::Reliable, 2);
node.send_to(peer, chunk,       zephyr::SendFlags::Reliable, 1);
```

- A channel is a lane. `Lane{priority, weight}`: a higher `priority` is served first; lanes with the same priority share
  the bandwidth in proportion to `weight` (counted in bytes, plus a small fixed cost per piece). Every channel starts as
  `Lane{0, 1}`, so with all lanes equal the scheduler is a fair share between the channels.
- `set_lane` returns `Error::InvalidArgument` when `NodeConfig::lanes` is off. The table is per node and applies to every
  UDP peer; a change applies to the pieces still waiting. `lane(channel)` reads it back.
- Order inside a channel never changes: each lane is a FIFO, and the receiver delivers per channel as before.
- Starvation protection: after `lane_starvation_limit` pieces in a row sent ahead of a waiting lower priority, one piece
  of the best lower lane goes out. Bulk traffic is slowed down to about `1/(limit+1)` of the bandwidth at worst, never
  stopped. `0` gives strict priority.

What it does and does not do:

- It orders the reliable UDP pieces that wait for room in the congestion window (and, with `congestion_control` off,
  for the fixed window of 256 packets). Without congestion nothing waits, so nothing changes: a message goes out
  immediately as it always did.
- Pieces already sent, retransmissions (they go first, as before) and unreliable messages are not reordered. Unreliable
  messages do not wait for the window anyway.
- A message being sent in the open packet is not preempted; a fragmented message of a low lane is interleaved at the
  granularity of one piece (about 1.3 KB).
- `SendFlags::Queued` / `send_mode`: the hand-off queue to the network thread stays FIFO; the lanes apply when the
  network thread frames the message.
- TCP peers are not affected (the kernel orders a stream).
- Cost: with `lanes` off, one extra branch per piece. With it on, a few vector and deque operations per piece, only while
  the connection is congested.

## Peer clock synchronization

Purpose: interpolation and lag compensation need the other side's clock.

```cpp
node.sync_clock(peer);                        // 4 exchanges; 1 to 16 allowed
auto clock = node.peer_clock(peer);           // Result<PeerClock>
if (clock && clock->synchronized) {
    auto peer_time = clock->to_peer(node.clock_now());   // = local + offset
    // clock->offset, clock->rtt, clock->error_bound, clock->samples
}
```

or let the node ask on its own: `config.clock_sync_interval = std::chrono::seconds(5);` (a few quick exchanges, 200 ms
apart, right after the connection, then one per interval).

- `Node::clock_now()`: this node's clock in microseconds (monotonic, arbitrary origin). Offsets refer to it: the peer's
  clock is `clock_now() + offset`. There is no relation to wall-clock time.
- `PeerClock`: `synchronized` (one exchange completed), `offset` (peer minus local), `rtt` of the exchange the estimate
  comes from, `error_bound` (`rtt / 2`), `samples` (exchanges so far), and `to_local` / `to_peer` helpers.
- Method (NTP): one exchange gives `t0` (we send), `t1` (peer receives), `t2` (peer answers), `t3` (we receive).
  `rtt = (t3 - t0) - (t2 - t1)`, `offset = ((t1 - t0) + (t2 - t3)) / 2`. The estimate comes from the exchange with the
  smallest round trip among the last 8 (queueing delay inflates the round trip and skews the offset).
- Accuracy: exact when both directions take the same time; otherwise wrong by half the difference between the directions,
  never more than `error_bound`. A one-way delay cannot be measured without a shared reference, so an asymmetric path
  keeps this unavoidable error. The estimate does not model drift; keep `clock_sync_interval` set for long sessions.
- Answering requests is always on and costs one small packet per request. The requests work over UDP and TCP, and are
  not retransmitted (a lost one is a missing sample).
- Wire format: two new sealed packet kinds, `ClockRequest` (8 bytes: `t0`) and `ClockReply` (24 bytes: `t0`, `t1`,
  `t2`, little endian, microseconds). They are not ack-eliciting, like `Ping`. A node of an older build closes the
  session on receiving one (unknown kind), so only use the feature between nodes of this build.
