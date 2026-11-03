# TODO: connecting two peers behind home routers

Status: **manual hole punching, the rendezvous server (F1), the relay (F2), the symmetric-NAT check, hairpin handling, an own
STUN server, IPv6 (F3) and connection migration (F10) are done and tested automatically on loopback (and with fake NATs
in the tests). None has been tried on a real network yet: the cases that need a person, a VPS, a real NAT or a move are
listed in `docs/TEST_REEL.md`, "Tests qui demandent une personne".**

Goal: two PCs on different networks, with no router configuration, run the real-world test (`zephyr_probe` against
`zephyr_probe_server`), and later any application built on Zephyr.

## What exists today (manual hole punching)

`zephyr_probe_server --punch` and `zephyr_probe --punch` (UDP only):

1. Each side starts a node and asks a STUN server (`stun.l.google.com:19302`) for its public address, on the same
   socket the session will use. A second STUN server (`stun1.l.google.com:19302`) is asked too: a different public port
   for the same socket means a symmetric NAT, and the tool says so.
2. Each side prints one line, `PUBLIC_IP:PORT KEY`. The two people send those lines to each other (chat message).
3. Each side pastes the other's line (or gives it as an argument) and connects with `hole_punch = true`. Both
   handshakes are sent every 100 ms for up to 180 s (`probe::punch::kTimeout`), so the two people do not need to press
   Enter at the same second.
4. The key in the line is pinned (`expected_key`), so the pasted line also authenticates the peer.

The library part was already there: `discover_public_endpoint`, `ConnectOptions::hole_punch`, simultaneous open (tested
in `tests/test_node.cpp`). The new code is in `probe/punch.hpp`, `probe/probe_server.cpp` and `probe/probe_client.cpp`.

Limits of the manual mode:

- Two lines to carry by hand, and the two people have to be there at the same time (the rendezvous server, section 1,
  removes this).
- A symmetric NAT or CGNAT (common on 4G/5G and some ISPs) cannot be punched. About 10 to 20 % of home connections.
- UDP only. The probe's TCP phase is skipped in punch mode (the simulated-loss phase runs on the punched session).
- One peer at a time: the probe server accepts the session it punched towards.

## 1. Rendezvous server on a VPS (roadmap F1): done, to be tried on a real VPS

`zephyr_rendezvous` (`probe/rendezvous.cpp`) exchanges the two lines for the machines. Usage is in `docs/TEST_REEL.md`.

What is done:

- UDP, one port (9300 by default). A peer registers `(room, key)`; the server answers with the address and port it saw
  (the job of STUN, no separate lookup) and, once a second key registers in the room, sends each the other's address
  and key with a start delay (500 ms after the introduction, which each side counts from its own receipt; the
  difference is the gap between the two one-way delays), then forgets the room.
- Library: `zephyr::RendezvousServer` (protocol logic, no socket, injectable clock) and `zephyr::RendezvousService`
  (the server on a socket and a thread) in `include/zephyr/rendezvous.hpp`; the client is `Node::rendezvous(server,
  room, options)` in `node.hpp`. The registration leaves from the node's own UDP socket, so the address the server sees
  is the NAT mapping the session uses. The wire format (`src/rendezvous_wire.hpp`) starts with `ZRV` + a version byte,
  which is neither a Zephyr packet nor a STUN message, so the three share the socket.
- The probes take `--rendezvous HOST:PORT --room NAME` (both `zephyr_probe` and `zephyr_probe_server`). The manual mode
  (`--punch`, `--peer`) is unchanged. The key from the answer is pinned (`expected_key`); `--expect-key`, given out of
  band, must match it, otherwise the probe stops (someone else took the room). If the peer's handshake completes before
  the local `connect` (possible on loopback), the established session is used after checking its key.
- The server only sees addresses and public keys. The session stays end-to-end encrypted.
- Abuse limits:
  - per source IP token bucket (10 datagrams/s, burst 20), checked before any parsing or cryptography;
  - stateless cookie (keyed BLAKE2b of the source address and port, key, room and a 30 s period) that a source must
    echo before any state exists: a spoofed source creates nothing, and the challenge (43 B) is smaller than the
    registration (at least 135 B), so the server cannot amplify towards a spoofed address;
  - registrations are signed (Ed25519) by the registered key with a fresh 16-byte nonce; a nonce is accepted once, and
    the cookie binds it to the source address for at most two periods. A captured registration cannot be replayed
    (later, or from another address), and nobody can register someone else's key;
  - rooms expire 30 s after their last refresh (the waiting client refreshes every second) and 10 minutes after
    creation in any case; at most 10 000 waiting rooms, 4 per source IP. A refusal is answered with a `Reject`, which
    the client reports as `Error::RendezvousRejected`;
  - the pair is kept 10 s after the introduction (to repeat it); then nothing. Only the used nonces (random bytes) are remembered until
    their cookie expires, to refuse replays.
- Tests (`tests/test_rendezvous.cpp`): introduction of a pair and empty state afterwards, no amplification, replayed
  registration (same address, after the introduction, from another address, after the cookie expired), forged
  registration for someone else's key, room expiry (TTL and maximum lifetime), room caps and rate limit, two nodes
  meeting on loopback and connecting with the pinned keys, a peer that never shows up (client timeout, then the room
  expires on the server), cancellation and a refusal. The probes were run on loopback through the server
  (`zephyr_probe --quick`: 15/15).

Still to do:

- Deploy on a VPS (public IP, one open UDP port) and run the probes between two home connections. Nothing in the tests
  crosses a real NAT: a simulated NAT (netns, or a test NAT in the harness) is not written.
- [x] A lost introduction. *Done:* the server keeps the pair for `RendezvousConfig::introduction_memory` (10 s, 0 = forget
  at once) after the introduction and answers a side that registers again with the same introduction
  (`RendezvousStats::reintroductions`). Tests: `rendezvous_server_repeats_the_introduction_to_a_side_that_missed_it`,
  `rendezvous_server_can_forget_a_pair_at_once`. The pair is no longer forgotten at once, so a side that restarts in
  the same room within 10 s with the same key is told about the old peer.
- [x] The room name was the only shared secret. *Done:* `RendezvousOptions::expected_peer` (`--expect-key` in the
  probes) is sent, signed, with the registration. The server introduces two keys only if each side that named an
  expected key meets exactly that key; a newcomer who does not match is refused with `Error::RendezvousPeerMismatch`
  and the room keeps waiting (`RendezvousStats::key_mismatches`). Someone who guesses the room name can no longer take
  the friend's place, nor make the friend connect to them. Without `expected_peer` the old behaviour stays (first come).
  Wire version 3. Tests: `rendezvous_server_only_introduces_keys_that_match_what_each_side_expects`,
  `rendezvous_node_refuses_a_room_held_by_another_key`. Signed, expiring invitations from a central server (F9): see
  section 3d.
- [x] Symmetric-NAT warning in rendezvous mode. *Done:* the server opens a second UDP port (the next one, or any free
  one) and announces it in `Registered` and `Introduce` (wire version 2). The client sends a padded `Probe` to it from
  the session socket and the server answers `Observed` with the address it saw. A public port that differs from the one
  seen on the main port means the NAT is symmetric: `RendezvousResult::symmetric_nat` (empty when the server has no
  probe port or did not answer in time) and a warning in `zephyr_probe` / `zephyr_probe_server`. The probe is padded so
  its answer is smaller (no amplification). Tests:
  `rendezvous_server_answers_probes_from_its_probe_port_without_amplifying`,
  `rendezvous_client_reports_a_symmetric_nat` (a server whose probe port reports another port),
  `rendezvous_client_gives_no_nat_verdict_without_a_probe_port`, and the loopback test (stable mapping). The second UDP
  port must be open on the VPS too (`docs/TEST_REEL.md`). Only a real symmetric NAT or CGNAT checks it for real: that
  is a manual test (`docs/TEST_REEL.md`, "Tests qui demandent une personne").
- Same server can later introduce peers for the path-optimization work (`docs/TODO_PATH_OPTIMIZATION.md`, step 2).

## 2. Relay fallback (roadmap F2): done, to be tried on a real symmetric NAT

*Done:* `zephyr::RelayServer` / `RelayService` (`include/zephyr/relay.hpp`, `src/relay.cpp`), `zephyr_rendezvous
--relay-port N` (same process, another UDP port), and on the client `Node::connect_via_relay(relay, peer_key)`,
`Node::relay_listen(relay)` and `Node::is_relayed(peer)`. The probes take `--relay HOST:PORT` (fallback after 15 s of
failed punching, `udp/path` says `relayed` or `direct`) and `--force-relay` (skip the wait, to test the relay path).

How it works: a node registers its public key on the relay from its own UDP socket (signed, after echoing a stateless
cookie, like the rendezvous server). Data goes `client -> relay -> client` in a 37 byte envelope naming the destination
key (source key on the way out); the relay keeps no session state, only the key-to-address table, and sees only
ciphertext. On the node, `RelayClient` (`src/relay_client.cpp`) presents each remote peer as a loopback UDP endpoint: the
node connects to `127.0.0.1:P` like to any UDP peer, so the Zephyr handshake, rekeying, congestion control, lanes, the
clock sync and every other feature run end to end through the relay unchanged. Both sides call `connect_via_relay` at
the same time (simultaneous open), each pinning the other's key; the keys come from the rendezvous server.

Abuse limits of the relay: a token bucket per source IP (5 000 datagrams/s, burst 10 000 by default, `--relay-rate`),
stateless cookie before any state, signed registrations, registrations expire after 40 s without refresh (the client
refreshes every 10 s), at most 8 keys per source IP and 100 000 in all, Data only from a registered address, and a reply
never larger than the datagram that caused it. Tests (`tests/test_relay.cpp`): forwarding keeps size and names the
source, an unverified source gets a smaller challenge and creates nothing, forged and stolen registrations, spoofed
sources and unknown destinations, expiry and empty state, a key that moves, caps, rate limit, two nodes exchanging
reliable and fragmented messages through a real relay on loopback, a listening node accepting a peer, traffic for an
unregistered key dropped, and the registration timeout. The whole probe battery passes through the relay on loopback
(19 of 19, with `--relay-rate` raised: the default rate limit drops a bulk flood on purpose).

Still to do: try it between a symmetric NAT or CGNAT and a normal box (`docs/TEST_REEL.md`, "Tests qui demandent une
personne"); a TCP relay for networks that block UDP altogether; a measure of the relay's cost in latency and
throughput; the same relay for the path-optimization tunnel (`docs/TODO_PATH_OPTIMIZATION.md`, step 4); the old text
below is the original plan.

When punching fails (symmetric NAT, CGNAT), traffic goes through a relay that only forwards opaque, already-encrypted
datagrams (DERP-style). It can live in the same process as the rendezvous server.

- Routing header with the destination peer id; the relay keeps no session state and cannot read the payload.
- The probe falls back to the relay after the punch timeout and reports which path it used (direct or relayed), since the
  latency and throughput numbers mean something different.
- Shares its mechanism with the relay tunnel of the path-optimization work.

## 3. Game-state sync (`--scene`): open questions

The real use case is a FPS-style sync: positions computed on one PC and only displayed on the other, streamed
continuously, unreliable, well under 20 ms. `zephyr_probe --scene` models it (see `docs/TEST_REEL.md`). Loopback is clean
(0 loss, 0 stall, 0.5 ms worst pacing error up to 240 Hz x 64 players); the real two-PC numbers decide what to optimise.

- Run it over the punched path for a long time (10 minutes or more) and at different hours: look at `stalls`, the
  per-second lines and the RTT p99, not the average. A stall is what a player sees.
- Wi-Fi and 4G add bursts of 20 to 100 ms that no library can hide; the test will show whether the path or Zephyr is the
  cause (the sender reports its own lateness and slowest `send_to`).
- Candidates if the real path shows Zephyr-side jitter: the 1 ms rounding of `WSAPoll` on Windows (E4, the high-resolution
  timer is not done there), the 50 µs `Deferred` coalescing delay (not used by `LowLatency`), the cost of a message that
  fragments (more than ~1 350 B: one lost fragment drops the whole update; keep an update under one packet or split it
  by area of interest).
- Delta compression of positions (send only what changed, with a periodic full snapshot) to cut the bytes, not the latency.
- [x] A packet-loss and delay simulator in the scene test, to rehearse bad networks without leaving the machine. *Done
  (roadmap F4):* `NodeConfig::network` (`NetworkConditions`: latency, jitter, duplication, reordering, bandwidth cap
  with a tail-drop queue) next to `udp_loss_simulation`; `zephyr_probe --scene --latency/--jitter/--dup/--reorder/
  --bandwidth/--net-loss`, the same on `zephyr_probe_server`, and `--dup/--reorder` on `zephyr_netem`. See
  `docs/TEST_REEL.md`.
- The congestion window (F1) is done (see `docs/OPTIMIZATION_PLAN_V2.md`) and matters for bulk reliable transfer only
  (23 to 25 MiB/s at 12.5 ms RTT with the old fixed window). It is not on the path of the scene stream. To validate on the
  real path: run the full battery again (the `*-rel` cases) and compare with `--no-cc` on both sides.
- Congestion control follow-ups: pacing (F2: spreads the packets of a window over the round trip, which removes the
  bursts that make HyStart fire early and cost throughput on shallow queues); restart from a small window after a long
  idle period; a shared window across the peers of one node; exposing the window and the RTT in a `PeerStats` (F3).

## 3b. Connection migration (roadmap F10): done on loopback, to be tried on a real network change

*Done:* a UDP session follows its peer to a new address. An authenticated packet of an established session that arrives
from an address no session is known at (`find_migrating_peer`: a trial decryption against each established UDP session,
without committing anything, limited by a token bucket, `NodeConfig::migration_attempts_per_second`) makes the node send
a `PathChallenge` (8 random bytes, sealed, a packet kind of its own) to that address, and only the `PathResponse` that
comes back from it moves the session (`migrate`: the peer directory is updated, `on_peer_migrated(peer, previous,
current)` fires, `NodeStats::migrations` counts). Until then nothing but the challenge goes to the new address and the
session keeps using the old one. Replayed packets are refused by the replay window before any key is tried, forged ones
fail authentication, a forwarded or spoofed source cannot answer the challenge, so none of them redirects a session.
The challenge is asked again (not more than every 100 ms) with each new packet from the address, so a lost challenge or
response only delays the move. The side that changes network does nothing special: its socket is bound to every
address, so its packets simply leave from the new interface. The congestion state and the round trip estimate are not
reset (they adapt). Tests (`tests/test_migration.cpp`, with a NAT box that changes the outside port): a session keeps
300 reliable messages in order in both directions across a move; only the session that moved migrates; a new address
that cannot answer does not take the session, and does once it can; migration off sends no challenge; replayed, forged and
noise packets from another address move nothing; the trial decryptions are rate limited.

Both peers moving at the same moment: neither can reach the other's new address by itself (each only sees packets from a
place it does not know), so the application has to learn the new addresses (it meets again through the rendezvous server,
same room and expected key) and call `Node::probe_path(peer, new_address)`: the peer at that address is challenged, the
challenge reaches the other side from an address it does not know, which answers and challenges back, and both sessions
move (test `probe_path_recovers_a_session_when_both_peers_moved_at_once`, two NATs that both change and kill their old
addresses). Relayed sessions: the node reaches the relay through its relay client, whose socket leaves from whatever
interface is current, so the session itself needs no migration; the relay now answers Data from an address it does not
know with a 5-byte `Unregistered` notice and the client registers again at once (the 10 s refresh used to be the only
way back): test `relayed_session_follows_a_node_that_changed_network_within_a_round_trip`. Not done: a peer of an older
build closes the session on the challenge (and since protocol 6 it refuses the handshake); the new path is checked for
the MTU: the challenge is padded to the datagram size of the session, so a path that cannot carry it is not moved to
(tests `a_session_does_not_move_to_a_path_that_cannot_carry_its_datagrams`). A session never shrinks its datagrams (the
pieces already cut keep their size), so a path with a smaller MTU than the old one means the session stays where it was
and ends by its idle timeout; a relay older than this change does not send the notice (the client falls back on its 10 s
refresh). Real Wi-Fi to 4G and antenna changes: manual tests in `docs/TEST_REEL.md`.

## 3c. LAN discovery (roadmap F10): done

`zephyr::LanDiscovery` (`include/zephyr/lan_discovery.hpp`): UDP broadcast on port 41999 (`LanDiscoveryConfig::port`),
an announcement every 2 s with the node's public key, port and a name of at most 32 bytes, a list of the peers heard in
the last 7 s, a callback on the first sighting. A node that starts sends a query with its first announcement and the
others answer it alone (at most 20 answers per second). Announcements are unsigned hints; the key they name is pinned
by `ConnectOptions::expected_key`. Limits: 1024 peers, 2000 datagrams per second read. Tests
(`tests/test_lan_discovery.cpp`): two discoveries find each other (and never list themselves), a new node hears the
others at once, a silent node leaves the list, malformed datagrams and limits, a found peer is connected to with its
key pinned, and a real broadcast between two discoveries sharing a port. Tried on a real network (PC and a Linux VM on
one LAN): `zephyr_probe_server --lan` on the VM, `zephyr_probe --lan` on the PC found it and ran the whole battery.
Not done: IPv6 (multicast `ff02::` needs interface scopes), mDNS/DNS-SD compatibility, announcements on every interface
of a multi-homed machine (the system picks the route for 255.255.255.255; `destinations` can name the subnet
broadcast addresses). Wi-Fi access points with client isolation drop the broadcast: `docs/TEST_REEL.md`.

## 3d. Signed, expiring invitations (roadmap F9): done for the rendezvous server

`zephyr::Invitation` (`include/zephyr/invitation.hpp`): the issuer's Ed25519 signature over holder key, optional
audience key, optional room, validity (Unix seconds), a random id and the issuer key; at most 253 bytes. The rendezvous
server turns the check on with `RendezvousConfig::trusted_issuers` (`zephyr_rendezvous --trust-issuer HEX`); a
`Register` (wire version 7) carries the invitation, which must be signed by a trusted issuer, issued to the registering
key, valid now, for the room when it names one, and not revoked (`RendezvousServer::revoke_invitation(id)`,
`revoke_holder(key)`; the same on `RendezvousService`). Otherwise the server answers `Reject` and the node gets
`Error::InvitationRejected`. An invitation with an `audience` only lets its holder meet that key: the other arrival is
refused (`Error::PeerNotAllowed`) and the room keeps waiting. The registration is signed by the holder, so a stolen
invitation is useless to anyone else; short lives (minutes) replace long-lived revocation lists. Tests
(`tests/test_invitation.cpp`): encoding, every way an invitation can be wrong (untrusted issuer, wrong holder, not yet
valid, expired, wrong room, wrong peer, any byte flipped, truncated), a service that refuses registrations without a
good invitation, one that only lets the audience in, revocation and expiry with a test clock, and a service without
issuers that ignores the field. By hand: `zephyr_invite keygen / issue / pubkey / inspect`, `zephyr_probe --invitation`.

Not done: the invitation is not carried by the direct handshake (a node that is reached without the rendezvous server
decides with `NodeConfig::trusted_peers` / `on_authenticate`, in which `Invitation::check` can be called); an
invitation presented to the relay; revocation lists shared between several servers. Rekeying (`rekey_*`) and key pinning
(`trusted_peers`, `expected_key`) already existed.

## 4. Smaller items

- [x] Run the simulated-loss phase in punch mode. *Done:* `Node::set_udp_loss_simulation(double)` changes the loss of a
  running node; in punch mode the probe runs the `udp-loss` phase on the same session (verified over loopback with
  `--punch --stun none`). Test: `set_udp_loss_simulation_changes_the_loss_of_a_running_node`.
- [x] Keep the NAT mapping alive between the STUN lookup and the connect. *Done:* after `discover_public_endpoint` the
  node sends a STUN binding request to the same server every `NodeConfig::nat_keepalive_interval` (15 s, 0 = off) until
  a UDP session exists (`NodeStats::nat_keepalives`). Tests with a fake STUN server:
  `nat_keepalive_renews_the_mapping_until_a_session_starts`, `nat_keepalive_off_sends_nothing_after_the_lookup`. Not
  validated against a real NAT: the 15 s period is under the usual 30 s UDP timeout but some boxes use less.
- TCP hole punching (simultaneous open). Rarely worth it; QUIC-style UDP is the main path.
- [x] IPv6 (roadmap F3). *Done on loopback:* `Endpoint` holds an IPv4 or an IPv6 address (IPv4-mapped addresses are always
  turned into the IPv4 endpoint), `NodeConfig::enable_ipv6` makes the TCP and UDP sockets dual-stack, `Endpoint::parse`
  reads `[addr]:port`, `resolve_all`/`parse_all` give every address of a name (IPv6 first) and `Node::connect("name:port")`
  tries them all at once (Happy Eyeballs through `connect_candidates`, UDP or TCP: the first handshake to complete wins). The rendezvous, relay and
  STUN wire formats carry a family byte (rendezvous 5, relay 2), the servers rate-limit an IPv6 source by its /64, and
  the services accept a bind address of `::` (dual-stack) or `::1`. Tests: `tests/test_ipv6.cpp` (endpoint parsing,
  dual-stack sockets, two IPv6 nodes over TCP and UDP, one node serving IPv4 and IPv6 peers, an IPv4-only node refusing
  IPv6, a name with both addresses, STUN over IPv6, rendezvous and relay over IPv6). The whole probe battery passes over
  `[::1]` and over IPv4 on the same dual-stack server (35 of 35). The TCP half is a race too: one connection per address, an address that accepts and then fails no longer
  blocks the next one, the group reports a single error, when its last attempt ends (tests
  `tcp_connect_candidates_*`). Not done: no real IPv6 network tried
  (`docs/TEST_REEL.md`). The rendezvous `Register` carries the node's IPv6 address next to the IPv4 one (wire version 6,
  `RendezvousResult::peer_local6`, tried by `zephyr_probe` among the connect candidates): two dual-stack peers reach each
  other over IPv6 even when the rendezvous server was reached over IPv4. Test:
  `rendezvous_server_passes_each_sides_ipv6_address_to_the_other`.
- [x] Own STUN server instead of Google's. *Done:* `zephyr::StunServer` / `StunService` (`include/zephyr/stun_server.hpp`;
  Binding requests only, XOR-MAPPED-ADDRESS, token bucket per source IP) and `zephyr_rendezvous --stun-port 3478`;
  `zephyr_probe --punch --stun HOST:3478` uses it. The rendezvous server already reports the observed address in
  `Registered`, so rendezvous mode needs no STUN at all. Tests: `tests/test_stun_server.cpp` (response format, malformed
  requests, rate limit, and a node discovering its endpoint from the service). The manual `--punch` mode still asks a
  second Google server for its symmetric-NAT check: use the rendezvous mode to avoid third parties completely.
- [~] Hairpin NAT: two peers behind the same router cannot reach each other through the public address. *Done as far as
  one machine can test:* `Node::test_hairpin(own_public)` sends a tagged datagram from the node's socket to its own
  public address and reports whether it comes back (`--punch` runs it after the STUN lookup); `Node::local_endpoints()`
  gives the local address; `choose_peer_endpoint` picks the peer's local address when both public IPs are equal. And
  since: the local address travels with the peer (the rendezvous `Register` carries it, signed, and the server hands it
  to the other side as `RendezvousResult::peer_local`, wire version 4; the manual line is now `ADDRESS KEY LOCAL`, the
  last field optional); `Node::connect_candidates(endpoints, options)` tries several addresses of one peer at once
  (public and local, which also covers a double NAT) and keeps the first handshake that completes, the others closing
  without an event; the probes use it when the peer gave a local address. Tests:
  `rendezvous_server_passes_each_sides_local_address_to_the_other`, the loopback rendezvous test (`peer_local`),
  `connect_candidates_keeps_the_address_that_answers_and_closes_the_others_quietly` (dead address first and last),
  `connect_candidates_reports_every_failure_and_refuses_bad_arguments`. Not validated on a real router: see
  `docs/TEST_REEL.md`, "Tests qui demandent une personne".
- Alternative that needs no code: a mesh VPN (Tailscale, ZeroTier). Zephyr runs on it unchanged.
