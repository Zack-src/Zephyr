#!/usr/bin/env bash
# NAT lab: two home networks behind Linux NAT routers and a public rendezvous/relay server, all in network namespaces of
# one machine (run as root, in a container with --privileged: see tests/natlab/run.sh).
#
#   srv (10.0.0.1)  --  bridge br0 (10.0.0.0/24)  --  r1 (10.0.0.11) -- lan 192.168.1.0/24 -- h1 (192.168.1.2)
#                                                  --  r2 (10.0.0.12) -- lan 192.168.2.0/24 -- h2 (192.168.2.2)
#
# usage: natlab.sh NAT1 NAT2 SCENARIO
#   NAT: cone       MASQUERADE: the public port is the private one, whatever the destination (endpoint-independent
#                   mapping; replies only from the address and port contacted, like a home router)
#        symmetric  MASQUERADE --random: another public port for every destination (CGNAT, some 4G)
#   SCENARIO: punch    h2 = zephyr_probe_server, h1 = zephyr_probe, through the rendezvous (relay as a fallback)
#             nopunch  same without the relay: the verdict is what the NATs allow
# Environment: BIN (directory of the zephyr binaries, default /out), PROBE_ARGS (more arguments for zephyr_probe).
set -u
BIN=${BIN:-/out}
LOG=${LOG:-/tmp/natlab}
nat1=${1:-cone}; nat2=${2:-cone}; scenario=${3:-punch}
mkdir -p "$LOG"; rm -f "$LOG"/*.log

cleanup() {
    for pid in $(jobs -p); do kill "$pid" 2>/dev/null; done
    for n in srv r1 r2 h1 h2; do ip netns del $n 2>/dev/null; done
    ip link del br0 2>/dev/null
}
trap cleanup EXIT
cleanup 2>/dev/null

for n in srv r1 r2 h1 h2; do ip netns add $n; ip -n $n link set lo up; done
ip link add br0 type bridge; ip link set br0 up

# attach NS as ADDR/24 on the bridge, interface eth0 inside
attach() {
    local ns=$1 addr=$2 tag=$3
    ip link add "v$tag" type veth peer name "v$tag-b"
    ip link set "v$tag" netns "$ns" name eth0
    ip link set "v$tag-b" master br0; ip link set "v$tag-b" up
    ip -n "$ns" addr add "$addr/24" dev eth0; ip -n "$ns" link set eth0 up
}
# lan link between router RNS (192.168.N.1) and host HNS (192.168.N.2)
lan() {
    local r=$1 h=$2 n=$3
    ip link add "l$n" type veth peer name "l$n-h"
    ip link set "l$n" netns "$r" name lan; ip link set "l$n-h" netns "$h" name eth0
    ip -n "$r" addr add "192.168.$n.1/24" dev lan; ip -n "$r" link set lan up
    ip -n "$h" addr add "192.168.$n.2/24" dev eth0; ip -n "$h" link set eth0 up
    ip -n "$h" route add default via "192.168.$n.1"
}
attach srv 10.0.0.1 s; attach r1 10.0.0.11 1; attach r2 10.0.0.12 2
lan r1 h1 1; lan r2 h2 2

natrule() {
    local ns=$1 kind=$2
    ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1
    # A home router drops what arrives for itself. Without this, a packet of the peer that arrives before ours leaves
    # leaves a conntrack entry that takes the port our own mapping wants, and the NAT changes it (not a real NAT's habit).
    ip netns exec "$ns" iptables -A INPUT -i eth0 -p udp -j DROP
    if [ "$kind" = symmetric ]; then
        ip netns exec "$ns" iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE --random
    else
        ip netns exec "$ns" iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
    fi
}
natrule r1 "$nat1"; natrule r2 "$nat2"
# A narrower path (VPN, PPPoE, 4G): the WAN side of r1 takes datagrams of WAN_MTU bytes at most.
if [ -n "${WAN_MTU:-}" ]; then ip -n r1 link set eth0 mtu "$WAN_MTU"; ip link set v1-b mtu "$WAN_MTU"; fi

ip netns exec h1 ping -c1 -W1 192.168.1.1 >/dev/null || { echo "lab: h1 cannot reach its router"; exit 3; }
ip netns exec h1 ping -c1 -W2 10.0.0.1 >/dev/null || { echo "lab: h1 cannot reach the server"; exit 3; }
ip netns exec h2 ping -c1 -W2 10.0.0.1 >/dev/null || { echo "lab: h2 cannot reach the server"; exit 3; }

ip netns exec srv "$BIN/zephyr_rendezvous" --port 9300 --relay-port 9400 --relay-rate 200000 --stun-port 3478 --rate 1000 --burst 1000 \
    >"$LOG/server.log" 2>&1 &
sleep 0.5
RELAY=(--relay 10.0.0.1:9400)
[ "$scenario" = nopunch ] && RELAY=()
ip netns exec h2 "$BIN/zephyr_probe_server" --port 9000 --name h2 --rendezvous 10.0.0.1:9300 --room lab "${RELAY[@]}" \
    >"$LOG/h2.log" 2>&1 &
sleep 0.5
ip netns exec h1 timeout 120 "$BIN/zephyr_probe" --udp --quick --loss 0 --rendezvous 10.0.0.1:9300 --room lab "${RELAY[@]}" \
    ${PROBE_ARGS:-} >"$LOG/h1.log" 2>&1
rc=$?
echo "== NAT1=$nat1 NAT2=$nat2 scenario=$scenario: zephyr_probe exit $rc"
grep -E "public address|peer:|NAT mapping|WARNING|falling back|udp/path|remote|mtu|MTU|RESULT|rendezvous failed|timeout" "$LOG/h1.log" | head -20
echo "-- conntrack on r1:"; ip netns exec r1 conntrack -L 2>/dev/null | grep -E "9000|udp" | head -5
exit $rc
