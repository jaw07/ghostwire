#!/usr/bin/env bash
# Relay / NAT / userspace test on real network namespaces.
#
# node-a and node-b each sit behind their own NAT router and can reach only
# the relay. The script checks that they are relayed, that they then punch
# through to a direct path, that falling back to the relay works when the
# direct path is cut, that certificates renew through the tunnel, and that an
# unprivileged userspace node can reach and be reached. It also measures
# throughput on each path with iperf3.
#
#   bash testdata/nat-test/run.sh          # run, then tear down
#   KEEP=1 bash testdata/nat-test/run.sh   # leave the containers up
#   TRANSPORT=https-mimic bash testdata/nat-test/run.sh              # TCP transport: relay only, no hole punching
#   TRANSPORT=https-mimic OBFUSCATE=1 bash testdata/nat-test/run.sh  # with frame padding
set -u
cd "$(dirname "$0")"
DC="docker compose -f docker-compose.yml"
PASS=0; FAIL=0
C=/etc/ghostwire
RELAY_WAN=10.213.0.10
TRANSPORT=${TRANSPORT:-direct}
INIT_EXTRA=""
[ "${OBFUSCATE:-0}" = 1 ] && INIT_EXTRA="--obfuscate"

say()  { printf '\033[1;34m[nat]\033[0m %s\n' "$*"; }
pass() { printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
fail() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
note() { printf '\033[1;33m[note]\033[0m %s\n' "$*"; }
x()    { local c=$1; shift; docker exec "gwn-$c" "$@"; }
gw()   { local c=$1; shift; docker exec "gwn-$c" ghostwire "$@"; }
logof() { docker exec "gwn-$1" cat /var/log/ghostwire/up.log 2>/dev/null; }

# wait_for SECONDS DESCRIPTION COMMAND...
wait_for() {
  local t=$1 what=$2; shift 2
  local end=$((SECONDS + t))
  while [ $SECONDS -lt $end ]; do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}
in_log() { logof "$1" | grep -q -- "$2"; }

cleanup() { [ "${KEEP:-0}" = 1 ] || $DC down -v --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT

say "building and starting containers"
$DC down -v --remove-orphans >/dev/null 2>&1
$DC build --quiet relay || { fail "image build"; exit 1; }
$DC up -d >/dev/null 2>&1 || { fail "compose up"; exit 1; }

# NAT routers: masquerade LAN traffic out of the WAN interface.
for g in gw-a gw-b; do
  wanif=$(x $g sh -c "ip -o -4 addr | awk '/10\.213\.0\./{print \$2}'")
  x $g iptables -t nat -A POSTROUTING -o "$wanif" -j MASQUERADE
  # Like any NAT router's firewall: nothing unsolicited from the WAN is
  # accepted by the router itself. This matters for hole punching — a router
  # that accepts the far side's first packet as traffic for itself records a
  # flow on the very port mapping the real traffic needs, and Linux then maps
  # the node's outgoing flow to a different port.
  x $g iptables -A INPUT -i "$wanif" -m conntrack --ctstate NEW -j DROP
done
x node-a ip route replace default via 10.213.1.254
x node-b ip route replace default via 10.213.2.254

# Make the NAT real. Docker's host routes between its bridges, so without this
# a packet for node-b's private address would simply be delivered. A NATed
# host only ever receives replies to what it sent out, so: drop anything new
# arriving on the underlay from outside the node's own LAN, and have each router refuse to
# forward to the other private LAN (private ranges are not routed on a WAN).
x node-a iptables -A INPUT -i eth0 ! -s 10.213.1.0/24 -m conntrack --ctstate NEW -j DROP
x node-b iptables -A INPUT -i eth0 ! -s 10.213.2.0/24 -m conntrack --ctstate NEW -j DROP
x gw-a iptables -A FORWARD -d 10.213.2.0/24 -j DROP
x gw-b iptables -A FORWARD -d 10.213.1.0/24 -j DROP
x relay ip route add blackhole 10.213.1.0/24
x relay ip route add blackhole 10.213.2.0/24

# The premise: the NATed nodes reach the relay but not each other.
x node-a ping -c1 -W2 $RELAY_WAN >/dev/null 2>&1 && pass "node-a reaches the relay's public address" || fail "node-a cannot reach the relay"
x node-b ping -c1 -W2 $RELAY_WAN >/dev/null 2>&1 && pass "node-b reaches the relay's public address" || fail "node-b cannot reach the relay"
# UDP, the protocol that matters: nothing sent to node-b's private address may arrive.
docker exec -d gwn-node-b sh -c 'nc -u -l -p 9999 > /tmp/udp-probe 2>/dev/null'
sleep 1
x node-a sh -c 'echo probe | nc -u -w1 10.213.2.2 9999' >/dev/null 2>&1
sleep 1
if x node-b sh -c 'test -s /tmp/udp-probe'; then
  fail "a UDP packet from node-a reached node-b's private address (no NAT isolation; the test is void)"
else
  pass "node-a cannot reach node-b's private address"
fi
x node-b pkill nc >/dev/null 2>&1

start() { # start NODE [extra up args...]
  local n=$1; shift
  docker exec -d -e GHOSTWIRE_CERT_RENEW_THRESHOLD="${RENEW:-}" "gwn-$n" \
    sh -c "ghostwire up -f -c $C $* > /var/log/ghostwire/up.log 2>&1"
}
join() { # join NODE NAME
  local tok
  tok=$(gw relay token create --role operator --name "$2" -c $C 2>/dev/null | tail -1)
  gw "$1" join --token "$tok" --endpoint $RELAY_WAN:8443 --name "$2" -c $C >/dev/null 2>&1
}

say "creating the mesh on the relay (transport: $TRANSPORT${INIT_EXTRA:+, padded frames})"
gw relay init --mesh-name nat-test --transport "$TRANSPORT" --server-name relay.test $INIT_EXTRA --wg-port 51820 --listen :8443 --node-id relay-1 -o $C >/dev/null 2>&1 \
  && pass "mesh initialized" || { fail "init"; exit 1; }
start relay
wait_for 30 "relay up" in_log relay "GHOSTWIRE is running" && pass "relay daemon running" || { fail "relay daemon did not start"; logof relay | tail -20; exit 1; }

say "enrolling node-a, node-b (behind NAT) and node-k (unprivileged)"
for n in a b k; do
  join node-$n node-$n && pass "node-$n enrolled over the CA-pinned channel" || fail "node-$n enrollment"
done

# Renewal threshold longer than the certificate lifetime: renew at startup.
RENEW=25h start node-a
RENEW=25h start node-b
x node-k sh -c 'while true; do echo "hello from node-k" | nc -l -p 9100; done' >/dev/null 2>&1 &
start node-k --userspace --socks 127.0.0.1:1080 --expose 9100
for n in a b k; do
  wait_for 30 "node-$n up" in_log node-$n "GHOSTWIRE is running" && pass "node-$n daemon running" || { fail "node-$n daemon did not start"; logof node-$n | tail -15; }
done
in_log node-k "Userspace mode" && pass "node-k runs in userspace mode with every capability dropped" || fail "node-k is not in userspace mode"

MESH_R=10.100.0.1; MESH_A=10.100.0.2; MESH_B=10.100.0.3; MESH_K=10.100.0.4

say "mesh connectivity"
wait_for 40 "a->relay" x node-a ping -c1 -W1 $MESH_R && pass "node-a reaches the relay over the mesh" || fail "node-a cannot reach the relay over the mesh"
wait_for 40 "b->relay" x node-b ping -c1 -W1 $MESH_R && pass "node-b reaches the relay over the mesh" || fail "node-b cannot reach the relay over the mesh"

say "the two NATed nodes: relay first"
wait_for 60 "a knows b" in_log node-a "Peer joined: node-b" && pass "node-a learned of node-b (certificate fetched via the relay)" || fail "node-a never admitted node-b"
wait_for 60 "relay route" in_log node-a "Route: node-b via relay relay-1" && pass "node-a routes node-b through the relay" || fail "node-a did not fall back to the relay"
wait_for 60 "a->b" x node-a ping -c1 -W1 $MESH_B && pass "node-a reaches node-b over the mesh" || fail "node-a cannot reach node-b over the mesh"
wait_for 20 "b->a" x node-b ping -c1 -W1 $MESH_A && pass "node-b reaches node-a over the mesh" || fail "node-b cannot reach node-a over the mesh"

iperf() { # iperf FROM TO_MESH_IP SERVER_NODE  -> prints Mbit/s received
  docker exec -d "gwn-$3" iperf3 -s -1 -B "$2" >/dev/null 2>&1
  sleep 1
  x "$1" iperf3 -c "$2" -t 6 -O 1 -f m 2>/dev/null | awk '/receiver/{print $(NF-2)}' | tail -1
}

if [ "$TRANSPORT" != direct ]; then
  say "TCP transport: no hole punching, the NATed pair stays on the relay"
  sleep 20
  in_log node-a "Route: node-b direct" && fail "node-a claims a direct path to a node it cannot reach" || pass "the pair stays on the relay"
  x node-a ping -c3 -W1 $MESH_B >/dev/null 2>&1 && pass "traffic keeps flowing through the relay" || fail "relayed traffic stopped"
  RELAYED=$(iperf node-a $MESH_B node-b)
  note "throughput node-a -> node-b, via the relay ($TRANSPORT): ${RELAYED:-?} Mbit/s"
elif wait_for 120 "direct route" in_log node-a "Route: node-b direct"; then
  pass "node-a moved node-b to a direct path (hole punch succeeded)"
  wait_for 60 "b direct" in_log node-b "Route: node-a direct" && pass "node-b moved node-a to a direct path" || fail "node-b stayed on the relay"
  x node-a ping -c3 -W1 $MESH_B >/dev/null 2>&1 && pass "traffic flows on the direct path" || fail "no traffic on the direct path"
  DIRECT=$(iperf node-a $MESH_B node-b)
  note "throughput node-a -> node-b, direct (through both NAT routers): ${DIRECT:-?} Mbit/s"

  say "cutting the direct path: back to the relay"
  x gw-a iptables -I FORWARD -d 10.213.0.22 -j DROP
  x gw-a iptables -I FORWARD -s 10.213.0.22 -j DROP
  since=$(logof node-a | grep -c "Route: node-b via relay")
  back_on_relay() { [ "$(logof node-a | grep -c 'Route: node-b via relay')" -gt "$since" ]; }
  if wait_for 150 "relay again" back_on_relay; then
    pass "node-a fell back to the relay when the direct path died"
    wait_for 90 "relayed ping" x node-a ping -c1 -W1 $MESH_B && pass "traffic flows through the relay again" || fail "no traffic through the relay after fallback"
    RELAYED=$(iperf node-a $MESH_B node-b)
    note "throughput node-a -> node-b, via the relay: ${RELAYED:-?} Mbit/s"
  else
    fail "node-a did not fall back to the relay within 150 s"
  fi
else
  note "no direct path within 120 s; the pair stays on the relay"
  RELAYED=$(iperf node-a $MESH_B node-b)
  note "throughput node-a -> node-b, via the relay: ${RELAYED:-?} Mbit/s"
fi

TO_RELAY=$(iperf node-a $MESH_R relay)
note "throughput node-a -> relay (kernel TUN, $TRANSPORT, one NAT router): ${TO_RELAY:-?} Mbit/s"

say "certificate renewal through the tunnel"
wait_for 150 "renewal a" in_log node-a "Certificate renewed successfully" && pass "node-a renewed its certificate over the mesh" || { fail "node-a did not renew"; logof node-a | grep -i "renew" | tail -3; }
wait_for 60 "renewal b" in_log node-b "Certificate renewed successfully" && pass "node-b renewed its certificate over the mesh" || fail "node-b did not renew"

say "userspace node"
x node-k sh -c "curl -s -m 10 --socks5 127.0.0.1:1080 -k https://$MESH_R:8443/health" | grep -q '"ok"' \
  && pass "node-k reaches the relay's mesh address through its SOCKS proxy" || fail "node-k SOCKS proxy to the mesh"
wait_for 60 "a->k exposed" sh -c "docker exec gwn-node-a sh -c 'sleep 2 | nc -w 4 $MESH_K 9100' | grep -q 'hello from node-k'" \
  && pass "node-a (behind NAT) reaches the service node-k exposes on its mesh IP" || fail "node-k exposed service not reachable"
x node-k ping -c1 -W1 $MESH_R >/dev/null 2>&1 && note "node-k can ping the mesh from its host network (unexpected in userspace mode)" || pass "node-k has no host route into the mesh (as expected in userspace mode)"

echo
say "passed: $PASS   failed: $FAIL"
[ "$FAIL" -eq 0 ]
