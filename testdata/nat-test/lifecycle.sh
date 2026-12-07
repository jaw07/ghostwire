#!/usr/bin/env bash
# Certificate lifecycle, node removal, policy enforcement and restarts, on the
# same container network as run.sh.
#
# Certificates are made to live 90 seconds (renewed with 45 left, honored for
# 90 past expiry) so a day's worth of lifecycle fits in a few minutes.
#
#   bash testdata/nat-test/lifecycle.sh
#   KEEP=1 bash testdata/nat-test/lifecycle.sh   # leave the containers up
set -u
cd "$(dirname "$0")"
DC="docker compose -f docker-compose.yml"
PASS=0; FAIL=0
C=/etc/ghostwire
RELAY_WAN=10.213.0.10
VALIDITY=90s; GRACE=90s; THRESHOLD=45s

say()  { printf '\033[1;34m[life]\033[0m %s\n' "$*"; }
pass() { printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; PASS=$((PASS+1)); }
fail() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
note() { printf '\033[1;33m[note]\033[0m %s\n' "$*"; }
x()    { local c=$1; shift; docker exec "gwn-$c" "$@"; }
gw()   { local c=$1; shift; docker exec "gwn-$c" ghostwire "$@"; }
logof() { docker exec "gwn-$1" cat /var/log/ghostwire/up.log 2>/dev/null; }
in_log() { logof "$1" | grep -q -- "$2"; }
count_log() { logof "$1" | grep -c -- "$2"; }
wait_for() { local t=$1; shift 2; local end=$((SECONDS + t)); while [ $SECONDS -lt $end ]; do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }

cleanup() { [ "${KEEP:-0}" = 1 ] || $DC down -v --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT

start() { # start NODE [extra up args...]   (ENFORCE=1 turns policy enforcement on)
  local n=$1; shift
  docker exec -d -e GHOSTWIRE_CERT_VALIDITY=$VALIDITY -e GHOSTWIRE_CERT_GRACE=$GRACE \
    -e GHOSTWIRE_CERT_RENEW_THRESHOLD=$THRESHOLD -e GHOSTWIRE_POLICY_ENFORCE="${ENFORCE:-0}" "gwn-$n" \
    sh -c "ghostwire up -f -c $C $* >> /var/log/ghostwire/up.log 2>&1"
}
stop() { gw "$1" down -c $C >/dev/null 2>&1; wait_for 15 "stopped" sh -c "! docker exec gwn-$1 pgrep -x ghostwire"; }
running() { docker exec "gwn-$1" pgrep -x ghostwire >/dev/null 2>&1; }
join() { # join NODE NAME
  local tok
  tok=$(gw relay token create --role operator --name "$2" -c $C 2>/dev/null | tail -1)
  docker exec -e GHOSTWIRE_CERT_VALIDITY=$VALIDITY "gwn-$1" ghostwire join --token "$tok" --endpoint $RELAY_WAN:8443 --name "$2" -c $C >/dev/null 2>&1
}

say "building and starting containers"
$DC down -v --remove-orphans >/dev/null 2>&1
$DC build --quiet relay || { fail "image build"; exit 1; }
$DC up -d >/dev/null 2>&1 || { fail "compose up"; exit 1; }
for g in gw-a gw-b; do
  wanif=$(x $g sh -c "ip -o -4 addr | awk '/10\.213\.0\./{print \$2}'")
  x $g iptables -t nat -A POSTROUTING -o "$wanif" -j MASQUERADE
  x $g iptables -A INPUT -i "$wanif" -m conntrack --ctstate NEW -j DROP
done
x node-a ip route replace default via 10.213.1.254
x node-b ip route replace default via 10.213.2.254
x node-a iptables -A INPUT -i eth0 ! -s 10.213.1.0/24 -m conntrack --ctstate NEW -j DROP
x node-b iptables -A INPUT -i eth0 ! -s 10.213.2.0/24 -m conntrack --ctstate NEW -j DROP
x gw-a iptables -A FORWARD -d 10.213.2.0/24 -j DROP
x gw-b iptables -A FORWARD -d 10.213.1.0/24 -j DROP
x relay ip route add blackhole 10.213.1.0/24
x relay ip route add blackhole 10.213.2.0/24

MESH_R=10.100.0.1; MESH_A=10.100.0.2; MESH_B=10.100.0.3; MESH_K=10.100.0.4

say "mesh with 90-second certificates"
docker exec -e GHOSTWIRE_CERT_VALIDITY=$VALIDITY gwn-relay ghostwire init --mesh-name life --transport direct --wg-port 51820 --listen :8443 --node-id relay-1 -o $C >/dev/null 2>&1
start relay
wait_for 30 "relay" in_log relay "GHOSTWIRE is running" && pass "admin running" || { fail "admin did not start"; logof relay | tail; exit 1; }
for n in a b k; do join node-$n node-$n || fail "node-$n enrollment"; done
start node-a; start node-b; start node-k --userspace --socks 127.0.0.1:1080
wait_for 40 "a" x node-a ping -c1 -W1 $MESH_R && wait_for 40 "b" x node-b ping -c1 -W1 $MESH_R && pass "nodes reach the admin over the mesh" || fail "mesh did not come up"
wait_for 90 "a-b" x node-a ping -c1 -W1 $MESH_B && pass "the two NATed nodes reach each other" || fail "node-a cannot reach node-b"

# ---------------------------------------------------------------- node-k offline past the grace period
say "node-k goes offline for longer than expiry + grace (it is restarted at the end)"
stop node-k
K_STOPPED=$SECONDS

# ---------------------------------------------------------------- continuous renewal
say "renewal keeps a running node valid across several certificate lifetimes"
if wait_for 200 "3 renewals" sh -c "[ \"\$(docker exec gwn-node-a grep -c 'Certificate renewed successfully' /var/log/ghostwire/up.log)\" -ge 3 ]"; then
  pass "node-a renewed 3 times ($(count_log node-a 'Certificate renewed successfully') so far), each certificate living 90 s"
else
  fail "node-a renewed only $(count_log node-a 'Certificate renewed successfully') times in 200 s"; logof node-a | grep -i renew | tail -3
fi
[ "$(count_log relay 'Admin certificate renewed')" -ge 1 ] && pass "the admin renewed its own certificate ($(count_log relay 'Admin certificate renewed') times)" || fail "the admin did not renew its own certificate"
x node-a ping -c2 -W1 $MESH_B >/dev/null 2>&1 && pass "traffic still flows after the renewals" || fail "traffic stopped after renewals"

# ---------------------------------------------------------------- offline across expiry, inside grace
say "node-b goes offline past expiry but inside the grace period"
stop node-b
note "node-b stopped; waiting 105 s (its certificate has at most 90 s left, grace is 90 s)"
sleep 105
start node-b
wait_for 30 "b restarted" running node-b && pass "node-b starts with an expired certificate that is inside the grace period" || { fail "node-b refused to start inside the grace period"; logof node-b | tail -4; }
wait_for 10 "expired warning" in_log node-b "Certificate expired" && pass "node-b reports that its certificate has expired" || fail "node-b's certificate had not expired; the grace path was not exercised"
before=$(count_log node-b 'Certificate renewed successfully')
wait_for 90 "b renews" sh -c "[ \"\$(docker exec gwn-node-b grep -c 'Certificate renewed successfully' /var/log/ghostwire/up.log)\" -gt $before ]" \
  && pass "node-b renewed over the mesh with the expired certificate" || { fail "node-b could not renew inside the grace period"; logof node-b | grep -i renew | tail -3; }
wait_for 60 "b back" x node-b ping -c1 -W1 $MESH_A && pass "node-b is back in the mesh" || fail "node-b did not rejoin the mesh"

# ---------------------------------------------------------------- removal and revocation
say "removing node-a from the mesh"
gw relay peer list -c $C | grep -q node-a && pass "peer list shows node-a" || fail "peer list does not show node-a"
gw relay peer remove node-a -c $C >/dev/null 2>&1 && pass "peer remove node-a" || fail "peer remove failed"
gw relay peer list -c $C | grep -q node-a && fail "node-a is still listed" || pass "node-a is no longer listed"
wait_for 30 "b hears" in_log node-b "Node removed from the mesh by the admin: node-a" && pass "node-b received the CA-signed revocation and dropped node-a" || fail "node-b never heard the revocation"
sleep 3
x node-a ping -c2 -W1 $MESH_R >/dev/null 2>&1 && fail "the removed node still reaches the admin" || pass "the removed node can no longer reach the admin"
x node-a ping -c2 -W1 $MESH_B >/dev/null 2>&1 && fail "the removed node still reaches node-b" || pass "the removed node can no longer reach node-b"
x node-b ping -c2 -W1 $MESH_R >/dev/null 2>&1 && pass "the remaining nodes are unaffected" || fail "node-b lost the admin after the removal"
note "the removed node's renewal attempts are refused by the admin (covered by unit tests; the daemon only logs after its retries run out)"
sleep 20
in_log relay "Peer joined: node-a" && [ "$(logof relay | grep -n 'Node removed: node-a' | tail -1 | cut -d: -f1)" -lt "$(logof relay | grep -n 'Peer joined: node-a' | tail -1 | cut -d: -f1)" ] \
  && fail "the admin re-admitted the removed node from gossip" || pass "the removed node is not re-admitted from gossip, although its certificate is still unexpired"

say "enrolling node-a again"
stop node-a
gw node-a panic --wipe-config --force -c $C >/dev/null 2>&1
join node-a node-a && pass "node-a re-enrolled with a new token" || fail "node-a could not re-enroll"
start node-a
MESH_A=$(gw relay peer list -c $C | awk '$1=="node-a"{print $2}')   # a removed node's address is released; it gets a new one
wait_for 60 "a back" x node-a ping -c1 -W1 $MESH_R && pass "the re-enrolled node-a reaches the admin (now at $MESH_A)" || fail "re-enrolled node-a cannot reach the admin"
wait_for 90 "a-b back" x node-a ping -c1 -W1 $MESH_B && pass "node-b accepts node-a's new certificate (issued after the revocation)" || fail "node-b still refuses the re-enrolled node-a"

# ---------------------------------------------------------------- admin restart
say "restarting the admin daemon"
stop relay
sleep 5
start relay
t0=$SECONDS
wait_for 90 "a after restart" x node-a ping -c1 -W1 $MESH_R && pass "node-a reconnected to the restarted admin after $((SECONDS - t0)) s" || fail "node-a did not reconnect to the restarted admin"
wait_for 60 "b after restart" x node-b ping -c1 -W1 $MESH_R && pass "node-b reconnected to the restarted admin" || fail "node-b did not reconnect"
gw relay peer list -c $C | grep -q node-b && pass "the admin's peer list survived the restart" || fail "peer list lost on restart"

# ---------------------------------------------------------------- past the grace period
say "node-k, offline for $((SECONDS - K_STOPPED)) s (expiry + grace is at most 180 s)"
[ $((SECONDS - K_STOPPED)) -ge 190 ] || sleep $((190 - (SECONDS - K_STOPPED)))
docker exec -e GHOSTWIRE_CERT_GRACE=$GRACE gwn-node-k sh -c "ghostwire up -f --userspace -c $C > /tmp/k-late.log 2>&1"; rc=$?
if [ $rc -ne 0 ] && x node-k grep -q "certificate has expired" /tmp/k-late.log; then
  pass "a node offline past the grace period is refused, with a message saying to re-enroll"
else
  fail "node-k started (rc=$rc) although its certificate is past the grace period"; x node-k tail -3 /tmp/k-late.log
fi
gw node-k panic --wipe-config --force -c $C >/dev/null 2>&1
join node-k node-k && pass "node-k re-enrolled under its old name with a token issued for it" || fail "node-k could not re-enroll"
start node-k --userspace --socks 127.0.0.1:1080
wait_for 60 "k back" x node-k sh -c "curl -s -m 5 --socks5 127.0.0.1:1080 -k https://$MESH_R:8443/health | grep -q ok" && pass "node-k is back in the mesh at its old address" || fail "re-enrolled node-k cannot reach the mesh"

# ---------------------------------------------------------------- policy enforcement
say "restarting every daemon with policy enforcement on"
for n in node-a node-b relay; do stop $n; done
ENFORCE=1 start relay; sleep 3; ENFORCE=1 start node-a; ENFORCE=1 start node-b
wait_for 60 "enforced mesh" sh -c "docker exec gwn-node-a curl -s -m 3 -k https://$MESH_R:8443/health | grep -q ok"
probe() { "$@" >/dev/null 2>&1 && echo "allowed" || echo "BLOCKED"; }
docker exec -d gwn-node-b sh -c 'while true; do echo ok | nc -l -p 9200; done'
docker exec -d gwn-relay  sh -c 'while true; do echo ok | nc -l -p 9200; done'
sleep 25   # let the NATed pair settle onto relay or direct
note "enforcement on — operator node-a to admin:    TCP $(probe x node-a sh -c "curl -s -m 4 -k https://$MESH_R:8443/health | grep -q ok")   ping $(probe x node-a ping -c2 -W1 $MESH_R)"
note "enforcement on — operator node-a to operator: TCP $(probe x node-a sh -c "sleep 1 | nc -w 3 $MESH_B 9200 | grep -q ok")   ping $(probe x node-a ping -c2 -W1 $MESH_B)"
x relay ping -c2 -W1 $MESH_A >/dev/null 2>&1 && pass "with enforcement on, the admin reaches an operator" || fail "enforcement blocks admin-to-operator ping"
x node-a sh -c "curl -s -m 4 -k https://$MESH_R:8443/health | grep -q ok" && pass "with enforcement on, an operator still reaches the admin over TCP (enrollment, renewal)" || fail "enforcement blocks operator TCP to the admin"
x node-a sh -c "sleep 1 | nc -w 3 $MESH_B 9200 | grep -q ok" && pass "with enforcement on, operators reach each other over TCP" || fail "enforcement blocks operator-to-operator TCP"
x node-a ping -c2 -W1 $MESH_B >/dev/null 2>&1 && x node-a ping -c2 -W1 $MESH_R >/dev/null 2>&1 && pass "with enforcement on, operators can ping each other and the admin" || fail "enforcement blocks ping"
before=$(count_log node-a 'Certificate renewed successfully')
wait_for 120 "renew under enforcement" sh -c "[ \"\$(docker exec gwn-node-a grep -c 'Certificate renewed successfully' /var/log/ghostwire/up.log)\" -gt $before ]" \
  && pass "certificates still renew with enforcement on" || fail "renewal stopped working under enforcement"
sleep 20
running node-b && x relay sh -c "grep -c 'Peer left: node-a' /var/log/ghostwire/up.log" >/dev/null
[ "$(logof relay | sed -n '/Policy enforcement: ENFORCING/,$p' | grep -c 'Peer left')" = 0 ] && pass "gossip membership is stable with enforcement on" || fail "members were marked dead under enforcement"

echo
say "passed: $PASS   failed: $FAIL"
[ "$FAIL" -eq 0 ]
