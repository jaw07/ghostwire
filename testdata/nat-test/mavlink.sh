#!/usr/bin/env bash
# MAVLink end to end through the port forwarder.
#
# A stand-in flight controller (pymavlink) runs on the relay node, bound to
# its mesh IP. A stand-in ground station runs on a node behind a NAT router
# and reaches it the way QGroundControl would: through a forwarder link on
# localhost, created with the daemon's API. The link is shaped to DELAY ms
# each way, first clean and then with LOSS percent in each direction. Reports
# how many commands were acknowledged and the command -> ACK round trip, for
# a UDP link and a TCP link.
#
#   bash testdata/nat-test/mavlink.sh
set -u
cd "$(dirname "$0")"
DC="docker compose -f docker-compose.yml"
C=/etc/ghostwire
LOSS=${LOSS:-3}; DELAY=${DELAY:-15}; FEC=${FEC:-2}
x()  { local c=$1; shift; docker exec "gwn-$c" "$@"; }
gw() { local c=$1; shift; docker exec "gwn-$c" ghostwire "$@"; }
py() { local c=$1; shift; docker exec "gwn-py-$c" "$@"; }
cleanup() { docker rm -f gwn-py-relay gwn-py-node-a >/dev/null 2>&1; [ "${KEEP:-0}" = 1 ] || $DC down -v --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT

$DC down -v --remove-orphans >/dev/null 2>&1
$DC build --quiet relay || exit 1
$DC up -d relay gw-a node-a >/dev/null 2>&1 || exit 1
WANIF=$(x gw-a sh -c "ip -o -4 addr | awk '/10\.213\.0\./{print \$2}'")
LANIF=$(x gw-a sh -c "ip -o -4 addr | awk '/10\.213\.1\./{print \$2}'")
x gw-a iptables -t nat -A POSTROUTING -o "$WANIF" -j MASQUERADE
x node-a ip route replace default via 10.213.1.254

# pymavlink in sidecars that share each node's network namespace.
for n in relay node-a; do
  docker run -d --name gwn-py-$n --network container:gwn-$n -v "$PWD/mavlink:/mav:ro" python:3-slim sleep infinity >/dev/null || exit 1
  py $n pip install --quiet --root-user-action=ignore pymavlink >/dev/null 2>&1 || { echo "could not install pymavlink in $n"; exit 1; }
done
x relay ip route add blackhole 10.213.1.0/24
x node-a iptables -A INPUT -i eth0 ! -s 10.213.1.0/24 -m conntrack --ctstate NEW -j DROP
x gw-a iptables -A INPUT -i "$WANIF" -m conntrack --ctstate NEW -j DROP

gw relay init --mesh-name mav --fec "$FEC" --listen :8443 --node-id relay-1 -o $C >/dev/null 2>&1 || { echo "init failed"; exit 1; }
docker exec -d gwn-relay sh -c "ghostwire up -f -c $C > /var/log/ghostwire/up.log 2>&1"
for i in $(seq 1 30); do x relay grep -q "is running" /var/log/ghostwire/up.log 2>/dev/null && break; sleep 1; done
tok=$(gw relay token create --role operator --name node-a -c $C 2>/dev/null | tail -1)
gw node-a join --token "$tok" --endpoint 10.213.0.10:8443 --name node-a -c $C >/dev/null 2>&1 || { echo "join failed"; exit 1; }
docker exec -d gwn-node-a sh -c "ghostwire up -f -c $C > /var/log/ghostwire/up.log 2>&1"
for i in $(seq 1 40); do x node-a ping -c1 -W1 10.100.0.1 >/dev/null 2>&1 && break; sleep 1; done

# Flight controller on the relay's mesh IP, one UDP and one TCP endpoint.
docker exec -d gwn-py-relay python /mav/fc.py udpin:10.100.0.1:14550
docker exec -d gwn-py-relay python /mav/fc.py tcpin:10.100.0.1:5760

# Forwarder links on the ground-station node, created through the local API.
TOKEN=$(x node-a sed -n 2p $C/daemon-api)   # the API token for programs
mk() { x node-a curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:9999/api/mavlink/links?token=$TOKEN" -H 'Content-Type: application/json' -d "$1"; }
echo "forwarder link udp: HTTP $(mk '{"name":"fc-udp","protocol":"udp","listen_addr":"127.0.0.1:14550","target_addr":"10.100.0.1:14550"}')   tcp: HTTP $(mk '{"name":"fc-tcp","protocol":"tcp","listen_addr":"127.0.0.1:5760","target_addr":"10.100.0.1:5760"}')"

shape()   { for i in "$WANIF" "$LANIF"; do x gw-a tc qdisc replace dev "$i" root netem delay ${DELAY}ms loss "$1"% limit 10000; done; }
echo "mesh: udp-obfs --fec $FEC; link ${DELAY} ms each way"
for loss in 0 "$LOSS"; do
  shape "$loss"; sleep 1
  echo "loss ${loss}%  MAVLink over UDP link: $(py node-a python /mav/gcs.py udpout:127.0.0.1:14550 100 2>&1 | tail -1)"
  echo "loss ${loss}%  MAVLink over TCP link: $(py node-a python /mav/gcs.py tcp:127.0.0.1:5760 100 2>&1 | tail -1)"
done
