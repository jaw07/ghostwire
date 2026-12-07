#!/usr/bin/env bash
# A live four-node mesh for looking at the web UI.
#
# Starts a relay/admin, two nodes behind separate NAT routers and an
# unprivileged userspace node, and publishes the relay's web UI at
# http://127.0.0.1:19999/. Sign in with the username and password in
# demo.env. The mesh keeps running until `demo.sh down`.
#
#   bash testdata/nat-test/demo.sh
#   bash testdata/nat-test/demo.sh down
set -u
cd "$(dirname "$0")"
DC="docker compose -f docker-compose.yml"
C=/etc/ghostwire
x() { local c=$1; shift; docker exec "gwn-$c" "$@"; }

if [ "${1:-up}" = down ]; then
  docker rm -f gwn-ui >/dev/null 2>&1
  $DC down -v --remove-orphans >/dev/null 2>&1
  echo "demo mesh stopped"
  exit 0
fi

. ./demo.env
docker rm -f gwn-ui >/dev/null 2>&1
$DC down -v --remove-orphans >/dev/null 2>&1
$DC build --quiet relay || exit 1
$DC up -d >/dev/null 2>&1 || exit 1

for g in gw-a gw-b; do
  w=$(x $g sh -c "ip -o -4 addr | awk '/10\.213\.0\./{print \$2}'")
  x $g iptables -t nat -A POSTROUTING -o "$w" -j MASQUERADE
  x $g iptables -A INPUT -i "$w" -m conntrack --ctstate NEW -j DROP
done
x node-a ip route replace default via 10.213.1.254
x node-b ip route replace default via 10.213.2.254
x node-a iptables -A INPUT -i eth0 ! -s 10.213.1.0/24 -m conntrack --ctstate NEW -j DROP
x node-b iptables -A INPUT -i eth0 ! -s 10.213.2.0/24 -m conntrack --ctstate NEW -j DROP
x gw-a iptables -A FORWARD -d 10.213.2.0/24 -j DROP
x gw-b iptables -A FORWARD -d 10.213.1.0/24 -j DROP
x relay ip route add blackhole 10.213.1.0/24
x relay ip route add blackhole 10.213.2.0/24

up() { # up CONTAINER [args...]
  local c=$1; shift
  docker exec -d -e GHOSTWIRE_GUI_USER="$GHOSTWIRE_GUI_USER" -e GHOSTWIRE_GUI_PASSWORD="$GHOSTWIRE_GUI_PASSWORD" "gwn-$c" \
    sh -c "ghostwire up -f -c $C $* > /var/log/ghostwire/up.log 2>&1"
}

x relay ghostwire init --mesh-name field-ops --fec 4 --listen :8443 --node-id relay-vps -o $C >/dev/null 2>&1 || { echo "init failed"; exit 1; }
up relay
for i in $(seq 1 30); do x relay grep -q "is running" /var/log/ghostwire/up.log 2>/dev/null && break; sleep 1; done
for pair in node-a:gcs-laptop node-b:drone-01 node-k:kasm-workspace; do
  c=${pair%%:*}; name=${pair##*:}
  tok=$(x relay ghostwire token create --role operator --name "$name" -c $C 2>/dev/null | tail -1)
  x "$c" ghostwire join --token "$tok" --endpoint 10.213.0.10:8443 --name "$name" -c $C >/dev/null 2>&1 || echo "warning: $name did not enroll"
done
up node-a; up node-b; up node-k --userspace

# The UI listens on loopback inside the relay container; forward it out.
docker exec -d gwn-relay sh -c "apk add --no-cache socat >/dev/null 2>&1; socat TCP-LISTEN:19998,fork,reuseaddr TCP:127.0.0.1:9999"
docker run -d --name gwn-ui --network gw-nat_wan -p 127.0.0.1:19999:19999 alpine/socat \
  TCP-LISTEN:19999,fork,reuseaddr TCP:10.213.0.10:19998 >/dev/null || exit 1
for i in $(seq 1 30); do curl -s -m 2 -o /dev/null http://127.0.0.1:19999/ && break; sleep 1; done

echo "web UI:  http://127.0.0.1:19999/"
echo "login:   see testdata/nat-test/demo.env"
echo "stop:    bash testdata/nat-test/demo.sh down"
