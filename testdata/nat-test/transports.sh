#!/usr/bin/env bash
# Latency and loss of each transport on the same emulated link.
#
# One node behind a NAT router talks to the relay across a link shaped with
# netem: DELAY ms each way, first with no loss and then with LOSS percent in
# each direction. For every transport the script records
#   - round-trip time through the tunnel (median, 99th percentile, maximum)
#     and ping loss, measured while a video-like UDP stream is running;
#   - what that 4 Mbit/s UDP stream lost, and its jitter.
#
#   bash testdata/nat-test/transports.sh
#   LOSS=5 DELAY=25 bash testdata/nat-test/transports.sh
set -u
cd "$(dirname "$0")"
DC="docker compose -f docker-compose.yml"
C=/etc/ghostwire
LOSS=${LOSS:-3}; DELAY=${DELAY:-15}
x()  { local c=$1; shift; docker exec "gwn-$c" "$@"; }
gw() { local c=$1; shift; docker exec "gwn-$c" ghostwire "$@"; }
cleanup() { [ "${KEEP:-0}" = 1 ] || $DC down -v --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT

$DC down -v --remove-orphans >/dev/null 2>&1
$DC build --quiet relay || exit 1
$DC up -d relay gw-a node-a >/dev/null 2>&1 || exit 1
WANIF=$(x gw-a sh -c "ip -o -4 addr | awk '/10\.213\.0\./{print \$2}'")
x gw-a iptables -t nat -A POSTROUTING -o "$WANIF" -j MASQUERADE
x node-a ip route replace default via 10.213.1.254
# Docker's host routes between its bridges; make the node unreachable from
# outside its LAN, as behind a real NAT, so everything crosses the shaped link.
x relay ip route add blackhole 10.213.1.0/24
x node-a iptables -A INPUT -i eth0 ! -s 10.213.1.0/24 -m conntrack --ctstate NEW -j DROP
x gw-a iptables -A INPUT -i "$WANIF" -m conntrack --ctstate NEW -j DROP
# Segmentation offload hands the loss emulator several datagrams as one unit,
# which it then drops together. Turn it off so loss is per packet, as on a
# real link.
for n in relay gw-a node-a; do
  for ifc in $(x $n sh -c "ls /sys/class/net | grep -v lo"); do
    x $n ethtool -K "$ifc" gso off gro off tso off tx-udp-segmentation off >/dev/null 2>&1
  done
done

LANIF=$(x gw-a sh -c "ip -o -4 addr | awk '/10\.213\.1\./{print \$2}'")
# Both directions are shaped on the router, where packets arrive one at a
# time. Shaping on the sending host itself would act on batches of packets
# (segmentation offload happens after the queue) and drop them together.
shape() { # shape LOSS_PERCENT
  x gw-a tc qdisc replace dev "$WANIF" root netem delay ${DELAY}ms loss "$1"% limit 10000
  x gw-a tc qdisc replace dev "$LANIF" root netem delay ${DELAY}ms loss "$1"% limit 10000
}
unshape() { x gw-a tc qdisc del dev "$WANIF" root 2>/dev/null; x gw-a tc qdisc del dev "$LANIF" root 2>/dev/null; }

measure() { # measure LABEL LOSS
  shape "$2"; sleep 2
  docker exec -d gwn-relay iperf3 -s -1 -B 10.100.0.1
  sleep 1
  x node-a sh -c 'ping -i 0.02 -c 500 -W 2 10.100.0.1 > /tmp/ping.out 2>&1' &
  local udp; udp=$(x node-a iperf3 -c 10.100.0.1 -u -b 4M -l 1000 -t 10 2>/dev/null | awk '/receiver/{print $(NF-4), $(NF-1)}')
  wait
  local rtt; rtt=$(x node-a sh -c "grep -o 'time=[0-9.]*' /tmp/ping.out | cut -d= -f2 | sort -n | awk '{a[NR]=\$1} END{ if(NR==0){print \"- - -\"} else {printf \"%.0f %.0f %.0f\", a[int(NR*0.5)+1>NR?NR:int(NR*0.5)+1], a[int(NR*0.99)>0?int(NR*0.99):1], a[NR]} }'")
  local ploss; ploss=$(x node-a sh -c "grep -o '[0-9.]*% packet loss' /tmp/ping.out | cut -d% -f1")
  # Real video: 10 s of 720p30 at 2 Mbit/s sent as RTP (what RTSP and WebRTC
  # carry; the receiver has a reorder buffer), once as H.264 and once as
  # H.265, decoded at the far end.
  local vid=""
  if [ "${VIDEO:-1}" = 1 ]; then
    for enc in libx264 libx265; do
      local src="-f lavfi -i testsrc2=size=1280x720:rate=30 -c:v $enc -preset ultrafast -tune zerolatency -b:v 2M -g 30 -x265-params log-level=error:repeat-headers=1 -bsf:v dump_extra -f rtp"
      x node-a sh -c "ffmpeg -loglevel error $src -t 0.2 -sdp_file /tmp/v.sdp 'rtp://10.100.0.1:5600?pkt_size=1100' >/dev/null 2>&1; cat /tmp/v.sdp" | docker exec -i gwn-relay sh -c 'cat > /tmp/v.sdp'
      sleep 1
      docker exec -d gwn-relay sh -c 'ffmpeg -nostdin -loglevel info -protocol_whitelist file,udp,rtp -reorder_queue_size 64 -i /tmp/v.sdp -f null - > /tmp/v.err 2>&1; echo done >> /tmp/v.err'
      sleep 2
      x node-a sh -c "ffmpeg -loglevel error -re $src -t 10 'rtp://10.100.0.1:5600?pkt_size=1100'" >/dev/null 2>&1
      for i in $(seq 1 15); do x relay grep -q '^done' /tmp/v.err 2>/dev/null && break; sleep 1; done
      x relay pkill ffmpeg >/dev/null 2>&1; sleep 1
      local frames; frames=$(x relay sh -c "tr '\r' '\n' < /tmp/v.err | grep -o 'frame= *[0-9]*' | tail -1 | tr -dc 0-9")
      local errs; errs=$(x relay sh -c "grep -ciE 'error|conceal|corrupt|invalid|could not find ref|illegal|out of range|cabac|no frame' /tmp/v.err")
      vid="$vid ${enc#lib}:${frames:-0}fr,${errs}err"
    done
  fi
  set -- "$1" "$2" $rtt "${ploss:-?}" $udp
  printf '%-22s %5s%%  %6s %6s %6s   %6s%%   %8s ms  %-9s %s\n' "$1" "$2" "$3" "$4" "$5" "$6" "${7:-?}" "${8:-?}" "${vid:--}"
  unshape
}

run() { # run LABEL init-args...
  local label=$1; shift
  case "$label" in *"${ONLY:-}"*) ;; *) return ;; esac
  for n in node-a relay; do gw $n down -c $C >/dev/null 2>&1; done; sleep 2
  for n in node-a relay; do x $n pkill -9 -x ghostwire >/dev/null 2>&1; gw $n panic --wipe-config --force -c $C >/dev/null 2>&1; done
  gw relay init --mesh-name t --server-name relay.test --listen :8443 --node-id relay-1 -o $C "$@" >/dev/null 2>&1 || { echo "$label: init failed"; return; }
  docker exec -d gwn-relay sh -c "ghostwire up -f -c $C > /var/log/ghostwire/up.log 2>&1"
  for i in $(seq 1 30); do x relay grep -q "is running" /var/log/ghostwire/up.log 2>/dev/null && break; sleep 1; done
  local tok; tok=$(gw relay token create --role operator --name node-a -c $C 2>/dev/null | tail -1)
  gw node-a join --token "$tok" --endpoint 10.213.0.10:8443 --name node-a -c $C >/dev/null 2>&1 || { echo "$label: join failed"; return; }
  docker exec -d gwn-node-a sh -c "ghostwire up -f -c $C > /var/log/ghostwire/up.log 2>&1"
  local ok=0; for i in $(seq 1 40); do x node-a ping -c1 -W1 10.100.0.1 >/dev/null 2>&1 && { ok=1; break; }; sleep 1; done
  [ $ok = 1 ] || { echo "$label: tunnel did not come up"; x node-a tail -3 /var/log/ghostwire/up.log; return; }
  measure "$label" 0
  measure "$label" "$LOSS"
}

echo "link: ${DELAY} ms each way (a ${DELAY}x2 ms round trip); loss applied in both directions"
printf '%-22s %6s  %6s %6s %6s   %7s   %11s  %-9s %s\n' transport loss "p50ms" "p99ms" "maxms" "pingloss" "udp-jitter" "udp-loss" "video: frames decoded, decoder error lines"
run "direct"            --transport direct
run "udp-obfs"          --transport udp-obfs
run "udp-obfs + fec 4"  --transport udp-obfs --fec 4
run "udp-obfs + fec 2"  --transport udp-obfs --fec 2
run "udp-obfs + fec 1"  --transport udp-obfs --fec 1
run "quic"              --transport quic
run "https-mimic"       --transport https-mimic
