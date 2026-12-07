"""A stand-in ground station: waits for the vehicle, then times command -> ACK round trips."""
import sys, time
from pymavlink import mavutil

m = mavutil.mavlink_connection(sys.argv[1], source_system=255, source_component=190)
n = int(sys.argv[2]) if len(sys.argv) > 2 else 100
deadline = time.time() + 30
hb = None
while hb is None and time.time() < deadline:
    m.mav.heartbeat_send(mavutil.mavlink.MAV_TYPE_GCS, mavutil.mavlink.MAV_AUTOPILOT_INVALID, 0, 0, 0)
    hb = m.recv_match(type="HEARTBEAT", blocking=True, timeout=1)
if hb is None:
    print("no heartbeat from the vehicle")
    sys.exit(1)

rtts, missed, attitude = [], 0, 0
for i in range(n):
    t0 = time.time()
    cmd = 31000 + i % 1000  # a distinct user-range command each time, so a late ACK cannot be mistaken for this one's
    m.mav.command_long_send(1, 1, cmd, 0, 0, 0, 0, 0, 0, 0, 0)
    ack = None
    while time.time() - t0 < 1.0:
        msg = m.recv_match(blocking=True, timeout=1.0 - (time.time() - t0))
        if msg is None:
            break
        if msg.get_type() == "ATTITUDE":
            attitude += 1
        if msg.get_type() == "COMMAND_ACK" and msg.command == cmd:
            ack = msg
            break
    if ack is None:
        missed += 1
    else:
        rtts.append((time.time() - t0) * 1000)
    time.sleep(0.05)
rtts.sort()
pick = lambda q: rtts[min(len(rtts) - 1, int(len(rtts) * q))] if rtts else float("nan")
print(f"commands acked {len(rtts)}/{n}  rtt p50 {pick(0.5):.0f} ms  p95 {pick(0.95):.0f} ms  max {pick(1.0):.0f} ms  attitude msgs {attitude}")
