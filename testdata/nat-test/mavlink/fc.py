"""A stand-in flight controller: heartbeats, 20 Hz attitude, and an ACK for every command."""
import sys, time
from pymavlink import mavutil

m = mavutil.mavlink_connection(sys.argv[1], source_system=1, source_component=1)
last_hb = last_att = 0.0
while True:
    now = time.time()
    try:
        if now - last_hb >= 1:
            m.mav.heartbeat_send(mavutil.mavlink.MAV_TYPE_QUADROTOR, mavutil.mavlink.MAV_AUTOPILOT_ARDUPILOTMEGA,
                                 0, 0, mavutil.mavlink.MAV_STATE_ACTIVE)
            last_hb = now
        if now - last_att >= 0.05:
            m.mav.attitude_send(int(now * 1000) & 0xFFFFFFFF, 0.01, 0.02, 0.03, 0, 0, 0)
            last_att = now
    except Exception:
        pass  # no peer yet
    msg = m.recv_match(blocking=True, timeout=0.01)
    if msg is not None and msg.get_type() == "COMMAND_LONG":
        m.mav.command_ack_send(msg.command, mavutil.mavlink.MAV_RESULT_ACCEPTED)
