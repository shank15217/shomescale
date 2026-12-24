#!/usr/bin/env python3
"""Option A owner-puncher: keeps the node's lane tuple fresh at the relay.

Sends a tiny UDP packet to relay:<own lane> every interval seconds. This is
the minimal "identity advertisement" option A needs to bootstrap the
last-seen-source-tuple table — note that this packet *is* already a (tiny,
unauthenticated) frame: the reason option A cannot stay frameless.
"""
import argparse
import socket
import time

ap = argparse.ArgumentParser()
ap.add_argument("--relay", required=True)
ap.add_argument("--interval", type=float, default=0.5)
a = ap.parse_args()

ip, port = a.relay.rsplit(":", 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
while True:
    s.sendto(b"\x00" * 16, (ip, int(port)))
    time.sleep(a.interval)
