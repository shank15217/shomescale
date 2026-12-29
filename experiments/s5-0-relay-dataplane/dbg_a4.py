#!/usr/bin/env python3
# Bisect: does the node emit WG handshake_init on its underlay iface? Does underlay node->relay work at all?
import os
import subprocess
import sys
import time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab as L

L.build()
keys = L.gen_keys()

# 1) plain underlay: node -> relay ICMP + UDP
print("ICMP n1->relay:", "OK" if "0% packet loss" in L.sh(
    "ping", "-c", "2", "-W", "1", "10.99.0.1", ns="n1", capture=True, check=False) else "FAIL")

# UDP listener in relay ns (log to file), send from n1 userspace
lf = open("/tmp/listener.log", "w")
lp = subprocess.Popen(["ip", "netns", "exec", "relay", "python3", "-c",
    "import socket;s=socket.socket();s.bind(('0.0.0.0',40001));s.settimeout(8)\n"
    "try:\n d,a=s.recvfrom(99);print('GOT',d,a)\nexcept Exception as e:print('NONE',e)"],
    stdout=lf, stderr=subprocess.STDOUT)
subprocess.run(["ip", "netns", "exec", "n1", "python3", "-c",
    "import socket;s=socket.socket();s.sendto(b'hi',('10.99.0.1',40001));print('sent')"], check=False)
time.sleep(1)
lp.kill()
print("userspace UDP n1->relay:", open("/tmp/listener.log").read().strip())

# 2) WG with dummy peer, tcpdump n1 underlay iface while triggering handshake
n = "n1"
i = 1
L.wg_up(n)
L.wg_conf(n, keys[n].priv,
          [(keys[n].dpub, f"10.77.0.{90+i}/32", f"10.99.0.1:{40000+i}")])
print("wg show n1:\n", L.sh("wg", "show", "wg0", ns=n, capture=True))
tp = subprocess.Popen(["ip", "netns", "exec", "n1", "timeout", "4", "tcpdump", "-nn", "-i", "all", "udp"],
                      stdout=subprocess.PIPE, text=True)
time.sleep(1)
L.spawn(["ping", "-q", "-i", "1", f"10.77.0.{90+i}"], ns=n)
time.sleep(3.5)
tp.wait(timeout=8)
assert tp.stdout is not None
print("n1 tcpdump while pinging dummy:\n", tp.stdout.read()[:2000])
print("n1 counters:\n", L.sh("nstat", "-az", "WireguardInDroppedPackets", "WireguardHandshakeMade",
                             ns=n, capture=True, check=False))
out = L.sh("nstat", "-az", ns=n, capture=True, check=False)
print("\n".join(l for l in out.splitlines() if "ireguard" in l or l.startswith("UdpInDatagrams") or "InErrors" in l))
L.down(quiet=True)
