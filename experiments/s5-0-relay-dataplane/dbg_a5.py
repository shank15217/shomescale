#!/usr/bin/env python3
# Focused: does a WG peer with endpoint=relay-lane emit handshake_init on eth0?
import os
import subprocess
import sys
import time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab as L

L.build()
keys = L.gen_keys()
n, i = "n1", 1
L.wg_up(n)
L.wg_conf(n, keys[n].priv,
          [(keys[n].dpub, f"10.77.0.{90+i}/32", f"10.99.0.1:{40000+i}")])

def txbytes(ns, dev):
    out = L.sh("ip", "-s", "-s", "link", "show", dev, ns=ns, capture=True)
    for ln in out.splitlines():
        p = ln.strip().split()
        if p and p[0] == "RX:":  # next-next line has TX counts on this format
            pass
    # simpler: parse the second stats line
    return out

print("== baseline wg0 stats:")
print(L.sh("ip", "-s", "link", "show", "wg0", ns=n, capture=True))

# listener on relay (proper UDP this time)
lf = open("/tmp/listener.log", "w")
lp = subprocess.Popen(["ip", "netns", "exec", "relay", "python3", "-c",
    "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
    "s.bind(('0.0.0.0',40001));s.settimeout(6)\n"
    "try:\n d,a=s.recvfrom(99);print('GOT',len(d),'bytes from',a)\n"
    "except Exception as e:print('NONE',repr(e))"], stdout=lf, stderr=subprocess.STDOUT)
time.sleep(0.5)

# tcpdump on n1 eth0 with explicit iface
tp = subprocess.Popen(["ip", "netns", "exec", n, "timeout", "5", "tcpdump",
                       "-nn", "-i", "eth0", "-c", "5", "udp"],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
tb = subprocess.Popen(["ip", "netns", "exec", "sw0", "timeout", "5", "tcpdump",
                       "-nn", "-i", "br0", "-c", "5", "udp"],
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
time.sleep(1)
print("ping dummy:", L.sh("ping", "-c", "3", "-W", "1", f"10.77.0.{90+i}", ns=n,
                          capture=True, check=False).splitlines()[-2:])
for t in (tp, tb):
    try:
        t.wait(timeout=8)
    except subprocess.TimeoutExpired:
        t.kill()
assert tp.stdout is not None and tb.stdout is not None
print("== n1 eth0 tcpdump:\n", tp.stdout.read()[:1200])
print("== sw0 br0 tcpdump:\n", tb.stdout.read()[:1200])
time.sleep(1)
lp.kill()
print("== relay listener:", open("/tmp/listener.log").read().strip())
print("== after: wg show:\n", L.sh("wg", "show", "wg0", ns=n, capture=True))
print("== wg0 stats after:", L.sh("ip", "-s", "link", "show", "wg0", ns=n, capture=True))
L.down(quiet=True)
