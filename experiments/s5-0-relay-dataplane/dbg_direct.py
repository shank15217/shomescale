#!/usr/bin/env python3
# Debug: direct scenario, why no WG handshake? Counters + tcpdump evidence.
import subprocess
import sys
import time
sys.path.insert(0, ".")
import netlab as nl

nl.build()
keys = nl.gen_keys()
for n in ("n1", "n2"):
    nl.wg_up(n)
    o = "n2" if n == "n1" else "n1"
    nl.wg_conf(n, keys[n].priv, [(keys[o].p16, f"{nl.OL[o]}/32", f"{nl.UL[o]}:{nl.WG_PORT}")])

# 1. force a handshake: ping through wg (kernel WG initiates on demand)
print(nl.sh("ping", "-c", "2", "-W", "1", nl.OL["n2"], ns="n1", capture=True, check=False))
time.sleep(2)
for n in ("n1", "n2"):
    print(f"--- {n} wg show:\n", nl.sh("wg", "show", "wg0", "latest-handshakes", ns=n, capture=True))
    print(f"--- {n} nstat wg:\n", nl.sh("nstat", "-az", ns=n, capture=True, check=False)[:1] or "")
    out = nl.sh("nstat", "-az", ns=n, capture=True, check=False)
    for line in out.splitlines():
        if "Wg" in line.split()[0:1] or "Wireguard" in line or line.startswith(("Udp:", "Ip:")):
            print("  ", line)
print("--- br0 tcpdump 3s:")
p = subprocess.Popen(["ip", "netns", "exec", "sw0", "tcpdump", "-ni", "br0", "-c", "10", "udp"],
                     stdout=subprocess.PIPE, text=True)
nl.sh("ping", "-c", "3", "-W", "1", "-i", "0.3", nl.OL["n2"], ns="n1", capture=True, check=False)
try:
    p.wait(timeout=5)
except subprocess.TimeoutExpired:
    p.kill()
assert p.stdout is not None
print(p.stdout.read())
nl.down(quiet=True)
