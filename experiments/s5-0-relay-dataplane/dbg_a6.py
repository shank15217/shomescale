#!/usr/bin/env python3
# phase-1 of scenario A with per-node emission diagnostics
import os
import subprocess
import sys
import time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab as L

L.build()
keys = L.gen_keys()
p = L.spawn([L.PY, f"{L.HERE}/relay_a.py", "--base", "40000", "--slots", "3", "--stats", "2"],
            ns="relay")
print("relay pid", p)
for n, i in L.NODES.items():
    L.wg_up(n)
    L.wg_conf(n, keys[n].priv,
              [(keys[n].dpub, f"10.77.0.{90+i}/32", f"10.99.0.1:{40000+i}")])
    L.spawn(["ping", "-q", "-i", "1", f"10.77.0.{90+i}"], ns=n)
time.sleep(4)
for n in L.NODES:
    print("== pgrep ping in", n, ":", L.sh("pgrep", "-a", "ping", ns=n, capture=True, check=False).strip())
    st = L.sh("ip", "-s", "link", "show", "wg0", ns=n, capture=True)
    tx = [l for l in st.splitlines() if "wg0" in l]
    nums = st.split("TX:")[-1].split()
    print(n, "wg0 TX pkts:", nums[1] if len(nums) > 1 else "?",
          "| wg transfer:", L.sh("wg", "show", "wg0", "transfer", ns=n, capture=True).strip())
print("relay alive:", open("/tmp/relay_check", "w") and L.sh("pgrep", "-fa", "relay_a.py", ns="relay", capture=True, check=False))
print("open udp sockets in relay ns:\n", L.sh("ss", "-unap", ns="relay", capture=True, check=False)[:600])
print("tcpdump br0 in sw0 3s:")
print(subprocess.run(["ip", "netns", "exec", "sw0", "timeout", "3", "tcpdump", "-nn",
                      "-i", "br0", "udp"], capture_output=True, text=True).stdout[:2000])
subprocess.run(["pkill", "-f", "relay_a.py"], capture_output=True)
L.down(quiet=True)
