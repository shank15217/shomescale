#!/usr/bin/env python3
# Full scenario-A debug in one shot: lane claims, forward counters, tcpdump, ping.
import os
import subprocess
import sys
import time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab as L

L.build()
keys = L.gen_keys()

def spawn_log(cmd, ns, path):
    f = open(path, "w")
    p = subprocess.Popen(["ip", "netns", "exec", ns, *cmd], stdout=f, stderr=subprocess.STDOUT,
                         preexec_fn=os.setsid)
    return p.pid

rp = spawn_log([L.PY, f"{L.HERE}/relay_a.py", "--base", "40000", "--slots", "3", "--stats", "2"],
               "relay", "/tmp/relay_a.log")

# phase 1: dummy self-peer claims
for n, i in L.NODES.items():
    L.wg_up(n)
    L.wg_conf(n, keys[n].priv,
              [(keys[n].dpub, f"10.77.0.{90+i}/32", f"10.99.0.1:{40000+i}")])
    L.spawn(["ping", "-q", "-i", "1", f"10.77.0.{90+i}"], ns=n)
time.sleep(3.5)
print("== after phase1, relay log:")
print(open("/tmp/relay_a.log").read())
print("== relay tcpdump 2s (claim pkts):")
print(subprocess.run(["ip", "netns", "exec", "relay", "timeout", "2", "tcpdump", "-nn", "udp"],
                     capture_output=True, text=True).stdout[:1500])

# phase 2: real peers
for n, i in L.NODES.items():
    spec = [(keys[o].p16, f"{L.OL[o]}/32", f"10.99.0.1:{40000+L.NODES[o]}")
            for o in L.NODES if o != n]
    spec.append((keys[n].dpub, f"10.77.0.{90+i}/32", f"10.99.0.1:{40000+i}"))
    L.wg_conf(n, keys[n].priv, spec)

for t in range(8):
    time.sleep(2)
    st = []
    for n in L.NODES:
        out = L.sh("wg", "show", "wg0", "latest-handshakes", ns=n, capture=True)
        st.append(f"{n}:" + ",".join(ln.split("\t")[-1] for ln in out.splitlines()))
    print(f"t={2*(t+1)}", " ".join(st))
print("== relay log:")
print(open("/tmp/relay_a.log").read())
print("== relay tcpdump 3s:")
print(subprocess.run(["ip", "netns", "exec", "relay", "timeout", "3", "tcpdump", "-nn", "udp"],
                     capture_output=True, text=True).stdout[:2500])
print("== ping n1->n3:", L.sh("ping", "-c", "3", "-W", "1", L.OL["n3"], ns="n1",
                              capture=True, check=False).splitlines()[-2:])
subprocess.run(["pkill", "-f", "relay_a.py"], capture_output=True)
L.down(quiet=True)
