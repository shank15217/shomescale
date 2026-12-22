#!/usr/bin/env python3
"""Step-through debug of scenario A: relay --stats to a log, wg state dumps."""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netlab as nl  # noqa: E402

nl.build()
keys = nl.gen_keys()
log = open(os.path.join(HERE, ".dbg_relay_a.log"), "w")
relay_pid = subprocess.Popen(
    ["ip", "netns", "exec", "relay", sys.executable, f"{HERE}/relay_a.py",
     "--base", str(nl.LANE_BASE), "--slots", str(max(nl.NODES.values())),
     "--stats", "2"],
    stdout=log, stderr=subprocess.STDOUT, preexec_fn=os.setsid).pid

for n, i in nl.NODES.items():
    nl.wg_up(n)
    nl.wg_conf(n, keys[n].priv,
               [(keys[n].dpub, f"10.77.0.{90+i}/32",
                 f"{nl.RELAY_UL}:{nl.LANE_BASE + i}")])
    subprocess.Popen(["ip", "netns", "exec", n, "ping", "-q", "-i", "1",
                      f"10.77.0.{90+i}"], preexec_fn=os.setsid)
time.sleep(2.5)
for n, i in nl.NODES.items():
    spec = [(keys[o].p16, f"{nl.OL[o]}/32",
             f"{nl.RELAY_UL}:{nl.LANE_BASE + nl.NODES[o]}")
            for o in nl.NODES if o != n]
    spec.append((keys[n].dpub, f"10.77.0.{90+i}/32",
                 f"{nl.RELAY_UL}:{nl.LANE_BASE + i}"))
    nl.wg_conf(n, keys[n].priv, spec)

for t in range(8):
    time.sleep(1.5)
    for n in nl.NODES:
        subprocess.run(["ip", "netns", "exec", n, "ping", "-c", "1", "-W", "1",
                        nl.OL["n1" if n != "n1" else "n2"]],
                       capture_output=True)
    print(f"--- t={t*1.5:.1f}s ---")
    for n in nl.NODES:
        out = subprocess.run(["ip", "netns", "exec", n, "wg", "show", "wg0"],
                             capture_output=True, text=True).stdout
        print(n, "|", " ; ".join(
            ln.split("\t")[0][:12] + ":" + ln.split("\t")[-1]
            for ln in out.splitlines() if "handshake" in ln))
    log.flush()
    print(open(os.path.join(HERE, ".dbg_relay_a.log")).read()[-300:])

os.killpg(os.getpgid(relay_pid), 9)
subprocess.run(["pkill", "-9", "-f", "ping -q -i 1 10\\.77\\.0\\."], capture_output=True)
for n in nl.NODES:
    nl.wg_down(n)
print("done")
