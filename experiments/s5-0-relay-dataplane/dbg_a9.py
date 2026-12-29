#!/usr/bin/env python3
"""Phase-2 trace: full scenario A with relay --trace, ping every pair."""
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import netlab as nl  # noqa: E402

subprocess.run(["python3", f"{HERE}/netlab.py", "down"], capture_output=True)
subprocess.run(["python3", f"{HERE}/netlab.py", "build"], capture_output=True)
keys = nl.gen_keys()
log = open(os.path.join(HERE, ".dbg_trace.log"), "w")
relay_pid = subprocess.Popen(
    ["ip", "netns", "exec", "relay", sys.executable, f"{HERE}/relay_a.py",
     "--base", str(nl.LANE_BASE), "--slots", str(max(nl.NODES.values())),
     "--trace"],
    stdout=log, stderr=subprocess.STDOUT, preexec_fn=os.setsid).pid

pings = []
for n, i in nl.NODES.items():
    nl.wg_up(n)
    nl.wg_conf(n, keys[n].priv,
               [(keys[n].dpub, f"10.77.0.{90+i}/32",
                 f"{nl.RELAY_UL}:{nl.LANE_BASE + i}")])
    pings.append(subprocess.Popen(["ip", "netns", "exec", n, "ping", "-q", "-i", "1",
                                   f"10.77.0.{90+i}"], preexec_fn=os.setsid))
time.sleep(3.0)
for n, i in nl.NODES.items():
    spec = [(keys[o].p16, f"{nl.OL[o]}/32",
             f"{nl.RELAY_UL}:{nl.LANE_BASE + nl.NODES[o]}")
            for o in nl.NODES if o != n]
    spec.append((keys[n].dpub, f"10.77.0.{90+i}/32",
                 f"{nl.RELAY_UL}:{nl.LANE_BASE + i}"))
    nl.wg_conf(n, keys[n].priv, spec)
print("phase2 applied", flush=True)

for t in range(4):
    for n in nl.NODES:
        for o in nl.NODES:
            if o != n:
                subprocess.run(["ip", "netns", "exec", n, "ping", "-c", "1", "-W", "1",
                                nl.OL[o]], capture_output=True)
    time.sleep(1.5)
    print(f"--- t={1.5*(t+1):.1f}s ---", flush=True)
    for n in nl.NODES:
        out = subprocess.run(["ip", "netns", "exec", n, "wg", "show", "wg0",
                              "latest-handshakes"], capture_output=True, text=True).stdout
        nhs = sum(1 for ln in out.splitlines() if ln.split("\t")[-1].strip().isdigit()
                  and int(ln.split("\t")[-1]) >= 1_000_000_000)
        print(n, "handshaked peers:", nhs, flush=True)
    log.flush()
    tr = [ln for ln in open(os.path.join(HERE, ".dbg_trace.log"))
          if "owner-pkt" not in ln]
    print("".join(tr[-12:]), flush=True)
    tr.clear()

for p in pings:
    os.killpg(os.getpgid(p.pid), 9)
os.killpg(os.getpgid(relay_pid), 9)
for n in nl.NODES:
    nl.wg_down(n)
print("done")
