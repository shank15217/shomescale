#!/usr/bin/env python3
"""Decisive A-trace: fresh lab, ping all pairs continuously, capture
tcpdump AT THE RELAY for lane 40011 + relay --trace + per-pair loss."""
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
logf = open(os.path.join(HERE, ".dbg_trace2.log"), "w")
relay_pid = subprocess.Popen(
    ["ip", "netns", "exec", "relay", sys.executable, f"{HERE}/relay_a.py",
     "--base", str(nl.LANE_BASE), "--slots", str(max(nl.NODES.values())),
     "--trace"], stdout=logf, stderr=subprocess.STDOUT, preexec_fn=os.setsid).pid
td = subprocess.Popen(["ip", "netns", "exec", "relay", "tcpdump", "-li", "eth0",
                       "-nn", "udp and port 40011"],
                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                      text=True, preexec_fn=os.setsid)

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

# continuous background pings every pair
bps = []
for n in nl.NODES:
    for o in nl.NODES:
        if n != o:
            bps.append(subprocess.Popen(
                ["ip", "netns", "exec", n, "ping", "-q", "-i", "1", nl.OL[o]],
                preexec_fn=os.setsid))
time.sleep(10)
for n in nl.NODES:
    for o in nl.NODES:
        if n != o:
            r = subprocess.run(["ip", "netns", "exec", n, "ping", "-c", "3",
                                "-W", "1", "-i", "0.3", nl.OL[o]],
                               capture_output=True, text=True)
            loss = [l for l in r.stdout.splitlines() if "loss" in l]
            print(n, "->", o, ":", loss[0].split(",")[1].strip() if len(loss[0].split(",")) > 1 else "?", flush=True)
for p in bps:
    os.killpg(os.getpgid(p.pid), 9)
os.killpg(os.getpgid(td.pid), 2)
tcp, _ = td.communicate(timeout=8)
open(os.path.join(HERE, ".dbg_tcpdump40011.txt"), "w").write(tcp)
for p in pings:
    os.killpg(os.getpgid(p.pid), 9)
os.killpg(os.getpgid(relay_pid), 9)
print("== relay trace (non owner-pkt) ==")
lines = [l.strip() for l in open(os.path.join(HERE, ".dbg_trace2.log"))
         if "owner-pkt" not in l]
print("\n".join(lines[:40]))
print("== tcpdump port 40011 (first 30) ==")
print("\n".join(tcp.splitlines()[:30]))
for n in nl.NODES:
    nl.wg_down(n)
print("done")
