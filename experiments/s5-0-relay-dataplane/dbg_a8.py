#!/usr/bin/env python3
"""Phase-1-only probe: who actually sends to which lane?"""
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
td = subprocess.Popen(["ip", "netns", "exec", "relay", "tcpdump", "-li", "eth0",
                       "-nn", "udp and dst port >= 40000"],
                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                      preexec_fn=os.setsid)

for n, i in nl.NODES.items():
    nl.wg_up(n)
    nl.wg_conf(n, keys[n].priv,
               [(keys[n].dpub, f"10.77.0.{90+i}/32",
                 f"{nl.RELAY_UL}:{nl.LANE_BASE + i}")])
    subprocess.Popen(["ip", "netns", "exec", n, "ping", "-q", "-i", "1",
                      f"10.77.0.{90+i}"], preexec_fn=os.setsid)
time.sleep(4)
print("== routes/src ==")
for n, i in nl.NODES.items():
    rt = subprocess.run(["ip", "netns", "exec", n, "ip", "route", "show",
                         "10.77.0." + str(90 + i)], capture_output=True, text=True).stdout.strip()
    hs = subprocess.run(["ip", "netns", "exec", n, "wg", "show", "wg0",
                         "latest-handshakes"], capture_output=True, text=True).stdout.strip()
    print(n, "| route:", rt, "| hs:", hs.replace("\n", " ; "))
print("== relay claims log ==")
log.flush()
print(open(os.path.join(HERE, ".dbg_relay_a.log")).read())
print("== tcpdump (dst port >=40000) ==")
os.killpg(os.getpgid(td.pid), 2)
out, _ = td.communicate(timeout=5)
print(out)
os.killpg(os.getpgid(relay_pid), 9)
subprocess.run(["pkill", "-9", "-f", "ping -q -i 1 10\\.77\\.0\\."], capture_output=True)
for n in nl.NODES:
    nl.wg_down(n)
print("done")
