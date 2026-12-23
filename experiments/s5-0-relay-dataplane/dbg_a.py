#!/usr/bin/env python3
"""Manual step-through debug of scenario A (leave state up between steps)."""
import os
import subprocess
import sys
import time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import netlab as L

step = sys.argv[1]
kf = os.path.join(L.HERE, ".dbgkeys.json")
if step != "phase1" and os.path.exists(kf):
    import json
    d = json.load(open(kf))
    keys = {n: type("K", (), {"priv": v["priv"], "p16": v["p16"],
                              "dpub": v["dpub"]})() for n, v in d.items()}
else:
    keys = L.gen_keys()
    import json
    # Ephemeral lab keys, regenerated per run; 0600 + gitignored, never
    # committed (G1b audit t_b2c76822 — see tests/test_no_committed_dbgkeys.py).
    with open(kf, "w") as kf_out:
        json.dump({n: {"priv": v.priv, "p16": v.p16, "dpub": v.dpub}
                   for n, v in keys.items()}, kf_out)
    os.chmod(kf, 0o600)

if step == "phase1":
    subprocess.run(["pkill", "-f", "relay_a.py"], capture_output=True)
    p = L.spawn([L.PY, f"{L.HERE}/relay_a.py", "--base", "40000", "--slots", "3",
                 "--stats", "5"], ns="relay")
    print("relay pid", p)
    for n, i in L.NODES.items():
        L.wg_up(n)
        L.wg_conf(n, keys[n].priv,
                  [(keys[n].dpub, f"10.77.0.{90+i}/32", f"10.99.0.1:{40000+i}")])
        L.spawn(["ping", "-q", "-i", "1", f"10.77.0.{90+i}"], ns=n)
        print(n, "phase1 up, pubkey", keys[n].p16[:8])
    time.sleep(6)
    for n in L.NODES:
        print(n, "hs:", L.sh("wg", "show", "wg0", "latest-handshakes", ns=n,
                             capture=True).strip().replace("\n", " | "))

if step == "phase2":
    for n, i in L.NODES.items():
        spec = [(keys[o].p16, f"{L.OL[o]}/32", f"10.99.0.1:{40000+L.NODES[o]}")
                for o in L.NODES if o != n]
        spec.append((keys[n].dpub, f"10.77.0.{90+i}/32", f"10.99.0.1:{40000+i}"))
        L.wg_conf(n, keys[n].priv, spec)
    for t in range(12):
        time.sleep(2)
        okall = True
        for n in L.NODES:
            out = L.sh("wg", "show", "wg0", "latest-handshakes", ns=n, capture=True)
            fresh = sum(1 for ln in out.splitlines() if "\t" in ln and ln.split("\t")[-1].strip().isdigit() and int(ln.split("\t")[-1]) > 0)
            print(f"t={2*(t+1)}s", n, "fresh:", fresh)
            okall &= fresh >= 2
        if okall:
            print("ALL HANDSHAKES UP")
            break

if step == "dump":
    print(subprocess.run(["ip", "netns", "exec", "relay", "timeout", "4",
                          "tcpdump", "-nn", "-e", "-l", "udp"],
                         capture_output=True, text=True).stdout[:3000])
