#!/usr/bin/env python3
"""S5-0 relay dataplane lab: kernel-WireGuard mesh of 3 nodes behind 1 blind
relay, measured under options A (per-node lane) and B (cleartext header+shim),
with a direct (no relay) baseline.

Toplogy (all netns, needs CAP_NET_ADMIN):

    n1 ---.
    n2 ---+--- [sw0: bridge] --- relay
    n3 ---'

Underlay 10.99.0.0/24 over veths into a bridge in ns `sw0`; 10 ms netem delay
on the relay leg (=> ~20 ms RTT through the relay, like a WAN). Overlay
10.77.0.0/24 on kernel wg0 in each node ns.

Subcommands: build | smoke | bench | down
"""
import argparse
import base64
import json
import os
import re
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
NODES = {"n1": 11, "n2": 12, "n3": 13}          # underlay .1x
UL = {n: f"10.99.0.{i}" for n, i in NODES.items()}
RELAY_UL = "10.99.0.1"
OL = {n: f"10.77.0.{i}" for n, i in NODES.items()}
NS_RELAY = "relay"
ALL_NS = [NS_RELAY, "sw0"] + list(NODES)
LANE_BASE = 40000        # option A: lane(i) = 40000 + node index
RELAY_B_PORT = 41000     # option B: single relay port
VNI = 1
INJECT_BASE = 34000      # option B: shim loopback inject port for peer j = 34000+j
SHIM_UL_BASE = 35000     # option B: shim underlay rx port per node = 35000+i
WG_PORT = 51820
NETEM_MS = 10
CLK_TCK = os.sysconf("SC_CLK_TCK")

STATE = os.path.join(HERE, ".labstate.json")
PIDFILE = os.path.join(HERE, ".lab_pids")
# G5 (gate acceptance): no process-name kills (pkill/killall). Lab pids are
# recorded by spawn() into PIDFILE and reaped by PID below; the cmdline
# marker check guards against killing a recycled pid that is no longer ours.
LAB_CMD_MARKERS = ("s5-0-relay-dataplane/", "ping -q -i 1 10.77.0.")


def sh(*cmd, ns=None, check=True, capture=False):
    argv = ["ip", "netns", "exec", ns, *cmd] if ns else list(cmd)
    r = subprocess.run(argv, check=check, capture_output=capture, text=True)
    return r.stdout if capture else ""


def build():
    down(quiet=True)
    for ns in ALL_NS:
        sh("ip", "netns", "add", ns)
    # bridge in sw0
    sh("ip", "link", "add", "br0", "type", "bridge", ns="sw0")
    sh("ip", "link", "set", "br0", "up", ns="sw0")
    sh("ip", "link", "set", "lo", "up", ns="sw0")
    for ns, ip in [(NS_RELAY, RELAY_UL)] + [(n, UL[n]) for n in NODES]:
        veth_host, veth_ns = f"p{ns}", "eth0"
        sh("ip", "link", "add", veth_host, "type", "veth", "peer", "name", veth_ns)
        sh("ip", "link", "set", veth_ns, "netns", ns)
        sh("ip", "link", "set", veth_host, "netns", "sw0")
        sh("ip", "link", "set", veth_host, "master", "br0", ns="sw0")
        sh("ip", "link", "set", veth_host, "up", ns="sw0")
        sh("ip", "addr", "add", f"{ip}/24", "dev", "eth0", ns=ns)
        sh("ip", "link", "set", "eth0", "up", ns=ns)
        sh("ip", "link", "set", "lo", "up", ns=ns)
        sh("ip", "route", "add", "default", "via", RELAY_UL, ns=ns) if ns != NS_RELAY else None
    sh("ip", "route", "add", "default", "via", RELAY_UL, ns=NS_RELAY, check=False)
    # WAN-ish delay on the relay's underlay leg (both directions -> +2*NETEM_MS RTT)
    sh("tc", "qdisc", "add", "dev", f"p{NS_RELAY}", "root", "netem", "delay", f"{NETEM_MS}ms", ns="sw0")
    # sanity
    out = sh("ping", "-c", "2", "-W", "2", RELAY_UL, ns="n1", capture=True)
    assert "2 received" in out or "2 packets received" in out, "underlay broken"
    json.dump({"built": time.time()}, open(STATE, "w"))
    print("underlay up")


def down(quiet=False):
    # G5: PID-tracked reap (see reap()) instead of the old path-pattern
    # pkill sweeps for relay/shim/punch processes and the self-directed
    # dummy-lane pings (10.77.0.9x) / unroutable MTU probes (10.77.0.10x)
    # that never get ICMP replies and used to accumulate across runs
    # (harness bug #2).
    reap()
    for ns in ALL_NS:
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
    if os.path.exists(STATE):
        os.remove(STATE)
    if not quiet:
        print("torn down")


def gen_keys():
    keys = {}
    for n in NODES:
        priv = sh("wg", "genkey", capture=True).strip()
        pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True,
                             text=True, check=True).stdout.strip()
        dpriv = sh("wg", "genkey", capture=True).strip()
        dpub = subprocess.run(["wg", "pubkey"], input=dpriv, capture_output=True,
                              text=True, check=True).stdout.strip()
        keys[n] = type("K", (), {"priv": priv, "p16": pub,
                                 "hexpub": base64.b64decode(pub).hex(),
                                 "dpub": dpub})()
    return keys


def wg_up(n):
    sh("ip", "link", "del", "wg0", ns=n, check=False)
    sh("ip", "link", "add", "wg0", "type", "wireguard", ns=n)
    sh("ip", "link", "set", "wg0", "up", ns=n)
    sh("ip", "addr", "add", f"{OL[n]}/24", "dev", "wg0", ns=n)


def wg_conf(n, priv, spec):
    """spec: list of (pubkey, allowed_cidr, 'ip:port' endpoint)."""
    conf = f"[Interface]\nPrivateKey = {priv}\nListenPort = {WG_PORT}\n"
    for pub, aip, ep in spec:
        conf += f"[Peer]\nPublicKey = {pub}\nAllowedIPs = {aip}\nEndpoint = {ep}\n"
    subprocess.run(["ip", "netns", "exec", n, "wg", "syncconf", "wg0", "/dev/stdin"],
                   input=conf, text=True, check=True)


def wg_down(n):
    sh("ip", "link", "del", "wg0", ns=n, check=False)


def spawn(cmd, ns=None):
    argv = ["ip", "netns", "exec", ns, *cmd] if ns else cmd
    p = subprocess.Popen(argv, preexec_fn=os.setsid,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # PID-tracked cleanup (G5): record every lab child so a crashed run's
    # stragglers can be reaped BY PID on the next build()/down().
    with open(PIDFILE, "a") as pf:
        pf.write(f"{p.pid}\n")
    return p.pid


def kill_pids(pids):
    for pid in pids:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def reap():
    """Kill lab processes recorded by spawn() (this or a previous run).

    Replaces the old path-pattern pkill sweeps: each pid from the pidfile
    is verified against /proc/<pid>/cmdline before its process group is
    killed, so a recycled pid that no longer runs a lab command is left
    alone.
    """
    if not os.path.exists(PIDFILE):
        return
    pids = []
    with open(PIDFILE) as pf:
        for line in pf:
            try:
                pid = int(line)
            except ValueError:
                continue
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as cl:
                    cmd = cl.read().replace(b"\0", b" ").decode("utf-8",
                                                               "replace")
            except OSError:
                continue  # dead already
            if any(m in cmd for m in LAB_CMD_MARKERS):
                pids.append(pid)
    kill_pids(pids)
    try:
        os.remove(PIDFILE)
    except FileNotFoundError:
        pass


def cpu_ticks(pid):
    try:
        st = open(f"/proc/{pid}/stat").read()
        f = st[st.rindex(")") + 2:].split()
        return (int(f[11]) + int(f[12])) / CLK_TCK  # utime+stime seconds
    except (FileNotFoundError, ValueError):
        return None


def proc_cpu(pids, window):
    """average % of one core across pids over window s."""
    tot = 0.0
    for pid in pids:
        c = cpu_ticks(pid)
        if c is not None:
            tot += c
    return round(100.0 * tot / window, 1) if window else None


def sys_busy(window_s=3.0):
    def snap():
        f = open("/proc/stat").readline().split()[1:]
        f = list(map(int, f))
        return sum(f) - (f[3] + f[4]), sum(f)  # busy, total
    b0, t0 = snap()
    time.sleep(window_s)
    b1, t1 = snap()
    ncpu = os.cpu_count()
    return round(100.0 * (b1 - b0) / (t1 - t0) * ncpu / ncpu, 1)  # % of all-cpu busy


def wait_handshakes(n, npeers, timeout=25):
    """(kept name for callers) VERDICT = DATA PLANE, not wg timestamps:
    kernel wg `latest-handshakes` can stay 0 on the RESPONDER side even while
    its replies flow (measured: `transfer: 148 B received, 240 B sent` with
    latest-handshake absent) — trusting it produced false HANDSHAKE FAILED.
    This probes every peer with ping until loss-free on all (npeers) of them.
    """
    probes = [OL[o] for o in NODES if o != n][:npeers]
    t0 = time.time()
    while time.time() - t0 < timeout:
        ok = 0
        for p in probes:
            out = sh("ping", "-c", "2", "-W", "1", "-i", "0.2", p, ns=n,
                     check=False, capture=True)
            if " 0% packet loss" in out:
                ok += 1
        if ok >= len(probes):
            return True
        time.sleep(0.5)
    return False


def ping_stats(n, dst, count=100, interval=0.01, extra=()):
    out = sh("ping", "-c", str(count), "-i", str(interval), "-W", "2", *extra, dst,
             ns=n, capture=True, check=False)
    m = re.search(r"rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/", out)
    loss = re.search(r"(\d+)% packet loss", out)
    return {"avg_ms": float(m.group(2)) if m else None,
            "min_ms": float(m.group(1)) if m else None,
            "loss_pct": int(loss.group(1)) if loss else 100,
            "raw": out.strip().splitlines()[-2:] if out else []}


def flood_pps(n, dst, seconds=5):
    p = subprocess.Popen(
        ["ip", "netns", "exec", n, "ping", "-f", "-W", "1", dst],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        preexec_fn=os.setsid)
    time.sleep(seconds)
    try:
        os.killpg(os.getpgid(p.pid), signal.SIGINT)
    except ProcessLookupError:
        pass
    out, _ = p.communicate(timeout=15)
    m = re.findall(r"([\d.]+) pps", out)
    tx = re.search(r"(\d+) packets transmitted", out)
    rx = re.search(r"(\d+) received", out)  # iputils: "X transmitted, Y received"
    txv = int(tx.group(1)) if tx else None
    rxv = int(rx.group(1)) if rx else None
    pps = float(m[-1]) if m else (round(txv / seconds, 1) if txv else None)
    return {"pps": pps, "tx": txv, "rx": rxv,
            "pps_source": "ping" if m else ("tx/seconds estimate" if txv else None),
            "raw_tail": out.strip().splitlines()[-3:] if out else []}


def iperf3_server(n):
    return spawn([ "iperf3", "-s", "--logfile", f"/tmp/iperf3-{n}.log"], ns=n)


def iperf3_client(n, dst, udp=False, bw="300M", t=5):
    cmd = ["iperf3", "-c", dst, "-t", str(t), "-J"]
    if udp:
        cmd += ["-u", "-b", bw]
    r = subprocess.run(["ip", "netns", "exec", n, *cmd],
                       capture_output=True, text=True)
    out, errtxt = r.stdout, r.stderr.strip()
    j = None
    try:
        j = json.loads(out)
    except json.JSONDecodeError:
        cut = out.rfind("}")  # tolerate trailing junk after the JSON object
        if cut > 0:
            try:
                j = json.loads(out[:cut + 1])
            except json.JSONDecodeError:
                j = None
    if j is None or "end" not in j:
        return {"error": f"rc={r.returncode} stderr={errtxt[:180]} "
                        f"stdout_tail={(out or '')[-180:]}"}
    try:
        e = j["end"]
        if udp:
            s = e["streams"][0]
            # UDP: client stream may lack final stats; prefer server block
            if "sum" in e:
                s = {**s, **{k: v for k, v in e["sum"].items()
                             if k in ("bits_per_second", "lost_percent",
                                      "jitter_ms", "packets")}}
        else:
            # iperf3 >= 3.16 TCP: sum_sent/sum_received, no end.sum
            s = e.get("sum") or e.get("sum_sent") or e["sum_received"]
            if "retransmits" not in s and "sum_sent" in e:
                s = {**s, "retransmits": e["sum_sent"].get("retransmits")}
        res = {"bps": s["bits_per_second"],
               "loss_pct": s.get("lost_percent"),
               "jitter_ms": s.get("jit_ms") or s.get("jitter_ms")}
        if udp and s.get("packets") is not None:
            res["pps"] = s["packets"] / t
        if not udp:
            res["retransmits"] = s.get("retransmits")
        return res
    except (json.JSONDecodeError, KeyError):
        return {"error": out[:300]}


def mtu_probe(n, dst, lo=100, hi=1472):
    """max ping payload with DF set through the overlay."""
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        r = ping_stats(n, dst, count=3, extra=("-M", "do", "-s", str(mid)))
        if r["loss_pct"] == 0:
            best = mid
            lo = mid + 1
        else:
            hi = mid - 1
    return best


# ---------------------------------------------------------------- scenarios

def scenario_direct(keys):
    procs = []
    for n in NODES:
        wg_up(n)
        wg_conf(n, keys[n].priv,
                [(keys[o].p16, f"{OL[o]}/32", f"{UL[o]}:{WG_PORT}")
                 for o in NODES if o != n])
    ok = all(wait_handshakes(n, 2) for n in NODES)
    return procs, ok


def scenario_a(keys):
    """Option A: lane per node. Nodes claim their own lane with WG-sourced
    handshakes to a dummy self-endpoint peer (the punch packet MUST come from
    the kernel WG socket's own tuple — a separate puncher process advertises
    the wrong tuple). This two-step claim ordering is itself part of A's
    measured cost/fragility."""
    procs = [spawn([PY, f"{HERE}/relay_a.py", "--base", str(LANE_BASE),
                    # lanes are BASE+node_index (11/12/13), so the relay must
                    # bind through BASE+max(index); --slots is a COUNT of ports
                    # above base, not the node count (harness bug #3 — with
                    # --slots 3 the real lanes were unbound and every claim
                    # died as ICMP port-unreachable)
                    "--slots", str(max(NODES.values()))], ns=NS_RELAY)]
    # phase 1: wg iface with only the dummy lane-claiming peer + 1 pkt/s pings
    for n, i in NODES.items():
        wg_up(n)
        wg_conf(n, keys[n].priv,
                [(keys[n].dpub, f"10.77.0.{90+i}/32", f"{RELAY_UL}:{LANE_BASE + i}")])
        procs.append(spawn(["ping", "-q", "-i", "1", f"10.77.0.{90+i}"], ns=n))
    time.sleep(2.5)  # every lane must be claimed by its owner tuple first
    # phase 2: real peers added on top
    for n, i in NODES.items():
        spec = [(keys[o].p16, f"{OL[o]}/32", f"{RELAY_UL}:{LANE_BASE + NODES[o]}")
                for o in NODES if o != n]
        spec.append((keys[n].dpub, f"10.77.0.{90+i}/32", f"{RELAY_UL}:{LANE_BASE + i}"))
        wg_conf(n, keys[n].priv, spec)
    ok = all(wait_handshakes(n, 2) for n in NODES)  # 2 real peers
    return procs, ok


def scenario_b(keys):
    procs = [spawn([PY, f"{HERE}/relay_b.py", "--port", str(RELAY_B_PORT),
                    "--vni", str(VNI)], ns=NS_RELAY)]
    for n, i in NODES.items():
        pub = keys[n].hexpub
        peer_specs = [f"{INJECT_BASE + NODES[o]}={keys[o].hexpub}"
                      for o in NODES if o != n]
        procs.append(spawn(
            [PY, f"{HERE}/shim_b.py", "--self-key-hex", pub,
             "--relay", f"{RELAY_UL}:{RELAY_B_PORT}", "--vni", str(VNI),
             "--underlay-port", str(SHIM_UL_BASE + i),
             "--wg-port", str(WG_PORT),
             *[x for spec in peer_specs for x in ("--peer", spec)]], ns=n))
    for n in NODES:
        wg_up(n)
        wg_conf(n, keys[n].priv,
                [(keys[o].p16, f"{OL[o]}/32", f"127.0.0.1:{INJECT_BASE + NODES[o]}")
                 for o in NODES if o != n])
    ok = all(wait_handshakes(n, 2) for n in NODES)
    return procs, ok


def measure(name, procs):
    relay_pids, node_pids = procs[:1], procs[1:]  # procs[0] is the relay proc
    r = {"scenario": name, "relay_pids": relay_pids, "node_pids": node_pids}
    iperf_pid = iperf3_server("n3")
    time.sleep(0.5)
    # connectivity sanity (all pairs)
    mesh = {}
    for n in NODES:
        for o in NODES:
            if o != n:
                mesh[f"{n}->{o}"] = ping_stats(n, OL[o], count=5, interval=0.2)["loss_pct"]
    r["mesh_loss"] = mesh
    t0 = time.time()
    r["rtt"] = ping_stats("n1", OL["n3"])
    c0 = {p: cpu_ticks(p) for p in procs}
    flood = flood_pps("n1", OL["n3"], seconds=5)
    busy = sys_busy(2.0)
    r["flood"] = flood
    r["sys_busy_pct_during_flood"] = busy
    dt = 5.0 + 2.0
    tot = sum(max(0.0, (cpu_ticks(p) or 0.0) - (c0[p] or 0.0)) for p in relay_pids)
    r["relay_cpu_pct_of_flood"] = round(100.0 * tot / dt, 1)
    ntot = sum(max(0.0, (cpu_ticks(p) or 0.0) - (c0[p] or 0.0)) for p in node_pids)
    r["node_procs_cpu_pct"] = round(100.0 * ntot / dt, 1)
    r["tcp"] = iperf3_client("n1", OL["n3"])
    r["udp"] = iperf3_client("n1", OL["n3"], udp=True)
    r["mtu_payload_max"] = mtu_probe("n1", OL["n3"])
    r["wall_s"] = round(time.time() - t0, 1)
    kill_pids([iperf_pid])
    return r


def bench():
    keys = gen_keys()
    results = []
    for name, fn in [("direct", scenario_direct), ("A_lanes", scenario_a),
                     ("B_header_shim", scenario_b)]:
        print(f"== scenario {name} ==", flush=True)
        procs, ok = fn(keys)
        if not ok:
            print(f"  HANDSHAKE FAILED for {name}", flush=True)
            results.append({"scenario": name, "handshake": False})
        else:
            res = measure(name, procs)
            res["handshake"] = True
            results.append(res)
            print(json.dumps(res, indent=1)[:1200], flush=True)
        for n in NODES:
            wg_down(n)
        kill_pids(procs)
        time.sleep(0.5)
    out = os.path.join(HERE, "results.json")
    prev = []
    if os.path.exists(out):
        prev = json.load(open(out))
    json.dump(prev + results, open(out, "w"), indent=1)
    print("results appended to", out)


def smoke():
    keys = gen_keys()
    for name, fn in [("A_lanes", scenario_a), ("B_header_shim", scenario_b)]:
        procs, ok = fn(keys)
        print(name, "handshakes:", "OK" if ok else "FAIL", flush=True)
        if ok:
            print(" ping n1->n3:", ping_stats("n1", OL["n3"], count=5, interval=0.2), flush=True)
            print(" ping n2->n1:", ping_stats("n2", OL["n1"], count=5, interval=0.2), flush=True)
        for n in NODES:
            wg_down(n)
        kill_pids(procs)
        time.sleep(0.5)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["build", "smoke", "bench", "down"])
    a = ap.parse_args()
    {"build": build, "smoke": smoke, "bench": bench, "down": down}[a.cmd]()
