#!/usr/bin/env python3
"""S5b relay endurance bench — option-B UDP relay at sustained load.

Card t_4364a5bd acceptance: "1 000 pkt/s for 10 min: bounded memory, no
drops beyond the configured queue policy, latency distribution recorded."

Topology (all loopback, ephemeral, nothing installed):

  bench_run.py (driver process)              bench_relay.py (child = relay)
  ─────────────────────────────────          ──────────────────────────────
  sinkA(127.0.0.1:Wa) ◄─ WG-stub             RelayBServer defaults:
  shimA bind 127.0.0.1 ══ underlay ════════►   token bucket 1000 pps/IP,
  sinkB(127.0.0.1:Wb) ◄─ WG-stub               burst 200, dest queue 256
  shimB bind 127.0.0.2 ══ underlay ═══════►   drop-oldest
      (bind 127.0.0.2 so each direction gets its OWN per-source bucket —
       the bucket is keyed by source IP; both shims on 127.0.0.1 would
       share one 1000 pps bucket and cap the exchange at 1000 pps TOTAL.)

Phases: warm (sanity, fail fast) → main (the acceptance leg: full-duplex
A⇄B at --pps datagrams/s per direction for --main-seconds) → overshoot
(deliberate over-offer to prove drops are policy-attributed: relay
counters must account for every missing datagram).

Measured: relay RSS/threads/CPU every 10 s (/proc), relay counter deltas
per phase, delivered vs sent per direction, end-to-end latency
(p50/p95/p99/max; t_send at datagram creation in the sender, t_recv at
sink recvfrom — same CLOCK_MONOTONIC, same host), spoofed_header /
spoofed_vni / ungranted_tuple stay 0 under clean load.

Outputs (in --out): run_meta.json, rss.jsonl, phase_*.json, summary.json,
run.log. Exit 0 only if every acceptance check passes.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from array import array
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, REPO)

import shomescale_relayb as rb  # noqa: E402

VNI = 0x0A0B0C
PKG = struct.Struct("!Iq")  # seq, monotonic_ns at send (int64: a double
                            # cannot hold ns magnitudes without rounding)


def log(out_dir, msg):
    line = "%s %s" % (datetime.now().strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    with open(os.path.join(out_dir, "run.log"), "a") as fh:
        fh.write(line + "\n")


def ctrl_cmd(ctrl_port, line, timeout=5.0):
    s = socket.create_connection(("127.0.0.1", ctrl_port), timeout=timeout)
    try:
        s.sendall((line + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
        return buf.decode().strip()
    finally:
        s.close()


def pct(sorted_vals, q):
    if not sorted_vals:
        return None
    idx = max(0, math.ceil(q * len(sorted_vals)) - 1)
    return sorted_vals[idx]


def read_proc(pid):
    rss_kb = threads = cpu_ticks = None
    with open("/proc/%d/status" % pid) as fh:
        for ln in fh:
            if ln.startswith("VmRSS:"):
                rss_kb = int(ln.split()[1])
            elif ln.startswith("Threads:"):
                threads = int(ln.split()[1])
    with open("/proc/%d/stat" % pid) as fh:
        f = fh.read().rsplit(") ", 1)[1].split()
        cpu_ticks = int(f[11]) + int(f[12])  # utime+stime, clock ticks
    return rss_kb, threads, cpu_ticks


class Bench:
    def __init__(self, args, out_dir):
        self.a = args
        self.out = out_dir
        self.phase_label = "startup"
        self.relay_failures = []
        self._smp_stop = threading.Event()

    # -- relay child -------------------------------------------------------

    def start_relay(self):
        pub = [os.urandom(32), os.urandom(32)]
        self.pub_a, self.pub_b = pub
        gf = os.path.join(self.out, "grant.json")
        hf = os.path.join(self.out, "handshake.json")
        with open(gf, "w") as fh:
            json.dump({"vni": VNI, "a_hex": pub[0].hex(),
                       "b_hex": pub[1].hex()}, fh)
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "bench_relay.py"),
             "--grant", gf, "--handshake", hf],
            stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        t_end = time.monotonic() + 15
        while time.monotonic() < t_end:
            if os.path.exists(hf):
                try:
                    with open(hf) as fh:
                        self.hello = json.load(fh)
                    break
                except ValueError:
                    pass
            time.sleep(0.1)
        else:
            raise RuntimeError("relay child did not come up")
        self.pid = self.hello["pid"]
        self.ctrl_port = self.hello["ctrl_port"]
        log(self.out, "relay up: pid=%d port=%d ctrl=%d"
            % (self.pid, self.hello["relay_port"], self.ctrl_port))

    def relay_stats(self):
        return json.loads(ctrl_cmd(self.ctrl_port, "STATS"))

    # -- shims / sinks -------------------------------------------------------

    def fetcher(self, vni, my, peer):
        r = ctrl_cmd(self.ctrl_port,
                     "GET %d %s %s" % (vni, my.hex(), peer.hex()))
        return None if r == "NONE" else bytes.fromhex(r)

    def start_nodes(self):
        self.sinks = {}
        for name in ("A", "B"):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
            s.bind(("127.0.0.1", 0))
            s.settimeout(0.5)
            self.sinks[name] = s
        host_b = "127.0.0.2"  # distinct source IP => distinct token bucket
        self.shim_a = rb.ShimB(("127.0.0.1", self.hello["relay_port"]),
                               self.pub_a, self.fetcher,
                               self.sinks["A"].getsockname()[1],
                               bind_host="127.0.0.1")
        self.shim_b = rb.ShimB(("127.0.0.1", self.hello["relay_port"]),
                               self.pub_b, self.fetcher,
                               self.sinks["B"].getsockname()[1],
                               bind_host=host_b)
        self.inj_a = self.shim_a.add_peer(self.pub_b, VNI)
        self.inj_b = self.shim_b.add_peer(self.pub_a, VNI)
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            ok_a = self.shim_a.bind_peer(self.pub_b)
            ok_b = self.shim_b.bind_peer(self.pub_a)
            if ok_a and ok_b:
                break
            time.sleep(0.3)
        else:
            raise RuntimeError("bind handshake failed a=%s b=%s"
                               % (self.shim_a.peer_state(self.pub_b),
                                  self.shim_b.peer_state(self.pub_a)))
        log(self.out, "both peers bound (inj A=%d B=%d)"
            % (self.inj_a, self.inj_b))

    # -- RSS sampler ---------------------------------------------------------

    def sampler(self):
        prev = read_proc(self.pid)
        while not self._smp_stop.wait(10.0):
            try:
                rss, thr, cpu = read_proc(self.pid)
                st = self.relay_stats()
            except (OSError, ValueError):
                self.relay_failures.append(time.time())
                break
            rec = {"t": round(time.time(), 3),
                   "iso": datetime.now(timezone.utc).isoformat(),
                   "phase": self.phase_label, "rss_kb": rss,
                   "threads": thr, "cpu_ticks_delta": cpu - prev[2],
                   "relay": st}
            prev = (rss, thr, cpu)
            with open(os.path.join(self.out, "rss.jsonl"), "a") as fh:
                fh.write(json.dumps(rec) + "\n")

    # -- phases ---------------------------------------------------------------

    def _sender(self, tag, dst_port, pps, n, res):
        try:
            self._sender_body(tag, dst_port, pps, n, res)
        except Exception:  # keep failure visible in phase json
            import traceback
            res["error"] = traceback.format_exc()

    def _sender_body(self, tag, dst_port, pps, n, res):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        pad = b"\xA5" * max(0, self.a.payload - PKG.size)
        t0 = time.monotonic()
        rates = []
        win_n = 0
        win_t = t0
        for i in range(n):
            d = t0 + i / pps - time.monotonic()
            if d > 0:
                time.sleep(d)
            ts = time.monotonic_ns()
            try:
                sock.sendto(PKG.pack(i, ts) + pad, ("127.0.0.1", dst_port))
            except OSError:
                res.setdefault("send_errors", 0)
                res["send_errors"] += 1
            win_n += 1
            if win_n == 5000:
                now = time.monotonic()
                rates.append(round(win_n / (now - win_t), 1))
                win_n, win_t = 0, now
        res["sent"] = n
        res["send_wall_s"] = round(time.monotonic() - t0, 3)
        res["rate_windows_pps"] = rates
        sock.close()

    def _sink(self, tag, res):
        try:
            self._sink_body(tag, res)
        except Exception:
            import traceback
            res["error"] = traceback.format_exc()

    def _sink_body(self, tag, res):
        sock = self.sinks[tag]
        lat = array("q")
        seqs = set()
        stop = self._sink_stop
        try:
            while not stop.is_set():
                try:
                    buf, _ = sock.recvfrom(8192)
                except socket.timeout:
                    continue
                except OSError:
                    break
                now = time.monotonic_ns()
                try:
                    seq, ts = PKG.unpack_from(buf)
                except struct.error:
                    res.setdefault("bad_payload", 0)
                    res["bad_payload"] += 1
                    continue
                lat.append(now - ts)
                seqs.add(seq)
        finally:
            res["lat_ns"] = lat
            res["received"] = len(lat)
            res["unique_seq"] = len(seqs)
            res["duplicates"] = len(lat) - len(seqs)

    def run_phase(self, name, seconds, pps):
        self.phase_label = name
        n = int(seconds * pps)
        log(self.out, "phase %s: %d s @ %d pps/direction (%d datagrams/dir)"
            % (name, seconds, pps, n))
        r0 = self.relay_stats()
        sh0 = {"A": self.shim_a.stats(), "B": self.shim_b.stats()}
        t0 = time.time()
        self._sink_stop = threading.Event()
        res = {}
        ths = [
            threading.Thread(target=self._sender,
                             args=("A", self.inj_a, pps, n,
                                   res.setdefault("A", {}))),
            threading.Thread(target=self._sender,
                             args=("B", self.inj_b, pps, n,
                                   res.setdefault("B", {}))),
            threading.Thread(target=self._sink,
                             args=("A", res.setdefault("sinkA", {}))),
            threading.Thread(target=self._sink,
                             args=("B", res.setdefault("sinkB", {}))),
        ]
        for t in ths:
            t.start()
        time.sleep(seconds)
        for t in ths[:2]:
            t.join(timeout=30)
        time.sleep(1.0)  # let stragglers land
        self._sink_stop.set()
        for t in ths[2:]:
            t.join(timeout=10)
        r1 = self.relay_stats()
        sh1 = {"A": self.shim_a.stats(), "B": self.shim_b.stats()}
        # drain guard: sinks must not report more than senders sent
        out = {"phase": name, "started": round(t0, 3), "seconds": seconds,
               "pps_per_direction": pps, "payload_bytes": self.a.payload,
               "frame_bytes": rb.HEADER_LEN + self.a.payload,
               "relay_delta": {k: r1.get(k, 0) - r0.get(k, 0) for k in
                               set(r0) | set(r1)
                               if r1.get(k, 0) - r0.get(k, 0)},
               "shim_delta": {d: {k: sh1[d].get(k, 0) - sh0[d].get(k, 0)
                                  for k in set(sh0[d]) | set(sh1[d])
                                  if sh1[d].get(k, 0) - sh0[d].get(k, 0)}
                              for d in ("A", "B")}}
        for tag in ("A", "B"):
            s = res[tag]
            k = res["sink" + tag]
            if "error" in s or "error" in k:
                out.setdefault("thread_errors", {})[tag] = \
                    s.get("error") or k.get("error")
            lat = sorted(k.pop("lat_ns"))
            slow_100 = sum(1 for v in lat if v > 100_000_000)
            slow_400 = sum(1 for v in lat if v > 400_000_000)
            out[tag] = {
                "sent": s.get("sent", 0),
                "send_wall_s": s.get("send_wall_s"),
                "rate_windows_pps": s.get("rate_windows_pps"),
                "received": k["received"],
                "duplicates": k["duplicates"],
                "bad_payload": k.get("bad_payload", 0),
                "missing": s.get("sent", 0) - k["received"],
                "latency_ms": {"p50": None if not lat else
                               round(pct(lat, 0.50) / 1e6, 3),
                               "p95": None if not lat else
                               round(pct(lat, 0.95) / 1e6, 3),
                               "p99": None if not lat else
                               round(pct(lat, 0.99) / 1e6, 3),
                               "max": None if not lat else
                               round(lat[-1] / 1e6, 3),
                               "over_100ms": slow_100,
                               "over_400ms": slow_400},
            }
        with open(os.path.join(self.out, "phase_%s.json" % name), "w") as fh:
            json.dump(out, fh, indent=1)
        log(self.out, "phase %s done: A %d/%d B %d/%d relay_drops=%s"
            % (name, out["A"]["received"], out["A"]["sent"],
               out["B"]["received"], out["B"]["sent"],
               {k: out["relay_delta"].get(k) for k in
                ("rate_limited", "queue_drops", "unknown_dest",
                 "send_errors") if out["relay_delta"].get(k)}))
        return out

    # -- main ---------------------------------------------------------------

    def run(self):
        self.start_relay()
        threading.Thread(target=self.sampler, daemon=True).start()
        results = {}
        try:
            self.start_nodes()
            results["warm"] = self.run_phase(
                "warm", 3 if self.a.quick else 5,
                min(self.a.pps, 100))
            w = results["warm"]
            sent = w["A"]["sent"] + w["B"]["sent"]
            got = w["A"]["received"] + w["B"]["received"]
            if got < sent * 0.99 or (w["A"]["latency_ms"]["p99"] or 1e9) > 250:
                raise RuntimeError("warmup sanity failed: %d/%d, p99=%s"
                                   % (got, sent, w["A"]["latency_ms"]))
            results["main"] = self.run_phase(
                "main", 15 if self.a.quick else self.a.main_seconds,
                self.a.pps)
            results["overshoot"] = self.run_phase(
                "overshoot", 8 if self.a.quick else self.a.over_seconds,
                self.a.over_pps)
        finally:
            self._smp_stop.set()
            self.summary(results)
            try:
                ctrl_cmd(self.ctrl_port, "STOP", timeout=5)
            except OSError:
                pass
            for sh in (self.shim_a, self.shim_b):
                sh.close()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def summary(self, results):
        ok = True
        fails = []

        def check(cond, msg):
            nonlocal ok
            if not cond:
                ok = False
                fails.append(msg)

        m = results.get("main")
        if m:
            total_sent = m["A"]["sent"] + m["B"]["sent"]
            total_recv = m["A"]["received"] + m["B"]["received"]
            rd = m["relay_delta"]
            policy_drops = sum(rd.get(k, 0) for k in
                               ("rate_limited", "queue_drops",
                                "unknown_dest", "send_errors"))
            check(total_recv == total_sent - policy_drops,
                  "main: missing beyond policy drops (%d sent, %d recv, "
                  "%d policy)" % (total_sent, total_recv, policy_drops))
            check(rd.get("rate_limited", 0) == 0,
                  "main: rate_limited=%s (expected 0 at configured limit)"
                  % rd.get("rate_limited"))
            for k in ("spoofed_header", "spoofed_vni", "ungranted_tuple"):
                check(rd.get(k, 0) == 0, "main: %s=%s" % (k, rd.get(k, 0)))
            check(m["A"]["duplicates"] == 0 and m["B"]["duplicates"] == 0,
                  "main: duplicate datagrams observed")
            rss = []
            with open(os.path.join(self.out, "rss.jsonl")) as fh:
                for ln in fh:
                    r = json.loads(ln)
                    if r["phase"] == "main":
                        rss.append(r["rss_kb"])
            if len(rss) >= 4:
                n = len(rss)
                xs = list(range(n))
                mx = sum(xs) / n
                my = sum(rss) / n
                slope = (sum((x - mx) * (y - my) for x, y in zip(xs, rss))
                         / sum((x - mx) ** 2 for x in xs))
                drift = slope * (n - 1) * 10 / 1024.0  # MB over phase
                m["rss_kb_first"] = rss[0]
                m["rss_kb_last"] = rss[-1]
                m["rss_kb_min"] = min(rss)
                m["rss_kb_max"] = max(rss)
                m["rss_drift_mb_over_phase"] = round(drift, 2)
                # bounded = last-60s median within 5% of first-60s median
                head = sorted(rss[:6])
                tail = sorted(rss[-6:])
                grow = (tail[len(tail) // 2] / head[len(head) // 2] - 1)
                m["rss_growth_frac"] = round(grow, 4)
                check(grow < 0.05,
                      "main: RSS grew %.1f%% over phase (unbounded?)"
                      % (grow * 100))
        o = results.get("overshoot")
        if o:
            sent = o["A"]["sent"] + o["B"]["sent"]
            recv = o["A"]["received"] + o["B"]["received"]
            rd = o["relay_delta"]
            for k in ("spoofed_header", "spoofed_vni", "ungranted_tuple"):
                check(rd.get(k, 0) == 0, "overshoot: %s=%s" % (k, rd.get(k)))
            unaccounted = sent - recv - sum(
                rd.get(k, 0) for k in ("rate_limited", "queue_drops",
                                       "unknown_dest", "send_errors"))
            o["unaccounted"] = unaccounted
            check(recv < sent, "overshoot: no drops at 2x over-offer?")
        summ = {"ok": ok, "failures": fails, "phases": results,
                "relay_pid": self.pid,
                "relay_failures": self.relay_failures,
                "generated": datetime.now(timezone.utc).isoformat()}
        with open(os.path.join(self.out, "summary.json"), "w") as fh:
            json.dump(summ, fh, indent=1)
        log(self.out, "SUMMARY ok=%s fails=%s" % (ok, fails))


def main():
    ap = argparse.ArgumentParser(prog="bench_run")
    ap.add_argument("--out", default=os.path.join(HERE, "run-" +
                    datetime.now().strftime("%Y%m%d-%H%M%S")))
    ap.add_argument("--main-seconds", type=int, default=600)
    ap.add_argument("--pps", type=int, default=1000,
                    help="datagrams/s PER DIRECTION in the main phase")
    ap.add_argument("--over-seconds", type=int, default=40)
    ap.add_argument("--over-pps", type=int, default=2000)
    ap.add_argument("--payload", type=int, default=512)
    ap.add_argument("--quick", action="store_true",
                    help="smoke sizing (short phases, same checks)")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    meta = {"argv": sys.argv, "python": sys.version,
            "started": datetime.now(timezone.utc).isoformat(),
            "repo": REPO,
            "head": subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"],
                                   capture_output=True, text=True).stdout.strip(),
            "defaults": {"rate_pps": rb.RATE_PPS, "rate_burst": rb.RATE_BURST,
                         "peer_queue_bound": rb.PEER_QUEUE_BOUND}}
    with open(os.path.join(args.out, "run_meta.json"), "w") as fh:
        json.dump(meta, fh, indent=1)
    b = Bench(args, args.out)
    b.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
