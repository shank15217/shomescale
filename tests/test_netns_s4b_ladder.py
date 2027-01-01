"""shomescale S4b L2 tests: the connection ladder over real netns + WG kmod.

Topology (built fresh per test, torn down after):

    [s4b_a]--veth--[bridge s4bb0 172.16.99.0/24]--veth--[s4b_b]
                        \\--veth-- [s4b_r: UDP splice on :51821]

wg0 lives only in A and B; both peers' RELAY_TLS endpoint is the splice
in s4b_r — a real, working relay-forward of WG UDP, the tier that S5a will
replace with a framed DERP slot. OBSERVED_DIRECT candidates are the underlay
addresses themselves; nft input filters partition them off (the "no
reachable direct candidate" regime). The splice is never touched by the
direct-path filters, so the bottom rung is always available — exactly the
bring-up premise (R1 D2).

A runs the real PathManager (runner = ``ip netns exec s4b_a wg show ...``)
with a fast harness (probe 0.4 s, hold 1.0 s, cooldown 1.5 s) and
reprograms the wg peer endpoint from ``pm.aims()`` the way the daemon
does. Mesh pings run from BOTH ends every step: they are the
transfer-increasing promotion evidence and the "session resumed / path
retained" proofs.

Timers: handshake staleness is 25 s — deliberately ABOVE any inter-
handshake gap inside these segments (kernel WG completes a handshake at
session start and rekeys on the 180 s cadence, and every segment here is
far shorter), so "dead" is decided by staleness + 3 probes as designed.
The harness demote window is therefore 25 + 3*0.4 ~= 26.2 s; production
is ``client_path.DEMOTE_WINDOW`` (300 s). All windows are MEASURED and
printed, never asserted at vendor numbers.

Covers (card acceptance 2-4):
  * two nodes with no reachable direct candidates START on RELAY_TLS and
    reach OBSERVED_DIRECT once a candidate becomes reachable — the observed
    state sequence never contains BLOCKED;
  * killing the direct path demotes within the documented window and the
    existing session resumes (mesh ping flows again, keys untouched);
  * force-DROPping the relay while a direct path is settled does NOT
    demote the direct path (no gratuitous demotion).

SKIP-guarded: run with root, wireguard kmod, and
SHOMESCALE_NETNS_TESTS=1 (same gate as the S2 L2 tests).
"""

import os
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_path import (BLOCKED, RELAY_TLS, LAN_DIRECT, OBSERVED_DIRECT,
                         PEER_RELAY, PathManager, _kill_proc_group,
                         _SPLICE_MARKER)

pytestmark = [
    pytest.mark.netns,
    pytest.mark.skipif(
    not (os.geteuid() == 0
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"
         and shutil.which("ip") and shutil.which("nft") and shutil.which("wg")),
    reason="needs root + ip/nft/wg + SHOMESCALE_NETNS_TESTS=1"
    )
]

A, B, R = "s4b_a", "s4b_b", "s4b_r"
UNDERLAY = {A: "172.16.99.1", B: "172.16.99.2", R: "172.16.99.3"}
BRIDGE = "s4bb0"
MESH = {A: "100.127.44.1", B: "100.127.44.2"}
WG_PORT = 51820
RELAY_PORT = 51821
RELAY_EP = "%s:%d" % (UNDERLAY[R], RELAY_PORT)
WAN_EP = "%s:%d" % (UNDERLAY[B], WG_PORT)

FAST = dict(probe_interval=0.4, demote_after=3, promote_hold=1.0,
            cooldown=1.5, handshake_max_age=25.0)
FAST_DEMOTE_WINDOW = FAST["handshake_max_age"] + 3 * FAST["probe_interval"]

# Single-socket UDP splice: every WG peer sees the other at r:51821, which
# is exactly what their configured endpoint says — symmetric, and the
# responder's learning behaviour matches a real port-demux relay.
SPLICE = (
    _SPLICE_MARKER + "\n"
    "import socket\n"
    # socket.socket() defaults to SOCK_STREAM — an unconnected TCP socket
    # binds fine but recvfrom answers ENOTCONN forever; be explicit.
    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
    "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
    "s.bind(('0.0.0.0', %d))\n"
    # pre-registered peer endpoints: a real relay knows its peers'
    # underlay:port from the control plane. Learning them only from
    # observed packets makes the FIRST handshake wait for one init from
    # each side (~2 WG retransmit windows) and burns the harness
    # 3-probe demote budget before bring-up ever completes.
    "peer = {'%s': ('%s', %d), '%s': ('%s', %d)}\n"
    "side = {'%s': '%s', '%s': '%s'}\n"
    "while True:\n"
    "    d, src = s.recvfrom(65535)\n"
    "    peer[src[0]] = src\n"
    "    other = side.get(src[0])\n"
    "    if other and other in peer:\n"
    "        s.sendto(d, peer[other])\n"
) % (RELAY_PORT, UNDERLAY[A], UNDERLAY[A], WG_PORT,
     UNDERLAY[B], UNDERLAY[B], WG_PORT,
     UNDERLAY[A], UNDERLAY[B], UNDERLAY[B], UNDERLAY[A])


def run(ns, argv, check=False):
    argv = [str(a) for a in argv]
    proc = subprocess.run(["ip", "netns", "exec", ns] + argv,
                          capture_output=True, text=True)
    out = proc.stdout
    if proc.returncode != 0 and proc.stderr:
        out += "\n" + proc.stderr
    if check and proc.returncode != 0:
        raise RuntimeError("%s in %s: %s" % (argv, ns, out))
    return proc.returncode, out


def host(argv):
    proc = subprocess.run([str(a) for a in argv],
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout + proc.stderr


class Topology:
    def __init__(self, tmp):
        self.tmp = tmp
        self.relay = None
        self.pub = {}      # node -> own wg public key
        self.peer = {}     # node -> the other node's pubkey
        self.last_aim = {}
        self.events = []   # every transition seen, in order

    # ---- path toggles ---------------------------------------------------
    def partition_direct(self):
        """DROP underlay WG UDP between A and B (relay traffic unaffected)."""
        self._filters({A: [(UNDERLAY[B], WG_PORT)],
                       B: [(UNDERLAY[A], WG_PORT)]})

    def block_relay(self):
        """DROP everything from the splice — the relay tier black-holed."""
        self._filters({A: [(UNDERLAY[R], None)], B: [(UNDERLAY[R], None)]})

    def open_all(self):
        self._filters({A: [], B: []})

    def _filters(self, spec):
        for ns, rules in spec.items():
            run(ns, ["nft", "delete", "table", "inet", "s4b"])  # idempotent
            if not rules:
                continue
            script = ("table inet s4b {\n  chain f {\n    type filter "
                      "hook input priority 0;\n")
            for ip, port in rules:
                match = "ip saddr %s" % ip
                if port:
                    match += " udp dport %d" % port
                script += "    %s drop\n" % match
            script += "  }\n}\n"
            path = os.path.join(self.tmp, "nft-%s.nft" % ns)
            with open(path, "w") as f:
                f.write(script)
            run(ns, ["nft", "-f", path], check=True)

    # ---- mesh ops -------------------------------------------------------
    def ping(self, src, dst):
        rc, _ = run(src, ["ping", "-c", "1", "-W", "0.5", MESH[dst]])
        return rc == 0

    def wg_aim(self, node, endpoint):
        """Reprogram wg0 the way _apply_peers does on an aim change."""
        if self.last_aim.get(node) == endpoint:
            return
        self.last_aim[node] = endpoint
        run(node, ["wg", "set", "wg0", "peer", self.peer[node],
                   "endpoint", endpoint], check=True)

    def handshake_age(self, node):
        rc, out = run(node, ["wg", "show", "wg0", "latest-handshakes"])
        if rc != 0:
            return None
        for line in (out or "").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] != "none":
                return time.time() - int(parts[1])
        return None


@pytest.fixture()
def topo():
    tmp = tempfile.mkdtemp(prefix="s4bt_")
    created_ns = []
    t = None
    try:
        for ns in (A, B, R):
            host(["ip", "netns", "add", ns])
            created_ns.append(ns)
            host(["ip", "netns", "exec", ns, "sysctl", "-qw",
                  "net.ipv4.conf.all.rp_filter=0",
                  "net.ipv4.conf.default.rp_filter=0"])
            veth = "vb-%s" % ns
            vpeer = "vn-%s" % ns
            host(["ip", "link", "add", veth, "type", "veth", "peer",
                  "name", vpeer])
            host(["ip", "link", "set", veth, "up"])
        host(["ip", "link", "add", BRIDGE, "type", "bridge"])
        host(["ip", "link", "set", BRIDGE, "up"])
        for ns in created_ns:
            veth = "vb-%s" % ns
            vpeer = "vn-%s" % ns
            host(["ip", "link", "set", veth, "master", BRIDGE])
            host(["ip", "link", "set", vpeer, "netns", ns])
            run(ns, ["ip", "link", "set", vpeer, "name", "eth0"])
            run(ns, ["ip", "addr", "add", "%s/24" % UNDERLAY[ns], "dev", "eth0"])
            run(ns, ["ip", "link", "set", "eth0", "up"])

        # warm every neighbour pair: on a fresh bridge the first UDP sendto
        # can stall in the kernel for seconds while ARP resolves (measured
        # 4.5 s), and that stall alone eats the 3-probe bring-up budget.
        # Two echoes each: the first pays the ARP cost in both directions
        # (R primes its .1/.2 neighbours answering), the second proves the
        # path is warm. Initiated from A/B only: R-originated ICMP on a
        # brand-new bridge is unreliable to time here and adds nothing.
        for src, dst in ((A, R), (B, R), (A, B), (B, A)):
            rc, out = run(src, ["ping", "-c", "2", "-W", "1", UNDERLAY[dst]])
            if rc != 0:
                raise RuntimeError("underlay build failed: ping %s -> %s: %s"
                                   % (src, dst, out))
        t = Topology(tmp)
        # 1) keys + wg0 in A and B
        for node in (A, B):
            priv = host(["wg", "genkey"])[1].strip()
            pub = subprocess.run(["wg", "pubkey"], input=priv.encode(),
                                 capture_output=True,
                                 check=True).stdout.decode().strip()
            t.pub[node] = pub
            host(["ip", "netns", "exec", node, "ip", "link", "add", "wg0",
                  "type", "wireguard"])
            # wireguard-tools >= 20250521 will not fopen files after
            # dropping privileges: feed the key via bash process
            # substitution, exactly like the S2 L2 harness does.
            rc, out = host(["ip", "netns", "exec", node, "bash", "-c",
                            "wg set wg0 private-key <(echo %s) "
                            "listen-port %d" % (priv, WG_PORT)])
            if rc != 0:
                raise RuntimeError("wg set private-key in %s: %s" % (node, out))
            run(node, ["ip", "addr", "add", "%s/32" % MESH[node], "dev", "wg0"])
            run(node, ["ip", "link", "set", "wg0", "up"])
        # 2) peers: both initially aimed at the splice (DERP tier)
        for node, other in ((A, B), (B, A)):
            t.peer[node] = t.pub[other]
            run(node, ["wg", "set", "wg0", "peer", t.pub[other],
                       "allowed-ips", "%s/32" % MESH[other],
                       "endpoint", RELAY_EP,
                       "persistent-keepalive", "25"], check=True)
            # /32 addressing: without an explicit route the kernel has no
            # reason to put the mesh ping on wg0 (Network is unreachable)
            run(node, ["ip", "route", "add", "%s/32" % MESH[other],
                       "dev", "wg0"], check=True)

        # the splice (DERP-tier stand-in) in s4b_r. Private process group:
        # `ip netns exec` forks its payload, so a plain terminate() would
        # only kill the iproute2 wrapper and orphan the splice (t_38500a03).
        t.relay = subprocess.Popen(
            ["ip", "netns", "exec", R, sys.executable, "-c", SPLICE],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        # bind wait: WG handshakes aimed at an unbound splice are UDP
        # drops, and WG's init rate limiter turns drops into multi-second
        # backoff — never race your own relay.
        ready = False
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if t.relay.poll() is not None:
                raise RuntimeError("splice died at startup")
            rc, out = host(["ip", "netns", "exec", R, "ss", "-uln"])
            if rc == 0 and ":51821" in out:
                ready = True
                break
            time.sleep(0.05)
        if not ready:
            raise RuntimeError("splice never bound :51821 in %s" % R)
        # Bring the WG session up over the relay BEFORE yielding: the bench
        # demote window (3 x 0.4 s) is shorter than a COLD WG handshake on
        # a busy shared runner (init rate-limiter backoff after the first
        # dropped attempt is 1.75 s+), so a PathManager born onto a silent
        # interface false-exhausts the assumed bring-up rung — the exact
        # false positive t_38500a03 hunts. Pre-warmed, the first tick sees
        # real fresh evidence, and demotion stays a death detector.
        for _ in range(30):
            rc, _out = run(A, ["ping", "-c", "1", "-W", "0.5", MESH[B]])
            if rc == 0:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("relay pre-warm: mesh %s unreachable from %s"
                               % (MESH[B], A))
        yield t
    finally:
        if t and t.relay:
            _kill_proc_group(t.relay)
        for ns in created_ns:
            host(["ip", "netns", "del", ns])
        host(["ip", "link", "del", BRIDGE])
        shutil.rmtree(tmp, ignore_errors=True)


def make_pm(t):
    """Real PathManager driven through A's netns; peer ladder:
    OBSERVED_DIRECT (underlay) > RELAY_TLS (splice)."""
    pm = PathManager(interface="wg0", runner=lambda argv: run(A, argv),
                     **FAST)
    ctx = {"name": "b", "pubkey": t.pub[B], LAN_DIRECT: None,
           OBSERVED_DIRECT: WAN_EP, PEER_RELAY: None, RELAY_TLS: RELAY_EP}
    pm.sync([ctx])
    t.wg_aim(A, pm.aims()["b"])
    return pm


def step(t, pm):
    t.ping(A, B)
    t.ping(B, A)
    t.events.extend(pm.tick())
    aim = pm.aims().get("b")
    if aim:
        t.wg_aim(A, aim)


def run_until(t, pm, pred, timeout):
    """Drive probe steps until pred(events)->True; returns measured seconds
    from entry (raises with the event log on timeout)."""
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        step(t, pm)
        if pred(t.events):
            return time.monotonic() - t0
        time.sleep(0.25)
    raise AssertionError("condition not met in %.0fs; events=%r"
                         % (timeout, [(e["from"], e["to"], e["kind"])
                                      for e in t.events]))


# ---------------------------------------------------------------------------
# AC2 — bring-up starts at RELAY_TLS, reaches OBSERVED_DIRECT once a candidate
#       becomes reachable; BLOCKED never occurs on the way.
# ---------------------------------------------------------------------------

def test_l2_bringup_starts_derp_and_promotes_to_wan(topo):
    t = topo
    t.partition_direct()
    pm = make_pm(t)
    # FIRST observed path, before any evidence: RELAY_TLS, never BLOCKED
    snap = pm.state_snapshot()["b"]
    assert snap["state"] == RELAY_TLS
    assert snap["aim_endpoint"] == RELAY_EP

    # the relay path must ACTUALLY carry WG: handshake completes and mesh
    # pings flow while the direct candidate is partitioned off
    relay_up = run_until(t, pm, lambda ev: t.ping(A, B), timeout=15)
    assert t.handshake_age(A) is not None
    assert pm.state_snapshot()["b"]["state"] == RELAY_TLS
    assert not [e for e in t.events if BLOCKED in (e["from"], e["to"])]

    # candidate becomes reachable
    t.open_all()
    promote_at = run_until(
        t, pm,
        lambda ev: pm.state_snapshot()["b"]["state"] == OBSERVED_DIRECT,
        timeout=20)
    promotes = [e for e in t.events
                if e["kind"] == "promote" and e["to"] == OBSERVED_DIRECT]
    assert promotes, "no RELAY_TLS->OBSERVED_DIRECT promote observed; %r" % t.events
    assert promotes[0]["from"] == RELAY_TLS
    states = [e["from"] for e in t.events] + [e["to"] for e in t.events]
    assert BLOCKED not in states, "BLOCKED appeared as an intermediate state"
    # the aim moved onto the direct candidate and traffic kept flowing
    assert pm.aims()["b"] == WAN_EP
    assert t.ping(A, B)
    print("MEASURED s4b l2: relay up in %.1fs, RELAY_TLS->OBSERVED_DIRECT "
          "%.1fs after candidate opened (harness %r)"
          % (relay_up, promote_at, FAST))


# ---------------------------------------------------------------------------
# AC3 — killing the direct path demotes within the documented window and
#       the EXISTING session resumes (same keys, mesh reachable).
# ---------------------------------------------------------------------------

def test_l2_direct_kill_demotes_within_window_and_resumes(topo):
    t = topo
    t.partition_direct()
    pm = make_pm(t)
    run_until(t, pm, lambda ev: t.handshake_age(A) is not None, timeout=15)
    t.open_all()
    run_until(t, pm,
              lambda ev: pm.state_snapshot()["b"]["state"] == OBSERVED_DIRECT,
              timeout=20)

    # kill the direct path
    t.partition_direct()
    demoted_at = run_until(
        t, pm,
        lambda ev: pm.state_snapshot()["b"]["state"] == RELAY_TLS,
        timeout=FAST_DEMOTE_WINDOW + 12)
    demotes = [e for e in t.events
               if e["kind"] == "demote" and e["from"] == OBSERVED_DIRECT]
    assert demotes, "no demote event after killing OBSERVED_DIRECT"
    assert demotes[0]["to"] == RELAY_TLS
    assert demoted_at <= FAST_DEMOTE_WINDOW + 10, (
        "demote took %.1fs, window %.1fs + 10 s slack"
        % (demoted_at, FAST_DEMOTE_WINDOW))
    # the existing session resumes on the next tier: ping flows again with
    # NO re-registration (keys untouched) and the aim is back on the relay
    resumed = run_until(t, pm, lambda ev: t.ping(A, B), timeout=15)
    assert pm.aims()["b"] == RELAY_EP
    assert not [e for e in t.events if BLOCKED in (e["from"], e["to"])]
    print("MEASURED s4b l2: demote %.1fs (harness window %.1fs; production "
          "%r), session resumed on relay in %.1fs"
          % (demoted_at, FAST_DEMOTE_WINDOW, 300.0, resumed))


# ---------------------------------------------------------------------------
# AC4 — force-DROP the relay while a direct path exists: the direct path
#       is retained (no gratuitous demotion).
# ---------------------------------------------------------------------------

def test_l2_relay_drop_does_not_demote_direct(topo):
    t = topo
    t.partition_direct()
    pm = make_pm(t)
    run_until(t, pm, lambda ev: t.handshake_age(A) is not None, timeout=15)
    t.open_all()
    run_until(t, pm,
              lambda ev: pm.state_snapshot()["b"]["state"] == OBSERVED_DIRECT,
              timeout=20)
    t.events.clear()

    t.block_relay()
    deadline = time.monotonic() + 12          # >> the 3-probe confirm window
    while time.monotonic() < deadline:
        step(t, pm)
    assert pm.state_snapshot()["b"]["state"] == OBSERVED_DIRECT, (
        "relay path death demoted a healthy direct path: %r" % t.events)
    real = [e for e in t.events if e["from"] != e["to"]]
    assert real == [], "gratuitous transitions on relay death: %r" % real
    assert t.ping(A, B), "direct session stopped flowing when relay died"
    print("MEASURED s4b l2: relay DROPped for 12 s under live OBSERVED_DIRECT: "
          "%d state transitions, ping ok" % len(real))
