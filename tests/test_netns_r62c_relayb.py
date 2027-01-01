"""R6.2c L2 rows: the B lane (RELAY_UDP) over real netns + kernel WG.

Topology (fresh per test, torn down after — same shape as the S4b L2
harness, disjoint namespace/bridge/port names so both suites can run in
parallel on a busy box):

    [s62_a]--veth--[bridge s62b0 172.16.103.0/24]--veth--[s62_b]
                        \\--veth-- [s62_r: B relay :51832 + TLS splice :51831
                                          + challenge broker :51833 (TCP)]

Nodes run real wg0 interfaces (kernel WireGuard). The option-B data path
is REAL: a real ``RelayBServer`` in s62_r grants the pair, real
``ShimB`` shims run INSIDE the s62_a / s62_b namespaces (their underlay
socket must live in the netns the nft filters partition), and the WG
peers are aimed at the shims' loopback injection ports — so every B-tier
packet takes the exact production route:

    kernel wg0 -> inject socket (127.0.0.1) -> ShimB -> framed UDP ->
    relay -> peer ShimB -> peer wg0

``client_wireguard.generate_conf`` applies an aim verbatim as the WG
endpoint, which since R6.2c is the injection port (aim == endpoint
contract), and the harness re-aims both sides exactly as the two
daemons' bridges do.

The control connection is LAB-STOOD-IN by the TCP broker in s62_r:
line-delimited JSON over :51833, identity bound three ways (source IP
-> registered pubkey -> per-node token, deny-by-default), and the
broker serves ONLY ``RelayBControlPlane.challenge()`` — the same
authenticated-channel method server.py's relayb_challenge RPC calls.
The shims' challenge_fetcher never reads the relay's wire copy: a peer
whose fetch fails stays unbound, exactly like the production fail-closed
rule.

Covers the card's three L2-B rows:
  * direct-path nft DROP -> traffic flows via RELAY_UDP through real
    kernel WireGuard over the injection shim (relay forward counters
    and fresh WG handshakes are the proof);
  * relay killed -> demotion to RELAY_TLS within the documented window,
    session resumes over the splice without re-keying;
  * UDP to the relay blocked -> the bind handshake never completes, the
    rung never appears, the pair settles on RELAY_TLS (ADR C-fallback).

SKIP-guarded: root + ip/nft/wg + SHOMESCALE_NETNS_TESTS=1 (same gate as
the S4b L2 tests). NAT-04-style environment caveats apply unchanged.
"""

import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_path import (BLOCKED, RELAY_TLS, LAN_DIRECT, OBSERVED_DIRECT,
                         PEER_RELAY, RELAY_UDP, PathManager, _kill_proc_group,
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

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
A, B, R = "s62_a", "s62_b", "s62_r"
UNDERLAY = {A: "172.16.103.1", B: "172.16.103.2", R: "172.16.103.3"}
BRIDGE = "s62b0"
MESH = {A: "100.127.62.1", B: "100.127.62.2"}
WG_PORT = 51830
TLS_PORT = 51831            # RELAY_TLS stand-in splice (s4b pattern)
RELAYB_PORT = 51832         # option-B framed UDP relay
BROKER_PORT = 51833         # control-connection stand-in (TCP)
TLS_EP = "%s:%d" % (UNDERLAY[R], TLS_PORT)
WAN_EP = "%s:%d" % (UNDERLAY[B], WG_PORT)

FAST = dict(probe_interval=0.4, demote_after=3, promote_hold=1.0,
            cooldown=1.5, handshake_max_age=25.0,
            # R11: bench-tighten the attribution bound (production
            # 120 s) so the dead-aim collapse rows keep exercising their
            # documented windows inside the harness timeouts.
            direct_evidence_hold=6.0)
FAST_DEMOTE_WINDOW = FAST["handshake_max_age"] + 3 * FAST["probe_interval"]

SPLICE = (
    _SPLICE_MARKER + "\n"
    "import socket\n"
    "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
    "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
    "s.bind(('0.0.0.0', %d))\n"
    "peer = {'%s': ('%s', %d), '%s': ('%s', %d)}\n"
    "side = {'%s': '%s', '%s': '%s'}\n"
    "while True:\n"
    "    d, src = s.recvfrom(65535)\n"
    "    peer[src[0]] = src\n"
    "    other = side.get(src[0])\n"
    "    if other and other in peer:\n"
    "        s.sendto(d, peer[other])\n"
) % (TLS_PORT, UNDERLAY[A], UNDERLAY[A], WG_PORT,
     UNDERLAY[B], UNDERLAY[B], WG_PORT,
     UNDERLAY[A], UNDERLAY[B], UNDERLAY[B], UNDERLAY[A])

# s62_r: the relay + control-plane pair via the PACKAGED startup path
# (R10-IMPL-RELAY R11 row: server.start_relay_b — the same helper
# shomescaled runs under --relay-b — NOT the bare colocated() test
# shortcut), plus the lab control-connection broker. The broker enforces
# the three-way lab identity (source IP -> registered pubkey -> per-node
# token) and then serves RelayBControlPlane.challenge() — the server.py
# RPC body — verbatim through the globally-installed control plane.
# Provisioning (the get_peers projection stand-in): mark both nodes
# capable and allocate the pair's vni, published to a file the harness
# reads as "the directory" (the advertise field it publishes is exactly
# what a real netmap would carry as relay_b.endpoint).
CONTROL = """
import json, socket, sys, threading, time
sys.path.insert(0, sys.argv[1])
import server
cfg = json.load(open(sys.argv[2]))
relay, cp = server.start_relay_b(
    "0.0.0.0", cfg["relay_port"],
    advertise="%s:%d" % (cfg["relay_ip"], cfg["relay_port"]))
assert server.get_relayb_control_plane() is cp, "global CP not installed"
advertise = server._RELAY_B_ADVERTISE
by_ip = {}
for n in cfg["nodes"]:
    cp.mark_capable(n["pub"])
    by_ip[n["ip"]] = (n["pub"], n["token"])
vni = cp.ensure_allocation(cfg["nodes"][0]["pub"], cfg["nodes"][1]["pub"])
json.dump({"vni": vni, "relay": [relay.host, relay.port],
           "advertise": advertise},
          open(sys.argv[3], "w"))
acc = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
acc.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
acc.bind(("0.0.0.0", __BROKER_PORT__))
acc.listen(8)
print("READY", file=sys.stderr, flush=True)
def serve(c, addr):
    try:
        line = c.makefile("r").readline()
        req = json.loads(line or "{}")
        ent = by_ip.get(addr[0])
        resp = {"error": "unauthorized"}
        if (ent is not None and req.get("token") == ent[1]
                and req.get("my_pub") == ent[0]):
            ch = cp.challenge(ent[0], req.get("vni"), req.get("my_pub"),
                              req.get("peer_pub"))
            resp = {"challenge": ch.hex()} if ch else {"error": "gone"}
    except Exception:
        resp = {"error": "bad"}
    try:
        c.sendall((json.dumps(resp) + "\\n").encode())
        c.close()
    except OSError:
        pass
while True:
    c, addr = acc.accept()
    threading.Thread(target=serve, args=(c, addr), daemon=True).start()
""".replace("__BROKER_PORT__", str(BROKER_PORT))

# node-side runner inside the netns: real ShimB + the lab control
# connection. Always writes its outcome file, even on refusal — the
# harness reads "bound: false" exactly like the daemon bridge would
# withhold the candidate.
RUNNER = """
import json, socket, sys, time
sys.path.insert(0, sys.argv[1])
import shomescale_relayb as rb
own = bytes.fromhex(sys.argv[2]); peer = bytes.fromhex(sys.argv[3])
vni = int(sys.argv[4]); relay = (sys.argv[5], int(sys.argv[6]))
broker = (sys.argv[7], int(sys.argv[8])); token = sys.argv[9]
out, wg_port = sys.argv[10], int(sys.argv[11])
ERRS = []
def fetch(vni_, my, peer_):
    try:
        s = socket.create_connection(broker, timeout=4)
        s.sendall((json.dumps({"token": token, "vni": vni_,
                               "my_pub": my.hex(), "peer_pub": peer_.hex()})
                   + "\\n").encode())
        resp = json.loads(s.makefile("r").readline() or "{}")
        s.close()
        if "challenge" not in resp:
            ERRS.append("broker resp: %r" % (resp,))
            return None
        return bytes.fromhex(resp["challenge"])
    except Exception as exc:
        ERRS.append("broker exc: %r" % (exc,))
        return None
shim = rb.ShimB(relay, own, fetch, local_wg_port=wg_port,
                bind_host="0.0.0.0")
port = shim.add_peer(peer, vni)
bound = False
err = None
try:
    bound = shim.bind_peer(peer, timeout=6.0)
except Exception as exc:
    err = "bind: %r" % (exc,)
if not bound and err is None:
    err = "bind refused (challenge fetch %s)" % (
        "FAILED" if fetch(vni, own, peer) is None else "ok, relay refused")
if not bound and ERRS:
    err += " | " + " ; ".join(ERRS)
json.dump({"bound": bound, "inject_port": port, "err": err}, open(out, "w"))
while True:
    time.sleep(1)
"""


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
        self.procs = []
        self.pub = {}         # hex (the relay + control-plane currency)
        self.pub_b64 = {}     # base64 (the WireGuard currency)
        self.peer = {}
        self.last_aim = {}
        self.events = []
        self.vni = None
        self.tokens = {}
        self.inject = {}      # node -> injection port (after start_shim)

    # ---- path toggles ----------------------------------------------------
    def partition_direct(self):
        self._filters({A: [(UNDERLAY[B], WG_PORT)],
                       B: [(UNDERLAY[A], WG_PORT)]})

    def block_relayb_udp(self):
        """UDP to the B relay dead from BOTH nodes (middlebox regime);
        the TLS splice stays reachable — this blocks the B lane's UDP
        specifically, as 'UDP blocked -> C' means."""
        self._filters({A: [(UNDERLAY[R], RELAYB_PORT)],
                       B: [(UNDERLAY[R], RELAYB_PORT)]})

    def open_all(self):
        self._filters({A: [], B: []})

    def _filters(self, spec):
        for ns, rules in spec.items():
            run(ns, ["nft", "delete", "table", "inet", "s62"])  # idempotent
            if not rules:
                continue
            script = ("table inet s62 {\n"
                      "  chain f {\n    type filter hook input priority 0;\n")
            for ip, port in rules:
                script += ("    ip saddr %s udp dport %d drop\n"
                           % (ip, port))
            script += "  }\n"
            # Responses answer from the blocked port to an EPHEMERAL
            # underlay port, so an input-side saddr rule alone matches
            # nothing for the relay leg; the output hook is what makes a
            # peer/relay actually unreachable, like a real middlebox.
            script += ("  chain o {\n    type filter hook output "
                       "priority 0;\n")
            for ip, port in rules:
                script += ("    ip daddr %s udp dport %d drop\n"
                           % (ip, port))
            script += "  }\n}\n"
            path = os.path.join(self.tmp, "nft-%s.nft" % ns)
            with open(path, "w") as f:
                f.write(script)
            run(ns, ["nft", "-f", path], check=True)

    # ---- shims (cross-process; the card's challenge plumbing) ------------
    def start_shim(self, node):
        node_l, peer_l = (A, B) if node == A else (B, A)
        out = os.path.join(self.tmp, "shim-%s.json" % node)
        err = open(os.path.join(self.tmp, "shim-%s.err" % node), "w")
        self.addCleanup(err.close) if hasattr(self, "addCleanup") else None
        p = subprocess.Popen(
            ["ip", "netns", "exec", node, sys.executable, "-",
             REPO, self.pub[node_l], self.pub[peer_l], str(self.vni),
             UNDERLAY[R], str(RELAYB_PORT), UNDERLAY[R], str(BROKER_PORT),
             self.tokens[node], out, str(WG_PORT)],
            stdin=open(os.path.join(self.tmp, "runner.py")),
            stdout=subprocess.DEVNULL, stderr=err,
            start_new_session=True)
        self.procs.append(p)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if os.path.exists(out):
                rec = json.load(open(out))
                self.inject[node] = rec["inject_port"]
                if not rec["bound"]:
                    sys.stderr.write("shim %s refused: %s\n"
                                     % (node, rec.get("err")))
                    try:
                        with open(os.path.join(self.tmp,
                                               "control.err")) as cf:
                            sys.stderr.write("control tail: %s\n"
                                             % cf.read()[-1500:])
                    except OSError:
                        pass
                return rec["bound"]
            if p.poll() is not None:
                err.flush()
                detail = open(os.path.join(self.tmp,
                                           "shim-%s.err" % node)).read()
                raise RuntimeError("shim runner in %s died:\n%s"
                                   % (node, detail[-3000:]))
            time.sleep(0.1)
        raise RuntimeError("shim in %s never reported" % node)

    # ---- mesh ops ---------------------------------------------------------
    def ping(self, src, dst):
        rc, _ = run(src, ["ping", "-c", "1", "-W", "0.5", MESH[dst]])
        return rc == 0

    def wg_aim(self, node, endpoint):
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

    def transfer(self, node):
        """(rx_bytes, tx_bytes) on wg0 — the mesh-plane counters the
        ladder's promotion evidence reads; the harness uses them as
        independent proof that the B leg is actually carrying traffic.

        ``wg show transfer`` fields are TAB-separated. Recent wg prints
        bare byte counts ("<rx>\\t<tx>"); some builds print humanized
        "<rx> bytes\\t<tx> bytes". Both are parsed here; splitting on
        whitespace and int()ing the unit word together raise and would
        silently yield (0, 0) on a busy interface.
        """
        rc, out = run(node, ["wg", "show", "wg0", "transfer"])
        if rc != 0:
            return (0, 0)
        mult = {"bytes": 1, "KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3}
        rx = tx = 0
        for line in (out or "").splitlines():
            fields = line.split("\t")
            if len(fields) < 3:
                continue

            def _b(field):
                parts = field.split()
                try:
                    return int(float(parts[0]) * mult[parts[1]]) \
                        if len(parts) > 1 else int(float(parts[0]))
                except (ValueError, KeyError):
                    return None

            r, t_ = _b(fields[1]), _b(fields[2])
            if r is not None and t_ is not None:
                rx += r
                tx += t_
        return (rx, tx)

    def ep_for_tier(self, node, tier):
        if tier == RELAY_UDP:
            return "127.0.0.1:%d" % self.inject[node]
        return TLS_EP


@pytest.fixture()
def topo():
    tmp = tempfile.mkdtemp(prefix="s62t_")
    created_ns = []
    t = Topology(tmp)
    try:
        with open(os.path.join(tmp, "control.py"), "w") as f:
            f.write(CONTROL)
        with open(os.path.join(tmp, "runner.py"), "w") as f:
            f.write(RUNNER)
        for ns in (A, B, R):
            host(["ip", "netns", "add", ns])
            created_ns.append(ns)
            host(["ip", "netns", "exec", ns, "sysctl", "-qw",
                  "net.ipv4.conf.all.rp_filter=0",
                  "net.ipv4.conf.default.rp_filter=0"])
            veth = "v6-%s" % ns
            vpeer = "n6-%s" % ns
            host(["ip", "link", "add", veth, "type", "veth", "peer",
                  "name", vpeer])
            host(["ip", "link", "set", veth, "up"])
        host(["ip", "link", "add", BRIDGE, "type", "bridge"])
        host(["ip", "link", "set", BRIDGE, "up"])
        for ns in created_ns:
            veth = "v6-%s" % ns
            vpeer = "n6-%s" % ns
            host(["ip", "link", "set", veth, "master", BRIDGE])
            host(["ip", "link", "set", vpeer, "netns", ns])
            run(ns, ["ip", "link", "set", vpeer, "name", "eth0"])
            run(ns, ["ip", "addr", "add", "%s/24" % UNDERLAY[ns], "dev",
                     "eth0"])
            run(ns, ["ip", "link", "set", "eth0", "up"])
            # THE one netns extra over the s4b harness: loopback carries
            # the shim<->wg0 injection leg, and a fresh ns starts with lo
            # DOWN — without this the B lane silently black-holes.
            run(ns, ["ip", "link", "set", "lo", "up"])
        for src, dst in ((A, R), (B, R), (A, B), (B, A)):
            rc, out = run(src, ["ping", "-c", "2", "-W", "1", UNDERLAY[dst]])
            if rc != 0:
                raise RuntimeError("underlay build failed: ping %s -> %s: %s"
                                   % (src, dst, out))
        # keys + wg0 in A and B, both aimed at the TLS splice to start
        for node in (A, B):
            priv = host(["wg", "genkey"])[1].strip()
            pub = subprocess.run(["wg", "pubkey"], input=priv.encode(),
                                 capture_output=True,
                                 check=True).stdout.decode().strip()
            t.pub_b64[node] = pub
            t.pub[node] = base64.b64decode(pub).hex()
            host(["ip", "netns", "exec", node, "ip", "link", "add", "wg0",
                  "type", "wireguard"])
            rc, out = host(["ip", "netns", "exec", node, "bash", "-c",
                            "wg set wg0 private-key <(echo %s) "
                            "listen-port %d" % (priv, WG_PORT)])
            if rc != 0:
                raise RuntimeError("wg set private-key in %s: %s" % (node, out))
            run(node, ["ip", "addr", "add", "%s/32" % MESH[node], "dev",
                       "wg0"])
            run(node, ["ip", "link", "set", "wg0", "up"])
        for node, other in ((A, B), (B, A)):
            t.peer[node] = t.pub_b64[other]
            run(node, ["wg", "set", "wg0", "peer", t.peer[node],
                       "allowed-ips", "%s/32" % MESH[other],
                       "endpoint", TLS_EP,
                       "persistent-keepalive", "25"], check=True)
            run(node, ["ip", "route", "add", "%s/32" % MESH[other], "dev",
                       "wg0"], check=True)
            t.last_aim[node] = TLS_EP

        # TLS splice (RELAY_TLS stand-in) in s62_r
        t.procs.append(subprocess.Popen(
            ["ip", "netns", "exec", R, sys.executable, "-c", SPLICE],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True))

        # relay + control plane + broker in s62_r
        t.tokens = {A: "tok-a-%d" % os.getpid(), B: "tok-b-%d" % os.getpid()}
        cfg = {"relay_port": RELAYB_PORT,
               "relay_ip": UNDERLAY[R],
               "nodes": [{"ip": UNDERLAY[A], "pub": t.pub[A],
                          "token": t.tokens[A]},
                         {"ip": UNDERLAY[B], "pub": t.pub[B],
                          "token": t.tokens[B]}]}
        cfg_path = os.path.join(tmp, "control.json")
        vni_path = os.path.join(tmp, "vni.json")
        with open(cfg_path, "w") as f:
            json.dump(cfg, f)
        ctrl = subprocess.Popen(
            ["ip", "netns", "exec", R, sys.executable,
             os.path.join(tmp, "control.py"), REPO, cfg_path, vni_path],
            stdout=subprocess.DEVNULL,
            stderr=open(os.path.join(tmp, "control.err"), "w"),
            start_new_session=True)
        t.procs.append(ctrl)
        # bind wait (s4b lesson): never race the relay/broker into a
        # handshake; both sockets must be listening AND the directory
        # file must exist (allocation provisioned) before any shim runs.
        deadline = time.monotonic() + 15
        ready = False
        while time.monotonic() < deadline:
            for p in (ctrl, *t.procs):
                if p.poll() is not None:
                    raise RuntimeError("s62_r process died at startup")
            rc, out = host(["ip", "netns", "exec", R, "ss", "-ln"])
            rc2, out2 = host(["ip", "netns", "exec", R, "ss", "-uln"])
            if (os.path.exists(vni_path) and ":51831" in out2
                    and ":51832" in out2 and ":51833" in out):
                ready = True
                break
            time.sleep(0.1)
        if not ready:
            raise RuntimeError("s62_r services never came up")
        t.vni = json.load(open(vni_path))["vni"]

        # pre-warm the WG session over the splice (s4b rationale verbatim)
        for _ in range(30):
            rc, _out = run(A, ["ping", "-c", "1", "-W", "0.5", MESH[B]])
            if rc == 0:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("splice pre-warm: mesh %s unreachable from %s"
                               % (MESH[B], A))
        yield t
    finally:
        for p in t.procs:
            _kill_proc_group(p)
        for ns in created_ns:
            host(["ip", "netns", "del", ns])
        host(["ip", "link", "del", BRIDGE])
        shutil.rmtree(tmp, ignore_errors=True)


def make_pm(t, udp=True):
    """Real PathManager in A's netns. The RELAY_UDP candidate endpoint is
    the shim injection port (the aim==WG-endpoint contract from R6.2c)."""
    pm = PathManager(interface="wg0", runner=lambda argv: run(A, argv),
                     **FAST)
    ctx = {"name": "b", "pubkey": t.pub_b64[B], LAN_DIRECT: None,
           OBSERVED_DIRECT: WAN_EP, PEER_RELAY: None,
           RELAY_UDP: t.ep_for_tier(A, RELAY_UDP) if udp else None,
           RELAY_TLS: TLS_EP}
    pm.sync([ctx])
    return pm


def step(t, pm):
    t.ping(A, B)
    t.ping(B, A)
    t.events.extend(pm.tick())
    aim = pm.aims().get("b")
    if aim:
        t.wg_aim(A, aim)
    # B's side follows the WAY B's OWN daemon bridge would: the kernel
    # handshake is only bidirectional when both ends aim their wg peer
    # at the same tier's leg (in production both nodes run the bridge
    # and the same aim==endpoint rule). B follows A's CURRENT AIM tier,
    # so even a promotion probe sees a live far end.
    udp_ep = t.ep_for_tier(A, RELAY_UDP)
    t.wg_aim(B, t.ep_for_tier(B, RELAY_UDP) if aim == udp_ep else TLS_EP)


def run_until(t, pm, pred, timeout):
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
# Row 1 — direct path DROPped: real kernel WG flows over RELAY_UDP through
#         the loopback injection shim.
# ---------------------------------------------------------------------------

def test_direct_drop_flows_over_relayb_udp(topo):
    t = topo
    t.partition_direct()
    assert t.start_shim(A), "A shim bind failed (challenge plumbing broken?)"
    assert t.start_shim(B), "B shim bind failed (challenge plumbing broken?)"
    pm = make_pm(t)
    run_until(t, pm, lambda ev: pm.state_snapshot()["b"]["state"]
              == RELAY_UDP, timeout=25)
    up_at = run_until(t, pm, lambda ev: t.ping(A, B), timeout=15)
    # The ladder keeps probing the direct rung (that is by design); the
    # row requires the probe NEVER CONFIRMS over the still-live relay leg:
    # wait for the upward attempt to collapse, then the aim must be back
    # on the injection port.
    run_until(t, pm, lambda ev: any(e["kind"] == "retry_failed"
                                    for e in t.events), timeout=20)
    assert pm.aims()["b"] == "127.0.0.1:%d" % t.inject[A], \
        "events=%r" % [(e["from"], e["to"], e["kind"],
                        e["evidence"].get("endpoint"),
                        e["evidence"].get("consecutive_failures"))
                       for e in t.events]
    assert t.handshake_age(A) is not None
    demotes = [e for e in t.events if e["kind"] == "demote"]
    assert not [e for e in demotes if e["to"] == RELAY_TLS], \
        "climbed onto B then fell back: %r" % t.events
    # INDEPENDENT proof the mesh traffic rides the B leg: wg0 transfer
    # counters climb while the direct partition is still in force. (The
    # direct path is nft-DROPped, the splice is not aimed: any byte on
    # wg0 right now went kernel WG -> shim -> framed relay -> shim -> WG.)
    rx0, tx0 = t.transfer(A)
    for _ in range(6):
        assert t.ping(A, B)
        assert t.ping(B, A)
    rx1, tx1 = t.transfer(A)
    assert rx1 - rx0 >= 6 * 98 and tx1 - tx0 >= 6 * 98, \
        "mesh counters did not climb on the B leg: %r -> %r" % (
            (rx0, tx0), (rx1, tx1))
    assert pm.state_snapshot()["b"]["state"] == RELAY_UDP
    print("MEASURED r62c L2-B: RELAY_UDP carrying real WG in %.1fs "
          "(harness %r; inject ports %s; +%dB/+%dB over 6 ping pairs)"
          % (up_at, FAST, t.inject, rx1 - rx0, tx1 - tx0))


# ---------------------------------------------------------------------------
# Row 2 — relay killed under a live B session: demote onto RELAY_TLS within
#         the documented window; the existing session resumes, keys intact.
# ---------------------------------------------------------------------------

def test_relay_kill_demotes_to_tls_within_window(topo):
    t = topo
    t.partition_direct()
    assert t.start_shim(A) and t.start_shim(B)
    pm = make_pm(t)
    run_until(t, pm, lambda ev: pm.state_snapshot()["b"]["state"]
              == RELAY_UDP, timeout=25)
    run_until(t, pm, lambda ev: t.ping(A, B), timeout=15)
    t.events.clear()

    # kill EVERYTHING in s62_r except the splice? No: kill only the
    # control/relay process — the splice process is a separate Popen.
    ctrl = t.procs[-1]
    _kill_proc_group(ctrl)
    # lab stand-in for the bridge recheck: after the relay dies the next
    # bind refresh fails, so the daemon drops the RELAY_UDP candidate
    # from the context set (client_relayb semantics). Re-sync without it.
    ctx = {"name": "b", "pubkey": t.pub_b64[B], LAN_DIRECT: None,
           OBSERVED_DIRECT: WAN_EP, PEER_RELAY: None, RELAY_UDP: None,
           RELAY_TLS: TLS_EP}
    demoted_at = None
    t0 = time.monotonic()
    while time.monotonic() - t0 < FAST_DEMOTE_WINDOW + 15:
        # sync() itself emits the RELAY_UDP-candidate-withdrawal
        # transition; step() only harvests tick() events, so collect
        # sync's transitions here or the demote row goes unproven.
        t.events.extend(pm.sync([ctx]))
        step(t, pm)
        if pm.state_snapshot()["b"]["state"] == RELAY_TLS:
            demoted_at = time.monotonic() - t0
            break
        time.sleep(0.25)
    assert demoted_at is not None, \
        "never demoted off RELAY_UDP; events=%r" % t.events
    demotes = [e for e in t.events
               if e["kind"] in ("demote", "retier")
               and e["from"] == RELAY_UDP]
    assert demotes, "no RELAY_UDP->? downward event: %r" % t.events
    assert demotes[0]["to"] == RELAY_TLS
    assert demoted_at <= FAST_DEMOTE_WINDOW + 10
    resumed = run_until(t, pm, lambda ev: t.ping(A, B), timeout=20)
    # R6.2d honest phase pin (F-4). A resumed session does NOT freeze the
    # ladder: with the per-destination writer Condition (86d95d7) the
    # demote+resume phase shifted, and the first healthy tick after
    # resume can legitimately be a fresh OBSERVED_DIRECT promotion
    # attempt — aims() then reports WAN_EP while the probe is in flight.
    # That is ladder-by-design, not drift: the probe aims at the
    # nft-partitioned direct rung, so the R6.2c leg-guard (observed
    # kernel endpoint = splice != aim = WAN_EP) can never confirm it and
    # the STATE stays RELAY_TLS. Pin the phase honestly, then require the
    # probe to collapse and the aim to settle onto the splice.
    aim_now = pm.aims()["b"]
    assert aim_now in (TLS_EP, WAN_EP), \
        "resume left the aim off the ladder: %r" % (aim_now,)
    assert pm.state_snapshot()["b"]["state"] == RELAY_TLS, \
        "state must stay RELAY_TLS even with a promotion probe in flight"
    assert not [e for e in t.events if e["kind"] == "promote"], \
        "the partitioned direct rung must never be promoted to: %r" % (
            [(e["from"], e["to"], e["kind"]) for e in t.events])
    assert not [e for e in t.events if BLOCKED in (e["from"], e["to"])]
    # The unconfirmable probe fails its confirmation check within
    # demote_after probe ticks, collapses via retry_failed, and the aim
    # settles back onto the splice (demote_after * probe_interval plus
    # step slack << 20s window).
    settle_from = len(t.events)
    settled = run_until(t, pm,
                        lambda ev: pm.aims().get("b") == TLS_EP, timeout=20)
    if aim_now == WAN_EP:
        assert any(e["kind"] == "retry_failed" for e in t.events[settle_from:]), \
            "in-flight probe must collapse via retry_failed, not silently: %r" % (
                [(e["from"], e["to"], e["kind"]) for e in t.events[settle_from:]])
    assert pm.aims()["b"] == TLS_EP
    assert pm.state_snapshot()["b"]["state"] == RELAY_TLS
    print("MEASURED r62c L2-B: relay kill -> RELAY_TLS in %.1fs (window "
          "%.1fs), session resumed on splice in %.1fs, resume-phase aim "
          "%r settled to TLS_EP in %.1fs, no re-key"
          % (demoted_at, FAST_DEMOTE_WINDOW, resumed, aim_now, settled))


# ---------------------------------------------------------------------------
# Row 3 — UDP to the relay blocked: the bind never completes, the rung
#         never appears, the pair settles on RELAY_TLS (ADR C-fallback).
# ---------------------------------------------------------------------------

def test_relay_carried_pair_recovers_when_direct_heals(topo):
    """R11 DEFECT-1 at L2: a pair RELAY_CARRYING with the binding alive
    must auto-recover to the direct rung once the path heals — the exact
    live-S2 recovery that pinned on RELAY_UDP forever pre-fix (relayed
    keepalives roam the kernel endpoint to the shim every tick; the
    R6.2c gate used to veto every upward aim on those samples)."""
    import sys as _sys
    _m = _sys.modules[__name__]
    t = topo
    t.partition_direct()
    assert t.start_shim(A), "A shim bind failed (challenge plumbing broken?)"
    assert t.start_shim(B), "B shim bind failed (challenge plumbing broken?)"
    pm = make_pm(t)
    run_until(t, pm, lambda ev: pm.state_snapshot()["b"]["state"]
              == RELAY_UDP, timeout=25)
    carried_at = run_until(t, pm, lambda ev: t.ping(A, B), timeout=15)

    # Heal the direct path WHILE the option-B binding is alive and
    # relaying. Pre-fix: pinned on RELAY_UDP until daemon restart.
    #
    # Both production daemons run the same ladder, so when the path
    # heals, B's own bridge climbs to the direct underlay too — the
    # default harness contract keeps B on the floor while A probes
    # (correct for the demote rows' world, wrong for recovery). Follow
    # A's direct aim with B for this row only; every other row keeps
    # the stock step().
    orig = _m.step

    def follow(t, pm_):
        t.ping(A, B)
        t.ping(B, A)
        t.events.extend(pm_.tick())
        aim = pm_.aims().get("b")
        if aim:
            t.wg_aim(A, aim)
        # B's own bridge is SETTLED on RELAY_UDP: its aim follows its own
        # state (the shim leg), not A's transient upward probe. The stock
        # contract would drop B to the TLS floor during A's window — no
        # RELAY_UDP-settled daemon does that, and splice traffic back to
        # A would roam A's kernel endpoint onto a foreign leg.
        t.wg_aim(B, t.ep_for_tier(B, RELAY_UDP))

    _m.step = follow
    try:
        t.open_all()
        rec_at = run_until(
            t, pm,
            lambda ev: any(e["kind"] == "promote" and e["from"] == RELAY_UDP
                           and e["to"] == OBSERVED_DIRECT for e in ev)
            and t.ping(A, B),
            timeout=150)
    finally:
        _m.step = orig
    promotes = [e for e in t.events if e["kind"] == "promote"
                and e["from"] == RELAY_UDP]
    assert promotes and promotes[-1]["to"] == OBSERVED_DIRECT, \
        [(e["from"], e["to"], e["kind"]) for e in t.events]
    # no oscillation on the way up: recovery is exactly ONE transition
    # (dead probe windows are evidence-only retry_failed events)
    demotes = [e for e in t.events if e["kind"] in ("demote", "exhausted")]
    assert not demotes, "oscillation during recovery: %r" % (t.events,)
    assert pm.state_snapshot()["b"]["state"] == OBSERVED_DIRECT
    assert t.handshake_age(A) is not None
    print("MEASURED r11 L2: RELAY_UDP -> OBSERVED_DIRECT auto-recovery "
          "%.1fs after heal (relay carried from %.1fs; %d retry_failed "
          "windows, 0 demotes)"
          % (rec_at, carried_at,
             sum(1 for e in t.events if e["kind"] == "retry_failed")))


# ---------------------------------------------------------------------------
# Row 3 — UDP blocked to the relay: the B rung never materialises.
# ---------------------------------------------------------------------------

def test_udp_blocked_never_grows_the_udp_rung(topo):
    t = topo
    t.partition_direct()
    t.block_relayb_udp()          # middlebox kills UDP to :51832 both ways
    # both shims run against a live relay+broker that is simply
    # UNREACHABLE over UDP: BIND goes out, no CHALLENGE ever returns.
    bound_a = t.start_shim(A)
    bound_b = t.start_shim(B)
    assert not bound_a and not bound_b, \
        "bind must fail while UDP to the relay is blocked"
    # the daemon bridge reports no bound peers => no RELAY_UDP candidate
    pm = make_pm(t, udp=False)
    snap = pm.state_snapshot()["b"]
    assert snap["state"] == RELAY_TLS
    up = run_until(t, pm, lambda ev: t.ping(A, B), timeout=15)
    states = [e["from"] for e in t.events] + [e["to"] for e in t.events]
    assert RELAY_UDP not in states, "UDP-blocked node touched the B rung"
    assert BLOCKED not in states
    assert pm.state_snapshot()["b"]["state"] == RELAY_TLS
    print("MEASURED r62c L2-B: UDP blocked -> RELAY_TLS stable %0.fs, "
          "bind refused both sides" % up)
