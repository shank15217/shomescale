"""R6.2-F2 (t_f666aaf8) ACCEPTANCE row: RelayBBridge vs a non-local relay.

Topology (fresh per test, torn down after; names/subnet disjoint from
every other netns suite so they can run in parallel on a busy box):

    [host: 172.16.108.1 on veth s62f2h]--veth--[s62f2_r: B relay +
                                     challenge broker on 172.16.108.3]

The relay address is NON-LOCAL to the node (it lives in a separate
network namespace behind a veth) — exactly the production property that
the old code silently broke: on Linux a socket bound to 127.0.0.1 cannot
``sendto`` a non-local destination (EINVAL), ``ShimB._send_ctrl``
swallows the OSError, so with the pre-fix bridge every BIND/ANSWER
vanished and RELAY_UDP never materialized. Loopback-bound relays (every
old unit lane) and hand-built ``ShimB(bind_host="0.0.0.0")`` (the s62
harness) are both structurally blind to this — see
``test_relayb_bind_host_r62f2.py`` for why even "relay on the host's
own LAN IP" does NOT discriminate (local-route delivery).

This row drives **RelayBBridge itself** — from_config on one side, ctor
on the other, ``ladder_endpoints`` asserted — plus the framed data
plane over the veth. A regression to the loopback underlay default
turns it RED twice over: the rung never appears, and the relay never
learns a source tuple (the first BIND packet is never even sent).

SKIP-guarded: root + ip + SHOMESCALE_NETNS_TESTS=1 (same gate family as
the other L2 rows; no nft/wg needed — this row is pure UDP).
"""

import base64
import errno
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

import shomescale_relayb as rb
from client_relayb import RelayBBridge

pytestmark = [
    pytest.mark.netns,
    pytest.mark.skipif(
    not (sys.platform.startswith("linux")
         and os.geteuid() == 0
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"
         and shutil.which("ip")),
    reason="needs root + ip + SHOMESCALE_NETNS_TESTS=1"
    )
]

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NS = "s62f2_r"
VR, VF = "s62f2r", "s62f2h"
R_IP, HOST_IP = "172.16.108.3", "172.16.108.1"

PUB_RAW_A = b"\xc3" * 32
PUB_RAW_B = b"\xd4" * 32
PUB_A = base64.b64encode(PUB_RAW_A).decode()
PUB_B = base64.b64encode(PUB_RAW_B).decode()
VNI = 0x0D0C0B
TOKENS = {PUB_RAW_A.hex(): "tok-a", PUB_RAW_B.hex(): "tok-b"}

# s62f2_r: real RelayBServer + a token-gated lab stand-in for the node's
# authenticated control connection (challenge fetch + binding readout).
# No literal socket bind in this script: RelayBServer binds inside the
# allowlisted library module and the broker uses socket.create_server —
# so this file stays clean under the G4 listener gate.
RELAY = """
import json, socket, sys, threading
sys.path.insert(0, sys.argv[1])
import shomescale_relayb as rb
cfg = json.load(open(sys.argv[2]))
srv = rb.RelayBServer(host=cfg["host"], port=0)
srv.grant(cfg["vni"], bytes.fromhex(cfg["pubs"][0]),
          bytes.fromhex(cfg["pubs"][1]))
srv.start()
tokens = cfg["tokens"]
acc = socket.create_server((cfg["host"], 0), family=socket.AF_INET,
                           backlog=8)
json.dump({"relay_port": srv.port,
           "broker_port": acc.getsockname()[1]}, open(sys.argv[3], "w"))
print("READY", file=sys.stderr, flush=True)
def serve(c):
    try:
        req = json.loads(c.makefile("r").readline() or "{}")
        resp = {"error": "unauthorized"}
        my = str(req.get("my_pub") or "")
        if req.get("token") == tokens.get(my):
            vni = int(req.get("vni")); pub = bytes.fromhex(my)
            if req.get("op") == "binding":
                bv = srv.binding_view(vni, pub)
                resp = {"binding": ({"state": bv["state"],
                                     "tuple": list(bv["tuple"])}
                                    if bv else None)}
            else:
                ch = srv.challenge_for(vni, pub)
                resp = {"challenge": ch.hex()} if ch else {"error": "gone"}
    except Exception:
        resp = {"error": "bad"}
    try:
        c.sendall((json.dumps(resp) + "\\n").encode()); c.close()
    except OSError:
        pass
while True:
    c, _ = acc.accept()
    threading.Thread(target=serve, args=(c,), daemon=True).start()
"""


def sh(argv):
    p = subprocess.run([str(a) for a in argv],
                       capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def _cleanup():
    sh(["ip", "netns", "del", NS])
    sh(["ip", "link", "del", VF])   # also flushes HOST_IP if a run died


class FakeKernelWG:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]

    def send_for_peer(self, inject_port, payload):
        self.sock.sendto(payload, ("127.0.0.1", inject_port))

    def recv(self, timeout=5.0):
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            raise TimeoutError("no WG datagram within %ss" % timeout)
        return self.sock.recvfrom(rb.HEADER_LEN + rb.MAX_PAYLOAD)

    def close(self):
        self.sock.close()


class Topo:
    def __init__(self, relay_port, broker):
        self.endpoint = "%s:%d" % (R_IP, relay_port)
        self.broker = broker

    def request(self, my_pub, token, op="challenge", peer_pub=None):
        req = {"token": token, "vni": VNI, "my_pub": my_pub.hex(),
               "op": op}
        if peer_pub:
            req["peer_pub"] = peer_pub.hex()
        s = socket.create_connection(self.broker, timeout=4)
        s.sendall((json.dumps(req) + "\n").encode())
        resp = json.loads(s.makefile("r").readline() or "{}")
        s.close()
        return resp

    def fetch(self, my_pub, token):
        def fetch(vni, my, peer):
            resp = self.request(my, token, "challenge", peer)
            ch = resp.get("challenge")
            return bytes.fromhex(ch) if ch else None
        return fetch

    def binding(self, my_pub, token):
        return self.request(my_pub, token, "binding").get("binding")


@pytest.fixture()
def topo():
    _cleanup()
    rc, err = sh(["ip", "netns", "add", NS])
    assert rc == 0, err
    try:
        rc, err = sh(["ip", "link", "add", VR, "type", "veth",
                      "peer", "name", VF])
        assert rc == 0, err
        assert sh(["ip", "link", "set", VR, "netns", NS])[0] == 0
        assert sh(["ip", "netns", "exec", NS, "ip", "addr", "add",
                   "%s/24" % R_IP, "dev", VR])[0] == 0
        assert sh(["ip", "netns", "exec", NS, "ip", "link", "set",
                   VR, "up"])[0] == 0
        assert sh(["ip", "netns", "exec", NS, "ip", "link", "set",
                   "lo", "up"])[0] == 0
        assert sh(["ip", "addr", "add", "%s/24" % HOST_IP,
                   "dev", VF])[0] == 0
        assert sh(["ip", "link", "set", VF, "up"])[0] == 0

        tmp = tempfile.mkdtemp(prefix="s62f2-")
        script = os.path.join(tmp, "relay.py")
        cfgp = os.path.join(tmp, "cfg.json")
        outp = os.path.join(tmp, "out.json")
        with open(script, "w") as f:
            f.write(RELAY)
        json.dump({"host": R_IP, "vni": VNI,
                   "pubs": [PUB_RAW_A.hex(), PUB_RAW_B.hex()],
                   "tokens": TOKENS}, open(cfgp, "w"))
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        proc = subprocess.Popen(
            ["ip", "netns", "exec", NS, sys.executable, script, REPO,
             cfgp, outp],
            stderr=subprocess.PIPE, env=env, text=True)
        deadline = time.time() + 15
        info = None
        while time.time() < deadline:
            if proc.poll() is not None:
                pytest.fail("relay runner died: %s"
                            % proc.stderr.read())
            try:
                info = json.load(open(outp))
                break
            except (OSError, ValueError):
                time.sleep(0.1)
        assert info, "relay runner never became READY"
        yield Topo(info["relay_port"], (R_IP, info["broker_port"]))
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    finally:
        _cleanup()


# ---------------------------------------------------------------------------
# kernel-semantics pin: WHY a netns relay discriminates and a LAN-IP one
# does not — a 127.0.0.1-bound socket cannot sendto this NON-LOCAL relay,
# a 0.0.0.0-bound one can.
# ---------------------------------------------------------------------------

def test_nonlocal_relay_address_is_unreachable_from_loopback_bind(topo):
    port = int(topo.endpoint.rsplit(":", 1)[1])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    try:
        with pytest.raises(OSError) as ei:
            s.sendto(b"x", (R_IP, port))
        assert ei.value.errno == errno.EINVAL
    finally:
        s.close()
    # ...while the wildcard source (what the fixed underlay is, and what
    # an unbound UDP socket auto-binds to on first sendto) reaches it:
    w = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        assert w.sendto(b"x", (R_IP, port)) == 1
    finally:
        w.close()


# ---------------------------------------------------------------------------
# THE acceptance row: RelayBBridge itself vs the non-local relay
# ---------------------------------------------------------------------------

def test_bridge_materialises_relay_udp_rung_over_veth(topo):
    wg_a, wg_b = FakeKernelWG(), FakeKernelWG()
    try:
        # A-side through the daemon's config path, B-side through the
        # ctor — both must work with ONLY the bridge's own defaults.
        bridge_a = RelayBBridge.from_config(
            {"relay_b": {"endpoint": topo.endpoint},
             "pubkey": PUB_A, "listen_port": wg_a.port},
            topo.fetch(PUB_RAW_A, TOKENS[PUB_RAW_A.hex()]))
        bridge_b = RelayBBridge(topo.endpoint, PUB_RAW_B, wg_b.port,
                                topo.fetch(PUB_RAW_B,
                                           TOKENS[PUB_RAW_B.hex()]))
        try:
            bridge_a.sync_peers([{"name": "b", "pubkey": PUB_B,
                                  "relay_b_vni": VNI}])
            bridge_b.sync_peers([{"name": "a", "pubkey": PUB_A,
                                  "relay_b_vni": VNI}])
            # The rung exists for both sides (pre-fix: BIND sendto EINVAL,
            # swallowed, bind_peer times out forever, dict stays EMPTY).
            inj_a = "127.0.0.1:%d" % \
                bridge_a.shim.peer_inject_port(PUB_RAW_B)
            inj_b = "127.0.0.1:%d" % \
                bridge_b.shim.peer_inject_port(PUB_RAW_A)
            assert bridge_a.ladder_endpoints() == {PUB_B: inj_a}
            assert bridge_b.ladder_endpoints() == {PUB_A: inj_b}
            # The relay learned each node's real source (pre-fix: no
            # binding ever exists — the first packet never left).
            bnd_a = topo.binding(PUB_RAW_A, TOKENS[PUB_RAW_A.hex()])
            bnd_b = topo.binding(PUB_RAW_B, TOKENS[PUB_RAW_B.hex()])
            assert bnd_a is not None and bnd_a["tuple"][0] == HOST_IP
            assert bnd_b is not None and bnd_b["tuple"][0] == HOST_IP
            # framed bytes cross the veth both ways, destination identity
            # from the injection socket (not a WG parse).
            wg_a.send_for_peer(bridge_a.shim.peer_inject_port(PUB_RAW_B),
                               b"netns-relay-a-to-b")
            data, src = wg_b.recv()
            assert data == b"netns-relay-a-to-b"
            assert src[1] == bridge_b.shim.peer_inject_port(PUB_RAW_A)
            wg_b.send_for_peer(bridge_b.shim.peer_inject_port(PUB_RAW_A),
                               b"netns-relay-b-to-a")
            assert wg_a.recv()[0] == b"netns-relay-b-to-a"
        finally:
            bridge_a.close()
            bridge_b.close()
    finally:
        wg_a.close()
        wg_b.close()
