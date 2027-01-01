"""R10-IMPL-PATH row R0 (RELEASE-DEFINING): blackholed LAN -> next rung.

The v1.0.0 live bug: a client pinned to a same-subnet ``local_endpoint``
whose path goes black mid-session never re-aims — the mesh stays down
forever. The R10 default engine must demote off the dead LAN rung with
automatic fallback within <= 40 s and with EXACTLY ONE forced path
transition (decision t_3c1ed27c, matrix row R0).

This is the end-to-end row; the <= 40 s engine contract is unit-pinned in
tests/test_path_engine_r10.py::TestKickDetectionBound. Two namespaces
run REAL kernel WireGuard over TWO independent veth legs: the LAN
candidate leg (same-subnet, preferred) and the WAN leg carrying the
directory endpoint. The LAN leg is blackholed with an iptables DROP —
packets vanish silently, like the field failure (not an ICMP unreachable
and not a route blackhole). Timings are the PRODUCTION constants
(PROBE_INTERVAL=10 s, LAN demote_after=2, LAN kick at 1x probe).

Kernel WG reality this row encodes (measured in-lab): a completed
handshake advances ``latest-handshakes`` only at session start / rekey
(~120 s); pings and data never do. The fallback works by roaming the
EXISTING session onto the re-aimed endpoint, so no new handshake is
required after the demote — rx growth and ping replies are the liveness
signals the engine judges.
"""

import os
import subprocess
import time
import uuid

import pytest

pytestmark = pytest.mark.netns

LAN_C, LAN_S = "10.141.0.1", "10.141.0.2"
WAN_C, WAN_S = "10.141.1.1", "10.141.1.2"
MESH_C, MESH_S = "10.142.0.1", "10.142.0.2"
PORT = "51821"                          # server listen port, both legs


def _ip(*args, ns=None, check=True):
    cmd = ["ip"] + (["-n", ns] if ns else []) + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError("ip %s: %s" % (" ".join(args), r.stderr))
    return r.stdout


def _netns_supported():
    name = "r0chk" + uuid.uuid4().hex[:6]
    r = subprocess.run(["ip", "netns", "add", name],
                       capture_output=True, text=True)
    if r.returncode == 0:
        subprocess.run(["ip", "netns", "del", name], capture_output=True)
    return r.returncode == 0


def _keypair():
    priv = subprocess.run(["wg", "genkey"], capture_output=True,
                          text=True).stdout.strip()
    pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True,
                         text=True).stdout.strip()
    return priv, pub


def _wg_set(ns, iface, priv, rest):
    # `private-key <(echo ..)` needs bash process substitution; keys are
    # base64 (shell-safe), never logged.
    cmd = ("wg set %s private-key <(echo '%s') %s" % (iface, priv, rest))
    r = subprocess.run(["ip", "netns", "exec", ns, "bash", "-c", cmd],
                       capture_output=True, text=True)
    assert r.returncode == 0, "wg set failed: %s" % r.stderr


@pytest.fixture(scope="module")
def lab():
    if os.geteuid() != 0:
        pytest.skip("R0 netns row needs root")
    if not _netns_supported():
        pytest.skip("netns not supported")
    uid = uuid.uuid4().hex[:6]
    ns_c, ns_s = "r0c-" + uid, "r0s-" + uid
    built = False
    try:
        _ip("netns", "add", ns_c)
        _ip("netns", "add", ns_s)
        for (a, b, ia, ib) in (("r0lc", "r0ls", LAN_C, LAN_S),
                               ("r0wc", "r0ws", WAN_C, WAN_S)):
            _ip("link", "add", a, "type", "veth", "peer", "name", b)
            _ip("link", "set", a, "netns", ns_c)
            _ip("link", "set", b, "netns", ns_s)
            _ip("addr", "add", "%s/24" % ia, "dev", a, ns=ns_c)
            _ip("addr", "add", "%s/24" % ib, "dev", b, ns=ns_s)
            _ip("link", "set", a, "up", ns=ns_c)
            _ip("link", "set", b, "up", ns=ns_s)
        _ip("link", "set", "lo", "up", ns=ns_c)
        _ip("link", "set", "lo", "up", ns=ns_s)

        c_priv, c_pub = _keypair()
        s_priv, s_pub = _keypair()
        # This host's wireguard-tools does NOT auto-add allowed-ips routes
        # via `wg set`; add the /32 mesh routes explicitly.
        for ns, mesh_self, mesh_peer in ((ns_c, MESH_C, MESH_S),
                                         (ns_s, MESH_S, MESH_C)):
            _ip("link", "add", "wg0", "type", "wireguard", ns=ns)
            _ip("addr", "add", "%s/32" % mesh_self, "dev", "wg0", ns=ns)
            _ip("link", "set", "wg0", "up", ns=ns)
            _ip("route", "add", "%s/32" % mesh_peer, "dev", "wg0", ns=ns)
        _wg_set(ns_c, "wg0", c_priv,
                "listen-port 51820 peer %s allowed-ips %s/32"
                % (s_pub, MESH_S))
        _wg_set(ns_s, "wg0", s_priv,
                "listen-port %s peer %s allowed-ips %s/32"
                % (PORT, c_pub, MESH_C))
        _ip("link", "set", "wg0", "up", ns=ns_c)
        _ip("link", "set", "wg0", "up", ns=ns_s)
        built = True
        yield {"ns_c": ns_c, "ns_s": ns_s, "c_pub": c_pub, "s_pub": s_pub}
    finally:
        if built:
            _ip("netns", "del", ns_c, check=False)
            _ip("netns", "del", ns_s, check=False)


def _ping_ok(ns, dst):
    r = subprocess.run(["ip", "netns", "exec", ns, "ping", "-c", "1",
                        "-W", "0.4", dst], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    return r.returncode == 0


def test_r0_blackholed_lan_falls_back_within_40s_exactly_one_transition(lab):
    import sys
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    if repo not in sys.path:
        sys.path.insert(0, repo)
    from client_path import LAN_DIRECT, PUBLIC_DIRECT, PathManager

    ns_c = lab["ns_c"]
    s_pub = lab["s_pub"]

    def runner(argv):                       # engine reads ns-c's wg0
        assert argv[:3] == ["wg", "show", "wg0"], argv
        r = subprocess.run(["ip", "netns", "exec", ns_c, "wg", "show",
                            "wg0"] + list(argv[3:]),
                           capture_output=True, text=True)
        return r.returncode, r.stdout

    def kicker(name, internal_ip):          # daemon contract: reply bool
        return _ping_ok(ns_c, internal_ip)

    def apply_aim(pubkey, endpoint):        # daemon _path_wg_set_endpoint
        r = subprocess.run(["ip", "netns", "exec", ns_c, "wg", "set",
                            "wg0", "peer", pubkey, "endpoint", endpoint],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr

    # PRODUCTION cadence: constructor defaults (probe 10 s; LAN table
    # demote_after=2, kick at 1x probe, handshake_max_age 90 s).
    pm = PathManager(runner=runner, kicker=kicker)
    peers = [{"name": "s", "pubkey": s_pub,
              "endpoint": "%s:%s" % (WAN_S, PORT),
              "local_endpoints": ["%s:%s" % (LAN_S, PORT)],
              "internal_ip": MESH_S, "nat_type": "eim"}]
    ctx = pm.peer_contexts(peers, my_nat="eim",
                           local_subnet="10.141.0.0/24", local_ip=LAN_C)
    pm.sync(ctx)
    pm.sync_aims(apply_aim)

    # -- Phase 1: LOCAL-FIRST bring-up commits on the LAN candidate -----
    committed = None
    t_end = time.monotonic() + 30.0
    while time.monotonic() < t_end and committed is None:
        pm.sync_aims(apply_aim)
        up = _ping_ok(ns_c, MESH_S)
        pm.tick()
        st = pm.state_snapshot()["s"]
        if st["state"] == LAN_DIRECT and up:
            # commit AND a live mesh ping on the same round: the kernel
            # re-handshake + first reply can trail the engine's commit by
            # a beat, and R0's clock must start from a working LAN leg
            committed = time.monotonic()
        time.sleep(1.0)
    assert committed is not None, (
        "LAN_DIRECT never committed with live mesh: %r"
        % (pm.state_snapshot()["s"],))
    pm.take_transitions()                    # clear bring-up noise

    # Warm-up: let one production probe tick observe rx growth on the
    # settled LAN session. The engine's anti-flap rule only condemns a
    # rung that demonstrably CARRIED traffic; this matches the v1.0.0
    # field failure (a working LAN session exchanging traffic, then the
    # path goes black), without weakening the pure-WG silent-peer guard.
    t_warm = time.monotonic() + 11.0
    while time.monotonic() < t_warm:
        pm.sync_aims(apply_aim)
        assert _ping_ok(ns_c, MESH_S), "LAN died during warm-up"
        pm.tick()
        time.sleep(1.0)
    assert pm.state_snapshot()["s"]["state"] == LAN_DIRECT
    pm.take_transitions()

    # -- Phase 2: blackhole the LAN leg (silent drop), measure fallback -
    # Drop BOTH directions on the LAN veth pair so the LAN path is a true
    # silent blackhole: client->server (OUTPUT in ns_c) and server->client
    # (OUTPUT in ns_s, where the peer's learned endpoint is LAN_C:51820).
    r = subprocess.run(["ip", "netns", "exec", ns_c, "iptables", "-I",
                        "OUTPUT", "!", "-o", "lo", "-d", LAN_S, "-p",
                        "udp", "--dport", PORT, "-j", "DROP"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    r = subprocess.run(["ip", "netns", "exec", lab["ns_s"], "iptables",
                        "-I", "OUTPUT", "!", "-o", "lo", "-d", LAN_C, "-p",
                        "udp", "--dport", "51820", "-j", "DROP"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    t0 = time.monotonic()
    recovered = None
    state_changes = []
    while time.monotonic() - t0 <= 45.0 and recovered is None:
        pm.sync_aims(apply_aim)
        up = _ping_ok(ns_c, MESH_S)
        for t in pm.take_transitions():
            if t["from"] != t["to"]:
                state_changes.append((t["from"], t["to"], t["kind"]))
        pm.tick()
        if up and (time.monotonic() - t0) > 2.0:
            recovered = time.monotonic() - t0
        time.sleep(0.5)
    assert recovered is not None, "mesh never recovered after the drop"
    assert recovered <= 40.0, \
        "R0 bound broken: fallback took %.1f s (> 40 s)" % recovered
    assert state_changes == [(LAN_DIRECT, PUBLIC_DIRECT, "demote")], (
        "R0 requires EXACTLY ONE forced transition LAN->next rung, got %r"
        % (state_changes,))
    st = pm.state_snapshot()["s"]
    assert st["state"] == PUBLIC_DIRECT
    assert st["aim_endpoint"] == "%s:%s" % (WAN_S, PORT)

    # -- Phase 3: settled on the fallback leg; NO oscillation -----------
    extra = []
    deadline = time.monotonic() + 12.0
    while time.monotonic() < deadline:
        pm.sync_aims(apply_aim)
        assert _ping_ok(ns_c, MESH_S), "fallback leg flapped"
        for t in pm.take_transitions():
            if t["from"] != t["to"]:
                extra.append((t["from"], t["to"], t["kind"]))
        pm.tick()
        time.sleep(1.0)
    assert extra == [], "oscillation after fallback: %r" % (extra,)
    assert pm.state_snapshot()["s"]["state"] == PUBLIC_DIRECT
    # cleanup is in the fixture teardown (namespace delete drops rules)
