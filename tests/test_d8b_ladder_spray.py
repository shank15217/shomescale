"""D8b unit pins — birthday spray wired into the PathManager ladder.

Stage B (card t_4dc4388a): the ladder DECIDES a DIRECT_WAN attempt wants a
spray (bounded config, AC2), the sender claims/claims-back through the
pure API, a PONG hit only ever re-aims the attempt, and a spray can never
fake a direct claim — promotion remains 100% WireGuard handshake evidence
(AC4's ladder-side guarantee). The netns AC1/AC4 physics live in
tests/test_netns_d13_variance.py; nothing here touches namespaces.
"""

import base64
import hashlib
import socket
import threading
import time

import client_path
import client_punch
from shomescale_auth import x25519_pub
from tests.test_nat_path import PUB, REL_EP, WAN_EP, Clock, FakeWG, ctx


def _kp(i):
    priv = hashlib.sha256(b"d8b-kp-%d" % i).digest()
    return (base64.b64encode(priv).decode(),
            base64.b64encode(x25519_pub(priv)).decode())


PRIV_A, PUB_A = _kp(1)
PRIV_B, PUB_B = _kp(2)

CANDS = [WAN_EP, "71.1.1.1:50001", "71.1.1.1:50002", "71.1.1.1:50003"]


def _sprayed_pm(wg, clock, spray, cands=None):
    pm = client_path.PathManager(runner=wg.runner, clock=clock, wall=clock,
                                 spray=spray)
    payload = dict(ctx()[0])
    if "cands" in (cands or {}):
        payload["observed_candidates"] = cands["cands"]
    pm.sync(pm.peer_contexts([payload], my_nat="eim"))
    pm.take_transitions()
    return pm


def _to_direct_attempt(wg, clock, pm):
    """Tick until the machine has started its DIRECT_WAN attempt."""
    for _ in range(10):
        clock.advance(120.0)
        # relay alive, direct dead: the machine settles on DERP and then
        # starts its upward attempt.
        tnp_feed(wg, clock, pm, {REL_EP})
        pm.tick()
        if pm.aims().get("b") == WAN_EP:
            return True
    return False


def tnp_feed(wg, clock, pm, alive):
    aim = pm.aims().get("b")
    wg.endpoint[PUB] = aim
    if aim in alive:
        wg.handshake[PUB] = int(clock.t)
        rx = wg.transfer.get(PUB, (0, 0))[0] + 37
        wg.transfer[PUB] = (rx, rx)


# --------------------------------------------------------------------- AC2
class TestSprayConfigBounds:
    def test_disabled_or_absent_is_none(self):
        assert client_path.spray_config(None) is None
        assert client_path.spray_config({}) is None
        assert client_path.spray_config({"enabled": False}) is None
        assert client_path.spray_config("nonsense") is None

    def test_every_knob_is_hard_clamped(self):
        cfg = client_path.spray_config({
            "enabled": True, "budget": 99999, "rate_pps": 10000.0,
            "max_peers": 1000})
        assert cfg["budget"] == client_path.SPRAY_PACKET_CAP
        assert cfg["rate"] == client_path.SPRAY_RATE_MAX
        assert cfg["max_peers"] == client_path.SPRAY_PEERS_MAX

    def test_garbage_falls_back_to_defaults(self):
        cfg = client_path.spray_config({"enabled": True,
                                        "budget": "lots", "rate_pps": "?"})
        assert cfg["budget"] == client_path.SPRAY_DEFAULT_BUDGET
        assert cfg["rate"] == client_path.SPRAY_DEFAULT_RATE
        assert cfg["max_peers"] == 8


# ------------------------------------------------------------------ ladder
class TestLadderSprayWiring:
    SPRAY = {"enabled": True, "budget": 3, "rate_pps": 50}

    def _settle(self, spray=SPRAY, cands=None):
        wg = FakeWG()
        clock = Clock()
        pm = _sprayed_pm(wg, clock, spray, cands or {"cands": CANDS})
        return wg, clock, pm

    def test_direct_attempt_marks_spray_due(self):
        wg, clock, pm = self._settle()
        assert _to_direct_attempt(wg, clock, pm)
        reqs = pm.spray_requests()
        assert set(reqs) == {"b"}
        req = reqs["b"]
        assert req["host"] == "71.1.1.1"
        # AC2: bounded — never more than the configured budget
        assert len(req["ports"]) <= 3 and req["budget"] <= 3
        assert req["ports"][0] == int(WAN_EP.rsplit(":", 1)[1])  # observed first
        # claim is consuming (no double-claim by two senders)
        assert pm.claim_spray("b") is not None
        assert pm.spray_requests() == {}
        assert pm.claim_spray("b") is None

    def test_no_spray_when_feature_off(self):
        wg, clock, pm = self._settle(spray=None)
        assert _to_direct_attempt(wg, clock, pm)
        assert pm.spray_requests() == {}

    def test_no_spray_without_direct_wan_rung(self):
        """The spray only ever rides a DIRECT_WAN attempt; a peer with no
        observed endpoint has no attempt to spray for."""
        wg = FakeWG()
        clock = Clock()
        pm = client_path.PathManager(runner=wg.runner, clock=clock,
                                     wall=clock, spray=self.SPRAY)
        payload = dict(ctx()[0])
        payload.pop("observed_endpoint")
        pm.sync(pm.peer_contexts([payload], my_nat="eim"))
        for _ in range(6):
            clock.advance(120.0)
            tnp_feed(wg, clock, pm, {REL_EP})
            pm.tick()
        assert pm.spray_requests() == {}

    def test_wire_compat_single_candidate_request(self):
        """Without a control-plane candidate set the request degrades to
        exactly [observed_endpoint] (D8a wire-compat), still bounded."""
        wg, clock, pm = self._settle(cands={"cands": None})
        assert _to_direct_attempt(wg, clock, pm)
        req = pm.spray_requests()["b"]
        assert req["ports"] == [int(WAN_EP.rsplit(":", 1)[1])]

    def test_punch_hit_reaims_but_never_fakes_direct(self):
        """THE AC4 guarantee at ladder level: a (even spurious) punch hit
        only moves the AIM. With no WireGuard handshake the peer collapses
        back to the relay rung and stays classified relay."""
        wg, clock, pm = self._settle()
        assert _to_direct_attempt(wg, clock, pm)
        assert pm.claim_spray("b") is not None
        assert pm.punch_hit("b", "71.1.1.1:50002") is True
        assert pm.aims()["b"] == "71.1.1.1:50002"     # aim moved
        # direct stays dead: the punch was a lie. Drive demote + collapse.
        for _ in range(12):
            clock.advance(120.0)
            tnp_feed(wg, clock, pm, {REL_EP})
            pm.tick()
        assert pm.state_snapshot()["b"]["state"] != client_path.DIRECT_WAN
        # R10 honesty: the rung it collapses back to is the peer's PUBLIC
        # endpoint — labelled direct because it IS direct. The AC4
        # guarantee is that the PUNCHED endpoint never becomes the
        # settled path without a WireGuard handshake:
        assert pm.state_snapshot()["b"]["state"] == client_path.PUBLIC_DIRECT
        assert pm.aims()["b"] != "71.1.1.1:50002"
        # the stale override never survives the collapse (a fresh attempt
        # may be due/running again, but with no punch endpoint)
        assert pm.state_snapshot()["b"]["spray"]["punch_endpoint"] is None

    def test_punch_hit_rejects_when_not_running(self):
        wg, clock, pm = self._settle()
        assert pm.punch_hit("b", "71.1.1.1:1") is False     # not even due
        assert _to_direct_attempt(wg, clock, pm)
        assert pm.punch_hit("b", "71.1.1.1:1") is False     # due, not claimed
        assert pm.claim_spray("b") is not None
        assert pm.punch_hit("b", "no-port") is False        # malformed
        assert pm.punch_hit("ghost", "71.1.1.1:1") is False  # unknown peer
        assert pm.punch_hit("b", "71.1.1.1:2") is True

    def test_symmetric_peer_never_sprays(self):
        """AC4's first half: a peer whose NAT is not EIM never gets a
        DIRECT_WAN rung, so a spray can never be due (and cannot claim a
        false direct)."""
        wg = FakeWG()
        clock = Clock()
        pm = client_path.PathManager(runner=wg.runner, clock=clock,
                                     wall=clock, spray=self.SPRAY)
        payload = dict(ctx()[0])
        payload["nat_type"] = "symmetric"
        pm.sync(pm.peer_contexts([payload], my_nat="eim"))
        assert pm.aims() == {"b": REL_EP}
        for _ in range(10):
            clock.advance(120.0)
            tnp_feed(wg, clock, pm, {REL_EP})
            pm.tick()
        assert pm.spray_requests() == {}
        # R10: the single rung from the directory endpoint is PUBLIC_DIRECT
        assert pm.state_snapshot()["b"]["ladder"] == [client_path.PUBLIC_DIRECT]

    def test_snapshot_exposes_spray_state(self):
        wg, clock, pm = self._settle()
        assert _to_direct_attempt(wg, clock, pm)
        assert pm.state_snapshot()["b"]["spray"] == {
            "state": "due", "punch_endpoint": None, "packets": None}
        pm.claim_spray("b")
        assert pm.state_snapshot()["b"]["spray"]["state"] == "running"
        pm.punch_hit("b", "71.1.1.1:50002")
        assert pm.state_snapshot()["b"]["spray"] == {
            "state": "done", "punch_endpoint": "71.1.1.1:50002",
            "packets": None}


# ------------------------------------------------------------------ sender
class _FakePM:
    """Minimal duck-type of the PathManager spray API."""

    def __init__(self, requests, max_peers=2):
        self._requests = dict(requests)
        self.spray = {"max_peers": max_peers}
        self.claims = []
        self.hits = []
        self.finished = []

    def spray_requests(self):
        return dict(self._requests)

    def claim_spray(self, name):
        if name not in self._requests:
            return None
        self.claims.append(name)
        return self._requests.pop(name)

    def punch_hit(self, name, endpoint):
        self.hits.append((name, endpoint))
        return True

    def spray_finished(self, name, packets=None):
        self.finished.append((name, packets))
        return True


class _LoopSock:
    """UDP loopback socket pair helper: attacker socket + reflector."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]


def _drain(pm, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pm.hits or pm.finished:
            return True
        time.sleep(0.05)
    return False


class TestSprayRunner:
    def _runner(self, pm, peer_port, sock_holder):
        def factory(priv, pub, peer_pub, host, *, budget, rate):
            p = client_punch.Puncher(priv, pub, peer_pub, host,
                                     budget=budget, rate=rate)
            sock_holder.append(p)
            return p
        runner = client_punch.SprayRunner(pm, PRIV_A, PUB_A,
                                          lambda name: PUB_B,
                                          puncher_factory=factory, poll=0.1)
        _ = peer_port
        return runner

    def test_exhaustion_reports_finished(self):
        # nobody answers: budget 2 at 20 pps -> finished within ~2s
        target = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        target.bind(("127.0.0.1", 0))
        port = target.getsockname()[1]
        pm = _FakePM({"b": {"host": "127.0.0.1",
                            "ports": [port, port], "budget": 2,
                            "rate": 20.0}})
        made = []
        runner = self._runner(pm, port, made)
        runner.start()
        assert _drain(pm)
        runner.stop()
        assert pm.finished and pm.finished[0][0] == "b"
        assert pm.finished[0][1] == 2          # exactly the budget, AC2
        assert made and made[0].stats["sent"] == 2
        target.close()

    def test_reflection_and_hit_reported_back(self):
        # The peer-side reflector answers the spray with valid PONGs, so
        # the runner must report punch_hit at the PONG's source tuple.
        reflect_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        reflect_sock.bind(("127.0.0.1", 0))
        rport = reflect_sock.getsockname()[1]
        reflect = client_punch.Puncher(PRIV_B, PUB_B, PUB_A, "127.0.0.1",
                                       budget=64, rate=1000.0,
                                       sock=reflect_sock)

        def reflect_loop(stop):
            while not stop.is_set():
                reflect.listen_once(timeout=0.1)
        stop = threading.Event()
        t = threading.Thread(target=reflect_loop, args=(stop,), daemon=True)
        t.start()

        pm = _FakePM({"b": {"host": "127.0.0.1",
                            "ports": [rport, rport + 1], "budget": 2,
                            "rate": 50.0}})
        made = []
        runner = self._runner(pm, rport, made)
        runner.start()
        assert _drain(pm), pm
        runner.stop()
        stop.set()
        assert pm.hits and pm.hits[0][0] == "b"
        # the hit endpoint is the reflector's port — where WG should re-aim
        assert pm.hits[0][1] == "127.0.0.1:%d" % rport
        reflect_sock.close()
        target_hits = reflect.stats["rx_ping"]
        assert target_hits >= 1

    def test_peer_without_pubkey_finishes_immediately(self):
        pm = _FakePM({"ghost": {"host": "127.0.0.1", "ports": [1],
                                "budget": 1, "rate": 10.0}})
        runner = client_punch.SprayRunner(pm, PRIV_A, PUB_A,
                                          lambda name: None, poll=0.05)
        runner.start()
        assert _drain(pm)
        runner.stop()
        assert pm.finished and pm.finished[0] == ("ghost", 0)
