"""R10-FOLLOWUP-RELAYC: the TLS relay (RELAY_TLS materialized, v1.1.x).

Five layers, all in-process (TLS handshakes are local, so the suite is
fast without netns):

1. Transport truth — a TLS-configured ``RelayServer`` actually
   terminates TLS (the pre-card dead path: ``_ssl_ctx`` was built and
   never used); client/server TLS mismatches refuse on BOTH sides; the
   long-lived client reader is blocking (no connect-timeout flapping).
2. ``RelayCControlPlane`` units — capability gate, lazy pair allocation,
   off-pair deny, instant-disconnect revoke, prune, persist + re-push.
3. ``RelayCBridge`` end-to-end over TLS — two fake WG kernels exchange
   ciphertext through relay+CP+bridges; SPKI pin enforced fail-closed;
   ladder candidates vanish on revocation.
4. ``RelayCService`` resolution — netmap > config > cache, garbage
   refused, persistence, inert-until-configured.
5. Wire level — ``ServerHarness`` hello capability marking, get_peers
   ``relay_tls_alloc`` projection, netmap ``relay_tls`` endpoint+pin,
   admin revoke teardown.
"""

import base64
import os
import socket
import sys
import time
import unittest.mock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shomescale_auth as auth
import shomescale_relay as relay
import shomescale_relayc_cp as cpmod
import shomescale_transport as transport
import client_relayc as relayc
import server as server_mod
from test_auth import ServerHarness, fake_generate_keypair


@pytest.fixture(scope="module")
def tls_material(tmp_path_factory):
    """Self-signed relay cert + the netmap-form pin the server publishes."""
    d = tmp_path_factory.mktemp("relayc-tls")
    cert = str(d / "relay.crt")
    key = str(d / "relay.key")
    transport.generate_self_signed(cert, key, ["relay.test"])
    der = base64.b64decode("".join(
        l for l in open(cert).read().splitlines()
        if "BEGIN" not in l and "END" not in l))
    return {"cert": cert, "key": key,
            "pin": "sha256/" + relay._spki_b64pin(der)}


@pytest.fixture()
def tls_relay(tls_material):
    relay_srv, cp = cpmod.colocated(host="127.0.0.1", port=0,
                                    tls_cert=tls_material["cert"],
                                    tls_key=tls_material["key"])
    relay_srv.start()
    yield relay_srv, cp
    try:
        relay_srv.stop()
    except Exception:
        pass


def _pub():
    return base64.b64encode(os.urandom(32)).decode()


def _hex(pub_b64):
    return base64.b64decode(pub_b64).hex()


# ---------------------------------------------------------------------------
# 1 — TLS termination is real now
# ---------------------------------------------------------------------------

class TestTlsTermination:
    def test_tls_server_speaks_tls(self, tls_relay, tls_material):
        srv, cp = tls_relay
        cp.mark_capable(_hex(_pub()))          # admission open for one
        c = relay.RelayClient(srv, tls=True,
                              pin_spki_sha256=tls_material["pin"])
        try:
            assert c.connected.wait(2.0)
            # reader must be BLOCKING post-handshake: the connect-phase
            # timeout surviving into the reader flapped idle conns.
            assert c.sock.gettimeout() is None
        finally:
            c.close()
        assert srv.stats.get("tls_handshake_failed", 0) == 0

    def test_plain_client_against_tls_server_refused(self, tls_relay):
        srv, _cp = tls_relay
        before = srv.stats.get("tls_handshake_failed", 0)
        with pytest.raises(OSError):
            relay.RelayClient(srv, tls=False, auto_connect=True)
        # the server counts the failed handshake in its accept loop AFTER
        # the client already observed the refusal — eventually-consistent,
        # never same-instant (py3.11 CI loses that race).
        deadline = time.time() + 2.0
        while (time.time() < deadline
               and srv.stats.get("tls_handshake_failed", 0) < before + 1):
            time.sleep(0.05)
        assert srv.stats.get("tls_handshake_failed", 0) == before + 1

    def test_tls_client_against_plain_server_refused(self, tmp_path):
        plain = relay.RelayServer(host="127.0.0.1", port=0)
        plain.start()
        try:
            with pytest.raises(OSError):
                relay.RelayClient(plain, tls=True, timeout=3.0)
        finally:
            plain.stop()

    def test_pin_mismatch_refused(self, tls_relay):
        srv, _cp = tls_relay
        with pytest.raises(ConnectionError):
            relay.RelayClient(srv, tls=True,
                              pin_spki_sha256="sha256/" + "A" * 44)


# ---------------------------------------------------------------------------
# 2 — control plane units
# ---------------------------------------------------------------------------

class TestControlPlane:
    def test_capability_gated_lazy_and_off_pair(self, tls_relay):
        srv, cp = tls_relay
        a, b, c = os.urandom(32), os.urandom(32), os.urandom(32)
        assert cp.ensure_allocation(a.hex(), b.hex()) is None
        cp.mark_capable(a.hex())
        assert cp.ensure_allocation(a.hex(), b.hex()) is None
        cp.mark_capable(b.hex())
        alloc = cp.ensure_allocation(a.hex(), b.hex())
        assert alloc is not None
        assert cp.ensure_allocation(b.hex(), a.hex()) == alloc  # unordered
        assert cp.ensure_allocation(a.hex(), c.hex()) is None   # c not capable
        assert cp.ensure_allocation(a.hex(), a.hex()) is None   # no self-pair
        assert cp.ensure_allocation("nothex", b.hex()) is None
        # the grant exists on the relay and the pair is exact
        assert cp.stats()["relay_tls_allocations"] >= 1

    def test_revocation_disconnects_and_refuses_future(self, tls_relay,
                                                       tls_material):
        srv, cp = tls_relay
        a, b = _pub(), _pub()
        cp.mark_capable(_hex(a))
        cp.mark_capable(_hex(b))
        assert cp.ensure_allocation(_hex(a), _hex(b)) is not None
        # wire identity is the base64 pubkey string — what the bridge
        # sends (config pubkey), what register_key stored.
        ca = relay.RelayClient(srv, tls=True,
                               pin_spki_sha256=tls_material["pin"])
        ca.connect(cpmod.hex_to_id(_hex(a)))
        # registration is async behind ClientInfo; wait until the relay
        # actually holds the session (admitted), or the eviction check
        # races the handshake
        deadline = time.monotonic() + 3.0
        while srv.stats.get("admitted", 0) == 0 and \
                time.monotonic() < deadline:
            time.sleep(0.05)
        assert srv.stats.get("admitted", 0) >= 1
        evicted0 = srv.stats.get("revoked_evictions", 0)
        assert cp.drop_node(_hex(a)) >= 1
        # unregister_key is the relay's instant-disconnect revoke: the
        # live connection is counted as evicted NOW (before close()).
        deadline = time.monotonic() + 3.0
        while srv.stats.get("revoked_evictions", 0) <= evicted0 \
                and time.monotonic() < deadline:
            time.sleep(0.05)
        assert srv.stats.get("revoked_evictions", 0) > evicted0
        # future allocations involving the dropped node refuse until
        # it re-marks capability
        assert cp.ensure_allocation(_hex(a), _hex(b)) is None
        assert not cp.admit(cpmod.hex_to_id(_hex(a)), "10.0.0.1")
        ca.close()

    def test_prune_skips_on_none_and_drops_departed(self, tls_relay):
        srv, cp = tls_relay
        a, b = os.urandom(32), os.urandom(32)
        cp.mark_capable(a.hex())
        cp.mark_capable(b.hex())
        cp.ensure_allocation(a.hex(), b.hex())
        assert cp.prune(None) == 0            # store down: NEVER prune
        assert cp.prune({a.hex()}) >= 1       # b departed
        assert cp.allocation_for_pair(a.hex(), b.hex()) is None
        assert not cp.is_capable(b.hex())

    def test_state_persist_and_repush(self, tmp_path, tls_material):
        state = str(tmp_path / "relayc.json")
        srv1, cp1 = cpmod.colocated(host="127.0.0.1", port=0,
                                    tls_cert=tls_material["cert"],
                                    tls_key=tls_material["key"],
                                    cp_state_path=state)
        srv1.start()
        try:
            a, b = os.urandom(32), os.urandom(32)
            cp1.mark_capable(a.hex(), uuid="u-a")
            cp1.mark_capable(b.hex(), uuid="u-b")
            alloc = cp1.ensure_allocation(a.hex(), b.hex())
            assert alloc is not None
        finally:
            srv1.stop()
        # fresh relay (empty registration), reloaded CP re-pushes
        srv2, cp2 = cpmod.colocated(host="127.0.0.1", port=0,
                                    tls_cert=tls_material["cert"],
                                    tls_key=tls_material["key"],
                                    cp_state_path=state)
        srv2.start()
        try:
            assert cp2.is_capable(a.hex()) and cp2.is_capable(b.hex())
            assert cp2.ensure_allocation(a.hex(), b.hex()) == alloc
            # and the re-pushed grant really lives on the NEW relay
            assert cp2.admit(cpmod.hex_to_id(a.hex()), "10.0.0.1") \
                and cp2.admit(cpmod.hex_to_id(b.hex()), "10.0.0.2")
        finally:
            srv2.stop()


# ---------------------------------------------------------------------------
# 3 — bridge E2E over TLS
# ---------------------------------------------------------------------------

def _exchange(tls_relay, tls_material):
    """Two bridges + two fake WG kernels through the TLS relay. Returns
    (a_pub, b_pub, brA, brB, wgA, wgB) with the first exchange done."""
    srv, cp = tls_relay
    a_pub, b_pub = _pub(), _pub()
    cp.mark_capable(_hex(a_pub))
    cp.mark_capable(_hex(b_pub))
    cp.ensure_allocation(_hex(a_pub), _hex(b_pub))
    ep = "%s:%d" % (srv.host, srv.port)
    brA = relayc.RelayCBridge(ep, a_pub, pin=tls_material["pin"])
    brB = relayc.RelayCBridge(ep, b_pub, pin=tls_material["pin"])
    brA.sync_peers([{"pubkey": b_pub, "relay_tls_alloc": True, "name": "b"}])
    brB.sync_peers([{"pubkey": a_pub, "relay_tls_alloc": True, "name": "a"}])
    return srv, cp, a_pub, b_pub, brA, brB


class TestBridgeE2E:
    def test_bidirectional_exchange_and_candidates(self, tls_relay,
                                                   tls_material):
        _srv, _cp, a_pub, b_pub, brA, brB = _exchange(tls_relay,
                                                      tls_material)
        try:
            assert list(brA.ladder_endpoints()) == [b_pub]
            assert list(brB.ladder_endpoints()) == [a_pub]
            a_port = int(brA.ladder_endpoints()[b_pub].rsplit(":", 1)[1])
            b_port = int(brB.ladder_endpoints()[a_pub].rsplit(":", 1)[1])
            wgA = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            wgB = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # WG reality: each kernel must SEND to its injection port
            # before return traffic has a local address (handshake
            # initiation does exactly this); retransmission covers the
            # first crossing, same as the UDP relay's shim.
            wgB.sendto(b"kick", ("127.0.0.1", b_port))
            time.sleep(0.4)
            wgA.sendto(b"pkg-1", ("127.0.0.1", a_port))
            wgB.settimeout(4)
            assert wgB.recvfrom(2048)[0] == b"pkg-1"
            wgB.sendto(b"reply", ("127.0.0.1", b_port))
            wgA.settimeout(4)
            assert wgA.recvfrom(2048)[0] == b"reply"
            assert _srv.stats.get("forwarded", 0) >= 3
        finally:
            brA.close()
            brB.close()

    def test_unprovisioned_peer_gets_no_candidate(self, tls_relay,
                                                  tls_material):
        _srv, _cp, _a, _b, brA, brB = _exchange(tls_relay, tls_material)
        try:
            c_pub = _pub()
            brA.sync_peers([{"pubkey": c_pub, "name": "c"}])  # no alloc flag
            assert c_pub not in brA.ladder_endpoints()
        finally:
            brA.close()
            brB.close()

    def test_revoke_empties_ladder_and_stays_down(self, tls_relay,
                                                  tls_material):
        _srv, cp, a_pub, b_pub, brA, brB = _exchange(tls_relay, tls_material)
        try:
            assert cp.drop_node(_hex(a_pub)) >= 1
            deadline = time.monotonic() + 4.0
            while brA.stats()["relayc_connected"] and \
                    time.monotonic() < deadline:
                time.sleep(0.1)
            assert brA.stats()["relayc_connected"] == 0
            # auto-reconnect is refused admission (no capability) and
            # must not flap the ladder back up
            time.sleep(0.5)
            assert brA.ladder_endpoints() == {}
        finally:
            brA.close()
            brB.close()

    def test_bad_pin_never_bridges(self, tls_relay, tls_material):
        srv, _cp = tls_relay
        with pytest.raises(ConnectionError):
            relayc.RelayCBridge("%s:%d" % (srv.host, srv.port), _pub(),
                                pin="sha256/" + "B" * 44)


# ---------------------------------------------------------------------------
# 4 — service resolution ladder (netmap > config > cache)
# ---------------------------------------------------------------------------

class TestServiceResolution:
    def _svc(self, tmp_path, config, factory=None):
        return relayc.RelayCService(
            config, str(tmp_path / "relayc-cache.json"),
            bridge_factory=factory or (lambda c, e, p: ("BRIDGE", e, p)))

    def test_inert_without_anything(self, tmp_path):
        svc = self._svc(tmp_path, {"pubkey": _pub()})
        assert svc.active is False and svc.ladder_endpoints() == {}

    def test_netmap_endpoint_wins_and_caches(self, tmp_path):
        svc = self._svc(tmp_path, {"pubkey": _pub()})
        svc.observe_netmap({"endpoint": "relay.example:443",
                            "pin": "sha256/" + "C" * 44})
        assert svc.bridge == ("BRIDGE", "relay.example:443",
                              "sha256/" + "C" * 44)
        assert svc.active is True
        # cache written; fresh service (no netmap yet) resolves from it
        svc2 = self._svc(tmp_path, {"pubkey": _pub()})
        svc2._refresh()
        assert svc2.endpoint == "relay.example:443"

    def test_garbage_refused_at_every_hop(self, tmp_path):
        svc = self._svc(tmp_path, {"pubkey": _pub()})
        svc.observe_netmap({"endpoint": "bad endpoint!!"})
        assert svc.active is False
        svc.observe_netmap({"endpoint": "ok.example:443",
                            "pin": "not-a-pin"})
        assert svc.active is False            # garbage pin poisons field
        svc.observe_netmap("a string is not a field")
        assert svc.active is False

    def test_config_override_format(self, tmp_path):
        # config.relay_tls follows the relay_b convention: a dict
        # {"endpoint": ..., "pin": ...}; strings are refused, not guessed
        svc = self._svc(tmp_path, {"pubkey": _pub(),
                                   "relay_tls": {"endpoint":
                                                 "cfg.example:8443"}})
        svc._refresh()
        assert svc.endpoint == "cfg.example:8443"
        bad = self._svc(tmp_path / "b", {"pubkey": _pub(),
                                         "relay_tls": "cfg.example:8443"})
        assert bad.active is False
        # netmap still outranks config
        svc.observe_netmap({"endpoint": "net.example:443"})
        assert svc.endpoint == "net.example:443"


# ---------------------------------------------------------------------------
# 5 — wire level: hello capability, projection, revoke
# ---------------------------------------------------------------------------

class TestServerWire:
    def setup_method(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.relay_obj = None
        self.admin_id, self.secret = self.srv.admins.create(
            "revoke-op", [auth.SCOPE_KEYS_REVOKE])

    def teardown_method(self):
        server_mod.set_relayc_control_plane(None)
        server_mod.set_relay_tls_advertise(None)
        if self.relay_obj is not None:
            try:
                self.relay_obj.stop()
            except Exception:
                pass
        self.srv.stop()
        self._patcher.stop()

    def _wire_cp(self):
        relay_srv, cp = cpmod.colocated()
        relay_srv.start()
        self.relay_obj = relay_srv
        server_mod.set_relayc_control_plane(cp)
        return relay_srv, cp

    def _node(self, name, tls_capable=True):
        resp = self.srv.register(name)
        uid, priv = resp["uuid"], resp["privkey"]
        hello = {"action": "hello", "port": 51820}
        if tls_capable:
            hello["relay_tls"] = True
        assert self.srv.peer(dict(hello), uid, priv)["status"] == "ok"
        pub_b64 = self.srv.store.keys.get_keypair(uid)[1]
        return uid, priv, pub_b64

    def test_hello_marks_capability_and_projection_appears(self):
        _srv, cp = self._wire_cp()
        ua, pa, ga = self._node("tc-a")
        resp = self.srv.register("plain-x")
        ux, px = resp["uuid"], resp["privkey"]
        self.srv.peer({"action": "hello", "port": 51820}, ux, px)
        peers = self.srv.peer({"action": "get_peers"}, ua, pa)["peers"]
        assert all("relay_tls_alloc" not in p for p in peers)  # x not capable
        ub, pb, gb = self._node("tc-b")
        peers = self.srv.peer({"action": "get_peers"}, ua, pa)["peers"]
        by_name = {p["name"]: p for p in peers}
        assert by_name["tc-b"].get("relay_tls_alloc") is True
        assert "relay_tls_alloc" not in by_name["plain-x"]
        # plain-x never claimed capability: no allocation minted for it
        assert not cp.is_capable(base64.b64decode(
            self.srv.store.keys.get_keypair(ux)[1]).hex())

    def test_netmap_carries_endpoint_and_pin(self):
        _srv, _cp = self._wire_cp()
        server_mod.set_relay_tls_advertise("relay.example.net:443",
                                           "sha256/" + "D" * 44)
        ua, pa, _g = self._node("tn-a")
        resp = self.srv.peer({"action": "get_peers"}, ua, pa)
        assert resp["relay_tls"] == {"endpoint": "relay.example.net:443",
                                     "pin": "sha256/" + "D" * 44}

    def test_admin_revoke_drops_allocations(self):
        _srv, cp = self._wire_cp()
        ua, pa, ga = self._node("rv-a")
        ub, pb, gb = self._node("rv-b")
        self.srv.peer({"action": "get_peers"}, ua, pa)   # lazy alloc
        assert cp.allocation_for_pair(base64.b64decode(ga).hex(),
                                      base64.b64decode(gb).hex()) is not None
        r = self.srv.admin({"action": "revoke", "peer": "rv-a"},
                           self.admin_id, self.secret)
        assert r["status"] == "ok"
        assert cp.allocation_for_pair(base64.b64decode(ga).hex(),
                                      base64.b64decode(gb).hex()) is None
        assert not cp.is_capable(base64.b64decode(ga).hex())


# ---------------------------------------------------------------------------
# 6 — startup validation (fail-loud before any socket)
# ---------------------------------------------------------------------------

class TestStartupValidation:
    def test_missing_material_refused(self, tmp_path):
        with pytest.raises(ValueError):
            server_mod.start_relay_tls("127.0.0.1", 0)
        with pytest.raises(ValueError):
            server_mod.start_relay_tls("127.0.0.1", 0,
                                       cert_path=str(tmp_path / "nope.crt"),
                                       key_path=str(tmp_path / "nope.key"))

    def test_wildcard_needs_advertise(self, tls_material, tmp_path):
        with pytest.raises(ValueError):
            server_mod.start_relay_tls("0.0.0.0", 44311,
                                       cert_path=tls_material["cert"],
                                       key_path=tls_material["key"])

    def test_advertise_and_pin_validated(self):
        with pytest.raises(ValueError):
            server_mod.set_relay_tls_advertise("bad host!!")
        with pytest.raises(ValueError):
            server_mod.set_relay_tls_advertise("ok:1", pin="trust-me")
        server_mod.set_relay_tls_advertise(None)   # teardown-safe reset

    def test_start_binds_advertises_and_stops(self, tls_material):
        r, cp = server_mod.start_relay_tls(
            "127.0.0.1", 0, cert_path=tls_material["cert"],
            key_path=tls_material["key"])
        try:
            assert server_mod._RELAY_TLS_ADVERTISE.startswith("127.0.0.1:")
            assert server_mod._RELAY_TLS_PIN == tls_material["pin"]
        finally:
            r.stop()
            server_mod.set_relayc_control_plane(None)
            server_mod.set_relay_tls_advertise(None)
