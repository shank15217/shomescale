"""shomescale S4 tests: passive observer, store attribution, server actions."""

import base64
import os
import socket
import sys
import threading
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_nat
import server
from shomescale_nat_observer import (ObservationLedger, PassiveObserver,
                                     parse_wg_initiation)
from shomescale_store import PeersStore
from shomescale_protocol import send_json, recv_json

sys.path.insert(0, os.path.dirname(__file__))

import shomescale_auth as auth
from test_auth import ServerHarness, fake_generate_keypair


def wg_key(seed):
    """Canonical 32-byte base64 pubkey (WG keys always canonical-encode)."""
    return base64.b64encode((seed.encode() * 32)[:32]).decode()


def wg_initiation(pubkey_b64, msg_type=1, length=60):
    body = base64.b64decode(pubkey_b64)
    pkt = bytes([msg_type]) + b"\x00" * 4 + body + b"\xab" * (length - 37)
    return pkt


# ---------------------------------------------------------------------------
# WireGuard message attribution
# ---------------------------------------------------------------------------

class TestParseWg:
    def test_initiation_yields_sender_key(self):
        pkt = wg_initiation(client_nat.BEACON_PUBKEY)
        t, pk = parse_wg_initiation(pkt)
        assert t == 1
        assert pk == client_nat.BEACON_PUBKEY

    def test_rekey_yields_sender_key(self):
        k = wg_key("q")
        pkt = wg_initiation(k, msg_type=2)
        t, pk = parse_wg_initiation(pkt)
        assert t == 2 and pk == k

    def test_transport_has_no_sender(self):
        pkt = bytes([4]) + b"\x00" * 4 + b"\x22" * 32 + b"\x00" * 48
        t, pk = parse_wg_initiation(pkt)
        assert t == 4 and pk is None

    def test_short_or_garbage(self):
        assert parse_wg_initiation(b"")[1] is None
        assert parse_wg_initiation(b"\x01short")[1] is None
        assert parse_wg_initiation(bytes([99]) + b"\x00" * 60) == (None, None)


class TestLedger:
    def test_records_and_attributes(self):
        clock = {"t": 1000.0}
        led = ObservationLedger(now=lambda: clock["t"], ttl=100.0)
        k = wg_key("a")
        pkt = wg_initiation(k)
        assert led.observe(pkt, ("203.0.113.9", 51000)) == k
        snap = led.fresh()
        assert snap[k]["observed"] == "203.0.113.9:51000"

    def test_remap_updates_last_seen_and_replaces(self):
        clock = {"t": 1000.0}
        led = ObservationLedger(now=lambda: clock["t"], ttl=100.0)
        k = wg_key("b")
        pkt = wg_initiation(k)
        led.observe(pkt, ("203.0.113.9", 51000))
        clock["t"] = 1030.0
        led.observe(pkt, ("203.0.113.9", 51555))
        e = led.fresh()[k]
        assert e["observed"] == "203.0.113.9:51555"
        assert e["hits"] == 2

    def test_ttl_expiry(self):
        clock = {"t": 1000.0}
        led = ObservationLedger(now=lambda: clock["t"], ttl=100.0)
        led.observe(wg_initiation(wg_key("c")), ("1.2.3.4", 1))
        clock["t"] = 1200.0
        assert led.fresh() == {}

    def test_garbage_counted_not_recorded(self):
        led = ObservationLedger()
        assert led.observe(b"\xff" * 90, ("1.2.3.4", 5)) is None
        assert led.observe(b"\x04" + b"\x00" * 90, ("1.2.3.4", 5)) is None
        snap = led.snapshot()
        assert snap["datagrams_seen"] == 2
        assert snap["datagrams_unattributed"] == 2
        assert snap["entries"] == {}

    def test_bounded_entries(self):
        led = ObservationLedger(max_entries=2)
        keys = [wg_key("k%d" % i) for i in range(10)]
        for k in keys:
            led.observe(wg_initiation(k), ("1.2.3.4", 1))
        assert len(led.snapshot()["entries"]) <= 2


class TestPassiveObserverNeverReplies:
    def test_no_response_bytes_and_relayed_zero(self):
        led = ObservationLedger()
        # ephemeral port for the test
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        o = PassiveObserver(led, host="127.0.0.1", port=port)
        k = wg_key("d")
        o.start()
        try:
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.settimeout(1.0)
            c.sendto(wg_initiation(k), ("127.0.0.1", port))
            replied = True
            try:
                c.recvfrom(2048)
            except socket.timeout:
                replied = False
            c.close()
            assert not replied, "observer MUST never reply (beacon contract)"
            assert led.fresh()[k]["observed"].startswith("127.0.0.1:")
            snap = led.snapshot()
            assert snap["relayed_bytes"] == 0
            assert snap["bytes_seen"] >= 60
        finally:
            o.stop()


# ---------------------------------------------------------------------------
# Store: attribution, freshness distribution, path records, .254 reservation
# ---------------------------------------------------------------------------

def _store(tmp_path, keypairs=None):
    seq = iter(keypairs or [("pv%d" % i, "pu%d" % i) for i in range(64)])
    with unittest.mock.patch("shomescale_rotation.generate_keypair",
                             side_effect=lambda: next(seq)):
        # ACL path UNSET (security-train semantics): a configured-but-missing
        # acls.json fails closed (deny-all), unset falls back to allow-all.
        return PeersStore(str(tmp_path / "peers.json"), None)


class TestStoreS4:
    def test_record_observed_matches_pubkey(self, tmp_path):
        st = _store(tmp_path)
        ok, reg = st.register("node-a", "pub-A", "10.0.0.1:51820")
        # store.register generates its own pubkey; force ours:
        uid = reg["uuid"]
        st.peers[uid]["pubkey"] = "tunnelkeyA"
        assert st.record_observed("tunnelkeyA", "71.1.1.1:40001", ts=123.0) == uid
        assert st.peers[uid]["observed_endpoint"] == "71.1.1.1:40001"
        assert st.record_observed("nope", "1.1.1.1:1") is None

    def test_get_peers_distributes_fresh_only(self, tmp_path):
        st = _store(tmp_path)
        ok, a = st.register("node-a", "pk-a", "10.0.0.1:1")
        ok, b = st.register("node-b", "pk-b", "10.0.0.2:2")
        st.peers[b["uuid"]]["pubkey"] = "tunB"
        st.hello("node-b", "10.0.0.2:2", nat_type="eim")
        st.record_observed("tunB", "71.2.2.2:40002")
        peers = st.get_peers(source_name="node-a")
        pb = [p for p in peers if p["name"] == "node-b"][0]
        assert pb["nat_type"] == "eim"
        assert pb["observed_endpoint"] == "71.2.2.2:40002"
        # stale beacon must NOT be distributed (dead mapping)
        st.peers[b["uuid"]]["observed_last_seen"] = 0
        peers = st.get_peers(source_name="node-a")
        pb = [p for p in peers if p["name"] == "node-b"][0]
        assert pb["observed_endpoint"] is None

    def test_hello_validates_nat_type(self, tmp_path):
        st = _store(tmp_path)
        ok, a = st.register("node-a", "pk", "10.0.0.1:1")
        st.hello("node-a", "10.0.0.1:1", nat_type="bogus")
        assert "nat_type" not in st.peers[a["uuid"]]
        st.hello("node-a", "10.0.0.1:1", nat_type="edm")
        assert st.peers[a["uuid"]]["nat_type"] == "edm"

    def test_record_path_roundtrip(self, tmp_path):
        st = _store(tmp_path)
        ok, a = st.register("node-a", "pk", "10.0.0.1:1")
        paths = {"node-b": {"state": "relay",
                            "evidence": {"reason": "edm on peer side"}}}
        assert st.record_path(a["uuid"], paths)
        assert st.peers[a["uuid"]]["paths"]["node-b"]["state"] == "relay"
        assert not st.record_path("missing", {})

    def test_beacon_ip_never_allocated(self, tmp_path):
        st = _store(tmp_path)
        st.ip_counter = st._max_octet             # pool end == beacon octet
        ok, r = st.register("x1", "pk1", "10.0.0.1:1")
        # BEACON_MESH_IP sits at the pool end (host-range semantics from
        # security-train IP-pool validation): it is skipped and allocation
        # wraps to the pool start.
        assert r["internal_ip"] == "100.64.0.%d" % st._min_octet
        issued = set()
        from shomescale_store_pg import PoolExhaustedError
        for i in range(st._max_octet - st._min_octet + 5):
            # T10 typed exhaustion: register RAISES once the host pool is
            # full (the server maps it to the 409 pool_exhausted wire
            # error) — same contract on both store backends.
            try:
                ok, rr = st.register("sweep%d" % i, "pk%d" % i,
                                     "10.0.0.1:1")
            except PoolExhaustedError:
                break
            if ok:
                issued.add(rr["internal_ip"])
        assert client_nat.BEACON_MESH_IP not in issued


# ---------------------------------------------------------------------------
# Server handler: report_observed auth gate + report_path
# ---------------------------------------------------------------------------

def _call_handler(store, request, observer_token=None):
    a, b = socket.socketpair()
    t = threading.Thread(target=server.handle_client,
                         args=(a, ("127.0.0.1", 9), store),
                         kwargs={"observer_token": observer_token})
    t.start()
    try:
        send_json(b, request)
        resp = recv_json(b)
    finally:
        b.close()
        t.join(timeout=3)
    return resp


class TestServerS4Actions:
    """Wire-level S4 actions.

    Integration-train port: the observer keeps its OWN token gate (driven
    straight into handle_client over a socketpair); peer actions (hello,
    report_path) ride the shomescale-auth-v1 wg-keyproof envelope via
    ServerHarness — the pre-security raw request with a client-claimed
    name/uuid no longer exists.
    """

    def setup_method(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()

    def teardown_method(self):
        self.srv.stop()
        self._patcher.stop()

    def _register(self, name):
        resp = self.srv.register(name)
        assert resp["status"] == "ok"
        return resp["uuid"], resp["privkey"]

    def _peer(self, req, uuid, privkey):
        return self.srv.peer(dict(req, port=51820), uuid, privkey)

    def test_report_observed_requires_token(self, tmp_path):
        st = _store(tmp_path)
        r = _call_handler(st, {"action": "report_observed",
                               "observations": [{"pubkey": "k",
                                                 "observed": "1.1.1.1:1"}]})
        assert r["status"] == "error"
        r = _call_handler(st, {"action": "report_observed",
                               "observer_token": "wrong",
                               "observations": []}, observer_token="sekrit")
        assert r["status"] == "error"

    def test_report_observed_with_token_matches(self, tmp_path):
        st = _store(tmp_path)
        ok, reg = st.register("node-a", "pk", "10.0.0.1:1")
        uid = reg["uuid"]
        st.peers[uid]["pubkey"] = "tunX"
        r = _call_handler(st, {"action": "report_observed",
                               "observer_token": "sekrit",
                               "observations": [
                                   {"pubkey": "tunX", "observed": "71.9.9.9:44000"}]},
                          observer_token="sekrit")
        assert r == {"status": "ok", "matched": 1}
        assert st.peers[uid]["observed_endpoint"] == "71.9.9.9:44000"

    def test_report_path_requires_peer_auth(self):
        # The pre-security anonymous report_path is gone: fail closed.
        r = self.srv.raw({"action": "report_path",
                          "paths": {"node-b": {"state": "obs_direct"}}})
        assert r["status"] == "error"
        assert r["code"] == "auth_required"

    def test_report_path_stores(self):
        uid, priv = self._register("node-a")
        victim_uid, _ = self._register("node-v")
        # The client-claimed uuid is IGNORED: paths land on the
        # AUTHENTICATED identity, never on the uuid the payload points at.
        r = self._peer({"action": "report_path", "uuid": victim_uid,
                        "paths": {"node-b": {"state": "obs_direct"}}},
                       uid, priv)
        assert r["status"] == "ok"
        assert self.srv.store.peers[uid]["paths"]["node-b"]["state"] == \
            "obs_direct"
        assert "paths" not in self.srv.store.peers[victim_uid]

    def test_hello_accepts_nat_fields(self):
        uid, priv = self._register("node-a")
        r = self._peer({"action": "hello", "nat_type": "eim",
                        "observed_udp_endpoint": "71.5.5.5:45000"},
                       uid, priv)
        assert r["status"] == "ok"
        assert self.srv.store.peers[uid]["nat_type"] == "eim"
        assert self.srv.store.peers[uid]["observed_candidate"] == \
            "71.5.5.5:45000"

    def test_hello_observed_candidate_validated(self):
        # observed_candidate is informational but must never store raw
        # client input: non-canonical values are dropped (hello still ok),
        # canonical values are stored CANONICALISED (t_f7bba1a6/F-4).
        uid, priv = self._register("node-a")
        r = self._peer({"action": "hello",
                        "observed_udp_endpoint": "x:1\nEndpoint = evil"},
                       uid, priv)
        assert r["status"] == "ok"
        assert "observed_candidate" not in self.srv.store.peers[uid]
        r = self._peer({"action": "hello", "nat_type": "eim",
                        "observed_udp_endpoint": "71.5.5.5:45000"},
                       uid, priv)
        assert r["status"] == "ok"
        assert self.srv.store.peers[uid]["observed_candidate"] == \
            "71.5.5.5:45000"
