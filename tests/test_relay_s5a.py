"""shomescale S5a acceptance tests: relay map + framed relay (card t_8cf58e0d).

One test class per acceptance criterion from the S5a card body:

AC1  relay-map schema + validation (duplicate region IDs, missing/`none`
     IP handling, STUN-only regions can never be a home region).
AC2  golden file: a rendered 3-region map (tests/golden/, UPDATE_GOLDENS=1).
AC3  framed relay server on REAL sockets: two clients exchange a packet,
     PeerGone on disconnect, Restarting on SIGTERM (subprocess) with sane
     delay/budget, malformed frame length bounded (no attacker-sized
     allocation), token bucket throttles.
AC4  client-side selection: measure N relays, pick the home region, report
     it, and the D12 failover ORDER (node -> next node in region -> next
     region) asserted exactly, not just eventual success.
AC5  control plane over ServerHarness (real handle_client on a real
     socket): get_relay_map returns map + stored home region,
     report_home_region round-trips and is redistributed in get_peers.
AC6  relay never decrypts: no private key material in the relay process,
     and a relayed payload is byte-identical end to end.

All sockets are loopback-ephemeral (G4-clean); the only subprocess is the
relay CLI under SIGTERM, which starts, drains, and exits inside the test.
"""

import collections.abc
import json
import os
import random
import select
import signal
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import pytest
import shomescale_relay as relay
import shomescale_relaymap as relaymap
import server as server_mod
import shomescale_auth as auth
from golden_files import assert_golden
from test_auth import ServerHarness, fake_generate_keypair
import unittest.mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

RELAY_PRIV = "PRIVKEY-must-never-reach-the-relay-000000"
RELAY_PUB = "PUBKEY-visible-on-the-wire-1111111111111"


# ---------------------------------------------------------------------------
# AC1 — relay map schema + validation
# ---------------------------------------------------------------------------

class TestRelayMapSchema:
    def _region(self, rid, hostnames=("a.example",)):
        nodes = [relaymap.RelayNode(h, ipv4="192.0.2.%d" % (i + 10),
                                    ipv6="2001:db8::%x" % (i + 10))
                 for i, h in enumerate(hostnames)]
        return relaymap.RelayRegion(rid, "c%d" % rid, "Region %d" % rid,
                                    nodes=nodes)

    def test_duplicate_region_ids_rejected(self):
        with pytest.raises(relaymap.RelayMapError, match="duplicate region"):
            relaymap.RelayMap(regions=[self._region(1), self._region(1)],
                              use_builtin_default=False)

    def test_missing_ip_rejected_when_pinned_required(self):
        with pytest.raises(relaymap.RelayMapError, match="no pinned"):
            relaymap.RelayNode("naked.example").validate()

    def test_literal_none_ip_rejected_even_when_optional(self):
        # The classic renderer bug: a templated "none" reaching the map.
        node = relaymap.RelayNode("r.example", ipv4="none",
                                  ipv6="2001:db8::1")
        with pytest.raises(relaymap.RelayMapError, match="literal"):
            node.validate(require_pinned_ip=False)

    def test_non_literal_ip_rejected(self):
        node = relaymap.RelayNode("r.example", ipv4="relay.example.com")
        with pytest.raises(relaymap.RelayMapError, match="literal"):
            node.validate()

    def test_stun_only_region_cannot_be_home(self):
        rm = relaymap.default_relay_map()
        stun_region = next(rid for rid, r in rm.regions.items()
                           if r.is_stun_only())
        with pytest.raises(relaymap.RelayMapError, match="STUN-only"):
            rm.set_home_region(stun_region)
        assert rm.set_home_region(900) == 900

    def test_unknown_home_region_rejected(self):
        with pytest.raises(relaymap.RelayMapError, match="not in the map"):
            relaymap.default_relay_map().check_home_region(999)

    def test_port_semantics(self):
        assert relaymap.stun_port_semantics() == "minus1_disables"
        plain = relaymap.RelayNode("a", ipv4="192.0.2.1")
        assert plain.effective_stun_port() == relaymap.DEFAULT_STUN_PORT
        assert plain.effective_derp_port() == relaymap.DEFAULT_DERPPORT
        disabled = relaymap.RelayNode("b", ipv4="192.0.2.2",
                                      stun_port=relaymap.STUN_DISABLED)
        assert disabled.effective_stun_port() is None
        disabled.validate()  # -1 is legal

    def test_json_round_trip_preserves_every_field(self):
        rm = relaymap.default_relay_map()
        rm2 = relaymap.RelayMap.parse(rm.to_json())
        assert rm2.as_dict() == rm.as_dict()
        assert rm2.stun_port_semantics() == "minus1_disables"
        # STUN_DISABLED (-1) must survive the round trip, not collapse to 0.
        node = rm2.regions[900].nodes[1]
        assert node.stun_port == relaymap.STUN_DISABLED

    def test_operator_region_ids_reserved(self):
        rm = relaymap.default_relay_map()
        assert rm.is_operator_region(900) and rm.is_operator_region(999)
        assert not rm.is_operator_region(1)
        assert all(rm.is_operator_region(rid) for rid in rm.region_ids())
        assert rm.omit_default_regions is True  # private-only contract

    def test_region_nodes_keep_priority_order(self):
        region = self._region(900, ("first.example", "second.example"))
        assert region.tls_target().hostname == "first.example"
        assert [n.hostname for n in region.stun_targets()] == \
            ["first.example", "second.example"]


# ---------------------------------------------------------------------------
# AC2 — golden file: rendered 3-region map
# ---------------------------------------------------------------------------

def test_relay_map_three_region_golden():
    rm = relaymap.default_relay_map()
    assert len(rm.regions) == 3, "AC2 wants a 3-region rendered map"
    text = json.dumps(rm.as_dict(), indent=2, sort_keys=True) + "\n"
    assert_golden("relaymap-three-region", text)


# ---------------------------------------------------------------------------
# AC3 — framed relay server on real sockets
# ---------------------------------------------------------------------------

def _server(**kw):
    return relay.RelayServer(**kw).start()


class TestFramedRelay:
    def teardown_method(self):
        for c in getattr(self, "clients", []):
            try:
                c.close()
            except Exception:
                pass
        self.clients = []
        if getattr(self, "server", None) is not None:
            self.server.stop()
            self.server = None

    def _client(self, server, peer_id):
        c = relay.RelayClient(server)
        c.connect(peer_id)
        self.clients = getattr(self, "clients", []) + [c]
        return c

    @staticmethod
    def _close(c):
        c.close()

    def test_two_clients_exchange_a_packet(self):
        self.server = _server()
        self.clients = []
        a = self._client(self.server, RELAY_PUB)
        b = self._client(self.server, "pk-b")
        payload = os.urandom(1400)
        assert a.send("pk-b", payload) is True
        got = b.wait_payload(timeout=5)
        assert got == payload, "relay altered the opaque payload"
        assert b.last_from == RELAY_PUB
        # reverse direction works on the learned reverse path
        assert b.send(RELAY_PUB, b"ack") is True
        assert a.wait_payload(timeout=5) == b"ack"

    def test_peer_gone_emitted_on_disconnect(self):
        self.server = _server()
        self.clients = []
        a = self._client(self.server, "pk-a")
        b = self._client(self.server, "pk-b")
        a.send("pk-b", b"path-probe")   # establishes b -> a reverse path
        assert self.server.reverse_path_exists(pk_src="pk-b", pk_dst="pk-a")
        self._close(a)
        self.clients.remove(a)
        assert b.wait_peer_gone(timeout=5) == "pk-a", \
            "no PeerGone(pk-a) delivered to the peer that had the path (D12)"
        assert not self.server.reverse_path_exists(pk_src="pk-b",
                                                   pk_dst="pk-a")

    def test_malformed_frame_length_is_bounded(self):
        # Unit: read_frame refuses an attacker-advertised length BEFORE
        # allocating it.
        s, peer = socket.socketpair()
        try:
            peer.sendall(struct.pack("!BI",
                                     int(relay.FrameType.SEND_PACKET),
                                     0xFFFFFFF0))
            with pytest.raises(relay.FrameTooLargeError):
                relay.read_frame(s)
        finally:
            s.close()
            peer.close()
        # Server-side: forged 4 GiB header over a real authenticated
        # connection -> bounded rejection, connection dropped, relay alive,
        # process RSS untouched by the claimed length.
        self.server = _server()
        self.clients = []
        rss_before = _rss_kib()
        evil = self._client(self.server, "pk-evil")
        healthy = evil.wait_for(relay.FrameType.HEALTH, timeout=5)
        assert healthy == b""  # the connect-time healthy frame, consumed
        evil.sock.sendall(struct.pack("!BI",
                                      int(relay.FrameType.SEND_PACKET),
                                      0xFFFFFFF0))
        health = evil.wait_for(relay.FrameType.HEALTH, timeout=5)
        assert health is not None and b"frame too large" in health
        deadline = time.monotonic() + 5
        while self.server.stats["frame_too_large"] < 1 and \
                time.monotonic() < deadline:
            time.sleep(0.02)
        assert self.server.stats["frame_too_large"] >= 1
        assert _rss_kib() - rss_before < 128 * 1024, \
            "relay allocated for an attacker-controlled frame length"
        # relay still serves honest traffic after the attack
        good = self._client(self.server, "pk-good")
        honest = self._client(self.server, "pk-honest")
        good.send("pk-honest", b"still-alive")
        assert honest.wait_payload(timeout=5) == b"still-alive"

    def test_token_bucket_throttles(self):
        self.server = _server(bucket_bytes_bps=1024, bucket_bytes_burst=2048,
                              bucket_frames_fps=50, bucket_frames_burst=10)
        self.clients = []
        self.server.register_key("c")
        self.server.register_key("p")
        alloc = self.server.allocate(client_key="c", peer_key="p")
        chal = self.server.challenge_for(alloc)
        assert self.server.echo(alloc, "c", chal)
        assert self.server.echo(alloc, "p", chal)
        verdicts = [self.server.send(alloc, dest_key="p", payload=b"z" * 512,
                                     fast=True)
                    for _ in range(200)]
        assert False in verdicts, "byte/frame buckets never engaged"
        assert (self.server.stats["dropped_rate_bytes"] +
                self.server.stats["dropped_rate_frames"]) > 0

    def test_peer_queue_bound_enforced(self):
        self.server = _server()
        self.clients = []
        self.server.register_key("c")
        self.server.register_key("p")
        alloc = self.server.allocate(client_key="c", peer_key="p")
        chal = self.server.challenge_for(alloc)
        self.server.echo(alloc, "c", chal)
        self.server.echo(alloc, "p", chal)
        bound = relay.PEER_QUEUE_BOUND
        accepted = sum(1 for _ in range(bound * 4)
                       if self.server.send(alloc, dest_key="p", payload=b"z",
                                           no_drain=True) is True)
        assert accepted <= bound, \
            "per-peer queue exceeded T8 bound (%d > %d)" % (accepted, bound)

    def test_restarting_emitted_on_sigterm_in_subprocess(self):
        # AC3: SIGTERM => Restarting frame with sane delay/budget, then the
        # process exits. Real subprocess, loopback, bounded lifetime.
        proc = subprocess.Popen(
            [sys.executable, "-m", "shomescale_relay", "serve",
             "--host", "127.0.0.1", "--port", "0"],
            cwd=REPO_ROOT, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True)
        client = None
        try:
            ready, _, _ = select.select([proc.stdout], [], [], 15)
            assert ready, "relay subprocess did not announce its port"
            line = proc.stdout.readline()
            assert line.startswith("SHRP-LISTENING "), line
            _host, port_s = line.split()[1], line.split()[2]
            port = int(port_s)

            client = relay.RelayClient(host="127.0.0.1", port=port)
            client.connect("pk-sigterm")
            time.sleep(0.1)  # let the server register the connection

            proc.send_signal(signal.SIGTERM)
            info = client.wait_restarting(timeout=10)
            assert info is not None, "SIGTERM did not emit a Restarting frame"
            delay = info["reconnect_delay_seconds"]
            budget = info["total_budget_seconds"]
            assert 0 < delay <= 5, "un-sane reconnect delay: %r" % delay
            assert delay <= budget <= 300, \
                "un-sane reconnect budget: %r" % budget
            assert proc.wait(timeout=15) == 0, \
                "relay did not exit cleanly after the SIGTERM drain"
        finally:
            if client is not None:
                client.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# AC4 — client-side selection + failover ORDER (D12 ladder)
# ---------------------------------------------------------------------------

class TestHomeSelection:
    def test_home_region_measures_all_relays_and_respects_region_score(self):
        rm = relaymap.default_relay_map()
        measured = []

        def probe(node):
            measured.append(node.hostname)
            return {  # 901 looks closest in RAW latency...
                "relay1.priv.home.arpa": 0.05,
                "relay2.priv.home.arpa": 0.20,
                "relay3.spoke.home.arpa": 0.04,
                "stun1.priv.home.arpa": 0.01,   # cheapest, but STUN-only
            }[node.hostname]

        home = rm.select_home_region(probe=probe)
        assert len(measured) == 4, \
            "selection must measure every relay in the map (N relays)"
        assert home == 900, (
            "RegionScore (0.8 vs 1.2) must bias the choice, and a STUN-only "
            "region must never win even with the lowest latency "
            "(picked %r)" % home)
        assert rm.home_region == 900

    def test_failover_order_is_exact_not_just_eventual(self):
        rm = relaymap.default_relay_map()
        hn = relaymap.HomeNode(relay_map=rm, home_region=900)
        assert hn.failover_order() == [
            "relay1.priv.home.arpa",   # home region, priority 1
            "relay2.priv.home.arpa",   # home region, priority 2
            "relay3.spoke.home.arpa",  # only selectable next region
        ], "D12 ladder order is contractual"
        assert hn.current() == "relay1.priv.home.arpa"
        # node death -> NEXT NODE IN REGION (never skips straight to region 2)
        hn.kill("relay1.priv.home.arpa")
        assert hn.current() == "relay2.priv.home.arpa"
        assert hn.current_region() == 900
        # region death -> NEXT REGION
        hn.kill_region(900)
        assert hn.current_region() == 901
        assert hn.current() == "relay3.spoke.home.arpa"
        assert hn.failover_order() == ["relay3.spoke.home.arpa"]

    def test_failover_order_string_regions(self):
        hn = relaymap.HomeNode(
            regions=[("r-a", ["n1", "n2"]), ("r-b", ["n3"])])
        assert hn.current() == "n1"
        hn.kill_region("r-a")
        assert hn.current() == "n3" and hn.current_region() == "r-b"

    def test_home_region_reported_to_control_plane(self):
        served = relaymap.RelayMap(regions=list(
            relaymap.default_relay_map().regions.values()),
            home_params=relaymap.HomeParams({"900": 0.8, "901": 1.2}),
            serve_control_plane=True)
        client = relaymap.RelayMap(use_builtin_default=True)
        client.report_home_region(901, request_fn=served.serve_request)
        assert served.serve_request({"action": "get_relay_map"})[
            "home_region"] == 901


# ---------------------------------------------------------------------------
# AC5 — control plane: get_relay_map + report_home_region over the wire
# ---------------------------------------------------------------------------

class TestControlPlaneRelayMap:
    def setup_method(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        os.environ.pop("SHOMESCALE_RELAY_MAP", None)
        self.srv = ServerHarness()
        server_mod.set_relay_map(relaymap.default_relay_map())

    def teardown_method(self):
        server_mod.set_relay_map(None)
        self.srv.stop()
        self._patcher.stop()

    def _register(self, name):
        resp = self.srv.register(name)
        assert resp["status"] == "ok"
        return resp["uuid"], resp["privkey"]

    def _peer(self, req, uuid, privkey):
        return self.srv.peer(dict(req, port=51820), uuid, privkey)

    def test_no_map_configured_is_an_explicit_signal(self):
        server_mod.set_relay_map(None)
        uid, priv = self._register("node-a")
        resp = self._peer({"action": "get_relay_map"}, uid, priv)
        assert resp["status"] == "error"
        assert resp["code"] == "no_relay_map"  # client => use cached map

    def test_get_relay_map_returns_map_and_home_region(self):
        uid, priv = self._register("node-a")
        resp = self._peer({"action": "get_relay_map"}, uid, priv)
        assert resp["status"] == "ok"
        parsed = relaymap.RelayMap.parse(resp["relay_map"])
        assert parsed.region_ids() == [900, 901, 902]
        assert parsed.validate() is not None
        assert resp["map_version"] >= 1
        assert resp["home_region"] is None  # nothing reported yet

    def test_report_home_region_round_trips_and_redistributes(self):
        uid_a, priv_a = self._register("node-a")
        uid_b, priv_b = self._register("node-b")
        # hello so both are online and visible in each other's view
        assert self._peer({"action": "hello"}, uid_a, priv_a)["status"] == "ok"

        rep = self._peer({"action": "report_home_region", "region_id": 901},
                         uid_a, priv_a)
        assert rep["status"] == "ok"

        # get_relay_map now answers node A its OWN stored home region
        resp = self._peer({"action": "get_relay_map"}, uid_a, priv_a)
        assert resp["home_region"] == 901
        # ...and node B sees A's home region through get_peers (netmap
        # carries it so peers know where to reach it)
        peers = self._peer({"action": "get_peers"}, uid_b, priv_b)
        assert peers["status"] == "ok"
        entry = next(p for p in peers["peers"] if p["name"] == "node-a")
        assert entry["home_region"] == 901

    def test_stun_only_and_unknown_regions_rejected(self):
        uid, priv = self._register("node-a")
        for bad in (902, 999, "ninety"):
            resp = self._peer({"action": "report_home_region",
                               "region_id": bad}, uid, priv)
            assert resp["status"] == "error", \
                "control plane accepted invalid home region %r" % (bad,)

    def test_client_fetch_from_control_plane_populates_cache(self):
        # Full AC5 round trip through the CLIENT object: fetch over the
        # real auth wire -> cache on disk -> usable with the control plane
        # DOWN (the D3 cache contract), served map tracked by version.
        uid, priv = self._register("node-a")
        transport = lambda req: self._peer(req, uid, priv)  # noqa: E731
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            rm = relaymap.RelayMap(cache_dir=tmp, default_map=False,
                                   use_builtin_default=False)
            kind, version = rm.fetch_from_control_plane(request_fn=transport)
            assert kind == "fetched" and version >= 1
            assert rm.first_node() is not None
            server_mod.set_relay_map(None)  # control plane effectively DOWN
            rm2 = relaymap.RelayMap(cache_dir=tmp, default_map=False,
                                    use_builtin_default=False)
            assert rm2.first_node() is not None, \
                "cached map unusable with the control plane down (D3)"
            assert rm2.map_version == version


# ---------------------------------------------------------------------------
# AC6 — the relay never decrypts
# ---------------------------------------------------------------------------

def _iter_strings(obj, depth=0, seen=None):
    """Yield every str/bytes value reachable from obj (bounded walk)."""
    seen = seen if seen is not None else set()
    if depth > 5 or id(obj) in seen:
        return
    seen.add(id(obj))
    if isinstance(obj, (str, bytes)):
        yield obj
        return
    if isinstance(obj, dict):
        values = list(obj.values()) + list(obj.keys())
    elif isinstance(obj, (list, tuple, set)):
        values = list(obj)
    elif isinstance(obj, collections.abc.Iterable):
        # deques (peer queues), etc.: iterate defensively
        try:
            values = list(obj)
        except TypeError:
            values = []
    else:
        values = list(getattr(obj, "__dict__", {}).values())
    for v in values:
        yield from _iter_strings(v, depth + 1, seen)


class TestRelayBlindness:
    def test_no_private_key_material_ever_enters_the_relay(self):
        server = _server()
        clients = []
        try:
            a = relay.RelayClient(server)
            a.connect(RELAY_PUB)          # authenticates with the PUBLIC key
            clients.append(a)
            b = relay.RelayClient(server)
            b.connect("pk-b")
            clients.append(b)
            a.send("pk-b", b"opaque-bytes")
            assert b.wait_payload(timeout=5) == b"opaque-bytes"

            corpus = list(_iter_strings(server))
            # positive control: the walk really sees connection/registration
            # state, so a NEGATIVE on secrets is not vacuous
            assert any(RELAY_PUB in (s if isinstance(s, str)
                                     else s.decode("utf-8", "replace"))
                       for s in corpus), "state walk saw nothing"

            for s in corpus:
                text = s if isinstance(s, str) else s.decode(
                    "utf-8", "replace")
                assert RELAY_PRIV not in text, \
                    "private key material reached the relay process"
                assert "PRIVATE KEY" not in text, \
                    "a PEM private key was loaded into the relay"
            # TLS terminates transport only; the default relay loads no
            # key material of any kind.
            assert server._ssl_ctx is None
        finally:
            for c in clients:
                c.close()
            server.stop()

    def test_relayed_payload_is_byte_identical_end_to_end(self):
        server = _server()
        clients = []
        try:
            a = relay.RelayClient(server)
            a.connect("pk-a")
            clients.append(a)
            b = relay.RelayClient(server)
            b.connect("pk-b")
            clients.append(b)
            rng = random.Random(20261222)
            max_packet = relay.MAX_PACKET_SIZE - (1 + len("pk-a"))
            cases = [
                b"",                                   # empty
                os.urandom(1),                         # single byte
                bytes(range(256)),                     # every byte value
                bytes(rng.getrandbits(8)
                      for _ in range(max_packet)),     # exactly at the bound
                # payload shaped like framing/crypto bytes: a blind relay
                # must treat it as opaque, never parse it
                struct.pack("<BIII", 1, 0, 0, 0) + os.urandom(1400),
            ]
            import hashlib
            for i, payload in enumerate(cases):
                a.send("pk-b", payload)
                got = b.wait_payload(timeout=10)
                assert got == payload, \
                    "payload %d (%d B) was not byte-identical" % (
                        i, len(payload))
                assert hashlib.sha256(got).hexdigest() == \
                    hashlib.sha256(payload).hexdigest()
            assert server.stats["forwarded"] >= len(cases)
            assert b.last_from == "pk-a"
        finally:
            for c in clients:
                c.close()
            server.stop()


# ---------------------------------------------------------------------------

def _rss_kib():
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    return 0
