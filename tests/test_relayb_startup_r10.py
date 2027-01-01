"""R10-IMPL-RELAY unit rows: co-located startup wiring, allocation GC,
client endpoint precedence + cache, CLI/packaging contract.

The E2E data-plane rows (R11 relay-B over the PACKAGED CP path, R12
outage, R13 kill/demote) run in tests/test_netns_r62c_relayb.py — its
s62_r control runner now boots the tier through ``server.start_relay_b``
(the exact function ``shomescale-server start --relay-b`` calls), not
the bare ``colocated()`` test shortcut.
"""

import base64
import json
import os
import subprocess
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO)

import client_relayb as cr                                    # noqa: E402
import server                                                 # noqa: E402
import shomescale_relayb_cp as cpmod                          # noqa: E402


def _pub(seed):
    return bytes([seed]) * 32


def _hex(seed):
    return _pub(seed).hex()


@pytest.fixture()
def clean_globals():
    yield
    server.set_relayb_control_plane(None)
    server.set_relay_b_advertise(None)


# ---------------------------------------------------------------------------
# server.start_relay_b — the packaged startup path
# ---------------------------------------------------------------------------

class TestStartRelayB:
    def test_starts_and_installs_globals(self, clean_globals):
        relay, cp = server.start_relay_b("127.0.0.1", 0,
                                         advertise="relay.test:42042")
        try:
            assert relay.port > 0                      # socket really bound
            assert server.get_relayb_control_plane() is cp
            assert server._RELAY_B_ADVERTISE == "relay.test:42042"
        finally:
            relay.stop()

    def test_wildcard_bind_without_advertise_refused(self, clean_globals):
        with pytest.raises(ValueError, match="relay-b-advertise"):
            server.start_relay_b("0.0.0.0", 0)
        assert server.get_relayb_control_plane() is None
        assert server._RELAY_B_ADVERTISE is None

    def test_injection_advertise_refused_before_bind(self, clean_globals):
        # wg-quick injection class: whitespace must never reach the netmap
        with pytest.raises(ValueError):
            server.start_relay_b("127.0.0.1", 0,
                                 advertise="bad host:42042")
        assert server._RELAY_B_ADVERTISE is None

    def test_specific_bind_defaults_advertise(self, clean_globals):
        relay, cp = server.start_relay_b("127.0.0.1", 0)
        try:
            assert server._RELAY_B_ADVERTISE == "127.0.0.1:%d" % relay.port
        finally:
            relay.stop()

    def test_grants_survive_restart_with_state(self, tmp_path,
                                               clean_globals):
        state = str(tmp_path / "relayb.json")
        relay, cp = server.start_relay_b("127.0.0.1", 0, state_path=state,
                                         advertise="r.test:1")
        try:
            cp.mark_capable(_hex(1))
            cp.mark_capable(_hex(2))
            vni = cp.ensure_allocation(_hex(1), _hex(2))
            assert vni is not None
        finally:
            relay.stop()
        assert os.path.exists(state) and os.path.exists(state + ".cp")
        # directory table survives; relay restarted EMPTY: the re-push
        # inside _load must re-grant the pair on the fresh relay
        relay2, cp2 = server.start_relay_b("127.0.0.1", 0, state_path=state,
                                           advertise="r.test:1")
        try:
            assert cp2.vni_for_pair(_hex(1), _hex(2)) == vni
            assert cp2.grant_lookup(vni, _pub(1), _pub(2))
        finally:
            relay2.stop()


# ---------------------------------------------------------------------------
# allocation GC on revoke/revocation + the prune backstop
# ---------------------------------------------------------------------------

class FakeAuthority:
    def __init__(self):
        self.granted, self.ungranted = [], []

    def grant(self, vni, a, b):
        self.granted.append((vni, bytes(a), bytes(b)))

    def ungrant(self, vni):
        self.ungranted.append(vni)

    def challenge_for(self, vni, pub):
        return b"\x11" * 16


class TestAllocationGC:
    def test_revoke_drops_grant_live(self):
        auth = FakeAuthority()
        cp = cpmod.RelayBControlPlane(authority=auth)
        cp.mark_capable(_hex(1))
        cp.mark_capable(_hex(2))
        vni = cp.ensure_allocation(_hex(1), _hex(2))
        assert cp.grant_lookup(vni, _pub(1), _pub(2))
        assert cp.challenge(_hex(1), vni, _hex(1), _hex(2))  # authorized
        cp.drop_node(_hex(2))                                # revoked peer
        assert not cp.grant_lookup(vni, _pub(1), _pub(2))
        assert cp.challenge(_hex(1), vni, _hex(1), _hex(2)) is None
        assert auth.ungranted == [vni]

    def test_prune_drops_departed_keeps_live(self):
        auth = FakeAuthority()
        cp = cpmod.RelayBControlPlane(authority=auth)
        for s in (1, 2, 3):
            cp.mark_capable(_hex(s))
        v12 = cp.ensure_allocation(_hex(1), _hex(2))
        v13 = cp.ensure_allocation(_hex(1), _hex(3))
        # peer 3 departs the directory (expired/removed out-of-band):
        dropped = cp.prune({_hex(1), _hex(2)})
        assert dropped == 1
        assert auth.ungranted == [v13]
        assert cp.vni_for_pair(_hex(1), _hex(2)) == v12      # live kept
        assert not cp.is_capable(_hex(3))
        assert cp.grant_lookup(v13, _pub(1), _pub(3)) is False

    def test_prune_sweeps_stale_marks_without_allocations(self):
        cp = cpmod.RelayBControlPlane(authority=None)
        cp.mark_capable(_hex(9))
        assert cp.prune(set()) == 0            # no allocations to drop
        assert not cp.is_capable(_hex(9))      # but the mark is gone

    def test_prune_handles_unmarked_allocation_members(self):
        auth = FakeAuthority()
        cp = cpmod.RelayBControlPlane(authority=auth)
        cp.mark_capable(_hex(1))
        cp.mark_capable(_hex(2))
        cp.ensure_allocation(_hex(1), _hex(2))
        cp.unmark_capable(_hex(2))              # mark lost, pair kept
        assert cp.prune({_hex(1)}) == 1         # member 2 departed
        assert not cp._pairs

    def test_active_peers_enumeration_defensive(self):
        class Store:
            def __init__(self, peers=None, boom=False):
                self.peers, self.boom = peers or [], boom

            def get_peers(self, all_peers=False):
                assert all_peers is True
                if self.boom:
                    raise RuntimeError("store down")
                return self.peers

        good = {"pubkey": base64.b64encode(_pub(1)).decode()}
        revoked = {"pubkey": base64.b64encode(_pub(2)).decode(),
                   "revoked": True}
        expired = {"pubkey": base64.b64encode(_pub(3)).decode(),
                   "expired": True}
        junk = {"pubkey": "!!!"}
        got = server.relay_b_active_peers(
            Store([good, revoked, expired, junk]))
        assert got == {_hex(1)}
        assert server.relay_b_active_peers(Store(boom=True)) is None
        assert server.relay_b_active_peers(None) is None


# ---------------------------------------------------------------------------
# client_relayb.RelayBService — netmap precedence + last-known-good cache
# ---------------------------------------------------------------------------

class FakeBridge:
    made = []

    def __init__(self, config, fetcher, endpoint):
        if not endpoint or ":" not in endpoint:
            raise ValueError("bad endpoint")
        self.relay_endpoint = endpoint
        self.closed = False
        self.synced = []
        FakeBridge.made.append(self)

    def sync_peers(self, peers):
        self.synced.append(list(peers))

    def ladder_endpoints(self):
        return {"pk": "127.0.0.1:1"}

    def close(self):
        self.closed = True


@pytest.fixture()
def factories():
    FakeBridge.made = []
    return FakeBridge


CFG = {"relay_b": {"endpoint": "cfg.test:9999"},
       "pubkey": base64.b64encode(_pub(7)).decode(), "listen_port": 51820}


class TestRelayBService:
    def _svc(self, tmp_path, config=None, factories=None):
        return cr.RelayBService(
            config if config is not None else dict(CFG),
            str(tmp_path / "relayb_endpoint.json"),
            lambda vni, my, peer: None,
            bridge_factory=factories)

    def test_netmap_wins_over_config_and_persists(self, tmp_path,
                                                  factories):
        svc = self._svc(tmp_path, factories=factories)
        assert svc.endpoint == "cfg.test:9999"
        svc.observe_netmap({"endpoint": "dir.test:42042"})
        assert svc.endpoint == "dir.test:42042"
        assert FakeBridge.made[0].closed         # OLD shim retired
        cache = json.load(open(str(tmp_path / "relayb_endpoint.json")))
        assert cache["endpoint"] == "dir.test:42042"

    def test_directory_outage_keeps_live_bridge(self, tmp_path, factories):
        svc = self._svc(tmp_path, config={"pubkey": CFG["pubkey"],
                                          "listen_port": 51820},
                        factories=factories)
        assert not svc.active                      # nothing to build from
        svc.observe_netmap({"endpoint": "dir.test:42042"})
        assert svc.active
        svc.observe_netmap(None)                   # directory goes quiet
        svc.observe_netmap({})
        assert svc.active and svc.endpoint == "dir.test:42042"
        assert not FakeBridge.made[-1].closed      # never torn down

    def test_cold_start_from_cache(self, tmp_path, factories):
        p = tmp_path / "relayb_endpoint.json"
        cr.save_cached_endpoint(str(p), "cached.test:42042")
        svc = cr.RelayBService({"pubkey": CFG["pubkey"],
                                "listen_port": 51820}, str(p),
                               lambda *a: None, bridge_factory=factories)
        assert svc.active and svc.endpoint == "cached.test:42042"

    def test_garbage_netmap_refused(self, tmp_path, factories):
        svc = self._svc(tmp_path, factories=factories)
        before = svc.endpoint
        for bad in ({"endpoint": "bad host:42042"},      # whitespace
                    {"endpoint": "noport"},              # no port
                    {"endpoint": "x:99999"},             # out of range
                    {"endpoint": "inj:1; wg-quick x"},   # injection class
                    "flat-string", None, {}):
            if bad == {}:
                continue                                 # {} = field absent
            svc.observe_netmap(bad)
            assert svc.endpoint == before
        # garbage NEVER reaches the cache either: nothing was accepted,
        # so no cache file exists at all
        assert not os.path.exists(str(tmp_path / "relayb_endpoint.json"))

    def test_endpoint_change_rebuilds(self, tmp_path, factories):
        svc = self._svc(tmp_path, config={"pubkey": CFG["pubkey"],
                                          "listen_port": 51820},
                        factories=factories)
        svc.observe_netmap({"endpoint": "one.test:1"})
        first = FakeBridge.made[-1]
        svc.observe_netmap({"endpoint": "two.test:2"})
        assert first.closed
        assert svc.endpoint == "two.test:2"
        assert not FakeBridge.made[-1].closed

    def test_inert_surface_and_delegation(self, tmp_path, factories):
        svc = cr.RelayBService({}, str(tmp_path / "nope.json"),
                               lambda *a: None, bridge_factory=factories)
        assert not svc.active
        svc.sync_peers([{"pubkey": "x", "relay_b_vni": 1}])   # no-op, no raise
        assert svc.ladder_endpoints() == {}
        svc.observe_netmap({"endpoint": "d.test:1"})
        svc.sync_peers([{"pubkey": "x", "relay_b_vni": 1}])
        assert FakeBridge.made[-1].synced                     # delegated
        assert svc.ladder_endpoints() == {"pk": "127.0.0.1:1"}
        svc.close()
        assert not svc.active and svc.ladder_endpoints() == {}

    def test_bad_config_endpoint_logged_not_fatal(self, tmp_path,
                                                  factories):
        svc = self._svc(tmp_path, config={"relay_b": {"endpoint": "oops"},
                                          "pubkey": CFG["pubkey"],
                                          "listen_port": 51820},
                        factories=factories)
        assert not svc.active
        svc.observe_netmap({"endpoint": "d.test:1"})   # netmap rescues
        assert svc.endpoint == "d.test:1"

    def test_cache_file_mode(self, tmp_path):
        p = str(tmp_path / "relayb_endpoint.json")
        cr.save_cached_endpoint(p, "d.test:1")
        assert (os.stat(p).st_mode & 0o077) == 0       # G7: 0600
        assert cr.load_cached_endpoint(p) == "d.test:1"
        assert cr.load_cached_endpoint(str(tmp_path / "missing")) is None
        with open(p, "w") as fh:
            fh.write("{ not json")
        assert cr.load_cached_endpoint(p) is None


# ---------------------------------------------------------------------------
# CLI + packaging contract
# ---------------------------------------------------------------------------

class TestCliPackaging:
    def test_start_help_advertises_relay_flags(self):
        out = subprocess.run(
            [sys.executable, os.path.join(REPO, "server.py"),
             "start", "--help"],
            capture_output=True, text=True, timeout=60)
        assert out.returncode == 0
        for flag in ("--relay-b", "--relay-b-port", "--relay-b-state",
                     "--relay-b-advertise"):
            assert flag in out.stdout

    def test_default_env_enables_stun_observer(self):
        path = os.path.join(REPO, "packaging",
                            "etc-default-shomescale-server")
        active = [ln for ln in open(path)
                  if ln.startswith("SHOMESCALE_SERVER_ARGS=")]
        assert len(active) == 1
        args = active[0]
        # adaptive ladder must not degrade out of the box (audit blocker)
        assert "--stun-port 3478" in args
        assert "--observe-port 3479" in args
        # relay stays OFF by default (needs an advertise address): the
        # enabling recipe must be documented but not active
        assert "--relay-b" not in args
        body = open(path).read()
        assert "--relay-b-advertise" in body
        assert "42042" in body

    def test_no_standalone_relay_unit(self):
        units = os.listdir(os.path.join(REPO, "packaging", "systemd"))
        assert not [u for u in units if "relay" in u.lower()]

    def test_deploy_doc_port_matrix(self):
        doc = os.path.join(REPO, "docs", "RELAY-B-DEPLOY.md")
        body = open(doc).read()
        for token in ("42042", "3478", "3479", "--relay-b-advertise",
                      "unsupported in v1.1.0"):
            assert token in body
