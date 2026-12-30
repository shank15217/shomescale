"""S3-B: exit-node approval + server-side config/dataplane rendering tests.

Card t_04a6a8f9 required cases:
  * approval lifecycle (request -> approve -> revoke; epoch-stamped;
    approval bound to the node UUID, never survives revoke);
  * directory-server refusal (never an exit by default; only the explicit
    operator flag opens it);
  * config rendering / golden (wg-exit0 + forwarding + masquerade +
    antispoof + MSS clamp BOTH directions, deterministic);
  * the S3-A policy gates exit access (usage grant needed to even see an
    exit; offering set gates approval and serving);
  * no default exit anywhere (fresh store / fresh features: nothing).

Store-level tests drive PeersStore directly (same lock/actor model as
test_subnet_routes_s2); protocol tests drive server.handle_client over a
real socket via ServerHarness (same harness as test_server_routes_s2).
"""

import json
import os
import sys
import unittest.mock

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, ".."))
sys.path.insert(0, ROOT)

import shomescale_auth as auth                                   # noqa: E402
import shomescale_exit as exit_mod                               # noqa: E402
from shomescale_exit import (EXIT_INTERFACE, MESH_CIDR,            # noqa: E402
                             render_exit_dataplane)
from shomescale_store import PeersStore                           # noqa: E402
from test_auth import ServerHarness, fake_generate_keypair        # noqa: E402
import client_features                                            # noqa: E402

# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------

POLICY_DOC = {
    "version": 3,
    "tagOwners": {"exit": ["alice@example.com"],
                  "laptops": ["alice@example.com"]},
    "grants": [
        # usage plane (S3-A): only tag:laptops may USE an exit
        {"src": ["tag:laptops"], "dst": ["autogroup:internet"],
         "ip": ["tcp:*", "udp:*"]},
    ],
    "autoApprovers": {"exitNode": ["tag:exit"]},
}


def _write_policy(tmp_path, doc=None):
    path = os.path.join(str(tmp_path), "policy.json")
    with open(path, "w") as f:
        json.dump(doc if doc is not None else POLICY_DOC, f)
    return path


def _store(tmp_path, doc=None, allow_directory_server_exit=False,
           directory_server_name=None):
    store = PeersStore(os.path.join(str(tmp_path), "peers.json"),
                       _write_policy(tmp_path, doc))
    store.directory_server_name = directory_server_name
    store.allow_directory_server_exit = allow_directory_server_exit
    return store


def _peer(store, name, tags=None, online=True):
    ok, resp = store.register(name, "pub-" + name, "10.0.0.1:51820")
    assert ok, resp
    uid = resp["uuid"]
    with store.lock:
        store.peers[uid]["online"] = online
        if tags:
            store.peers[uid]["tags"] = tags
        store._save_unlocked()
    # rebuild the policy engine so it sees the fresh device facts
    ok_r, res = store.try_reload_acls()
    assert ok_r, res
    return uid


# --------------------------------------------------------------------------
# golden: server-side dataplane config generation (pure renderer)
# --------------------------------------------------------------------------

class TestExitDataplaneRender:
    def _render(self):
        return render_exit_dataplane("100.64.0.10",
                                     ["100.64.0.11", "100.64.0.12"],
                                     egress_dev="eth0")

    def test_golden_contract(self):
        cfg = self._render()
        assert cfg["interface"]["name"] == "wg-exit0"
        assert cfg["sysctls"]["net.ipv4.ip_forward"] == "1"
        assert cfg["antispoof"]["allowed_sources"] == [MESH_CIDR]
        assert cfg["antispoof"]["else_action"] == "drop"
        assert cfg["nat"]["masquerade"] == {
            "out_interface": "eth0", "source": MESH_CIDR,
            "iif": EXIT_INTERFACE}
        assert cfg["mss_clamp"]["clamp_to_pmtu"] is True
        assert cfg["mss_clamp"]["directions"] == ["egress", "ingress"]
        # peer expectations: client /32s only — never a default route on
        # the exit side (that is the CLIENT's decision, S3-C scope)
        assert [p["allowed_ips"] for p in cfg["interface"]["peers"]] == \
            [["100.64.0.11/32"], ["100.64.0.12/32"]]
        assert "0.0.0.0/0" not in json.dumps(cfg["interface"]["peers"])

    def test_golden_nft_script(self):
        nft = self._render()["nft_script"]
        # S3-F1b: the contract is SCOPED to the exit interface. In
        # nftables every base chain on the forward hook runs for a packet
        # (accept is NOT final — other tables keep their authority) and a
        # `return` inside a base chain applies THIS chain's policy — the
        # verified kernel behaviour that makes `return` unusable here —
        # so the scope must be an explicit accept: non-exit traffic
        # (mesh wg0<->wg0, LAN, S2 subnet transit) leaves the chain at
        # once; wg-exit0 traffic falls through and stays fail-closed.
        assert 'iifname != "wg-exit0" accept' in nft
        assert nft.index('iifname != "wg-exit0" accept') < \
            nft.index("ct state established,related accept")
        # antispoof: ONLY tailnet sources enter the exit (counter for
        # drop attribution)
        assert ('iifname "wg-exit0" ip saddr != 100.64.0.0/10 counter drop'
                in nft)
        # masquerade for exit clients toward the WAN
        assert ('oifname "eth0" ip saddr 100.64.0.0/10 masquerade'
                in nft)
        # forward policy stays DROP for the exit-scoped remainder
        # (fail-closed: wg-exit0 traffic matching no rule below -> drop)
        assert "type filter hook forward priority filter; policy drop;" \
            in nft
        # MSS clamp BOTH directions (clients side AND WAN side)
        assert nft.count("tcp option maxseg size set rt mtu") == 4
        for iface in ('iifname "wg-exit0"', 'oifname "wg-exit0"',
                      'oifname "eth0"', 'iifname "eth0"'):
            assert iface in nft

    def test_deterministic(self):
        assert self._render() == self._render()

    def test_egress_placeholder_when_unset(self):
        cfg = render_exit_dataplane("100.64.0.10", [])
        assert cfg["nat"]["masquerade"]["out_interface"] == \
            exit_mod.EGRESS_AUTO


# --------------------------------------------------------------------------
# approval lifecycle (store level)
# --------------------------------------------------------------------------

class TestApprovalLifecycle:
    def test_advertise_is_request_only_no_epoch(self, tmp_path):
        store = _store(tmp_path)
        uid = _peer(store, "gateway-01", tags=["exit"])
        epoch0 = store.policy_epoch
        ok, resp = store.advertise_exit(uid, True)
        assert ok and resp["requested"] is True
        assert resp["approved"] is False          # T3: advertise != effective
        assert store.policy_epoch == epoch0       # telemetry, not config
        rec = store.peers[uid]["exit_advertisement"]
        assert rec["approved"] is False and rec["approval_epoch"] is None

    def test_approve_stamp_revoke_cycle(self, tmp_path):
        store = _store(tmp_path)
        uid = _peer(store, "gateway-01", tags=["exit"])
        store.advertise_exit(uid, True)
        e0 = store.policy_epoch
        ok, resp = store.approve_exit(uid)
        assert ok, resp
        assert resp["changed"] is True
        assert resp["epoch"] == e0 + 1            # epoch-stamped
        rec = store.peers[uid]["exit_advertisement"]
        assert rec["approved"] is True and rec["approved_by"] == "admin"
        assert rec["approval_epoch"] == e0 + 1
        rows = store.list_exits()
        assert rows[0]["serving"] is True and rows[0]["uuid"] == uid
        # revoke: approval dies, REQUEST record survives, epoch moves again
        ok, r2 = store.revoke_exit(uid)
        assert ok and r2["epoch"] == e0 + 2
        rec = store.peers[uid]["exit_advertisement"]
        assert rec["approved"] is False and rec["approved_by"] is None
        assert rec["approval_epoch"] is None and rec["requested"] is True
        assert store.list_exits()[0]["serving"] is False
        # a re-appearing request is again UNAPPROVED (never survives revoke)
        store.advertise_exit(uid, True)
        assert store.peers[uid]["exit_advertisement"]["approved"] is False

    def test_approve_requires_live_request(self, tmp_path):
        store = _store(tmp_path)
        uid = _peer(store, "gateway-01", tags=["exit"])
        ok, resp = store.approve_exit(uid)
        assert not ok and resp["code"] == "not_requested"
        store.advertise_exit(uid, True)
        with store.lock:
            store.peers[uid]["online"] = False
        ok, resp = store.approve_exit(uid)
        assert not ok and resp["code"] == "advertiser_offline"
        ok, resp = store.approve_exit("ghost")
        assert not ok and resp["code"] == "unknown_peer"

    def test_approve_requires_policy_offering_set(self, tmp_path):
        # S3-A plane stays authoritative: an admin cannot smuggle a node
        # the operator's policy does not name into the serving set.
        store = _store(tmp_path)
        uid = _peer(store, "rogue-01", tags=["srv"])   # NOT tag:exit
        store.advertise_exit(uid, True)
        ok, resp = store.approve_exit(uid)
        assert not ok and resp["code"] == "exit_offering_not_authorized"
        assert store.list_exits()[0]["serving"] is False


# --------------------------------------------------------------------------
# directory server: never an exit node by default
# --------------------------------------------------------------------------

class TestDirectoryServerRefusal:
    def test_refused_by_default(self, tmp_path):
        store = _store(tmp_path, directory_server_name="mesh-srv")
        uid = _peer(store, "mesh-srv", tags=["exit"])   # policy NAMES it
        store.advertise_exit(uid, True)
        ok, resp = store.approve_exit(uid)
        assert not ok and resp["code"] == "directory_server_exit"
        assert store.list_exits()[0]["directory_server"] is True
        assert store.list_exits()[0]["serving"] is False

    def test_marker_flag_refuses_even_under_other_name(self, tmp_path):
        store = _store(tmp_path)
        uid = _peer(store, "quiet-box", tags=["exit"])
        with store.lock:
            store.peers[uid]["is_directory_server"] = True
        store.advertise_exit(uid, True)
        ok, resp = store.approve_exit(uid)
        assert not ok and resp["code"] == "directory_server_exit"

    def test_explicit_operator_flag_allows(self, tmp_path):
        store = _store(tmp_path, allow_directory_server_exit=True,
                       directory_server_name="mesh-srv")
        uid = _peer(store, "mesh-srv", tags=["exit"])
        store.advertise_exit(uid, True)
        ok, resp = store.approve_exit(uid)
        assert ok, resp
        assert store.list_exits()[0]["serving"] is True


# --------------------------------------------------------------------------
# policy gates (S3-A) + selection validation + no default exit
# --------------------------------------------------------------------------

class TestPolicyGatesAndSelection:
    def test_no_default_exit(self, tmp_path):
        store = _store(tmp_path)
        uid = _peer(store, "plain-01")
        assert store.list_exits() == []
        assert store.exit_view_for(uid) == {}      # nothing on the wire
        store.advertise_exit(uid, True)            # even a request changes
        assert store.approve_exit(uid)[0] is False  # nothing without gates

    def test_availability_follows_usage_grant(self, tmp_path):
        store = _store(tmp_path)
        gw = _peer(store, "gateway-01", tags=["exit"])
        lap = _peer(store, "laptop-alice", tags=["laptops"])
        srv = _peer(store, "server-x")             # no laptops tag
        store.advertise_exit(gw, True)
        store.approve_exit(gw)
        assert store.exit_view_for(lap)["exit_available"] == \
            [{"name": "gateway-01", "uuid": gw,
              "internal_ip": store.peers[gw]["internal_ip"]}]
        view_srv = store.exit_view_for(srv)
        assert "exit_available" not in view_srv    # no grant: never listed
        # the exit node itself never sees itself as available
        assert store.exit_view_for(gw).get("exit_available") == [] or \
            "exit_available" not in store.exit_view_for(gw)

    def test_selection_lifecycle(self, tmp_path):
        store = _store(tmp_path)
        gw = _peer(store, "gateway-01", tags=["exit"])
        lap = _peer(store, "laptop-alice", tags=["laptops"])
        # not approved yet -> rejected as UNAPPROVED, loudly
        store.advertise_exit(gw, True)
        ok, resp = store.set_exit_selection(lap, "gateway-01")
        assert not ok and resp["code"] == "exit_not_approved"
        store.approve_exit(gw)
        ok, resp = store.set_exit_selection(lap, "gateway-01")
        assert ok and resp["selected"] == "gateway-01"
        assert store.exit_view_for(lap)["exit_selected"] == "gateway-01"
        # unknown target
        ok, resp = store.set_exit_selection(lap, "ghost")
        assert not ok and resp["code"] == "exit_not_available"
        # through itself
        ok, resp = store.set_exit_selection(gw, "gateway-01")
        assert not ok and resp["code"] == "exit_not_available"

    def test_unauthorized_client_cannot_select(self, tmp_path):
        store = _store(tmp_path)
        gw = _peer(store, "gateway-01", tags=["exit"])
        srv = _peer(store, "server-x")             # no exit usage grant
        store.advertise_exit(gw, True)
        store.approve_exit(gw)
        ok, resp = store.set_exit_selection(srv, "gateway-01")
        assert not ok and resp["code"] == "exit_not_authorized"

    def test_selection_expires_when_grant_or_approval_dies(self, tmp_path):
        store = _store(tmp_path)
        gw = _peer(store, "gateway-01", tags=["exit"])
        lap = _peer(store, "laptop-alice", tags=["laptops"])
        store.advertise_exit(gw, True)
        store.approve_exit(gw)
        assert store.set_exit_selection(lap, "gateway-01")[0]
        store.revoke_exit(gw)                      # approval gone
        view = store.exit_view_for(lap)
        assert view["exit_selected"] is None
        assert store.peers[lap].get("exit_selected") is None

    def test_serving_requires_presence(self, tmp_path):
        store = _store(tmp_path)
        gw = _peer(store, "gateway-01", tags=["exit"])
        lap = _peer(store, "laptop-alice", tags=["laptops"])
        store.advertise_exit(gw, True)
        store.approve_exit(gw)
        assert store.set_exit_selection(lap, "gateway-01")[0]
        store.advertise_exit(gw, False)            # withdraw
        assert store.exit_view_for(lap)["exit_selected"] is None
        assert store.list_exits()[0]["serving"] is False


# --------------------------------------------------------------------------
# features.json (client contract): exit OFF by default
# --------------------------------------------------------------------------

class TestFeatureDefaults:
    def test_exit_block_off_by_default(self, tmp_path):
        feats = client_features.load_features(None)
        assert feats["exit"] == {"enabled": False, "allow_peers": [],
                                 "kill_switch": True,
                                 "require_ipv6_route": True,
                                 # S3-D safe edges: DNS stays on the
                                 # direct bypass; every apply is armed
                                 "dns_through_exit": False,
                                 "armed_revert_seconds": 180}
        assert "exit=off" in client_features.effective_feature_set(feats)

    def test_safe_mode_forces_exit_off(self, tmp_path):
        feats = client_features.load_features(None)
        feats["exit"]["enabled"] = True
        assert "exit=on" in client_features.effective_feature_set(feats)
        assert "exit=off" in client_features.effective_feature_set(
            feats, safe_mode=True)


# --------------------------------------------------------------------------
# protocol surface (real handle_client over a socket)
# --------------------------------------------------------------------------

class TestProtocol:
    def setup_method(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness(_write_policy(self._tmp.name))
        self.srv.store.directory_server_name = None
        self.admin_id, self.secret = self.srv.admins.create(
            "exit-op", [auth.SCOPE_ROUTES_ADMIN])

    def teardown_method(self):
        self.srv.stop()
        self._tmp.cleanup()
        self._patcher.stop()

    def _register(self, name, tags=None):
        resp = self.srv.register(name)
        assert resp["status"] == "ok"
        uid = resp["uuid"]
        with self.srv.store.lock:
            if tags:
                self.srv.store.peers[uid]["tags"] = tags
            self.srv.store._save_unlocked()
        ok, res = self.srv.store.try_reload_acls()
        assert ok, res
        return uid, resp["privkey"]

    def _peer(self, req, uuid, privkey):
        return self.srv.peer(dict(req, port=51820), uuid, privkey)

    def _admin(self, req):
        return self.srv.admin(req, self.admin_id, self.secret)

    def test_hello_advertise_is_request_only(self):
        uid, priv = self._register("gateway-01", ["exit"])
        resp = self._peer({"action": "hello", "advertise_exit": True},
                          uid, priv)
        assert resp["status"] == "ok"
        assert resp["exit_advertisement"] == {"status": "ok",
                                              "requested": True,
                                              "approved": False}
        rec = self.srv.store.peers[uid]["exit_advertisement"]
        assert rec["approved"] is False            # advertise != effective

    def test_admin_lifecycle_over_the_wire(self):
        gw, _ = self._register("gateway-01", ["exit"])
        lap, priv_lap = self._register("laptop-alice", ["laptops"])
        # nothing yet: netmap carries an EMPTY offer for this authorized
        # client (the key is present only because the S3-A grant exists)
        resp = self._peer({"action": "get_peers"}, lap, priv_lap)
        assert resp["exit_available"] == []
        # approve via admin action
        self.srv.store.advertise_exit(gw, True)
        r = self._admin({"action": "approve_exit", "uuid": gw})
        assert r["status"] == "ok", r
        # authorized client now sees the offered exit
        resp = self._peer({"action": "get_peers"}, lap, priv_lap)
        assert [e["name"] for e in resp["exit_available"]] == ["gateway-01"]
        # the exit node itself gets the rendered dataplane contract
        view = self.srv.store.exit_view_for(gw)
        assert view["exit_self"]["serving"] is True
        assert view["exit_self"]["dataplane"]["interface"]["name"] \
            == "wg-exit0"
        # list + revoke
        rows = self._admin({"action": "list_exits"})["exits"]
        assert rows[0]["approved"] is True and rows[0]["serving"] is True
        r = self._admin({"action": "revoke_exit", "uuid": gw})
        assert r["status"] == "ok"
        resp = self._peer({"action": "get_peers"}, lap, priv_lap)
        assert resp["exit_available"] == []
        # admin without the routes:admin scope is refused outright
        other_id, other_secret = self.srv.admins.create("nope",
                                                        [auth.SCOPE_DNS_ADMIN])
        r = self.srv.admin({"action": "approve_exit", "uuid": gw},
                           other_id, other_secret)
        assert r.get("status") == "error"

    def test_selection_rejections_over_the_wire(self):
        gw, _ = self._register("gateway-01", ["exit"])
        lap, priv_lap = self._register("laptop-alice", ["laptops"])
        self.srv.store.advertise_exit(gw, True)
        # unapproved target
        resp = self._peer({"action": "hello", "exit_node": "gateway-01"},
                          lap, priv_lap)
        assert resp["exit_selection"]["code"] == "exit_not_approved"
        self._admin({"action": "approve_exit", "uuid": gw})
        resp = self._peer({"action": "hello", "exit_node": "gateway-01"},
                          lap, priv_lap)
        assert resp["exit_selection"] == {"status": "ok",
                                          "selected": "gateway-01"}
        # a client without a usage grant cannot select at all
        srv, priv_srv = self._register("server-x")
        resp = self._peer({"action": "hello", "exit_node": "gateway-01"},
                          srv, priv_srv)
        assert resp["exit_selection"]["code"] == "exit_not_authorized"

    def test_exit_free_netmap_unchanged(self):
        # a plain peer with no exit involvement gets the pre-S3 payload:
        # no exit_* keys at all
        uid, priv = self._register("plain-01")
        resp = self._peer({"action": "get_peers"}, uid, priv)
        assert resp["status"] == "ok"
        assert not [k for k in resp if k.startswith("exit_")]

    def test_approval_bound_to_uuid_survives_reload(self, ):
        # approval lives ON the peer record (peers.json) keyed by uuid:
        # a fresh store over the same file keeps it; a revoked one never
        # comes back.
        import tempfile
        tmp = tempfile.TemporaryDirectory()
        try:
            acls = _write_policy(tmp.name)
            pf = os.path.join(tmp.name, "peers.json")
            store = PeersStore(pf, acls)
            uid = _peer(store, "gateway-01", tags=["exit"])
            store.advertise_exit(uid, True)
            assert store.approve_exit(uid)[0]
            store2 = PeersStore(pf, acls)
            assert store2.peers[uid]["exit_advertisement"]["approved"] \
                is True
            assert store2.list_exits()[0]["uuid"] == uid
        finally:
            tmp.cleanup()
