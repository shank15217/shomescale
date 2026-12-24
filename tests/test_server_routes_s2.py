"""shomescale S2 tests: coordination-protocol surface for subnet routes.

Drives server.handle_client over a real socket — the production request
shape, not the store API — so advertisement, admin auth (fail closed), the
409 route_conflict contract and the per-viewer get_peers payload are proven
at the protocol boundary.

Integration-train port: the S2 branch spoke the pre-security wire (raw
requests with a client-claimed `name` and a shared `admin_token` field).
Identity now rides the shomescale-auth-v1 envelopes — peer actions use the
wg-keyproof challenge/response, admin actions (approve_route, revoke_route,
list_routes) use admin-hmac scoped credentials with the `routes:admin`
scope. Anonymous get_peers and store-level token auth no longer exist.
"""

import os
import sys
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shomescale_auth as auth
from test_auth import ServerHarness, fake_generate_keypair


class TestProtocol:
    def setup_method(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.admin_id, self.secret = self.srv.admins.create(
            "routes-op", [auth.SCOPE_ROUTES_ADMIN])

    def teardown_method(self):
        self.srv.stop()
        self._patcher.stop()

    # -- helpers --------------------------------------------------------
    def _register(self, name):
        resp = self.srv.register(name)
        assert resp["status"] == "ok"
        return resp["uuid"], resp["privkey"]

    def _peer(self, req, uuid, privkey):
        return self.srv.peer(dict(req, port=51820), uuid, privkey)

    def _admin(self, req):
        return self.srv.admin(req, self.admin_id, self.secret)

    # -- advertisement over the wire -------------------------------------
    def test_hello_advertises_routes_as_requests(self):
        uid, priv = self._register("router-a")
        resp = self._peer({"action": "hello",
                           "advertised_routes": ["192.168.35.0/24",
                                                 "0.0.0.0/0"]}, uid, priv)
        assert resp["status"] == "ok"
        assert resp["epoch"] == self.srv.store.epoch
        assert "192.168.35.0/24" in resp["routes"]["accepted"]
        assert resp["routes"]["rejected"][0]["reason"] == "default_route"
        rec = self.srv.store.peers[uid]["advertised_routes"][0]
        assert rec["approved"] is False  # T3: advertise != effective

    def test_hello_without_peer_identity_refused(self):
        # The S2-era anonymous hello (client-claimed name) is gone.
        resp = self.srv.raw({"action": "hello", "name": "router-a",
                             "advertised_routes": ["192.168.35.0/24"]})
        assert resp["status"] == "error"
        assert resp["code"] in ("auth_required", "bad_request")

    # -- get_peers payload ------------------------------------------------
    def test_get_peers_carries_epoch_and_per_viewer_prefixes(self):
        uid, _ = self._register("router-a")
        uid_b, priv_b = self._register("client-b")
        self.srv.store.advertise(uid, ["192.168.35.0/24"])
        self.srv.store.approve_route(uid, "192.168.35.0/24", "nat")
        resp = self._peer({"action": "get_peers"}, uid_b, priv_b)
        assert resp["epoch"] == self.srv.store.epoch
        entry = next(p for p in resp["peers"] if p["name"] == "router-a")
        assert entry["allowed_ips"].endswith("192.168.35.0/24")
        # anonymous viewer (legacy v1 client): refused outright, fail closed
        anon = self.srv.raw({"action": "get_peers"})
        assert anon["status"] == "error"

    def test_get_peers_router_role_payload(self):
        uid, priv = self._register("router-a")
        uid_b, priv_b = self._register("client-b")
        self.srv.store.advertise(uid, ["192.168.35.0/24"])
        self.srv.store.approve_route(uid, "192.168.35.0/24", "route")
        resp = self._peer({"action": "get_peers"}, uid, priv)
        assert resp["routes_self"][0]["cidr"] == "192.168.35.0/24"
        assert resp["routes_self"][0]["approved"] is True
        rules = resp["router_rules"]["192.168.35.0/24"]
        assert rules["mode"] == "route"
        b_ip = self.srv.store.peers[
            self.srv.store.name_index["client-b"]]["internal_ip"]
        assert rules["sources"] == [b_ip]
        # a non-router viewer gets no router-role fields
        resp2 = self._peer({"action": "get_peers"}, uid_b, priv_b)
        assert "routes_self" not in resp2

    # -- admin gate -------------------------------------------------------
    def test_admin_actions_fail_closed_without_auth(self):
        uid, _ = self._register("router-a")
        self.srv.store.advertise(uid, ["192.168.35.0/24"])
        resp = self.srv.raw({"action": "approve_route", "uuid": uid,
                             "cidr": "192.168.35.0/24", "mode": "nat"})
        assert resp["status"] == "error"
        assert resp["code"] == "auth_required"

    def test_admin_wrong_scope_refused(self):
        uid, _ = self._register("router-a")
        self.srv.store.advertise(uid, ["192.168.35.0/24"])
        status_only, secret = self.srv.admins.create(
            "watcher", [auth.SCOPE_STATUS_READ])
        resp = self.srv.admin({"action": "approve_route", "uuid": uid,
                               "cidr": "192.168.35.0/24", "mode": "nat"},
                              status_only, secret)
        assert resp["status"] == "error"
        assert resp["code"] == "forbidden_scope"

    # -- approve/conflict contract -----------------------------------------
    def test_approve_and_conflict_over_protocol(self):
        uid_a, _ = self._register("router-a")
        uid_b, _ = self._register("router-b")
        self.srv.store.advertise(uid_a, ["192.168.1.0/24"])
        self.srv.store.advertise(uid_b, ["192.168.1.128/25"])
        ok = self._admin({"action": "approve_route", "uuid": uid_a,
                          "cidr": "192.168.1.0/24", "mode": "nat"})
        assert ok["status"] == "ok"
        conflict = self._admin({"action": "approve_route", "uuid": uid_b,
                                "cidr": "192.168.1.128/25", "mode": "nat"})
        assert conflict["code"] == "route_conflict"
        assert conflict["http_status"] == 409
        assert "router-a" in conflict["msg"] and "router-b" in conflict["msg"]
        lst = self._admin({"action": "list_routes"})
        approved = [r for r in lst["routes"] if r["approved"]]
        assert [r["name"] for r in approved] == ["router-a"]

    def test_revoke_over_protocol_then_no_prefix(self):
        uid, _ = self._register("router-a")
        uid_b, priv_b = self._register("client-b")
        self.srv.store.advertise(uid, ["192.168.35.0/24"])
        self.srv.store.approve_route(uid, "192.168.35.0/24", "nat")
        resp = self._admin({"action": "revoke_route", "uuid": uid,
                            "cidr": "192.168.35.0/24"})
        assert resp["status"] == "ok"
        peers = self._peer({"action": "get_peers"}, uid_b, priv_b)
        entry = next(p for p in peers["peers"] if p["name"] == "router-a")
        assert "192.168.35" not in entry["allowed_ips"]
