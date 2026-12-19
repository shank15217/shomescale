"""shomescale S2 tests: coordination-protocol surface for subnet routes.

Drives server.handle_client over a socketpair — the production request
shape, not the store API — so advertisement, admin auth (fail closed), the
409 route_conflict contract and the per-viewer get_peers payload are proven
at the protocol boundary.
"""

import json
import os
import socket
import sys
import threading
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import server
from shomescale_protocol import send_json, recv_json
from shomescale_store import PeersStore

KEYS = unittest.mock.patch("shomescale_rotation.generate_keypair",
                           return_value=("A" * 43 + "=", "B" * 43 + "="))


def make_store(tmp_path, admin_token="s3cr3t"):
    with KEYS:
        return PeersStore(str(tmp_path / "peers.json"), None,
                          admin_token=admin_token)


def rpc(store, req, port=51820):
    a, b = socket.socketpair()
    t = threading.Thread(target=server.handle_client,
                         args=(b, ("203.0.113.7", port), store), daemon=True)
    t.start()
    try:
        send_json(a, dict(req, port=port))
        return recv_json(a)
    finally:
        a.close()
        t.join(5)


def _register(store, name):
    with KEYS:
        ok, resp = store.register(name, "pk-" + name, "203.0.113.7:51820")
    assert ok
    return resp["uuid"], resp["internal_ip"]


class TestProtocol:
    def test_hello_advertises_routes_as_requests(self, tmp_path):
        store = make_store(tmp_path)
        uid, _ = _register(store, "router-a")
        resp = rpc(store, {"action": "hello", "name": "router-a",
                           "advertised_routes": ["192.168.35.0/24",
                                                 "0.0.0.0/0"]})
        assert resp["status"] == "ok"
        assert "192.168.35.0/24" in resp["routes"]["accepted"]
        assert resp["routes"]["rejected"][0]["reason"] == "default_route"
        rec = store.peers[uid]["advertised_routes"][0]
        assert rec["approved"] is False

    def test_get_peers_carries_epoch_and_per_viewer_prefixes(self, tmp_path):
        store = make_store(tmp_path)
        uid, _ = _register(store, "router-a")
        _register(store, "client-b")
        store.advertise(uid, ["192.168.35.0/24"])
        store.approve_route(uid, "192.168.35.0/24", "nat")
        resp = rpc(store, {"action": "get_peers", "name": "client-b"})
        assert resp["epoch"] == store.epoch
        entry = next(p for p in resp["peers"] if p["name"] == "router-a")
        assert entry["allowed_ips"].endswith("192.168.35.0/24")
        # anonymous viewer (legacy v1 client): no prefixes, ever
        anon = rpc(store, {"action": "get_peers"})
        entry = next(p for p in anon["peers"] if p["name"] == "router-a")
        assert entry["allowed_ips"].endswith("/32")

    def test_get_peers_router_role_payload(self, tmp_path):
        store = make_store(tmp_path)
        uid, _ = _register(store, "router-a")
        _register(store, "client-b")
        store.advertise(uid, ["192.168.35.0/24"])
        store.approve_route(uid, "192.168.35.0/24", "route")
        resp = rpc(store, {"action": "get_peers", "name": "router-a"})
        assert resp["routes_self"][0]["cidr"] == "192.168.35.0/24"
        assert resp["routes_self"][0]["approved"] is True
        rules = resp["router_rules"]["192.168.35.0/24"]
        assert rules["mode"] == "route"
        b_ip = store.peers[store.name_index["client-b"]]["internal_ip"]
        assert rules["sources"] == [b_ip]
        # a non-router viewer gets no router-role fields
        resp2 = rpc(store, {"action": "get_peers", "name": "client-b"})
        assert "routes_self" not in resp2

    def test_admin_actions_fail_closed(self, tmp_path):
        store = make_store(tmp_path, admin_token=None)
        uid, _ = _register(store, "router-a")
        store.advertise(uid, ["192.168.35.0/24"])
        resp = rpc(store, {"action": "approve_route", "uuid": uid,
                           "cidr": "192.168.35.0/24", "mode": "nat",
                           "admin_token": "guess"})
        assert resp["code"] == "admin_not_configured"
        assert resp["status"] == "error"

    def test_admin_wrong_token_401(self, tmp_path):
        store = make_store(tmp_path)
        uid, _ = _register(store, "router-a")
        store.advertise(uid, ["192.168.35.0/24"])
        resp = rpc(store, {"action": "approve_route", "uuid": uid,
                           "cidr": "192.168.35.0/24", "mode": "nat",
                           "admin_token": "wrong"})
        assert resp["code"] == "unauthenticated"

    def test_approve_and_conflict_over_protocol(self, tmp_path):
        store = make_store(tmp_path)
        uid_a, _ = _register(store, "router-a")
        uid_b, _ = _register(store, "router-b")
        store.advertise(uid_a, ["192.168.1.0/24"])
        store.advertise(uid_b, ["192.168.1.128/25"])
        ok = rpc(store, {"action": "approve_route", "uuid": uid_a,
                         "cidr": "192.168.1.0/24", "mode": "nat",
                         "admin_token": "s3cr3t"})
        assert ok["status"] == "ok"
        conflict = rpc(store, {"action": "approve_route", "uuid": uid_b,
                               "cidr": "192.168.1.128/25", "mode": "nat",
                               "admin_token": "s3cr3t"})
        assert conflict["code"] == "route_conflict"
        assert conflict["http_status"] == 409
        assert "router-a" in conflict["msg"] and "router-b" in conflict["msg"]
        lst = rpc(store, {"action": "list_routes", "admin_token": "s3cr3t"})
        approved = [r for r in lst["routes"] if r["approved"]]
        assert [r["name"] for r in approved] == ["router-a"]

    def test_revoke_over_protocol_then_no_prefix(self, tmp_path):
        store = make_store(tmp_path)
        uid, _ = _register(store, "router-a")
        _register(store, "client-b")
        store.advertise(uid, ["192.168.35.0/24"])
        store.approve_route(uid, "192.168.35.0/24", "nat")
        resp = rpc(store, {"action": "revoke_route", "uuid": uid,
                           "cidr": "192.168.35.0/24",
                           "admin_token": "s3cr3t"})
        assert resp["status"] == "ok"
        peers = rpc(store, {"action": "get_peers", "name": "client-b"})
        entry = next(p for p in peers["peers"] if p["name"] == "router-a")
        assert "192.168.35" not in entry["allowed_ips"]
