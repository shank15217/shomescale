"""shomescale S2 tests: subnet advertisement, approval, closure (design §4.2).

L0 pure-logic layer: T3 (approval-gated routes, conflict refusal), T4
(transitive AllowedIPs closure, deny-by-default), epoch stamps, fail-closed
admin gate, prefix-collision guard.
"""

import json
import os
import sys
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shomescale_store import PeersStore
from shomescale_store_acls import AclEngine
from shomescale_prefix import validate_prefix, overlaps

import pytest

KEYS = unittest.mock.patch("shomescale_rotation.generate_keypair",
                           return_value=("A" * 43 + "=", "B" * 43 + "="))


def make_store(tmp_path, acls=None):
    acls_file = None
    if acls is not None:
        acls_file = str(tmp_path / "acls.json")
        with open(acls_file, "w") as f:
            json.dump(acls, f)
    with KEYS:
        return PeersStore(str(tmp_path / "peers.json"), acls_file)


def reg(store, name, local_endpoint=None):
    ok, resp = store.register(name, "pubkey-" + name, "1.2.3.4:51820",
                              local_endpoint=local_endpoint)
    assert ok
    if local_endpoint:
        store.hello(name, "1.2.3.4:51820", local_endpoint=local_endpoint)
    return resp["uuid"], resp["internal_ip"]


ALLOW_ALL = {"rules": [{"from": "*", "to": "*", "action": "allow"}]}


# --------------------------------------------------------------- prefix rules
class TestPrefixRules:
    @pytest.mark.parametrize("cidr,code", [
        ("0.0.0.0/0", "default_route"),
        ("0.0.0.0", "default_route"),
        ("100.64.0.0/24", "mesh_overlap"),
        ("100.64.0.128/25", "mesh_overlap"),
        ("100.64.0.0/16", "mesh_overlap"),
        ("127.0.0.0/8", "loopback"),
        ("169.254.0.0/16", "link_local"),
        ("224.0.0.0/4", "multicast_reserved"),
        ("10.0.0.0/8", "too_specific"),
        ("garbage", "invalid_cidr"),
        ("", "invalid_cidr"),
        ("::/0", "not_ipv4"),
        ("2001:db8::/64", "not_ipv4"),
    ])
    def test_refusals(self, cidr, code):
        ok, _, got = validate_prefix(cidr)
        assert not ok and got == code, (cidr, got)

    @pytest.mark.parametrize("cidr,expected", [
        ("192.168.35.0/24", "192.168.35.0/24"),
        ("192.168.35.5/24", "192.168.35.0/24"),   # host bits normalised
        ("10.20.30.40", "10.20.30.40/32"),
        ("172.16.0.0/12", "172.16.0.0/12"),
    ])
    def test_acceptance(self, cidr, expected):
        ok, norm, code = validate_prefix(cidr)
        assert ok and norm == expected and code is None

    def test_overlaps(self):
        assert overlaps("192.168.35.0/24", "192.168.35.128/25")
        assert overlaps("192.168.0.0/16", "192.168.35.0/24")
        assert not overlaps("192.168.35.0/24", "192.168.36.0/24")
        assert not overlaps("bogus", "192.168.35.0/24")


# ---------------------------------------------------------------- advertise
class TestAdvertisement:
    def test_advertisement_is_a_request_not_a_fact(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        ok, resp = store.advertise(uid, ["192.168.35.0/24"])
        assert ok
        records = store.peers[uid]["advertised_routes"]
        assert records[0]["approved"] is False
        assert records[0]["mode"] is None

    def test_invalid_advertisements_rejected_with_reasons(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        ok, resp = store.advertise(uid, ["0.0.0.0/0", "100.64.0.0/25",
                                         "192.168.35.0/24", "junk"])
        accepted = resp["accepted"]
        rejected = {r["cidr"]: r["reason"] for r in resp["rejected"]}
        assert accepted == ["192.168.35.0/24"]
        assert rejected["0.0.0.0/0"] == "default_route"
        assert rejected["100.64.0.0/25"] == "mesh_overlap"
        assert rejected["junk"] == "invalid_cidr"

    def test_stopping_advertisement_marks_absent_keeps_approval(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        store.advertise(uid, ["192.168.35.0/24"])
        store.approve_route(uid, "192.168.35.0/24", "nat")
        # interface flaps: advertisement list no longer contains the prefix
        store.advertise(uid, [])
        assert store.peers[uid]["advertised_routes"][0]["present"] is False
        assert store.peers[uid]["advertised_routes"][0]["approved"] is True
        # and it must NOT be served while absent
        peer_uid, _ = reg(store, "client-b")
        peers = store.get_peers(source_name="client-b")
        entry = next(p for p in peers if p["name"] == "router-a")
        assert "192.168.35" not in entry["allowed_ips"]


# ------------------------------------------------------------------ approval
class TestApproval:
    def test_store_has_no_legacy_admin_gate(self, tmp_path):
        """Integration decision: the S2 store-level token gate was REMOVED.
        Admin authority rides the shomescale-auth-v1 scoped admin-hmac
        envelope (routes:admin scope); protocol coverage lives in
        tests/test_server_routes_s2.py."""
        store = make_store(tmp_path, ALLOW_ALL)
        assert not hasattr(store, "check_admin_token")

    def test_approve_happy_path_stamps_epoch_and_uuid(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        store.advertise(uid, ["192.168.35.0/24"])
        before = store.epoch
        ok, resp = store.approve_route(uid, "192.168.35.0/24", "nat")
        assert ok, resp
        rec = store.peers[uid]["advertised_routes"][0]
        assert rec["approved"] is True and rec["mode"] == "nat"
        assert rec["approved_by"] == "admin"
        assert rec["approval_epoch"] == before + 1 == store.epoch

    def test_approval_requires_current_advertisement(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        ok, resp = store.approve_route(uid, "192.168.35.0/24", "nat")
        assert not ok and resp["code"] == "not_advertised"

    def test_approval_rejects_bad_mode(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        store.advertise(uid, ["192.168.35.0/24"])
        ok, resp = store.approve_route(uid, "192.168.35.0/24", "bridge")
        assert not ok and resp["code"] == "invalid_mode"

    def test_approval_requires_online_advertiser(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        store.advertise(uid, ["192.168.35.0/24"])
        store.peers[uid]["online"] = False
        ok, resp = store.approve_route(uid, "192.168.35.0/24", "nat")
        assert not ok and resp["code"] == "advertiser_offline"

    def test_server_revalidates_prefix(self, tmp_path):
        """A router that somehow STORED a bad prefix still cannot approve."""
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        store.peers[uid].setdefault("advertised_routes", []).append(
            {"cidr": "0.0.0.0/0", "approved": False, "mode": None,
             "advertised_at": 0, "present": True})
        ok, resp = store.approve_route(uid, "0.0.0.0/0", "nat")
        assert not ok and resp["code"] == "invalid_prefix"

    # T3: two overlapping approvals -> second gets 409 naming BOTH nodes
    def test_overlapping_approvals_second_rejected_409(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid_a, _ = reg(store, "router-a")
        uid_b, _ = reg(store, "router-b")
        store.advertise(uid_a, ["192.168.35.0/24"])
        store.advertise(uid_b, ["192.168.35.128/25"])  # overlaps a
        ok, resp = store.approve_route(uid_a, "192.168.35.0/24", "nat")
        assert ok
        ok, resp = store.approve_route(uid_b, "192.168.35.128/25", "nat")
        assert not ok
        assert resp["code"] == "route_conflict"
        assert resp["http_status"] == 409
        assert "router-a" in resp["msg"] and "router-b" in resp["msg"]

    def test_no_first_approver_wins_semantics_conflict_names_both(self,
                                                                   tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid_a, _ = reg(store, "router-a")
        uid_b, _ = reg(store, "router-b")
        store.advertise(uid_a, ["192.168.1.0/24"])
        store.advertise(uid_b, ["192.168.1.0/24"])
        assert store.approve_route(uid_a, "192.168.1.0/24", "nat")[0]
        ok, resp = store.approve_route(uid_b, "192.168.1.0/24", "route")
        assert not ok and resp["code"] == "route_conflict"

    def test_prefix_containing_other_nodes_lan_refused(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid_a, _ = reg(store, "router-a")
        reg(store, "node-c", local_endpoint="192.168.50.9:51820")
        store.advertise(uid_a, ["192.168.50.0/24"])
        ok, resp = store.approve_route(uid_a, "192.168.50.0/24", "nat")
        assert not ok and resp["code"] == "route_conflict"
        assert "node-c" in resp["msg"]

    def test_revoke_removes_route_and_epoch_bumps(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        reg(store, "client-b")
        store.advertise(uid, ["192.168.35.0/24"])
        store.approve_route(uid, "192.168.35.0/24", "nat")
        assert "192.168.35.0/24" in store.get_peers(
            source_name="client-b")[0]["allowed_ips"]
        before = store.epoch
        ok, resp = store.revoke_route(uid, "192.168.35.0/24")
        assert ok and resp["epoch"] == before + 1
        assert "192.168.35" not in store.get_peers(
            source_name="client-b")[0]["allowed_ips"]

    def test_readvertisement_after_revoke_is_unapproved(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        store.advertise(uid, ["192.168.35.0/24"])
        store.approve_route(uid, "192.168.35.0/24", "nat")
        store.revoke_route(uid, "192.168.35.0/24")
        store.advertise(uid, ["192.168.35.0/24"])
        assert store.peers[uid]["advertised_routes"][0]["approved"] is False

    def test_epoch_survives_restart(self, tmp_path):
        path = tmp_path / "peers.json"
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        store.advertise(uid, ["192.168.35.0/24"])
        store.approve_route(uid, "192.168.35.0/24", "nat")
        epoch = store.epoch
        with KEYS:
            again = PeersStore(str(path), None)
        assert again.epoch == epoch
        # T10: monotonic — next mutation is strictly greater
        store.advertise(uid, ["10.20.0.0/16"])
        store.approve_route(uid, "10.20.0.0/16", "nat")
        assert store.epoch > epoch


# ------------------------------------------------- AllowedIPs closure (T4)
ACL_MATRIX = {
    "groups": {"all": ["*"], "lans": ["router-a"],
               "office": ["client-b", "client-c"], "guests": ["guest-*"]},
    "isolate": [{"group_a": "guests", "group_b": "office"},
                {"group_a": "guests", "group_b": "lans"}],
    "rules": [
        {"from": "office", "to": "all", "action": "allow"},
        {"from": "all", "to": "office", "action": "allow"},
    ],
}


class TestAllowedIpsClosure:
    def _stores(self, tmp_path, acls=None):
        store = make_store(tmp_path, acls or ALLOW_ALL)
        uid_r, _ = reg(store, "router-a")
        reg(store, "client-b")
        reg(store, "guest-x")
        store.advertise(uid_r, ["192.168.35.0/24"])
        store.approve_route(uid_r, "192.168.35.0/24", "nat")
        return store, uid_r

    def test_unapproved_never_reaches_anyone(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        reg(store, "client-b")
        store.advertise(uid, ["192.168.35.0/24"])
        for viewer in ("client-b",):
            entry = store.get_peers(source_name=viewer)[0]
            assert "192.168.35" not in entry["allowed_ips"]
            assert entry["approved_routes"] == ""

    def test_no_identity_gets_no_peers_at_all(self, tmp_path):
        store, _ = self._stores(tmp_path)
        # Fail-closed (P0-2): unresolvable identity sees NOTHING, which
        # subsumes "no route prefixes leak to anonymous viewers".
        assert store.get_peers(source_name="", include_self=False) == []

    def test_allowed_viewer_gets_prefix_in_allowed_ips(self, tmp_path):
        store, _ = self._stores(tmp_path)
        entry = next(p for p in store.get_peers(source_name="client-b")
                     if p["name"] == "router-a")
        assert entry["allowed_ips"] == "100.64.0.1/32, 192.168.35.0/24"
        assert entry["approved_routes"] == "192.168.35.0/24"

    def test_isolated_viewer_gets_no_prefix_T4(self, tmp_path):
        """An isolated viewer gets no route ANY way: peer entry is gone, and
        the enforcement sets the router receives exclude it (next test)."""
        store, _ = self._stores(tmp_path, ACL_MATRIX)
        names = [p["name"] for p in store.get_peers(source_name="guest-x",
                                                    include_self=True)]
        assert "router-a" not in names
        for p in store.get_peers(source_name="guest-x", include_self=True):
            assert "192.168.35" not in p["allowed_ips"]

    def test_isolated_viewer_excluded_from_router_source_sets_T4(self, tmp_path):
        """The router ENFORCEMENT sets must match the advertisement set."""
        store, _ = self._stores(tmp_path, ACL_MATRIX)
        uid_guest = store.name_index["guest-x"]
        routes_self, rules = store.routes_self_and_rules(
            store.name_index["router-a"])
        sources = rules["192.168.35.0/24"]["sources"]
        guest_ip = store.peers[uid_guest]["internal_ip"]
        assert guest_ip not in sources
        assert store.peers[store.name_index["client-b"]]["internal_ip"] \
            in sources

    def test_mesh_member_inside_prefix_breaks_closure(self, tmp_path):
        """A peer living INSIDE the shared prefix must also be reachable."""
        store = make_store(tmp_path, ACL_MATRIX)
        uid_r, _ = reg(store, "router-a")
        reg(store, "client-b")
        reg(store, "guest-x")
        # legacy oddity: a peer whose internal_ip sits in the routed space
        uid_m, _ = reg(store, "member-m")
        store.peers[uid_m]["internal_ip"] = "192.168.35.77"
        store.advertise(uid_r, ["192.168.35.0/24"])
        store.approve_route(uid_r, "192.168.35.0/24", "nat")
        # client-b may reach member-m (office<->all allow): prefix served
        entry = next(p for p in store.get_peers(source_name="client-b")
                     if p["name"] == "router-a")
        assert "192.168.35.0/24" in entry["allowed_ips"]
        # guests are isolated from the router (group lans): they do not even
        # see the peer entry, so no route can ever be installed — and the
        # member leg is pinned directly in
        # test_route_allowed_requires_every_leg.
        names = [p["name"] for p in store.get_peers(source_name="guest-x",
                                                    include_self=True)]
        assert "router-a" not in names

    def test_dataplane_compiler_is_deny_by_default_F3(self):
        """route_allowed must never inherit is_allowed's default-allow."""
        acl = AclEngine(None)
        acl.groups = {}
        acl.rules = [{"from": "lan-a", "to": "lan-a", "action": "allow"}]
        acl.isolation_pairs = []
        # Unified ACL default (security train): is_allowed is now ALSO
        # deny-by-default, so route_allowed can no longer inherit an
        # implicit allow even by accident.
        assert acl.is_allowed("bob", "router") is False
        assert acl.route_allowed("bob", "router") is False  # F3: deny
        assert acl.route_allowed(None, "router") is False   # no identity

    def test_route_allowed_requires_every_leg(self):
        acl = AclEngine(None)
        acl.groups = {"g": ["a", "b"], "m": ["member"]}
        acl.rules = [{"from": "g", "to": "router", "action": "allow"},
                     {"from": "g", "to": "m", "action": "deny"}]
        acl.isolation_pairs = []
        assert acl.route_allowed("a", "router") is True
        assert acl.route_allowed("a", "router", ["member"]) is False

    # ------------------------------------------------------ router payload
    def test_routes_self_and_rules_shape(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        reg(store, "client-b")
        store.advertise(uid, ["192.168.35.0/24", "10.7.0.0/16"])
        store.approve_route(uid, "192.168.35.0/24", "route")
        routes_self, rules = store.routes_self_and_rules(uid)
        by_cidr = {r["cidr"]: r for r in routes_self}
        assert by_cidr["192.168.35.0/24"]["approved"] is True
        assert by_cidr["10.7.0.0/16"]["approved"] is False
        assert rules["192.168.35.0/24"]["mode"] == "route"
        b_ip = store.peers[store.name_index["client-b"]]["internal_ip"]
        assert rules["192.168.35.0/24"]["sources"] == [b_ip]
        assert "10.7.0.0/16" not in rules  # unapproved => no enforcement set

    def test_prune_drops_stale_unapproved_keeps_approved(self, tmp_path):
        store = make_store(tmp_path, ALLOW_ALL)
        uid, _ = reg(store, "router-a")
        store.advertise(uid, ["192.168.35.0/24", "10.9.0.0/16"])
        store.approve_route(uid, "192.168.35.0/24", "nat")
        store.advertise(uid, [])
        old = 1.0  # ancient timestamps
        for r in store.peers[uid]["advertised_routes"]:
            r["advertised_at"] = old
        assert store.prune_route_requests() is True
        cidrs = [r["cidr"] for r in store.peers[uid]["advertised_routes"]]
        assert "192.168.35.0/24" in cidrs     # approved survives
        assert "10.9.0.0/16" not in cidrs     # dead request pruned
