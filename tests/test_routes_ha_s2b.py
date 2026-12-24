"""shomescale S2b tests: identical-prefix HA subnet routers + selection
policy (card t_a40a8466, R1 delta D10, threat-model delta 5).

AC1: identical prefix from 2 and 3 nodes => all approved, ONE HA group with
     a deterministic (oldest-first) primary; non-identical overlap => 409
     route_conflict naming BOTH nodes; prefix containing another node's LAN
     => still refused.
AC2: selection policy — primary down => next-oldest promoted; primary
     returns => NO take-back inside the settle window (documented sticky
     election), then exactly one oldest-first reassertion.

Plus the pinning tests the card demands: stored (never inferred) policy,
frozen advertised_first order key, netmap route_ha view shape, blackhole
derivation (longest-prefix, NO fallback), revoke => prune => re-elect, and
the client/server failover-constant equality (published timer, one source
of truth).
"""

import json
import os
import sys
import time
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_routes
import shomescale_routes
from shomescale_store import PeersStore

KEYS = unittest.mock.patch("shomescale_rotation.generate_keypair",
                           return_value=("A" * 43 + "=", "B" * 43 + "="))

ALLOW_ALL = {"rules": [{"from": "*", "to": "*", "action": "allow"}]}

P24 = "10.90.0.0/24"


def make_store(tmp_path):
    acls_file = str(tmp_path / "acls.json")
    with open(acls_file, "w") as f:
        json.dump(ALLOW_ALL, f)
    with KEYS:
        return PeersStore(str(tmp_path / "peers.json"), acls_file)


def mk_router(store, name, lan="192.168.77.1", online=True):
    """Register + mark serving state directly (same rig as the QA matrix)."""
    with KEYS:
        ok, resp = store.register(name, "pubkey-" + name,
                                  "%s:3478" % lan,
                                  local_endpoint="%s:3478" % lan)
    assert ok, resp
    with store.lock:
        store.peers[store.name_index[name]]["online"] = online
        store._save_unlocked()
    return resp["uuid"]


def advertise(store, name, cidrs, now=None):
    ok, resp = store.advertise(name, cidrs, now=now)
    assert ok, resp
    return resp


# ---------------------------------------------------------------- AC1: group
class TestHAGroupApproval:
    def test_two_nodes_identical_prefix_both_approved(self, tmp_path):
        store = make_store(tmp_path)
        mk_router(store, "router-a", "192.168.77.1")
        mk_router(store, "router-b", "192.168.77.2")
        advertise(store, "router-a", [P24])
        advertise(store, "router-b", [P24])
        ok_a, _ = store.approve_route("router-a", P24)
        ok_b, res_b = store.approve_route("router-b", P24)
        assert ok_a and ok_b, res_b
        with store.lock:
            approved = sorted(
                info["name"] for info in store.peers.values()
                for r in info.get("advertised_routes", [])
                if r.get("approved") and r["cidr"] == P24)
        assert approved == ["router-a", "router-b"]

    def test_three_nodes_one_group_deterministic_primary(self, tmp_path):
        store = make_store(tmp_path)
        for i, name in enumerate(["router-a", "router-b", "router-c"]):
            mk_router(store, name, "192.168.77.%d" % (i + 1))
            advertise(store, name, [P24],
                      now=1000.0 + i)  # a oldest, frozen at first sight
        for name in ("router-a", "router-b", "router-c"):
            ok, res = store.approve_route(name, P24)
            assert ok, (name, res)
        view = store.routes_ha_view("router-a")
        entries = [e for e in view["prefixes"] if e["cidr"] == P24]
        assert len(entries) == 1, "one HA group, one prefix entry"
        entry = entries[0]
        assert entry["primary"] == "router-a"
        assert entry["routers"] == ["router-a", "router-b", "router-c"]
        assert entry["standbys"] == ["router-b", "router-c"]
        assert view["policy"] == "active-passive"
        assert view["failover_s"] == shomescale_routes.FAILOVER_S

    def test_primary_follows_frozen_advertised_first(self, tmp_path):
        """Re-advertising refreshes advertised_at but NOT the order key."""
        store = make_store(tmp_path)
        mk_router(store, "router-old", "192.168.77.1")
        mk_router(store, "router-new", "192.168.77.2")
        advertise(store, "router-old", [P24], now=500.0)
        advertise(store, "router-new", [P24], now=900.0)
        store.approve_route("router-new", P24)
        store.approve_route("router-old", P24)
        # new advertises again much later; first-seen must not move
        advertise(store, "router-new", [P24], now=5000.0)
        primary, eligible, _ = store.elect_primary(P24)
        names = [store.peers[u]["name"] for u in eligible]
        assert names == ["router-old", "router-new"]
        assert store.peers[primary]["name"] == "router-old"

    def test_ha_members_must_share_mode(self, tmp_path):
        store = make_store(tmp_path)
        mk_router(store, "router-a", "192.168.77.1")
        mk_router(store, "router-b", "192.168.77.2")
        advertise(store, "router-a", [P24])
        advertise(store, "router-b", [P24])
        assert store.approve_route("router-a", P24, mode="nat")[0]
        ok, res = store.approve_route("router-b", P24, mode="route")
        assert not ok and res["code"] == "route_conflict"

    def test_nonidentical_overlap_409_names_both(self, tmp_path):
        store = make_store(tmp_path)
        mk_router(store, "router-a", "192.168.77.1")
        mk_router(store, "router-c", "192.168.88.1")
        advertise(store, "router-a", [P24])
        advertise(store, "router-c", ["10.90.0.0/16"])
        assert store.approve_route("router-a", P24)[0]
        ok, res = store.approve_route("router-c", "10.90.0.0/16")
        assert not ok and res["code"] == "route_conflict"
        assert res["http_status"] == 409
        assert "router-a" in res["msg"] and "router-c" in res["msg"]

    def test_prefix_containing_other_lan_still_refused(self, tmp_path):
        store = make_store(tmp_path)
        mk_router(store, "router-victim", "172.16.5.5")   # LAN to be swallowed
        mk_router(store, "router-b", "192.168.77.2")
        advertise(store, "router-b", ["172.16.0.0/16"])
        ok, res = store.approve_route("router-b", "172.16.0.0/16")
        assert not ok and res["code"] == "route_conflict"
        assert "router-victim" in res["msg"] and "172.16.5.5" in res["msg"]

    def test_ha_member_lan_exempt_from_collision_guard(self, tmp_path):
        """Both routers of one group sit on the same LAN: the identical
        prefix must not be refused by the LAN-containment guard."""
        store = make_store(tmp_path)
        mk_router(store, "router-a", "10.90.0.1")
        mk_router(store, "router-b", "10.90.0.2")
        advertise(store, "router-a", [P24])
        advertise(store, "router-b", [P24])
        assert store.approve_route("router-a", P24)[0]
        ok, res = store.approve_route("router-b", P24)
        assert ok, res

    def test_offline_advertiser_still_refused(self, tmp_path):
        store = make_store(tmp_path)
        mk_router(store, "router-x", "192.168.99.1", online=False)
        advertise(store, "router-x", [P24])
        ok, res = store.approve_route("router-x", P24)
        assert not ok and res["code"] == "advertiser_offline"


# ----------------------------------------------------------- AC2: selection
class TestSelectionPolicy:
    def _pair(self, tmp_path):
        store = make_store(tmp_path)
        mk_router(store, "router-a", "192.168.77.1")
        mk_router(store, "router-b", "192.168.77.2")
        advertise(store, "router-a", [P24], now=1000.0)
        advertise(store, "router-b", [P24], now=2000.0)
        store.approve_route("router-a", P24)
        store.approve_route("router-b", P24)
        return store

    def _set_online(self, store, name, online):
        with store.lock:
            store.peers[store.name_index[name]]["online"] = online
            store._save_unlocked()

    def test_default_policy_is_active_passive(self, tmp_path):
        store = make_store(tmp_path)
        pol = store.get_route_selection()
        assert pol["mode"] == "active-passive"
        assert pol["modes"] == ["active-passive"]  # regional: designed-for, absent

    def test_invalid_policy_refused(self, tmp_path):
        store = make_store(tmp_path)
        ok, res = store.set_route_selection("regional")
        assert not ok and res["code"] == "invalid_policy"

    def test_policy_is_stored_not_inferred(self, tmp_path):
        store = make_store(tmp_path)
        assert store.set_route_selection("active-passive")[0]
        with open(store._route_policy_file()) as f:
            assert json.load(f)["mode"] == "active-passive"
        # a fresh store instance reads the sidecar back
        store2 = PeersStore(str(tmp_path / "peers.json"),
                            str(tmp_path / "acls.json"))
        assert store2.get_route_selection()["mode"] == "active-passive"

    def test_primary_down_next_oldest_promoted(self, tmp_path):
        store = self._pair(tmp_path)
        primary, _e, _ = store.elect_primary(P24)
        assert store.peers[primary]["name"] == "router-a"
        self._set_online(store, "router-a", False)
        primary, eligible, _ = store.elect_primary(P24)
        assert store.peers[primary]["name"] == "router-b"
        assert [store.peers[u]["name"] for u in eligible] == ["router-b"]

    def test_withdraw_is_eligibility_flip(self, tmp_path):
        """wg0-death path: router withdraws (present=False) while staying
        online — same promotion, no offline sweep needed."""
        store = self._pair(tmp_path)
        store.elect_primary(P24)
        advertise(store, "router-a", [])  # presence gate withdrew
        primary, _e, _ = store.elect_primary(P24)
        assert store.peers[primary]["name"] == "router-b"

    def test_no_flapping_within_settle_window(self, tmp_path):
        store = self._pair(tmp_path)
        store.elect_primary(P24)
        self._set_online(store, "router-a", False)
        t_fail = time.time()
        store.elect_primary(P24, now=t_fail)  # b promoted
        self._set_online(store, "router-a", True)  # a returns
        t_back = time.time()
        # immediately back: b KEEPS primary (no flap)
        for dt in (1, 60, 299):
            primary, _e, _ = store.elect_primary(P24, now=t_back + dt)
            assert store.peers[primary]["name"] == "router-b", dt
        # settle window elapsed: exactly one documented take-back
        settle = shomescale_routes.HA_FAILOVER_SETTLE_S
        primary, _e, _ = store.elect_primary(P24, now=t_back + settle + 1)
        assert store.peers[primary]["name"] == "router-a"
        # stickiness restarts: b (the newer) now holds nothing to reclaim
        primary, _e, _ = store.elect_primary(P24, now=t_back + settle + 5)
        assert store.peers[primary]["name"] == "router-a"

    def test_election_survives_restart(self, tmp_path):
        store = self._pair(tmp_path)
        store.elect_primary(P24)
        self._set_online(store, "router-a", False)
        primary, _e, _ = store.elect_primary(P24)
        assert store.peers[primary]["name"] == "router-b"
        store2 = PeersStore(str(tmp_path / "peers.json"),
                            str(tmp_path / "acls.json"))
        primary, _e, _ = store2.elect_primary(P24)
        assert store2.peers[primary]["name"] == "router-b"

    def test_revoke_prunes_and_reelects(self, tmp_path):
        store = self._pair(tmp_path)
        store.elect_primary(P24)
        store.revoke_route("router-a", P24)
        primary, eligible, _ = store.elect_primary(P24)
        assert store.peers[primary]["name"] == "router-b"
        assert [store.peers[u]["name"] for u in eligible] == ["router-b"]
        # revoke the last member: group dissolves, prefix vanishes entirely
        store.revoke_route("router-b", P24)
        primary, eligible, _ = store.elect_primary(P24)
        assert primary is None and eligible == []
        assert store.routes_ha_view("router-b") == {}


# ------------------------------------------------- netmap view + blackholes
class TestNetmapHA:
    def test_served_prefix_only_under_elected_primary(self, tmp_path):
        store = make_store(tmp_path)
        mk_router(store, "client-x", "192.168.50.9")
        for i, name in enumerate(["router-a", "router-b"]):
            mk_router(store, name, "192.168.77.%d" % (i + 1))
            advertise(store, name, [P24], now=1000.0 + i)
            store.approve_route(name, P24)
        peers = store.get_peers(source_name="client-x") or []
        owners = [p["name"] for p in peers
                  if P24 in (p.get("approved_routes") or "")]
        assert owners == ["router-a"], "non-primary members serve nothing"
        # failover: primary goes down -> the SAME prefix moves to router-b
        # on the next netmap, never to both at once
        with store.lock:
            store.peers[store.name_index["router-a"]]["online"] = False
            store._save_unlocked()
        peers = store.get_peers(source_name="client-x") or []
        owners = [p["name"] for p in peers
                  if P24 in (p.get("approved_routes") or "")]
        assert owners == ["router-b"]

    def test_blackhole_pin_for_down_narrow_group(self, tmp_path):
        """The no-fallback rule (R1 D10): every router of a more-specific
        prefix is down while a broader prefix is served => the netmap pins
        the narrow prefix blackhole, it must NOT ride the /16."""
        store = make_store(tmp_path)
        mk_router(store, "router-narrow", "192.168.66.1")
        advertise(store, "router-narrow", ["10.90.5.0/24"])
        assert store.approve_route("router-narrow", "10.90.5.0/24")[0]
        # narrow group goes fully down BEFORE the broad approval exists
        with store.lock:
            store.peers[store.name_index["router-narrow"]]["online"] = False
            store._save_unlocked()
        mk_router(store, "router-wide", "192.168.55.1")
        advertise(store, "router-wide", ["10.90.0.0/16"])
        assert store.approve_route("router-wide", "10.90.0.0/16")[0]
        mk_router(store, "client-x", "192.168.50.9")
        view = store.routes_ha_view("client-x")
        assert "10.90.5.0/24" in view["blackholes"]
        served = [e["cidr"] for e in view["prefixes"]]
        assert "10.90.0.0/16" in served

    def test_no_blackhole_for_uncovered_down_prefix(self, tmp_path):
        store = make_store(tmp_path)
        mk_router(store, "client-x", "192.168.50.9")
        mk_router(store, "router-narrow", "192.168.66.1")
        advertise(store, "router-narrow", ["10.77.0.0/24"])
        assert store.approve_route("router-narrow", "10.77.0.0/24")[0]
        with store.lock:
            store.peers[store.name_index["router-narrow"]]["online"] = False
            store._save_unlocked()
        mk_router(store, "router-wide", "192.168.55.1")
        advertise(store, "router-wide", ["10.90.0.0/16"])
        store.approve_route("router-wide", "10.90.0.0/16")
        view = store.routes_ha_view("client-x")
        assert view["blackholes"] == [], "nothing broader covers 10.77/16"


# ------------------------------------------------------- published timers
class TestPublishedTimers:
    def test_failover_constant_single_source_of_truth(self):
        assert client_routes.ROUTE_FAILOVER_S == shomescale_routes.FAILOVER_S
        assert client_routes.ROUTE_FAILOVER_WITHDRAW_S == \
            shomescale_routes.FAILOVER_WG_DOWN_S
        assert client_routes.ROUTE_FAILOVER_S == 165  # documented value

    def test_netmap_carries_policy_and_timer(self, tmp_path):
        store = make_store(tmp_path)
        mk_router(store, "client-x", "192.168.50.9")
        mk_router(store, "router-a", "192.168.77.1")
        advertise(store, "router-a", [P24])
        store.approve_route("router-a", P24)
        view = store.routes_ha_view("client-x")
        assert view["policy"] == "active-passive"
        assert view["failover_s"] == 165
        assert view["settle_s"] == 300
        assert view["prefixes"][0]["routers"] == ["router-a"]


# --------------------------------------------- client-side blackhole logic
class _FakeKernel:
    """Minimal route-table model for the RouteManager blackhole tests."""

    def __init__(self):
        self.unicast = {}    # cidr -> dev
        self.blackholes = {}  # cidr -> proto

    def __call__(self, argv):
        argv = [str(a) for a in argv]
        if argv[:3] == ["ip", "-j", "route"] and "show" in argv:
            if "blackhole" in argv:
                rows = [{"dst": c, "protocol": p}
                        for c, p in self.blackholes.items()]
            else:
                rows = [{"dst": c, "dev": d, "protocol": "static"}
                        for c, d in self.unicast.items()
                        if d == argv[argv.index("dev") + 1]]
            return 0, json.dumps(rows)
        if argv[:3] == ["ip", "route", "replace"] and "blackhole" in argv:
            # real iproute2 order: ip route replace blackhole <cidr> proto <p>
            self.blackholes[argv[argv.index("blackhole") + 1]] = \
                argv[argv.index("proto") + 1]
            return 0, ""
        if argv[:3] == ["ip", "route", "replace"]:
            self.unicast[argv[3]] = argv[argv.index("dev") + 1]
            return 0, ""
        if argv[:3] == ["ip", "route", "del"] and "blackhole" in argv:
            cidr = argv[argv.index("blackhole") + 1] \
                if argv.index("blackhole") + 1 < len(argv) else argv[4]
            self.blackholes.pop(cidr, None)
            return 0, ""
        if argv[:3] == ["ip", "route", "del"]:
            self.unicast.pop(argv[3], None)
            return 0, ""
        raise AssertionError("unexpected argv %r" % (argv,))


class TestClientBlackholes:
    def _mgr(self, kernel):
        return client_routes.RouteManager(interface="wg0", runner=kernel)

    def test_blackhole_installed_and_removed_with_netmap(self):
        kernel = _FakeKernel()
        mgr = self._mgr(kernel)
        peers = [{"name": "wide", "allowed_ips": "100.64.0.2/32",
                  "approved_routes": "10.90.0.0/16"}]
        mgr.set_blackholes(["10.90.5.0/24"])
        assert mgr.tick(peers, {"subnet_routing": True}, me="client-x")
        assert "10.90.5.0/24" in kernel.blackholes
        assert mgr.verify()
        # the broader prefix IS served, but the narrow probe destination
        # is pinned: the derivation never "widens" on its own
        assert mgr.desired.get("10.90.0.0/16") == "wide"
        # netmap stops pinning (group came back) => pin removed
        mgr.set_blackholes([])
        assert mgr.tick(peers, {"subnet_routing": True}, me="client-x")
        assert kernel.blackholes == {}

    def test_blackhole_inactive_without_netmap_field(self):
        kernel = _FakeKernel()
        mgr = self._mgr(kernel)
        peers = [{"name": "r", "allowed_ips": "100.64.0.2/32",
                  "approved_routes": P24}]
        assert mgr.tick(peers, {"subnet_routing": True}, me="client-x")
        assert kernel.blackholes == {}
        assert mgr.current_blackholes() == set()  # never activated

    def test_hairpin_guard_suppresses_own_prefix_via_peer(self):
        kernel = _FakeKernel()
        mgr = self._mgr(kernel)
        peers = [{"name": "peer", "allowed_ips": "100.64.0.3/32",
                  "approved_routes": P24}]
        mgr.set_own_prefixes([P24])
        assert mgr.tick(peers, {"subnet_routing": True}, me="standby")
        assert mgr.hairpin_suppressed == {P24}
        assert mgr.hairpin_events == 1
        assert P24 not in mgr.desired
        assert P24 not in kernel.unicast
        # pump again: counter for the CONDITION is stable (one event)
        mgr.tick(peers, {"subnet_routing": True}, me="standby")
        assert mgr.hairpin_events == 1

    def test_hairpin_guard_clears_when_peer_stops_serving(self):
        kernel = _FakeKernel()
        mgr = self._mgr(kernel)
        peers = [{"name": "peer", "allowed_ips": "100.64.0.3/32",
                  "approved_routes": P24}]
        mgr.set_own_prefixes([P24])
        mgr.tick(peers, {"subnet_routing": True}, me="standby")
        assert mgr.hairpin_suppressed == {P24}
        mgr.set_own_prefixes([])  # this node no longer advertises it
        mgr.tick(peers, {"subnet_routing": True}, me="standby")
        assert mgr.hairpin_suppressed == set()
        assert mgr.desired.get(P24) == "peer"  # normal route again
