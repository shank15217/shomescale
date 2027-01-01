"""R10-IMPL-LOCAL: local_endpoints advertisement + candidate seam tests.

Covers the decision-matrix rows this card owns (t_3c1ed27c D6):
  R5 (unit half): non-/24 prefix derivation + candidate enumeration
  R6:             older peer/client compatibility (byte-identical views)
plus the validation units (RFC1918 filter, entry cap), the aim guard,
the seam contract R10-IMPL-PATH consumes, and the server fail-soft
hello + relay_b netmap pass-through. Netns half of R5 lives in
tests/acceptance/test_local_endpoints_r10_netns.py.
"""

import pytest

import client_candidates as cc
import shared
from shomescale_store import PeersStore


@pytest.fixture(autouse=True)
def _pin_own_iface_enumeration(monkeypatch):
    """A2 made the aim guard enumerate our own physical interfaces. Pin a
    synthetic table (primary 192.168.1.10 + secondary 10.5.0.7) so every
    row in this file is host-independent, and reset the 30 s TTL cache
    around each test (mirrors the _GW_CACHE reset convention)."""
    fixed = (frozenset(), 0.0)
    monkeypatch.setattr(cc, "_OWN_CACHE", fixed)
    monkeypatch.setattr(
        cc, "physical_addrs",
        lambda table=None: {"eth0": ("192.168.1.10", 24),
                            "wlan0": ("10.5.0.7", 16)})
    yield
    cc._OWN_CACHE = fixed


# --------------------------------------------------------------------------
# shared.sanitize_local_endpoints — server trust-boundary filter
# --------------------------------------------------------------------------
class TestSanitize:
    def test_valid_rfc1918_survive(self):
        eps = ["192.168.1.10:51820", "10.0.0.5:51820", "172.16.9.9:12345"]
        clean, dropped = shared.sanitize_local_endpoints(eps)
        assert clean == eps and dropped == 0

    def test_non_private_and_junk_dropped_counted(self):
        eps = ["192.168.1.5:51820",        # good
               "8.8.8.8:53",               # public
               "127.0.0.1:51820",          # loopback
               "169.254.9.9:51820",        # link-local
               "100.64.1.2:51820",         # CGNAT/mesh space
               "224.0.0.251:5353",         # multicast (mDNS bait — refused)
               "not-an-endpoint",          # garbage
               "evil.example.com:51820",   # hostname
               "192.168.1.5:51820\r\nPreUp=rm -rf /",  # injection class
               ]
        clean, dropped = shared.sanitize_local_endpoints(eps)
        assert clean == ["192.168.1.5:51820"]
        assert dropped == len(eps) - 1

    def test_ipv6_refused_this_release(self):
        clean, dropped = shared.sanitize_local_endpoints(
            ["[fd00::1]:51820", "fd00::1:51820"])
        assert clean == [] and dropped == 2

    def test_duplicates_dropped(self):
        clean, dropped = shared.sanitize_local_endpoints(
            ["10.1.1.1:51820", "10.1.1.1:51820"])
        assert clean == ["10.1.1.1:51820"] and dropped == 1

    def test_cap_eight(self):
        eps = ["10.0.0.%d:51820" % i for i in range(1, 13)]
        clean, dropped = shared.sanitize_local_endpoints(eps)
        assert len(clean) == shared.MAX_LOCAL_ENDPOINTS == 8
        assert dropped == 4

    def test_non_list_input(self):
        for bad in ("192.168.1.1:51820", {"a": 1}, 42):
            clean, dropped = shared.sanitize_local_endpoints(bad)
            assert clean == [] and dropped == 1
        clean, dropped = shared.sanitize_local_endpoints(None)
        assert clean == [] and dropped == 0

    def test_is_rfc1918(self):
        assert shared.is_rfc1918("10.255.255.255")
        assert shared.is_rfc1918("172.31.0.1")
        assert not shared.is_rfc1918("172.32.0.1")
        assert not shared.is_rfc1918("100.64.0.1")
        assert not shared.is_rfc1918("1.1.1.1")
        assert not shared.is_rfc1918("nope")


# --------------------------------------------------------------------------
# R5 (unit half): real-prefix derivation, both /24 sites (startup + flap)
# --------------------------------------------------------------------------
class TestPrefixDerivation:
    def test_real_prefix_not_24(self):
        table = {"eth0": ("10.1.2.3", 22)}
        assert cc.derive_local_subnet("10.1.2.3", table=table) == "10.1.0.0/22"

    def test_flap_rederive_uses_new_table(self):
        # DHCP renewal moves us 10.1.2.3//22 -> 192.168.9.9//24: the SAME
        # function the flap hunk calls must yield the new REAL prefix.
        assert cc.derive_local_subnet(
            "192.168.9.9", table={"eth0": ("192.168.9.9", 24)}
        ) == "192.168.9.0/24"

    def test_containment_match(self):
        table = {"eth0": ("10.1.2.3", 22)}
        assert cc.derive_local_subnet("10.1.3.7", table=table) == "10.1.0.0/22"

    def test_unreadable_mask_falls_back_to_legacy_24(self):
        assert cc.derive_local_subnet(
            "10.1.2.3", table={"eth0": ("10.1.2.3", None)}
        ) == "10.1.2.0/24"
        assert cc.derive_local_subnet("10.1.2.3", table={}) == "10.1.2.0/24"

    def test_none_ip(self):
        assert cc.derive_local_subnet(None) is None

    def test_no_24_hardcode_left_in_daemon(self):
        # The audit trap: the /24 guess existed at BOTH daemon sites.
        # The CODE must be gone from the daemon entirely (fallback lives
        # once, inside client_candidates._fallback_subnet; historical
        # wording may survive in comments only).
        import inspect
        src = inspect.getsource(__import__("client_daemon"))
        assert 'local_subnet = "%s.%s.%s.0/24"' not in src
        assert 'f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"' not in src
        assert 'local_subnet = client_candidates.derive_local_subnet' \
            in src  # both sites call the ONE function


class TestAdvertisement:
    TABLE = {
        "eth0": ("192.168.1.10", 24),
        "wlan0": ("10.5.0.7", 16),
        "wg0": ("100.64.0.9", 10),      # tunnel: never advertised
        "tun1": ("10.7.0.2", 24),       # tunnel: never advertised
        "docker0": ("172.17.0.1", 16),  # virtual LAN: never advertised
        "veth99": ("10.9.9.9", 24),     # container veth: never advertised
        "br-3ff2": ("172.18.0.1", 16),  # docker bridge: never advertised
        "eth1": ("203.0.113.5", 24),    # public: never advertised
    }

    def test_physical_rfc1918_only_primary_first(self):
        eps = cc.advertise_local_endpoints(51820, primary_ip="10.5.0.7",
                                           table=self.TABLE)
        assert eps == ["10.5.0.7:51820", "192.168.1.10:51820"]

    def test_no_primary_still_advertises_island_lan(self):
        # get_local_ip()'s 8.8.8.8 probe fails on an island LAN; the
        # advertisement is table-driven, so it works anyway (audit
        # blocker #2).
        eps = cc.advertise_local_endpoints(51820, primary_ip=None,
                                           table={"eth0": ("10.1.2.3", 24)})
        assert eps == ["10.1.2.3:51820"]

    def test_cap_enforced(self):
        table = {"eth%d" % i: ("10.0.0.%d" % (i + 1), 24) for i in range(10)}
        eps = cc.advertise_local_endpoints(51820, primary_ip=None,
                                           table=table)
        assert len(eps) == shared.MAX_LOCAL_ENDPOINTS

    def test_enumeration_failure_advertises_nothing(self):
        assert cc.advertise_local_endpoints(51820, primary_ip=None,
                                            table={}) == []


class TestGatewayParse:
    def test_parse_and_cache(self, tmp_path, monkeypatch):
        route = tmp_path / "route"
        gw_le = "0101A8C0"  # 192.168.1.1 little-endian hex
        route.write_text(
            "Iface\tDestination\tGateway \tFlags\tRef\tUse\tMetric\n"
            "eth0\t00000000\t%s\t0003\t0\t0\t100\n"
            "eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\n" % gw_le)
        monkeypatch.setattr(cc, "_PROC_ROUTE", str(route))
        monkeypatch.setattr(cc, "_GW_CACHE", (None, 0.0))
        assert cc.default_gateway_ip() == "192.168.1.1"
        # Cached: point at a broken file; value stays (30 s TTL).
        monkeypatch.setattr(cc, "_PROC_ROUTE", str(tmp_path / "gone"))
        assert cc.default_gateway_ip() == "192.168.1.1"

    def test_no_default_route_islands(self, tmp_path, monkeypatch):
        route = tmp_path / "route"
        route.write_text(
            "Iface\tDestination\tGateway \tFlags\tRef\tUse\tMetric\n"
            "eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\n")
        monkeypatch.setattr(cc, "_PROC_ROUTE", str(route))
        monkeypatch.setattr(cc, "_GW_CACHE", (None, 0.0))
        assert cc.default_gateway_ip() is None


# --------------------------------------------------------------------------
# Aim guard + seam contract (R10-IMPL-PATH consumes exactly this)
# --------------------------------------------------------------------------
class TestAimGuard:
    def test_matrix(self):
        ok = cc.is_provable_candidate("10.7.7.7:51820",
                                      local_ip="192.168.1.10",
                                      gateway_ip="192.168.1.1")
        assert ok is True
        for bad, why in [
            ("192.168.1.10:51820", "own primary IP"),
            ("192.168.1.1:51820", "default gateway"),
            ("100.64.5.6:51820", "mesh/CGNAT"),
            ("8.8.8.8:53", "public"),
            ("127.0.0.1:51820", "loopback"),
            ("169.254.1.1:51820", "link-local"),
            ("224.0.0.1:51820", "multicast"),
            ("nope:51820", "garbage"),
            ("192.168.1.5:0", "bad port"),
            ("192.168.1.5", "missing port"),
        ]:
            assert cc.is_provable_candidate(
                bad, local_ip="192.168.1.10",
                gateway_ip="192.168.1.1") is False, why

    def test_gateway_autoresolved_when_unspecified(self, tmp_path,
                                                   monkeypatch):
        route = tmp_path / "route"
        route.write_text(
            "Iface\tDestination\tGateway\tFlags\tRef\tUse\tMetric\n"
            "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\n")
        monkeypatch.setattr(cc, "_PROC_ROUTE", str(route))
        monkeypatch.setattr(cc, "_GW_CACHE", (None, 0.0))
        assert cc.is_provable_candidate("192.168.1.1:51820",
                                        local_ip="192.168.1.10") is False


# --------------------------------------------------------------------------
# A2 (t_292b7da9): the docstring's "NOT one of our own interface addresses"
# is now CODE — the guard consults the physical-interface enumeration, so a
# hostile peer cannot aim WG packets at a secondary local interface.
# --------------------------------------------------------------------------
class TestOwnInterfaceAimGuard:
    OWN = {"192.168.1.10", "10.5.0.7"}

    def test_secondary_own_interface_rejected(self):
        # The primary (192.168.1.10) was always excluded via local_ip;
        # the SECONDARY own interface is the A2 closure. A neighbour on
        # the same secondary subnet stays provable.
        assert cc.is_provable_candidate(
            "10.5.0.7:51820", local_ip="192.168.1.10",
            gateway_ip="192.168.1.1", own_addrs=self.OWN) is False
        assert cc.is_provable_candidate(
            "10.5.0.8:51820", local_ip="192.168.1.10",
            gateway_ip="192.168.1.1", own_addrs=self.OWN) is True

    def test_own_addrs_auto_resolved_from_enumeration(self, monkeypatch):
        # Without an explicit set the guard enumerates physical
        # interfaces itself (wg0 is filtered out by design; its mesh IP
        # is covered by the CGNAT rule instead).
        monkeypatch.setattr(cc, "_OWN_CACHE", (frozenset(), 0.0))
        monkeypatch.setattr(
            cc, "physical_addrs",
            lambda table=None: {"eth0": ("192.168.1.10", 24),
                                "wlan0": ("10.5.0.7", 16),
                                "wg0": ("100.64.0.9", 10)})
        assert cc.is_provable_candidate("10.5.0.7:51820",
                                        local_ip="192.168.1.10",
                                        gateway_ip="192.168.1.1") is False
        assert cc.is_provable_candidate("192.168.1.10:51820",
                                        local_ip="192.168.1.10",
                                        gateway_ip="192.168.1.1") is False
        assert cc.is_provable_candidate("10.5.0.8:51820",
                                        local_ip="192.168.1.10",
                                        gateway_ip="192.168.1.1") is True

    def test_seam_drops_own_secondary_interface(self, monkeypatch):
        # End-to-end at the seam: a hostile netmap entry equal to our own
        # secondary iface never yields a Candidate; honest ones survive.
        monkeypatch.setattr(cc, "_OWN_CACHE", (frozenset(), 0.0))
        monkeypatch.setattr(
            cc, "physical_addrs",
            lambda table=None: {"eth0": ("192.168.1.10", 24),
                                "wlan0": ("10.5.0.7", 16)})
        peer = {"local_endpoints": ["10.5.0.7:51820", "10.7.7.7:51820"]}
        cands = cc.peer_local_candidates(
            peer, local_ip="192.168.1.10", local_subnet="192.168.1.0/24",
            gateway_ip="192.168.1.1")
        assert [c.endpoint for c in cands] == ["10.7.7.7:51820"]

    def test_own_cache_honours_ttl(self, monkeypatch):
        calls = []

        def _counting(table=None):
            calls.append(1)
            return {"eth0": ("192.168.1.10", 24)}

        monkeypatch.setattr(cc, "_OWN_CACHE", (frozenset(), 0.0))
        monkeypatch.setattr(cc, "physical_addrs", _counting)
        assert cc.own_interface_ips() == frozenset({"192.168.1.10"})
        assert cc.own_interface_ips() == frozenset({"192.168.1.10"})
        assert len(calls) == 1  # second read served from the 30 s cache


# --------------------------------------------------------------------------
# A3 (QA N1, t_292b7da9): defence-in-depth — the seam itself never returns
# more than shared.MAX_LOCAL_ENDPOINTS, even if an upstream cap regressed.
# --------------------------------------------------------------------------
class TestSeamCap:
    def _eps(self, n):
        return ["10.7.7.%d:51820" % i for i in range(1, n + 1)]

    def _seam(self, eps):
        return cc.peer_local_candidates(
            {"local_endpoints": eps}, local_ip="192.168.1.10",
            local_subnet="192.168.1.0/24", gateway_ip="192.168.1.1")

    def test_over_cap_returns_at_most_cap(self):
        cap = shared.MAX_LOCAL_ENDPOINTS
        eps = self._eps(cap + 4)
        cands = self._seam(eps)
        assert len(cands) == cap
        # The cap keeps the RANKED head, never an arbitrary slice
        # (all lan_routed here => lowest address first).
        assert [c.endpoint for c in cands] == eps[:cap]

    def test_exactly_cap_unaffected(self):
        cap = shared.MAX_LOCAL_ENDPOINTS
        cands = self._seam(self._eps(cap))
        assert len(cands) == cap

    def test_cap_applies_after_aim_guard(self):
        # Over-cap input where the head is guard-filtered: the cap counts
        # PROVABLE entries, so junk never starves the list.
        cap = shared.MAX_LOCAL_ENDPOINTS
        eps = ["192.168.1.10:51820", "8.8.8.8:53"] + self._eps(cap)
        cands = self._seam(eps)
        assert len(cands) == cap
        assert cands[0].endpoint == "10.7.7.1:51820"


class TestSeamContract:
    PEER = {
        "name": "nas",
        "local_endpoint": "192.168.1.44:51820",
        "local_endpoints": ["10.7.7.7:51820", "192.168.1.44:51820",
                            "192.168.1.10:51820",   # own IP: excluded
                            "8.8.8.8:51820",        # guard-filtered
                            "100.64.2.2:51820"],    # guard-filtered
    }

    def test_ordering_and_sublabels(self):
        cands = cc.peer_local_candidates(
            self.PEER, local_ip="192.168.1.10",
            local_subnet="192.168.1.0/24", gateway_ip="192.168.1.1")
        assert [c.endpoint for c in cands] == [
            "192.168.1.44:51820",   # same real prefix first
            "10.7.7.7:51820",       # routed-local second
        ]
        assert [c.sub_label for c in cands] == ["lan_same_subnet",
                                                "lan_routed"]
        assert all(c.path_type == "LAN_DIRECT" for c in cands)
        assert all(c.evidence == "directory-asserted" for c in cands)
        assert all(not c.is_expired() for c in cands)
        assert all(c.expires_at > 0 for c in cands)

    def test_non24_same_subnet_ranks_same(self):
        # /22 site: a peer one subnet over is STILL same-prefix (this is
        # what the old /24 guess broke).
        cands = cc.peer_local_candidates(
            {"local_endpoints": ["10.1.3.9:51820"]},
            local_ip="10.1.2.3", local_subnet="10.1.0.0/22",
            gateway_ip="10.1.0.1")
        assert cands[0].sub_label == "lan_same_subnet"

    def test_r6_older_peer_single_local_endpoint(self):
        cands = cc.peer_local_candidates(
            {"local_endpoint": "192.168.1.44:51820"},
            local_ip="192.168.1.10", local_subnet="192.168.1.0/24",
            gateway_ip="192.168.1.1")
        assert [c.endpoint for c in cands] == ["192.168.1.44:51820"]
        assert cands[0].sub_label == "lan_same_subnet"

    def test_no_local_ip_no_candidates(self):
        assert cc.peer_local_candidates(self.PEER, local_ip=None,
                                        local_subnet=None) == []

    def test_all_unprovable_yields_empty(self):
        peer = {"local_endpoints": ["192.168.1.10:51820",
                                    "192.168.1.1:51820"]}
        assert cc.peer_local_candidates(
            peer, local_ip="192.168.1.10",
            local_subnet="192.168.1.0/24", gateway_ip="192.168.1.1") == []

    def test_candidate_dict_shape(self):
        c = cc.peer_local_candidates(
            {"local_endpoints": ["10.9.9.9:51820"]},
            local_ip="10.1.2.3", local_subnet="10.1.0.0/22")[0]
        d = c.to_dict()
        assert set(d) == {"path_type", "sub_label", "endpoint",
                          "evidence", "expires_at"}
        assert d["expires_at"] > 0
        expired = cc.Candidate("LAN_DIRECT", "lan_routed", "10.9.9.9:51820",
                               "directory-asserted", expires_at=1.0)
        assert expired.is_expired()


# --------------------------------------------------------------------------
# Store: persistence, distribution, backward compatibility
# --------------------------------------------------------------------------
def _store(tmp_path):
    return PeersStore(str(tmp_path / "peers.json"), None)


def _register(store, name):
    ok, resp = store.register(name, "pub-" + name, "1.2.3.4:51820")
    assert ok
    return resp["uuid"]


# The exact key set a peer entry carried BEFORE R10 (baseline for R6).
PRE_R10_KEYS = {"name", "uuid", "pubkey", "endpoint", "local_endpoint",
                "internal_ip", "allowed_ips", "approved_routes",
                "key_generation", "nat_type", "home_region",
                "observed_endpoint"}


class TestStoreDistribution:
    def test_hello_advertises_and_peer_view_carries_field(self, tmp_path):
        store = _store(tmp_path)
        uid_a = _register(store, "laptop")
        _register(store, "nas")
        eps = ["192.168.1.44:51820", "10.7.7.7:51820"]
        ok, resp = store.hello(uid_a, "9.9.9.9:51820",
                               local_endpoint="192.168.1.44:51820",
                               local_endpoints=eps)
        assert ok
        peers = store.get_peers(source_name="nas")
        mine = [p for p in peers if p["uuid"] == uid_a][0]
        assert mine["local_endpoints"] == eps

    def test_r6_peer_that_never_advertises_gets_pre_r10_keys(self, tmp_path):
        store = _store(tmp_path)
        _register(store, "laptop")
        _register(store, "oldnode")
        ok, resp = store.hello("oldnode", "9.9.9.9:1",
                               local_endpoint="192.168.1.2:1")
        assert ok
        peers = store.get_peers(source_name="laptop")
        old = [p for p in peers if p["name"] == "oldnode"][0]
        assert "local_endpoints" not in old
        assert set(old) == PRE_R10_KEYS

    def test_store_resanitizes_untrusted_list(self, tmp_path):
        store = _store(tmp_path)
        uid = _register(store, "liar")
        ok, _ = store.hello(uid, "9.9.9.9:1",
                            local_endpoints=["8.8.8.8:53", "10.2.2.2:51820",
                                             "evil:1"])
        assert ok  # fail-soft: never sinks the hello
        peers = store.get_peers(source_name="liar", include_self=True)
        me = [p for p in peers if p["uuid"] == uid][0]
        assert me["local_endpoints"] == ["10.2.2.2:51820"]

    def test_absent_key_preserves_list_change_bumps_seq(self, tmp_path):
        store = _store(tmp_path)
        uid = _register(store, "laptop")
        store.hello(uid, "9.9.9.9:1", local_endpoints=["10.1.1.1:51820"])
        seq1 = store.netmap_seq
        store.hello(uid, "9.9.9.9:1")  # no key: untouched, no bump
        assert store.netmap_seq == seq1
        store.hello(uid, "9.9.9.9:1", local_endpoints=["10.1.1.1:51820"])
        assert store.netmap_seq == seq1  # SAME list: no bump
        store.hello(uid, "9.9.9.9:1", local_endpoints=["10.1.1.2:51820"])
        assert store.netmap_seq == seq1 + 1  # real change: bump
        # Clearing: empty list replaces (field then absent in views).
        store.hello(uid, "9.9.9.9:1", local_endpoints=[])
        peers = store.get_peers(source_name="laptop", include_self=True)
        me = [p for p in peers if p["uuid"] == uid][0]
        assert "local_endpoints" not in me

    def test_acl_and_revocation_still_gate_the_field(self, tmp_path):
        store = _store(tmp_path)
        uid_a = _register(store, "alpha")
        _register(store, "beta")
        store.hello(uid_a, "9.9.9.9:1",
                    local_endpoints=["10.1.1.1:51820"])
        assert any(p["uuid"] == uid_a
                   for p in store.get_peers(source_name="beta"))
        store.revoke_peer(uid_a)
        assert not any(p["uuid"] == uid_a
                       for p in store.get_peers(source_name="beta"))


# --------------------------------------------------------------------------
# Server dispatch: fail-soft hello + relay_b pass-through
# --------------------------------------------------------------------------
class TestServerHello:
    def _hello(self, tmp_path, req_extra):
        import server as server_mod
        store = _store(tmp_path)
        uid = _register(store, "node")
        req = {"action": "hello", "uuid": uid, "port": 51820}
        req.update(req_extra)
        resp = server_mod._dispatch_peer(
            "hello", req, {"uuid": uid}, ("9.9.9.9", 4444), store)
        return store, uid, resp

    def test_valid_list_stored(self, tmp_path):
        store, uid, resp = self._hello(
            tmp_path, {"local_endpoint": "192.168.1.9:51820",
                       "local_endpoints": ["192.168.1.9:51820",
                                           "10.3.3.3:51820"]})
        assert resp["status"] == "ok"
        with store.lock:
            assert store.peers[uid]["local_endpoints"] == [
                "192.168.1.9:51820", "10.3.3.3:51820"]

    def test_junk_dropped_hello_survives(self, tmp_path):
        store, uid, resp = self._hello(
            tmp_path, {"local_endpoints": ["10.3.3.3:51820", "8.8.8.8:53",
                                           "100.64.1.1:51820", ""]})
        assert resp["status"] == "ok"  # never sunk
        with store.lock:
            assert store.peers[uid]["local_endpoints"] == ["10.3.3.3:51820"]

    def test_all_invalid_clears(self, tmp_path):
        store, uid, resp = self._hello(
            tmp_path, {"local_endpoints": ["bad", "worse"]})
        assert resp["status"] == "ok"
        with store.lock:
            assert store.peers[uid]["local_endpoints"] == []

    def test_no_key_leaves_untouched(self, tmp_path):
        store, uid, _ = self._hello(
            tmp_path, {"local_endpoints": ["10.3.3.3:51820"]})
        resp = server_mod_hello_again(store, uid)
        assert resp["status"] == "ok"
        with store.lock:
            assert store.peers[uid]["local_endpoints"] == ["10.3.3.3:51820"]


def server_mod_hello_again(store, uid):
    import server as server_mod
    return server_mod._dispatch_peer(
        "hello", {"action": "hello", "uuid": uid, "port": 51820},
        {"uuid": uid}, ("9.9.9.9", 4444), store)


class TestRelayBPassThrough:
    def teardown_method(self):
        import server as server_mod
        server_mod.set_relay_b_advertise(None)

    def test_absent_by_default_present_when_advertised(self, tmp_path):
        import server as server_mod
        store = _store(tmp_path)
        uid = _register(store, "node")
        resp = server_mod._dispatch_peer(
            "get_peers", {}, {"uuid": uid}, ("1.2.3.4", 1), store)
        assert "relay_b" not in resp
        server_mod.set_relay_b_advertise("relay.example.net:42042")
        resp = server_mod._dispatch_peer(
            "get_peers", {}, {"uuid": uid}, ("1.2.3.4", 1), store)
        assert resp["relay_b"] == {"endpoint": "relay.example.net:42042"}
        server_mod.set_relay_b_advertise(None)
        resp = server_mod._dispatch_peer(
            "get_peers", {}, {"uuid": uid}, ("1.2.3.4", 1), store)
        assert "relay_b" not in resp

    def test_injection_refused(self):
        import server as server_mod
        with pytest.raises(ValueError):
            server_mod.set_relay_b_advertise("relay.example.net:42042 x")
        with pytest.raises(ValueError):
            server_mod.set_relay_b_advertise("evil\nPreUp=x")


class TestMetricsFamily:
    def test_family_declared_and_incrementable(self):
        import shomescale_metrics as sm
        fam = "shomescaled_local_endpoint_entries_dropped_total"
        assert fam in sm.FAMILIES and sm.FAMILIES[fam][0] == "counter"
        reg = sm.MetricsRegistry()
        reg.inc(fam, value=3)
        assert "shomescaled_local_endpoint_entries_dropped_total 3" in \
            reg.render()
