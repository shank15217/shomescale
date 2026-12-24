"""S4c netcheck unit tests (task t_1cbfe699 AC1 + control-plane posture).

The deterministic table drives synthetic STUN/PCP responses through the
SAME netcheck() code path the daemon uses, via the `classify` injection
hook — no timing dependence. The pairwise outcome matrix is pinned as a
test table, not prose (R1 §2.6).
"""

import json

import pytest

import client_nat
import shomescale_netcheck as nc


def _fake_classify(nat_type, responded):
    def _f(servers, timeout=2.0, local_ip=None):
        return nat_type, {"responded": dict(responded),
                          "reason": "synthetic"}
    return _f


# ---------------------------------------------------------------------------
# deterministic report table (AC1)
# ---------------------------------------------------------------------------

# (name, nat_type, responders' views, expect: udp, ipv4, varies)
TABLE = [
    ("eim_two_responders_same_view", "eim",
     {"r1": "203.0.113.9:41000", "r2": "203.0.113.9:41000"},
     True, "203.0.113.9:41000", False),
    ("edm_two_responders_different_ports", "edm",
     {"r1": "203.0.113.9:42000", "r2": "203.0.113.9:42001"},
     True, "203.0.113.9:42000", True),
    ("edm_different_ips", "edm",
     {"r1": "203.0.113.9:42000", "r2": "198.51.100.2:42000"},
     True, "203.0.113.9:42000", True),
    ("no_nat_mapped_equals_source", "no_nat",
     {"r1": "192.168.1.50:51820", "r2": "192.168.1.50:51820"},
     True, "192.168.1.50:51820", False),
    ("single_responder_unknown", "unknown",
     {"r1": "203.0.113.9:41000"},
     True, "203.0.113.9:41000", None),
    ("nothing_answered_udp_blocked", "unknown", {},
     False, None, None),
]


@pytest.mark.parametrize("name,nat,views,udp,ipv4,varies", TABLE)
def test_netcheck_report_table(name, nat, views, udp, ipv4, varies):
    report = nc.netcheck(servers=[("127.0.0.1", 1), ("127.0.0.1", 2)],
                         classify=_fake_classify(nat, views))
    assert report["udp"] is udp, name
    assert report["udp_blocked"] is (not udp), name
    assert report["ipv4"] == ipv4, name
    assert report["mapping_varies_by_dest"] == varies, name
    assert report["nat_type"] == nat, name
    assert report["port_mapping"] == "none", name   # no mapper wired in
    assert report["hairpin"] is None, name          # not probed by default


def test_report_is_mapping_and_json_round_trip():
    report = nc.netcheck(servers=(), classify=_fake_classify("eim", {}))
    dict(report)                      # Mapping protocol works
    assert set(report) == set(nc.REPORT_FIELDS)
    assert report["mapping_varies_by_dest"] == report.mapping_varies_by_dest
    js = json.dumps(report.to_dict(), sort_keys=True)
    assert json.loads(js)["nat_type"] == "eim"
    with pytest.raises(KeyError):
        report["nope_not_a_field"]


def test_live_stun_responders_eim_vs_edm():
    """Same assertions as acceptance NAT-06 but in the default tier."""
    from tests.acceptance.fixtures import f_stun
    eims = [f_stun.StunResponder(policy="eim") for _ in range(2)]
    edms = [f_stun.StunResponder(policy="edm", fixed_port=45000 + i)
            for i in range(2)]
    for r in eims + edms:
        r.start()
    try:
        eim = nc.netcheck(servers=[("127.0.0.1", r.port) for r in eims],
                          timeout=1.0)
        edm = nc.netcheck(servers=[("127.0.0.1", r.port) for r in edms],
                          timeout=1.0)
        assert eim["udp"] is True
        assert eim["mapping_varies_by_dest"] is False
        assert eim["ipv4"] == "203.0.113.9:41000"
        assert edm["mapping_varies_by_dest"] is True
        # client_nat facade resolves it too (NATCHECK_MODULES candidate)
        via_facade = client_nat.netcheck(
            servers=[("127.0.0.1", eims[0].port)], timeout=1.0)
        assert via_facade["udp"] is True
    finally:
        for r in eims + edms:
            r.stop()


def test_netcheck_reports_active_port_mapping():
    class FakeMapper:
        def status(self):
            return {"enabled": True, "state": "mapped", "protocol": "pcp",
                    "endpoint": "203.0.113.7:51821"}

    report = nc.netcheck(servers=(), port_mapper=FakeMapper(),
                         classify=_fake_classify("unknown", {}))
    assert report["port_mapping"] == "pcp"
    assert report["port_mapping_endpoint"] == "203.0.113.7:51821"

    class OffMapper:
        def status(self):
            return {"enabled": False, "state": "disabled",
                    "protocol": None, "endpoint": None}

    report = nc.netcheck(servers=(), port_mapper=OffMapper(),
                         classify=_fake_classify("unknown", {}))
    assert report["port_mapping"] == "none"
    assert report["port_mapping_endpoint"] is None


# ---------------------------------------------------------------------------
# pairwise outcome matrix — encoded, not described (R1 §2.6)
# ---------------------------------------------------------------------------

MATRIX = [
    # noNAT x anything => direct expected
    ("no_nat", "no_nat", "direct"),
    ("no_nat", "easy", "direct"),
    ("no_nat", "hard", "direct"),
    ("easy", "no_nat", "direct"),
    ("hard", "no_nat", "direct"),
    # easy x easy => direct
    ("easy", "easy", "direct"),
    # one hard side is enough to relay
    ("easy", "hard", "relayed"),
    ("hard", "easy", "relayed"),
    ("hard", "hard", "relayed"),
]


@pytest.mark.parametrize("a,b,outcome", MATRIX)
def test_pairwise_outcome_matrix(a, b, outcome):
    assert nc.expected_pair_outcome(a, b) == outcome


def test_unknown_tier_never_promises_a_path():
    assert nc.expected_pair_outcome("", "easy") is None
    assert nc.expected_pair_outcome("hard", "") is None
    assert nc.nat_tier(client_nat.NAT_UNKNOWN) == ""
    assert nc.nat_tier(client_nat.NAT_EIM) == "easy"
    assert nc.nat_tier(client_nat.NAT_EDM) == "hard"
    assert nc.nat_tier(client_nat.NAT_NONE) == "no_nat"


# ---------------------------------------------------------------------------
# control-plane posture: RECORD only, never path-select (R1 D6)
# ---------------------------------------------------------------------------

def test_store_sanitizes_self_report(tmp_path):
    from shomescale_store import PeersStore
    store = PeersStore(str(tmp_path / "peers.json"), None)
    ok, resp = store.register("alice", "pubkey", "1.2.3.4:51820")
    assert ok, resp
    uid = resp["uuid"]
    ok = store.record_netcheck(uid, {
        "udp": True, "udp_blocked": False, "mapping_varies_by_dest": True,
        "hairpin": None, "ipv4": "203.0.113.9:41000",
        "port_mapping": "pcp", "nat_type": "edm",
        "ipv6": None, "ipv6_supported": False,
        "port_mapping_endpoint": "203.0.113.7:51821",
        # hostile / oversized extras: MUST be dropped
        "evidence": {"huge": "x" * 100000},
        "evil": {"nested": [1, 2, 3]},
        "nat_type_bad": "y" * 4000,
    })
    assert ok is True
    with store.lock:
        stored = store.peers[uid]["netcheck"]
    assert stored["mapping_varies_by_dest"] is True
    assert stored["port_mapping"] == "pcp"
    assert "evidence" not in stored and "evil" not in stored
    assert "nat_type_bad" not in stored
    assert store.record_netcheck("ghost", {"udp": True}) is False


def test_netcheck_never_reaches_peer_payload(tmp_path):
    """Peer distribution must not carry the self-report: path selection
    input is what a peer receives, so absence there proves the report
    cannot steer paths on the remote side either."""
    from shomescale_store import PeersStore
    store = PeersStore(str(tmp_path / "peers.json"), None)
    store.register("alice", "pubkey-a", "1.2.3.4:51820")
    store.register("bob", "pubkey-b", "1.2.3.5:51820")
    with store.lock:
        alice_uuid = store.name_index["alice"]
    store.record_netcheck(alice_uuid, {"udp": True,
                                       "mapping_varies_by_dest": True,
                                       "nat_type": "edm",
                                       "port_mapping": "pcp"})
    peers = store.get_peers(source_name="bob", all_peers=True,
                            include_self=False)
    blob = json.dumps(peers)
    assert "netcheck" not in blob
    assert "mapping_varies_by_dest" not in blob


def test_path_selection_code_never_reads_netcheck():
    """Static invariant (R1 D6): the LIVE path-selection machinery never
    consumes the netcheck self-report.

    Parity-train E2 integration carve-out (reviewed): a blanket substring
    scan over client_path.py predates the S4b lane, which legitimately
    carries the token in two NON-selection places:
      * PathManager.state_snapshot()["netcheck"] — report_path/diag display
        placeholder (key pinned by test_nat_path / test_s4b_diag goldens);
      * MeshPair / _classify_edm — NAT-08 acceptance lab façade, constructed
        only by tests; production never feeds it a self-report and it falls
        back to live STUN evidence (>=2 responders).
    Enforced precisely instead: (1) no line mentioning netcheck also
    mentions the selection handles (nat_mgr / PathManager), (2) the
    PathManager class body is token-free EXCEPT the state_snapshot display
    method, (3) daemon rule unchanged (netcheck never feeds
    nat_mgr/PathManager).
    """
    import ast
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    src = open(os.path.join(root, "client_path.py")).read()
    for line in src.splitlines():
        if "netcheck" in line.lower():
            assert "nat_mgr" not in line and "PathManager" not in line, line
    tree = ast.parse(src)
    pm_span = snap_span = None
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "PathManager":
            pm_span = (node.lineno, node.end_lineno)
        if isinstance(node, ast.FunctionDef) and node.name == "state_snapshot":
            snap_span = (node.lineno, node.end_lineno)
    assert pm_span, "PathManager class not found — gate lost its target"
    for i, line in enumerate(src.splitlines(), 1):
        if not (pm_span[0] <= i <= pm_span[1]):
            continue
        if snap_span and snap_span[0] <= i <= snap_span[1]:
            continue
        assert "netcheck" not in line.lower(), f"line {i}: {line.strip()}"
    daemon_src = open(os.path.join(root, "client_daemon.py")).read()
    # the daemon mentions netcheck ONLY for report building/caching/hello,
    # never feeding nat_mgr / PathManager
    for line in daemon_src.splitlines():
        if "netcheck" in line.lower():
            assert "nat_mgr" not in line and "PathManager" not in line, line
