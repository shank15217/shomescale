"""S3-A: exit-node authorization tests (dst autogroup:internet).

Covers the card's required cases: allow/deny exit access by tag/user/group,
no implicit allow from mesh-wide grants, invalid placements rejected
(src position, mixed dst, compat acls flavor), dst-only semantics (exit
grants never match a mesh device or widen netmap CIDRs), port/proto
scoping, compile()/summary output, and the offering side
(autoApprovers.exitNode / nodeAttrs exit-node).
"""

import copy
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shomescale_policy import (  # noqa: E402
    AUTOGROUP_INTERNET,
    MESH_CIDR,
    PolicyRejected,
    REFUSAL_ANONYMOUS,
    REFUSAL_EXIT_NO_GRANT,
    REFUSAL_OK,
    REFUSAL_PORT_PROTO,
    compile_policy,
    validate_and_compile,
)

DEVICES = [
    {"name": "gateway-01", "internal_ip": "100.64.0.10",
     "tags": ["exit"], "owner": "alice@example.com"},
    {"name": "laptop-alice", "internal_ip": "100.64.0.11",
     "tags": ["laptops"], "owner": "alice@example.com"},
    {"name": "laptop-bob", "internal_ip": "100.64.0.12",
     "tags": ["laptops"], "owner": "bob@example.com"},
    {"name": "server-x", "internal_ip": "100.64.0.13",
     "tags": ["srv"], "owner": "alice@example.com"},
]

BASE_DOC = {
    "version": 3,
    "tagOwners": {"exit": ["alice@example.com"], "laptops": ["group:ops"],
                  "srv": ["alice@example.com"]},
    "groups": {"ops": ["alice@example.com"]},
    "grants": [
        {"src": ["tag:laptops"], "dst": [AUTOGROUP_INTERNET],
         "ip": ["tcp:*", "udp:*"]},
    ],
}


def _doc(**over):
    doc = copy.deepcopy(BASE_DOC)
    doc.update(over)
    return doc


def _compile(doc):
    return validate_and_compile(doc, devices=DEVICES)


class TestExitGrantSemantics:
    def test_allow_by_tag(self):
        eng = _compile(_doc())
        assert eng.exit_access("laptop-alice").allowed
        assert eng.can_use_exit_node("laptop-bob")
        # src outside the tag -> deny
        dec = eng.exit_access("server-x")
        assert not dec.allowed and dec.reason == REFUSAL_EXIT_NO_GRANT

    def test_allow_by_user(self):
        doc = _doc(grants=[{"src": ["bob@example.com"],
                            "dst": [AUTOGROUP_INTERNET], "ip": ["*"]}])
        eng = _compile(doc)
        assert eng.can_use_exit_node("laptop-bob")
        assert not eng.can_use_exit_node("laptop-alice")

    def test_allow_by_group(self):
        # group:ops = alice@example.com -> devices OWNED by alice match
        doc = _doc(grants=[{"src": ["group:ops"],
                            "dst": [AUTOGROUP_INTERNET], "ip": ["*"]}])
        eng = _compile(doc)
        assert eng.can_use_exit_node("laptop-alice")
        assert eng.can_use_exit_node("gateway-01")   # same owner
        assert not eng.can_use_exit_node("laptop-bob")

    def test_no_implicit_allow_from_mesh_wide_grants(self):
        # A mesh-wide allow-all must NOT authorize exit usage.
        doc = _doc(grants=[{"src": ["*"], "dst": ["*"], "ip": ["*"]}])
        eng = _compile(doc)
        assert eng.is_allowed("laptop-alice", "server-x")
        dec = eng.exit_access("laptop-alice")
        assert not dec.allowed and dec.reason == REFUSAL_EXIT_NO_GRANT

    def test_deny_all_engine_denies_exit(self):
        from shomescale_policy import PolicyEngine
        eng = PolicyEngine.deny_all()
        assert not eng.can_use_exit_node("laptop-alice")

    def test_anonymous_source(self):
        eng = _compile(_doc())
        dec = eng.exit_access(None)
        assert not dec.allowed and dec.reason == REFUSAL_ANONYMOUS

    def test_dst_only_never_matches_mesh_device(self):
        eng = _compile(_doc())
        # exit grant grants zero peer-to-peer capability
        assert not eng.is_allowed("laptop-alice", "gateway-01")
        assert not eng.is_allowed("laptop-alice", "server-x")
        assert eng.filter_peers("laptop-alice", DEVICES) == []
        # netmap filters never widen to 0.0.0.0/0 or the mesh CIDR
        filters = eng.netmap_filters("laptop-alice")
        assert filters == []

    def test_exit_grant_does_not_widen_mixed_netmaps(self):
        doc = _doc(grants=[
            {"src": ["tag:laptops"], "dst": ["tag:srv"], "ip": ["tcp:443"]},
            {"src": ["tag:laptops"], "dst": [AUTOGROUP_INTERNET],
             "ip": ["*"]},
        ])
        eng = _compile(doc)
        cidrs = {f["dst_cidr"] for f in eng.netmap_filters("laptop-alice")}
        assert cidrs == {"100.64.0.13/32"}
        assert MESH_CIDR not in cidrs

    def test_port_proto_scoped(self):
        doc = _doc(grants=[{"src": ["tag:laptops"],
                            "dst": [AUTOGROUP_INTERNET], "ip": ["tcp:443"]}])
        eng = _compile(doc)
        assert eng.exit_access("laptop-alice", "tcp", 443).allowed
        dec = eng.exit_access("laptop-alice", "tcp", 80)
        assert not dec.allowed and dec.reason == REFUSAL_PORT_PROTO
        dec = eng.exit_access("laptop-alice", "udp", 443)
        assert not dec.allowed and dec.reason == REFUSAL_PORT_PROTO

    def test_check_routes_internet_dst(self):
        eng = _compile(_doc())
        assert eng.check("laptop-alice", "autogroup:internet")
        assert eng.is_allowed("laptop-alice", "autogroup:internet")
        assert not eng.check("server-x", "autogroup:internet")

    def test_tests_block_exit_assertions(self):
        doc = _doc(tests=[
            {"src": "laptop-alice", "dst": "autogroup:internet",
             "allow": True},
            {"src": "server-x", "dst": "autogroup:internet", "allow": False},
        ])
        assert _compile(doc).can_use_exit_node("laptop-alice")

    def test_tests_block_failing_exit_assertion_rejects(self):
        doc = _doc(tests=[{"src": "server-x", "dst": "autogroup:internet",
                           "allow": True}])
        with pytest.raises(PolicyRejected) as ei:
            _compile(doc)
        assert ei.value.path == "tests[0]"

    def test_additive_union(self):
        doc = _doc(grants=[
            {"src": ["bob@example.com"], "dst": [AUTOGROUP_INTERNET],
             "ip": ["tcp:443"]},
            {"src": ["tag:srv"], "dst": [AUTOGROUP_INTERNET],
             "ip": ["udp:*"]},
        ])
        eng = _compile(doc)
        assert eng.exit_access("laptop-bob", "tcp", 443).allowed
        assert not eng.exit_access("laptop-bob", "udp", 53).allowed
        assert eng.exit_access("server-x", "udp", 53).allowed


class TestExitPlacementValidation:
    def _mutate(self, grant):
        doc = _doc(grants=[grant])
        return doc

    def test_internet_in_src_rejected(self):
        doc = self._mutate({"src": [AUTOGROUP_INTERNET], "dst": ["tag:srv"],
                            "ip": ["*"]})
        with pytest.raises(PolicyRejected) as ei:
            _compile(doc)
        assert ei.value.path == "grants[0].src[0]"
        assert "sole 'dst'" in str(ei.value)

    def test_mixed_dst_list_rejected(self):
        doc = self._mutate({"src": ["tag:laptops"],
                            "dst": ["tag:srv", AUTOGROUP_INTERNET],
                            "ip": ["*"]})
        with pytest.raises(PolicyRejected) as ei:
            _compile(doc)
        assert ei.value.path == "grants[0].dst"

    def test_rejected_in_compat_acls_flavor(self):
        doc = {"version": 3, "acls": [
            {"action": "accept", "src": "*", "dst": AUTOGROUP_INTERNET}]}
        with pytest.raises(PolicyRejected) as ei:
            _compile(doc)
        assert ei.value.path == "acls[0].dst[0]"

    def test_rejected_in_ssh_rule_dst(self):
        doc = _doc(grants=[{"src": ["*"], "dst": ["tag:srv"],
                            "ip": ["tcp:22"]}],
                   ssh=[{"action": "accept", "src": ["tag:laptops"],
                         "dst": [AUTOGROUP_INTERNET], "users": ["alice"]},
                        ],
                   )
        doc.pop("tagOwners")
        doc["tagOwners"] = {"laptops": ["group:ops"], "srv": ["alice@example.com"]}
        with pytest.raises(PolicyRejected) as ei:
            _compile(doc)
        assert ei.value.path == "ssh[0].dst[0]"

    def test_rejected_as_autoapprover_entry(self):
        doc = _doc(autoApprovers={"exitNode": [AUTOGROUP_INTERNET]})
        with pytest.raises(PolicyRejected) as ei:
            _compile(doc)
        assert ei.value.path == "autoApprovers.exitNode[0]"

    def test_unknown_autogroup_still_rejected(self):
        doc = self._mutate({"src": ["tag:laptops"],
                            "dst": ["autogroup:internas"], "ip": ["*"]})
        with pytest.raises(PolicyRejected):
            _compile(doc)


class TestExitSurfaces:
    def test_compile_output_carries_exit_node(self):
        eng = _compile(_doc())
        net_alice = eng.compile("laptop-alice", DEVICES)
        net_bob_srv = eng.compile("server-x", DEVICES)
        assert net_alice["exit_node"]["allowed"] is True
        assert net_alice["exit_node"]["reason"] == REFUSAL_OK
        assert "grants[0]" in net_alice["exit_node"]["detail"]
        assert net_bob_srv["exit_node"]["allowed"] is False
        assert net_bob_srv["exit_node"]["reason"] == REFUSAL_EXIT_NO_GRANT
        # exit auth never appears as a peer/netmap entry
        assert all(p["allowed_ips"] and p["allowed_ips"][0] != "0.0.0.0/0"
                   for p in net_alice["peers"])

    def test_rules_summary_shows_exit_grant(self):
        eng = _compile(_doc())
        assert "autogroup:internet" in eng.get_rules_summary()

    def test_may_offer_exit_from_autoApprovers(self):
        doc = _doc(autoApprovers={"exitNode": ["tag:exit"]})
        eng = _compile(doc)
        assert eng.may_offer_exit("gateway-01")
        assert not eng.may_offer_exit("laptop-alice")
        assert eng.exit_nodes_allowed() == ["gateway-01"]

    def test_may_offer_exit_denies_by_default(self):
        eng = _compile(_doc())
        assert not eng.may_offer_exit("gateway-01")
        assert eng.exit_nodes_allowed() == []

    def test_may_offer_exit_from_node_attrs(self):
        doc = _doc(nodeAttrs=[{"target": ["tag:exit"], "attr": ["exit-node"]}])
        eng = _compile(doc)
        assert eng.may_offer_exit("gateway-01")
        assert not eng.may_offer_exit("server-x")

    def test_existing_suite_semantics_unchanged(self, tmp_path):
        # Plain policy without exit grants compiles and evaluates exactly as
        # before: no exit_node allow anywhere.
        doc = _doc(grants=[{"src": ["tag:laptops"], "dst": ["tag:srv"],
                            "ip": ["tcp:443"]}])
        eng = _compile(doc)
        assert eng.is_allowed("laptop-alice", "server-x", 443, "tcp")
        assert not eng.can_use_exit_node("laptop-alice")
        assert eng.compile("laptop-alice", DEVICES)["exit_node"]["allowed"] is False

    def test_end_to_end_file_compile(self, tmp_path):
        path = os.path.join(str(tmp_path), "exit.json")
        with open(path, "w") as f:
            json.dump(_doc(), f)
        eng = compile_policy(path, devices=DEVICES)
        assert eng.can_use_exit_node("laptop-alice")


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
