"""shomescale policy file v3 — unit + equivalence tests (R2.3, t_4f29e7d0).

Covers the card's required cases: isolate-shim allow/deny symmetry,
port-scoped grants, autogroup:self vs tags, tag charset, empty group,
unknown tag, hash stability, tests-block rejection, last-good retention,
and byte-identical equivalence against the old engine on the 10-node
fixture (tests/fixtures/policy_v3_10nodes.json vs acls.json).
"""

import copy
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shomescale_policy import (  # noqa: E402
    MESH_CIDR,
    MAX_POLICY_BYTES,
    PolicyEngine,
    PolicyManager,
    PolicyRejected,
    REFUSAL_ANONYMOUS,
    REFUSAL_DROPPED,
    REFUSAL_NO_GRANT,
    REFUSAL_PORT_PROTO,
    compile_policy,
    migrate_legacy,
    persist_policy_atomic,
    policy_hash_of,
    strip_hujson,
    validate_and_compile,
)
from shomescale_store_acls import AclEngine  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLUSTER = ["pi-cluster%02d-wg" % i for i in range(1, 11)]
NODES = CLUSTER + ["laptop-alice", "laptop-bob"]


def _cands():
    return [{"name": n, "internal_ip": "100.64.0.%d" % (i + 1),
             "pubkey": "pub-%s" % n, "endpoint": "127.0.0.1:%d" % (40000 + i)}
            for i, n in enumerate(NODES)]


def _write(tmp_path, name, doc_or_text):
    path = os.path.join(str(tmp_path), name)
    with open(path, "w") as f:
        f.write(doc_or_text if isinstance(doc_or_text, str)
                else json.dumps(doc_or_text))
    return path


def _vis(engine, src, cands=None):
    return sorted(p["name"] for p in engine.filter_peers(src, cands or _cands()))


# --------------------------------------------------------------- parsing

class TestHuJson:
    def test_comments_and_trailing_commas_stripped(self, tmp_path):
        text = """{
  // grants for the lab
  "version": 3,
  "groups": {"g1": ["pi-cluster01-wg"]}, // one node
  /* block
     comment */
  "grants": [ {"src": ["group:g1"], "dst": ["*"], "ip": ["*"]}, ],
}"""
        eng = compile_policy(_write(tmp_path, "hu.json", text))
        assert eng.is_allowed("pi-cluster01-wg", "laptop-bob")
        assert len(eng.comments) >= 3

    def test_comment_markers_inside_strings_preserved(self):
        out, _ = strip_hujson('{"url": "http://x/y", "a": 1}')
        assert json.loads(out)["url"] == "http://x/y"

    def test_trailing_garbage_rejected(self, tmp_path):
        with pytest.raises(PolicyRejected):
            compile_policy(_write(tmp_path, "garbage.json",
                                  '{"version": 3, "grants": [], "acls": []} {"x":1}'))

    def test_unterminated_block_comment_rejected(self, tmp_path):
        with pytest.raises(PolicyRejected, match="unterminated block comment"):
            compile_policy(_write(tmp_path, "u.json", '{"a": 1 /* nope'))

    def test_depth_cap(self, tmp_path):
        deep = "{" * 70 + "}" * 70
        with pytest.raises(PolicyRejected, match="nesting depth"):
            compile_policy(_write(tmp_path, "deep.json", deep))

    def test_size_cap(self, tmp_path):
        big = '{"version":3,"grants":[' + "1," * (MAX_POLICY_BYTES // 2) + ']}'
        path = _write(tmp_path, "big.json", big[: MAX_POLICY_BYTES + 10])
        with pytest.raises(PolicyRejected, match="cap"):
            compile_policy(path)


# ------------------------------------------------------------ validation

class TestValidation:
    def _base(self):
        return {"version": 3,
                "tagOwners": {"lab": ["alice@example.com"]},
                "grants": [{"src": ["tag:lab"], "dst": ["*"], "ip": ["*"]}]}

    def test_unknown_tag_precise_error_path(self, tmp_path):
        doc = {"version": 3,
               "tagOwners": {"lab": ["alice@example.com"]},
               "grants": [{"src": ["tag:lab"], "dst": ["*"], "ip": ["*"]},
                          {"src": ["tag:lab"], "dst": ["tag:lab"], "ip": ["*"]},
                          {"src": ["tag:lab"], "dst": ["tag:prod"], "ip": ["*"]}]}
        with pytest.raises(PolicyRejected) as rec:
            compile_policy(_write(tmp_path, "prod.json", doc))
        assert rec.value.path == "grants[2].dst[0]"
        assert "tag:prod not defined in tagOwners" in str(rec.value)

    def test_tag_charset_rejection(self, tmp_path):
        for bad in ("tag:has space", "tag:has.dot", "tag:has/slash",
                    "tag:", "tag:tag:nested"):
            doc = self._base()
            doc["grants"][0]["src"] = [bad]
            with pytest.raises(PolicyRejected, match="(?i)tag"):
                compile_policy(_write(tmp_path, "cs.json", doc))

    def test_tagowners_key_charset(self, tmp_path):
        doc = self._base()
        doc["tagOwners"] = {"bad tag!": ["alice@example.com"]}
        with pytest.raises(PolicyRejected, match="(?i)tag"):
            compile_policy(_write(tmp_path, "cs2.json", doc))

    def test_empty_group_rejected(self, tmp_path):
        doc = self._base()
        doc["groups"] = {"empty": []}
        with pytest.raises(PolicyRejected, match="(?i)empty"):
            compile_policy(_write(tmp_path, "eg.json", doc))

    def test_nested_group_rejected(self, tmp_path):
        doc = self._base()
        doc["groups"] = {"outer": ["inner", "laptop-alice"],
                         "inner": ["pi-cluster01-wg"]}
        with pytest.raises(PolicyRejected, match="(?i)flat|nest"):
            compile_policy(_write(tmp_path, "ng.json", doc))

    def test_grant_empty_src_or_dst_rejected(self, tmp_path):
        for field in ("src", "dst"):
            doc = self._base()
            doc["grants"][0][field] = []
            with pytest.raises(PolicyRejected):
                compile_policy(_write(tmp_path, "es_%s.json" % field, doc))

    def test_grant_missing_ip_rejected(self, tmp_path):
        doc = self._base()
        del doc["grants"][0]["ip"]
        with pytest.raises(PolicyRejected, match="'ip' is required"):
            compile_policy(_write(tmp_path, "nip.json", doc))

    def test_action_field_in_grants_rejected(self, tmp_path):
        doc = self._base()
        doc["grants"][0]["action"] = "accept"
        with pytest.raises(PolicyRejected, match="no 'action' field"):
            compile_policy(_write(tmp_path, "act.json", doc))

    def test_app_capability_out_of_scope(self, tmp_path):
        doc = self._base()
        doc["grants"][0]["app"] = {"tcp/443": [{"dst": ["*"]}]}
        with pytest.raises(PolicyRejected, match="out of scope"):
            compile_policy(_write(tmp_path, "app.json", doc))

    def test_deny_verb_rejected_compat_flavor(self, tmp_path):
        doc = {"version": 3, "acls": [{"action": "deny", "src": "*", "dst": "*"}]}
        with pytest.raises(PolicyRejected, match="'deny'"):
            compile_policy(_write(tmp_path, "deny.json", doc))

    def test_unknown_section_and_proto_rejected(self, tmp_path):
        doc = self._base()
        doc["grills"] = []
        with pytest.raises(PolicyRejected, match="unknown section"):
            compile_policy(_write(tmp_path, "sec.json", doc))
        doc = self._base()
        doc["grants"][0]["ip"] = ["icmp:8"]
        with pytest.raises(PolicyRejected, match="unsupported"):
            compile_policy(_write(tmp_path, "icmp.json", doc))

    def test_autogroup_internet_rejected_outside_dst(self, tmp_path):
        # S3-A flip: autogroup:internet is now VALID as the sole grants dst
        # (exit-node authorization, see tests/test_policy_exit_node.py); it
        # must still be rejected in every other position.
        doc = self._base()
        doc["grants"][0]["src"] = ["autogroup:internet"]
        with pytest.raises(PolicyRejected, match="sole 'dst'"):
            compile_policy(_write(tmp_path, "ai.json", doc))

    def test_srcposture_and_via_reserved_not_enforced(self, tmp_path):
        doc = self._base()
        doc["grants"][0]["srcPosture"] = ["posture:os=linux"]
        doc["grants"][0]["via"] = ["tag:router"]
        eng = compile_policy(_write(tmp_path, "sp.json", doc))
        assert eng.rules[0].note.endswith("not enforced in v3 (reserved)")

    def test_host_and_ipset_and_nodeattrs_parse(self, tmp_path):
        doc = {"version": 3,
               "tagOwners": {"router": ["alice@example.com"]},
               "hosts": {"nas": "100.64.0.9"},
               "ipsets": {"ipset:lan": ["192.168.35.0/24"]},
               "autoApprovers": {"routes": {"192.168.35.0/24": ["tag:router"]},
                                 "exitNode": ["tag:router"]},
               "nodeAttrs": [{"target": ["tag:router"], "attr": ["serve", "router"]}],
               "grants": [
                   {"src": ["tag:router"], "dst": ["host:nas", "ipset:lan",
                                                   "10.0.9.0/24"], "ip": ["tcp:443"]}]}
        eng = compile_policy(_write(tmp_path, "hh.json", doc),
                             devices=[{"name": "r1", "tags": ["router"]}])
        filters = eng.netmap_filters("r1")
        cidrs = {f["dst_cidr"] for f in filters}
        assert {"100.64.0.9/32", "192.168.35.0/24", "10.0.9.0/24"} <= cidrs

    def test_bad_nodeattr_rejected(self, tmp_path):
        doc = {"version": 3, "tagOwners": {"r": ["a@b.co"]},
               "nodeAttrs": [{"target": ["tag:r"], "attr": ["teleport"]}],
               "grants": [{"src": ["tag:r"], "dst": ["*"], "ip": ["*"]}]}
        with pytest.raises(PolicyRejected, match="nodeAttr"):
            compile_policy(_write(tmp_path, "na.json", doc))


# ------------------------------------------------------------- semantics

class TestSemantics:
    def _simple(self, tmp_path):
        doc = {"version": 3,
               "groups": {"laptops": ["laptop-*"]},
               "tagOwners": {"web": ["alice@example.com"]},
               "grants": [{"src": ["group:laptops"], "dst": ["tag:web"],
                           "ip": ["tcp:22"]}]}
        return compile_policy(_write(tmp_path, "s.json", doc),
                              devices=[{"name": "laptop-alice"},
                                       {"name": "laptop-bob"},
                                       {"name": "srv", "tags": ["web"],
                                        "internal_ip": "100.64.0.5"}])

    def test_port_scoped_grant_tcp22_only(self, tmp_path):
        eng = self._simple(tmp_path)
        assert eng.is_allowed("laptop-alice", "srv", port=22, proto="tcp")
        assert not eng.is_allowed("laptop-alice", "srv", port=22, proto="udp")
        assert not eng.is_allowed("laptop-alice", "srv", port=80, proto="tcp")
        # existential (no port given) — visibility semantics used by filter_peers
        assert eng.is_allowed("laptop-alice", "srv")
        assert not eng.is_allowed("srv", "laptop-alice")  # single direction!

    def test_visibility_is_bidirectional(self, tmp_path):
        eng = self._simple(tmp_path)
        cands = [{"name": "srv", "tags": ["web"], "internal_ip": "100.64.0.5"}]
        assert [p["name"] for p in eng.filter_peers("laptop-alice", cands)] == []
        # (srv -> laptop not granted, so the pair is invisible both ways)

    def test_autogroup_self_excludes_tagged(self, tmp_path):
        doc = {"version": 3,
               "grants": [{"src": ["autogroup:member"], "dst": ["autogroup:self"],
                           "ip": ["*"]}]}
        eng = compile_policy(_write(tmp_path, "ag.json", doc),
                             devices=[{"name": "laptop-alice", "owner": "alice@x.io"},
                                      {"name": "laptop-bob", "owner": "alice@x.io"},
                                      {"name": "srv", "tags": ["web"],
                                       "owner": "alice@x.io"}])
        assert eng.is_allowed("laptop-alice", "laptop-bob")
        assert not eng.is_allowed("laptop-alice", "srv")   # tagged: never self
        assert not eng.is_allowed("srv", "laptop-bob")     # tagged source: matches nothing

    def test_autogroup_member_excludes_tagged(self, tmp_path):
        doc = {"version": 3,
               "grants": [{"src": ["*"], "dst": ["autogroup:member"], "ip": ["*"]},
                          {"src": ["autogroup:member"], "dst": ["*"], "ip": ["*"]}]}
        eng = compile_policy(_write(tmp_path, "am.json", doc),
                             devices=[{"name": "laptop-alice", "owner": "a@x.io"},
                                      {"name": "srv", "tags": ["web"], "owner": "a@x.io"}])
        cands = [{"name": "laptop-alice", "owner": "a@x.io"},
                 {"name": "srv", "tags": ["web"]}]
        vis = sorted(p["name"] for p in eng.filter_peers("anything", cands))
        assert "srv" not in vis and "laptop-alice" in vis

    def test_user_domain_selector(self, tmp_path):
        doc = {"version": 3,
               "grants": [{"src": ["user:*@example.com"], "dst": ["*"], "ip": ["*"]}]}
        eng = compile_policy(_write(tmp_path, "u.json", doc),
                             devices=[{"name": "a1", "owner": "alice@example.com"},
                                      {"name": "b1", "owner": "bob@other.io"}])
        assert eng.is_allowed("a1", "b1")
        assert not eng.is_allowed("b1", "a1")

    def test_deny_by_default_and_anonymous(self, tmp_path):
        eng = compile_policy(_write(tmp_path, "d.json", {
            "version": 3,
            "grants": [{"src": ["group:x"], "dst": ["group:x"], "ip": ["*"]}],
            "groups": {"x": ["pi-cluster01-wg"]}}))
        assert eng.is_allowed("ghost-99", "laptop-bob") is False
        assert eng.is_allowed(None, "pi-cluster01-wg") is False
        assert eng.filter_peers(None, _cands()) == []
        assert eng.filter_peers("", _cands()) == []

    def test_route_allowed_all_legs(self, tmp_path):
        eng = compile_policy(_write(tmp_path, "r.json", {
            "version": 3, "grants": [
                {"src": ["group:lan"], "dst": ["group:lan", "host:nas"], "ip": ["*"]},
                {"src": ["group:lan"], "dst": ["router-1"], "ip": ["*"]}],
            "groups": {"lan": ["pi-cluster0*"]},
            "hosts": {"nas": "192.168.35.7"}}))
        assert eng.route_allowed("pi-cluster03-wg", "router-1")
        assert not eng.route_allowed("laptop-alice", "router-1")
        assert not eng.route_allowed(None, "router-1")

    def test_additive_union(self, tmp_path):
        doc = {"version": 3, "grants": [
            {"src": ["laptop-alice"], "dst": ["srv"], "ip": ["tcp:22"]},
            {"src": ["laptop-alice"], "dst": ["srv"], "ip": ["udp:53"]}]}
        eng = compile_policy(_write(tmp_path, "un.json", doc))
        assert eng.is_allowed("laptop-alice", "srv", 22, "tcp")
        assert eng.is_allowed("laptop-alice", "srv", 53, "udp")
        assert not eng.is_allowed("laptop-alice", "srv", 443, "tcp")

    def test_cidr_and_ip_port_matching(self, tmp_path):
        doc = {"version": 3, "grants": [
            {"src": ["10.240.1.0/24"], "dst": ["10.240.9.9"], "ip": ["tcp:8000-8080"]}]}
        eng = compile_policy(_write(tmp_path, "c.json", doc),
                             devices=[{"name": "n1", "internal_ip": "10.240.1.5"},
                                      {"name": "n2", "internal_ip": "10.240.9.9"},
                                      {"name": "n3", "internal_ip": "10.99.0.1"}])
        assert eng.is_allowed("n1", "n2", 8050, "tcp")
        assert not eng.is_allowed("n1", "n2", 8081, "tcp")
        assert not eng.is_allowed("n3", "n2", 8000, "tcp")
        assert eng.is_allowed("n1", "10.240.9.9", 8000, "tcp")


# --------------------------------------------------------- typed refusals

class TestTypedRefusal:
    def test_reason_codes(self, tmp_path):
        doc = {"version": 3, "grants": [
            {"src": ["group:a"], "dst": ["group:a"], "ip": ["tcp:443"]}],
            "groups": {"a": ["x"]}}
        eng = compile_policy(_write(tmp_path, "t.json", doc))
        d = eng.check(None, "x")
        assert not d.allowed and d.reason == REFUSAL_ANONYMOUS
        d = eng.check("ghost", "y")
        assert d.reason == REFUSAL_NO_GRANT
        d = eng.check("x", "x", port=22, proto="tcp")
        assert d.reason == REFUSAL_PORT_PROTO
        d = eng.check("x", "x", port=443, proto="tcp")
        assert d.allowed and d.reason == "ok" and d.policy_hash == eng.policy_hash
        assert bool(d) is True

    def test_ordered_drop_reason(self, tmp_path):
        doc = {"version": 3, "acls": [
            {"action": "drop", "src": "x", "dst": "y"},
            {"action": "accept", "src": "*", "dst": "*"}]}
        eng = compile_policy(_write(tmp_path, "dr.json", doc))
        d = eng.check("x", "y")
        assert not d.allowed and d.reason == REFUSAL_DROPPED
        assert eng.is_allowed("x", "z")   # accept-all covers the rest


# ---------------------------------------------------------------- netmap

class TestNetmap:
    def test_compile_per_node_netmap(self, tmp_path):
        doc = {"version": 3, "grants": [
            {"src": ["group:a"], "dst": ["group:a", "group:b"], "ip": ["tcp:443", "udp:53"]},
            {"src": ["group:b"], "dst": ["group:a"], "ip": ["tcp:443", "udp:53"]}],
            "groups": {"a": ["node-a1"], "b": ["node-b1"]}}
        eng = compile_policy(_write(tmp_path, "nm.json", doc),
                             devices=[{"name": "node-a1", "internal_ip": "100.64.0.2",
                                       "pubkey": "APUB"},
                                      {"name": "node-b1", "internal_ip": "100.64.0.3",
                                       "pubkey": "BPUB"}])
        netmap = eng.compile("node-a1", peers=[
            {"name": "node-a1", "internal_ip": "100.64.0.2", "pubkey": "APUB",
             "endpoint": "1.2.3.4:51820"},
            {"name": "node-b1", "internal_ip": "100.64.0.3", "pubkey": "BPUB",
             "endpoint": "5.6.7.8:51820"}], policy_epoch=7)
        assert netmap["policy_version"] == 3
        assert netmap["policy_hash"] == eng.policy_hash
        assert netmap["policy_epoch"] == 7
        assert [p["name"] for p in netmap["peers"]] == ["node-b1"]  # self excluded
        entry = netmap["peers"][0]
        assert entry["allowed_ips"] == ["100.64.0.3/32"]
        assert entry["node_pub"] == "BPUB"
        protos = {(f["proto"], f["port_from"], f["port_to"]) for f in entry["filters"]}
        assert {("tcp", 443, 443), ("udp", 53, 53)} <= protos
        assert all(f["dst_cidr"].endswith("/32") for f in entry["filters"])

    def test_one_way_grant_ships_empty_netmap(self, tmp_path):
        """P2-6: a one-direction grant grants nothing — netmap must agree."""
        doc = {"version": 3, "grants": [
            {"src": ["group:a"], "dst": ["group:b"], "ip": ["*"]}],
            "groups": {"a": ["node-a1"], "b": ["node-b1"]}}
        eng = compile_policy(_write(tmp_path, "1w.json", doc))
        assert eng.compile("node-a1", peers=[{"name": "node-a1"},
                                             {"name": "node-b1"}])["peers"] == []
        assert eng.is_allowed("node-a1", "node-b1")   # single direction is granted
        assert eng.filter_peers("node-a1", [{"name": "node-b1"}]) == []

    def test_netmap_filters_mesh_fallback(self, tmp_path):
        doc = {"version": 3, "grants": [
            {"src": ["group:h"], "dst": ["unknown-node"], "ip": ["tcp:22"]}],
            "groups": {"h": ["pi-cluster*"]}}
        eng = compile_policy(_write(tmp_path, "mf.json", doc))
        f = eng.netmap_filters("pi-cluster01-wg")
        assert f == [{"proto": "tcp", "dst_cidr": MESH_CIDR,
                     "port_from": 22, "port_to": 22}]
        assert eng.netmap_filters("uncovered-node") == []


# ------------------------------------------------------------- tests block

class TestPolicyTests:
    def test_failing_test_blocks_compile_and_names_path(self, tmp_path):
        doc = {"version": 3, "grants": [
            {"src": ["pi-cluster01-wg"], "dst": ["laptop-alice"], "ip": ["tcp:22"]}],
            "tests": [{"src": "pi-cluster01-wg", "dst": "laptop-alice",
                       "port": 22, "proto": "tcp", "allow": True},
                      {"src": "pi-cluster01-wg", "dst": "laptop-alice",
                       "port": 443, "proto": "tcp", "allow": True}]}
        path = _write(tmp_path, "tb.json", doc)
        with pytest.raises(PolicyRejected) as rec:
            compile_policy(path)
        assert rec.value.path == "tests[1]"
        assert "tests" in str(rec.value).lower()
        assert "tb.json" in str(rec.value)

    def test_accept_deny_lists_both_directions(self, tmp_path):
        good = {"version": 3,
                "tagOwners": {"web": ["a@e.com"], "ops": ["a@e.com"]},
                "grants": [{"src": ["tag:ops"], "dst": ["tag:web"],
                            "ip": ["tcp:8080"]}],
                "tests": [{"src": "opsbox", "proto": "tcp",
                           "accept": ["webbox:8080"],
                           "deny": ["webbox:22", "webbox:8081"]}]}
        devices = [{"name": "opsbox", "tags": ["ops"]},
                   {"name": "webbox", "tags": ["web"]}]
        eng = compile_policy(_write(tmp_path, "ok.json", good), devices=devices)
        assert eng.is_allowed("opsbox", "webbox", 8080, "tcp")
        bad = copy.deepcopy(good)
        bad["tests"].append({"src": "opsbox", "proto": "tcp",
                             "accept": ["webbox:22"]})
        with pytest.raises(PolicyRejected, match="tests"):
            compile_policy(_write(tmp_path, "bad.json", bad), devices=devices)

    def test_isolate_shim_generates_symmetric_deny_tests(self):
        legacy = {"groups": {"wa": ["pi-cluster01-wg", "pi-cluster02-wg"],
                             "guest": ["laptop-alice"]},
                  "isolate": [{"group_a": "wa", "group_b": "guest"}]}
        mig = migrate_legacy(legacy, device_names=[
            "pi-cluster01-wg", "pi-cluster02-wg", "laptop-alice", "laptop-bob"])
        # both directions of every isolate edge appear as allow:False tests
        pairs = {(t["src"], t["dst"]) for t in mig["tests"]}
        assert ("pi-cluster01-wg", "laptop-alice") in pairs
        assert ("laptop-alice", "pi-cluster01-wg") in pairs
        eng = validate_and_compile(mig)   # self-tests must pass
        for a, b in pairs:
            assert not eng.is_allowed(a, b)

    def test_invalid_test_shape_rejected(self, tmp_path):
        doc = {"version": 3, "grants": [
            {"src": ["*"], "dst": ["*"], "ip": ["*"]}],
            "tests": [{"src": "a", "dst": "b", "allow": "yes"}]}
        with pytest.raises(PolicyRejected, match="boolean"):
            compile_policy(_write(tmp_path, "its.json", doc))


# -------------------------------------------------------------- migration

class TestMigration:
    def _legacy_repo_doc(self):
        with open(os.path.join(REPO, "acls.json")) as f:
            return json.load(f)

    def test_migrated_grants_byte_identical_to_old_engine(self, tmp_path):
        legacy_doc = self._legacy_repo_doc()
        legacy_path = _write(tmp_path, "acls_legacy.json", legacy_doc)
        old = AclEngine(legacy_path)
        cands = _cands()
        eng = validate_and_compile(
            migrate_legacy(legacy_doc, device_names=NODES))
        for node in NODES:
            a = json.dumps(sorted(p["name"] for p in old.filter_peers(node, list(cands))),
                           sort_keys=True).encode()
            b = json.dumps(sorted(p["name"] for p in eng.filter_peers(node, list(cands))),
                           sort_keys=True).encode()
            assert a == b, "node %s over/under-permissioned" % node

    def test_isolate_shim_allow_deny_symmetry(self):
        legacy_doc = self._legacy_repo_doc()
        eng = validate_and_compile(migrate_legacy(legacy_doc, device_names=NODES))
        assert eng.is_allowed("pi-cluster01-wg", "pi-cluster02-wg") is False
        assert eng.is_allowed("pi-cluster02-wg", "pi-cluster01-wg") is False
        # ...and visibility is symmetric for the complement sets
        cands = _cands()
        assert ("pi-cluster02-wg" in _vis(eng, "laptop-bob", cands)) is True
        assert ("laptop-bob" in _vis(eng, "pi-cluster02-wg", cands)) is True

    def test_globs_require_explicit_universe(self):
        with pytest.raises(PolicyRejected, match="device_names"):
            migrate_legacy({"groups": {"all": ["*"]},
                            "isolate": [{"group_a": "all", "group_b": "all"}]})

    def test_legacy_doc_auto_migrated_by_compile_policy(self, tmp_path):
        path = _write(tmp_path, "legacy.json", self._legacy_repo_doc())
        eng = compile_policy(path, device_names=NODES)
        assert eng.mode == "grants"
        assert len(eng.rules) > 0
        assert not eng.is_allowed("pi-cluster01-wg", "pi-cluster02-wg")

    def test_legacy_narrow_allow_migration(self):
        legacy = {"groups": {"g1": ["pi-cluster01-wg"], "g2": ["pi-cluster02-wg"]},
                  "rules": [{"action": "allow", "from": "g1", "to": "g2"}]}
        eng = validate_and_compile(
            migrate_legacy(legacy, device_names=NODES))
        # one-way rule: is_allowed keeps the legacy direction exactly...
        assert eng.is_allowed("pi-cluster01-wg", "pi-cluster02-wg") is True
        assert eng.is_allowed("pi-cluster02-wg", "pi-cluster01-wg") is False
        # ...while tunnel visibility (P2-6, both directions) shows nobody,
        # exactly like the old engine's filter_peers
        assert eng.filter_peers("pi-cluster01-wg", _cands()) == []
        assert not eng.is_allowed("pi-cluster03-wg", "laptop-bob")


# ----------------------------------------------------------- equivalence

class TestFixtureEquivalence:
    def test_policy_v3_10nodes_matches_old_engine(self):
        """Card acceptance: the hand-written v3 grants fixture reproduces the
        legacy engine's per-node peer sets byte-for-byte on the 10-node mesh."""
        old = AclEngine(os.path.join(REPO, "acls.json"))
        eng = compile_policy(os.path.join(REPO, "tests", "fixtures",
                                          "policy_v3_10nodes.json"))
        cands = _cands()
        for node in NODES:
            a = json.dumps(sorted(p["name"] for p in old.filter_peers(node, list(cands))),
                           sort_keys=True).encode()
            b = json.dumps(sorted(p["name"] for p in eng.filter_peers(node, list(cands))),
                           sort_keys=True).encode()
            assert a == b, "fixture vs old engine diverge at %s" % node


# ------------------------------------------------------------ hash stable

class TestHashStability:
    def test_comments_whitespace_key_order_do_not_move_hash(self, tmp_path):
        a = '{\n  // one\n  "version": 3,\n  "grants": [ {"dst": ["*"], "ip": ["tcp:22"], "src": ["x"]} ]\n}'
        b = '{"grants":[{"ip":["tcp:22"],"src":["x"],"dst":["*"]}],"version":3}'
        ea = compile_policy(_write(tmp_path, "ha.json", a))
        eb = compile_policy(_write(tmp_path, "hb.json", b))
        assert ea.policy_hash == eb.policy_hash

    def test_roundtrip_hash_stability(self, tmp_path):
        doc = {"version": 3, "groups": {"g": ["n1"]}, "tagOwners": {"t": ["a@b.co"]},
               "grants": [{"src": ["group:g"], "dst": ["tag:t", "*"],
                           "ip": ["tcp:22", "udp:53"]}]}
        e1 = compile_policy(_write(tmp_path, "rt.json", doc))
        e2 = compile_policy(_write(tmp_path, "rt2.json", json.dumps(e1.doc)))
        assert e1.policy_hash == e2.policy_hash == policy_hash_of(e1.doc)


# ------------------------------------------------- manager / last-good

class TestPolicyManager:
    def test_last_good_retention_and_audit_events(self, tmp_path):
        events = []
        good = {"version": 3, "grants": [
            {"src": ["*"], "dst": ["*"], "ip": ["tcp:443"]}]}
        bad = copy.deepcopy(good)
        bad["grants"].append({"src": ["tag:prod"], "dst": ["*"], "ip": ["*"]})
        bad["tagOwners"] = {}
        gpath = _write(tmp_path, "good.json", good)
        bpath = _write(tmp_path, "bad.json", bad)

        mgr = PolicyManager(gpath, audit=lambda e, d: events.append((e, d)))
        eng = mgr.apply()
        assert eng.is_allowed("a", "b", 443, "tcp")
        with pytest.raises(PolicyRejected) as rec:
            mgr.apply(bpath)
        assert rec.value.path == "grants[1].src[0]"
        # last-good keeps serving
        assert mgr.current() is eng
        assert eng.is_allowed("a", "b", 443, "tcp")
        kinds = [e for e, _ in events]
        assert kinds == ["policy_applied", "policy_rejected"]
        rej = events[1][1]
        assert rej["error_path"] == "grants[1].src[0]"
        assert "bad.json" in rej["error"]
        assert rej["serving_hash"] == eng.policy_hash

    def test_persist_atomic_rejects_oversize(self, tmp_path):
        p = os.path.join(str(tmp_path), "policy.v3.json")
        persist_policy_atomic(p, '{"version":3}')
        assert os.path.exists(p)
        with pytest.raises(PolicyRejected, match="byte cap"):
            persist_policy_atomic(p, "x" * (MAX_POLICY_BYTES + 1))


# ------------------------------------------------------------ store wire

class TestStoreIntegration:
    def _v3(self, proto="tcp:443"):
        return {"version": 3,
                "grants": [{"src": ["group:all"], "dst": ["group:all"],
                            "ip": [proto]}],
                "groups": {"all": ["*"]}}

    def _store(self, tmp_path, doc, name="policy.json"):
        path = _write(tmp_path, name, doc)
        from tests.acceptance.fixtures import f_store
        store = f_store.build_store(str(tmp_path), "ten", acls_file=path)
        return store, path

    def test_store_serves_v3_then_keeps_last_good(self, tmp_path):
        store, path = self._store(tmp_path, self._v3())
        assert isinstance(store.acls, PolicyEngine)
        peers = [p["name"] for p in store.get_peers("pi-cluster03-wg")]
        assert "laptop-alice" in peers
        # invalid policy -> rejected, previous policy keeps serving, audit names path
        bad = self._v3()
        bad["grants"][0]["dst"] = ["tag:prod"]
        with open(path, "w") as f:
            json.dump(bad, f)
        assert store.reload_acls() is False
        peers_after = [p["name"] for p in store.get_peers("pi-cluster03-wg")]
        assert peers_after == peers
        audit = store.get_audit_events()
        rejected = [e for e in audit if e["event"] == "policy_rejected"]
        assert rejected and "grants[0].dst[0]" in rejected[-1]["error"]
        # and a valid reload applies + bumps epoch
        good2 = self._v3("tcp:22")
        with open(path, "w") as f:
            json.dump(good2, f)
        epoch0 = store.current_epoch()
        assert store.reload_acls() is True
        assert store.current_epoch() > epoch0
        assert store.acls.is_allowed("pi-cluster03-wg", "laptop-alice", 22, "tcp")

    def test_store_initial_bad_v3_fails_closed(self, tmp_path):
        bad = self._v3()
        bad["grants"].append({"src": ["tag:nope"], "dst": ["*"], "ip": ["*"]})
        store, _ = self._store(tmp_path, bad, name="bad_policy.json")
        assert store.get_peers("pi-cluster03-wg") == []
        events = [e["event"] for e in store.get_audit_events()]
        assert events == ["policy_rejected"]

    def test_server_reports_policy_rejection_with_precise_path(self, tmp_path):
        import server as server_mod
        store, path = self._store(tmp_path, self._v3())
        bad = self._v3()
        bad["grants"][0]["dst"] = ["tag:prod"]
        with open(path, "w") as f:
            json.dump(bad, f)
        resp = server_mod._dispatch_admin("reload_acls", {}, store)
        assert resp["status"] == "error"
        assert "grants[0].dst[0]" in resp["detail"]
        assert "tag:prod not defined in tagOwners" in resp["detail"]
        # previous policy still serving after the rejected admin action
        assert store.acls.is_allowed("pi-cluster03-wg", "laptop-alice", 443, "tcp")

    def test_legacy_file_still_uses_acl_engine(self, tmp_path):
        legacy = {"groups": {}, "rules": [
            {"action": "allow", "from": "*", "to": "*"}]}
        store, _ = self._store(tmp_path, legacy)
        assert isinstance(store.acls, AclEngine)
        assert len(store.get_peers("pi-cluster03-wg")) > 0


# -------------------------------------------------------------- budgets

class TestBudget:
    def test_compile_budget_enforced(self, tmp_path):
        doc = {"version": 3, "grants": [
            {"src": ["node-%04d" % i], "dst": ["*"], "ip": ["tcp:%d" % (1000 + i % 500)]}
            for i in range(2000)]}
        path = _write(tmp_path, "many.json", doc)
        with pytest.raises(PolicyRejected, match="budget"):
            compile_policy(path, budget=1e-6)
        # same document compiles with a sane budget
        assert compile_policy(path, budget=5.0) is not None
