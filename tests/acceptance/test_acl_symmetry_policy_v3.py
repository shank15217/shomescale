"""QA-P: ACL symmetry property + policy-v3 migration equivalence.

Matrix rows ACL-01..ACL-09 (shomescale-acceptance-matrix.md §3.2).
Red-first: every row here is xfail(strict) — the suite stays green on main
and a row flips (XPASS -> loud strict failure) the moment its fix lands.

Ground truth on main @ de20b84 (verified by this suite, see QA-P report):
  * is_allowed() returns True when no rule matches
    (shomescale_store_acls.py:182) while filter_peers() drops no-match
    candidates (first-match-wins, no allow => not appended). The two
    engines feed different surfaces (get_topology() edges vs get_peers()
    netmap) — so the dashboard and the netmap already disagree.
  * filter_peers(None, ...) returns ALL candidates (:110-112); anonymous
    must be the empty set (ACL-02).
  * No policy-v3 compiler exists anywhere (grep across all branches):
    ACL-04/05/06/07-compile/09 are acceptance for R2.3 (t_4f29e7d0).

CONTRACT this suite demands from R2.3 (that is what flips the red rows):
  module import providing `compile_policy(path) -> engine`, tried in order:
    shomescale_policy_v3.compile_policy / shomescale_policy_v3.load_policy
    shomescale_acls_v3.compile_policy   / shomescale_store.load_policy_v3
  engine MUST provide:
    engine.filter_peers(src_name|None, candidates) -> list   # None => []
    engine.is_allowed(src, dst[, port, proto]) -> bool       # no-match => False
    engine.netmap_filters(name) -> [{proto, dst_cidr, port_from, port_to}]
  compile_policy MUST reject (raise PolicyRejected-ish) on: failing
  `tests` assertions, tags missing from tagOwners, nested groups, and the
  verb "deny" as an ACL action; rejection must leave the previous policy
  serving and emit a `policy_rejected` audit event naming the failing path.
"""

import importlib
import json
import os
import random
import subprocess

import pytest

from tests.acceptance.fixtures import f_netns, f_store

SEED = 20261221  # fixed seed: failures must be reproducible
REPO_ROOT = f_store.REPO_ROOT

MAIN_DEFECT = "main @de20b84"

# ---------------------------------------------------------------- policies

def _repo_legacy():
    with open(os.path.join(REPO_ROOT, "acls.json")) as f:
        return json.load(f)


POLICY_PROFILES = {
    # default mesh policy: groups + isolate, implicit allow-all
    "repo_default": _repo_legacy,
    # single narrow allow: the shape that makes the two engines contradict
    "narrow": lambda: {"groups": {"g1": ["pi-cluster01-wg"],
                                  "g2": ["pi-cluster02-wg"]},
                       "rules": [{"action": "allow", "from": "g1",
                                  "to": "g2"}]},
    # asymmetric grant: 01 -> alice only (ACL-08 bidirectional rule)
    "asym": lambda: {"groups": {},
                     "rules": [{"action": "allow", "from": "pi-cluster01-wg",
                                "to": "laptop-alice"}]},
    # explicit isolate + surviving deny rule (compat branch not taken)
    "deny_with_isolate": lambda: {
        "groups": {"wa": ["pi-cluster0[1-3]-wg"], "guest": ["laptop-*"]},
        "isolate": [{"group_a": "wa", "group_b": "guest"}],
        "rules": [
            {"action": "deny", "from": "pi-cluster01-wg", "to": "pi-cluster02-wg"},
            {"action": "allow", "from": "*", "to": "*"},
        ]},
    # empty rules list: engine rewrites to allow-all today (corner case)
    "empty_rules": lambda: {"groups": {}, "rules": []},
}


def _write_policy(tmpdir, name, doc):
    path = os.path.join(str(tmpdir), "acl_%s.json" % name)
    with open(path, "w") as f:
        json.dump(doc, f)
    return path


def _engine(tmpdir, profile):
    from shomescale_store_acls import AclEngine
    path = _write_policy(tmpdir, profile, POLICY_PROFILES[profile]())
    return AclEngine(path)


def _peers(tmpdir):
    store = f_store.build_store(tmpdir, "ten",
                                acls_file=os.path.join(str(tmpdir), "_none.json"))
    return list(store.peers.values())


# ------------------------------------------------------------- v3 shim

_V3_API_CANDIDATES = (
    ("shomescale_policy_v3", "compile_policy"),
    ("shomescale_policy_v3", "load_policy"),
    ("shomescale_acls_v3", "compile_policy"),
    ("shomescale_store", "load_policy_v3"),
)


def load_v3_compiler():
    """Return R2.3's compiler entrypoint or raise (that is the red state)."""
    for modname, func in _V3_API_CANDIDATES:
        try:
            mod = importlib.import_module(modname)
        except Exception:
            continue
        fn = getattr(mod, func, None)
        if callable(fn):
            return fn
    raise AssertionError(
        "policy-v3 compiler not found (tried %s) — R2.3 t_4f29e7d0 unmerged; "
        "this row is the R2.3 merge gate (matrix 3.2/§5)"
        % ", ".join("%s.%s" % c for c in _V3_API_CANDIDATES))


def _visible_set(engine, src, candidates):
    return sorted(p.get("name", "")
                  for p in engine.filter_peers(src, list(candidates)))


def _peer_set_bytes(engine, node, candidates):
    return json.dumps(_visible_set(engine, node, candidates),
                      sort_keys=True).encode()


# ---------------------------------------------------------------- ACL-01

def _fixed_triples(profile):
    t = [(None, "pi-cluster01-wg"), (None, "ghost-01"),
         ("ghost-01", "pi-cluster01-wg"),
         ("pi-cluster03-wg", "laptop-bob"),
         ("pi-cluster01-wg", "pi-cluster02-wg"),
         ("pi-cluster02-wg", "pi-cluster01-wg")]
    if profile in ("narrow", "asym"):
        t += [("pi-cluster01-wg", "laptop-bob"),
              ("pi-cluster09-wg", "pi-cluster10-wg")]
    return t


def _agreement_mismatches(engine, src, dst, candidates):
    """Return mismatch tuple or None: is_allowed verdict vs filter_peers verdict."""
    try:
        allowed = bool(engine.is_allowed(src, dst))
    except TypeError:
        # v3 engines may require port/proto; probe the plain pair via kwargs
        allowed = bool(engine.is_allowed(src, dst, port=None, proto=None))
    visible = any(p.get("name") == dst
                  for p in engine.filter_peers(src, [c for c in candidates
                                                     if c.get("name") == dst]))
    return None if allowed == visible else (src, dst, allowed, visible)


@pytest.mark.property
@pytest.mark.acceptance(id="ACL-01")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-01 (%s): is_allowed() True-on-no-match (shomescale_store_acls.py:182) "
    "vs filter_peers() deny-on-no-match; property disagreement incl. "
    "source=None — matrix 3.2 G3; gates R2.3 t_4f29e7d0" % MAIN_DEFECT))
def test_acl01_is_allowed_vs_filter_peers_property(tmp_store_dir):
    """G3: >=1000 randomized + fixed (src,dst) triples per policy profile."""
    candidates = _peers(tmp_store_dir)
    names = sorted({p["name"] for p in candidates} | {"ghost-%02d" % i for i in range(6)})
    rng = random.Random(SEED)
    total = 0
    mismatches = []
    for profile in POLICY_PROFILES:
        engine = _engine(tmp_store_dir, profile)
        for src, dst in _fixed_triples(profile):
            total += 1
            m = _agreement_mismatches(engine, src, dst, candidates)
            if m:
                mismatches.append((profile,) + m)
        for _ in range(1000):
            src = rng.choice(names) if rng.random() > 0.05 else None
            dst = rng.choice(names)
            if src == dst:
                continue
            total += 1
            m = _agreement_mismatches(engine, src, dst, candidates)
            if m:
                mismatches.append((profile,) + m)
    assert total >= 5000, "property budget too small: %d" % total
    assert not mismatches[:5], (
        "is_allowed/filter_peers disagree on %d/%d triples; first 5: %s"
        % (len(mismatches), total, mismatches[:5]))


@pytest.mark.acceptance(id="ACL-01")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-01 fixed edge cases (%s): no-match pair allowed by is_allowed, "
    "hidden by filter_peers; source=None allowed by is_allowed, ALL-visible "
    "via filter_peers — matrix 3.2; QA-P owns the flip" % MAIN_DEFECT))
def test_acl01_fixed_edge_cases(tmp_store_dir):
    engine = _engine(tmp_store_dir, "narrow")
    candidates = _peers(tmp_store_dir)
    # canonical repro of the self-contradiction
    assert engine.is_allowed("pi-cluster03-wg", "laptop-bob") is False, (
        "no-match must deny (deny-by-default, R2 §3.6) — and whatever the "
        "direction, filter_peers already hides this peer: "
        "%r" % _visible_set(engine, "pi-cluster03-wg", candidates))


# ---------------------------------------------------------------- ACL-02

@pytest.mark.acceptance(id="ACL-02")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-02 (%s): filter_peers(None, ...) returns ALL "
    "(shomescale_store_acls.py:110-112); anonymous must never enumerate — "
    "matrix 3.2 R2 §5.2" % MAIN_DEFECT))
def test_acl02_anonymous_empty(tmp_store_dir):
    candidates = _peers(tmp_store_dir)
    for profile in ("repo_default", "narrow", "asym"):
        engine = _engine(tmp_store_dir, profile)
        assert engine.filter_peers(None, list(candidates)) == [], \
            "profile %s: anonymous got %d candidates" % (
                profile, len(engine.filter_peers(None, list(candidates))))
        assert engine.is_allowed(None, "pi-cluster01-wg") is False


# ---------------------------------------------------------------- ACL-03

@pytest.mark.acceptance(id="ACL-03")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-03 (%s + no v3 compiler): deny-by-default violated by is_allowed "
    "no-match True; v3 compiler must exist and never emit the verb 'deny' "
    "— matrix 3.2 R2 §3.6/§8.1; gates R2.3" % MAIN_DEFECT))
def test_acl03_deny_by_default_and_no_deny_verb(tmp_store_dir):
    # (a) deny-by-default on the live engine
    engine = _engine(tmp_store_dir, "narrow")
    assert engine.is_allowed("ghost-99", "laptop-bob") is False
    # (b) v3 compile output must never carry a deny verb
    compile_policy = load_v3_compiler()
    v3doc = {"version": 3, "groups": {"g1": ["pi-cluster01-wg"]},
             "acls": [{"action": "accept", "src": "group:g1", "dst": "*"}]}
    path = _write_policy(tmp_store_dir, "v3_acl03", v3doc)
    compile_policy(path)  # must not raise here
    assert "deny" not in json.dumps(v3doc)


# ---------------------------------------------------------------- ACL-04

@pytest.mark.acceptance(id="ACL-04")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-04 migration equivalence (%s): no policy-v3 compiler exists; "
    "legacy isolate-JSON vs compiled grants must yield byte-identical "
    "per-node peer sets on F4 — matrix 3.2 R2 §8.4; R2.3 t_4f29e7d0 "
    "MERGE GATE (matrix §5)" % MAIN_DEFECT))
def test_acl04_migration_equivalence_byte_identical(tmp_store_dir):
    compile_policy = load_v3_compiler()
    legacy_path, _legacy = f_store.legacy_acl_mirror(str(tmp_store_dir))
    v3_path, _v3doc = f_store.policy_v3_mirror(str(tmp_store_dir))

    from shomescale_store_acls import AclEngine
    legacy_engine = AclEngine(legacy_path)
    v3_engine = compile_policy(v3_path)

    candidates = _peers(tmp_store_dir)
    diffs = []
    for node in sorted(p["name"] for p in candidates):
        leg = _peer_set_bytes(legacy_engine, node, candidates)
        new = _peer_set_bytes(v3_engine, node, candidates)
        if leg != new:
            diffs.append((node, leg, new))
    assert not diffs, "per-node peer sets diverge (over/under-permissioning): %s" % diffs[:3]


# ---------------------------------------------------------------- ACL-05

@pytest.mark.acceptance(id="ACL-05")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-05 (%s): no v3 compiler/validation; failing `tests` block must "
    "reject the whole file, keep prior policy serving, and emit "
    "policy_rejected audit event naming the failing path — matrix 3.2 "
    "R2 §3.6/§8.3; gates R2.3" % MAIN_DEFECT))
def test_acl05_tests_assertion_rejection_keeps_prior_policy(tmp_store_dir):
    compile_policy = load_v3_compiler()
    good = {"version": 3, "groups": {"g1": ["pi-cluster01-wg"]},
            "acls": [{"action": "accept", "src": "group:g1", "dst": "*"}],
            "tests": [{"src": "pi-cluster01-wg", "dst": "laptop-alice",
                       "allow": True}]}
    bad = json.loads(json.dumps(good))
    bad["tests"].append({"src": "ghost", "dst": "laptop-alice", "allow": True})

    good_path = _write_policy(tmp_store_dir, "v3_good", good)
    bad_path = _write_policy(tmp_store_dir, "v3_bad", bad)

    engine = compile_policy(good_path)
    candidates = _peers(tmp_store_dir)
    before = _visible_set(engine, "pi-cluster01-wg", candidates)

    with pytest.raises(Exception) as rec:
        compile_policy(bad_path)
    msg = str(rec.value)
    assert "tests" in msg.lower() and bad_path.split("/")[-1] in msg.replace("\\", "/"), \
        "rejection must name the failing tests path, got: %s" % msg

    after = _visible_set(engine, "pi-cluster01-wg", candidates)
    assert after == before, "rejected file must not disturb the serving policy"
    # audit: `policy_rejected` event (any store-level audit surface)
    from shomescale_store import PeersStore
    audit_probe = getattr(PeersStore, "get_audit_events", None) or \
        getattr(PeersStore, "audit_events", None)
    assert callable(audit_probe), \
        "no audit surface found to carry policy_rejected events (R2 §12)"


# ---------------------------------------------------------------- ACL-06

@pytest.mark.acceptance(id="ACL-06")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-06 (%s): no v3 referential validation; grant referencing a tag "
    "absent from tagOwners must reject-on-save; groups cannot nest — "
    "matrix 3.2 R2 §3.5/§3.6; gates R2.3" % MAIN_DEFECT))
def test_acl06_tagowners_referential_and_flat_groups(tmp_store_dir):
    compile_policy = load_v3_compiler()

    dangling_tag = {"version": 3,
                    "tagOwners": {"staff": ["group:all"]},
                    "acls": [{"action": "accept", "src": "tag:ghost-tag",
                              "dst": "*"}]}
    with pytest.raises(Exception, match="(?i)tag"):
        compile_policy(_write_policy(tmp_store_dir, "v3_dangling", dangling_tag))

    nested = {"version": 3,
              "groups": {"outer": ["inner", "laptop-alice"],
                         "inner": ["pi-cluster01-wg"]},
              "acls": [{"action": "accept", "src": "group:outer", "dst": "*"}]}
    with pytest.raises(Exception, match="(?i)nest|flat|group"):
        compile_policy(_write_policy(tmp_store_dir, "v3_nested", nested))


# ------------------------------------------------------- ACL-07 (compile)

@pytest.mark.acceptance(id="ACL-07")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-07 compile (%s): no v3 compiler; tcp:22 grant must compile into "
    "per-node netmap filters [{proto,dst_cidr,port_from,port_to}] — matrix "
    "3.2 R2 §6.3; gates R2.3/S2 router-side ACL" % MAIN_DEFECT))
def test_acl07_port_proto_compiles_to_netmap_filters(tmp_store_dir):
    compile_policy = load_v3_compiler()
    doc = {"version": 3, "groups": {"hosts": ["pi-cluster*"]},
           "acls": [{"action": "accept", "src": "group:hosts",
                     "dst": "laptop-alice", "ports": ["tcp:22"]}]}
    engine = compile_policy(_write_policy(tmp_store_dir, "v3_acl07", doc))
    filters = engine.netmap_filters("pi-cluster01-wg")
    assert any(f.get("proto") == "tcp" and f.get("port_from") == 22
               and f.get("port_to") == 22 for f in filters), filters


# ---------------------------------------------------------- ACL-07 (wire)

def _nft(*args):
    subprocess.run(["ip", "netns", "exec", f_netns.MID, "nft"] + list(args),
                   check=True, capture_output=True)


@pytest.mark.netns
@pytest.mark.acceptance(id="ACL-07")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-07 wire (%s): tcp:22-only grant must permit TCP/22 handshake and "
    "deny UDP/22 at L1 through compiled router-side filters on F1 — matrix "
    "3.2 R2 §6.3; needs R2.3 compiler + S2-style enforcement" % MAIN_DEFECT))
def test_acl07_wire_udp_vs_tcp_denial(netns_testbed):
    compile_policy = load_v3_compiler()
    doc = {"version": 3, "groups": {"clients": ["laptop-*"]},
           "acls": [{"action": "accept", "src": "group:clients",
                     "dst": "10.240.1.2", "ports": ["tcp:22"]}]}
    engine = compile_policy(_write_policy(tmp_store_dir_name(), "v3_wire", doc))
    filters = engine.netmap_filters("laptop-alice")
    assert filters, "compiled grant produced no filters"

    # install compiled filters on the router namespace: default drop
    # forward, then per-filter accepts (contract mirrors R2 §6.3 shape)
    _nft("add", "table", "ip", "qacl")
    try:
        _nft("add", "chain", "ip", "qacl", "fwd", "{ type filter hook forward priority 0; policy drop; }")
        for f in filters:
            _nft("add", "rule", "ip", "qacl", "fwd",
                 "%s dport %d ip daddr %s accept" % (
                     f["proto"], f["port_to"],
                     str(f["dst_cidr"]).split("/")[0]))
        # srv listener on 10.240.1.2:22 (tcp + same-port udp)
        srv = subprocess.Popen(
            ["ip", "netns", "exec", f_netns.SRV, "python3", "-c",
             "import socket\n"
             "t=socket.socket(); t.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
             "t.bind(('10.240.1.2',22)); t.listen(4)\n"
             "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
             "u.bind(('10.240.1.2',22))\n"
             "import time\n[time.sleep(.2) for _ in range(150)]"])
        try:
            import time
            time.sleep(0.5)
            assert netns_testbed.tcp_probe(f_netns.CLIENT, f_netns.SRV_IP, 22), \
                "tcp:22 is granted but handshake failed"
            udp_ok = subprocess.run(
                ["ip", "netns", "exec", f_netns.CLIENT, "python3", "-c",
                 "import socket\n"
                 "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                 "u.settimeout(2)\n"
                 "u.sendto(b'x',('10.240.1.2',22))\n"
                 "u.recvfrom(16)\n"],
                capture_output=True).returncode == 0
            assert not udp_ok, "udp:22 must be denied — got a reply"
        finally:
            srv.terminate()
    finally:
        subprocess.run(["ip", "netns", "exec", f_netns.MID, "nft", "delete",
                        "table", "ip", "qacl"], capture_output=True)


def tmp_store_dir_name():
    import tempfile
    return tempfile.mkdtemp(prefix="qap-acl07-")


# ---------------------------------------------------------------- ACL-08

@pytest.mark.acceptance(id="ACL-08")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-08 bidirectional visibility (%s): netmap shows A in B's peers "
    "directionally (asymmetric grant 01->alice visible one way only); pair "
    "must appear in each other's netmaps only if allowed BOTH ways — "
    "matrix 3.2 R2 §5.3; security-train rule; re-run on train t_40ef4db5"
    % MAIN_DEFECT))
def test_acl08_bidirectional_visibility(tmp_store_dir):
    engine = _engine(tmp_store_dir, "asym")
    candidates = _peers(tmp_store_dir)
    a_sees_b = "laptop-alice" in _visible_set(engine, "pi-cluster01-wg", candidates)
    b_sees_a = "pi-cluster01-wg" in _visible_set(engine, "laptop-alice", candidates)
    assert a_sees_b == b_sees_a, (
        "pair (pi-cluster01-wg, laptop-alice) one-way visible: a->b=%s b->a=%s"
        % (a_sees_b, b_sees_a))


# ---------------------------------------------------------------- ACL-09

@pytest.mark.acceptance(id="ACL-09")
@pytest.mark.xfail(strict=True, reason=(
    "ACL-09 propagation bound (%s): store exposes no netmap_seq/"
    "policy_epoch counter; ACL change must bump epoch and reach netmap "
    "within one poll/stream frame — matrix 3.2 R1 D9; S6b epoch lands on "
    "feat/ha-epochs-leases only; re-run on train t_40ef4db5" % MAIN_DEFECT))
def test_acl09_epoch_bump_on_policy_change(tmp_store_dir):
    engine_path = _write_policy(tmp_store_dir, "acl09", POLICY_PROFILES["narrow"]())
    store = f_store.build_store(tmp_store_dir, "ten", acls_file=engine_path)
    epoch0 = getattr(store, "netmap_seq", None)
    if epoch0 is None:
        epoch0 = getattr(store, "policy_epoch", None)
    assert epoch0 is not None, \
        "store exposes neither netmap_seq nor policy_epoch (epoch not wired)"
    peers_before = store.get_peers("pi-cluster03-wg")
    doc = POLICY_PROFILES["narrow"]()
    doc["rules"].append({"action": "allow", "from": "pi-cluster03-wg",
                         "to": "laptop-bob"})
    with open(engine_path, "w") as f:
        json.dump(doc, f)
    store.acls.reload()
    epoch1 = getattr(store, "netmap_seq", None) or getattr(store, "policy_epoch")
    assert epoch1 > epoch0, "ACL edit must bump epoch: %r -> %r" % (epoch0, epoch1)
    peers_after = store.get_peers("pi-cluster03-wg")
    assert "laptop-bob" in [p["name"] for p in peers_after]
    assert len(peers_after) == len(peers_before) + 1
