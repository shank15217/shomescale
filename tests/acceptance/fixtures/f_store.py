"""F4: 10-node logical store fixture (pure memory / tmpdir backing file).

* `build_store(tmpdir, "ten")`  — pi-cluster01..10-wg + 2 laptops (12 peers),
  legacy ACLs mirrored from the repo acls.json plus a policy-v3 mirror file.
* `build_store(tmpdir, "fivehundred")` — 500 devices for dashboard/allocator
  property tests (10 cluster nodes + 488 satellites + 2 laptops).

The v3 mirror is DATA ONLY: main's AclEngine cannot read it (that's what
QA-P's migration-equivalence suite measures); we expose both so equivalence
can be asserted once a v3 compiler exists.
"""

import base64
import hashlib
import json
import os

REPO_ROOT = os.path.dirname(  # tests/acceptance/fixtures -> repo root
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

CLUSTER_NODES = ["pi-cluster%02d-wg" % i for i in range(1, 11)]
LAPTOPS = ["laptop-alice", "laptop-bob"]


def _fake_key(name):
    """Deterministic WG-shaped base64 key for fixture data (never used on a wire)."""
    return base64.b64encode(hashlib.sha256(("qah-fixture:" + name).encode()).digest()).decode()


def legacy_acl_mirror(dest_dir):
    """Copy the repo's legacy acls.json into the fixture dir; return path."""
    src = os.path.join(REPO_ROOT, "acls.json")
    with open(src) as f:
        data = json.load(f)
    dst = os.path.join(dest_dir, "acls_legacy.json")
    with open(dst, "w") as f:
        json.dump(data, f, indent=2, sort_keys=True)
    return dst, data


def policy_v3_mirror(dest_dir, legacy=None):
    """Hand-built policy-v3-shaped mirror of the legacy ACL semantics.

    Shape: {"version": 3, "acls": [ {action, src, dst}, ... ]} — first match
    wins, default deny is NOT implied here; this mirrors legacy isolate rules
    as explicit drops before an accept-all, matching legacy no-match-allow.
    """
    if legacy is None:
        _p, legacy = legacy_acl_mirror(dest_dir)
    rules = []
    for iso in legacy.get("isolate", []):
        ga = "group:" + iso["group_a"]
        gb = "group:" + iso["group_b"]
        rules.append({"action": "drop", "src": ga, "dst": gb})
        rules.append({"action": "drop", "src": gb, "dst": ga})
    rules.append({"action": "accept", "src": "group:all", "dst": "group:all"})
    doc = {"version": 3, "groups": legacy.get("groups", {}), "acls": rules}
    dst = os.path.join(dest_dir, "acls_v3_mirror.json")
    with open(dst, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
    return dst, doc


def _names(variant):
    if variant == "ten":
        return CLUSTER_NODES + LAPTOPS
    if variant == "fivehundred":
        names = list(CLUSTER_NODES)
        i = 0
        while len(names) < 498:  # + 2 laptops -> exactly 500
            host = CLUSTER_NODES[i % len(CLUSTER_NODES)]
            names.append("%s-n%03d" % (host, i))
            i += 1
        return names + LAPTOPS
    raise ValueError("unknown variant: " + variant)


def narrow_rule_acl_mirror(dest_dir):
    """ACL with ONE narrow allow rule and no isolate — the shape that makes
    the engine self-contradict: is_allowed() returns True on no-match while
    filter_peers() DROPS no-match candidates. Used by the ACL-01 property."""
    doc = {"groups": {"g1": ["pi-cluster01-wg"], "g2": ["pi-cluster02-wg"]},
           "rules": [{"action": "allow", "from": "g1", "to": "g2"}]}
    dst = os.path.join(dest_dir, "acls_narrow.json")
    with open(dst, "w") as f:
        json.dump(doc, f, indent=2, sort_keys=True)
    return dst


def _extend_allocator_for_scale_smoke(store):
    """Fixture-only overflow band for >254-device scale smokes.

    The merged train raises PoolExhaustedError past 100.64.0.254 BY DESIGN
    (S6/T10 typed exhaustion; the server maps it to a 409). The 500-device
    variant is display-only (loopback endpoints, no socket ever opens), so
    the fixture opts into 100.64.1.x — a band inside 100.64.0.0/10 that the
    real allocator never hands out (pool is /24; BEACON_MESH_IP .0.254 is
    outside it). The store's production contract is left untouched.
    """
    original = store._allocate_ip_unlocked

    def _allocate():
        ip = original()
        if ip is not None:
            return ip
        used = {info.get("internal_ip") for info in store.peers.values()}
        for octet in range(1, 255):
            cand = "100.64.1.%d" % octet
            if cand not in used:
                return cand
        raise AssertionError("fixture overflow band exhausted")

    store._allocate_ip_unlocked = _allocate


def build_store(tmpdir, variant="ten", acls_file=None):
    """Return a real PeersStore seeded with fixture devices.

    Endpoints are loopback placeholders; no socket is ever opened to them.
    """
    from shomescale_store import PeersStore

    peers_file = os.path.join(str(tmpdir), "peers_%s.json" % variant)
    if acls_file is None:
        acls_file, _legacy = legacy_acl_mirror(str(tmpdir))
    store = PeersStore(peers_file, acls_file)
    names = _names(variant)
    if len(names) > 254:
        _extend_allocator_for_scale_smoke(store)
    for i, name in enumerate(names):
        store.register(name, _fake_key(name), "127.0.0.1:%d" % (49152 + i))
    return store
