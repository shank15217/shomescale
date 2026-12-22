"""F4 smoke + property suite: 10-node / 500-device store fixtures."""

import random
import time

import pytest

from tests.acceptance.fixtures import f_store

pytestmark = pytest.mark.acceptance(id="F4-SELFTEST")

SEED = 20261221  # fixed seed: failures must be reproducible


def test_ten_node_fixture_shape(tmp_store_dir):
    store = f_store.build_store(tmp_store_dir, "ten")
    names = {p["name"] for p in store.peers.values()}
    assert set(f_store.CLUSTER_NODES) | set(f_store.LAPTOPS) == names


def test_acl_mirrors_written(tmp_store_dir):
    legacy_p, legacy = f_store.legacy_acl_mirror(tmp_store_dir)
    v3_p, v3 = f_store.policy_v3_mirror(tmp_store_dir, legacy)
    assert legacy["isolate"] and v3["version"] == 3
    drops = [r for r in v3["acls"] if r["action"] == "drop"]
    assert len(drops) == 2 * len(legacy["isolate"])


@pytest.mark.property
def test_is_allowed_matches_filter_peers(tmp_store_dir):
    """ACL-01 property (seeded): is_allowed(A,B) iff B visible in A's
    filtered peer list. RED on main: filter_peers drops every peer when no
    allow-rule matches while is_allowed() defaults True on no-match. Kept as
    strict xfail per the red-first rule — it may not silently disappear."""
    store = f_store.build_store(
        tmp_store_dir, "ten",
        acls_file=f_store.narrow_rule_acl_mirror(tmp_store_dir))
    candidates = list(store.peers.values())
    names = sorted(p["name"] for p in candidates)
    rng = random.Random(SEED)
    mismatches = []
    for _ in range(200):
        a, b = rng.sample(names, 2)
        allowed = store.acls.is_allowed(a, b)
        visible = any(p.get("name") == b
                      for p in store.acls.filter_peers(
                          a, [p for p in candidates if p["name"] == b]))
        if allowed != visible:
            mismatches.append((a, b, allowed, visible))
    assert not mismatches[:3], \
        "is_allowed/filter_peers disagree on %d/%d sampled pairs, e.g. %s" % (
            len(mismatches), 200, mismatches[:3])


test_is_allowed_matches_filter_peers = pytest.mark.xfail(
    strict=True, reason="ACL-01 (main @de20b84): no-rule pairs allowed by "
    "is_allowed but hidden by filter_peers — matrix 3.2; QA-P owns the flip"
)(test_is_allowed_matches_filter_peers)


@pytest.mark.property
def test_fivehundred_scale_bounds(tmp_store_dir):
    t0 = time.monotonic()
    store = f_store.build_store(tmp_store_dir, "fivehundred")
    build_s = time.monotonic() - t0
    assert len(store.peers) == 500
    t0 = time.monotonic()
    store.get_topology()
    topo_s = time.monotonic() - t0
    # generous bounds (references-to-measure, not vendor numbers).
    # NOTE 2026-12-21 on a Pi-class runner (aarch64): build measured 10.3 s —
    # PeersStore.register() rewrites the whole JSON file per peer (O(n^2) IO).
    # Flagged for the dashboard/allocator card; bound here only guards blowups.
    assert build_s < 60 and topo_s < 10, (build_s, topo_s)
    print("\nF4 500-device: build=%.2fs topology=%.3fs" % (build_s, topo_s))
