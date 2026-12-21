"""QA-X: HA failover chaos + cache/key-expiry acceptance rows (gates S6b/R2.5).

Matrix rows implemented: HA-01..07 (section 3.7) and KEY-03..06, KEY-08
(section 3.6), on fixtures F1/F4/F6 (QA-H t_dd70dca0).

Red-first policy (matrix section 4):
  * RED rows  -> unconditional xfail(strict=True). They must FAIL today and
    XPASS (i.e. break CI) the day the implementation lands, at which point
    the marker is removed by the impl card (S6b t_ee7697a8 / R2.5
    t_2e23ad0f). Bodies are BEHAVIOR-driven (assert the R1/R2 contract), not
    invented-API-driven; the only future API names used are ones the matrix
    itself names (watch_netmap / since_seq) or R2 section names (extend).
  * BRANCH rows (HA-01; HA-07 allocator half already proven on
    feat/ha-epochs-leases @ 6ad91b9) -> xfail STRICT ONLY WHEN THE FEATURE
    MODULE IS ABSENT on this tree, so cherry-picking this file onto the
    integration train runs the row LIVE against the real implementation.
  * L1 netns legs (ping-through-tunnel during a real kill) and the L2
    pi-cluster failover legs are NOT run unattended here: see
    RUNBOOK-ha-l1-l2.md (lab-only, operator-executed).

Chaos/property tests are seeded (SEED below) and bounded; every loop
asserts wall-clock < 60 s so `pytest -m chaos` cannot hang CI.
"""

import importlib.util
import logging
import multiprocessing
import os
import random
import socket
import time

import pytest

from tests.acceptance.fixtures import f_faults, f_store

# seeded chaos (matrix: "chaos marker, seeded, bounded")
SEED = 39512

# S6 (feat/ha-epochs-leases) HA primitives — presence decides BRANCH-row liveness
_HAVE_HA = importlib.util.find_spec("shomescale_ha") is not None

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DAY = 86400.0


# ---------------------------------------------------------------------------
# HA-01  epoch guard regression (BRANCH row: live when shomescale_ha exists)
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="HA-01")
@pytest.mark.xfail(
    not _HAVE_HA, strict=True,
    reason="HA-01 BRANCH (S6 @6ad91b9): shomescale_ha.EpochGuard absent on this "
           "tree — runs LIVE on the integration train once S6 merges")
def test_ha01_epoch_guard_refuses_lower_epoch_loudly(caplog):
    """A response with lower epoch is refused, never applied, and logged loudly."""
    from shomescale_ha import EpochGuard

    guard = EpochGuard(last_good_epoch=10)
    with caplog.at_level(logging.ERROR, logger="shomescale-ha"):
        ok, reason = guard.consider({"epoch": 9, "peers": []}, authenticated=True)
    assert ok is False, "stale payload (epoch 9 < last_good 10) was ACCEPTED"
    assert reason == "stale_epoch"
    assert guard.last_good_epoch == 10, "guard state regressed on a refused payload"
    assert guard.stale_rejections == 1
    assert any("STALE-EPOCH" in r.message or "stale" in r.message.lower()
               for r in caplog.records), "refusal not logged loudly (T10 requires noise)"

    # equal epoch is the freshness boundary: accepted (roam/delta at same epoch)
    ok_eq, _ = guard.consider({"epoch": 10, "peers": []}, authenticated=True)
    assert ok_eq is True
    # higher epoch accepted and adopted
    ok_hi, _ = guard.consider({"epoch": 11, "peers": []}, authenticated=True)
    assert ok_hi is True and guard.last_good_epoch == 11
    # malformed epoch refused loudly, never coerced
    ok_bad, why = guard.consider({"epoch": "ten", "peers": []}, authenticated=True)
    assert ok_bad is False and why == "malformed_epoch"


# ---------------------------------------------------------------------------
# HA-02  single-writer rule: standby serves NO writes before lease confirmed
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="HA-02")
@pytest.mark.xfail(
    strict=True,
    reason="HA-02 RED (S6b; R1 D8): the JSON store front has no writer-lease "
           "concept — a second live front on the same peers file serves writes "
           "today; single-writer must gate every mutation before lease confirm")
def test_ha02_standby_refuses_writes_before_lease_confirmed(tmp_path):
    """Two control-plane fronts share one backing file. The one that has not
    confirmed a writer lease must serve no mutation and leave the file
    byte-identical (R1 D8: replaces 'two writers + hope the epoch catches it')."""
    from shomescale_store import PeersStore

    acls, _ = f_store.legacy_acl_mirror(str(tmp_path))
    peers = str(tmp_path / "peers.json")
    front_active = PeersStore(peers, acls)
    front_standby = PeersStore(peers, acls)  # loaded same file; never granted a lease

    ok, _resp = front_active.register("owner-node", f_store._fake_key("owner"),
                                      "127.0.0.1:1")
    assert ok, "active front must accept writes"
    before = open(peers, "rb").read()

    ok_b, resp_b = front_standby.register("intruder-node",
                                          f_store._fake_key("intruder"),
                                          "127.0.0.1:2")
    assert ok_b is False, (
        "STANDBY SERVED A WRITE (registered a peer) without a confirmed lease "
        "— violates R1 D8 single-writer rule; response was %r" % (resp_b,))
    assert "lease" in str(resp_b).lower() or "standby" in str(resp_b).lower(), \
        "refusal must name the lease as the reason, got %r" % (resp_b,)
    assert open(peers, "rb").read() == before, "standby mutated the shared file"


# ---------------------------------------------------------------------------
# HA-03  control-plane down semantics (L1 ping legs -> RUNBOOK)
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="HA-03")
@pytest.mark.xfail(
    strict=True,
    reason="HA-03 RED (S6b): control-plane-down semantics absent — dead-server "
           "fetch must fail as a typed StoreUnavailable (add/remove/ACL-change "
           "included), client must reconnect from cached map, and peers "
           "registered during the outage must NOT materialize. Tunnel ping "
           "while-killed and pi-fleet legs: RUNBOOK-ha-l1-l2.md (lab, operator)")
def test_ha03_control_plane_down_semantics(tmp_path):
    import client_daemon

    # (1) clean failure: dead control plane -> typed error, not a raw socket leak.
    #     This same wrapper is what add/remove/ACL-change calls ride on.
    from shomescale_ha import StoreUnavailable

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    dead_port = s.getsockname()[1]
    s.close()
    try:
        client_daemon.send_request("127.0.0.1", dead_port, {"action": "get_peers"})
        raise AssertionError("fetch against a dead control plane did NOT fail")
    except StoreUnavailable:
        pass  # contract: named, typed, non-hanging degradation
    except OSError as e:
        raise AssertionError(
            "raw %s leaked to the caller instead of typed StoreUnavailable — "
            "no clean-fail contract (HA-03)" % type(e).__name__)

    # (2) restarted client reconnects from the durable cached map
    from shomescale_ha import load_peer_cache, save_peer_cache

    cache_path = str(tmp_path / "peers_cache.json")
    cached_peers = [{"name": "pi-cluster01-wg", "uuid": "u1",
                     "endpoint": "127.0.0.1:50001",
                     "internal_ip": "10.80.0.1", "pubkey": f_store._fake_key("u1")}]
    save_peer_cache(cache_path, cached_peers, epoch=3)
    restored = load_peer_cache(cache_path)
    assert restored and restored["peers"], "cached map did not survive restart cycle"
    assert restored["peers"][0]["name"] == "pi-cluster01-wg"

    # (3) vendor-documented bound: a peer added DURING the outage is not
    #     reachable — the applied set after reconnect is exactly the cached set.
    applied_names = {p["name"] for p in restored["peers"]}
    assert applied_names == {"pi-cluster01-wg"}, (
        "outage-window peer leaked into the applied map: %r" % applied_names)


# ---------------------------------------------------------------------------
# HA-04  resumable watch_netmap(since_seq) + roam propagates despite same epoch
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="HA-04")
@pytest.mark.xfail(
    strict=True,
    reason="HA-04 RED (S6b; R1 D9): store exposes no resumable watch_netmap "
           "stream — since_seq resume window, full-map fallback, and endpoint "
           "roam propagation at UNCHANGED epoch are all absent on main")
def test_ha04_watch_netmap_resume_and_same_epoch_roam(tmp_path):
    """watch_netmap(since_seq): resume inside the window returns a DELTA,
    outside the window the FULL map; an endpoint roam (hello() with a new
    address, no config change, same epoch) MUST propagate — the strict
    'higher epoch only' rule is exactly what R1 D9 says fails this row."""
    from shomescale_store import PeersStore

    acls = f_store.narrow_rule_acl_mirror(str(tmp_path))
    store = PeersStore(str(tmp_path / "peers.json"), acls)
    store.register("pi-cluster01-wg", f_store._fake_key("c01"), "127.0.0.1:40001")
    store.register("pi-cluster02-wg", f_store._fake_key("c02"), "127.0.0.1:40002")

    # full map when no cursor given
    full = store.watch_netmap(since_seq=None)
    assert {p["name"] for p in full["peers"]} == {"pi-cluster01-wg", "pi-cluster02-wg"}
    seq0 = full["seq"]

    # membership change inside the window -> delta names ONLY the addition
    store.register("laptop-alice", f_store._fake_key("alice"), "127.0.0.1:40003")
    delta = store.watch_netmap(since_seq=seq0)
    assert [p["name"] for p in delta["added"]] == ["laptop-alice"], \
        "resume inside window must return a delta, not %r" % (delta,)
    seq1 = full["seq"]  # membership bump happened; roam below must NOT bump it

    # ENDPOINT ROAM: same epoch, no membership change — must still propagate
    store.hello("pi-cluster02-wg", "203.0.113.99:55555")
    roam_delta = store.watch_netmap(since_seq=seq1)
    changed = {p["name"]: p["endpoint"] for p in roam_delta["updated"]}
    assert changed.get("pi-cluster02-wg") == "203.0.113.99:55555", (
        "endpoint roam at same epoch did not propagate (R1 D9) — got %r"
        % (roam_delta,))


# ---------------------------------------------------------------------------
# HA-05  CI grep gate: config_epoch renamed before a second 'epoch' lands
# ---------------------------------------------------------------------------

# token built in pieces so THIS file can never match its own grep
# (harness self-match defect class caught live by QA-H on the G5 gate)
_CFG_EPOCH = "config" + "_epoch"
_CANONICAL = ("netmap_" + "seq", "policy_" + "epoch")
_SECOND_EPOCH = ("mapping_" + "epoch", "pcp_" + "epoch", "map_" + "epoch")


@pytest.mark.acceptance(id="HA-05")
@pytest.mark.xfail(
    strict=True,
    reason="HA-05 RED on main: no epoch discipline exists under the canonical "
           "names yet; the gate goes green ONLY when epoch state ships as "
           "netmap_seq/policy_epoch with ZERO config_epoch tokens — i.e. the "
           "rename must have shipped before the S4c mapping-epoch lands")
def test_ha05_epoch_rename_grep_gate():
    """No two distinct 'epoch' concepts in one codebase (R1 D9).

    Enforceable form: every persisted/converged epoch identifier is canonical
    (netmap_seq | policy_epoch); the legacy config_epoch token count is zero.
    Scans all product *.py; excludes this acceptance harness (split tokens
    already prevent self-match) and .git/__pycache__.
    """
    cfg_hits, canon_hits, second_hits = [], 0, []
    for root, dirs, files in os.walk(REPO_ROOT):
        dirs[:] = [d for d in dirs
                   if d not in (".git", "__pycache__")
                   and os.path.join(root, d) != os.path.join(REPO_ROOT, "tests",
                                                             "acceptance")]
        for fn in files:
            if not fn.endswith(".py"):
                continue
            path = os.path.join(root, fn)
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            rel = os.path.relpath(path, REPO_ROOT)
            if _CFG_EPOCH in text:
                cfg_hits.append(rel)
            for tok in _CANONICAL:
                canon_hits += text.count(tok)
            for tok in _SECOND_EPOCH:
                if tok in text:
                    second_hits.append("%s:%s" % (rel, tok))

    assert not cfg_hits, (
        "rename gate: %r still present (%d file(s)); two epoch concepts "
        "coexist with %r — R1 D9 requires config_epoch renamed to "
        "netmap_seq/policy_epoch before/at PCP mapping-epoch landing"
        % (_CFG_EPOCH, len(cfg_hits), second_hits))
    assert canon_hits > 0, (
        "epoch discipline absent: zero netmap_seq / policy_epoch tokens in any "
        "product .py — the canonical name must exist before the second epoch "
        "concept can be barred")


# ---------------------------------------------------------------------------
# HA-06  revoked access never returns through failover (equal-epoch trap)
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="HA-06")
@pytest.mark.xfail(
    strict=True,
    reason="HA-06 RED (S6b; R1 sec 6.4): the EpochGuard's >= rule stops a "
           "LAGGING replica re-granting revoked access, but an EQUAL-epoch "
           "replica that lost the revocation write passes the guard — "
           "lease-confirmed-writer (not epoch-compare) is the required mitigation")
def test_ha06_failover_cannot_regrant_revoked_access():
    from shomescale_ha import EpochGuard

    guard = EpochGuard(last_good_epoch=None)
    applied = set()

    def try_apply(resp, authenticated=True):
        ok, why = guard.consider(dict(resp), authenticated=authenticated)
        if ok:
            applied.clear()
            applied.update(p["name"] for p in resp["peers"])
        return ok, why

    # writer, post-revocation: 'traitor' already removed, epoch 7
    ok, _ = try_apply({"epoch": 7, "peers": [{"name": "alice"}],
                       "lease_confirmed": True})
    assert ok and applied == {"alice"}

    # lagging stale replica still carrying the revoked peer: refused by guard
    ok_stale, _ = try_apply({"epoch": 6, "peers": [{"name": "alice"},
                                                   {"name": "traitor"}],
                             "lease_confirmed": False})
    assert ok_stale is False and "traitor" not in applied

    # THE SHARPENED CASE (R1 6.4): failover-window replica at the SAME epoch
    # that never applied the revocation write. Epoch-compare cannot see it;
    # only a lease-confirmed writer may serve the map.
    ok_equal, why = try_apply({"epoch": 7,
                               "peers": [{"name": "alice"}, {"name": "traitor"}],
                               "lease_confirmed": False})
    assert ok_equal is False, (
        "equal-epoch UNLEASED replica re-granted revoked access (accepted: %r "
        "reason %r) — failover window must require a lease-confirmed writer"
        % (ok_equal, why))
    assert "traitor" not in applied, "revoked access came back through failover"


# ---------------------------------------------------------------------------
# HA-07  allocator survives failover: no duplicate IP across 100 failovers
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="HA-07")
@pytest.mark.property
@pytest.mark.xfail(
    strict=True,
    reason="HA-07 RED for the S6b half (BRANCH half = Postgres ip_leases PK, "
           "proven 17/17 on S6 @6ad91b9): the JSON allocator hands out the "
           "same internal_ip from every front that loaded the file — two "
           "writers on one file duplicate IPs today")
def test_ha07_no_duplicate_ip_across_100_failovers(tmp_path):
    """Seeded 100-round failover chaos over F4-style stores: two live fronts
    share one peers file; each round a seeded order writes; an IP issued
    twice while both fronts hold it is a violation (R1 D8: ip_leases stays
    the allocator, so allocation must be collision-safe across failover)."""
    from shomescale_store import PeersStore

    rng = random.Random(SEED)
    t_start = time.monotonic()
    violations = []
    for round_no in range(100):
        rdir = tmp_path / ("r%03d" % round_no)
        rdir.mkdir()
        peers = str(rdir / "peers.json")
        acls, _ = f_store.legacy_acl_mirror(str(rdir))
        front_a = PeersStore(peers, acls)
        front_b = PeersStore(peers, acls)  # second front, same file, same counter
        order = (front_a, front_b) if rng.random() < 0.5 else (front_b, front_a)
        issued_this_round = set()
        for i, front in enumerate(order):
            ok, resp = front.register("n%d_%d" % (round_no, i),
                                      f_store._fake_key("n%d_%d" % (round_no, i)),
                                      "127.0.0.1:1")
            assert ok, resp
            ip = resp["internal_ip"]
            if ip in issued_this_round:
                violations.append((round_no, ip))
            issued_this_round.add(ip)
        # simulated failover: the survivor's file is whatever the last writer
        # replaced — the allocator invariant is on ISSUED ips, checked above.
    elapsed = time.monotonic() - t_start
    assert elapsed < 60.0, "100-round chaos exceeded its 60 s bound (%.1fs)" % elapsed
    assert not violations, (
        "%d duplicate-IP issuance(s) across 100 failovers, first at round "
        "%d ip %s" % (len(violations), violations[0][0], violations[0][1]))


# ---------------------------------------------------------------------------
# KEY-03  expiry defaults (180 d / tagged=disabled / extend 30 min), injected clock
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="KEY-03")
@pytest.mark.xfail(
    strict=True,
    reason="KEY-03 RED (R2.5): KeyEngine has no expiry at all (no clock "
           "injection, no expires_at, no tagged-device disable, no admin "
           "extend) — R2 7.5 defaults: node key 180 d, config 1..180, tagged "
           "expiry-disabled, rescue extend 30 min; clock ONLY via F6 FakeClock")
def test_key03_expiry_defaults_with_injected_clock(tmp_path):
    from shomescale_rotation import KeyEngine

    clock = f_faults.FakeClock(t0=1_000_000.0)
    ke = KeyEngine(str(tmp_path), clock=clock.now)  # injected — never system clock

    ke.create_keypair("u-node")
    entry = ke.keystore["u-node"]
    # default 180 d from the INJECTED clock (system clock would give ~1.79e9,
    # so an exact match also proves 'never the runner clock')
    assert entry["expires_at"] == clock.now() + 180 * DAY, (
        "node-key default expiry is not 180d from injected t0: %r" % (entry,))

    # config bound 1..180
    with pytest.raises(ValueError):
        ke.create_keypair("u-zero", key_expiry_days=0)
    with pytest.raises(ValueError):
        ke.create_keypair("u-over", key_expiry_days=181)
    ke.create_keypair("u-ok", key_expiry_days=90)
    assert ke.keystore["u-ok"]["expires_at"] == clock.now() + 90 * DAY

    # tagged devices: expiry DISABLED by default (R2 7.5)
    ke.create_keypair("u-tagged", tagged=True)
    assert ke.keystore["u-tagged"].get("expires_at") is None, (
        "tagged device must default to expiry-disabled, got %r"
        % (ke.keystore["u-tagged"].get("expires_at"),))

    # admin rescue: extend 30 min
    before = ke.keystore["u-node"]["expires_at"]
    ke.extend("u-node", minutes=30)
    assert ke.keystore["u-node"]["expires_at"] == before + 30 * 60


# ---------------------------------------------------------------------------
# KEY-04  expiry => empty netmap + epoch bump; expired node cannot fetch keys
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="KEY-04")
@pytest.mark.xfail(
    strict=True,
    reason="KEY-04 RED (R2.5/S6b): no key expiry in store today, so expiry "
           "cannot yield empty-netmap + epoch bump; expired node still fetches "
           "peer keys. Contract: expired node sees NOTHING (empty map, not "
           "filtered), netmap_seq bumps on the expiry transition, peers drop "
           "it on their next map")
def test_key04_expiry_yields_empty_netmap_and_epoch_bump(tmp_path):
    from shomescale_store import PeersStore

    clock = f_faults.FakeClock(t0=1_000_000.0)
    acls = f_store.narrow_rule_acl_mirror(str(tmp_path))
    store = PeersStore(str(tmp_path / "peers.json"), acls)
    store.set_clock(clock.now)  # F6-injected; the suite NEVER sleeps on system time

    store.register("pi-cluster01-wg", f_store._fake_key("c01"), "127.0.0.1:41001")
    ok, resp_ok = store.register("pi-cluster02-wg", f_store._fake_key("c02"),
                                 "127.0.0.1:41002", key_expiry_days=90)
    uid_c02 = resp_ok["uuid"]

    # pre-expiry visibility baseline (this part PASSES on main)
    view = store.get_peers(source_name="pi-cluster01-wg")
    assert any(p["name"] == "pi-cluster02-wg" for p in view), \
        "fixture precondition broken: peer not visible pre-expiry"

    clock.advance(91 * DAY)

    # (1) expired node's OWN fetch: empty netmap, not an error, not a subset
    expired_view = store.get_peers(source_uuid=uid_c02)
    assert expired_view == [], (
        "expired node still receives a netmap of %d peers" % len(expired_view))
    # (2) it cannot fetch peer keys AT ALL
    assert store.get_peer_keys(uid_c02) in (None, {}, {"status": "error"}), \
        "expired node still fetches its keypair"
    # (3) epoch bump on the expiry transition + peers dropped it on their map
    peers_view = store.get_peers(source_name="pi-cluster01-wg")
    assert all(p["name"] != "pi-cluster02-wg" for p in peers_view), \
        "peers' next map still carries the expired node"
    assert store.get_status()["netmap_seq"] > 0, \
        "expiry transition did not bump netmap_seq"


# ---------------------------------------------------------------------------
# KEY-05  durable cache cannot outlive revocation (SECURITY; chaos tier)
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="KEY-05")
@pytest.mark.chaos
@pytest.mark.xfail(
    strict=True,
    reason="KEY-05 RED (S6b; security-relevant; R1 D8 cache-bound finding): "
           "the S6 last-good peer cache validates only its own epoch — it has "
           "NO key-expiry/revocation coupling, so a revoked node keeps a "
           "working cached mesh forever. Cache must be usable only while the "
           "node key is valid; a cache predating a revocation is refused with "
           "a loud named health warning")
def test_key05_durable_cache_cannot_outlive_revocation(tmp_path):
    from shomescale_ha import load_peer_cache, save_peer_cache

    cache_path = str(tmp_path / "peers_cache.json")
    peers = [{"name": "alice", "uuid": "u-alice", "endpoint": "127.0.0.1:50051",
              "internal_ip": "10.80.0.7", "pubkey": f_store._fake_key("alice")}]
    save_peer_cache(cache_path, peers, epoch=5)  # cached BEFORE anything happened

    # world moves on: MY node key is revoked and a revocation landed at epoch 6
    try:
        out = load_peer_cache(cache_path, node_key_valid=False,
                              revocation_epoch=6)
    except TypeError:
        raise AssertionError(
            "KEY-05: load_peer_cache takes no key-validity / revocation inputs "
            "at all — durable cache cannot detect it was outlived (R1 D8)")
    assert out in (None, {}, False) or getattr(out, "get", lambda *_: None)("refused"), (
        "revoked node's stale durable cache was ACCEPTED: %r" % (out,))

    # and when a cache IS refused it must be LOUD: a named health warning,
    # never a silent fall-back to an empty/absent map indistinguishable from
    # 'nothing cached' (same loud-refusal discipline as HA-01/T10).
    from shomescale_rotation import KeyEngine
    ke = KeyEngine(str(tmp_path / "keys"))
    ke.create_keypair("u-self")
    ke.revoke("u-self")
    verdict = load_peer_cache(cache_path, node_key_valid=not ke.is_revoked("u-self"),
                              revocation_epoch=6)
    assert verdict in (None, {}, False) or verdict.get("refused"), (
        "cache outliving node-key revocation still accepted: %r" % (verdict,))


# ---------------------------------------------------------------------------
# KEY-06  auth-key revocation vs node revocation are DISTINCT operations
# ---------------------------------------------------------------------------

@pytest.mark.acceptance(id="KEY-06")
@pytest.mark.xfail(
    strict=True,
    reason="KEY-06 RED (R2.5): KeyEngine has ONE conflated revoke() flag; the "
           "wire needs two operations with distinct effects — auth-key "
           "revocation blocks exchange/enrollment but keeps membership; node "
           "revocation removes the node from every netmap (IDN-06 counterpart)")
def test_key06_auth_key_vs_node_revocation_distinct(tmp_path):
    from shomescale_rotation import KeyEngine

    ke = KeyEngine(str(tmp_path))
    ke.create_keypair("u1")
    ke.create_keypair("u2")

    assert hasattr(ke, "revoke_node") and hasattr(ke, "revoke_auth_key"), (
        "revocation API is a single conflated operation — KEY-06 requires two "
        "named operations with distinct effects")

    # distinct effects (future tree):
    ke.revoke_auth_key("u1")
    assert ke.is_revoked_auth_key("u1") is True
    assert ke.is_revoked("u1") is False, (
        "auth-key revocation must NOT mark the node itself revoked")
    ke.revoke_node("u2")
    assert ke.is_revoked("u2") is True


# ---------------------------------------------------------------------------
# KEY-08  rotation atomicity across coordinator SIGKILL (chaos tier)
# ---------------------------------------------------------------------------

def _rotate_child(peers_file, acls_file, counter_file):
    """Coordinator loop: rotate all keys back-to-back, heartbeat a byte per
    completed rotation. Killed mid-rotation by the parent."""
    from shomescale_store import PeersStore
    try:
        store = PeersStore(peers_file, acls_file)
        while True:
            store.rotate_keys()
            with open(counter_file, "ab") as cf:
                cf.write(b"\x01")
                cf.flush()
                os.fsync(cf.fileno())
    except Exception:
        os._exit(9)


def _cross_file_mix(peers_file, keystore_file):
    """Raw cross-file consistency: every peer's pubkey in peers.json must
    equal the KeyEngine pubkey for the same uuid. A mix = rotation landed on
    one file only (never permitted across a crash boundary)."""
    import json
    try:
        with open(peers_file) as f:
            peers = json.load(f)
        with open(keystore_file) as f:
            ks = json.load(f)
    except (OSError, ValueError):
        return None  # file torn mid-replace (should be impossible: os.replace)
    for uid, info in peers.items():
        entry = ks.get(uid)
        if entry is None:
            continue
        if info.get("pubkey") and info["pubkey"] != entry.get("pubkey"):
            return uid
    return None


@pytest.mark.acceptance(id="KEY-08")
@pytest.mark.chaos
@pytest.mark.xfail(
    strict=True,
    reason="KEY-08 RED (G7/S6b; F6): rotation writes keystore.json per peer "
           "and peers.json LAST, in TWO atomic replaces with no shared "
           "transaction — SIGKILL mid-rotation (or a concurrent reader at "
           "any moment) observes peers.json pubkeys that disagree with the "
           "keystore: old/new mixed")
def test_key08_rotation_atomicity_across_sigkill(tmp_path):
    peers_file = str(tmp_path / "peers.json")
    acls, _ = f_store.legacy_acl_mirror(str(tmp_path))
    keystore_file = str(tmp_path / "keystore.json")
    from shomescale_store import PeersStore

    store = PeersStore(peers_file, acls)
    for i in range(12):
        store.register("n%02d" % i, f_store._fake_key("n%02d" % i),
                       "127.0.0.1:42%03d" % i)
    assert _cross_file_mix(peers_file, keystore_file) is None, \
        "fixture precondition broken: baseline already mixed"

    rng = random.Random(SEED)
    t_start = time.monotonic()

    # --- leg 1: SIGKILL the rotating coordinator at seeded offsets ----------
    kill_mixes = 0
    for round_no in range(20):
        counter = str(tmp_path / ("hb_%d" % round_no))
        p = multiprocessing.Process(target=_rotate_child,
                                    args=(peers_file, acls, counter), daemon=True)
        p.start()
        time.sleep(rng.uniform(0.02, 0.25))
        try:
            os.kill(p.pid, 9)  # SIGKILL
        except ProcessLookupError:
            pass  # child died early (e.g. on a torn baseline) — post-mortem below
        p.join(timeout=3)
        bad = _cross_file_mix(peers_file, keystore_file)
        if bad is not None:
            kill_mixes += 1
        # rebuild a consistent baseline for the next round
        store = PeersStore(peers_file, acls)
        store.rotate_keys()

    # --- leg 2: concurrent observer (kills are timing-lucky; this is not) ---
    # A rotation that is atomic across both files can never be observed
    # mixed, at ANY sample rate.
    reader_mixes = 0
    store = PeersStore(peers_file, acls)
    stop = {"done": False}

    def _spin():
        while not stop["done"]:
            store.rotate_keys()

    import threading
    rot = threading.Thread(target=_spin, daemon=True)
    rot.start()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if _cross_file_mix(peers_file, keystore_file) is not None:
            reader_mixes += 1
            if reader_mixes >= 3:
                break
        time.sleep(0.0005)
    stop["done"] = True
    rot.join(timeout=30)

    elapsed = time.monotonic() - t_start
    assert elapsed < 60.0, "KEY-08 chaos exceeded 60 s bound (%.1fs)" % elapsed
    assert kill_mixes == 0 and reader_mixes == 0, (
        "rotation NOT atomic across crash boundary: %d SIGKILL rounds and %d "
        "observer samples saw peers.json/keystore.json disagree (old/new mix)"
        % (kill_mixes, reader_mixes))
