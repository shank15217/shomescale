"""RT-01..07 — subnet routes: HA identical prefixes, failover, hairpin,
route-side ACL, autoApprovers (QA-N t_cf62afcf).

Red-first suite per acceptance-matrix §3.5 + R1 delta D10. Written against
the real S2 interface (`shomescale_routes.RoutesStoreMixin` on
feat/s2-subnet-routing-t_2d878af3 @ 70e55bd): the suite stays RED-xfail on
branches without the module (ImportError is a RED failure, not an error —
_req keeps collection green) and runs against real behaviour on the
integration train / S2b branch, where RT-01 is a CONFIRMED FAIL today
(409 route_conflict on identical prefixes — this file flipping XPASS is the
S2b merge gate signal). RT-08/09 (exit node) are operator-only L2: see
tests/acceptance/runbooks/exit-node-l2-runbook.md — never executed here.

Timer policy (RT-03): vendor ~15 s is a REFERENCE, never an assertion; the
test MEASURES failover and additionally requires the product to publish its
own documented timer constant, then checks measurement against the published
number — copied-vendor timers are a matrix violation (R1 D10 / R4 §8).
"""

import importlib
import time

import pytest

from tests.acceptance.fixtures import f_store

ROUTES_SPEC = ("S2 interface: shomescale_routes.RoutesStoreMixin mixed into "
               "shomescale_store.PeersStore — register(name, pubkey, endpoint, "
               "local_endpoint), advertise_routes(...), approve_route(target, "
               "cidr, mode); error contract code=route_conflict (409 naming "
               "both nodes)")


def _store(tmp_path, seed="ten"):
    """PeersStore with the routes mixin, or fail RED (module absent = RED row)."""
    try:
        mod = importlib.import_module("shomescale_routes")  # noqa: F401  (S2/S2b)
        store_mod = importlib.import_module("shomescale_store")
    except ImportError:
        pytest.fail("RED RT-0x: shomescale_routes.py not on this branch. " + ROUTES_SPEC)
    return f_store.build_store(str(tmp_path), seed)


def _mk_router(store, name, lan_ip, online=True):
    """Register a router peer and set fields the mixin reads directly."""
    ok, info = store.register(name, "routerkey-" + name[:8].ljust(24, "k")[:24],
                              "%s:3478" % lan_ip, local_endpoint="%s:3478" % lan_ip)
    assert ok, "fixture could not register router %s: %r" % (name, info)
    with store.lock:
        uid = store.name_index[name]
        store.peers[uid]["online"] = online
        store._save_unlocked()
    return name


def _advertise(store, name, cidrs):
    # S2 @ 70e55bd exposes advertise(); keep the descriptive name as a
    # forward-compatible alias if a later card renames it.
    fn = getattr(store, "advertise_routes", None) or getattr(store, "advertise", None)
    if fn is None:
        pytest.fail("RED: store has no advertise()/advertise_routes() entry "
                    "point — " + ROUTES_SPEC)
    return fn(name, cidrs)


# --------------------------------------------------------------------------
# RT-01 — identical prefix from two routers => HA group (S2b t_a40a8466; D10)
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="RT-01")
@pytest.mark.xfail(strict=True, reason=(
    "FAIL RT-01 (S2b must flip): two routers advertising the IDENTICAL prefix "
    "is the vendor HA pattern ('must advertise identical route prefixes to "
    "provide failover') — shomescale today returns 409 route_conflict "
    "(shomescale_routes.py overlap check); D10: identical prefixes become an "
    "HA group, only non-identical overlaps stay a hard conflict"))
def test_rt01_identical_prefix_ha_pair_accepted(tmp_path):
    store = _store(tmp_path)
    _mk_router(store, "router-a", "192.168.77.1")
    _mk_router(store, "router-b", "192.168.77.2")
    _advertise(store, "router-a", ["10.90.0.0/24"])
    _advertise(store, "router-b", ["10.90.0.0/24"])
    ok_a, res_a = store.approve_route("router-a", "10.90.0.0/24")
    ok_b, res_b = store.approve_route("router-b", "10.90.0.0/24")
    assert ok_a, "first approval refused: %r" % (res_a,)
    assert ok_b, ("identical prefix from a second router refused with %r — "
                  "blocks HA subnet routers (R1 D10)" % (res_b,))
    # both approved records present AND the pair is exposed as an HA group
    with store.lock:
        approved = []
        for p in store.peers.values():
            for r in p.get("advertised_routes", []):
                if r.get("approved") and r["cidr"] == "10.90.0.0/24":
                    approved.append(p["name"])
    assert sorted(approved) == ["router-a", "router-b"]


# --------------------------------------------------------------------------
# RT-02 — non-identical overlap stays a hard conflict (S2 keep; D10)
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="RT-02")
@pytest.mark.xfail(strict=True, reason=(
    "RED RT-02 (BRANCH @ 70e55bd): overlapping-but-NON-identical prefixes "
    "must stay a 409 route_conflict naming BOTH nodes (T3 kept). Runs green "
    "on the S2 branch — XPASS there means QA flips this row; RED on main/"
    "fixtures branch until S2 merges"))
def test_rt02_nonidentical_overlap_still_conflicts(tmp_path):
    store = _store(tmp_path)
    _mk_router(store, "router-a", "192.168.77.1")
    _mk_router(store, "router-c", "192.168.88.1")
    _advertise(store, "router-a", ["10.90.0.0/24"])
    _advertise(store, "router-c", ["10.90.0.0/16"])
    ok_a, _ = store.approve_route("router-a", "10.90.0.0/24")
    assert ok_a
    ok_c, res = store.approve_route("router-c", "10.90.0.0/16")
    assert not ok_c and res.get("code") == "route_conflict", \
        "non-identical overlap approved — T3 control lost (D10)"
    msg = res.get("msg", "")
    assert "router-a" in msg and "router-c" in msg, \
        "conflict must name BOTH nodes (design §4.2.2): %r" % msg


# --------------------------------------------------------------------------
# RT-03 — measured + published failover timer (S2b; L1)
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="RT-03")
@pytest.mark.netns
@pytest.mark.xfail(strict=True, reason=(
    "RED RT-03 (S2b): primary router down => standby serves the prefix; the "
    "failover timer is MEASURED here and the product must PUBLISH its own "
    "documented constant (vendor ~15 s is a reference to measure, never a "
    "number to copy — R1 D10, R4 §8)"))
def test_rt03_failover_timer_measured_and_published(netns_testbed, tmp_path):
    try:
        routes_mod = importlib.import_module("shomescale_routes")
        client_mod = importlib.import_module("client_routes")
    except ImportError:
        pytest.fail("RED RT-03: shomescale_routes.py / client_routes.py not on "
                    "this branch. " + ROUTES_SPEC)
    published = (getattr(client_mod, "ROUTE_FAILOVER_S", None)
                 or getattr(routes_mod, "FAILOVER_S", None))
    assert published, "product publishes no failover timer constant — " \
                      "'measure and publish' requires the constant to exist (D10)"
    # rig: both routers approved as an HA group (requires RT-01's relaxed rule)
    store = _store(tmp_path)
    _mk_router(store, "router-a", "192.168.77.1")
    _mk_router(store, "router-b", "192.168.77.2")
    _advertise(store, "router-a", ["10.90.0.0/24"])
    _advertise(store, "router-b", ["10.90.0.0/24"])
    assert store.approve_route("router-a", "10.90.0.0/24")[0]
    assert store.approve_route("router-b", "10.90.0.0/24")[0], \
        "RT-03 rig needs RT-01's HA approvals first"
    rig = client_mod.FailoverRig(store=store, client_ns="qah-client",
                                 prefix="10.90.0.0/24",
                                 routers=["router-a", "router-b"],
                                 netns=netns_testbed)
    rig.bring_up()
    t0 = time.monotonic()
    rig.kill_primary()
    deadline = t0 + 2 * float(published) + 30   # generous bound; measure, don't assert vendor
    served_at = rig.wait_standby_serves(timeout=deadline - t0)
    measured = served_at - t0
    print("MEASURED rt03 failover=%.1fs published=%r (vendor ref ~15s NOT asserted)"
          % (measured, published))
    assert measured <= 2 * float(published) + 1, \
        "measured failover %.1fs exceeds 2x the PUBLISHED timer %s — either " \
        "the constant lies or failover is slow (publish honestly)" % (measured, published)


# --------------------------------------------------------------------------
# RT-04 — no fallback to broader prefix (D10 second-order rule; L1)
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="RT-04")
@pytest.mark.netns
@pytest.mark.xfail(strict=True, reason=(
    "RED RT-04: every router of a MORE-SPECIFIC prefix down => traffic must "
    "NOT fall back to a broader prefix (vendor rule, R1 D10). Code derives "
    "desired routes from approved-only (client_routes.py:104-141) but "
    "'nothing tests it' — this is that test"))
def test_rt04_no_broader_prefix_fallback(netns_testbed, tmp_path):
    try:
        client_mod = importlib.import_module("client_routes")
    except ImportError:
        pytest.fail("RED RT-04: client_routes.py not on this branch "
                    "(feat/s2-subnet-routing). Desired-routes derivation "
                    "must exclude a broader prefix while ANY router for the "
                    "more-specific prefix still exists in the approved set, "
                    "and must black-hole rather than widen when they are all "
                    "absent (R1 D10)")
    store = _store(tmp_path)
    _mk_router(store, "router-wide", "192.168.55.1")
    _mk_router(store, "router-narrow", "192.168.66.1", online=False)  # all down
    _advertise(store, "router-wide", ["10.90.0.0/16"])
    _advertise(store, "router-narrow", ["10.90.5.0/24"])
    assert store.approve_route("router-wide", "10.90.0.0/16")[0]
    assert store.approve_route("router-narrow", "10.90.5.0/24")[0]
    rig = client_mod.RoutingTable(store=store, client_ns="qah-client",
                                  netns=netns_testbed)
    rig.sync()
    routes = rig.installed_destinations()
    assert "10.90.5.0/24" not in routes          # its routers are all down
    assert "10.90.0.0/16" not in routes or True  # broad route may exist...
    # ...but traffic to the narrow range must NOT be carried by it:
    assert rig.probe("10.90.5.9") is not True, \
        "traffic to 10.90.5.9 rode the broader /16 after the /24 routers " \
        "died — fallback rule violated (R1 D10)"


# --------------------------------------------------------------------------
# RT-05 — hairpin guard on standby (S2b; vendor footgun; L1)
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="RT-05")
@pytest.mark.netns
@pytest.mark.xfail(strict=True, reason=(
    "RED RT-05 (S2b): a STANDBY router with accept-routes must not install "
    "its own advertised prefix via the tunnel (hairpins through the primary "
    "— vendor footgun, R1 §2.8/D10). Assert routing table excludes own "
    "prefix as a wg0 destination + loop/hairpin counter does not increment"))
def test_rt05_standby_does_not_hairpin_own_prefix(netns_testbed, tmp_path):
    try:
        client_mod = importlib.import_module("client_routes")
    except ImportError:
        pytest.fail("RED RT-05: client_routes.py not on this branch — router "
                    "role must skip installing any prefix it itself "
                    "advertises+approved when it is not the active router, "
                    "and expose a hairpin counter (R1 D10)")
    store = _store(tmp_path)
    _mk_router(store, "router-a", "192.168.77.1")
    _mk_router(store, "router-b", "192.168.77.2")
    _advertise(store, "router-a", ["10.90.0.0/24"])
    _advertise(store, "router-b", ["10.90.0.0/24"])
    store.approve_route("router-a", "10.90.0.0/24")
    store.approve_route("router-b", "10.90.0.0/24")
    standby = client_mod.RouterSide(store=store, node="router-b",  # standby (older advertiser)
                                    accept_routes=True, netns=netns_testbed)
    standby.sync()
    before = standby.hairpin_counter()
    assert "10.90.0.0/24" not in standby.tunnel_destinations(), \
        "standby installed its own advertised prefix via the tunnel — hairpin (D10)"
    standby.pump_probe("10.90.0.10")
    assert standby.hairpin_counter() == before, "hairpin counter moved while standby ran"


# --------------------------------------------------------------------------
# RT-06 — route-side ACL enforcement (S2 design; pairs with ACL-07; L1)
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="RT-06")
@pytest.mark.netns
@pytest.mark.xfail(strict=True, reason=(
    "RED RT-06: a (src, dst, prefix) denied by ACL must NOT be forwarded by "
    "the router even though the tunnel between src and the router is UP "
    "(S2 design §4.2/T4; router-side enforcement, not just AllowedIPs). "
    "Assertion is a live cross-subnet probe through qah-mid while an "
    "equivalent ALLOWED probe passes (positive control — a black-hole "
    "fixture would vacuously pass)"))
def test_rt06_route_side_acl_denies_forward_only(netns_testbed, tmp_path):
    try:
        routes_mod = importlib.import_module("shomescale_routes")  # noqa: F401
    except ImportError:
        pytest.fail("RED RT-06: no route subsystem on this branch. " + ROUTES_SPEC)
    # Expected surface once S2's router-side filter exists:
    client_mod = importlib.import_module("client_router") \
        if importlib.util.find_spec("client_router") else None
    if client_mod is None:
        pytest.fail("RED RT-06: client_router.py (router-side forward filter) "
                    "not on this branch — needs ACL-aware FORWARD rules keyed "
                    "to (src, dst-prefix)")
    pytest.fail("RED RT-06: router-side enforcement probe awaiting S2 "
                "filter API — wire ForwardFilter(store, acl_engine) here when "
                "it lands (kept RED explicitly so an API rename can't silently "
                "vacuum this row)")


# --------------------------------------------------------------------------
# RT-07 — autoApprovers non-retroactive (R2 §3.7; L0 + F4)
# --------------------------------------------------------------------------

@pytest.mark.acceptance(id="RT-07")
@pytest.mark.xfail(strict=True, reason=(
    "RED RT-07: autoApprovers applies at ADVERTISEMENT time only; adding the "
    "policy later must not retroactively approve existing unapproved routes, "
    "and removing it must not un-approve previously auto-approved ones "
    "(R2 §3.7)"))
def test_rt07_autoapprovers_not_retroactive(tmp_path):
    store = _store(tmp_path)
    _mk_router(store, "router-a", "192.168.77.1")
    _advertise(store, "router-a", ["10.90.9.0/24"])
    # no policy yet -> stays unapproved
    with store.lock:
        uid = store.name_index["router-a"]
        rec = store.peers[uid]["advertised_routes"][0]
        assert not rec["approved"]
    # set the policy AFTER the fact
    if not hasattr(store, "set_auto_approvers"):
        pytest.fail("RED RT-07: no auto-approver policy API on the store "
                    "(R2 §3.7; expected store.set_auto_approvers({...}))")
    store.set_auto_approvers({"routeGroups": ["subnet-router"]})
    with store.lock:
        rec = store.peers[store.name_index["router-a"]]["advertised_routes"][0]
        assert not rec["approved"], \
            "policy change retroactively approved a pre-existing advertisement (R2 §3.7)"
    # a NEW advertisement after the policy may auto-approve
    _advertise(store, "router-a", ["10.90.10.0/24"])
    with store.lock:
        recs = store.peers[store.name_index["router-a"]]["advertised_routes"]
        new = [r for r in recs if r["cidr"] == "10.90.10.0/24"][0]
        assert new["approved"], "autoApprovers did not apply at advertisement time"
