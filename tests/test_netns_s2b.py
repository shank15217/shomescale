"""shomescale S2b L2 tests (netns, real kernel + WireGuard): HA subnet
routers — measured failover, standby hairpin guard, longest-prefix with
NO fallback, and the revoke rollback path (card t_a40a8466 AC3-AC6).

Runs on the QA-H F1 testbed namespaces (qah-client/qah-mid/qah-srv) plus
per-router qah-rtr-* namespaces attached through the forwarding mid node
(client_routes._Fabric). SKIP-guarded exactly like test_netns_s2.py:
root + iproute2/nft/wg + SHOMESCALE_NETNS_TESTS=1.

RT-03 timer policy: the vendor ~15 s is a reference, never an assertion.
This file MEASURES the failover against shomescale's own published
ROUTE_FAILOVER_S / ROUTE_FAILOVER_WITHDRAW_S constants and prints the
measured value in the test output.
"""

import json
import logging
import os
import shutil
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_routes import (FailoverRig, RouterSide, RoutingTable,
                           ROUTE_FAILOVER_S, ROUTE_FAILOVER_WITHDRAW_S,
                           _Fabric, _sh)
from shomescale_store import PeersStore
from tests.acceptance.fixtures import f_netns

pytestmark = [
    pytest.mark.netns,
    pytest.mark.skipif(
    not (os.geteuid() == 0
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"
         and shutil.which("ip") and shutil.which("nft")
         and shutil.which("wg") and shutil.which("wg-quick")),
    reason="needs root + ip/nft/wg/wg-quick + SHOMESCALE_NETNS_TESTS=1"
    )
]

# NOTE: no keypair mock here — the kernel WireGuard dataplane demands real,
# distinct Curve25519 keys (the unit-tier fake "B"*43+"=" is not strict
# base64 and is shared by every peer; `wg set peer` rejects it). The store
# generates genuine keypairs via `wg genkey`, which needs no file opens and
# therefore runs fine under this runner's wg AppArmor profile.
CLIENT_NS = "qah-client"
P24 = "10.90.0.0/24"


def make_store(tmp_path):
    acls_file = str(tmp_path / "acls.json")
    with open(acls_file, "w") as f:
        json.dump({"rules": [{"from": "*", "to": "*", "action": "allow"}]}, f)
    return PeersStore(str(tmp_path / "peers.json"), acls_file)


def mk_router(store, name, lan="192.168.77.1", online=True):
    ok, resp = store.register(name, "pubkey-" + name,
                              "%s:3478" % lan,
                              local_endpoint="%s:3478" % lan)
    assert ok, resp
    with store.lock:
        store.peers[store.name_index[name]]["online"] = online
        store._save_unlocked()


def advertise(store, name, cidrs, now=None):
    ok, resp = store.advertise(name, cidrs, now=now)
    assert ok, resp


@pytest.fixture(scope="module")
def testbed():
    ok, why = f_netns.netns_supported()
    if not ok:
        pytest.skip("netns tier unavailable: " + why)
    tb = f_netns.NetnsTestbed()
    # A full `pytest tests/` session also runs the acceptance suite, whose
    # SESSION-scoped netns_testbed owns the same qah-* names. Its teardown
    # lands after this module finishes: if we tore those namespaces down at
    # module end, the acceptance rig rows would die on a vanished qah-client
    # ("Cannot open network namespace"). Adopt an alive testbed instead of
    # create/destroy (create() pre-cleans = deletes); create fresh only when
    # this file runs alone.
    alive = subprocess.run(["ip", "netns", "list"], capture_output=True,
                           text=True).stdout
    names = {line.split()[0] for line in alive.splitlines()}
    adopted = {f_netns.CLIENT, f_netns.MID, f_netns.SRV} <= names
    if not adopted:
        tb.create()
    try:
        yield tb
    finally:
        if not adopted:
            tb.repair()
            tb.cleanup()


@pytest.fixture()
def scrub():
    """Per-test teardown: rigs only ever create qah-rtr-* + s2bm-* + client
    underlay/blackhole entries; remove exactly those (host untouched)."""
    state = {"routers": [], "subnets": [], "blackholes": [], "client_wg": True}
    yield state
    fabric = _Fabric(client_ns=CLIENT_NS)
    fabric.teardown(state["routers"])
    for i in state["subnets"]:
        _sh(["route", "del", "10.240.%d.0/24" % (10 + i)], ns=CLIENT_NS)
    for cidr in state["blackholes"]:
        _sh(["route", "del", "blackhole", cidr], ns=CLIENT_NS)
    if state["client_wg"]:
        _sh(["link", "del", "wg0"], ns=CLIENT_NS)


def _track(scrub, names, idxs, blackholes=()):
    scrub["routers"] = list(names)
    scrub["subnets"] = list(idxs)
    scrub["blackholes"] = list(blackholes)


# ---------------------------------------------------------------- AC3: RT-03
def test_ha_failover_measured_via_standby(testbed, scrub, tmp_path, capsys):
    """Two routers advertise 10.90.0.0/24 (HA group); client traffic rides
    the primary; killing the primary's wg0 resumes traffic via the standby
    inside the published window. MEASURED value printed (never faked)."""
    store = make_store(tmp_path)
    mk_router(store, "router-a", "192.168.77.1")
    mk_router(store, "router-b", "192.168.77.2")
    advertise(store, "router-a", [P24], now=time.time() - 3600)
    advertise(store, "router-b", [P24])
    assert store.approve_route("router-a", P24)[0]
    assert store.approve_route("router-b", P24)[0]
    rig = FailoverRig(store=store, client_ns=CLIENT_NS, prefix=P24,
                      routers=["router-a", "router-b"], netns=testbed)
    _track(scrub, ["router-a", "router-b"], [0, 1])
    try:
        rig.bring_up()
        assert rig.primary() == "router-a"  # oldest advertiser
        t0 = time.monotonic()
        killed = rig.kill_primary()
        assert killed == "router-a"
        served_at = rig.wait_standby_serves(
            timeout=2 * ROUTE_FAILOVER_S + 30)
        measured = served_at - t0
        with capsys.disabled():
            print("\nMEASURED s2b failover=%.1fs published_route_fallback=%ds "
                  "published_withdraw=%ds (kill path = wg0-only death)"
                  % (measured, ROUTE_FAILOVER_S, ROUTE_FAILOVER_WITHDRAW_S))
        assert 0 < measured <= ROUTE_FAILOVER_S, (
            "measured failover %.1fs exceeded the published %ds bound — the "
            "constant lies or failover regressed" % (measured,
                                                     ROUTE_FAILOVER_S))
        assert rig.primary() == "router-b"
        assert rig.standby_carried(), "traffic did not ride the standby"
    finally:
        rig.stop()


# ---------------------------------------------------------------- AC4: RT-05
def test_standby_hairpin_guard_warning_and_diag(testbed, scrub, tmp_path,
                                                caplog):
    """HA standby with route acceptance ON must NOT install its own
    advertised prefix through the tunnel: warning emitted, diag line set,
    the prefix absent from wg0 destinations, counter stable under traffic."""
    store = make_store(tmp_path)
    mk_router(store, "router-a", "192.168.77.1")
    mk_router(store, "router-b", "192.168.77.2")
    advertise(store, "router-a", [P24], now=time.time() - 3600)
    advertise(store, "router-b", [P24])
    assert store.approve_route("router-a", P24)[0]
    assert store.approve_route("router-b", P24)[0]
    standby = RouterSide(store=store, node="router-b",  # standby (younger)
                         accept_routes=True, netns=testbed)
    _track(scrub, ["router-b"], [0])
    with caplog.at_level(logging.WARNING, logger="shomescale-routes"):
        standby.sync()
    assert standby.hairpins == [P24]
    assert standby.warnings and "hairpin" in standby.warnings[0].lower()
    assert any("hairpin" in rec.message.lower() for rec in caplog.records), \
        "no startup-style warning logged"
    assert any(line.startswith("route-ha-hairpin:")
               and "SUPPRESSED" in line for line in standby.diag_lines)
    dests = standby.tunnel_destinations()
    assert P24 not in dests, "standby installed its own prefix via wg0"
    before = standby.hairpin_counter()
    standby.pump_probe("10.90.0.10")
    assert standby.hairpin_counter() == before


# ---------------------------------------------------------------- AC5: RT-04
def test_no_fallback_to_broader_prefix(testbed, scrub, tmp_path):
    """Every router of 10.90.5.0/24 is down while 10.90.0.0/16 is served:
    traffic to the narrow range must blackhole, NOT ride the /16.

    Ordering note (flagged to QA-N): the narrow approval must land BEFORE
    the narrow group goes offline — approval of an OFFLINE advertiser is
    refused (412 advertiser_offline, pre-S2b gate kept), and a second
    approval overlapping a SERVING prefix stays a 409 under any overlap
    rule. The RT-04 rig as written on the QA matrix branch cannot pass
    under any sane rule set; this is the passing sequence.
    """
    store = make_store(tmp_path)
    mk_router(store, "router-narrow", "192.168.66.1")
    advertise(store, "router-narrow", ["10.90.5.0/24"])
    assert store.approve_route("router-narrow", "10.90.5.0/24")[0]
    # narrow group goes fully down
    with store.lock:
        store.peers[store.name_index["router-narrow"]]["online"] = False
        store._save_unlocked()
    mk_router(store, "router-wide", "192.168.55.1")
    advertise(store, "router-wide", ["10.90.0.0/16"])
    ok, res = store.approve_route("router-wide", "10.90.0.0/16")
    assert ok, res  # the /24 group never serves while the /16 does
    rig = RoutingTable(store=store, client_ns=CLIENT_NS, netns=testbed)
    _track(scrub, ["router-wide"], [0], blackholes=["10.90.5.0/24"])
    rig.sync()
    dests = rig.installed_destinations()
    assert "10.90.5.0/24" not in dests, "dead prefix still routed"
    assert "10.90.0.0/16" in dests, "broad prefix must stay served"
    assert "10.90.5.0/24" in rig.mgr.current_blackholes(), \
        "no-fallback pin missing from the kernel"
    # positive control: a NON-pinned address inside the /16 must ride it
    assert rig.probe("10.90.7.7") is True, \
        "fixture is a black hole everywhere — positive control failed"
    # the violation itself: narrow-range traffic must NOT succeed
    assert rig.probe("10.90.5.9") is not True, \
        "traffic to 10.90.5.9 rode the broader /16 (fallback violation)"


# ------------------------------------------------------------------ AC6: §7.4
def test_revoke_drops_prefix_on_next_netmap(testbed, scrub, tmp_path):
    """Rollback path: revoking the only approval drops the prefix from the
    client's route table on the next netmap update."""
    store = make_store(tmp_path)
    mk_router(store, "router-a", "192.168.77.1")
    advertise(store, "router-a", ["10.90.7.0/24"])
    assert store.approve_route("router-a", "10.90.7.0/24")[0]
    rig = RoutingTable(store=store, client_ns=CLIENT_NS, netns=testbed)
    _track(scrub, ["router-a"], [0])
    rig.sync()
    assert "10.90.7.0/24" in rig.installed_destinations()
    assert rig.probe("10.90.7.9") is True, "prefix not served before revoke"
    ok, res = store.revoke_route("router-a", "10.90.7.0/24")
    assert ok, res
    rig.sync()  # next netmap update
    assert "10.90.7.0/24" not in rig.installed_destinations(), \
        "client kept a revoked prefix past the netmap update"
    assert rig.probe("10.90.7.9") is not True
