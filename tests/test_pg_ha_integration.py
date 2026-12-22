"""shomescale S6 — Postgres HA integration over real API fronts.

Acceptance criteria exercised here (design §4.6):
  * two fronts + one shared store => single writer per tailnet (S6b D8):
    the standby refuses mutations (503) and client failover across fronts
    lands registration batches with ZERO duplicate internal_ips;
  * leader killed mid-batch => no duplicates, unavailability < 30 s,
    clients resume with no manual intervention;
  * pool exhaustion surfaces as the explicit wire-level error;
  * degraded (store-less) replica serves reads only, refuses mutations,
    withholds the epoch so clients stay on their cached peer set.
"""

import pytest

from shomescale_ha import EpochGuard
from tests.helpers import (ApiServer, wire, wire_authed,
                           wire_resilient)


@pytest.fixture()
def front(clean_pg_dsn):
    srv = ApiServer(clean_pg_dsn)
    yield srv
    srv.stop()


def register_n(front, names):
    """Register names; returns internal_ips (registration itself is the
    unauthenticated bootstrap trust anchor on this train)."""
    return [r["internal_ip"] for r in register_id(front, names)]


def register_id(front, names):
    """Register names; returns full responses (uuid/privkey included),
    so the caller can speak the authenticated envelope afterwards."""
    out = []
    for n in names:
        resp = wire(front.host, front.port,
                    {"action": "register", "name": n, "pubkey": f"pub-{n}",
                     "port": 51820})
        assert resp["status"] == "ok", resp
        out.append(resp)
    return out


def as_peer(resp):
    """Envelope identity from a register response."""
    return {"uuid": resp["uuid"], "privkey": resp["privkey"]}


# -- concurrent batches across two fronts ------------------------------------

def test_two_fronts_no_duplicate_ips(clean_pg_dsn):
    # S6b single writer per tailnet (D8): exactly one front holds the
    # write lease; the standby refuses mutations with 503. The client
    # failover model (retry across fronts) must still land every
    # registration with ZERO duplicate internal_ips — the single-writer
    # rule is what makes that structurally true.
    a = ApiServer(clean_pg_dsn)   # first front up = lease holder
    b = ApiServer(clean_pg_dsn)   # standby: refuses writes with 503
    try:
        ips_a = register_n(a, [f"aa-{i:03d}" for i in range(25)])

        def failover_batch(names):
            ips = []
            for n in names:
                resp, attempts, _el = wire_resilient(
                    [(b.host, b.port), (a.host, a.port)],
                    {"action": "register", "name": n, "pubkey": f"pub-{n}",
                     "port": 51820})
                assert resp["status"] == "ok", (n, resp)
                assert attempts > 1, \
                    f"standby served a write (split-brain): {n} {resp}"
                ips.append(resp["internal_ip"])
            return ips

        ips_b = failover_batch([f"bb-{i:03d}" for i in range(25)])
        all_ips = ips_a + ips_b
        assert len(all_ips) == 50
        assert len(set(all_ips)) == 50, "duplicate internal_ip across fronts"
        # get_peers rides the authenticated envelope (security-train);
        # register a dedicated watcher so the self-exclusion never skews
        # the membership assertions below.
        watch = register_id(a, ["watcher"])[0]
        peers = wire_authed(a.host, a.port, {"action": "get_peers"},
                            as_peer(watch))
        assert peers["status"] == "ok"
        assert peers["epoch"] >= 50  # one epoch step per membership change
    finally:
        a.stop()
        b.stop()


# -- kill the leader mid-registration batch ----------------------------------

def test_leader_kill_mid_batch_no_duplicates_under_30s(clean_pg_dsn):
    leader = ApiServer(clean_pg_dsn)
    standby = ApiServer(clean_pg_dsn)
    try:
        # 20 registrations through the leader
        register_n(leader, [f"mk-{i:03d}" for i in range(20)])

        # leader dies mid-batch
        leader.kill()
        leader.wait_dead()

        # client resumes automatically across the remaining front
        resp, attempts, elapsed = wire_resilient(
            [(leader.host, leader.port), (standby.host, standby.port)],
            {"action": "register", "name": "mk-post-kill",
             "pubkey": "pub-post", "port": 51820})
        assert resp["status"] == "ok"
        assert elapsed < 30.0, f"unavailability exceeded 30 s: {elapsed:.1f}s"

        # finish the batch on the survivor
        ips_after = register_n(standby, [f"mk-{i:03d}" for i in range(20, 40)])

        # zero duplicates across the whole run, no lost leases
        watch = register_id(standby, ["watcher"])[0]
        peers = wire_authed(standby.host, standby.port,
                            {"action": "get_peers"}, as_peer(watch))
        by_name = {p["name"]: p["internal_ip"] for p in peers["peers"]}
        assert len(peers["peers"]) == 41  # 20 + post-kill + 20
        ips = list(by_name.values())
        assert len(set(ips)) == len(ips), "duplicate IPs after leader kill"
        for i in range(20, 40):
            assert by_name[f"mk-{i:03d}"] == ips_after[i - 20]
    finally:
        leader.stop()
        standby.stop()


# -- wire-level error contract -------------------------------------------------

def test_pool_exhaustion_wire_error(clean_pg_dsn, tmp_path):
    # The wire-level contract: fill the pool through a real front until
    # the front itself refuses, then pin the typed 409.
    # Capacity is NOT hardcoded: host span of the configured pool minus
    # the S4 observer beacon minus every ADR-0014 reserved-register entry
    # inside the pool (the register is DATA — the test must not bake its
    # size in). Drain until the wire itself signals exhaustion, then pin
    # the typed 409 and the exact capacity.
    import ipaddress

    import client_nat
    import shared
    hosts = list(ipaddress.ip_network(
        f"{shared.INTERNAL_NETWORK}/{shared.INTERNAL_NETMASK}",
        strict=False).hosts())
    reserved_in_pool = sum(
        1 for ip in shared.RESERVED_MESH_IPS
        if str(ip) != client_nat.BEACON_MESH_IP
        and ipaddress.ip_address(ip) in hosts)
    capacity = len(hosts) - 1 - reserved_in_pool  # -1: S4 beacon

    front = ApiServer(clean_pg_dsn)
    try:
        allocated = 0
        resp = None
        while True:
            resp = wire(front.host, front.port,
                        {"action": "register", "name": f"fill-{allocated + 1}",
                         "pubkey": f"p{allocated + 1}", "port": 51820},
                        timeout=10)
            if resp.get("status") == "error":
                break
            assert resp["status"] == "ok", (allocated + 1, resp)
            allocated += 1
            assert allocated <= capacity + 1, "runaway fill loop"
        assert resp.get("code") == 409
        assert resp.get("reason") == "pool_exhausted"
        assert allocated == capacity, (
            "pool exhausted after %d registrations, expected capacity %d "
            "(span %d - beacon 1 - reserved-in-pool %d)"
            % (allocated, capacity, len(hosts), reserved_in_pool))
    finally:
        front.stop()


def test_degraded_replica_reads_only_and_client_stays_on_cache(clean_pg_dsn):
    """Acceptance: client at last_good_epoch=4711 refuses the replica's
    stale offering and keeps its cached peer set."""
    leader = ApiServer(clean_pg_dsn)
    try:
        reg = register_id(leader, ["d-a", "d-b"])
        good = wire_authed(leader.host, leader.port,
                           {"action": "get_peers"}, as_peer(reg[0]))
        assert good["epoch"] >= 2
    finally:
        leader.stop()   # store-carrying front goes away entirely

    # Degraded replica (no store): reads-only snapshot, no epoch.
    replica = ApiServer(clean_pg_dsn, read_only=True)
    try:
        rej = wire(replica.host, replica.port,
                   {"action": "register", "name": "nope", "pubkey": "p",
                    "port": 1})
        assert rej["status"] == "error" and rej["code"] == 503
        hb = wire(replica.host, replica.port,
                  {"action": "hello", "name": "d-a", "port": 1})
        assert hb["status"] == "error" and hb["code"] == 503

        # Auth invariants (security train): proofs verify against the
        # AUTHORITATIVE keystore, so a store-less replica cannot certify
        # ANYONE and reads fail closed with 503 too — the client keeps
        # its cached, epoch-certified peer set either way.
        snap = wire(replica.host, replica.port, {"action": "get_peers"})
        assert snap["status"] == "error" and snap["code"] == 503
    finally:
        replica.stop()

    # The client-side guard: we hold epoch 4711; a lagging replica offering
    # 4700 is refused; an uncertified snapshot (no epoch) cannot regress us.
    guard = EpochGuard(last_good_epoch=4711)
    cached_peers = good["peers"]
    for stale in ({"epoch": 4700, "peers": []},
                  {"epoch": 4710, "peers": [{"name": "revoked-should-be-"}]}):
        accept, reason = guard.consider(stale)
        assert not accept and reason == "stale_epoch"
    # An uncertified payload (no epoch) must never regress the guard.
    snap = {"status": "ok", "peers": [], "epoch": None}
    accept, reason = guard.consider(snap)
    assert accept and reason == "no_epoch"
    # decision: uncertified + we hold a cache -> keep the cache anyway
    assert guard.last_good_epoch == 4711
    assert cached_peers  # mesh continues on the last good set
