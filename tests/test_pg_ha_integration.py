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
from tests.helpers import (ApiServer, wire, wire_admin, wire_authed,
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


# -- admin revocation over the real wire (F-2) ---------------------------------

def test_admin_revoke_unrevoke_over_wire(clean_pg_dsn, tmp_path):
    """Admin revoke/unrevoke via server dispatch on a REAL PgStore.

    Reproduces the F-2 blocker: PgStore implemented neither method, so
    _dispatch_admin raised AttributeError -> 500 internal_error on every
    --pg deployment. Beyond "no longer a 500" this pins the effects
    contract shared with the JSON backend:
      * revoked peer vanishes from every other peer's get_peers view,
      * its authenticated hello is denied with the unified revoked:true,
      * policy_epoch/netmap_seq bumps (membership mutation),
      * unrevoke lifts the flag but the peer returns ONLY after its own
        hello (online stays FALSE until it checks in).
    """
    from shomescale_auth import AdminEngine, SCOPE_KEYS_REVOKE
    from shomescale_store_pg import PgStore

    admins = AdminEngine(str(tmp_path / "admins.json"))
    admin_id, secret = admins.create("ops", [SCOPE_KEYS_REVOKE])
    admin = {"admin_id": admin_id, "secret": secret}

    srv = ApiServer(clean_pg_dsn, admins_file=admins.path)
    try:
        alice, mallory = register_id(srv, ["alice", "mallory"])
        peer_a, peer_m = as_peer(alice), as_peer(mallory)

        view = wire_authed(srv.host, srv.port, {"action": "get_peers"}, peer_a)
        assert view["status"] == "ok"
        assert "mallory" in {p["name"] for p in view["peers"]}
        epoch_before = view["epoch"]

        # Admin revoke through the server dispatch (was AttributeError->500)
        resp = wire_admin(srv.host, srv.port,
                          {"action": "revoke", "peer": "mallory"}, admin)
        assert resp["status"] == "ok", resp
        assert resp["revoked"] is True
        assert resp["uuid"] == mallory["uuid"]
        assert resp["name"] == "mallory"

        # Gone from alice's view; epoch bumped by the revocation.
        view2 = wire_authed(srv.host, srv.port, {"action": "get_peers"},
                            peer_a)
        assert "mallory" not in {p["name"] for p in view2["peers"]}
        assert view2["epoch"] > epoch_before

        # Revoked peer's heartbeat: unified teardown signal, not 500.
        hello = wire_authed(srv.host, srv.port,
                            {"action": "hello", "port": 51820}, peer_m)
        assert hello["status"] == "error", hello
        assert hello.get("code") == "revoked"
        assert hello.get("revoked") is True

        # DB truth: keys.revoked set AND peers.online cleared; get_status
        # keeps the entry visible, flagged, for the dashboard.
        store = PgStore(clean_pg_dsn)
        assert store.is_revoked(mallory["uuid"]) is True
        st = store.get_status()
        row = next(p for p in st["peers"] if p["name"] == "mallory")
        assert row["revoked"] is True
        assert row["online"] is False
        # DNS no longer resolves the revoked peer.
        dns = store.get_dns_records()
        assert "mallory" not in dns

        # Unknown peer: clean domain error, never a 500.
        resp = wire_admin(srv.host, srv.port,
                          {"action": "revoke", "peer": "nobody"}, admin)
        assert resp["status"] == "error"
        assert resp.get("code") != 500

        # Unrevoke: flag lifted, recovery contract surfaced.
        resp = wire_admin(srv.host, srv.port,
                          {"action": "unrevoke", "peer": "mallory"}, admin)
        assert resp["status"] == "ok", resp
        assert resp["revoked"] is False
        assert resp.get("recovery") == "manual"

        # Still absent from views until the peer checks in itself.
        view3 = wire_authed(srv.host, srv.port, {"action": "get_peers"},
                            peer_a)
        assert "mallory" not in {p["name"] for p in view3["peers"]}

        hello = wire_authed(srv.host, srv.port,
                            {"action": "hello", "port": 51820}, peer_m)
        assert hello["status"] == "ok", hello

        view4 = wire_authed(srv.host, srv.port, {"action": "get_peers"},
                            peer_a)
        assert "mallory" in {p["name"] for p in view4["peers"]}
    finally:
        srv.stop()


def test_admin_revoke_denied_without_scope_or_credentials(clean_pg_dsn,
                                                          tmp_path):
    """Deny legs: no admin configured -> no_admins; wrong scope ->
    forbidden_scope; both must leave the target fully active."""
    from shomescale_auth import AdminEngine, SCOPE_STATUS_READ
    from shomescale_store_pg import PgStore

    admins = AdminEngine(str(tmp_path / "admins.json"))
    _, viewer_secret = admins.create("viewer", [SCOPE_STATUS_READ])

    srv = ApiServer(clean_pg_dsn, admins_file=admins.path)
    try:
        reg = register_id(srv, ["victim"])[0]

        resp = wire_admin(srv.host, srv.port,
                          {"action": "revoke", "peer": "victim"},
                          {"admin_id": "does-not-exist", "secret": "x"})
        assert resp["status"] == "error"

        resp = wire_admin(srv.host, srv.port,
                          {"action": "revoke", "peer": "victim"},
                          {"admin_id": next(
                              r["id"] for r in admins.list()
                              if r["name"] == "viewer"),
                           "secret": viewer_secret})
        assert resp["status"] == "error"
        assert resp.get("code") in ("forbidden_scope", "forbidden")

        srv2 = ApiServer(clean_pg_dsn)  # no admins configured at all
        try:
            resp = wire(srv2.host, srv2.port,
                        {"action": "revoke", "peer": "victim"})
            assert resp["status"] == "error"
            assert resp.get("code") in ("no_admins", "auth_required")
        finally:
            srv2.stop()

        store = PgStore(clean_pg_dsn)
        assert store.is_revoked(reg["uuid"]) is False
        hello = wire_authed(srv.host, srv.port,
                            {"action": "hello", "port": 51820}, as_peer(reg))
        assert hello["status"] == "ok"
    finally:
        srv.stop()
# -- _peer_rows positional reads (t_f7bba1a6 regression) ---------------------

def test_pg_dns_records_and_topology_use_internal_ip(clean_pg_dsn):
    """REGRESSION (t_f7bba1a6 / operator fold-in): get_dns_records and
    get_topology read _peer_rows positionally. The old code read column 5
    (registered_at) as internal_ip, so DNS names mapped to registration
    TIMESTAMPS and topology nodes carried timestamps instead of IPs.
    Must stay: internal_ip is _peer_rows column 9."""
    from shomescale_store_pg import PgStore
    store = PgStore(clean_pg_dsn)
    ok, a = store.register("dns-a", "pk-a", "203.0.113.1:51820")
    assert ok and a.get("internal_ip"), a
    ok, b = store.register("dns-b", "pk-b", "203.0.113.2:51820")
    assert ok and b.get("internal_ip"), b

    recs = store.get_dns_records()
    for resp in (a, b):
        want = resp["internal_ip"]
        assert recs.get(resp["name"].lower()) == want, \
            "DNS name -> %r (want %s)" % (recs.get(resp["name"].lower()), want)
        assert recs.get(str(resp["uuid"])[:8]) == want
    assert all(isinstance(v, str) and v.count(".") == 3
               for v in recs.values()), \
        "DNS record value is not an IP string: %r" % (recs,)

    topo = store.get_topology()
    byname = {n["name"]: n for n in topo["nodes"]}
    assert byname["dns-a"]["internal_ip"] == a["internal_ip"]
    assert byname["dns-b"]["internal_ip"] == b["internal_ip"]
    assert isinstance(byname["dns-a"]["internal_ip"], str)
    assert byname["dns-a"]["online"] is True


# -- R8-P0A: writer-lease FENCING is a refusal, not a note --------------------

def _expire_pg_lease(store, holder_id):
    """Backdate the lease so a takeover is legal (window elapsed)."""
    conn = store._connect()
    cur = conn.cursor()
    cur.execute("UPDATE writer_lease SET renewed_at = %s "
                "WHERE tailnet = %s AND holder = %s",
                (store.clock() - 10 * 600, store._lease_tailnet, holder_id))
    conn.commit()
    cur.close()


def test_pg_fenced_writer_refuses_writes_after_lease_theft(clean_pg_dsn):
    """HIGH (R8 review): _require_writer used to set is_standby on a
    fencing loss (LEASE_RENEW rowcount==0), log, and RETURN None - every
    caller then performed its write on a lease it no longer held
    (split-brain). Fencing must now RAISE StoreUnavailable and the call
    must change nothing in the store."""
    from shomescale_ha import StoreUnavailable
    from shomescale_store_pg import PgStore

    a = PgStore(clean_pg_dsn)          # writer
    b = PgStore(clean_pg_dsn)          # standby
    assert a.is_standby is False and b.is_standby is True

    ok, _ = a.register("pre", "pk-pre", "203.0.113.1:51820")
    assert ok

    # b steals the lease the legal way once the window elapsed
    _expire_pg_lease(a, a._lease_id)
    got, why = b.acquire_writer_lease()
    assert got, why
    assert b.is_standby is False

    # a is now FENCED. The mutation must refuse loudly (raise), NOT
    # silently write.
    before = a.get_status()["peers"]
    with pytest.raises(StoreUnavailable):
        a.register("splitbrain", "pk-sb", "203.0.113.9:51820")
    assert a.is_standby is True, "fencing must demote to STANDBY"
    # state unchanged by the refused call: a never wrote
    assert a.get_status()["peers"] == before

    # watch_netmap (a netmap READ behind the same writer gate) refuses too
    with pytest.raises(StoreUnavailable):
        a.watch_netmap(viewer_uuid="whoever")

    # and the NEW writer serves normally - the refusal is fencing, not
    # a dead store
    ok2, resp = b.register("post", "pk-post", "203.0.113.2:51820")
    assert ok2, resp

    conn = b._connect()
    cur = conn.cursor()
    cur.execute("SELECT count(*) FROM peers")
    total = cur.fetchone()[0]
    cur.close()
    assert total == 2, ("fenced writer leaked a write into the shared DB: "
                        "%r rows" % (total,))


def test_pg_healthy_writer_renew_path_unchanged(clean_pg_dsn):
    """The fencing raise must NOT trip on a healthy holder (rowcount==1
    renew): repeated mutations keep succeeding."""
    from shomescale_store_pg import PgStore

    a = PgStore(clean_pg_dsn)
    for i in range(5):
        ok, resp = a.register(f"c{i}", f"pk-{i}", "203.0.113.5:51820")
        assert ok, resp
    assert a.is_standby is False


def test_watch_delta_removed_surfaces_and_no_hidden_leak_pg(clean_pg_dsn,
                                                            tmp_path):
    """R9 (R8-QA defect 2, PG backend): a delta frame MUST report peers
    that vanished from the netmap (revoked) — the old vis-subset-of-
    current predicate made `removed` unsatisfiable — while a peer the
    viewer cannot see NEVER leaks through the removal channel, revoked
    or not (QA probe A2j invariant)."""
    import base64
    import json as json_mod
    import os

    from shomescale_store_pg import PgStore

    acls = tmp_path / "acls.json"
    acls.write_text(json_mod.dumps({
        "groups": {"g-a": ["alice"], "g-m": ["mallory"]},
        "isolate": [{"group_a": "g-a", "group_b": "g-m"}]}))
    store = PgStore(clean_pg_dsn, acls_file=str(acls))
    assert store.is_standby is False

    def reg(name, octet):
        ok, r = store.register(name,
                               base64.b64encode(os.urandom(32)).decode(),
                               "10.0.0.%d:51820" % octet)
        assert ok, r
        return r["uuid"]

    alice = reg("alice", 2)
    reg("bob", 3)
    reg("mallory", 4)

    f0 = store.watch_netmap(viewer_uuid=alice)
    names = {p["name"] for p in f0["peers"]}
    assert "bob" in names and "mallory" not in names, names

    ok, _ = store.revoke_peer("mallory")
    assert ok
    d = store.watch_netmap(since_seq=f0["seq"], viewer_uuid=alice)
    assert d["kind"] == "delta"
    assert "mallory" not in d["removed"] and \
        "mallory" not in {p["name"] for p in d["added"] + d["updated"]}, d

    ok, _ = store.revoke_peer("bob")
    assert ok
    d2 = store.watch_netmap(since_seq=f0["seq"], viewer_uuid=alice)
    assert "bob" in d2["removed"], \
        "revoked ACL-visible peer must reach the PG stream: %r" % d2
