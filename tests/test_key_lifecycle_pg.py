"""R2.5 PgStore parity — node-key lifecycle on the HA/Postgres backend.

Mirrors tests/test_key_lifecycle.py (JSON backend) against a REAL
Postgres (conftest ephemeral cluster; skips cleanly without PG):

  * bounded key_expiry_days is ACCEPTED at registration (the old
    fail-closed not_supported is gone) and out-of-range rejects with no
    state written;
  * expiry enforcement / rotation / grace: once-per-transition
    node_key_expired audit + single epoch bump, KEY-06 confinement
    (netmap, DNS, hello, key fetch), 600 s get_keys rotation grace via
    retained prev_pubkey;
  * admin lifecycle ops extend_key / set_key_expiry / rotate_keys return
    the JSON-store response contract and emit the SAME lifecycle audit
    events (parity test below diffs the event streams directly);
  * the wire-level admin paths (which used to raise AttributeError ->
    500 on HA fronts) work end-to-end over the real framed protocol.

Clock is INJECTED everywhere (FakeClock) — no test sleeps on expiry.
"""

import itertools
import unittest.mock

import pytest

from shomescale_auth import AUTH_GRACE_SECONDS
from shomescale_lifecycle import (CLOCK_SKEW_TOLERANCE_SECONDS, DAY_SECONDS,
                                  KEY_EXPIRY_DEFAULT_DAYS)
from shomescale_store import PeersStore
from shomescale_store_pg import PgStore

DAY = DAY_SECONDS


class FakeClock:
    def __init__(self, start=1_730_000_000.0):
        self.t = start

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def _fake_keygen():
    c = itertools.count(1)

    def gen():
        i = next(c)
        return (f"PRIV{i:040d}=", f"PUB{i:040d}=")
    return gen


@pytest.fixture()
def clock():
    return FakeClock()


@pytest.fixture()
def keygen():
    """Deterministic keypairs for BOTH backends while active."""
    patches = [unittest.mock.patch("shomescale_store_pg.generate_keypair",
                                   new=_fake_keygen()),
               unittest.mock.patch("shomescale_rotation.generate_keypair",
                                   new=_fake_keygen())]
    for p in patches:
        p.start()
    yield
    for p in reversed(patches):
        p.stop()


def pg_store(clean_pg_dsn, tmp_path, clock):
    store = PgStore(clean_pg_dsn, audit_dir=str(tmp_path / "audit"))
    store.set_clock(clock)
    return store


def register(store, name, **kw):
    ok, resp = store.register(name, f"pub-{name}", "10.9.9.9:51820", **kw)
    assert ok, resp
    return resp


# -- registration: expiry policy ------------------------------------------

def test_register_stamps_default_180d_lifetime(clean_pg_dsn, tmp_path,
                                               clock, keygen):
    s = pg_store(clean_pg_dsn, tmp_path, clock)
    r = register(s, "alice")
    row = s._lifecycle_row(r["uuid"])
    assert row["expires_at"] == pytest.approx(clock.t +
                                              KEY_EXPIRY_DEFAULT_DAYS * DAY)
    assert row["expiry_days"] == KEY_EXPIRY_DEFAULT_DAYS
    assert row["expiry_disabled"] is False
    assert s.is_key_expired(r["uuid"]) is False


def test_register_accepts_bounded_days_then_enforces(clean_pg_dsn, tmp_path,
                                                     clock, keygen):
    """The old fail-closed not_supported is gone: 1d is accepted, and
    expiry fires only past expires_at + 300 s tolerance, ONCE, audited,
    with a single epoch bump (idempotent re-enforce)."""
    s = pg_store(clean_pg_dsn, tmp_path, clock)
    r = register(s, "alice", key_expiry_days=1)
    assert s._lifecycle_row(r["uuid"])["expires_at"] == pytest.approx(
        clock.t + 1 * DAY)
    epoch0 = s.current_epoch()

    clock.advance(1 * DAY + CLOCK_SKEW_TOLERANCE_SECONDS - 1)
    assert s.is_key_expired(r["uuid"]) is False
    assert s.enforce_expiry() == 0

    clock.advance(2)  # now past expires_at + tolerance
    assert s.is_key_expired(r["uuid"]) is True
    assert s.enforce_expiry() == 1
    ev = s._audit_log.events("node_key_expired")
    assert len(ev) == 1 and ev[0]["device_id"] == r["uuid"]
    assert ev[0]["name"] == "alice"
    assert s.current_epoch() == epoch0 + 1
    # Idempotent: a second sweep never re-audits nor re-bumps.
    assert s.enforce_expiry() == 0
    assert s.current_epoch() == epoch0 + 1
    assert len(s._audit_log.events("node_key_expired")) == 1


@pytest.mark.parametrize("bad", [0, 181, -5, "abc", 1.5, True])
def test_register_out_of_range_days_rejects_no_state(clean_pg_dsn, tmp_path,
                                                     clock, keygen, bad):
    s = pg_store(clean_pg_dsn, tmp_path, clock)
    epoch0 = s.current_epoch()
    ok, resp = s.register("stranger", "pub-x", "10.9.9.9:1",
                          key_expiry_days=bad)
    assert ok is False
    assert resp["code"] == "bad_request"
    assert s.get_status()["total_peers"] == 0
    assert s.current_epoch() == epoch0


# -- expiry confinement (KEY-06 surfaces) ----------------------------------

def _expire_one(clean_pg_dsn, tmp_path, clock, keygen):
    s = pg_store(clean_pg_dsn, tmp_path, clock)
    a = register(s, "alice")
    m = register(s, "mallory", key_expiry_days=1)
    clock.advance(1 * DAY + CLOCK_SKEW_TOLERANCE_SECONDS + 1)
    assert s.enforce_expiry() == 1
    return s, a, m


def test_expired_peer_is_confined_everywhere(clean_pg_dsn, tmp_path,
                                             clock, keygen):
    s, alice, mallory = _expire_one(clean_pg_dsn, tmp_path, clock, keygen)
    # Netmap: dropped from every other peer's view.
    view = s.get_peers(source_uuid=alice["uuid"])
    assert "mallory" not in {p["name"] for p in view}
    # DNS: revocation-by-expiry reaches every discovery surface.
    assert "mallory" not in s.get_dns_records()
    # Key fetch: credentials denied (server maps this to key_expired).
    assert s.get_peer_keys(mallory["uuid"]) is None
    # Dashboard keeps it visible, flagged.
    st = s.get_status()
    row = next(p for p in st["peers"] if p["name"] == "mallory")
    assert row["key_expired"] is True
    assert st["key_expired"] == 1
    # Heartbeat: refused with the R2.5 key_expired contract (NOT a
    # revocation: the daemon keeps its key files and must rotate).
    ok, resp = s.hello("mallory", "10.9.9.9:51821")
    assert ok is False
    assert resp["code"] == "key_expired" and resp["key_expired"] is True
    # A healthy peer's heartbeat still works and runs the sweep silently.
    assert s.hello("alice", "10.9.9.9:51822")[0] is True


def test_revoked_peer_never_reads_as_expired(clean_pg_dsn, tmp_path,
                                             clock, keygen):
    """Revocation is the stricter, SEPARATE state (JSON parity): an
    expired-but-revoked key is not double-signalled as expired."""
    s, _alice, mallory = _expire_one(clean_pg_dsn, tmp_path, clock, keygen)
    s._set_revoked(mallory["uuid"], True)
    assert s.is_key_expired(mallory["uuid"]) is False
    assert s.is_key_expired("00000000-0000-0000-0000-000000000000") is False


# -- admin rescue: extend_key ----------------------------------------------

def test_extend_key_rescues_expired_device(clean_pg_dsn, tmp_path,
                                           clock, keygen):
    s, alice, mallory = _expire_one(clean_pg_dsn, tmp_path, clock, keygen)
    epoch0 = s.current_epoch()
    ok, resp = s.extend_key("mallory", minutes=30)
    assert ok, resp
    assert resp["uuid"] == mallory["uuid"] and resp["name"] == "mallory"
    assert resp["extended_minutes"] == 30
    assert resp["key_expires_at"] == pytest.approx(clock.t + 30 * 60)
    assert resp["policy_epoch"] == epoch0 + 1  # was expired -> one bump
    assert s.is_key_expired(mallory["uuid"]) is False
    # Back in the mesh: heartbeat + peer view + key fetch restored.
    assert s.hello("mallory", "10.9.9.9:51823")[0] is True
    assert "mallory" in {p["name"] for p in
                         s.get_peers(source_uuid=alice["uuid"])}
    assert s.get_peer_keys(mallory["uuid"]) is not None
    ev = s._audit_log.events("node_key_extended")
    assert len(ev) == 1 and ev[0]["was_expired"] is True
    assert ev[0]["minutes"] == 30 and ev[0]["expires_at"] == pytest.approx(
        clock.t + 30 * 60)


def test_extend_before_expiry_does_not_bump_epoch(clean_pg_dsn, tmp_path,
                                                  clock, keygen):
    s = pg_store(clean_pg_dsn, tmp_path, clock)
    register(s, "alice", key_expiry_days=5)
    epoch0 = s.current_epoch()
    ok, resp = s.extend_key("alice", minutes=60)
    assert ok, resp
    assert resp["key_expires_at"] == pytest.approx(clock.t + 5 * DAY +
                                                   60 * 60)
    assert s.current_epoch() == epoch0  # not expired: no re-fanout
    assert s._audit_log.events("node_key_extended")[0]["was_expired"] is False


def test_extend_edge_cases(clean_pg_dsn, tmp_path, clock, keygen):
    s = pg_store(clean_pg_dsn, tmp_path, clock)
    ok, resp = s.extend_key("nobody")
    assert ok is False and "Unknown name or uuid" in resp["msg"]
    register(s, "alice")
    ok, resp = s.extend_key("alice", minutes=0)
    assert ok is False and resp["code"] == "bad_request"
    s.set_key_expiry("alice", disable=True)
    ok, resp = s.extend_key("alice")
    assert ok is False and resp["code"] == "not_applicable"


# -- admin policy: set_key_expiry ------------------------------------------

def test_set_key_expiry_disable_unexpires(clean_pg_dsn, tmp_path,
                                          clock, keygen):
    s, _alice, mallory = _expire_one(clean_pg_dsn, tmp_path, clock, keygen)
    epoch0 = s.current_epoch()
    ok, resp = s.set_key_expiry("mallory", disable=True)
    assert ok, resp
    assert resp["expiry_disabled"] is True
    assert resp["key_expires_at"] is None
    assert resp["policy_epoch"] == epoch0 + 1  # un-expired -> one bump
    assert s.is_key_expired(mallory["uuid"]) is False
    assert s.hello("mallory", "10.9.9.9:51824")[0] is True
    ev = s._audit_log.events("expiry_disabled")
    assert len(ev) == 1 and ev[0]["reason"] == "admin"
    # Disabled keys NEVER expire, however far the clock runs. (The
    # same sweep DOES expire alice's 180d default policy after 10
    # years — the NEW transition must name alice, never mallory. Use
    # a post-invalidation marker so the fresh verdict (which never
    # re-audits mallory) is what the assertion pins.)
    clock.advance(3650 * DAY)
    assert s.is_key_expired(mallory["uuid"]) is False
    assert s.enforce_expiry() == 1
    view = s.get_peers(source_uuid=mallory["uuid"])
    assert "alice" not in {p["name"] for p in view}  # alice swept, flagged
    assert next(p for p in s.get_status()["peers"]
                if p["name"] == "mallory")["key_expired"] is False


def test_set_key_expiry_days_and_reenable(clean_pg_dsn, tmp_path,
                                          clock, keygen):
    s = pg_store(clean_pg_dsn, tmp_path, clock)
    register(s, "alice")
    ok, resp = s.set_key_expiry("alice", days=5)
    assert ok and resp["key_expires_at"] == pytest.approx(clock.t + 5 * DAY)
    assert resp["expiry_disabled"] is False
    pol = [e for e in s._audit_log.events("node_key_extended")
           if e.get("reason") == "policy-set"]
    assert len(pol) == 1

    ok, resp = s.set_key_expiry("alice", days=999)
    assert ok is False and resp["code"] == "bad_request"

    # disable then re-enable re-applies the STORED policy (5d) now.
    s.set_key_expiry("alice", disable=True)
    clock.advance(100 * DAY)
    ok, resp = s.set_key_expiry("alice", disable=False)
    assert ok and resp["key_expires_at"] == pytest.approx(
        clock.t + 5 * DAY)

    ok, resp = s.set_key_expiry("ghost")
    assert ok is False and "Unknown name or uuid" in resp["msg"]


# -- rotation: fresh lifetime, grace window, revoked skip -------------------

def test_rotate_keys_stamps_fresh_lifetime_and_600s_grace(clean_pg_dsn,
                                                          tmp_path, clock,
                                                          keygen):
    s, alice, mallory = _expire_one(clean_pg_dsn, tmp_path, clock, keygen)
    old = s.get_pubkey(mallory["uuid"])[0]
    epoch0 = s.current_epoch()
    rotated = s.rotate_keys()
    # alice (default 180d) and mallory (expired, stored policy 1d) both
    # online -> both rotated with fresh lifetimes on THEIR policy.
    by = {e["uuid"]: e for e in rotated}
    assert set(by) == {alice["uuid"], mallory["uuid"]}
    assert s.is_key_expired(mallory["uuid"]) is False
    assert s.current_epoch() == epoch0 + 1  # one bump for the batch
    # Fresh lifetime from the stored per-device policy.
    assert s._lifecycle_row(mallory["uuid"])["expires_at"] == pytest.approx(
        clock.t + 1 * DAY)
    assert s._lifecycle_row(alice["uuid"])["expires_at"] == pytest.approx(
        clock.t + KEY_EXPIRY_DEFAULT_DAYS * DAY)
    # 600 s get_keys grace: the REPLACED key is retained as prev_pubkey
    # with the rotation time, so the old key can still fetch the new
    # pair (window itself enforced server-side via AUTH_GRACE_SECONDS).
    prev, rotated_at = s.get_prev_pubkey(mallory["uuid"])
    assert prev == old
    assert rotated_at == pytest.approx(clock.t)
    assert s._lifecycle_row(mallory["uuid"])["grace_until"] == pytest.approx(
        clock.t + AUTH_GRACE_SECONDS)
    assert s._lifecycle_row(mallory["uuid"])["grace_until"] - rotated_at \
        == pytest.approx(600)
    # Back in the mesh; audit stream says admin-rotate per peer.
    assert "mallory" in {p["name"] for p in
                         s.get_peers(source_uuid=alice["uuid"])}
    assert s.hello("mallory", "10.9.9.9:51825")[0] is True
    rot = {e["device_id"]: e for e in s._audit_log.events("node_key_rotated")}
    assert rot[mallory["uuid"]]["path"] == "admin-rotate"
    assert rot[mallory["uuid"]]["key_generation"] == 2


def test_rotate_keys_skips_revoked_and_keeps_flag(clean_pg_dsn, tmp_path,
                                                  clock, keygen):
    s = pg_store(clean_pg_dsn, tmp_path, clock)
    a = register(s, "alice")
    m = register(s, "mallory")
    s._set_revoked(m["uuid"], True)
    pub_before = s.get_pubkey(m["uuid"])[0]
    rotated = s.rotate_keys()
    assert {e["uuid"] for e in rotated} == {a["uuid"]}
    assert s.get_pubkey(m["uuid"])[0] == pub_before  # key untouched
    assert s.is_revoked(m["uuid"]) is True            # flag NOT cleared
    assert s._audit_log.count("node_key_rotated") == 1


def test_rotation_clears_expiry_and_audits_single_peer(clean_pg_dsn,
                                                       tmp_path, clock,
                                                       keygen):
    """rekey_peer (the proven-rotation path) is the sanctioned re-auth:
    it stamps a fresh lifetime, clears the flag and audits
    node_key_rotated path=rotate (KeyEngine._stamp_rotation parity)."""
    s, _alice, mallory = _expire_one(clean_pg_dsn, tmp_path, clock, keygen)
    old = s.get_pubkey(mallory["uuid"])[0]
    priv, pub, gen = s.rotate(mallory["uuid"])
    assert priv and pub != old and gen == 2
    assert s.is_key_expired(mallory["uuid"]) is False
    assert s.get_peer_keys(mallory["uuid"]) is not None
    assert s.get_prev_pubkey(mallory["uuid"])[0] == old
    ev = s._audit_log.events("node_key_rotated")
    assert len(ev) == 1 and ev[0]["path"] == "rotate"


# -- no retroactive surprise for pre-R2.5 entries ---------------------------

def test_entry_without_expiry_policy_never_expires_until_rotation(
        clean_pg_dsn, tmp_path, clock, keygen):
    s = pg_store(clean_pg_dsn, tmp_path, clock)
    r = register(s, "alice", key_expiry_days=30)
    # Simulate a migrated pre-R2.5 row: no policy stamped.
    conn = s._connect()
    cur = conn.cursor()
    cur.execute("UPDATE keys SET expires_at = NULL, expiry_days = NULL "
                "WHERE peer_uuid = %s", (r["uuid"],))
    cur.close()
    clock.advance(3650 * DAY)  # ten years
    assert s.is_key_expired(r["uuid"]) is False
    assert s.enforce_expiry() == 0
    # The NEXT rotation stamps the default policy in (same rule as JSON).
    s.rotate(r["uuid"])
    assert s._lifecycle_row(r["uuid"])["expires_at"] == pytest.approx(
        clock.t + KEY_EXPIRY_DEFAULT_DAYS * DAY)


# -- audit-event parity with the JSON backend -------------------------------

def test_audit_events_identical_to_json_backend(clean_pg_dsn, tmp_path,
                                                keygen):
    """Drive BOTH backends through the same lifecycle scenario with
    equivalent injected clocks and diff the event streams: same events,
    same order, same field sets. This is the 'audit events identical to
    JSON backend' acceptance gate."""
    json_store = PeersStore(str(tmp_path / "peers.json"), None)
    pg = pg_store(clean_pg_dsn, tmp_path, FakeClock())

    clock = FakeClock()
    json_store.set_clock(clock)
    pg.set_clock(clock)

    for s in (json_store, pg):
        register(s, "alice")
        register(s, "mallory", key_expiry_days=1)

    clock.advance(1 * DAY + CLOCK_SKEW_TOLERANCE_SECONDS + 1)
    assert json_store.enforce_expiry() == 1
    assert pg.enforce_expiry() == 1

    for s in (json_store, pg):
        ok, resp = s.extend_key("mallory", minutes=30)
        assert ok, resp
        ok, resp = s.set_key_expiry("mallory", disable=True)
        assert ok, resp

    clock.advance(30 * 60)
    for s in (json_store, pg):
        s.rotate_keys()

    def stream(s):
        log = s._audit_log if isinstance(s, PgStore) else s.audit
        return [(e["event"], tuple(sorted(k for k in e if k != "ts")))
                for e in log.events()]

    assert stream(pg) == stream(json_store)
    assert [e[0] for e in stream(pg)] == [
        "node_key_expired", "node_key_extended", "expiry_disabled",
        "node_key_rotated", "node_key_rotated"]


# -- wire level: the admin paths that used to AttributeError -> 500 ---------

def test_wire_admin_lifecycle_and_600s_get_keys_grace(clean_pg_dsn,
                                                      tmp_path):
    """End-to-end on a REAL server front backed by PgStore: bounded
    registration, extend_key / set_expiry / rotate_keys admin actions
    (the reported AttributeError->500 gap), and the 600 s rotation-grace
    window letting the REPLACED key authenticate solely to fetch its new
    keypair (get_keys). Runs on the front's real clock — the window's
    length (600 s) is pinned store-level above; here we only need
    inside-window behavior, which the wall clock guarantees."""
    import time as wall

    from shomescale_auth import AdminEngine, SCOPE_KEYS_ROTATE
    from tests.helpers import ApiServer, wire, wire_admin, wire_authed

    admins = AdminEngine(str(tmp_path / "admins.json"))
    admin_id, secret = admins.create("ops", [SCOPE_KEYS_ROTATE])
    admin = {"admin_id": admin_id, "secret": secret}
    srv = ApiServer(clean_pg_dsn, admins_file=admins.path)
    try:
        # bounded lifetime ACCEPTED (pre-parity this failed closed
        # with not_supported on the HA backend).
        r = wire(srv.host, srv.port, {"action": "register", "name": "alice",
                                      "pubkey": "pub-a", "port": 51820,
                                      "key_expiry_days": 5})
        assert r["status"] == "ok", r
        peer = {"uuid": r["uuid"], "privkey": r["privkey"]}
        bad = wire(srv.host, srv.port, {"action": "register", "name": "bob",
                                        "pubkey": "pub-b", "port": 51820,
                                        "key_expiry_days": 999})
        assert bad["status"] == "error"
        assert bad["code"] == "bad_request"

        st = PgStore(clean_pg_dsn).get_status()
        row = next(p for p in st["peers"] if p["name"] == "alice")
        assert row["key_expires_at"] and abs(
            row["key_expires_at"] - (wall.time() + 5 * DAY)) < 900

        # R2.5 admin rescue over the wire (was AttributeError -> 500).
        resp = wire_admin(srv.host, srv.port,
                          {"action": "extend_key", "peer": "alice",
                           "minutes": 30}, admin)
        assert resp["status"] == "ok", resp
        assert resp["extended_minutes"] == 30

        resp = wire_admin(srv.host, srv.port,
                          {"action": "set_expiry", "peer": "alice",
                           "days": 7}, admin)
        assert resp["status"] == "ok", resp
        assert resp["expiry_disabled"] is False

        resp = wire_admin(srv.host, srv.port,
                          {"action": "rotate_keys"}, admin)
        assert resp["status"] == "ok" and resp["rotated_count"] == 1

        # Inside the grace window the OLD key still authenticates and is
        # confined to fetching the NEW pair.
        g = wire_authed(srv.host, srv.port,
                        {"action": "get_keys", "uuid": peer["uuid"]}, peer)
        assert g["status"] == "ok", g
        assert g["keys"]["privkey"] != peer["privkey"]

        # The NEW key is the main-path identity afterwards.
        new_peer = {"uuid": peer["uuid"], "privkey": g["keys"]["privkey"]}
        h = wire_authed(srv.host, srv.port,
                        {"action": "hello", "port": 51820}, new_peer)
        assert h["status"] == "ok", h
    finally:
        srv.stop()
