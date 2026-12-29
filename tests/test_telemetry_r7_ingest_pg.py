"""R7-T4 PgStore telemetry parity — record_telemetry + status exposure.

Mirrors the JSON PeersStore hello-telemetry surface against a REAL
Postgres (conftest ephemeral cluster; skips cleanly without PG):

  * the sanitized v1 payload round-trips through peers.meta and appears
    in get_status() peer dicts as telemetry + telemetry_updated with the
    same defaults (None / 0) as the JSON backend;
  * metadata ONLY: the write never bumps netmap_seq or policy_epoch and
    the payload never leaks into get_peers() netmap views;
  * unknown node / non-dict payload -> False (server answers 'Unknown
    node'), JSON parity;
  * HA writer lease: a STANDBY raises StoreUnavailable (single-writer
    rule S6b), and after the holder releases the lease the standby's
    opportunistic takeover lands the write;
  * parity: the same sanitized telemetry yields IDENTICAL telemetry
    fields on the JSON and PG backends.

The server gate sanitizes with shared.telemetry_sanitize BEFORE the
store is called (same boundary as netcheck), so these tests feed
already-clean payloads — the sanitizer itself is suite-gated in
tests/test_telemetry_r7_ingest.py.
"""

import json

import pytest

from shomescale_ha import StoreUnavailable
from shomescale_store import PeersStore
from shomescale_store_pg import PgStore

# A payload shaped exactly like shared.telemetry_sanitize() output v1.
GOOD_TELEMETRY = {
    "version": 1,
    "client_version": "0.1.0",
    "commit": "1bc3f5f",
    "platform": "linux-x86_64",
    "uptime_s": 3600,
    "capabilities": ["path_report", "telemetry_v1"],
    "applied_netmap_seq": 41,
    "policy_epoch": 7,
    "last_control_ok_ts": 1730000000.5,
    "active_coordinator": "ctrl.example.net:443",
    "reconnect_count": 2,
    "counters": {"hello_sent": 120},
    "last_errors": [{"code": "derp_connect_timeout", "count": 3,
                     "ts": 1730000050.0}],
}


def _writer(dsn):
    store = PgStore(dsn)
    assert not store.is_standby, "fixture must yield a lease-holding writer"
    return store


def _register(store, name):
    ok, resp = store.register(name, f"PUB{name:0<37}=", "198.51.100.1:51820")
    assert ok, resp
    return resp["uuid"]


def _peer(status, name):
    for p in status["peers"]:
        if p["name"] == name:
            return p
    raise AssertionError(f"peer {name!r} missing from status")


def test_defaults_without_telemetry(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    _register(store, "alice")
    peer = _peer(store.get_status(), "alice")
    assert peer["telemetry"] is None
    assert peer["telemetry_updated"] == 0


def test_record_telemetry_roundtrip_and_status(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    uid = _register(store, "alice")
    assert store.record_telemetry(uid, dict(GOOD_TELEMETRY)) is True
    peer = _peer(store.get_status(), "alice")
    # Round-trips field-for-field through the peers.meta JSONB merge.
    assert peer["telemetry"] == dict(GOOD_TELEMETRY)
    assert peer["telemetry_updated"] > 0
    # Name-based resolution works too (JSON parity).
    assert store.record_telemetry(
        "alice", {"version": 1, "commit": "abc123"}) is True
    peer = _peer(store.get_status(), "alice")
    assert peer["telemetry"] == {"version": 1, "commit": "abc123"}


def test_unknown_node_and_bad_payload_rejected(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    assert store.record_telemetry("ghost", dict(GOOD_TELEMETRY)) is False
    assert store.record_telemetry(None, dict(GOOD_TELEMETRY)) is False
    assert store.record_telemetry(_register(store, "alice"), "nope") is False
    assert store.record_telemetry("alice", {}) is False
    for peer in store.get_status()["peers"]:
        assert peer["telemetry"] is None
        assert peer["telemetry_updated"] == 0


def test_no_seq_or_epoch_bump_and_no_netmap_leak(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    uid = _register(store, "alice")
    _register(store, "bob")
    seq0, epoch0 = store.current_seq(), store.current_epoch()
    assert store.record_telemetry(uid, dict(GOOD_TELEMETRY)) is True
    assert store.current_seq() == seq0, "telemetry must not bump netmap_seq"
    assert store.current_epoch() == epoch0
    # Security class (R1 D6): telemetry never enters peer-distributed
    # netmap payloads.
    for view in store.get_peers(source_uuid=uid, include_self=True):
        assert "telemetry" not in view
        assert "active_coordinator" not in view


def test_standby_refuses_telemetry(clean_pg_dsn):
    writer = _writer(clean_pg_dsn)
    uid = _register(writer, "alice")
    seq0 = writer.current_seq()
    standby = PgStore(clean_pg_dsn)  # lease held by `writer` (live pid)
    assert standby.is_standby
    with pytest.raises(StoreUnavailable):
        standby.record_telemetry(uid, dict(GOOD_TELEMETRY))
    # Clean refusal: nothing written, counters untouched, writer healthy.
    peer = _peer(writer.get_status(), "alice")
    assert peer["telemetry"] is None
    assert writer.current_seq() == seq0

    # Documented takeover: once the holder releases, the standby's next
    # mutation opportunistically acquires the lease and the write lands.
    writer.release_writer_lease()
    ok, _why = standby.acquire_writer_lease()
    assert ok and not standby.is_standby
    assert standby.record_telemetry(uid, dict(GOOD_TELEMETRY)) is True
    peer = _peer(writer.get_status(), "alice")  # re-read via old handle
    assert peer["telemetry"] == dict(GOOD_TELEMETRY)


def test_json_pg_parity_same_telemetry(tmp_path, clean_pg_dsn):
    """The same sanitized v1 payload yields IDENTICAL telemetry fields
    on both backends (the parity contract T2 established, extended)."""
    pg = _writer(clean_pg_dsn)
    js = PeersStore(str(tmp_path / "peers.json"), None)
    for store in (pg, js):
        assert store.register("alice", "PUBALICE0=",
                              "198.51.100.1:51820")[0]
    for store in (pg, js):
        assert store.record_telemetry("alice", dict(GOOD_TELEMETRY)) is True
    pg_peer = _peer(pg.get_status(), "alice")
    js_peer = next(p for p in js.get_status()["peers"]
                   if p["name"] == "alice")
    assert pg_peer["telemetry"] == js_peer["telemetry"]
    for peer in (pg_peer, js_peer):
        for key in ("telemetry", "telemetry_updated"):
            assert key in peer
        assert peer["telemetry_updated"] > 0


# --------------------------------------------------------------------------
# FINDING-R7-A: non-finite floats must never reach the psycopg/jsonb layer.
# PG jsonb rejects the NaN/Infinity literals json.dumps emits with
# InvalidTextRepresentation, an InterfaceError that is NOT an
# OperationalError — it escapes _record_peer_meta's mapping into the
# dispatch catch-all, and the victim's hello/report_path gets NO response:
# a telemetry value GATING the control path (never-invariant).
# --------------------------------------------------------------------------

def test_cleaners_drop_non_finite_before_json_dumps():
    """Unit leg (no DB): the PG cleaners alone make every stored payload
    jsonb-safe — no NaN/Infinity literal may survive into the dumps."""
    nan, inf, ninf = float("nan"), float("inf"), float("-inf")
    for bad in (nan, inf, ninf):
        clean = PgStore._clean_path_report({
            "bob": {"state": "relay", "fails": bad, "cooldown": bad,
                    "last_transition": bad,
                    "evidence": {"x": bad, "y": 1, "s": "ok"},
                    "netcheck": {"mtu": bad, "ok": True}}})
        blob = json.dumps(clean)
        assert "NaN" not in blob and "Infinity" not in blob, repr(bad)
        entry = clean["bob"]
        for key in ("fails", "cooldown", "last_transition"):
            assert key not in entry, (key, repr(bad))
        # finite/other values are still kept (no over-rejection)
        assert entry["state"] == "relay"
        assert entry["evidence"] == {"y": 1, "s": "ok"}
        assert entry["netcheck"] == {"ok": True}
    scalar = PgStore._clean_scalar_dict({"a": nan, "b": inf, "c": 1,
                                         "d": None, "e": "s"})
    assert json.dumps(scalar) and scalar == {"c": 1, "d": None, "e": "s"}


def test_gate_shaped_nan_payload_never_raises_driver_error(clean_pg_dsn):
    """The gate-shaped hostile payload (what server.py hands the store
    when a client sends NaN on report_path) must never surface a raw
    driver error — the cleaner drops it before the write."""
    store = _writer(clean_pg_dsn)
    uid = _register(store, "alice")
    seq0 = store.current_seq()
    nan, inf = float("nan"), float("inf")
    # record_path: cleaner must drop the non-finite fields and land the
    # rest — a StoreUnavailable or raw driver error both fail the test.
    store.record_path(uid, {"bob": {"state": "relay", "fails": nan,
                                    "cooldown": inf,
                                    "evidence": {"x": nan}}})
    paths = store.get_status()["peers"][0]["paths"]
    assert "fails" not in paths["bob"] and "cooldown" not in paths["bob"]
    assert paths["bob"]["state"] == "relay"
    # Connection contamination check: the SAME handle serves the next
    # legitimate call (this is what the daemon heartbeat loop hits).
    assert store.record_path(uid, {"bob": {"state": "direct"}})
    assert store.get_status()["peers"][0]["paths"]["bob"]["state"] == "direct"
    assert store.current_seq() == seq0  # metadata-only, no seq bump


def test_sanitized_hello_telemetry_is_jsonb_safe(clean_pg_dsn):
    """After shared.telemetry_sanitize the store can no longer be handed
    a NaN — record_telemetry of gate output for a hostile wire payload
    round-trips and never touches the driver with a NaN literal."""
    import shared
    store = _writer(clean_pg_dsn)
    uid = _register(store, "alice")
    gate_out = shared.telemetry_sanitize({
        "version": 1, "platform": "linux", "uptime_s": float("nan"),
        "counters": {"ok": 5, "bad": float("nan")},
        "last_errors": [{"code": "c", "ts": float("nan")}]})
    assert "uptime_s" not in gate_out
    assert store.record_telemetry(uid, gate_out) is True
    peer = _peer(store.get_status(), "alice")
    assert peer["telemetry"]["counters"] == {"ok": 5}
