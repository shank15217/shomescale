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
