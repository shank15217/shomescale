"""R7-T2 PgStore telemetry parity — record_path / record_netcheck + status.

Mirrors the JSON PeersStore client-report surface against a REAL
Postgres (conftest ephemeral cluster; skips cleanly without PG):

  * both reports round-trip and surface in get_status() peer dicts with
    the SAME seven field names the JSON serializer exposes (R7-T1);
  * untrusted-payload whitelisting (R1 D6): path entries outside the
    state_snapshot shape, oversized / CR-LF strings, nested junk and
    netcheck extras are DROPPED — no store-growth or log-injection
    channel into the shared database;
  * unknown node -> False (the server answers 'Unknown node'), JSON
    parity;
  * metadata ONLY: neither write bumps netmap_seq or policy_epoch, and
    the reports never leak into get_peers() netmap payloads;
  * HA writer lease: a STANDBY raises StoreUnavailable for BOTH
    reports (single-writer rule S6b D8; the JSON backend's missing
    record_netcheck guard is NOT copied), and after the holder releases
    the lease the standby takes over and the writes land;
  * parity: well-formed reports produce IDENTICAL telemetry fields on
    the JSON and PG backends.
"""

import pytest

from shomescale_ha import StoreUnavailable
from shomescale_store import PeersStore
from shomescale_store_pg import PgStore

# A well-formed report_path payload, shaped by client_path.state_snapshot().
GOOD_PATHS = {
    "bob": {
        "state": "relay",
        "aim": "derp",
        "aim_endpoint": "198.51.100.9:443",
        "ladder": ["direct_wan", "derp_relay"],
        "fails": 3,
        "cooldown": 12.5,
        "evidence": {"tier": "relay", "assumed": False},
        "last_transition": 1730000100.0,
        "netcheck": None,
    },
    "carol": {
        "state": "direct",
        "aim": "endpoint",
        "aim_endpoint": "203.0.113.21:51820",
        "ladder": ["direct_wan"],
        "fails": 0,
        "cooldown": 0,
        "evidence": {"tier": "direct", "assumed": True},
        "last_transition": None,
        "netcheck": {"udp": True, "udp_blocked": False,
                     "mapping_varies_by_dest": False},
    },
}

# A well-formed S4c netcheck self-report (all ten whitelisted fields).
GOOD_NETCHECK = {
    "ipv4": "203.0.113.7", "ipv6": None, "port_mapping": "none",
    "nat_type": "symmetric", "port_mapping_endpoint": None,
    "udp": True, "udp_blocked": False, "ipv6_supported": False,
    "mapping_varies_by_dest": True, "hairpin": False,
}

TELEMETRY_KEYS = ("paths", "paths_updated", "netcheck", "netcheck_updated",
                  "last_seen", "observed_endpoint", "observed_last_seen")


def _writer(dsn):
    store = PgStore(dsn)
    assert not store.is_standby, "fixture must yield a lease-holding writer"
    return store


def _peer(status, name):
    for p in status["peers"]:
        if p["name"] == name:
            return p
    raise AssertionError(f"peer {name!r} missing from status")


def _register(store, name):
    ok, resp = store.register(name, f"PUB{name:0<37}=", "198.51.100.1:51820")
    assert ok, resp
    return resp["uuid"]


def test_record_path_roundtrip_and_status(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    uid = _register(store, "alice")
    assert store.record_path(uid, GOOD_PATHS) is True
    peer = _peer(store.get_status(), "alice")
    # Well-formed payload round-trips field-for-field through JSONB.
    assert peer["paths"] == GOOD_PATHS
    assert peer["paths_updated"] > 0
    # Name-based resolution works too (JSON store accepts both).
    assert store.record_path("alice", {"bob": {"state": "blocked"}}) is True
    peer = _peer(store.get_status(), "alice")
    assert peer["paths"] == {"bob": {"state": "blocked"}}


def test_record_netcheck_roundtrip_and_status(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    uid = _register(store, "alice")
    assert store.record_netcheck(uid, GOOD_NETCHECK) is True
    peer = _peer(store.get_status(), "alice")
    # The store-side whitelist keeps exactly the ten whitelisted fields.
    assert peer["netcheck"] == GOOD_NETCHECK
    assert peer["netcheck_updated"] > 0


def test_status_exposes_all_seven_fields_with_defaults(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    _register(store, "alice")
    peer = _peer(store.get_status(), "alice")
    for key in TELEMETRY_KEYS:
        assert key in peer, key
    assert peer["paths"] == {}
    assert peer["paths_updated"] == 0
    assert peer["netcheck"] is None
    assert peer["netcheck_updated"] == 0
    assert peer["observed_endpoint"] is None
    assert peer["observed_last_seen"] == 0


def test_adversarial_payloads_are_whitelisted(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    uid = _register(store, "alice")
    evil_paths = {
        "bob": {
            "state": "x" * 200,          # over the 64-char bound -> dropped
            "aim": "ok\ninjection",      # CRLF -> dropped
            "state_extra": "junk",       # not whitelisted -> dropped
            "fails": True,               # bool is not a number -> dropped
            "cooldown": "soon",          # non-numeric -> dropped
            "ladder": ["fine", "y" * 200],
            "evidence": {
                "tier": "relay", "assumed": False, "age": 1.5,
                "blob": "z" * 200,       # oversized string -> dropped
                "nested": {"deep": 1},   # container -> dropped
            },
        },
        "mallory\n": {"state": "direct"},  # newline in KEY -> entry dropped
        "dave": "not-a-dict",              # entry must be a dict
    }
    assert store.record_path(uid, evil_paths) is True
    peer = _peer(store.get_status(), "alice")
    assert set(peer["paths"]) == {"bob"}
    entry = peer["paths"]["bob"]
    assert "state" not in entry and "aim" not in entry
    assert "state_extra" not in entry
    assert "fails" not in entry and "cooldown" not in entry
    assert entry["ladder"] == ["fine"]
    assert entry["evidence"] == {"tier": "relay", "assumed": False,
                                 "age": 1.5}
    # Non-dict payloads behave like the server's `or {}` (empty store).
    assert store.record_path(uid, ["list", "junk"]) is True
    assert _peer(store.get_status(), "alice")["paths"] == {}

    evil_netcheck = dict(GOOD_NETCHECK)
    evil_netcheck["ipv4"] = "1.2.3.4\nfake log line"  # CRLF -> dropped
    evil_netcheck["nat_type"] = "n" * 100             # oversized -> dropped
    evil_netcheck["udp"] = "yes"                      # non-bool -> dropped
    evil_netcheck["secrets"] = "leak"                 # not whitelisted
    assert store.record_netcheck(uid, evil_netcheck) is True
    clean = _peer(store.get_status(), "alice")["netcheck"]
    assert "secrets" not in clean
    assert "ipv4" not in clean and "nat_type" not in clean
    assert "udp" not in clean
    assert clean["hairpin"] is False  # valid fields survive


def test_unknown_node_rejected(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    assert store.record_path("ghost", GOOD_PATHS) is False
    assert store.record_netcheck("ghost", GOOD_NETCHECK) is False
    assert store.record_path(None, GOOD_PATHS) is False
    # Nothing was stored anywhere.
    for peer in store.get_status()["peers"]:
        assert peer["paths"] == {}


def test_no_seq_or_epoch_bump_and_no_netmap_leak(clean_pg_dsn):
    store = _writer(clean_pg_dsn)
    uid = _register(store, "alice")
    _register(store, "bob")
    seq0, epoch0 = store.current_seq(), store.current_epoch()
    assert store.record_path(uid, GOOD_PATHS) is True
    assert store.record_netcheck(uid, GOOD_NETCHECK) is True
    assert store.current_seq() == seq0, "telemetry must not bump netmap_seq"
    assert store.current_epoch() == epoch0
    # Security class (R1 D6): telemetry never enters peer-distributed
    # netmap payloads.
    for view in store.get_peers(source_uuid=uid, include_self=True):
        assert "paths" not in view
        assert "netcheck" not in view


def test_standby_refuses_both_reports(clean_pg_dsn):
    writer = _writer(clean_pg_dsn)
    uid = _register(writer, "alice")
    seq0 = writer.current_seq()
    standby = PgStore(clean_pg_dsn)  # lease held by `writer` (live pid)
    assert standby.is_standby
    with pytest.raises(StoreUnavailable):
        standby.record_path(uid, GOOD_PATHS)
    with pytest.raises(StoreUnavailable):
        standby.record_netcheck(uid, GOOD_NETCHECK)
    # Clean refusal: nothing written, counters untouched, writer healthy.
    peer = _peer(writer.get_status(), "alice")
    assert peer["paths"] == {} and peer["netcheck"] is None
    assert writer.current_seq() == seq0

    # Documented takeover: once the holder releases, the standby's next
    # mutation opportunistically acquires the lease and the write lands.
    writer.release_writer_lease()
    ok, _why = standby.acquire_writer_lease()
    assert ok and not standby.is_standby
    assert standby.record_path(uid, {"bob": {"state": "relay"}}) is True
    assert standby.record_netcheck(uid, GOOD_NETCHECK) is True
    peer = _peer(writer.get_status(), "alice")  # re-read via old handle
    assert peer["paths"] == {"bob": {"state": "relay"}}
    assert peer["netcheck"] == GOOD_NETCHECK


def test_json_pg_parity_same_reports(tmp_path, clean_pg_dsn):
    """A well-formed report yields IDENTICAL telemetry fields on both
    backends (the parity contract T2 exists to establish)."""
    pg = _writer(clean_pg_dsn)
    js = PeersStore(str(tmp_path / "peers.json"), None)
    for store in (pg, js):
        assert store.register("alice", "PUBALICE0=", "198.51.100.1:51820")[0]
    for store in (pg, js):
        assert store.record_path("alice", GOOD_PATHS) is True
        assert store.record_netcheck("alice", GOOD_NETCHECK) is True
    pg_peer = _peer(pg.get_status(), "alice")
    js_peer = _peer(js.get_status(), "alice")
    assert pg_peer["paths"] == js_peer["paths"] == GOOD_PATHS
    assert pg_peer["netcheck"] == js_peer["netcheck"] == GOOD_NETCHECK
    assert pg_peer["paths_updated"] > 0 and js_peer["paths_updated"] > 0
    assert pg_peer["netcheck_updated"] > 0 and js_peer["netcheck_updated"] > 0
