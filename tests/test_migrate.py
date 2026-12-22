"""shomescale S6 — JSON -> Postgres migration tests.

Acceptance: UUIDs, IPs and key GENERATIONS preserved; peers whose keystore
entry is the corrupt ``privkey == pubkey`` backfill are explicitly
RE-KEYED, never carried over.
"""

import json
import unittest.mock

from shomescale_migrate import migrate, normalize_peers, is_old_format
from shomescale_store_pg import PgStore


def _fake_keygen_seq():
    import itertools
    c = itertools.count(9000)

    def gen():
        i = next(c)
        return (f"NEWPRIV{i}=", f"NEWPUB{i}=")
    return gen


def _write_json(path, obj):
    path.write_text(json.dumps(obj))


# -- format detection ----------------------------------------------------------

def test_old_format_detected_and_uuids_allocated():
    data = {"oldnode": {"pubkey": "PUB1", "internal_ip": "100.64.0.5",
                        "endpoint": "1.2.3.4:51820"}}
    assert is_old_format(data)
    entries, legacy = normalize_peers(data)
    assert legacy
    uid, info = entries[0]
    assert info["name"] == "oldnode"
    assert info["uuid"] == uid
    assert uid.count("-") == 4


def test_new_format_passthrough():
    data = {"11111111-2222-3333-4444-555555555555":
            {"name": "n", "uuid": "11111111-2222-3333-4444-555555555555",
             "internal_ip": "100.64.0.7", "pubkey": "P"}}
    assert not is_old_format(data)
    entries, legacy = normalize_peers(data)
    assert not legacy
    assert entries[0][0] == "11111111-2222-3333-4444-555555555555"


# -- full migration against real Postgres --------------------------------------

def _legacy_state(tmp_path):
    """peers.json (new format) + keystore.json with one HEALTHY entry,
    one CORRUPT (privkey==pubkey) entry, and one peer with NO entry."""
    u_ok = "aaaaaaaa-0000-0000-0000-000000000001"
    u_bad = "bbbbbbbb-0000-0000-0000-000000000002"
    u_missing = "cccccccc-0000-0000-0000-000000000003"
    peers = {
        u_ok: {"name": "healthy", "uuid": u_ok, "pubkey": "PUBOK",
               "internal_ip": "100.64.0.10", "endpoint": "1.1.1.1:1",
               "online": True, "last_hello": 100.0, "registered_at": 90.0},
        u_bad: {"name": "corrupt", "uuid": u_bad, "pubkey": "PUBBAD",
                "internal_ip": "100.64.0.11", "endpoint": "1.1.1.2:1",
                "online": False, "key_generation": 3},
        u_missing: {"name": "noentry", "uuid": u_missing,
                    "pubkey": "PUBMISS", "internal_ip": "100.64.0.12"},
    }
    keystore = {
        u_ok: {"privkey": "REALPRIV1=", "pubkey": "PUBOK",
               "key_generation": 5, "last_rotated_at": 10.0,
               "revoked": False},
        u_bad: {"privkey": "PUBBAD", "pubkey": "PUBBAD",   # the corrupt bug
                "key_generation": 3, "last_rotated_at": 5.0,
                "revoked": False},
    }
    _write_json(tmp_path / "peers.json", peers)
    _write_json(tmp_path / "keystore.json", keystore)
    _write_json(tmp_path / "peers.json.epoch.json", {"epoch": 4700})
    return peers, keystore, (u_ok, u_bad, u_missing)


def test_migration_preserves_and_rekeys(tmp_path, clean_pg_dsn):
    peers, keystore, (u_ok, u_bad, u_missing) = _legacy_state(tmp_path)

    with unittest.mock.patch("shomescale_store_pg.generate_keypair",
                             new=_fake_keygen_seq()):
        report = migrate(str(tmp_path / "peers.json"), clean_pg_dsn)

        assert report["errors"] == []
        assert report["total"] == 3
        assert len(report["migrated"]) == 3

        store = PgStore(clean_pg_dsn)

        # --- UUIDs and IPs preserved; leases BOUND (not free) -------------
        leases = dict(store.list_leases())
        assert leases["100.64.0.10"] == u_ok
        assert leases["100.64.0.11"] == u_bad
        assert leases["100.64.0.12"] == u_missing
        # Security-train invariant: an ANONYMOUS peer-view fails closed.
        # Read as a resolvable identity (the migrated healthy peer).
        epoch, live = store.get_peers_with_epoch(source_uuid=u_ok,
                                                 include_self=True)
        names = {p["name"] for p in live}
        assert "healthy" in names  # online peer survived as online

        # --- healthy keystore entry: carried EXACTLY ----------------------
        priv, pub, gen = store.get_keypair(u_ok)
        assert priv == "REALPRIV1=" and pub == "PUBOK"
        assert gen == 5

        # --- corrupt privkey==pubkey entry: RE-KEYED ----------------------
        priv, pub, gen = store.get_keypair(u_bad)
        assert priv != pub, "corrupt backfill was carried over!"
        assert priv.startswith("NEWPRIV")
        assert gen == 4  # generation preserved (3) then rotated (+1)
        bad_row = [r for r in report["rekeyed"] if r["uuid"] == u_bad][0]
        assert bad_row["was_corrupt_backfill"] is True

        # --- missing entry: fresh keypair ----------------------------------
        priv, pub, gen = store.get_keypair(u_missing)
        assert priv != pub and gen == 1

        # --- epoch floor imported -------------------------------------------
        assert store.current_epoch() >= 4700


def test_migration_idempotent_second_run(tmp_path, clean_pg_dsn):
    _legacy_state(tmp_path)
    with unittest.mock.patch("shomescale_store_pg.generate_keypair",
                             new=_fake_keygen_seq()):
        migrate(str(tmp_path / "peers.json"), clean_pg_dsn)
        store = PgStore(clean_pg_dsn)
        priv1, _, gen1 = store.get_keypair(
            "bbbbbbbb-0000-0000-0000-000000000002")
        # S6b single writer: a reader store must hand the lease back so
        # the migration tool can serve its run, then reacquire to read.
        store.release_writer_lease()
        r2 = migrate(str(tmp_path / "peers.json"), clean_pg_dsn)
        ok, _why = store.acquire_writer_lease()
        assert ok, "reader could not reacquire the lease after migrate"
        priv2, _, gen2 = store.get_keypair(
            "bbbbbbbb-0000-0000-0000-000000000002")
    # second run must NOT re-rotate a now-healthy key entry
    assert priv2 == priv1 and gen2 == gen1
    assert r2["errors"] == []


def test_migration_duplicate_ip_guard(tmp_path, clean_pg_dsn):
    """If the IP is already leased to a DIFFERENT peer, migration must
    fail loudly for that row, not double-lease."""
    peers, keystore, ids = _legacy_state(tmp_path)
    with unittest.mock.patch("shomescale_store_pg.generate_keypair",
                             new=_fake_keygen_seq()):
        store = PgStore(clean_pg_dsn)
        ok, resp = store.register("squatter", "PUBS", "9.9.9.9:1")
        squatter_ip = resp["internal_ip"]  # 100.64.0.1 — force collision
        # force the migrating peer onto that exact IP
        peers["bbbbbbbb-0000-0000-0000-000000000002"]["internal_ip"] = \
            squatter_ip
        _write_json(tmp_path / "peers.json", peers)
        # S6b single writer: release before handing the store to migrate,
        # reacquire afterwards to verify the lease table.
        store.release_writer_lease()
        report = migrate(str(tmp_path / "peers.json"), clean_pg_dsn)
        ok, _why = store.acquire_writer_lease()
        assert ok, "reader could not reacquire the lease after migrate"
    assert any("already leased" in e["error"] for e in report["errors"])
    # squatter's lease untouched
    leases = dict(store.list_leases())
    assert leases[squatter_ip] == resp["uuid"]


def test_dry_run_makes_no_writes(tmp_path):
    _legacy_state(tmp_path)
    report = migrate(str(tmp_path / "peers.json"), None, dry_run=True)
    assert report["dry_run"] is True
    actions = {m["name"]: m["key_action"] for m in report["migrated"]}
    assert actions["healthy"] == "carry"
    assert actions["corrupt"] == "rekey"
    assert actions["noentry"] == "rekey"
