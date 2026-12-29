#!/usr/bin/env python3
"""shomescale JSON -> Postgres HA store migration (S6).

Migrates the legacy ``peers.json`` (+ ``keystore.json``) into the
Postgres-backed authoritative store:

* UUIDs, names, internal IPs and key GENERATIONS are preserved exactly;
  each peer's IP is imported as a BOUND ``ip_leases`` row, so the store's
  ``internal_ip`` PRIMARY KEY makes any overlap with live allocations
  impossible (the transaction fails loudly instead).
* Corrupt key entries — the ``privkey = pubkey`` backfill from
  shomescale_store.py's legacy loader — are NEVER carried over. Those
  peers are explicitly RE-KEYED (fresh keypair, generation bumped) so the
  client fetches a real keypair on its next ``get_keys`` poll; the mesh
  re-establishes with fresh keys, no manual step.
* The persisted JSON epoch file, if any, floors ``policy_epoch``.

Usage:
    python3 shomescale_migrate.py --peers peers.json --dsn "host=... dbname=shomescale"
        [--keystore keystore.json] [--acls acls.json]
        [--report report.json] [--dry-run]

Exit codes: 0 ok (rekey list may be non-empty), 1 migration errors, 2 usage.
"""

import argparse
import json
import logging
import os
import sys
import uuid as uuidlib

from shomescale_ha import StoreUnavailable
from shomescale_store_pg import PgStore

logger = logging.getLogger("shomescale-migrate")


def is_old_format(data):
    """Mirror of PeersStore._load legacy detection."""
    if not data:
        return False
    first_key = next(iter(data))
    first_val = next(iter(data.values()))
    return (isinstance(first_val, dict)
            and "name" not in first_val
            and first_key.count("-") != 4)


def normalize_peers(data):
    """Yield (uid, info) in the current format, allocating UUIDs for legacy."""
    legacy = is_old_format(data)
    out = []
    for key, info in data.items():
        info = dict(info)
        if legacy:
            uid = str(uuidlib.uuid4())
            info["name"] = key
            info["uuid"] = uid
            info.setdefault("online", False)
            info.setdefault("last_hello", 0)
        else:
            uid = info.get("uuid") or key
        out.append((uid, info))
    return out, legacy


def load_json(path, default=None):
    if path and os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return default


def migrate(peers_file, dsn, keystore_file=None, acls_file=None,
            dry_run=False, epoch_file=None):
    """Migrate JSON state into PgStore. Returns a report dict."""
    peers_data = load_json(peers_file)
    if peers_data is None:
        raise SystemExit(f"peers file not found: {peers_file}")
    base_dir = os.path.dirname(os.path.abspath(peers_file))
    keystore = load_json(
        keystore_file or os.path.join(base_dir, "keystore.json"), {})
    if epoch_file is None:
        epoch_file = peers_file + ".epoch.json"
    epoch_floor = int(load_json(epoch_file, {}).get("epoch", 0))

    entries, legacy = normalize_peers(peers_data)

    report = {
        "source": os.path.abspath(peers_file),
        "legacy_format": legacy,
        "epoch_floor": epoch_floor,
        "total": len(entries),
        "migrated": [],
        "rekeyed": [],
        "carried_keys": [],
        "skipped": [],
        "errors": [],
    }

    if dry_run:
        for uid, info in entries:
            ks = keystore.get(uid) or {}
            corrupt = bool(ks) and ks.get("privkey") == ks.get("pubkey")
            report["migrated"].append({
                "uuid": uid, "name": info.get("name"),
                "internal_ip": info.get("internal_ip"),
                "key_action": ("rekey" if (corrupt or not ks)
                               else "carry"),
            })
        report["dry_run"] = True
        return report

    store = PgStore(dsn, acls_file=acls_file)
    try:
        return _run_migration(store, entries, keystore, report, epoch_floor)
    finally:
        # S6b single writer: a one-shot migration tool must hand the
        # tailnet write lease back at exit — otherwise the production
        # front is pinned STANDBY until the takeover window elapses.
        store.release_writer_lease()


def _run_migration(store, entries, keystore, report, epoch_floor):
    """Apply normalized legacy entries through the store's writer lease."""
    for uid, info in entries:
        name = info.get("name")
        ip = info.get("internal_ip")
        if not name or not ip:
            report["errors"].append({"uuid": uid,
                                     "error": "missing name or internal_ip"})
            continue
        try:
            store.import_peer_with_lease(
                peer_uuid=uid, name=name, pubkey=info.get("pubkey", ""),
                internal_ip=ip,
                endpoint=info.get("endpoint"),
                local_endpoint=info.get("local_endpoint"),
                online=info.get("online", False),
                last_hello=info.get("last_hello", 0),
                registered_at=info.get("registered_at", 0),
                meta={"bytes_rx": info.get("bytes_rx", 0),
                      "bytes_tx": info.get("bytes_tx", 0)},
            )
        except (RuntimeError, StoreUnavailable) as e:
            report["errors"].append({"uuid": uid, "name": name,
                                     "error": str(e)})
            continue

        ks = keystore.get(uid) or {}
        entry_report = {"uuid": uid, "name": name, "internal_ip": ip}

        # Idempotence: if the store already holds a HEALTHY keypair for
        # this peer (privkey != pubkey), the migration already happened
        # for it — never rotate a good key a second time.
        ex_priv, ex_pub, ex_gen = store.get_keypair(uid)
        if ex_priv and ex_priv != ex_pub:
            entry_report["key_generation"] = ex_gen
            report["skipped"].append(entry_report)
            report["migrated"].append(entry_report)
            continue

        if ks and ks.get("privkey") != ks.get("pubkey") and ks.get("privkey"):
            # Healthy keystore entry: preserve keys AND generation exactly.
            store.set_keypair(
                uid, ks["privkey"], ks["pubkey"],
                ks.get("key_generation", info.get("key_generation", 1)),
                ks.get("last_rotated_at"), ks.get("revoked", False))
            entry_report["key_generation"] = ks.get("key_generation", 1)
            report["carried_keys"].append(entry_report)
        else:
            # Corrupt privkey==pubkey backfill OR no entry at all:
            # never carry a bogus secret over — re-key explicitly.
            corrupt = bool(ks) and ks.get("privkey") == ks.get("pubkey")
            old_gen = int(ks.get("key_generation")
                          or info.get("key_generation") or 1)
            if corrupt:
                # Rotation semantics: bump so the bogus generation is
                # strictly superseded and detectable.
                store.set_keypair(uid, "MIGRATING", ks.get("pubkey", ""),
                                  max(old_gen, 1))
                _priv, new_pub, gen = store.rekey_peer(uid)
            else:
                # No entry at all: this is the peer's FIRST real keypair,
                # not a rotation — fresh pair at the preserved generation.
                import shomescale_store_pg as _ssp
                priv, pub = _ssp.generate_keypair()
                store.set_keypair(uid, priv, pub, max(old_gen, 1))
                gen = max(old_gen, 1)
            entry_report["key_generation"] = gen
            entry_report["previous_generation"] = old_gen
            entry_report["was_corrupt_backfill"] = corrupt
            report["rekeyed"].append(entry_report)
            logger.warning(
                "Peer %s (%s): %s key entry -> RE-KEYED gen %d -> %d; "
                "client will pick the fresh keypair on its next poll",
                name, uid[:8], "corrupt privkey==pubkey" if corrupt
                else "missing", old_gen, gen)
        report["migrated"].append(entry_report)

    if epoch_floor:
        store.ensure_epoch(epoch_floor)
    report["final_epoch"] = store.current_epoch()
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--peers", required=True, help="path to peers.json")
    ap.add_argument("--dsn", default=None, help="Postgres DSN")
    ap.add_argument("--keystore", default=None,
                    help="path to keystore.json (default: alongside peers)")
    ap.add_argument("--acls", default=None, help="path to acls.json")
    ap.add_argument("--report", default=None, help="write JSON report here")
    ap.add_argument("--dry-run", action="store_true",
                    help="plan only; do not touch the store")
    args = ap.parse_args()

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")

    if not args.dry_run and not args.dsn:
        ap.error("--dsn is required unless --dry-run")

    try:
        report = migrate(args.peers, args.dsn, keystore_file=args.keystore,
                         acls_file=args.acls, dry_run=args.dry_run)
    except StoreUnavailable as e:
        print(f"store unavailable: {e}", file=sys.stderr)
        return 1

    text = json.dumps(report, indent=2)
    if args.report:
        with open(args.report, "w") as f:
            f.write(text + "\n")
    # Human summary on stderr, machine report on stdout
    print(
        f"migrated {len(report['migrated'])}/{report['total']} peers "
        f"({len(report['carried_keys'])} keys carried, "
        f"{len(report['rekeyed'])} RE-KEYED, "
        f"{len(report['errors'])} errors)", file=sys.stderr)
    print(text)
    return 1 if report["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
