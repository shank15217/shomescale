#!/usr/bin/env python3
"""shomescale-admin — operator CLI for control-plane maintenance.

R6.10b (gate G16) ships two subcommands; see docs/operations/dr.md for
the full DR runbook.

    shomescale-admin backup  [--state-dir DIR] [--bundle FILE]
    shomescale-admin restore --bundle FILE [--state-dir DIR]

SECURITY: a backup bundle contains the control plane's most sensitive
material — CA private seeds, the broker signing key, the legacy key
escrow, enrollment keys, the audit chain. Bundles are written 0600 and
MUST be moved to offline secret storage immediately. Never commit a
bundle: ``*.shomescale-backup.tar`` is gitignored by pattern.

Exit codes: 0 success, 2 refused (tamper / stale epoch — live store
untouched), 1 usage or environment error.
"""

from __future__ import annotations

import argparse
import json
import sys

import shomescale_dr as dr
import shomescale_state as state_mod


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="shomescale-admin",
        description="shomescale control-plane maintenance CLI")
    sub = p.add_subparsers(dest="command", required=True)

    b = sub.add_parser("backup", help="capture control-plane state "
                       "(store + CA/broker secrets + audit chain + "
                       "counters) into a 0600 bundle")
    b.add_argument("--state-dir", default=None,
                   help="server state dir (default: $SHOMESCALE_STATE_DIR "
                        f"or {state_mod.PROD_STATE_DIR})")
    b.add_argument("--peers-file", default=None,
                   help="peers store path if not <state-dir>/peers.json")
    b.add_argument("--bundle", default=None,
                   help="bundle path (default: "
                        "<state-dir>-backups/<name>-<utc>.tar)")
    b.add_argument("--json", action="store_true",
                   help="print the manifest as JSON")

    r = sub.add_parser("restore", help="restore a bundle (verifies the "
                       "audit chain, refuses stale epochs; aborts on "
                       "tamper leaving the live store untouched)")
    r.add_argument("--bundle", required=True, help="bundle to restore")
    r.add_argument("--state-dir", default=None,
                   help="target state dir (default: same as backup's)")
    r.add_argument("--peers-file", default=None,
                   help="peers store path if not <state-dir>/peers.json")
    r.add_argument("--json", action="store_true",
                   help="print the restore report as JSON")
    return p


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    state_dir = (args.state_dir or state_mod.state_dir())
    try:
        return _dispatch(args, state_dir)
    except dr.RestoreRefusal as e:
        print(f"RESTORE REFUSED: {e}", file=sys.stderr)
        return 2
    except dr.BackupError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 1


def _dispatch(args, state_dir: str) -> int:
    if args.command == "backup":
        bundle = args.bundle or dr.default_bundle_path(state_dir)
        manifest = dr.create_backup(state_dir, bundle,
                                    peers_file=args.peers_file)
        if args.json:
            print(json.dumps(manifest, indent=2, sort_keys=True))
        else:
            c = manifest["counters"]
            print(f"backup written: {bundle} (0600, "
                  f"{len(manifest['files'])} files)")
            print(f"  policy_epoch={c['policy_epoch']} "
                  f"netmap_seq={c['netmap_seq']} "
                  f"audit_head={c['audit_head_seq']}:{c['audit_head_hash'][:16]}…")
            print("  STORE AS A SECRET: move to offline storage; never "
                  "commit to git")
        return 0
    if args.command == "restore":
        report = dr.restore_bundle(args.bundle, state_dir,
                                   peers_file=args.peers_file)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(f"restored {len(report['restored_files'])} files into "
                  f"{state_dir}")
            if report["quarantined"]:
                print(f"  quarantined {len(report['quarantined'])} live "
                      f"file(s) not in the bundle -> "
                      f"{report['quarantine_dir']}")
            c = report["counters"]
            print(f"  policy_epoch={c['policy_epoch']} "
                  f"netmap_seq={c['netmap_seq']} "
                  f"audit_head={c['audit_head_seq']}:"
                  f"{c['audit_head_hash'][:16]}… — chain verified")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
