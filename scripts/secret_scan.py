#!/usr/bin/env python3
"""Secret hygiene scanner (R4 gate G1).

Detects WireGuard-style private key material in:
  * the current checkout (tracked + untracked, non-ignored files)  [default]
  * every blob in the git history                                   [--history]

Known-compromised blobs that are pending an operator-approved history
rewrite are listed in docs/SECURITY-ROTATION.json and reported as
"known" instead of failing the scan, so the gate still blocks any *new*
key from entering the repo while the remediation is in flight.

Exit codes: 0 = clean, 1 = violations found, 2 = usage/environment error.

Stdlib only; safe to run in CI and from pytest.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from typing import Iterable, List, Tuple

# WireGuard keys are base64 of 32 raw bytes -> 44 chars ending in '='.
KEY_RE = re.compile(
    r"(?i)\b(privatekey|privkey|private_key|secret_?key)\b\"?\s*[=:]\s*\"?([A-Za-z0-9+/]{43}=)\"?"
)
# Raw key material on its own line (e.g. keys-only files), excluding pub keys
# by context is impossible, so we only flag standalone files whose *entire*
# content is a 44-char base64 line with a secret-looking name.
BARE_RE = re.compile(r"^[A-Za-z0-9+/]{43}=\s*$")
SECRET_FILENAMES = re.compile(r"(?i)(private|privkey|secret|\.key$|\.pem$|\.p12$)")

REPO_ROOT_DEFAULT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROTATION_RECORD = os.path.join("docs", "SECURITY-ROTATION.json")


def _git(args: List[str], cwd: str) -> str:
    r = subprocess.run(
        ["git"] + args, cwd=cwd, capture_output=True, text=True, check=True
    )
    return r.stdout


def load_allowlist(root: str) -> Tuple[set, set]:
    """Return (allowed_blob_ids, allowed_key_fingerprints) from the rotation record."""
    path = os.path.join(root, ROTATION_RECORD)
    blobs, fps = set(), set()
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            rec = json.load(fh)
        for item in rec.get("compromised_keys", []):
            for b in item.get("blobs", []):
                blobs.add(b["id"])
            if item.get("sha256_fingerprint"):
                fps.add(item["sha256_fingerprint"])
        for fx in rec.get("fixture_keys", []):
            fps.add(fx["sha256_fingerprint"])
    return blobs, fps


def find_key_material(data: bytes) -> List[Tuple[str, str]]:
    """Return [(kind, sha256_fingerprint_of_matched_key), ...]."""
    hits: List[Tuple[str, str]] = []
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return hits
    for m in KEY_RE.finditer(text):
        key = m.group(2)
        hits.append(("labelled:" + m.group(1).lower(), key))
    return hits


def key_fingerprint(key_b64: str) -> str:
    try:
        raw = base64.b64decode(key_b64)
    except Exception:
        return "undecodable"
    return hashlib.sha256(raw).hexdigest()


def scan_paths(root: str, paths: Iterable[str], allow_fps: set) -> List[dict]:
    violations = []
    for rel in paths:
        ap = os.path.join(root, rel)
        if not os.path.isfile(ap):
            continue
        try:
            with open(ap, "rb") as fh:
                data = fh.read(4 * 1024 * 1024)
        except OSError:
            continue
        for kind, key in find_key_material(data):
            fp = key_fingerprint(key)
            violations.append(
                {"where": rel, "kind": kind, "fingerprint": fp,
                 "known": fp in allow_fps}
            )
        if BARE_RE.match(data.decode("utf-8", "ignore").strip() or "x") and SECRET_FILENAMES.search(rel):
            fp = key_fingerprint(data.decode("utf-8", "ignore").strip())
            violations.append({"where": rel, "kind": "bare-key-file",
                               "fingerprint": fp, "known": fp in allow_fps})
    return violations


def scan_working_tree(root: str, allow_fps: set) -> List[dict]:
    files = _git(["ls-files", "--cached", "--others", "--exclude-standard"],
                 root).splitlines()
    return scan_paths(root, files, allow_fps)


def scan_history(root: str, allow_blobs: set, allow_fps: set) -> List[dict]:
    out = _git(["rev-list", "--objects", "--all"], root)
    violations = []
    for line in out.splitlines():
        parts = line.split(" ", 1)
        obj, rest = parts[0], parts[1] if len(parts) > 1 else ""
        if not rest or not obj:
            continue
        typ = _git(["cat-file", "-t", obj], root).strip()
        if typ != "blob":
            continue
        data = subprocess.run(["git", "cat-file", "blob", obj], cwd=root,
                              capture_output=True).stdout[:4 * 1024 * 1024]
        local_fps = set()
        for kind, key in find_key_material(data):
            local_fps.add((kind, key_fingerprint(key)))
        if BARE_RE.match(data.decode("utf-8", "ignore").strip() or "x") and SECRET_FILENAMES.search(rest):
            local_fps.add(("bare-key-file",
                           key_fingerprint(data.decode("utf-8", "ignore").strip())))
        for kind, fp in local_fps:
            violations.append({"where": f"{rest}@blob:{obj}", "kind": kind,
                               "fingerprint": fp,
                               "known": obj in allow_blobs or fp in allow_fps})
    return violations


def main(argv: List[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=REPO_ROOT_DEFAULT)
    ap.add_argument("--history", action="store_true",
                    help="scan every blob in git history (needs full clone)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)
    root = os.path.abspath(args.root)
    if subprocess.run(["git", "rev-parse", "--git-dir"], cwd=root,
                      capture_output=True).returncode != 0:
        print("not a git repository:", root, file=sys.stderr)
        return 2
    allow_blobs, allow_fps = load_allowlist(root)
    violations = scan_working_tree(root, allow_fps)
    if args.history:
        violations += scan_history(root, allow_blobs, allow_fps)
    unknown = [v for v in violations if not v["known"]]
    known = [v for v in violations if v["known"]]
    if args.json:
        print(json.dumps({"violations": unknown, "known_compromised": known},
                         indent=2))
    else:
        for v in known:
            print(f"KNOWN-COMPROMISED (pending approved history purge): "
                  f"{v['where']} sha256={v['fingerprint'][:16]}…")
        for v in unknown:
            print(f"VIOLATION: {v['where']} {v['kind']} "
                  f"sha256={v['fingerprint'][:16]}…")
        print(f"secret_scan: {len(unknown)} new violation(s), "
              f"{len(known)} known-compromised hit(s)")
    return 1 if unknown else 0


if __name__ == "__main__":
    sys.exit(main())
