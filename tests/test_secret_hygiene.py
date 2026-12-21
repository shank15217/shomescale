"""Regression tests for R4 gate G1 — no WireGuard key material in tree/history.

Positive control first (the scanner must be able to *see* a planted key),
then the real assertions: working tree clean, and every key in history is
an allowlisted known-compromised blob (zero unknowns).
"""
import base64
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import secret_scan  # noqa: E402

FAKE_PRIV = base64.b64encode(b"\x70" * 32).decode()


def test_scanner_detects_planted_key(tmp_path):
    (tmp_path / "wg0.conf").write_text(
        f"[Interface]\nPrivateKey = {FAKE_PRIV}\n"
    )
    (tmp_path / "nested").mkdir()
    (tmp_path / "nested" / "config.json").write_text(
        json.dumps({"privkey": FAKE_PRIV})
    )
    v = secret_scan.scan_paths(str(tmp_path), ["wg0.conf", "nested/config.json"], set())
    assert len(v) == 2
    assert all(x["fingerprint"] == secret_scan.key_fingerprint(FAKE_PRIV) for x in v)
    assert all(not x["known"] for x in v)


def test_allowlisted_key_is_known_not_violation(tmp_path):
    fp = secret_scan.key_fingerprint(FAKE_PRIV)
    (tmp_path / "wg0.conf").write_text(f"PrivateKey = {FAKE_PRIV}\n")
    v = secret_scan.scan_paths(str(tmp_path), ["wg0.conf"], {fp})
    assert len(v) == 1 and v[0]["known"] is True


def test_working_tree_has_no_new_key_material():
    _allow_blobs, allow_fps = secret_scan.load_allowlist(ROOT)
    v = secret_scan.scan_working_tree(ROOT, allow_fps)
    unknown = [x for x in v if not x["known"]]
    assert not unknown, f"new key material in working tree: {unknown}"


def test_history_contains_only_allowlisted_keys():
    """Gate G1: any WireGuard private key anywhere in git history must be a
    known-compromised blob from docs/SECURITY-ROTATION.json. Fails if a *new*
    key was ever committed."""
    if subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                      capture_output=True).returncode != 0:
        pytest.skip("no git checkout")
    allow_blobs, allow_fps = secret_scan.load_allowlist(ROOT)
    v = secret_scan.scan_history(ROOT, allow_blobs, allow_fps)
    unknown = [x for x in v if not x["known"]]
    assert not unknown, f"un-allowlisted key material in history: {unknown}"


def test_rotation_record_shape():
    path = os.path.join(ROOT, "docs", "SECURITY-ROTATION.json")
    with open(path, encoding="utf-8") as fh:
        rec = json.load(fh)
    assert rec["compromised_keys"], "rotation record must not be empty"
    for k in rec["compromised_keys"]:
        assert len(k["sha256_fingerprint"]) == 64
        assert k["blobs"], "compromised key must list the leaking blobs"
        # record must never contain raw key material (44-char b64 values)
        assert FAKE_PRIV not in json.dumps(rec)
        for v in k.values():
            if isinstance(v, str):
                assert not secret_scan.BARE_RE.match(v), \
                    "rotation record must store fingerprints, never keys"
