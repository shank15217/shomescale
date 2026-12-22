"""F5 smoke suite: hostile corpus integrity + regression hash lock."""

import os

import pytest

from tests.acceptance.corpus import generate

pytestmark = pytest.mark.acceptance(id="F5-SELFTEST")

LOCK_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "corpus", "CORPUS.sha256")


def test_corpus_hash_lock():
    """CORPUS.sha256 is checked in; any corpus edit without re-locking fails."""
    assert os.path.exists(LOCK_PATH), "CORPUS.sha256 missing from repo"
    with open(LOCK_PATH) as f:
        locked = [ln.strip() for ln in f if ln.strip()]
    current = generate.manifest_lines()
    assert locked == current, ("hostile corpus drifted from its checked-in "
                               "hash lock; re-run --write-lock DELIBERATELY")


def test_dns_vector_shapes():
    packets = dict(generate.dns_packets())
    assert len(packets) >= 15
    # TC bit set on the truncated vector
    tc = packets["dns-truncated-tc1"]
    assert int.from_bytes(tc[2:4], "big") & 0x0200, "TC bit missing"
    # qdcount lie is actually in the wire header
    assert packets["dns-qdcount-3-lie"][4:6] == b"\x00\x03"
    # oversized vector really exceeds 64 KiB
    assert len(packets["dns-oversized-64kib"]) > 65535, \
        len(packets["dns-oversized-64kib"])
    # degenerate vectors present
    assert packets["dns-empty"] == b""
    assert len(packets["dns-header-only-12"]) == 12


def test_json_vectors_present():
    payloads = dict(generate.json_payloads())
    bomb = payloads["json-depth-bomb-100k"]
    assert bomb.count("[") == 100000
    # protocol/version-mismatch vectors are part of the corpus
    assert any(k.startswith("proto-version-") for k in payloads)
    assert payloads["proto-version-999"]
