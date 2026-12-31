"""R9 regressions: watch_netmap candidate-state leak + suppressed removals.

Closes R8-QA defects 1 + 2 (report R8-QA-REPORT-1.md, task t_c6e4e362):

D1  pending_approval / lazily-expired CANDIDATES rode other viewers'
    watch_netmap frames while get_peers already hid them (R2.4/R2.5
    parity broken). The full-frame and delta paths now re-apply the
    per-candidate gates get_peers uses, on CURRENT state, at read time.
    The real approval-gated flow is exercised here (gate ON -> enroll),
    not a flag poke — and the legacy register() path honours the gate.

D2  delta ``removed`` was unsatisfiable (visibility set computed over
    current names only, gone names are by construction outside it), so
    streaming clients never learned about revocation/offline. Removal
    visibility is now computed over the BASE snapshot; the hidden-peer
    non-leak invariant (QA probe A2j) is asserted below too.
"""

import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
from shomescale_store import PeersStore


class FakeClock:
    """F6-style injected clock (test_key_lifecycle contract)."""

    def __init__(self, t0=1_000_000.0):
        self.t = float(t0)

    def now(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def _store(tmp_path, acls=None, clock=None):
    path = str(tmp_path / "peers.json")
    acl_file = None
    if acls is not None:
        acl_file = str(tmp_path / "acls.json")
        with open(acl_file, "w") as f:
            json.dump(acls, f)
    store = PeersStore(path, acl_file)
    if clock is not None:
        store.set_clock(clock.now)
    return store


ALLOW_ALL = {"groups": {}, "rules": [{"from": "*", "to": "*",
                                      "action": "allow"}]}


def _reg(store, name, octet=None):
    octet = octet if octet is not None else len(store.peers) + 2
    ok, r = store.register(name,
                           base64.b64encode(os.urandom(32)).decode(),
                           "10.0.0.%d:51820" % octet)
    assert ok, r
    return r["uuid"]


def _watch_names(frame):
    return {p["name"] for p in frame.get("peers", [])}


def _delta_names(frame):
    out = {p["name"] for p in frame.get("added", [])}
    out |= {p["name"] for p in frame.get("updated", [])}
    out |= set(frame.get("removed", []))
    return out


def _pull_names(store, viewer):
    return {p["name"] for p in store.get_peers(source_uuid=viewer)}


# ---------------------------------------------------------------------------
# D1 — REAL approval-gated enrollment must never reach other viewers
# ---------------------------------------------------------------------------

def test_approval_gated_enroll_absent_from_watch(tmp_path):
    """set_require_approval(True) -> register: the pending device is
    INVISIBLE (R2.4) to every viewer over the real flow, in full frames
    AND in the delta, and watch == get_peers for every viewer."""
    store = _store(tmp_path, ALLOW_ALL)
    alice = _reg(store, "alice")
    bob = _reg(store, "bob")
    before = store.watch_netmap(viewer_uuid=alice)
    assert "bob" in _watch_names(before)

    gate = store.set_require_approval(True)
    assert gate["status"] == "ok"
    ok, rr = store.register("carol",
                            base64.b64encode(os.urandom(32)).decode(),
                            "10.0.0.77:51820")
    assert ok and rr.get("status") == "pending_approval", rr
    carol = rr["uuid"]
    assert store.peers[carol]["pending_approval"] is True

    # Full frames: no carol, exact get_peers parity per viewer.
    for viewer in (alice, bob):
        names = _watch_names(store.watch_netmap(viewer_uuid=viewer))
        assert "carol" not in names, names
        assert names == _pull_names(store, viewer), \
            "watch full != get_peers set for %s" % viewer

    # Delta riding the registration: carol appears NOWHERE.
    d = store.watch_netmap(since_seq=before["seq"], viewer_uuid=alice)
    assert d["kind"] == "delta"
    assert "carol" not in _delta_names(d), d

    # Approval is the only door: after approve, she appears (added).
    ok_appr, res = store.approve_device("carol")
    assert ok_appr, res
    d2 = store.watch_netmap(since_seq=d["seq"], viewer_uuid=alice)
    assert "carol" in {p["name"] for p in d2["added"]}, d2
    assert _watch_names(store.watch_netmap(viewer_uuid=alice)) == \
        _pull_names(store, alice)


# ---------------------------------------------------------------------------
# D1 stale-snapshot variant — lazily expired candidate must not ride
# retained-window frames, and surfaces as a removal once enforced
# ---------------------------------------------------------------------------

def test_lazy_expired_candidate_dropped_from_retained_frames(tmp_path):
    clock = FakeClock()
    store = _store(tmp_path, ALLOW_ALL, clock=clock)
    alice = _reg(store, "alice")
    ok, rb = store.register("bob", base64.b64encode(os.urandom(32)).decode(),
                            "10.0.0.3:51820", key_expiry_days=1)
    assert ok, rb
    f0 = store.watch_netmap(viewer_uuid=alice)
    assert "bob" in _watch_names(f0)

    # Time travel: bob's key is expired LAZILY (no write, no bump).
    clock.advance(2 * 86400 + 600)
    full = store.watch_netmap(viewer_uuid=alice)
    assert "bob" not in _watch_names(full), \
        "lazily expired peer rides a retained-window full frame"
    d = store.watch_netmap(since_seq=f0["seq"], viewer_uuid=alice)
    assert "bob" not in _delta_names(d)
    # Any get_peers read (and the server's periodic checker) enforces
    # the expiry transition: pull view agrees, watch stays empty.
    assert _watch_names(full) == _pull_names(store, alice)

    # The server's periodic enforcement is the sanctioned transition:
    # bob must then surface as a REMOVAL (D2 makes that possible).
    store.timeout_check()
    d2 = store.watch_netmap(since_seq=f0["seq"], viewer_uuid=alice)
    assert d2["kind"] == "delta"
    assert "bob" in d2["removed"], d2


# ---------------------------------------------------------------------------
# D2 — removals must reach the stream (regression vs main)
# ---------------------------------------------------------------------------

def test_revoked_visible_peer_surfaces_in_delta_removed(tmp_path):
    store = _store(tmp_path, ALLOW_ALL)
    alice = _reg(store, "alice")
    _reg(store, "bob")
    f0 = store.watch_netmap(viewer_uuid=alice)
    assert "bob" in _watch_names(f0)

    ok, _ = store.revoke_peer("bob")
    assert ok
    d = store.watch_netmap(since_seq=f0["seq"], viewer_uuid=alice)
    assert d["kind"] == "delta"
    assert "bob" in d["removed"], \
        "revoked ACL-visible peer must reach the stream: %r" % d
    assert "bob" not in _delta_names(
        {"added": d["added"], "updated": d["updated"]})
    # Idempotent: already-delivered removal does not repeat.
    d2 = store.watch_netmap(since_seq=d["seq"], viewer_uuid=alice)
    assert "bob" not in d2["removed"]


def test_offline_peer_surfaces_in_delta_removed(tmp_path):
    clock = FakeClock()
    store = _store(tmp_path, ALLOW_ALL, clock=clock)
    alice = _reg(store, "alice")
    bob = _reg(store, "bob")
    # Bob's heartbeat simply stops (server-side fixture: age the beacon;
    # the OFFLINE transition itself runs through the REAL timeout_check).
    store.peers[bob]["last_hello"] = \
        clock.now() - shared.HEARTBEAT_TIMEOUT - 1
    f0 = store.watch_netmap(viewer_uuid=alice)
    assert "bob" in _watch_names(f0)
    store.timeout_check()
    d = store.watch_netmap(since_seq=f0["seq"], viewer_uuid=alice)
    assert d["kind"] == "delta"
    assert "bob" in d["removed"], d


# ---------------------------------------------------------------------------
# D2 non-leak invariant (QA probe A2j) — removals must NOT expose
# peers the viewer may not see
# ---------------------------------------------------------------------------

def test_revoked_acl_hidden_peer_absent_from_delta(tmp_path):
    acls = {"groups": {"g-a": ["alice"], "g-m": ["mallory"]},
            "isolate": [{"group_a": "g-a", "group_b": "g-m"}]}
    store = _store(tmp_path, acls)
    alice = _reg(store, "alice")
    _reg(store, "bob")
    _reg(store, "mallory")
    f0 = store.watch_netmap(viewer_uuid=alice)
    assert "mallory" not in _watch_names(f0)  # hidden BEFORE the event
    assert "bob" in _watch_names(f0)

    ok, _ = store.revoke_peer("mallory")
    assert ok
    d = store.watch_netmap(since_seq=f0["seq"], viewer_uuid=alice)
    assert "mallory" not in _delta_names(d), \
        "ACL-hidden revoked peer leaked through the removal channel: %r" % d

    # Control: an ACL-VISIBLE revoke still surfaces (no over-suppression).
    ok, _ = store.revoke_peer("bob")
    assert ok
    d2 = store.watch_netmap(since_seq=f0["seq"], viewer_uuid=alice)
    assert "bob" in d2["removed"], d2


def test_unentitled_viewer_gets_no_removals(tmp_path):
    """Fail-closed viewer gates apply to the removal channel too:
    pending/revoked/unresolvable viewers -> empty removed."""
    store = _store(tmp_path, ALLOW_ALL)
    alice = _reg(store, "alice")
    _reg(store, "bob")
    f0 = store.watch_netmap(viewer_uuid=alice)
    store.revoke_peer("bob")
    store.revoke_peer(alice)
    d = store.watch_netmap(since_seq=f0["seq"], viewer_uuid=alice)
    assert d["removed"] == [] and d["added"] == [] and d["updated"] == []
    for viewer in (None, "not-a-uuid"):
        assert store.watch_netmap(since_seq=f0["seq"],
                                  viewer_uuid=viewer)["removed"] == []
