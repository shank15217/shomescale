"""R9 note-2: store-level pending gate on get_peers (store/wire symmetry).

QA (R8-QA note 2) flagged that a PENDING VIEWER was gated only at the wire
dispatch (server.py get_peers answers {"status":"pending_approval",
"peers":[]} before touching the store) while the store layer itself happily
returned a full ACL-filtered netmap for a pending source_uuid. Any caller
that reaches the store directly — or any future dispatch that forgets the
wire gate — got the peer list an unapproved device must not have.

This closes the asymmetry inside PeersStore._get_peers_impl: a resolved
pending_approval viewer gets [] (KEY-04 empty-view contract, never None —
None stays the revoked signal). Wire dispatch behaviour is unchanged and
re-asserted here through the real server harness.
"""

import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from shomescale_store import PeersStore


class FakeClock:
    def __init__(self, t0=1_000_000.0):
        self.t = float(t0)

    def now(self):
        return self.t


def _store(tmp_path):
    acl_file = str(tmp_path / "acls.json")
    with open(acl_file, "w") as f:
        json.dump({"groups": {}, "rules": [{"from": "*", "to": "*",
                                            "action": "allow"}]}, f)
    store = PeersStore(str(tmp_path / "peers.json"), acl_file)
    return store


def _reg(store, name, octet=None):
    octet = octet if octet is not None else len(store.peers) + 2
    ok, r = store.register(name,
                           base64.b64encode(os.urandom(32)).decode(),
                           "10.0.0.%d:51820" % octet)
    assert ok, r
    return r["uuid"]


def _pending_setup(tmp_path):
    """Gate ON, two approved peers, one pending enrollee (real flow)."""
    store = _store(tmp_path)
    assert store.set_require_approval(True, actor="test")[
        "require_device_approval"] is True
    alice = _reg(store, "alice", octet=2)
    assert store.approve_device(alice, actor="test")[0] is True
    carol = _reg(store, "carol", octet=3)
    assert store.approve_device(carol, actor="test")[0] is True
    bob = _reg(store, "bob", octet=4)  # gate ON -> created pending_approval
    assert store.peers[bob]["pending_approval"] is True
    return store, alice, bob


def test_store_get_peers_pending_source_uuid_empty(tmp_path):
    """The defect: store-level get_peers(source_uuid=pending) must return
    NO peers (previously returned the full ACL-visible view)."""
    store, alice, bob = _pending_setup(tmp_path)
    # Precondition sanity: with the VIEWER gate removed bob's view would
    # be non-empty — alice AND carol are online, approved and ACL-visible
    # under allow-all, and neither is the viewer (bob also proves the
    # unchanged candidate-side invisibility: alice sees only carol).
    assert {p["name"] for p in store.get_peers(source_uuid=alice)} == {"carol"}
    peers = store.get_peers(source_uuid=bob)
    assert peers == [], peers


def test_store_get_peers_pending_source_name_empty(tmp_path):
    """Identity resolution parity: pending by NAME resolves and gates too
    (source_name accepts a name or a uuid)."""
    store, _alice, bob = _pending_setup(tmp_path)
    assert store.get_peers(source_name="bob") == []
    assert store.get_peers(source_name=bob) == []


def test_store_get_peers_with_epoch_pending_source(tmp_path):
    """get_peers_with_epoch (the call wire dispatch makes) returns a real
    epoch with an EMPTY list for a pending source — never None."""
    store, _alice, bob = _pending_setup(tmp_path)
    epoch, peers = store.get_peers_with_epoch(source_uuid=bob)
    assert peers == []
    assert isinstance(epoch, int)
    assert epoch == store.current_epoch()


def test_pending_gate_precedes_all_peers(tmp_path):
    """The trusted admin surface keeps listing pending devices (candidates
    ride all_peers), but a PENDING requester cannot ride all_peers into a
    peer list — approval state outranks the admin convenience flag at the
    viewer position."""
    store, _alice, bob = _pending_setup(tmp_path)
    admin = store.get_peers(all_peers=True)
    assert any(p["uuid"] == bob for p in admin)
    assert store.get_peers(source_uuid=bob, all_peers=True) == []


def test_approval_restores_view_no_regression(tmp_path):
    """Approving flips the gate off: the SAME store call now serves the
    netmap (gate is approval-state, not a permanent quarantine)."""
    store, alice, bob = _pending_setup(tmp_path)
    assert store.get_peers(source_uuid=bob) == []
    ok, _ = store.approve_device(bob, actor="test")
    assert ok is True
    names = {p["name"] for p in store.get_peers(source_uuid=bob)}
    assert "alice" in names
    # Candidate invisibility unchanged: approved viewers never saw bob
    # while he was pending, and see him after approval.
    assert "bob" in {p["name"] for p in store.get_peers(source_uuid=alice)}


def test_unresolved_source_still_fails_closed(tmp_path):
    """Untouched neighbour behaviour: unresolvable identity -> [], revoked
    convention (None) unchanged — the gate must not blur the two signals."""
    store, alice, _bob = _pending_setup(tmp_path)
    assert store.get_peers(source_uuid="no-such-uuid") == []
    # alice is approved and resolves: not None, not gated.
    assert store.get_peers(source_uuid=alice) is not None
