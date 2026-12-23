"""P4 (t_d5c2e80d): reserved-address guarantees at the allocator.

S6b landed the register (ADR-0014) and its unit rows; this file is the
P4 acceptance pair: a focused unit row plus the PROPERTY test over
10,000 allocations — many full wraps of the 100.64.0.0/24 pool — proving
100.64.0.100 can never be handed out, no matter how the counter wraps
or who is already using the pool.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
import client_nat
from shomescale_store import PeersStore

STUB = shared.STUB_ADDRESS


def _store(tmp_path):
    return PeersStore(str(tmp_path / "peers.json"), None)


def test_register_first_entry_is_the_stub_address():
    assert shared.RESERVED_MESH_IPS[0] == "100.64.0.100"
    assert STUB == "100.64.0.100"


def test_allocator_skips_reserved_on_the_wrap_boundary(tmp_path):
    s = _store(tmp_path)
    with s.lock:
        # Land exactly on the reserved address: the next allocation must
        # hop over it, never return it.
        s.ip_counter = 100
        ip = s._allocate_ip_unlocked()
    assert ip != STUB
    assert ip is not None


def test_property_never_allocates_reserved_over_10k(tmp_path):
    """10,000 allocations with churn (unregister slices of the pool when
    it fills): dozens of counter wraps across the reserved boundary, and
    100.64.0.100 is handed out ZERO times. Every allocatable address is
    eventually seen; nothing outside it ever appears."""
    s = _store(tmp_path)
    hosts = {str(h) for h in s._net.hosts()}
    blocked = ({str(a) for a in s.reserved_ips}
               | {client_nat.BEACON_MESH_IP}) & hosts
    seen = set()
    with s.lock:
        for i in range(10000):
            ip = s._allocate_ip_unlocked()
            if ip is None:
                # Pool full: peers unregister (mesh churn), forcing the
                # counter to wrap and re-cross the reserved address.
                for uid in list(s.peers)[:80]:
                    del s.peers[uid]
                ip = s._allocate_ip_unlocked()
                assert ip is not None, "pool still full after churn at %d" % i
            assert ip != STUB, "reserved address handed out at %d" % i
            seen.add(ip)
            s.peers["u-%d" % i] = {"internal_ip": ip, "name": "n%d" % i}
    assert STUB not in seen
    assert seen == hosts - blocked, (
        "over 10k churned allocations the allocatable set must be exactly "
        "the pool minus register minus beacon")


def test_reserved_stays_excluded_even_if_already_in_use(tmp_path):
    """A peer somehow holding the reserved address (legacy import) must
    not make the allocator treat it as normal, and never re-hand it out."""
    s = _store(tmp_path)
    with s.lock:
        s.peers["legacy"] = {"internal_ip": STUB, "name": "legacy"}
        for _ in range(300):
            ip = s._allocate_ip_unlocked()
            assert ip != STUB
