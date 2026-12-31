"""S6b single-writer HA + key-bound cache + resumable netmap (card t_ee7697a8).

Everyday (default-suite) counterparts of the card's acceptance criteria
AC1..AC6 plus the ADR-0014 reserved-address register. The acceptance
matrix rows (HA-02/04/07, KEY-05) cover the chaos/matrix framing; these
run on EVERY default run so a regression in the single-writer contract
is caught before the acceptance gate.

AC map:
  AC1 test_ac1_...            second instance refuses reads/writes until lease
  AC2 test_ac2_...            takeover, 100 regs, no dup IP, epoch non-decreasing
  AC3 test_ac3_...            expired node key => cache unusable, loud refusal
  AC4 test_ac4_...            tampered cache fails closed (digest + tag strip)
  AC5 test_ac5_...            roam at SAME epoch -> delta with higher seq
  AC6 test_ac6_...            resume in window = delta; rolled window = full
  ADR-0014 test_reserved_...  register skips entries; register is DATA
"""

import json
import logging
import time

import pytest

import shared
from shomescale_ha import StoreUnavailable, load_peer_cache, save_peer_cache
from shomescale_store import NETMAP_WINDOW, PeersStore
from shomescale_store_pg import PoolExhaustedError

NODE_KEY="***"


def _store(tmp_path, name="peers.json"):
    return PeersStore(str(tmp_path / name))


def _peer(name, ip="100.64.0.9"):
    return {"name": name, "uuid": name, "internal_ip": ip,
            "pubkey": "pub-" + name}


# -- AC1: standby serves NOTHING until it holds the lease --------------------

def test_ac1_second_instance_refuses_reads_until_lease(tmp_path):
    writer = _store(tmp_path)
    ok, resp = writer.register("alice", "pub-a", "1.1.1.1:1")
    assert ok, resp
    alice = resp.get("uuid", "alice")

    second = _store(tmp_path)
    assert second.is_standby, "second instance must come up STANDBY"
    # refusal is the TYPED 503 class, not stale data (AC1):
    with pytest.raises(StoreUnavailable):
        second.get_peers_with_epoch()
    with pytest.raises(StoreUnavailable):
        second.watch_netmap()
    ok2, refusal = second.register("bob", "pub-b", "1.1.1.1:2")
    assert not ok2
    assert refusal["reason"] == "writer_lease_unconfirmed"

    # holder exits (same-host pid death = immediate documented window);
    # the standby then certifies and serves.
    writer.release_writer_lease()
    got, why = second.acquire_writer_lease()
    assert got, why
    assert second.is_standby is False
    _epoch, peers = second.get_peers_with_epoch(source_uuid=alice,
                                                include_self=True)
    assert any(p["name"] == "alice" for p in peers)


# -- AC2: takeover, 100 registrations, no duplicate IP, epoch non-decreasing -

def test_ac2_takeover_no_duplicate_ip_across_100_regs(tmp_path):
    holder = _store(tmp_path)
    ips, epochs = [], []
    for i in range(50):
        ok, r = holder.register(f"n{i}", f"pub-{i}", "1.1.1.1:1")
        assert ok, r
        ips.append(r["internal_ip"])
    epochs.append(holder.current_epoch())

    holder.release_writer_lease()          # kill the lease holder
    standby = _store(tmp_path)             # boots STANDBY with a warm cache
    got, why = standby.acquire_writer_lease()
    assert got, why                        # takeover within the window

    for i in range(50, 100):
        ok, r = standby.register(f"n{i}", f"pub-{i}", "1.1.1.1:2")
        assert ok, r
        ips.append(r["internal_ip"])
    epochs.append(standby.current_epoch())

    assert len(set(ips)) == 100, "duplicate internal_ip across failover"
    assert all(a <= b for a, b in zip(epochs, epochs[1:])), \
        "policy_epoch decreased across failover"


# -- AC3: cache cannot outlive the node key -----------------------------------

def test_ac3_expired_node_key_makes_cache_unusable(tmp_path, caplog):
    cache = str(tmp_path / "peers_cache.json")
    # key_expires_at in the past => certification window already closed
    save_peer_cache(cache, [_peer("p1")], epoch=7, node_key=NODE_KEY,
                    key_expires_at=time.time() - 10)
    with caplog.at_level(logging.ERROR, logger="shomescale-ha"):
        assert load_peer_cache(cache, node_key=NODE_KEY) is None
    assert any("PEER-CACHE REFUSED" in r.getMessage()
               for r in caplog.records), \
        "cache refusal must be loud and NAMED, not silent like 'nothing cached'"

    # explicit revocation/expiry signal refuses even a fresh cache
    save_peer_cache(cache, [_peer("p1")], epoch=7, node_key=NODE_KEY,
                    key_expires_at=time.time() + 86400)
    assert load_peer_cache(cache, node_key=NODE_KEY,
                           node_key_valid=False) is None
    # control: the same cache while the key is valid DOES load
    assert load_peer_cache(cache, node_key=NODE_KEY,
                           node_key_valid=True) is not None


# -- AC4: tampered cache fails closed -----------------------------------------

def test_ac4_tampered_cache_fails_closed(tmp_path, caplog):
    cache = str(tmp_path / "peers_cache.json")
    save_peer_cache(cache, [_peer("good")], epoch=1, node_key=NODE_KEY)

    # tamper A: re-add a peer under local write access -> digest breaks
    data = json.load(open(cache))
    data["peers"].append(_peer("revoked-revived", "100.64.0.77"))
    with open(cache, "w") as f:
        json.dump(data, f)
    with caplog.at_level(logging.WARNING, logger="shomescale-ha"):
        assert load_peer_cache(cache, node_key=NODE_KEY) is None
    assert any("integrity" in r.getMessage().lower()
               for r in caplog.records)

    # tamper B: strip the HMAC tag only (digest still valid) -> tag-strip
    # is itself the tamper signature; a keyed node refuses an untagged cache
    save_peer_cache(cache, [_peer("good")], epoch=1, node_key=NODE_KEY)
    data = json.load(open(cache))
    del data["integrity"]
    with open(cache, "w") as f:
        json.dump(data, f)
    with caplog.at_level(logging.ERROR, logger="shomescale-ha"):
        assert load_peer_cache(cache, node_key=NODE_KEY) is None
    assert any("PEER-CACHE REFUSED" in r.getMessage()
               for r in caplog.records)


# -- AC5: roam at UNCHANGED epoch propagates via seq (proves D9) --------------

def test_ac5_roam_same_epoch_propagates_as_delta(tmp_path):
    s = _store(tmp_path)
    uid_a = s.register("a", "pub-a", "1.1.1.1:1")[1]["uuid"]
    s.register("b", "pub-b", "1.1.1.1:2")

    full = s.watch_netmap(viewer_uuid=uid_a)
    assert full["kind"] == "full"
    seq0, epoch0 = full["seq"], full["epoch"]

    # endpoint roam: no membership/policy change, SAME epoch
    s.hello("b", "203.0.113.99:55555")
    frame = s.watch_netmap(since_seq=seq0, viewer_uuid=uid_a)
    assert frame["kind"] == "delta", frame
    assert frame["seq"] > seq0, "netmap_seq must advance on roam"
    assert frame["epoch"] == epoch0, "roam must NOT bump policy_epoch"
    changed = {p["name"]: p["endpoint"] for p in frame["updated"]}
    assert changed.get("b") == "203.0.113.99:55555", (
        "epoch-only delivery would NEVER push this update — the seq-driven "
        "delta must: %r" % (frame,))


# -- AC6: resume inside window; rolled window forces full ---------------------

def test_ac6_resume_in_window_vs_rolled_window(tmp_path):
    s = _store(tmp_path)
    uid_seed = s.register("seed", "pub-s", "1.1.1.1:1")[1]["uuid"]
    base = s.watch_netmap(viewer_uuid=uid_seed)
    assert base["kind"] == "full"

    ok, _ = s.register("late", "pub-l", "1.1.1.1:2")
    assert ok
    resumed = s.watch_netmap(since_seq=base["seq"], viewer_uuid=uid_seed)
    assert resumed["kind"] == "delta", resumed
    assert [p["name"] for p in resumed["added"]] == ["late"]
    assert resumed["seq"] > base["seq"]

    # advance the stream past the retained window: the cursor is now
    # unresumable and the server MUST fall back to a full map
    for i in range(NETMAP_WINDOW + 2):
        s.register(f"roll{i}", f"pub-r{i}", "1.1.1.1:3")
    stale = s.watch_netmap(since_seq=base["seq"], viewer_uuid=uid_seed)
    assert stale["kind"] == "full", (
        "cursor older than the retained window must yield kind=full")


# -- ADR-0014: reserved-address register --------------------------------------

def test_reserved_register_first_entry():
    # the register is data (a tuple of addresses), first entry = P4 resolver
    assert shared.RESERVED_MESH_IPS[0] == "100.64.0.100"


def test_allocator_never_hands_out_register_entries(tmp_path):
    s = _store(tmp_path)
    issued = set()
    for i in range(300):  # > capacity: drain until the store itself refuses
        try:
            ok, r = s.register(f"n{i}", f"pub{i}", "1.1.1.1:1")
        except PoolExhaustedError:
            break
        assert ok, r
        issued.add(r["internal_ip"])
    assert "100.64.0.100" not in issued
    # exact capacity: span - S4 beacon - register entries inside the pool
    reserved_in_pool = sum(
        1 for ip in s.reserved_ips
        if str(ip).startswith(s._ip_prefix + ".")
        and s._min_octet <= int(str(ip).rsplit(".", 1)[1]) <= s._max_octet)
    assert len(issued) == (s._max_octet - s._min_octet + 1
                           - 1 - reserved_in_pool)


def test_reserved_register_is_data_not_code(tmp_path, monkeypatch):
    # extending the REGISTER (data) changes allocator behaviour with zero
    # code change (ADR-0014): a fresh store honours the new entry...
    extra = "100.64.0.101"
    monkeypatch.setattr(shared, "RESERVED_MESH_IPS",
                        tuple(shared.RESERVED_MESH_IPS) + (extra,))
    s = _store(tmp_path, name="p1.json")
    for i in range(120):
        ok, r = s.register(f"n{i}", f"pub{i}", "1.1.1.1:1")
        assert ok, r
        assert r["internal_ip"] != extra
    # ...and a deployment may EXTEND the register via the constructor
    # without losing the shared entries.
    s2 = PeersStore(str(tmp_path / "p2.json"), reserved={"100.64.0.102"})
    assert "100.64.0.102" in s2.reserved_ips
    assert "100.64.0.100" in s2.reserved_ips
