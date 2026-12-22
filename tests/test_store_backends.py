"""shomescale S6 — store contract tests run against BOTH backends.

The same acceptance behaviours must hold for the legacy JSON store and
the Postgres HA store: unique IPs under sequential registration, pool
exhaustion as an explicit typed error, monotonic policy_epoch, and
epoch-certified get_peers.
"""

import itertools
import unittest.mock

import pytest

from shomescale_store import PeersStore
from shomescale_store_pg import PgStore, PoolExhaustedError


def _fake_keygen():
    c = itertools.count(1)

    def gen():
        i = next(c)
        return (f"PRIV{i:040d}=", f"PUB{i:040d}=")
    return gen


def _make_json_store(tmp_path, **kw):
    p = unittest.mock.patch("shomescale_rotation.generate_keypair",
                            new=_fake_keygen())
    p.start()
    # acls=None => allow-all. A *configured-but-missing* acls.json fails
    # closed (deny-all) and would silently empty every get_peers view.
    store = PeersStore(str(tmp_path / "peers.json"), None)
    p.stop()
    # keep patch live for later mutations (rotate etc.)
    with unittest.mock.patch("shomescale_rotation.generate_keypair",
                             new=_fake_keygen()):
        yield store


def _make_pg_store(dsn, prefix=None, netmask=None):
    with unittest.mock.patch("shomescale_store_pg.generate_keypair",
                             new=_fake_keygen()):
        yield PgStore(dsn, prefix=prefix, netmask=netmask)


# -- backend parametrization ------------------------------------------------

JSON = "json"
PG = "pg"


@pytest.fixture(params=[JSON, PG])
def store(request, tmp_path, clean_pg_dsn):
    if request.param == JSON:
        gen = _make_json_store(tmp_path)
    else:
        gen = _make_pg_store(clean_pg_dsn)
    yield from gen


@pytest.fixture(params=[JSON, PG])
def backend(request):
    return request.param


def make_store(backend, tmp_path, dsn, prefix=None, netmask=None):
    if backend == JSON:
        p = unittest.mock.patch("shomescale_rotation.generate_keypair",
                                new=_fake_keygen())
        p.start()
        # acls=None => allow-all (same as _make_json_store): a
        # configured-but-missing acls.json fails closed (deny-all).
        s = PeersStore(str(tmp_path / "peers.json"), None)
        _LivePatches.append(p)
        return s
    p = unittest.mock.patch("shomescale_store_pg.generate_keypair",
                            new=_fake_keygen())
    p.start()
    s = PgStore(dsn, prefix=prefix, netmask=netmask)
    _LivePatches.append(p)
    return s


_LivePatches = []


@pytest.fixture(autouse=True)
def _stop_patches():
    yield
    while _LivePatches:
        _LivePatches.pop().stop()


# -- acceptance: 100 sequential registrations -------------------------------

@pytest.mark.parametrize("backend", [JSON, PG])
def test_100_registrations_zero_duplicate_ips(backend, tmp_path,
                                              clean_pg_dsn):
    s = make_store(backend, tmp_path, clean_pg_dsn)
    ips, uuids = [], []
    for i in range(100):
        ok, resp = s.register(f"node-{i:03d}", f"pubkey-{i}",
                              f"10.1.2.3:{50000 + i}")
        assert ok, resp
        assert resp["status"] == "ok"
        ips.append(resp["internal_ip"])
        uuids.append(resp["uuid"])
    assert len(set(ips)) == 100, "duplicate internal_ip handed out"
    assert len(set(uuids)) == 100, "lost/collided uuids"
    for ip in ips:
        assert ip.startswith("100.64.0.")
        last = int(ip.rsplit(".", 1)[1])
        assert 1 <= last <= 254, f"IP {ip} outside host pool"
    # no lost leases: every uuid resolvable through the store
    epoch, peers = s.get_peers_with_epoch(source_uuid=uuids[0],
                                          include_self=True)
    by_uuid = {p["uuid"]: p for p in peers}
    for u, ip in zip(uuids, ips):
        assert by_uuid[u]["internal_ip"] == ip


def test_pool_exhaustion_explicit_error(tmp_path, clean_pg_dsn):
    """Small /29 pool: N registrations ok, N+1 raises the typed error."""
    s = make_store(PG, tmp_path, clean_pg_dsn,
                   prefix="10.99.99", netmask=29)  # .1 .. .6
    for i in range(6):
        ok, resp = s.register(f"tiny-{i}", f"pub-{i}", "1.1.1.1:1")
        assert ok, resp
    with pytest.raises(PoolExhaustedError):
        s.register("tiny-overflow", "pub-x", "1.1.1.1:2")


def test_json_pool_exhaustion_explicit_error(tmp_path):
    s = make_store(JSON, tmp_path, None)
    # Exhaust the /24 host pool. Capacity is NOT assumed: S4 reserves the
    # observer-beacon address inside the pool, so drain until the store
    # itself signals exhaustion, then confirm it is sticky.
    allocated = 0
    for i in range(1, 255):
        try:
            ok, resp = s.register(f"fill-{i}", f"pub-{i}", "1.1.1.1:1")
        except PoolExhaustedError:
            break
        assert ok, resp
        allocated += 1
    # S6b/ADR-0014: capacity is ALSO reduced by every entry of the
    # reserved-address register that falls inside the pool — the register
    # is DATA, so the count is computed from it, never hardcoded.
    # (The S4 beacon, 100.64.0.254, is not a register entry: no overlap.)
    reserved_in_pool = sum(
        1 for ip in s.reserved_ips
        if str(ip).startswith(s._ip_prefix + ".")
        and s._min_octet <= int(str(ip).rsplit(".", 1)[1]) <= s._max_octet)
    assert allocated == (s._max_octet - s._min_octet + 1
                         - 1 - reserved_in_pool)  # beacon + register entries
    with pytest.raises(PoolExhaustedError):
        s.register("overflow", "pub-x", "1.1.1.1:2")


# -- acceptance: monotonic policy_epoch ---------------------------------------

@pytest.mark.parametrize("backend", [JSON, PG])
def test_epoch_monotonic_across_mutations(backend, tmp_path, clean_pg_dsn):
    s = make_store(backend, tmp_path, clean_pg_dsn)
    e0 = s.current_epoch()
    s.register("a", "pub-a", "1.1.1.1:1")
    e1 = s.current_epoch()
    assert e1 > e0
    s.register("b", "pub-b", "1.1.1.1:2")
    e2 = s.current_epoch()
    assert e2 > e1
    # registration response certifies its epoch
    ok, resp = s.register("c", "pub-c", "1.1.1.1:3")
    assert ok and resp["epoch"] >= s.current_epoch() - 1
    # get_peers payload is certified
    epoch, peers = s.get_peers_with_epoch()
    assert epoch >= e2
    # heartbeat does NOT churn the epoch (else every tick refetches world)
    before = s.current_epoch()
    s.hello("a", "1.1.1.1:9")
    assert s.current_epoch() == before


def test_epoch_survives_json_restart(tmp_path):
    with unittest.mock.patch("shomescale_rotation.generate_keypair",
                             new=_fake_keygen()):
        s = PeersStore(str(tmp_path / "peers.json"))
        s.register("a", "pub-a", "1.1.1.1:1")
        e = s.current_epoch()
        assert e >= 1
        # A RESTART means the old process is gone: free the writer lease
        # before the "restarted" store opens the file (same-pid coexistence
        # would correctly pin the newcomer STANDBY under S6b single-writer).
        s.release_writer_lease()
        s2 = PeersStore(str(tmp_path / "peers.json"))
        assert s2.current_epoch() == e
        s2.register("b", "pub-b", "1.1.1.1:2")
        assert s2.current_epoch() > e
