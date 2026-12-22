"""shomescale S6 — client-side HA: epoch guard, failover, peer cache, DNS."""

import json
import os
import random

import pytest

from shomescale_ha import (EpochGuard, FailoverManager, StaleEpochError,
                           backoff_with_jitter, load_peer_cache,
                           peers_digest, save_peer_cache, servers_from_config)


# -- staleness guard (acceptance: 4711 vs 4700) ------------------------------

def test_guard_refuses_lower_epoch_acceptance_criteria_numbers():
    guard = EpochGuard(last_good_epoch=4711)
    accept, reason = guard.consider({"epoch": 4700, "peers": [
        {"name": "ghost", "uuid": "u", "internal_ip": "100.64.0.9"}]})
    assert accept is False
    assert reason == "stale_epoch"
    assert guard.stale_rejections == 1
    # the rejected payload changed nothing
    assert guard.last_good_epoch == 4711


def test_guard_accepts_equal_and_higher_epoch():
    guard = EpochGuard(last_good_epoch=4711)
    ok, _ = guard.consider({"epoch": 4711, "peers": []})
    assert ok
    ok, _ = guard.consider({"epoch": 4712, "peers": []})
    assert ok and guard.last_good_epoch == 4712


def test_guard_legacy_payload_without_epoch_ok_but_no_certification():
    guard = EpochGuard(last_good_epoch=4711)
    ok, reason = guard.consider({"peers": []})
    assert ok and reason == "no_epoch"
    assert guard.last_good_epoch == 4711  # unchanged


def test_guard_unauthenticated_candidate_never_becomes_last_good():
    guard = EpochGuard(last_good_epoch=None,
                       authenticator=lambda resp: False)
    ok, reason = guard.consider({"epoch": 99999, "peers": []})
    assert not ok and reason == "unauthenticated"
    assert guard.last_good_epoch is None


def test_guard_high_epoch_from_unauthenticated_candidate_refused():
    # rogue server cannot impersonate freshness (T1)
    guard = EpochGuard(last_good_epoch=100, authenticator=lambda r: False)
    ok, reason = guard.consider({"epoch": 500, "peers": []})
    assert not ok and reason == "unauthenticated"
    assert guard.last_good_epoch == 100


def test_guard_logs_loudly_on_stale(caplog):
    import logging
    guard = EpochGuard(last_good_epoch=42)
    with caplog.at_level(logging.ERROR, logger="shomescale-ha"):
        guard.consider({"epoch": 41, "peers": []})
    assert any("STALE-EPOCH REFUSAL" in r.getMessage()
               for r in caplog.records)


# -- backoff with jitter ------------------------------------------------------

def test_backoff_capped_and_jittered():
    rng = random.Random(1234)
    for failures in range(1, 12):
        d = backoff_with_jitter(failures, base=5.0, cap=120.0, rng=rng)
        assert 0.5 <= d <= 120.0
    # jitter actually varies
    vals = {backoff_with_jitter(4, 5.0, 120.0, rng=random.Random(s))
            for s in range(20)}
    assert len(vals) > 5


# -- failover manager ---------------------------------------------------------

SERVERS = [{"host": "ctrl1", "port": 10000, "pinned_key": "AAA="},
           {"host": "ctrl2", "port": 10000, "pinned_key": "BBB="}]


def test_failover_rotates_on_failure_with_backoff():
    fm = FailoverManager(SERVERS, rng=random.Random(7))
    assert fm.active_server["host"] == "ctrl1"
    idx, delay = fm.mark_failure()
    assert idx == 1 and fm.active_server["host"] == "ctrl2"
    assert 0.5 <= delay <= 120.0
    idx, _ = fm.mark_failure()
    assert idx == 0  # wraps around


def test_failover_candidate_with_stale_epoch_never_marked_success():
    fm = FailoverManager(SERVERS, guard=EpochGuard(last_good_epoch=4711),
                         rng=random.Random(1))
    accept = fm.mark_success({"epoch": 4700, "peers": ["stale"]})
    assert accept is False
    assert fm.guard.last_good_epoch == 4711


def test_failover_auth_gate_blocks_candidate_even_with_good_epoch():
    fm = FailoverManager(SERVERS, guard=EpochGuard(last_good_epoch=100),
                         auth_ok=lambda server, resp: False,
                         rng=random.Random(1))
    assert fm.mark_success({"epoch": 101}) is False
    fm2 = FailoverManager(SERVERS, guard=EpochGuard(last_good_epoch=100),
                          auth_ok=lambda server, resp: True,
                          rng=random.Random(1))
    assert fm2.mark_success({"epoch": 101}) is True
    assert fm2.guard.last_good_epoch == 101


def test_servers_from_config_legacy_and_new():
    legacy = servers_from_config({"server_host": "h", "server_port": 123})
    assert legacy == [{"host": "h", "port": 123}]
    new = servers_from_config({"servers": SERVERS})
    assert [s["host"] for s in new] == ["ctrl1", "ctrl2"]


# -- last-good peer cache on disk ---------------------------------------------

PEERS = [{"name": "a", "uuid": "u-a", "internal_ip": "100.64.0.1"},
         {"name": "b", "uuid": "u-b", "internal_ip": "100.64.0.2"}]


def test_peer_cache_roundtrip(tmp_path):
    p = str(tmp_path / "peers_cache.json")
    save_peer_cache(p, PEERS, epoch=4711)
    data = load_peer_cache(p)
    assert data["peers"] == PEERS
    assert data["epoch"] == 4711
    assert oct(os.stat(p).st_mode & 0o777) == "0o600"


def test_peer_cache_corrupt_or_tampered_ignored(tmp_path):
    p = str(tmp_path / "peers_cache.json")
    save_peer_cache(p, PEERS, epoch=5)
    # tamper: flip an IP without fixing the digest
    data = json.loads(open(p).read())
    data["peers"][0]["internal_ip"] = "100.64.0.99"
    open(p, "w").write(json.dumps(data))
    assert load_peer_cache(p) is None
    # garbage file
    open(p, "w").write("not json {{{")
    assert load_peer_cache(p) is None
    # absent
    assert load_peer_cache(str(tmp_path / "nope.json")) is None


def test_control_plane_outage_keeps_mesh_state(tmp_path):
    """5-min outage model: cache written at epoch N still loads and DNS
    materialises after the process 'restarts'; nothing was torn down."""
    from client_dns import peer_hosts_lines
    p = str(tmp_path / "peers_cache.json")
    save_peer_cache(p, PEERS, epoch=77)
    # ... control plane goes down; daemon restarts ...
    cached = load_peer_cache(p)
    assert cached and len(cached["peers"]) == 2
    lines = peer_hosts_lines(cached["peers"])
    assert any("100.64.0.1 a.shomescale" in ln for ln in lines)
