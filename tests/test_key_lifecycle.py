"""R2.5 key lifecycle: expiry, client-driven rotation, grace, extend.

Required coverage (card t_2e23ad0f item 7):
  * an expired key sees an EMPTY netmap (KEY-04: [] not a subset)
  * an expired node CANNOT fetch peer public keys / its own credentials
  * peers drop the expired node within ONE epoch bump
  * rotate requires BOTH proofs (old node key + device signature)
  * a tampered new_node_pub (signed-over value changed) is rejected
  * the rotation grace window expires (AUTH_GRACE_SECONDS)
  * tagged devices default to expiry-disabled
  * an admin extension restores connectivity
  * audit events present for every transition
  * clock-skew tolerance +/-300 s on the expiry verdict

Clock handling follows the QA-H F6 contract: lifecycle math uses ONLY an
injected clock (``store.set_clock`` / ``KeyEngine(clock=...)``); the
suite never sleeps on wall time.
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_identity as ident
import shomescale_lifecycle as lifecycle
from shomescale_store import PeersStore
from shomescale_rotation import KeyEngine
from shomescale_auth import AUTH_GRACE_SECONDS, authed_request

from tests.test_auth import ServerHarness

from tests.test_identity_v2 import (client_keys, enroll_fields,
                                    register_v2, rotate_v2)

EP = "203.0.113.7:51820"
DAY = lifecycle.DAY_SECONDS


class FakeClock:
    """F6-style injected clock: explicit t0, explicit advance."""

    def __init__(self, t0=1_000_000.0):
        self.t = float(t0)

    def now(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


def make_store(tmp_path, clock=None):
    base = tmp_path / "server"
    base.mkdir(parents=True, exist_ok=True)
    store = PeersStore(str(base / "peers.json"))
    if clock is not None:
        store.set_clock(clock.now)
    return store


def make_clocked_store(tmp_path):
    clock = FakeClock()
    return make_store(tmp_path, clock), clock


# ---------------------------------------------------------------------------
# 1. KeyEngine expiry policy (KEY-03 contract, injected clock only)
# ---------------------------------------------------------------------------

def test_keyengine_expiry_defaults_bounds_and_extend(tmp_path):
    clock = FakeClock(t0=1_000_000.0)
    ke = KeyEngine(str(tmp_path), clock=clock.now)

    ke.create_keypair("u-node")
    entry = ke.keystore["u-node"]
    # 180d from the INJECTED clock (a system-clock leak would show ~1.7e9)
    assert entry["expires_at"] == clock.now() + 180 * DAY

    # config bound 1..180
    import pytest
    with pytest.raises(ValueError):
        ke.create_keypair("u-zero", key_expiry_days=0)
    with pytest.raises(ValueError):
        ke.create_keypair("u-over", key_expiry_days=181)
    ke.create_keypair("u-ok", key_expiry_days=90)
    assert ke.keystore["u-ok"]["expires_at"] == clock.now() + 90 * DAY

    # tagged devices: expiry DISABLED by default (R2 7.5)
    ke.create_keypair("u-tagged", tagged=True)
    assert ke.keystore["u-tagged"].get("expires_at") is None
    assert ke.keystore["u-tagged"]["expiry_disabled"] is True

    # explicit days override the tagged default
    ke.create_keypair("u-tagged-override", tagged=True, key_expiry_days=30)
    assert ke.keystore["u-tagged-override"]["expires_at"] == \
        clock.now() + 30 * DAY

    # admin rescue: extend 30 min (from the current expiry, not from now,
    # because the key has not expired yet)
    before = ke.keystore["u-node"]["expires_at"]
    new_exp = ke.extend("u-node", minutes=30)
    assert new_exp == before + 30 * 60
    # extending a disabled key is a no-op rejection
    assert ke.extend("u-tagged", minutes=30) is None

    # rotation stamps a FRESH lifetime from the stored policy
    clock.advance(10 * DAY)
    ke.rotate("u-ok")
    assert ke.keystore["u-ok"]["expires_at"] == clock.now() + 90 * DAY
    assert ke.keystore["u-ok"]["grace_until"] == \
        clock.now() + AUTH_GRACE_SECONDS


def test_clock_skew_tolerance_300s(tmp_path):
    store, clock = make_clocked_store(tmp_path)
    ok, resp = store.register("edge", "A" * 42 + "==", "127.0.0.1:40001",
                              key_expiry_days=1)
    assert ok, resp
    uid = resp["uuid"]
    peer_store_name = "watcher"
    store.register(peer_store_name, "B" * 42 + "==", "127.0.0.1:40002")

    # exactly at expires_at + 299 s: still VALID (skew tolerance)
    clock.advance(DAY + 299)
    assert store.get_peers(source_uuid=uid) != []
    assert store.get_status()["key_expired"] == 0

    # +301 s past expiry: expired
    clock.advance(2)
    assert store.get_peers(source_uuid=uid) == []
    assert store.get_status()["key_expired"] == 1


# ---------------------------------------------------------------------------
# 2. Expiry enforcement: empty netmap, no key fetch, one-epoch propagation
# ---------------------------------------------------------------------------

def test_expired_key_sees_empty_netmap_and_cannot_fetch_keys(tmp_path):
    """ACCEPTANCE: an expired node cannot fetch peer public keys."""
    store, clock = make_clocked_store(tmp_path)
    store.register("witness", "C" * 42 + "==", "127.0.0.1:40010")
    ok, resp = store.register("pi2", "D" * 42 + "==", "127.0.0.1:40011",
                              key_expiry_days=90)
    uid = resp["uuid"]

    # pre-expiry baseline: normal netmap
    assert store.get_peers(source_uuid=uid) != []

    clock.advance(91 * DAY)

    # (1) the expired node's own fetch: EMPTY netmap ([] not None,
    #     not a filtered subset — KEY-04)
    assert store.get_peers(source_uuid=uid) == []
    # (2) it cannot fetch ANY key material (own keypair/peer pubkeys)
    assert store.get_peer_keys(uid) is None
    # (3) its DNS record disappears too
    assert "pi2" not in store.get_dns_records()


def test_peers_drop_expired_node_within_one_epoch(tmp_path):
    store, clock = make_clocked_store(tmp_path)
    ok, a = store.register("router", "E" * 42 + "==", "127.0.0.1:40020")
    ok, b = store.register("nas", "F" * 42 + "==", "127.0.0.1:40021",
                           key_expiry_days=90)
    uid_b = b["uuid"]

    epoch_before = store.policy_epoch
    seq_before = store.netmap_seq
    assert any(p["uuid"] == uid_b
               for p in store.get_peers(source_name="router"))

    clock.advance(91 * DAY)

    view = store.get_peers(source_name="router")
    assert all(p["uuid"] != uid_b for p in view), \
        "peers' next map still carries the expired node"
    # exactly ONE epoch bump for the transition, no re-bump on later polls
    assert store.policy_epoch == epoch_before + 1
    store.get_peers(source_name="router")
    store.get_status()
    assert store.policy_epoch == epoch_before + 1
    assert store.get_status()["netmap_seq"] == seq_before + 1


# ---------------------------------------------------------------------------
# 3. Tagged default + survival rule + extend restores connectivity
# ---------------------------------------------------------------------------

def test_tagged_device_defaults_to_expiry_disabled(tmp_path):
    store, clock = make_clocked_store(tmp_path)
    client = client_keys(tmp_path, "tagged")
    msg, sig = enroll_fields(client, "pvellm1")
    ok, resp = store.register_v2("pvellm1",
                                 client["device_pub"], client["node_pub"],
                                 EP, enroll_msg=msg, device_sig=sig,
                                 tags=["tag:inference"])
    assert ok, resp
    uid = resp["uuid"]
    expires_at, disabled, _rot, _grace = store.keys.expiry_info(uid)
    assert disabled is True and expires_at is None
    # device record mirrors the lifecycle (non-binding fields)
    rec = store.devices.get(uid)
    assert rec["expiry_disabled"] is True
    assert rec["key_expires_at"] is None
    assert "expiry_disabled" in [e["event"] for e in store.audit.events()]

    # explicit key_expiry_days OVERRIDES the tagged default
    client2 = client_keys(tmp_path, "tagged2")
    msg2, sig2 = enroll_fields(client2, "pvellm2")
    ok, resp2 = store.register_v2("pvellm2", client2["device_pub"],
                                  client2["node_pub"], EP,
                                  enroll_msg=msg2, device_sig=sig2,
                                  tags=["tag:inference"],
                                  key_expiry_days=30)
    assert ok, resp2
    expires2, disabled2, _, _ = store.keys.expiry_info(resp2["uuid"])
    assert disabled2 is False
    assert expires2 == clock.now() + 30 * DAY


def test_expired_device_cannot_recover_via_reenroll(tmp_path):
    """Survival rule: enroll proves ONLY the device key, so an expired
    device must rotate (both keys) or be extended — never silently
    re-enroll its way back."""
    store, clock = make_clocked_store(tmp_path)
    client = client_keys(tmp_path, "dead")
    resp = register_v2(store, "pv-router", client)
    uid = resp["uuid"]

    clock.advance(181 * DAY)
    assert store.is_key_expired(uid)

    fresh_node_priv = ident.new_node_key()
    fresh_pub = ident.node_pub_for(fresh_node_priv)
    msg, sig = ident.sign_enroll(client["device_seed"], client["device_pub"],
                                 fresh_pub, "pv-router")
    ok, denied = store.register_v2("pv-router", client["device_pub"],
                                   fresh_pub, EP, enroll_msg=msg,
                                   device_sig=sig)
    assert not ok
    assert denied.get("code") == "key_expired"
    assert denied.get("key_expired") is True


def test_admin_extension_restores_connectivity(tmp_path):
    store, clock = make_clocked_store(tmp_path)
    store.register("witness", "A1" * 16 + "==", "127.0.0.1:40030")
    ok, r = store.register("subway", "B2" * 16 + "==", "127.0.0.1:40031",
                           key_expiry_days=90)
    uid = r["uuid"]

    clock.advance(91 * DAY)
    assert store.get_peers(source_name="witness") == []  # dropped

    ok, resp = store.extend_key("subway", minutes=30)
    assert ok, resp
    assert resp["extended_minutes"] == 30

    # connectivity restored on the very next maps (one epoch bump)
    names = [p["name"] for p in store.get_peers(source_name="witness")]
    assert "subway" in names
    assert store.get_peers(source_uuid=uid) != []
    assert store.get_status()["key_expired"] == 0

    # audit trail proves the transition
    events = [e["event"] for e in store.audit.events()]
    assert "node_key_expired" in events
    assert "node_key_extended" in events


# ---------------------------------------------------------------------------
# 4. Wire-level: expired authenticates but confined; rotate re-auths
# ---------------------------------------------------------------------------

def _harness_clocked():
    srv = ServerHarness()
    clock = FakeClock()
    srv.store.set_clock(clock.now)
    return srv, clock


def _wire_register_v2(srv, name, client, key_expiry_days=None):
    msg, sig = enroll_fields(client, name)
    req = {"action": "register", "name": name, "port": 51820,
           "device_pub": client["device_pub"],
           "node_pub": client["node_pub"],
           "enroll": msg, "device_sig": sig}
    if key_expiry_days is not None:
        req["key_expiry_days"] = key_expiry_days
    resp = srv.raw(req)
    assert resp["status"] == "ok", resp
    return resp


def test_expired_node_authenticates_but_is_confined(tmp_path):
    srv, clock = _harness_clocked()
    try:
        victim = client_keys(tmp_path, "victim")
        resp = _wire_register_v2(srv, "edge1", victim, key_expiry_days=90)
        uid = resp["uuid"]
        peer = client_keys(tmp_path, "peer")
        _wire_register_v2(srv, "edge2", peer)

        clock.advance(91 * DAY)

        # PoP still verifies (TLS+PoP authenticates), but the node is
        # confined: hello and get_peers are refused with key_expired,
        # and NO payload (no peers, no pubkeys, no keys) is returned.
        r = srv.peer({"action": "hello", "uuid": uid, "port": 51820},
                     uid, victim["node_priv"])
        assert r.get("code") == "key_expired", r
        assert r.get("key_expired") is True
        assert "peers" not in json.dumps(r) and "pubkey" not in json.dumps(r)

        r = srv.peer({"action": "get_peers"}, uid, victim["node_priv"])
        assert r.get("code") == "key_expired", r
        assert "peers" not in r or r.get("peers") in (None, [])

        r = srv.peer({"action": "get_keys", "uuid": uid}, uid,
                     victim["node_priv"])
        assert r.get("status") == "error"
        assert r.get("code") == "key_expired"
        assert "keys" not in r

        # The peer's wire-level map dropped the expired node.
        r = authed_request(
            "127.0.0.1", srv.port, {"action": "get_peers"},
            peer={"uuid": _wire_lookup(srv, "edge2"),
                  "privkey": peer["node_priv"]})
        assert r["status"] == "ok"
        assert all(p["name"] != "edge1" for p in r["peers"])
        assert r["epoch"] >= 1
    finally:
        srv.stop()


def _wire_lookup(srv, name):
    for uid, info in srv.store.peers.items():
        if info.get("name") == name:
            return uid
    raise KeyError(name)


def test_expired_client_rotates_to_reauth_end_to_end(tmp_path):
    """The sanctioned self-recovery: expired key authenticates, both
    proofs rotate the node key, full connectivity returns."""
    from client_daemon import v2_key_sync
    srv, clock = _harness_clocked()
    try:
        client = client_keys(tmp_path, "rot")
        resp = _wire_register_v2(srv, "pi-a", client, key_expiry_days=90)
        uid = resp["uuid"]
        other = client_keys(tmp_path, "rot2")
        _wire_register_v2(srv, "pi-b", other)

        clock.advance(91 * DAY)
        assert srv.store.is_key_expired(uid)

        config = {"uuid": uid, "name": "pi-a", "pubkey": client["node_pub"],
                  "key_generation": 1, "internal_ip": resp["internal_ip"],
                  "listen_port": 51820, "key_schema": 2}
        config_file = os.path.join(client["dir"], "config.json")
        with open(config_file, "w") as f:
            json.dump(config, f)
        peer_auth = {"uuid": uid, "privkey": client["node_priv"]}

        # the daemon's exact recovery call
        assert v2_key_sync("127.0.0.1", srv.port, config, config_file,
                           peer_auth) is True

        # re-authenticated: heartbeats and netmaps work again
        r = authed_request("127.0.0.1", srv.port,
                           {"action": "hello", "uuid": uid, "port": 51820},
                           peer=peer_auth)
        assert r["status"] == "ok", r
        r = authed_request("127.0.0.1", srv.port, {"action": "get_peers"},
                           peer=peer_auth)
        assert r["status"] == "ok" and any(p["name"] == "pi-b"
                                           for p in r["peers"])
        assert not srv.store.is_key_expired(uid)
        events = [e["event"] for e in srv.store.audit.events()]
        assert "node_key_rotated" in events
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# 5. Rotation proof requirements + tamper rejection + grace expiry
# ---------------------------------------------------------------------------

def test_rotate_requires_both_proofs_wire(tmp_path):
    srv, _clock = _harness_clocked()
    try:
        client = client_keys(tmp_path, "both")
        resp = _wire_register_v2(srv, "twoproof", client)
        uid = resp["uuid"]
        new_priv = ident.new_node_key()
        new_pub = ident.node_pub_for(new_priv)

        def proof_fields(server_nonce):
            m, s = ident.sign_rotate(client["device_seed"], uid,
                                     client["node_pub"], new_pub,
                                     server_nonce)
            return {"new_node_pub": new_pub, "rotate": m, "device_sig": s}

        # WRONG device key -> second proof fails even though the node
        # key proof passed: rotation refused, binding unchanged.
        bogus_dir = client_keys(tmp_path, "attacker")
        def bad_fields(server_nonce):
            m, s = ident.sign_rotate(bogus_dir["device_seed"], uid,
                                     client["node_pub"], new_pub,
                                     server_nonce)
            return {"new_node_pub": new_pub, "rotate": m, "device_sig": s}
        r = authed_request("127.0.0.1", srv.port,
                           {"action": "rotate", "uuid": uid},
                           peer={"uuid": uid, "privkey": client["node_priv"]},
                           proof_fields=bad_fields)
        assert r.get("status") != "ok"
        assert srv.store.peers[uid]["pubkey"] == client["node_pub"]

        # NO device proof at all -> refused.
        r = authed_request("127.0.0.1", srv.port,
                           {"action": "rotate", "uuid": uid},
                           peer={"uuid": uid, "privkey": client["node_priv"]})
        assert r.get("status") != "ok"

        # a peer that lacks the CURRENT node key never reaches rotate.
        r = authed_request("127.0.0.1", srv.port,
                           {"action": "rotate", "uuid": uid},
                           peer={"uuid": uid, "privkey": ident.new_node_key()},
                           proof_fields=proof_fields)
        assert r.get("code") in ("invalid_proof", "auth_required")

        # BOTH proofs -> accepted.
        r = authed_request("127.0.0.1", srv.port,
                           {"action": "rotate", "uuid": uid},
                           peer={"uuid": uid, "privkey": client["node_priv"]},
                           proof_fields=proof_fields)
        assert r["status"] == "ok", r
        assert r["key_generation"] == 2
    finally:
        srv.stop()


def test_tampered_new_node_key_rejected(tmp_path):
    """Swap new_node_pub AFTER the device signature was produced: the
    store re-derives the expected message and refuses the mismatch."""
    store, _clock = make_clocked_store(tmp_path)
    client = client_keys(tmp_path, "tamper")
    resp = register_v2(store, "tam", client)
    uid = resp["uuid"]

    honest_new = ident.node_pub_for(ident.new_node_key())
    evil_new = ident.node_pub_for(ident.new_node_key())
    msg, sig = ident.sign_rotate(client["device_seed"], uid,
                                 client["node_pub"], honest_new, "n1")
    ok, out = store.rotate_node(uid, evil_new, rotate_msg=msg,
                                device_sig=sig,
                                device_pub=client["device_pub"])
    assert not ok and out.get("code") == "bad_request"
    # garbage key material still validated
    ok, out = store.rotate_node(uid, "not-a-key", rotate_msg=msg,
                                device_sig=sig,
                                device_pub=client["device_pub"])
    assert not ok and out.get("code") == "bad_key"
    # honest value goes through
    ok, out = store.rotate_node(uid, honest_new, rotate_msg=msg,
                                device_sig=sig,
                                device_pub=client["device_pub"])
    assert ok, out


def test_rotation_grace_expires(tmp_path):
    """After a rotation the OLD node key may authenticate ONLY get_keys
    inside AUTH_GRACE_SECONDS — then it is cryptographically dead."""
    srv, clock = _harness_clocked()
    try:
        client = client_keys(tmp_path, "grace")
        resp = _wire_register_v2(srv, "graceful", client)
        uid = resp["uuid"]
        new_priv = ident.new_node_key()
        new_pub = ident.node_pub_for(new_priv)

        def proof_fields(server_nonce):
            m, s = ident.sign_rotate(client["device_seed"], uid,
                                     client["node_pub"], new_pub,
                                     server_nonce)
            return {"new_node_pub": new_pub, "rotate": m, "device_sig": s}

        r = authed_request("127.0.0.1", srv.port,
                           {"action": "rotate", "uuid": uid},
                           peer={"uuid": uid, "privkey": client["node_priv"]},
                           proof_fields=proof_fields)
        assert r["status"] == "ok"

        # within the grace window: old key fetches keys (continuity aid)
        r = authed_request("127.0.0.1", srv.port,
                           {"action": "get_keys", "uuid": uid},
                           peer={"uuid": uid, "privkey": client["node_priv"]})
        assert r.get("code") == "rotation_required", r  # v2: no privkey to
        # fetch — but auth SUCCEEDED (not invalid_proof).

        # within grace, old key may NOT do anything else
        r = authed_request("127.0.0.1", srv.port, {"action": "get_peers"},
                           peer={"uuid": uid, "privkey": client["node_priv"]})
        assert r.get("code") == "stale_key"

        # past AUTH_GRACE_SECONDS the old key is dead
        clock.advance(AUTH_GRACE_SECONDS + 1)
        r = authed_request("127.0.0.1", srv.port,
                           {"action": "get_keys", "uuid": uid},
                           peer={"uuid": uid, "privkey": client["node_priv"]})
        assert r.get("code") == "invalid_proof", r

        # the NEW key keeps working
        r = authed_request("127.0.0.1", srv.port, {"action": "get_peers"},
                           peer={"uuid": uid, "privkey": new_priv})
        assert r["status"] == "ok"
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# 6. Audit events for every transition + persistence
# ---------------------------------------------------------------------------

def test_audit_events_present_for_each_transition(tmp_path):
    store, clock = make_clocked_store(tmp_path)
    client = client_keys(tmp_path, "audit")
    resp = register_v2(store, "audited", client, )
    uid = resp["uuid"]

    # rotation
    new_priv = ident.new_node_key()
    new_pub = ident.node_pub_for(new_priv)
    ok, _ = rotate_v2(store, uid, client, client["node_pub"], new_pub,
                      nonce="n1")
    assert ok
    # expiry transition
    clock.advance(181 * DAY)
    store.get_peers(source_name="audited")  # triggers enforcement
    # extend
    store.extend_key(uid, minutes=30)
    # disable
    store.set_key_expiry(uid, disable=True)

    events = [e["event"] for e in store.audit.events()]
    for required in ("node_key_rotated", "node_key_expired",
                     "node_key_extended", "expiry_disabled"):
        assert required in events, (required, events)

    # every event names its device
    for ev in store.audit.events():
        assert ev.get("device_id") == uid

    # JSONL persisted 0600, replayable
    path = os.path.join(os.path.dirname(store.peers_file),
                        lifecycle.AUDIT_FILE)
    assert os.path.exists(path)
    assert os.stat(path).st_mode & 0o777 == 0o600
    with open(path) as f:
        lines = [json.loads(l) for l in f if l.strip()]
    # audit.jsonl is ONE shared trail: the R2.4 enrollment/admin plane
    # appends its own events (device_enrolled, ...) alongside the R2.5
    # lifecycle ones. The replay contract: every lifecycle event is on
    # disk, in order; non-lifecycle writers may only ADD lines.
    # events is already the list of event-name strings captured above.
    lifecycle_names = set(events)
    on_disk = [l["event"] for l in lines if l.get("event")
               in lifecycle_names]
    assert on_disk == events
    assert len(lines) >= len(events)


def test_lifecycle_state_survives_store_restart(tmp_path):
    base = tmp_path / "server"
    base.mkdir(parents=True, exist_ok=True)
    path = str(base / "peers.json")
    store = PeersStore(path)
    ok, r = store.register("stale1", "A3" * 16 + "==", "127.0.0.1:40040")
    uid = r["uuid"]
    # force expiry via the real field (real clock, no injection needed);
    # push past the +/-300 s clock-skew tolerance so the verdict is expiry
    store.keys.keystore[uid]["expires_at"] = (
        time.time() - lifecycle.CLOCK_SKEW_TOLERANCE_SECONDS - 1)
    store.keys._save()
    store.enforce_expiry()
    epoch = store.policy_epoch
    assert epoch >= 1

    store.release_writer_lease()  # S6b: graceful shutdown hands off the lease
    reopened = PeersStore(path)
    assert reopened.policy_epoch == epoch          # epoch never rewinds
    assert reopened.get_status()["key_expired"] == 1
    assert reopened.get_peers(source_uuid=uid) == []


def test_expired_flag_absent_for_never_expired_fields(tmp_path):
    # store-level shape: device record carries the four R2.5 fields
    store, clock = make_clocked_store(tmp_path)
    client = client_keys(tmp_path, "shape")
    resp = register_v2(store, "shaped", client)
    uid = resp["uuid"]
    rec = store.devices.get(uid)
    for field in ("key_expires_at", "expiry_disabled", "last_rotation",
                  "grace_until"):
        assert field in rec, field
    assert rec["key_expires_at"] == clock.now() + 180 * DAY
