"""R2.7 hash-chained configuration audit log (kanban t_44f8f284).

Coverage per card acceptance:
  * chain verify passes on a clean log, fails after mutation of any
    field, a reorder, or a deletion;
  * startup refuses on a broken chain;
  * signed checkpoints catch tail truncation (chain-only blind spot);
  * every action in the catalogue is reachable by a test path;
  * actor is ALWAYS the authenticated identity, never a client string;
  * policy diffs recorded verbatim; a rejected apply records the exact
    reason with policy_version unchanged and the live policy untouched;
  * gate G8: ROUTE_TABLE enumerates the protocol surface and every
    config-class endpoint emits EXACTLY ONE event per call (reads and
    telemetry emit zero);
  * export round-trip is byte-verbatim; retention ARCHIVES, never drops;
  * `server.py audit verify` exits 0 clean / non-zero after a byte edit;
  * the dashboard audit view is read-only and XSS-safe (no innerHTML).

Netflow is NOT part of this card: R4 (t_3d584283) moved flow accounting
to its own subsystem (P8, t_45b8bd65, ADR-0013). test_netflow_absent
guards that no flow-reporting surface crept back in.
"""

import base64
import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_audit as audit_mod
import shomescale_auth as auth
import server as server_mod
import shomescale_web as web_mod
from shomescale_protocol import send_json, recv_json
from shomescale_store import PeersStore

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fake_generate_keypair():
    """Real X25519 keypairs in WireGuard base64 (same as tests/test_auth)."""
    while True:
        priv = bytearray(os.urandom(32))
        priv[0] &= 248
        priv[31] &= 127
        priv[31] |= 64
        priv = bytes(priv)
        pub = auth.x25519_pub(priv)
        if pub != b"\x00" * 32:
            return (base64.b64encode(priv).decode(),
                    base64.b64encode(pub).decode())


def _connect(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(("127.0.0.1", port))
    return s


# ---------------------------------------------------------------------------
# Wire harness (real handle_client + real audit file)
# ---------------------------------------------------------------------------

class AuditHarness:
    def __init__(self, acls_file=None, observer_token="obs-secret"):
        self.tmp = tempfile.TemporaryDirectory()
        base = self.tmp.name
        self.base = base
        self.store = PeersStore(os.path.join(base, "peers.json"), acls_file)
        self.admins = auth.AdminEngine(os.path.join(base, auth.ADMINS_FILE))
        self.limiter = auth.AuthRateLimiter(max_fails=1000, window=60)
        self.audit = audit_mod.AuditLog(
            os.path.join(base, "audit.jsonl"), require_valid=False)
        self.observer_token = observer_token
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(8)
        self.srv.settimeout(2.0)
        self.port = self.srv.getsockname()[1]
        self._stop = threading.Event()

        def loop():
            while not self._stop.is_set():
                try:
                    conn, addr = self.srv.accept()
                except (socket.timeout, OSError):
                    continue
                threading.Thread(
                    target=server_mod.handle_client,
                    args=(conn, addr, self.store, self.admins, self.limiter,
                          self.observer_token),
                    kwargs={"audit": self.audit},
                    daemon=True).start()

        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()

    # -- raw helpers --------------------------------------------------------

    def raw(self, req):
        s = _connect(self.port)
        try:
            send_json(s, req)
            return recv_json(s)
        finally:
            s.close()

    def peer(self, req, uuid, privkey):
        client_nonce = auth.new_nonce()
        r1 = dict(req)
        r1["auth"] = {"method": "wg-keyproof", "uuid": uuid,
                      "client_nonce": client_nonce}
        s = _connect(self.port)
        try:
            send_json(s, r1)
            challenge = recv_json(s)
            if challenge.get("status") != "challenge":
                return challenge
            proof = auth.peer_proof(privkey, challenge["server_pubkey"],
                                    client_nonce, challenge["server_nonce"],
                                    uuid)
            r2 = dict(r1)
            r2["auth"] = dict(r1["auth"])
            r2["auth"].update({"server_nonce": challenge["server_nonce"],
                               "proof": proof})
            send_json(s, r2)
            return recv_json(s)
        finally:
            s.close()

    def admin(self, req, admin_id, secret):
        client_nonce = auth.new_nonce()
        r1 = dict(req)
        r1["auth"] = {"method": "admin-hmac", "admin_id": admin_id,
                      "client_nonce": client_nonce}
        s = _connect(self.port)
        try:
            send_json(s, r1)
            challenge = recv_json(s)
            if challenge.get("status") != "challenge":
                return challenge
            r2 = dict(r1)
            r2["auth"] = dict(r1["auth"])
            r2["auth"].update({
                "server_nonce": challenge["server_nonce"],
                "proof": auth.admin_proof(secret, client_nonce,
                                          challenge["server_nonce"],
                                          admin_id)})
            send_json(s, r2)
            return recv_json(s)
        finally:
            s.close()

    # -- convenience ---------------------------------------------------------

    def enroll_admin(self, name="ops"):
        return self.admins.create(name)

    def register_peer(self, name="node1", enroll_token=None):
        req = {"action": "register", "name": name,
               "pubkey": "", "port": 51820}
        if enroll_token is not None:
            req["enroll_token"] = enroll_token
        resp = self.raw(req)
        return resp  # {"status":"ok","uuid":...,"privkey":...}

    def events(self):
        path = self.audit.path
        if not os.path.exists(path):
            return []
        with open(path) as f:
            return [json.loads(ln) for ln in f if ln.strip()]

    def count(self, action):
        return sum(1 for e in self.events() if e["action"] == action)

    def stop(self):
        self._stop.set()
        self.srv.close()
        self.tmp.cleanup()


@pytest.fixture
def harness(monkeypatch):
    monkeypatch.setattr("shomescale_rotation.generate_keypair",
                        fake_generate_keypair)
    monkeypatch.delenv(auth.ENROLL_TOKEN_ENV, raising=False)
    h = AuditHarness()
    yield h
    h.stop()


@pytest.fixture
def acl_harness(tmp_path, monkeypatch):
    acls = tmp_path / "acls.json"
    acls.write_text('{"groups": {"lab": ["node1"]}}\n')
    monkeypatch.setattr("shomescale_rotation.generate_keypair",
                        fake_generate_keypair)
    monkeypatch.delenv(auth.ENROLL_TOKEN_ENV, raising=False)
    h = AuditHarness(acls_file=str(acls))
    h.acls_path = str(acls)
    yield h
    h.stop()


# ---------------------------------------------------------------------------
# 1. Chain integrity (unit level)
# ---------------------------------------------------------------------------

def _mklog(tmp_path, n=3):
    log = audit_mod.AuditLog(str(tmp_path / "audit.jsonl"),
                             require_valid=False)
    for i in range(n):
        log.append("device_enrolled", audit_mod.Actor.server("cli"),
                   {"type": "device", "id": f"dev{i}"},
                   details={"i": i})
    return log


def test_clean_chain_verifies(tmp_path):
    log = _mklog(tmp_path)
    res = log.verify()
    assert res.ok and res.problems == [] and res.head_seq == 3


@pytest.mark.parametrize("field", [
    "seq", "ts", "action", "actor", "target", "details", "policy_version",
    "prev_hash",
])
def test_mutation_of_any_field_breaks_chain(tmp_path, field):
    log = _mklog(tmp_path)
    lines = open(log.path).read().splitlines()
    rec = json.loads(lines[0])
    if field == "actor":
        rec["actor"] = {"type": "user", "id": "forged"}
    elif field == "target":
        rec["target"] = {"type": "device", "id": "other"}
    elif field == "policy_version":
        rec["policy_version"] = 999
    else:
        rec[field] = "x" if field != "seq" else 77
    open(log.path, "w").write(
        "\n".join([json.dumps(rec, sort_keys=True)] + lines[1:]) + "\n")
    assert not log.verify().ok
    with pytest.raises(audit_mod.ChainBroken):
        audit_mod.AuditLog(log.path)  # refuse to start on broken chain


def test_forged_hash_still_caught_by_chain(tmp_path):
    """Attacker edits a middle record AND rehashes it: the next record's
    prev_hash now points at the OLD hash."""
    log = _mklog(tmp_path)
    lines = open(log.path).read().splitlines()
    rec = json.loads(lines[1])
    rec["details"] = {"i": 999}
    rec.pop("hash")
    rec["hash"] = audit_mod.event_hash(rec)
    open(log.path, "w").write(
        "\n".join([lines[0], json.dumps(rec, sort_keys=True), lines[2]])
        + "\n")
    assert not log.verify().ok


def test_reorder_breaks_chain(tmp_path):
    log = _mklog(tmp_path)
    lines = open(log.path).read().splitlines()
    open(log.path, "w").write(
        "\n".join([lines[0], lines[2], lines[1]]) + "\n")
    assert not log.verify().ok


def test_deletion_breaks_chain(tmp_path):
    log = _mklog(tmp_path)
    lines = open(log.path).read().splitlines()
    open(log.path, "w").write("\n".join([lines[0], lines[2]]) + "\n")
    assert not log.verify().ok


def test_checkpoint_detects_tail_truncation(tmp_path):
    log = _mklog(tmp_path)
    log.checkpoint()
    assert log.verify().ok
    lines = open(log.path).read().splitlines()
    # Classic tamper: chop the newest records off the end. The chain
    # alone cannot see this; the checkpoint can.
    open(log.path, "w").write("\n".join(lines[:2]) + "\n")
    res = log.verify()
    assert not res.ok
    assert any("TRUNCATION" in p for p in res.problems)


def test_checkpoint_detects_head_rewrite(tmp_path):
    log = _mklog(tmp_path)
    log.checkpoint()
    lines = open(log.path).read().splitlines()
    rec = json.loads(lines[2])
    rec["details"] = {"i": 4242}
    rec.pop("hash")
    rec["hash"] = audit_mod.event_hash(rec)
    lines[2] = json.dumps(rec, sort_keys=True)
    open(log.path, "w").write("\n".join(lines) + "\n")
    res = log.verify()
    assert not res.ok


def test_startup_refuses_broken_chain(tmp_path):
    log = _mklog(tmp_path)
    open(log.path, "a").write('{"garbage": true}\n')
    with pytest.raises(audit_mod.ChainBroken):
        audit_mod.AuditLog(log.path)  # server-mode open


# ---------------------------------------------------------------------------
# 2. Catalogue: every action reachable, unknown actions refused
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("action", sorted(audit_mod.ACTION_CATALOG))
def test_every_catalogue_action_is_reachable(tmp_path, action):
    """Each catalogue action appends + chains via the single write API.

    Endpoint coverage for actions with a live protocol surface is proven
    at the wire level by test_config_endpoints_emit_exactly_one; the
    remaining actions belong to future stages (R2.4/R2.5/R2.6/R5) and
    are reachable through this same validated boundary they will call.
    """
    log = audit_mod.AuditLog(str(tmp_path / "audit.jsonl"),
                             require_valid=False)
    ev = log.append(action, audit_mod.Actor.server("test"),
                    {"type": "device", "id": "d1"},
                    details={"reachable_via": "test_audit_catalogue"})
    assert ev["action"] == action
    assert log.verify().ok


def test_unknown_action_refused(tmp_path):
    log = _mklog(tmp_path, n=0)
    with pytest.raises(audit_mod.AuditError):
        log.append("definitely_not_a_real_action",
                   audit_mod.Actor.server("cli"))


def test_raw_string_actor_refused(tmp_path):
    log = _mklog(tmp_path, n=0)
    with pytest.raises(audit_mod.AuditError):
        log.append("revoked", "client-claimed-name")
    with pytest.raises(audit_mod.AuditError):
        log.append("revoked", {"type": "user", "id": "dict-actor"})


def test_actor_type_enum_enforced():
    with pytest.raises(audit_mod.AuditError):
        audit_mod.Actor("guest", "someone")


# ---------------------------------------------------------------------------
# 3. Actor is always the authenticated identity (wire level)
# ---------------------------------------------------------------------------

def test_register_actor_is_enroll_key_not_client_string(harness):
    resp = harness.register_peer("evil-claimed-identity")
    assert resp["status"] == "ok"
    ev = harness.events()[-1]
    assert ev["action"] == "device_enrolled"
    # No enrollment token configured -> the honest bootstrap actor:
    assert ev["actor"] == {"type": "server", "id": "bootstrap-open"}
    # the client-claimed name is recorded as DATA, never promoted to actor
    assert ev["details"]["name"] == "evil-claimed-identity"
    assert "evil-claimed-identity" not in json.dumps(ev["actor"])
    assert ev["target"]["id"] == resp["uuid"]


def test_register_actor_with_enroll_token_is_hashed_handle(harness,
                                                           monkeypatch):
    monkeypatch.setenv(auth.ENROLL_TOKEN_ENV, "super-secret-enroll")
    resp = harness.register_peer("node-t", enroll_token="super-secret-enroll")
    assert resp["status"] == "ok"
    ev = harness.events()[-1]
    assert ev["actor"]["type"] == "authkey"
    assert "super-secret-enroll" not in json.dumps(ev)  # secret never logged


def test_admin_actor_is_verified_credential(harness):
    admin_id, secret = harness.enroll_admin()
    resp = harness.admin({"action": "rotate_keys",
                          "pretend_actor": "root"}, admin_id, secret)
    assert resp["status"] == "ok"
    ev = harness.events()[-1]
    assert ev["action"] == "node_key_rotated"
    assert ev["actor"] == {"type": "user", "id": admin_id}
    assert "pretend_actor" not in json.dumps(ev["actor"])


def test_unauthenticated_calls_emit_nothing(harness):
    # An anonymous caller cannot fabricate audit events: without a
    # verified identity there is nothing to put in `actor`.
    harness.raw({"action": "rotate_keys",
                 "auth": {"method": "admin-hmac", "admin_id": "x",
                          "client_nonce": "y"}})  # fails handshake
    harness.raw({"action": "revoke", "peer": "whoever"})
    harness.raw({"action": "nonsense_action"})
    assert harness.events() == []


def test_client_claimed_uuid_cannot_hijack_events(harness):
    victim = harness.register_peer("victim")
    admin_id, secret = harness.enroll_admin()
    before = len(harness.events())
    # Peer authenticates as `victim` but CLAIMS a different uuid in the
    # payload (get_keys is a read anyway; also prove no event is forged).
    r = harness.peer({"action": "get_keys", "uuid": "not-mine"},
                     victim["uuid"], victim["privkey"])
    assert r.get("status") == "error"
    # revoke targets resolved SERVER-side; claimed fields in the admin
    # request body cannot steer the actor:
    harness.admin({"action": "revoke", "peer": "victim",
                   "actor": "attacker"}, admin_id, secret)
    evs = harness.events()[before:]
    assert len(evs) == 1 and evs[0]["action"] == "revoked"
    assert evs[0]["actor"]["id"] == admin_id
    assert evs[0]["target"]["id"] == victim["uuid"]


# ---------------------------------------------------------------------------
# 4. Policy: verbatim diff, rejection with exact reason + unchanged version
# ---------------------------------------------------------------------------

def test_policy_applied_records_verbatim_diff(acl_harness):
    h = acl_harness
    old_text = open(h.acls_path).read()
    new_text = '{\n  "groups": {"lab": ["node1"], "dmz": ["*"]}\n}\n'
    open(h.acls_path, "w").write(new_text)
    admin_id, secret = h.enroll_admin()
    resp = h.admin({"action": "reload_acls"}, admin_id, secret)
    assert resp["status"] == "ok"
    ev = h.events()[-1]
    assert ev["action"] == "policy_applied"
    assert ev["diff"]["before"] == old_text      # byte-identical
    assert ev["diff"]["after"] == new_text       # comments/whitespace kept
    assert ev["policy_version"] == 2             # v1 initial load, v2 applied
    assert ev["policy_hash"]


def test_policy_rejected_exact_reason_version_unchanged(acl_harness):
    h = acl_harness
    admin_id, secret = h.enroll_admin()
    # baseline: one applied version exists (initial file loaded as v1)
    assert h.store.acls.version == 1
    live_rules_before = list(h.store.acls.rules)
    live_text_before = h.store.acls.current_text()
    bad = '{"groups": [1, 2, 3]}'
    open(h.acls_path, "w").write(bad)
    resp = h.admin({"action": "reload_acls"}, admin_id, secret)
    assert resp["status"] == "error"
    assert resp["code"] == "policy_rejected"
    ev = h.events()[-1]
    assert ev["action"] == "policy_rejected"
    # exact rejection reason (acceptance criterion)
    assert ev["details"]["reason"] == "acls.json has invalid structure"
    assert ev["details"]["reason"] == resp["msg"]
    # policy_version UNCHANGED
    assert ev["policy_version"] == 1
    assert h.store.acls.version == 1
    # live policy not mutated by the rejected candidate
    assert h.store.acls.rules == live_rules_before
    assert h.store.acls.current_text() == live_text_before


def test_policy_rejected_invalid_json_reason(acl_harness):
    h = acl_harness
    admin_id, secret = h.enroll_admin()
    open(h.acls_path, "w").write("{not json")
    resp = h.admin({"action": "reload_acls"}, admin_id, secret)
    assert resp["status"] == "error"
    ev = h.events()[-1]
    assert ev["action"] == "policy_rejected"
    assert ev["details"]["reason"].startswith("invalid JSON")
    assert h.store.acls.version == 1


# ---------------------------------------------------------------------------
# 5. Gate G8: ROUTE_TABLE enumeration + exactly-one-event per endpoint
# ---------------------------------------------------------------------------

def test_route_table_covers_the_whole_protocol_surface():
    dispatchable = (set(auth.PEER_ACTIONS) | set(auth.ADMIN_ACTIONS)
                    | {"register", "report_observed"})
    assert dispatchable == set(server_mod.ROUTE_TABLE), (
        "a protocol action is missing a G8 audit classification")
    for action, spec in server_mod.ROUTE_TABLE.items():
        assert spec["class"] in ("config", "read", "telemetry"), action
        if spec["class"] == "config":
            assert spec["audit"], f"config action {action} has no audit action"


def test_config_audit_names_are_in_the_action_catalog():
    """t_52940d6f: a ROUTE_TABLE audit name missing from ACTION_CATALOG is
    not cosmetic — AuditLog.append refuses it and _emit_audit degrades the
    lost evidence to a CRITICAL log line (the train shipped 14 such names).
    Every CONFIG-class audit name must be a real, appendable chain event.

    Carve-out: the P5 API plane (api_token_*/oauth_client_*/webhook_*) is
    audited on its OWN hash chain (shomescale_api.AuditChain ->
    api_audit.jsonl); double-emitting onto the main chain would corrupt
    per-chain sequence verification (documented in ROUTE_TABLE).
    """
    api_plane = {a for a in server_mod.ROUTE_TABLE
                 if a.startswith(("api_token_", "oauth_client_",
                                  "webhook_"))}
    assert api_plane, "API-plane carve-out went stale — re-check design"
    for action, spec in server_mod.ROUTE_TABLE.items():
        if action in api_plane:
            continue
        names = spec["audit"]
        if names is None:
            continue
        if isinstance(names, str):
            names = (names,)
        for name in names:
            assert name in audit_mod.ACTION_CATALOG, (
                f"CONFIG action {action} emits '{name}' which is not in "
                "ACTION_CATALOG — its chain evidence would be silently "
                "dropped (t_52940d6f regression)")


def _make_online_router(h, name="router1", cidr="10.77.0.0/24"):
    peer = h.register_peer(name)
    uid, priv = peer["uuid"], peer["privkey"]
    r = h.peer({"action": "hello", "port": 51820,
                "advertised_routes": [cidr]}, uid, priv)
    assert r.get("status") == "ok"
    return uid, cidr


def test_config_endpoints_emit_exactly_one(harness):
    h = harness
    admin_id, secret = h.enroll_admin()

    calls = []

    def expect(action, fn, expected_audit, expected_count=1):
        before = len(h.events())
        fn()
        got = [e for e in h.events()[before:] if e["action"] == expected_audit]
        assert len(got) == expected_count, (
            f"{action}: expected {expected_count} '{expected_audit}' "
            f"event(s), got {got}")
        non_mut = [e for e in h.events()[before:]
                   if e["action"] not in (expected_audit,)]
        assert not non_mut, f"{action}: unexpected extra events {non_mut}"

    calls.append(("register",
                  lambda: expect("register",
                                 lambda: h.register_peer("g8a"),
                                 "device_enrolled")))
    calls.append(("rotate_keys",
                  lambda: expect("rotate_keys",
                                 lambda: h.admin({"action": "rotate_keys"},
                                                 admin_id, secret),
                                 "node_key_rotated")))
    # a FAILED config call is still exactly one event (evidence of intent)
    calls.append(("revoke-unknown",
                  lambda: expect("revoke-bad",
                                 lambda: h.admin({"action": "revoke",
                                                  "peer": "ghost"},
                                                 admin_id, secret),
                                 "revoked")))

    for _, c in calls:
        c()

    # revoke happy path + unrevoke
    h.register_peer("g8b")
    expect("revoke", lambda: h.admin({"action": "revoke", "peer": "g8b"},
                                     admin_id, secret), "revoked")
    expect("unrevoke", lambda: h.admin({"action": "unrevoke", "peer": "g8b"},
                                       admin_id, secret), "unrevoked")

    # route approval lifecycle
    uid, cidr = _make_online_router(h)
    expect("approve_route",
           lambda: h.admin({"action": "approve_route", "uuid": uid,
                            "cidr": cidr, "mode": "nat"},
                           admin_id, secret), "route_approved")
    expect("revoke_route",
           lambda: h.admin({"action": "revoke_route", "uuid": uid,
                            "cidr": cidr}, admin_id, secret), "route_revoked")

    # ---- t_52940d6f: peer-owned CONFIG paths --------------------------
    # logout / lock_aum_publish / nodekey_sig_publish were ROUTE_TABLE
    # CONFIG but their owning paths emitted nothing. A REFUSED publish is
    # still exactly one event (evidence of intent), same rule as
    # revoke-unknown above.
    peer = h.register_peer("g8c")
    cuid, priv = peer["uuid"], peer["privkey"]
    expect("lock_aum_publish (refused AUM)",
           lambda: h.peer({"action": "lock_aum_publish", "aum": "!!!"},
                          cuid, priv),
           "lock_aum_published")
    expect("nodekey_sig_publish (refused subject)",
           lambda: h.peer({"action": "nodekey_sig_publish",
                           "node_pub": "nope", "tlpub": "t", "sig": "s"},
                          cuid, priv),
           "nodekey_sig_published")
    before = len(h.events())
    r = h.peer({"action": "logout"}, cuid, priv)
    assert r["status"] == "ok"
    got = [e for e in h.events()[before:]
           if e["action"] == "device_logged_out"]
    assert len(got) == 1
    assert got[0]["actor"] == {"type": "device", "id": cuid}, \
        "logout actor must be the AUTHENTICATED uuid"
    assert not [e for e in h.events()[before:]
                if e["action"] != "device_logged_out"]


def test_read_and_telemetry_endpoints_emit_nothing(harness):
    h = harness
    admin_id, secret = h.enroll_admin()
    peer = h.register_peer("tele1")
    uid, priv = peer["uuid"], peer["privkey"]
    # tele2's ENROLLMENT is a config change (device_enrolled is correct
    # for it) — register it BEFORE the window so the window proves only
    # that reads/telemetry/advertise emit nothing.
    peer2 = h.register_peer("tele2")
    before = len(h.events())
    assert h.peer({"action": "hello", "port": 51820}, uid, priv)["status"] \
        == "ok"
    h.peer({"action": "get_peers"}, uid, priv)
    h.peer({"action": "get_keys", "uuid": uid}, uid, priv)
    h.peer({"action": "report_path", "paths": {}}, uid, priv)
    # R2.6 lock since-read ships public chain material — READ, never a
    # chain event (its CONFIG siblings publish do emit; t_52940d6f)
    assert h.peer({"action": "lock_aum_since"}, uid, priv)["status"] == "ok"
    h.admin({"action": "get_status"}, admin_id, secret)
    h.admin({"action": "list_routes"}, admin_id, secret)
    # observer telemetry with the right internal token: still no event
    h.raw({"action": "report_observed", "observer_token": "obs-secret",
           "observations": []})
    # heartbeat carrying an advertisement: the ADVERTISE itself is not
    # a config change (the audited change is the admin approval)
    h.peer({"action": "hello", "port": 51820,
            "advertised_routes": ["10.77.0.0/24"]},
           peer2["uuid"], peer2["privkey"])
    assert h.events()[before:] == [], "read/telemetry actions must not audit"
    # and the chain is still intact after all of this
    assert h.audit.verify().ok


def test_lock_aum_since_relayless_backend_emits_nothing(tmp_path, caplog):
    """Review-D1 (D-1) regression. PgStore HA fronts carry no `lock_relay`,
    so every peer polling `lock_aum_since` takes the not_supported branch.
    That branch used to fall into the publish emit block with
    ROUTE_TABLE["lock_aum_since"]["audit"] == None: AuditLog.append
    raised AuditError and _emit_audit logged a CRITICAL + traceback on
    EVERY request (authenticated log amplification + pollution of the
    audit-integrity alarm channel). Pin: a not_supported READ emits ZERO
    chain events and logs nothing on the CRITICAL audit channel."""
    import logging

    import server as server_mod

    audit = audit_mod.AuditLog(str(tmp_path / "audit.jsonl"))

    class NoRelay:  # the PgStore-HA shape: no lock_relay attribute
        pass

    with caplog.at_level(logging.CRITICAL):
        resp = server_mod._dispatch_peer(
            "lock_aum_since", {}, {"uuid": "n1"}, ("1.2.3.4", 9),
            NoRelay(), audit)
    assert resp["status"] == "error"
    assert resp["code"] == "not_supported"
    assert audit.iter_events() == [], \
        "not_supported READ must not touch the audit chain"
    assert audit.verify().ok
    bad = [r for r in caplog.records if "AUDIT APPEND FAILED" in r.getMessage()]
    assert not bad, \
        f"not_supported READ must stay silent on the audit alarm channel: {bad}"


# ---------------------------------------------------------------------------
# 5c. Sidecar anchoring (t_52940d6f): lifecycle-events.jsonl and
#     policy-events.jsonl are RAW trails that must never share
#     audit.jsonl; the chain covers them via `sidecar_anchored` events
#     (one per appended line + a whole-file baseline at wire time).
# ---------------------------------------------------------------------------

def _sha256(b: bytes) -> str:
    import hashlib
    return hashlib.sha256(b).hexdigest()


def _sidecar_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [ln.rstrip("\n") for ln in f if ln.strip()]


def test_unwired_sidecars_emit_no_chain_events(harness):
    """Store-level use (no server wiring) behaves EXACTLY as before:
    sidecar lines land, chain stays empty."""
    h = harness
    before = len(h.events())
    h.store.audit.emit("node_key_rotated", device_id="x")
    h.store.append_audit_event("policy_applied", diff="y")
    assert h.events()[before:] == []
    assert h.audit.verify().ok


def test_sidecar_anchor_exactly_once_per_line(harness):
    h = harness
    server_mod.wire_sidecar_anchors(h.store, h.audit)
    before = len(h.events())
    h.store.audit.emit("node_key_extended", device_id="u1")
    h.store.audit.emit("node_key_extended", device_id="u2")
    anchors = [e for e in h.events()[before:]
               if e["action"] == "sidecar_anchored"]
    assert [a["details"]["seq"] for a in anchors] == [1, 2]
    lines = _sidecar_lines(os.path.join(h.base, "lifecycle-events.jsonl"))
    assert len(lines) == 2
    for a, line in zip(anchors, lines):
        assert a["details"]["sha256"] == _sha256(line.encode("utf-8"))
        assert a["details"]["event"] == "node_key_extended"
        assert a["details"]["sidecar"] == "lifecycle-events.jsonl"
        assert a["actor"] == {"type": "server", "id": "sidecar-anchor"}
    # the anchor must not corrupt the chain or double-count
    assert h.count("sidecar_anchored") == 2
    assert h.audit.verify().ok


def test_sidecar_anchor_covers_real_revoke_lifecycle_line(harness):
    """A wire-driven admin revoke leaves BOTH chain evidence (revoked) and
    a raw lifecycle sidecar line — and the sidecar line gets its own
    anchor, byte-identical, in the same chain."""
    h = harness
    server_mod.wire_sidecar_anchors(h.store, h.audit)
    admin_id, secret = h.enroll_admin()
    h.register_peer("anch1")
    before = len(h.events())
    r = h.admin({"action": "revoke", "peer": "anch1"}, admin_id, secret)
    assert r["status"] == "ok"
    new = h.events()[before:]
    revoked = [e for e in new if e["action"] == "revoked"]
    anchors = [e for e in new if e["action"] == "sidecar_anchored"]
    assert len(revoked) == 1
    lines = _sidecar_lines(os.path.join(h.base, "lifecycle-events.jsonl"))
    assert lines, "revoke must still write its raw lifecycle line"
    assert len(anchors) == 1
    assert anchors[0]["details"]["sha256"] == _sha256(
        lines[-1].encode("utf-8"))
    assert anchors[0]["details"]["event"] == "peer_revoked"
    assert h.audit.verify().ok


def test_sidecar_baseline_anchor_covers_preexisting_lines(harness):
    """History that predates the wiring is covered once, whole-file, and
    per-line seqs continue the sidecar's own line numbering."""
    h = harness
    h.store.audit.emit("node_key_rotated", device_id="old")
    h.store.audit.emit("node_key_rotated", device_id="older")
    raw = open(os.path.join(h.base, "lifecycle-events.jsonl"), "rb").read()
    before = len(h.events())
    server_mod.wire_sidecar_anchors(h.store, h.audit)
    evs = h.events()[before:]
    assert [e["action"] for e in evs] == ["sidecar_anchored"]
    det = evs[0]["details"]
    assert det["scope"] == "file" and det["lines"] == 2
    assert det["sha256"] == _sha256(raw)
    b2 = len(h.events())
    h.store.audit.emit("node_key_rotated", device_id="new")
    anchors = [e for e in h.events()[b2:]
               if e["action"] == "sidecar_anchored"]
    assert len(anchors) == 1
    assert anchors[0]["details"]["seq"] == 3
    assert h.audit.verify().ok


def test_ha_store_readoption_wires_sidecar_anchors(harness):
    """Review-D2: a store adopted by the HA reconnect probe MUST be
    anchored at adoption (degraded start misses the startup wiring), and
    re-adoption must be idempotent: no duplicate baseline anchor, no
    per-line seq reset."""
    h = harness
    # Sidecar history that predates adoption (written before the failover).
    h.store.audit.emit("node_key_rotated", device_id="pre-adoption")
    assert h.count("sidecar_anchored") == 0

    # Degraded start: there is no store to wire into (silent no-op).
    server_mod.wire_sidecar_anchors(None, h.audit)
    assert h.count("sidecar_anchored") == 0

    api = server_mod.ApiFront(store=None, reconnect_probe=lambda: h.store)
    server_mod.run_store_reconnect(api, interval=0.01, audit=h.audit)
    assert api.store is h.store

    # Adoption emitted the whole-file baseline anchor covering history.
    baselines = [e for e in h.events()
                 if e["action"] == "sidecar_anchored"
                 and e["details"].get("scope") == "file"]
    assert len(baselines) == 1
    assert baselines[0]["details"]["sidecar"] == "lifecycle-events.jsonl"
    assert baselines[0]["details"]["lines"] == 1

    # New lines anchor per-line, continuing the sidecar's line numbering.
    h.store.audit.emit("node_key_extended", device_id="post")
    per_line = [e for e in h.events() if e["action"] == "sidecar_anchored"
                and "scope" not in e["details"]]
    assert [e["details"]["seq"] for e in per_line] == [2]

    # A later failover swap back to the SAME store + chain is a no-op:
    # no second baseline, no seq reset (next line continues at 3).
    server_mod.wire_sidecar_anchors(h.store, h.audit)
    assert h.count("sidecar_anchored") == 2
    h.store.audit.emit("node_key_extended", device_id="post2")
    per_line = [e for e in h.events() if e["action"] == "sidecar_anchored"
                and "scope" not in e["details"]]
    assert [e["details"]["seq"] for e in per_line] == [2, 3]
    assert h.audit.verify().ok


def test_ha_store_adoption_without_audit_logs_critical(harness, caplog):
    """Review-D2: an adopted store that cannot be wired must log LOUDLY
    (CRITICAL, UNANCHORED) — never silently unanchored sidecars."""
    h = harness
    api = server_mod.ApiFront(store=None, reconnect_probe=lambda: h.store)
    with caplog.at_level(logging.CRITICAL):
        server_mod.run_store_reconnect(api, interval=0.01, audit=None)
    assert api.store is h.store
    assert any("UNANCHORED" in r.getMessage() and r.levelno >= logging.CRITICAL
               for r in caplog.records)


def test_policy_sidecar_anchored_by_reload(monkeypatch):
    """reload_acls under the R2.3 PolicyManager: the legacy
    policy_applied/policy_rejected sink stays in policy-events.jsonl
    (two-writers-corruption rule) and EVERY line is anchored into the
    chain — the init-apply line via its whole-file baseline, the reload
    line via a per-line anchor."""
    monkeypatch.setattr("shomescale_rotation.generate_keypair",
                        fake_generate_keypair)
    monkeypatch.delenv(auth.ENROLL_TOKEN_ENV, raising=False)
    v3 = os.path.join(REPO, "tests", "fixtures", "policy_v3_10nodes.json")
    h = AuditHarness(acls_file=v3)
    try:
        server_mod.wire_sidecar_anchors(h.store, h.audit)
        baselines = [e for e in h.events() if e["action"] == "sidecar_anchored"
                     and e["details"].get("scope") == "file"]
        assert len(baselines) == 1, "store-init policy line needs a baseline"
        assert baselines[0]["details"]["sidecar"] == "policy-events.jsonl"
        admin_id, secret = h.enroll_admin()
        before = len(h.events())
        r = h.admin({"action": "reload_acls"}, admin_id, secret)
        assert r["status"] == "ok"
        new = h.events()[before:]
        anchors = [e for e in new if e["action"] == "sidecar_anchored"]
        assert len(anchors) == 1
        lines = _sidecar_lines(os.path.join(h.base, "policy-events.jsonl"))
        assert len(lines) == 2  # init apply + reload
        assert anchors[0]["details"]["seq"] == 2
        assert anchors[0]["details"]["sha256"] == _sha256(
            lines[1].encode("utf-8"))
        assert anchors[0]["details"]["event"] == "policy_applied"
        assert h.audit.verify().ok
    finally:
        h.stop()


def test_anchor_digest_detects_sidecar_tampering(harness):
    """The point of anchoring: a rewritten sidecar line no longer matches
    its anchored digest — offline verification can prove it."""
    h = harness
    server_mod.wire_sidecar_anchors(h.store, h.audit)
    h.store.audit.emit("node_key_extended", device_id="u1")
    anchor = [e for e in h.events() if e["action"] == "sidecar_anchored"][-1]
    path = os.path.join(h.base, "lifecycle-events.jsonl")
    lines = _sidecar_lines(path)
    forged = lines[-1].replace("u1", "u9")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines[:-1] + [forged]) + "\n")
    tampered = _sidecar_lines(path)
    assert anchor["details"]["sha256"] != _sha256(
        tampered[-1].encode("utf-8"))
    # (and the CHAIN itself is untouched — anchoring never weakens it)
    assert h.audit.verify().ok


def test_netflow_absent_from_this_subsystem():
    """R4 scope split: flow accounting lives in P8 only (ADR-0013).

    This card must not grow any flow-reporting action, message, or
    endpoint; P8 owns the single flow subsystem.
    """
    assert not any("flow" in a or "netflow" in a
                   for a in server_mod.ROUTE_TABLE)
    assert not any("flow" in a for a in audit_mod.ACTION_CATALOG)
    src = open(os.path.join(REPO, "shomescale_audit.py")).read()
    assert "netflow" in src.lower()  # the documented carve-out note exists


# ---------------------------------------------------------------------------
# 6. Export round-trip + retention ARCHIVAL
# ---------------------------------------------------------------------------

def test_export_roundtrip_is_byte_verbatim(tmp_path):
    log = _mklog(tmp_path, n=5)
    raw_lines = open(log.path).read().splitlines()
    out = str(tmp_path / "export.jsonl")
    kept = log.export(out_path=out)
    assert kept == raw_lines
    assert open(out).read().splitlines() == raw_lines
    # hashes recompute from the EXPORT file (proves byte fidelity)
    for ln in kept:
        rec = json.loads(ln)
        body = {k: v for k, v in rec.items() if k != "hash"}
        assert rec["hash"] == audit_mod.event_hash(body)


def test_export_since_until_filter(tmp_path):
    log = _mklog(tmp_path, n=0)
    t0 = time.time()
    log.append("device_enrolled", audit_mod.Actor.server("cli"),
               {"type": "device", "id": "old"}, ts=t0 - 40 * 86400)
    log.append("device_enrolled", audit_mod.Actor.server("cli"),
               {"type": "device", "id": "new"}, ts=t0)
    recent = log.export(since=str(t0 - 3600))
    assert len(recent) == 1 and '"new"' in recent[0]
    old = log.export(until=str(t0 - 3600))
    assert len(old) == 1 and '"old"' in old[0]
    assert len(log.export(since="2020-01-01", until="2099-01-01")) == 2


def test_retention_archives_never_drops(tmp_path):
    log = audit_mod.AuditLog(str(tmp_path / "audit.jsonl"),
                             retention_days=90, require_valid=False)
    t0 = time.time()
    for i in range(3):
        log.append("device_enrolled", audit_mod.Actor.server("cli"),
                   {"type": "device", "id": f"old{i}"}, ts=t0 - 200 * 86400)
    for i in range(2):
        log.append("revoked", audit_mod.Actor.peer(f"u{i}"),
                   {"type": "device", "id": f"fresh{i}"}, ts=t0)
    log.checkpoint()
    n = log.apply_retention()
    assert n == 3
    assert log.verify().ok  # chain continues across the archive seam
    total = log.export()     # export spans live + archive
    assert len(total) == 5
    live = open(log.path).read().splitlines()
    assert len(live) == 2
    archived = open(log.archive_path).read().splitlines()
    assert len(archived) == 3
    assert log.apply_retention() == 0  # idempotent
    # a checkpoint bound to an archived seq still resolves
    assert log.verify().ok


def test_retention_does_not_cut_holes(tmp_path):
    log = audit_mod.AuditLog(str(tmp_path / "audit.jsonl"),
                             retention_days=90, require_valid=False)
    t0 = time.time()
    log.append("revoked", audit_mod.Actor.server("x"),
               {"type": "device", "id": "a"}, ts=t0)
    log.append("revoked", audit_mod.Actor.server("x"),
               {"type": "device", "id": "b"}, ts=t0 - 200 * 86400)
    assert log.apply_retention() == 0  # out-of-order: refuse, keep chain
    assert log.verify().ok


# ---------------------------------------------------------------------------
# 7. CLI: `server.py audit verify` exit codes + admin events (subprocess)
# ---------------------------------------------------------------------------

def _run_cli(args, cwd):
    return subprocess.run(
        [sys.executable, os.path.join(REPO, "server.py")] + args,
        cwd=cwd, capture_output=True, text=True, timeout=60)


def test_cli_verify_exit_codes(tmp_path):
    log = audit_mod.AuditLog(str(tmp_path / "audit.jsonl"),
                             require_valid=False)
    log.append("device_enrolled", audit_mod.Actor.server("cli"),
               {"type": "device", "id": "d1"})
    r = _run_cli(["audit", "verify", "--audit-log",
                  str(tmp_path / "audit.jsonl")], cwd=str(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    # sed-equivalent single-byte edit of the record content
    raw = bytearray(open(log.path, "rb").read())
    i = raw.index(b"device_enrolled")
    raw[i + 7] = ord("D")          # device_enrolled -> deviceDnrolled
    open(log.path, "wb").write(bytes(raw))
    r = _run_cli(["audit", "verify", "--audit-log",
                  str(tmp_path / "audit.jsonl")], cwd=str(tmp_path))
    assert r.returncode != 0
    assert "BROKEN" in r.stdout


def test_cli_export_and_admin_events(tmp_path):
    r = _run_cli(["admin", "create", "--name", "ops",
                  "--scopes", "status:read"], cwd=str(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    admin_line = [ln for ln in r.stdout.splitlines()
                  if ln.startswith("admin_id:")][0]
    admin_id = admin_line.split()[-1]
    r = _run_cli(["admin", "revoke", "--id", admin_id], cwd=str(tmp_path))
    assert r.returncode == 0
    audit_file = tmp_path / "audit.jsonl"
    assert audit_file.exists()
    actions = [json.loads(ln)["action"]
               for ln in audit_file.read_text().splitlines()]
    assert actions == ["admin_created", "admin_revoked"]
    ev0 = json.loads(audit_file.read_text().splitlines()[0])
    assert ev0["actor"]["type"] == "server"
    assert ev0["target"] == {"type": "admin", "id": admin_id}
    r = _run_cli(["audit", "export", "--audit-log", str(audit_file),
                  "--format", "jsonl"], cwd=str(tmp_path))
    assert r.returncode == 0
    assert len(r.stdout.strip().splitlines()) == 2
    r = _run_cli(["audit", "verify", "--audit-log", str(audit_file)],
                 cwd=str(tmp_path))
    assert r.returncode == 0


# ---------------------------------------------------------------------------
# 8. Dashboard: read-only audit view, XSS-safe renderer
# ---------------------------------------------------------------------------

AUDIT_WEB_TOKEN = "audit-console-token-0123456789abcdef"

def _http(port, path, token=AUDIT_WEB_TOKEN):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), \
            resp.read().decode()


class _WebHarness:
    def __init__(self, store, audit):
        # P6 console contract: auth is unconditional (make_server refuses
        # a tokenless build); the R2.7 read-only audit view rides inside
        # the authenticated do_GET region.
        self.srv = web_mod.make_server(store, port=0, host="127.0.0.1",
                                       token=AUDIT_WEB_TOKEN, audit=audit)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever,
                                       daemon=True)
        self.thread.start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


def test_dashboard_audit_api(harness):
    h = harness
    h.register_peer("webnode")
    admin_id, secret = h.enroll_admin()
    h.admin({"action": "revoke", "peer": "webnode"}, admin_id, secret)
    web = _WebHarness(h.store, h.audit)
    try:
        status, ctype, body = _http(web.port, "/api/audit")
        assert status == 200 and ctype.startswith("application/json")
        data = json.loads(body)
        assert {e["action"] for e in data["events"]} == \
            {"device_enrolled", "revoked"}
        status, _, body = _http(web.port, "/api/audit/verify")
        assert json.loads(body)["ok"] is True
        status, _, body = _http(web.port, "/api/audit?action=revoked")
        assert [e["action"] for e in json.loads(body)["events"]] == \
            ["revoked"]
    finally:
        web.stop()


def test_dashboard_audit_absent_returns_404(harness):
    web = _WebHarness(harness.store, None)
    try:
        with pytest.raises(urllib.error.HTTPError) as ei:
            _http(web.port, "/api/audit")
        assert ei.value.code == 404
    finally:
        web.stop()


def test_dashboard_audit_surface_is_read_only(harness):
    # P6 console: mutation verbs exist ONLY as the scoped /api/v1 proxy;
    # the private surface (audit view included) answers 405 to every
    # write verb — mutation over the console's own paths is impossible.
    web = _WebHarness(harness.store, harness.audit)
    try:
        for verb in ("POST", "PUT", "PATCH", "DELETE"):
            req = urllib.request.Request(
                f"http://127.0.0.1:{web.port}/api/audit", data=b"{}",
                method=verb,
                headers={"Authorization": f"Bearer {AUDIT_WEB_TOKEN}"})
            with pytest.raises(urllib.error.HTTPError) as ei:
                urllib.request.urlopen(req, timeout=5)
            assert ei.value.code == 405
    finally:
        web.stop()


def test_dashboard_audit_renderer_is_xss_safe():
    """P6 console (static shell + /api/v1 JSON): CSP script-src 'self',
    zero innerHTML sinks, every dynamic value renders via
    textContent/createTextNode only."""
    js = web_mod.CONSOLE_JS
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML"):
        assert sink not in js
    assert "srcdoc" not in web_mod.CONSOLE_HTML
    # the audit/log renderers exist and write DOM via text nodes only
    assert "function loadLogs" in js
    assert "/api/v1/logs/verify" in js  # chain-verify button wiring
    assert "el.textContent" in js or "textContent=" in js


def test_attacker_controlled_event_fields_survive_as_data(harness):
    """A hostile target/actor string (e.g. device name with markup,
    before validation, via direct append) must round-trip through the
    API as JSON data — never as markup."""
    payload = "<img src=x onerror=alert(1)>"
    harness.audit.append("device_enrolled",
                         audit_mod.Actor.server("cli"),
                         {"type": "device", "id": payload})
    web = _WebHarness(harness.store, harness.audit)
    try:
        status, ctype, body = _http(web.port, "/api/audit")
        assert status == 200 and ctype.startswith("application/json")
        data = json.loads(body)   # parses as JSON; payload is inert data
        assert data["events"][-1]["target"]["id"] == payload
    finally:
        web.stop()


# ---------------------------------------------------------------------------
# 9. Server refuses to boot on a broken chain (start_server contract)
# ---------------------------------------------------------------------------

def test_start_server_refusal_contract(tmp_path):
    """start_server exits non-zero before binding anything when the
    chain does not verify. We exercise the refusal branch directly."""
    audit_path = tmp_path / "audit.jsonl"
    log = audit_mod.AuditLog(str(audit_path), require_valid=False)
    log.append("device_enrolled", audit_mod.Actor.server("cli"),
               {"type": "device", "id": "x"})
    with open(audit_path) as f:
        text = f.read()
    audit_path.write_text(text.replace('"action":"device_enrolled"',
                                       '"action":"device_erased"'))
    with pytest.raises(audit_mod.ChainBroken):
        audit_mod.AuditLog(str(audit_path))  # what start_server does
