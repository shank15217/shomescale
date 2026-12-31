"""R8-P0B (card t_429169c8): three review findings, three contracts.

1) Scope containment on credential minting: a policy:write credential (or
   a console session, which is ALL-minus-devices:keys) must NOT be able to
   mint a devices:keys (or any out-of-rank) token/client — 403
   insufficient_scope naming the missing scopes; permitted subsets still
   work; OAuth token grants keep their existing subset rule.

2) Policy PUT/revert are validate-then-swap: an invalid v3 document is a
   4xx with engine detail and the live file keeps its previous BYTES (so a
   restart serves the previous policy, never PolicyEngine.deny_all());
   policy writes require the tailnet writer lease (a standby front gets
   503 and changes nothing on disk).

3) Exit approval never survives revocation: revoke_peer clears the exit
   request record and the node's own exit selection; a revoked peer can
   neither advertise nor be approved (defensive gates); revoke -> unrevoke
   -> (hello's) re-advertise lands UNAPPROVED and needs a fresh
   approve_exit.
"""

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, ".."))
sys.path.insert(0, ROOT)

import shomescale_api as api                                        # noqa: E402
from shomescale_store import PeersStore                             # noqa: E402
from test_api_v1 import ApiHarness                                  # noqa: E402

# ---------------------------------------------------------------------------
# documents + harnesses
# ---------------------------------------------------------------------------

V3_DOC = {
    "version": 3,
    "tagOwners": {"staff": ["a@example.com"], "web": ["a@example.com"],
                  "exit": ["a@example.com"], "laptops": ["a@example.com"]},
    "grants": [
        {"src": ["tag:staff"], "dst": ["tag:web"], "ip": ["tcp:443"]},
        {"src": ["tag:laptops"], "dst": ["autogroup:internet"],
         "ip": ["tcp:*", "udp:*"]},
    ],
    "autoApprovers": {"exitNode": ["tag:exit"]},
}

# version:3 but structurally invalid — the exact class of document the old
# PUT happily persisted behind a 200.
BAD_V3_DOC = {"version": 3, "grants": "not-a-list"}


def _mint_key(h, scopes, name="k"):
    _, secret = h.ctx.tokens.create(name, list(scopes), 30)
    return secret


@pytest.fixture()
def apih():
    h = ApiHarness()
    yield h
    h.stop()


@pytest.fixture()
def v3h():
    """ApiHarness whose store serves a policy-v3 document (API + store
    share one PeersStore; the raw store stays reachable as .main)."""
    h = ApiHarness()
    policy = os.path.join(h.tmp.name, "policy_v3.json")
    with open(policy, "w", encoding="utf-8") as f:
        json.dump(V3_DOC, f)
    peers = os.path.join(h.tmp.name, "peers_v3.json")
    h.policy_path = policy
    h.peers_path = peers
    h.main = PeersStore(peers, policy)
    h.store = h.main          # ctx.get_store closes over h
    yield h
    h.stop()


# ---------------------------------------------------------------------------
# 1) scope escalation on minting
# ---------------------------------------------------------------------------

def test_policy_write_token_cannot_mint_devices_keys(apih):
    tok = _mint_key(apih, ["policy:write"])
    before = len(apih.ctx.tokens.list())
    code, body = apih.call("POST", "/api/v1/tokens",
                           {"name": "escalation",
                            "scopes": ["devices:keys"]}, token=tok)
    assert code == 403, body
    assert body["error"] == "insufficient_scope"
    assert "devices:keys" in body["missing_scopes"]
    assert len(apih.ctx.tokens.list()) == before   # nothing was created


def test_token_mint_permitted_subset_works(apih):
    tok = _mint_key(apih, ["policy:write", "policy:read", "devices:read"])
    code, body = apih.call("POST", "/api/v1/tokens",
                           {"name": "subset", "scopes": ["devices:read"]},
                           token=tok)
    assert code == 201, body
    assert body["token"]["scopes"] == ["devices:read"]
    assert "api_key" in body
    # the exact scope the caller holds is also mintable (equal set)
    code, body = apih.call("POST", "/api/v1/tokens",
                           {"name": "same", "scopes": ["policy:write"]},
                           token=tok)
    assert code == 201, body


def test_console_principal_cannot_mint_devices_keys(apih):
    # A console session principal is ALL_SCOPES minus devices:keys
    # (shomescale_web.CONSOLE_SCOPES) — exactly the session the web
    # console rides. It may mint anything it holds, never the keys scope
    # it deliberately lacks.
    console_tok = _mint_key(apih, sorted(api.ALL_SCOPES - {api.KEYS_SCOPE}),
                            name="console-sim")
    code, body = apih.call("POST", "/api/v1/tokens",
                           {"name": "naughty", "scopes": ["devices:keys"]},
                           token=console_tok)
    assert code == 403 and body["error"] == "insufficient_scope"
    code, body = apih.call("POST", "/api/v1/tokens",
                           {"name": "fine",
                            "scopes": ["policy:read", "logs:write"]},
                           token=console_tok)
    assert code == 201, body


def test_oauth_client_mint_escalation_and_subset(apih):
    tok = _mint_key(apih, ["policy:write", "policy:read"])
    code, body = apih.call("POST", "/api/v1/oauth/clients",
                           {"name": "esc",
                            "scopes": ["policy:read", "devices:keys"]},
                           token=tok)
    assert code == 403 and body["error"] == "insufficient_scope"
    assert "devices:keys" in body["missing_scopes"]
    assert len(apih.ctx.clients.list()) == 0
    code, body = apih.call("POST", "/api/v1/oauth/clients",
                           {"name": "ok", "scopes": ["policy:read"]},
                           token=tok)
    assert code == 201, body


def test_rotation_is_no_escalation_backdoor(apih):
    # Rotating a token hands the caller a FRESH secret for it, so the
    # containment must cover rotation too: a policy:write holder may not
    # take over a devices:keys credential by rotating it.
    _rec, keys_secret = apih.ctx.tokens.create(
        "keys-admin", [api.KEYS_SCOPE, "devices:read"], 30)
    keys_id = apih.ctx.tokens.parse_api_key(keys_secret)[0]
    tok = _mint_key(apih, ["policy:write"])
    code, body = apih.call("POST", "/api/v1/tokens/%s/rotate" % keys_id,
                           {}, token=tok)
    assert code == 403, body
    assert body["error"] == "insufficient_scope"
    # within one's own rank rotation still works
    _rec2, own_secret = apih.ctx.tokens.create("ops", ["policy:write"], 30)
    own_id = apih.ctx.tokens.parse_api_key(own_secret)[0]
    code, body = apih.call("POST", "/api/v1/tokens/%s/rotate" % own_id,
                           {"days": 7}, token=tok)
    assert code == 201, body
    assert body["token"]["scopes"] == ["policy:write"]


def test_malformed_scope_list_still_400(apih):
    tok = _mint_key(apih, ["policy:write"])
    code, body = apih.call("POST", "/api/v1/tokens",
                           {"name": "empty", "scopes": []}, token=tok)
    assert code == 400 and body["error"] == "bad_request"


def test_oauth_token_scope_narrowing_pinned(apih):
    # /oauth/token already enforced requested <= client grants; pin it so
    # the R8-P0B containment story is complete end to end.
    tok = _mint_key(apih, ["policy:write", "policy:read"])
    _, created = apih.call("POST", "/api/v1/oauth/clients",
                           {"name": "c", "scopes": ["policy:read"]},
                           token=tok)
    cid, csec = created["client"]["id"], created["client_secret"]
    code, body = apih.call("POST", "/api/v1/oauth/token",
                           {"grant_type": "client_credentials",
                            "client_id": cid, "client_secret": csec,
                            "scope": "devices:keys"})
    assert code == 400 and body["error"] == "invalid_scope"
    code, body = apih.call("POST", "/api/v1/oauth/token",
                           {"grant_type": "client_credentials",
                            "client_id": cid, "client_secret": csec,
                            "scope": "policy:read"})
    assert code == 200 and body["scope"] == "policy:read"


# ---------------------------------------------------------------------------
# 2) policy PUT/revert: validate-then-swap + writer lease
# ---------------------------------------------------------------------------

def _live_bytes(h):
    with open(h.policy_path, "rb") as f:
        return f.read()


def _register_exit_peer(store, name="exit1"):
    ok, resp = store.register(name, "pub-" + name, "10.0.0.1:51820")
    assert ok, resp
    uid = resp["uuid"]
    with store.lock:
        store.peers[uid]["tags"] = ["exit"]
        store.peers[uid]["online"] = True
        store._save_unlocked()
    ok2, res = store.try_reload_acls()
    assert ok2, res
    return uid


def test_valid_v3_put_succeeds_and_serves(v3h):
    _register_exit_peer(v3h.main)
    tok = _mint_key(v3h, ["policy:write"])
    doc = json.loads(json.dumps(V3_DOC))
    doc["grants"].append({"src": ["tag:staff"], "dst": ["tag:web"],
                          "ip": ["tcp:22"]})
    code, body = v3h.call("PUT", "/api/v1/policy", doc, token=tok)
    assert code == 200, body
    assert body["updated"] is True
    assert body["superseded_version"]
    with open(v3h.policy_path, encoding="utf-8") as f:
        assert "tcp:22" in json.dumps(json.load(f))


def test_invalid_v3_put_is_4xx_and_keeps_previous_bytes(v3h):
    _register_exit_peer(v3h.main)
    tok = _mint_key(v3h, ["policy:write"])
    epoch_before = v3h.main.epoch
    before = _live_bytes(v3h)
    code, body = v3h.call("PUT", "/api/v1/policy", BAD_V3_DOC, token=tok)
    assert 400 <= code < 500, (code, body)
    assert body["error"] == "policy_rejected"
    assert body.get("msg")                     # engine detail surfaced
    assert _live_bytes(v3h) == before          # byte-identical live file
    assert v3h.main.epoch == epoch_before      # no epoch churn on reject


def test_restart_after_invalid_put_serves_previous_policy(v3h):
    uid = _register_exit_peer(v3h.main)
    tok = _mint_key(v3h, ["policy:write"])
    v3h.call("PUT", "/api/v1/policy", BAD_V3_DOC, token=tok)
    # Simulated restart: the old writer is gone (lease released), a fresh
    # store on the same files must serve the PREVIOUS policy — the old
    # flow would have landed on deny_all().
    v3h.main.release_writer_lease()
    store2 = PeersStore(v3h.peers_path, v3h.policy_path)
    ok2, res2 = store2.try_reload_acls()      # device facts refresh (S3-B)
    assert ok2, res2
    assert store2.acls.may_offer_exit("exit1") is True
    with store2.lock:
        assert store2._serves_exit_locked(uid) is False  # not approved yet


def test_policy_put_requires_writer_lease(v3h):
    tok = _mint_key(v3h, ["policy:write"])
    before = _live_bytes(v3h)
    doc = json.loads(json.dumps(V3_DOC))
    doc["grants"].append({"src": ["tag:staff"], "dst": ["tag:web"],
                          "ip": ["tcp:22"]})
    # A second front on the same files starts STANDBY (the live store
    # holds the tailnet writer lease).
    standby = PeersStore(v3h.peers_path, v3h.policy_path)
    v3h.store = standby
    code, body = v3h.call("PUT", "/api/v1/policy", doc, token=tok)
    assert code == 503, (code, body)
    assert body["error"] == "writer_lease_unconfirmed"
    assert _live_bytes(v3h) == before          # standby changed nothing
    # After a graceful handoff the new writer legitimately commits.
    v3h.main.release_writer_lease()
    code, body = v3h.call("PUT", "/api/v1/policy", doc, token=tok)
    assert code == 200, (code, body)
    assert doc["grants"][-1] in json.loads(_live_bytes(v3h))["grants"]


def test_revert_validates_before_swapping(v3h):
    """A revert is a mutation with the same contract: history bytes that
    fail validation must never reach the live path."""
    tok = _mint_key(v3h, ["policy:write"])
    before = _live_bytes(v3h)
    # Poison history directly (models an index/blob written by a pre-R8
    # build): register BAD bytes as a history entry, then revert to it.
    entry = v3h.ctx.policy_versions.snapshot_bytes(
        json.dumps(BAD_V3_DOC).encode(), {"id": "attacker"}, "poison")
    code, body = v3h.call("POST", "/api/v1/policy/revert",
                          {"version": entry["id"]}, token=tok)
    assert 400 <= code < 500, (code, body)
    assert body["error"] == "policy_rejected"
    assert _live_bytes(v3h) == before


# ---------------------------------------------------------------------------
# 3) exit approval never survives revocation
# ---------------------------------------------------------------------------

def _exit_store(tmp_path):
    policy = os.path.join(str(tmp_path), "policy.json")
    with open(policy, "w", encoding="utf-8") as f:
        json.dump(V3_DOC, f)
    store = PeersStore(os.path.join(str(tmp_path), "peers.json"), policy)
    uid = _register_exit_peer(store)
    return store, uid


def _serving(store, uid):
    with store.lock:
        return store._serves_exit_locked(uid)


def test_revoke_clears_exit_record_and_selection(tmp_path):
    store, uid = _exit_store(tmp_path)
    assert store.advertise_exit(uid, True)[0]
    assert store.approve_exit(uid)[0]
    assert _serving(store, uid) is True
    with store.lock:
        store.peers[uid]["exit_selected"] = "somepeer"
        store._save_unlocked()
    ok, resp = store.revoke_peer("exit1")
    assert ok, resp
    with store.lock:
        info = store.peers[uid]
        assert "exit_advertisement" not in info
        assert "exit_selected" not in info
    assert _serving(store, uid) is False


def test_revoke_unrevoke_readvertise_requires_fresh_approval(tmp_path):
    store, uid = _exit_store(tmp_path)
    assert store.advertise_exit(uid, True)[0]
    assert store.approve_exit(uid)[0]
    assert _serving(store, uid) is True

    store.revoke_peer("exit1")
    # While revoked, the exit surfaces all refuse defensively.
    assert store.advertise_exit(uid, True)[0] is False
    ok, resp = store.approve_exit(uid)
    assert ok is False and resp["code"] == "peer_revoked"
    assert _serving(store, uid) is False

    store.unrevoke_peer("exit1")
    with store.lock:
        assert "exit_advertisement" not in store.peers[uid]
        assert "exit_selected" not in store.peers[uid]
    # The node comes back (hello) and hello re-files the exit request —
    # exactly the server.py hello path (store.hello + advertise_exit).
    assert store.hello(uid, "10.0.0.1:51820")[0]
    ok, resp = store.advertise_exit(uid, True)
    assert ok and resp["approved"] is False
    assert _serving(store, uid) is False
    rows = store.list_exits()
    mine = [r for r in rows if r["uuid"] == uid]
    assert mine and mine[0]["approved"] is False
    # ...and ONLY a fresh admin approval makes it serve again.
    assert store.approve_exit(uid)[0]
    assert _serving(store, uid) is True


def test_serving_gate_rejects_revoked_even_with_stale_record(tmp_path):
    """Defensive layer: a peers.json that STILL carries an approved exit
    record for a revoked node (hand-edited, or revoked by a pre-R8-P0B
    build) must never enter the serving set."""
    store, uid = _exit_store(tmp_path)
    assert store.advertise_exit(uid, True)[0]
    assert store.approve_exit(uid)[0]
    with store.lock:
        # Simulate the pre-fix revocation: flag set, record left in place.
        store.peers[uid]["revoked"] = True
        store.peers[uid]["online"] = True
        store._save_unlocked()
    assert _serving(store, uid) is False
    with store.lock:
        assert all(r["uuid"] != uid
                   for r in store._serving_exit_nodes_locked())
