"""R2.6 shomescale_lock core unit tests (K1).

Covers design §9 core engine: genesis validation, add/remove key rules,
sig-before-structure validation order, fork resolution ordering
(weight -> remove_key preference -> lower hash), forged/tampered AUMs,
disablement secrets (wrong vs right), local-disable, tka.json restart
persistence, --no-state, node-key peer verification, and the opaque
relay round-trip (coordinator cannot forge).

Argon2id runs with tiny per-digest-bound params for speed; the RFC 9106
§5.3 vector test exercises the real KDF path end-to-end.
"""

import base64
import os
import secrets

import pytest

import shomescale_lock as lk
from shomescale_identity import ed25519_pub_from_seed

from client_daemon import lock_filter_peers
from tests.test_auth import ServerHarness
from tests.test_identity_v2 import EP, client_keys, register_v2  # noqa: F401
from shomescale_lock import (LockEngine, LockError, LockRelay,
                             argon2id, build_aum, build_add_key,
                             build_remove_key, cbor_decode, cbor_encode,
                             replay_chain, tlpub_for_pub, tlpub_bytes,
                             validate_aum, validate_aum_genesis)

TEST_PARAMS = {"t": 1, "m": 8, "p": 1}   # bound per digest; test-speed only


# ---------------------------------------------------------------- helpers

def make_tlk():
    """Fresh external TLK: (tlpub, seed_b64)."""
    seed = secrets.token_bytes(32)
    return tlpub_for_pub(ed25519_pub_from_seed(seed)), \
        base64.b64encode(seed).decode()


def init_engine(tmp_path, name="node1", trust=(), n_secrets=2):
    eng = LockEngine(str(tmp_path / name))
    aum, displays, payload = eng.init_lock(trust_tlpubs=trust,
                                           n_secrets=n_secrets,
                                           params=TEST_PARAMS)
    return eng, aum, displays


def rand_node_pub():
    return base64.b64encode(secrets.token_bytes(32)).decode()


def parent_state(eng):
    return {"hash": eng.head(), "keys": eng.st["keys"],
            "digests": eng.st["digests"], "disabled": eng.st["disabled"]}


# ------------------------------------------------------- CBOR / primitives

def test_cbor_roundtrip_canonical():
    for obj in (0, 1, -1, 23, 24, 300, 2 ** 40, "héllo", b"\x00\xff",
                [1, [2, {"b": None, "a": True}]],
                {"z": 1, "a": {"nested": [b"x"], "A": 0}}):
        assert cbor_decode(cbor_encode(obj)) == obj
    # key order is byte-sorted canonical (CTAP2): encoding is deterministic
    assert cbor_encode({"b": 1, "a": 2}) == cbor_encode({"a": 2, "b": 1})


def test_cbor_strict_rejects_noncanonical():
    with pytest.raises(LockError):
        cbor_decode(b"\x18\x05")            # 5 in non-shortest form
    with pytest.raises(LockError):
        cbor_decode(b"\x9f\x01\xff")        # indefinite-length array


def test_argon2id_rfc9106_vector():
    # RFC 9106 §5.3 Argon2id test vector (verified against rfc-editor.org
    # rfc9106.txt, section 5.3: Tag: 0d 64 0d f5 ... e6 59).
    tag = argon2id(b"\x01" * 32, b"\x02" * 16, t=3, m=32, p=4, tag_len=32,
                   secret=b"\x03" * 8, ad=b"\x04" * 12)
    assert tag.hex() == ("0d640df58d78766c08c037a34a8b53c9"
                         "d01ef0452d75b65eb52520e96b01e659")


def test_secret_display_roundtrip():
    s = secrets.token_bytes(32)
    disp = lk.secret_display(s)
    assert lk.parse_secret(disp) == s
    with pytest.raises(LockError):
        lk.parse_secret("ABCD")             # wrong length


# ------------------------------------------------------------- genesis

def test_genesis_valid(tmp_path):
    eng, aum, displays = init_engine(tmp_path)
    assert eng.enabled and eng.enforcing and eng.can_sign()
    assert eng.head() == aum["h"]
    assert eng.key_count() == 1 and eng.tlpub in eng.st["keys"]
    assert len(eng.st["digests"]) == 2 and len(displays) == 2
    ok, code, _meta = validate_aum_genesis(aum)
    assert ok, code


def test_genesis_needs_digests(tmp_path):
    tl, seed = make_tlk()
    payload = lk._base_payload("genesis")
    payload["add"] = lk.encode_add_entries([(tl, 1)])
    aum = build_aum(payload, [(tl, seed)])
    ok, code, _ = validate_aum_genesis(aum)
    assert not ok and code == "genesis_no_digests"


def test_genesis_possession_proof_required(tmp_path):
    # signed by a key the genesis does NOT add -> rejected before structure
    signer_tl, signer_seed = make_tlk()
    other_tl, _ = make_tlk()
    payload = lk._base_payload("genesis")
    payload["add"] = lk.encode_add_entries([(other_tl, 1)])
    payload["digest"] = [{"salt": b"0123456789", "t": 1, "m": 8, "p": 1,
                          "tag": b"x" * 32}]
    aum = build_aum(payload, [(signer_tl, signer_seed)])
    ok, code, _ = validate_aum_genesis(aum)
    assert not ok and code == "unsigned"


def test_genesis_tlpub_pub_mismatch(tmp_path):
    tl_a, seed_a = make_tlk()
    payload = lk._base_payload("genesis")
    # pub bytes that do not match tlpub's own id
    payload["add"] = [{"tlpub": tl_a, "pub": b"\x09" * 32, "weight": 1}]
    payload["digest"] = [{"salt": b"0123456789", "t": 1, "m": 8, "p": 1,
                          "tag": b"x" * 32}]
    aum = build_aum(payload, [(tl_a, seed_a)])
    # possession proof: signer tl_a is bound to pub 09*32 != its real pub,
    # so the signature check (under the claimed binding) fails FIRST.
    ok, code, _ = validate_aum_genesis(aum)
    assert not ok and code == "unsigned"
    tlpub_bytes(tl_a)  # sanity: id format itself is fine


# ------------------------------------------------------ add / remove keys

def test_add_and_remove_key(tmp_path):
    eng, _aum, _d = init_engine(tmp_path)
    tl_b, _s = make_tlk()
    eng.add_key(tl_b, weight=3)
    assert eng.key_count() == 2
    assert eng.st["keys"][tl_b]["weight"] == 3
    with pytest.raises(LockError) as e:
        eng.add_key(tl_b)
    assert e.value.code == "duplicate_key"
    eng.remove_key(tl_b)
    assert eng.key_count() == 1 and tl_b not in eng.st["keys"]
    with pytest.raises(LockError) as e:
        eng.remove_key(tl_b)
    assert e.value.code == "remove_missing_key"
    with pytest.raises(LockError) as e:
        eng.remove_key(eng.tlpub)           # last key
    assert e.value.code == "removes_all_keys"


def test_add_key_rejects_forged_binding(tmp_path):
    # an add whose tlpub does not match its pub bytes is structurally dead
    eng, _aum, _d = init_engine(tmp_path)
    tl_x, seed_x = make_tlk()
    payload = lk._base_payload("add_key", eng.head())
    payload["add"] = [{"tlpub": tl_x, "pub": b"\x11" * 32, "weight": 1}]
    aum = build_aum(payload, [(eng.tlpub, eng.tlk_seed)])
    ok, code, _ = validate_aum(aum, parent_state(eng))
    assert not ok and code == "tlpub_mismatch"


def test_unknown_parent_not_applied_until_parent_arrives(tmp_path):
    eng, genesis, _d = init_engine(tmp_path)
    tl_c, _ = make_tlk()
    add_c = eng.add_key(tl_c)               # built on head, then we fork it
    # An AUM on a bogus head: validate_aum rejects, replay leaves it
    # UNAPPLIED (not invalid) — it may become applicable later.
    bogus = build_add_key(lk._b32(b"\x77" * 32), tl_c, 1,
                          [(eng.tlpub, eng.tlk_seed)])
    ok, code, _ = validate_aum(bogus, parent_state(eng))
    assert not ok and code == "unknown_parent"
    res = replay_chain([bogus])
    assert res["head"] is None and res["invalid"] == []
    # ordering must not matter once the parent chain is present
    res = replay_chain([add_c, genesis])
    assert res["head"] == add_c["h"]
    assert tl_c in res["keys"]


# ---------------------------------------------------------------- forgeries

def test_forged_aum_unsigned_by_trusted_key(tmp_path):
    eng, _aum, _d = init_engine(tmp_path)
    fake_tl, fake_seed = make_tlk()
    tl_victim, _ = make_tlk()
    forged = build_add_key(eng.head(), tl_victim, 1,
                           [(fake_tl, fake_seed)])
    ok, code, _ = validate_aum(forged, parent_state(eng))
    assert not ok and code == "unsigned"
    eng.ingest([forged])                    # relay could hand us garbage
    assert eng.head() == _aum["h"]          # head unchanged
    assert tl_victim not in eng.st["keys"]


def test_tampered_aum_detected(tmp_path):
    eng, _aum, _d = init_engine(tmp_path)
    tl_b, _ = make_tlk()
    good = eng.add_key(tl_b)
    raw = bytearray(cbor_encode(good))
    raw[len(raw) // 2] ^= 0x01              # flip one byte
    with pytest.raises(LockError):
        lk.decode_aum(cbor_decode(bytes(raw)))


def test_sig_checked_before_structure(tmp_path):
    # An AUM that is BOTH unsigned and structurally broken must report the
    # signature failure (white paper: validate signatures FIRST).
    eng, _aum, _d = init_engine(tmp_path)
    rogue_tl, rogue_seed = make_tlk()
    payload = lk._base_payload("remove_key", eng.head())
    payload["remove"] = ["not-a-tlpub-at-all"]
    aum = build_aum(payload, [(rogue_tl, rogue_seed)])
    ok, code, _ = validate_aum(aum, parent_state(eng))
    assert not ok and code == "unsigned"
    # same garbage structure, but VALIDLY signed -> now structure rejects
    aum2 = build_aum(payload, [(eng.tlpub, eng.tlk_seed)])
    ok2, code2, _ = validate_aum(aum2, parent_state(eng))
    assert not ok2 and code2 == "bad_remove"


# ------------------------------------------------------------ fork rules

def test_fork_prefers_greater_signing_weight(tmp_path):
    tl_b, seed_b = make_tlk()
    eng, _g, _d = init_engine(tmp_path, trust=[(tl_b, 5)])
    assert eng.st["keys"][tl_b]["weight"] == 5
    tl_c, _ = make_tlk()
    tl_e, _ = make_tlk()
    sib_low = build_add_key(eng.head(), tl_c, 1,
                            [(eng.tlpub, eng.tlk_seed)])      # weight 1
    sib_high = build_add_key(eng.head(), tl_e, 1, [(tl_b, seed_b)])  # w 5
    res = eng.ingest([sib_low, sib_high])
    assert res["head"] == sib_high["h"]
    assert tl_e in eng.st["keys"] and tl_c not in eng.st["keys"]
    assert res["fork_events"], "fork must be recorded loudly"
    assert eng.st["fork_warnings"], "fork warning must survive persistence"


def test_fork_tie_prefers_remove_key(tmp_path):
    tl_b, _sb = make_tlk()
    eng, _g, _d = init_engine(tmp_path, trust=[tl_b])
    tl_c, _ = make_tlk()
    sib_add = build_add_key(eng.head(), tl_c, 1,
                            [(eng.tlpub, eng.tlk_seed)])
    sib_rm = build_remove_key(eng.head(), tl_b,
                              [(eng.tlpub, eng.tlk_seed)])
    res = eng.ingest([sib_add, sib_rm])
    assert res["head"] == sib_rm["h"]
    assert tl_b not in eng.st["keys"] and tl_c not in eng.st["keys"]


def test_fork_tie_falls_back_to_lower_hash(tmp_path):
    eng, _g, _d = init_engine(tmp_path)
    tl_c, _ = make_tlk()
    tl_e, _ = make_tlk()
    sib1 = build_add_key(eng.head(), tl_c, 1, [(eng.tlpub, eng.tlk_seed)])
    sib2 = build_add_key(eng.head(), tl_e, 1, [(eng.tlpub, eng.tlk_seed)])
    winner = min((sib1, sib2), key=lambda a: lk._b32_int(a["h"]))
    loser = sib2 if winner is sib1 else sib1
    res = eng.ingest([sib1, sib2])
    assert res["head"] == winner["h"]
    added = set(eng.st["keys"]) - {eng.tlpub}
    assert added == ({tl_c} if winner is sib1 else {tl_e})
    assert loser["h"] not in res["applied"]


# ------------------------------------------------------------- disable

def test_disable_wrong_secret_rejected(tmp_path):
    eng, _aum, _d = init_engine(tmp_path)
    fake = lk.secret_display(secrets.token_bytes(32))
    with pytest.raises(LockError) as e:
        eng.disable(fake)
    assert e.value.code == "bad_secret"
    assert eng.enabled and not eng.st["disabled"]


def test_disable_and_replay_propagation(tmp_path):
    tl_b, _sb = make_tlk()
    eng, _aum, displays = init_engine(tmp_path, trust=[tl_b])
    aum = eng.disable(displays[0])
    assert eng.st["disabled"] is True
    assert not eng.enabled and not eng.enforcing
    with pytest.raises(LockError):
        eng.add_key(make_tlk()[0])          # dead chain: no ops
    # a second node converges on disabled by replaying the chain
    node2 = LockEngine(os.path.join(str(tmp_path), "node2"))
    res = node2.ingest([_aum, aum])
    assert res["disabled"] is True and not node2.enabled


def test_local_disable_is_local_only(tmp_path):
    eng, _aum, _d = init_engine(tmp_path)
    assert eng.enforcing
    eng.local_disable()
    assert eng.enabled and not eng.enforcing
    assert eng.st["disabled"] is False      # tailnet unaffected
    eng.local_enable()
    assert eng.enforcing


# ------------------------------------------------------- persistence

def test_restart_persistence(tmp_path):
    tl_b, _ = make_tlk()
    eng, _aum, _d = init_engine(tmp_path)
    eng.add_key(tl_b)
    head, tlpub = eng.head(), eng.tlpub
    eng.local_disable()
    # fresh process would re-read tka.json; same for a fresh engine object
    eng2 = LockEngine(str(tmp_path / "node1"))
    assert eng2.head() == head
    assert eng2.tlpub == tlpub              # TLK identity survives
    assert set(eng2.st["keys"]) == {tlpub, tl_b}
    assert eng2.st["local_disabled"] is True
    assert os.stat(eng2.path).st_mode & 0o077 == 0   # tka.json is 0600


def test_no_state_writes_nothing(tmp_path):
    d = str(tmp_path / "memonly")
    eng = LockEngine(d, no_state=True)
    aum, _disp, _p = eng.init_lock(n_secrets=2, params=TEST_PARAMS)
    assert eng.head() == aum["h"]           # works in memory
    assert not os.path.exists(os.path.join(d, lk.TKA_FILE))
    # TLK file still exists (created on first run even without lock state)
    assert os.path.exists(os.path.join(d, lk.TLK_FILE))
    # a later node in the same dir has NO anchor — documented weaker
    eng2 = LockEngine(d)
    assert eng2.head() is None and not eng2.enabled


# --------------------------------------------------- node-key sigs/relay

def test_verify_peer_sig_lifecycle(tmp_path):
    tl_b, seed_b = make_tlk()
    eng, _aum, _d = init_engine(tmp_path, trust=[tl_b])
    node_pub = rand_node_pub()
    assert eng.verify_peer({"pubkey": node_pub}) is False   # no sig
    sig = eng.sign_own_node_key(node_pub)
    peer = {"pubkey": node_pub, "node_key_sig": sig}
    assert eng.verify_peer(peer) is True
    # signed by key B directly, then B is removed -> no longer accepted
    node2 = rand_node_pub()
    from shomescale_lock import sign_node_key
    peer2 = {"pubkey": node2,
             "node_key_sig": {"tlpub": tl_b,
                              "sig": sign_node_key(seed_b, node2)}}
    assert eng.verify_peer(peer2) is True
    eng.remove_key(tl_b)
    assert eng.verify_peer(peer2) is False
    # wrong subject: sig covers a different pubkey
    assert eng.verify_peer({"pubkey": rand_node_pub(),
                            "node_key_sig": sig}) is False


def test_relay_roundtrip_and_cannot_forge(tmp_path):
    tl_b, _sb = make_tlk()
    eng, genesis, _d = init_engine(tmp_path, trust=[tl_b])
    relay = LockRelay(str(tmp_path / "lock.json"))
    assert relay.publish_aum(lk._b64e(cbor_encode(genesis)))["status"] == "ok"
    dup = relay.publish_aum(lk._b64e(cbor_encode(genesis)))
    assert dup.get("duplicate") is True
    tl_c, _ = make_tlk()
    add = eng.add_key(tl_c)
    relay.publish_aum(lk._b64e(cbor_encode(add)))
    head, disabled = relay.head_and_disabled()
    assert head == eng.head() and disabled is False
    # relay stores OPAQUE garbage (it cannot tell), but a node ingesting
    # the relay chain simply does not apply the unverifiable AUM
    fake_tl, fake_seed = make_tlk()
    victim_tl, _ = make_tlk()
    forged = build_add_key(eng.head(), victim_tl, 1,
                           [(fake_tl, fake_seed)])
    relay.publish_aum(lk._b64e(cbor_encode(forged)))  # accepted opaquely
    node2 = LockEngine(str(tmp_path / "node2"))
    res = node2.ingest(relay.chain())
    assert res["head"] == add["h"]          # forgery never applied
    assert node2.key_count() == 3           # genesis + tl_b + tl_c
    assert victim_tl not in node2.st["keys"]


# =====================================================================
# e2e (K2a): the whole lock through a REAL coordinator socket — the
# length-prefixed wire protocol with a wg-keyproof handshake, the
# OPAQUE relay sidecar, and daemon-side enforcement. The theme is what
# a MALICIOUS coordinator can and cannot get a node to accept: it may
# withhold (DoS, documented), forward garbage, or vouch for foreign
# keys — nodes verify everything against their own TKA.
# =====================================================================

def register_client(h, tmp_path, name, tag):
    """v2-enroll a client into the harness store: (client, uid).
    Wire auth is uuid + node key (the wg-keyproof envelope)."""
    client = client_keys(tmp_path, tag=tag)
    resp = register_v2(h.store, name, client, endpoint=EP)
    return client, resp["uuid"]


def wire(h, req, client, uid):
    return h.peer(req, uid, client["node_priv"])


def e2e_engine(tmp_path, name):
    eng, _aum, _d = init_engine(tmp_path, name)
    return eng


def wire_publish(h, client, uid, engine):
    """Publish every AUM the engine holds (relay dedups repeats)."""
    for aum in engine._aum_objs():
        r = wire(h, {"action": "lock_aum_publish",
                     "aum": lk._b64e(cbor_encode(aum))}, client, uid)
        assert r["status"] == "ok", r


def test_e2e_malicious_coordinator_signed_aum_rejected(tmp_path):
    h = ServerHarness()
    try:
        a, uid_a = register_client(h, tmp_path, "node-a", "a")
        eng = e2e_engine(tmp_path, "engine-a")
        wire_publish(h, a, uid_a, eng)          # genesis reaches the relay
        # A malicious coordinator (or any authenticated publisher —
        # the carrier is open to all peers by design) adds an attacker
        # TLK signed by a key the tailnet does NOT trust.
        fake_tl, fake_seed = make_tlk()
        victim_tl, _ = make_tlk()
        forged = build_add_key(eng.head(), victim_tl, 1,
                               [(fake_tl, fake_seed)])
        r = wire(h, {"action": "lock_aum_publish",
                     "aum": lk._b64e(cbor_encode(forged))}, a, uid_a)
        assert r["status"] == "ok"              # opaque carrier accepts it
        # every node replaying the fetched chain refuses to apply it
        cs = wire(h, {"action": "lock_aum_since",
                      "head": eng.head()}, a, uid_a)
        assert cs["status"] == "ok" and len(cs["aums"]) == 2
        node2 = LockEngine(str(tmp_path / "node2"))
        res = node2.ingest(cs["aums"])
        assert res["head"] == eng.head()        # forgery never applied
        assert victim_tl not in res["keys"]
        head0 = eng.head()
        eng.ingest(cs["aums"])
        assert eng.head() == head0
        assert victim_tl not in eng.st["keys"]
        # the ADVISORY head the coordinator advertises is public replay
        # over ITS stored bytes — here the forgery changes nothing a
        # node trusts; the advisory value itself is re-derived, never
        # believed, by every node.
        gp = wire(h, {"action": "get_peers"}, a, uid_a)
        assert gp.get("lock_head") == eng.head()
    finally:
        h.stop()


def test_e2e_foreign_and_unsigned_peers_stay_locked_out(tmp_path):
    h = ServerHarness()
    try:
        a, uid_a = register_client(h, tmp_path, "node-a", "a")
        b, _uid_b = register_client(h, tmp_path, "node-b", "b")
        c, _uid_c = register_client(h, tmp_path, "node-c", "c")
        eng = e2e_engine(tmp_path, "engine-a")
        wire_publish(h, a, uid_a, eng)
        # approve B's node key under OUR trusted TLK
        sig = eng.sign_peer_node_key(b["node_pub"])
        r = wire(h, {"action": "nodekey_sig_publish",
                     "node_pub": b["node_pub"], "tlpub": sig["tlpub"],
                     "sig": sig["sig"]}, a, uid_a)
        assert r["status"] == "ok"
        # the relay must not be usable as an oracle that vouches for
        # keys belonging to NO registered peer
        r = wire(h, {"action": "nodekey_sig_publish",
                     "node_pub": rand_node_pub(), "tlpub": eng.tlpub,
                     "sig": sig["sig"]}, a, uid_a)
        assert r["status"] == "error"
        assert r["code"] == "unknown_node_pub"
        # a colluding signer vouches for C under a FOREIGN tlpub with a
        # structurally VALID signature: stored opaquely, rejected by us
        foreign_tl, foreign_seed = make_tlk()
        r = wire(h, {"action": "nodekey_sig_publish",
                     "node_pub": c["node_pub"], "tlpub": foreign_tl,
                     "sig": lk.sign_node_key(foreign_seed,
                                             c["node_pub"])}, a, uid_a)
        assert r["status"] == "ok"
        gp = wire(h, {"action": "get_peers"}, a, uid_a)
        assert gp["status"] == "ok"
        by_pub = {p["pubkey"]: p for p in gp["peers"]}
        assert by_pub[b["node_pub"]]["node_key_sig"]["tlpub"] == eng.tlpub
        assert by_pub[c["node_pub"]]["node_key_sig"]["tlpub"] == foreign_tl
        assert eng.verify_peer(by_pub[b["node_pub"]]) is True
        assert eng.verify_peer(by_pub[c["node_pub"]]) is False
    finally:
        h.stop()


def test_e2e_lock_and_device_approval_are_mutually_exclusive(tmp_path):
    h = ServerHarness()
    try:
        a, uid_a = register_client(h, tmp_path, "node-a", "a")
        eng, _gen, displays = init_engine(tmp_path, "engine-a")
        hello = wire(h, {"action": "hello", "port": 51820}, a, uid_a)
        assert hello["status"] == "ok"
        assert hello.get("approval_gate") is False
        wire_publish(h, a, uid_a, eng)
        gp = wire(h, {"action": "get_peers"}, a, uid_a)
        assert gp.get("lock_head") == eng.head()
        assert gp.get("approval_gate") is False
        # gate ON while a live chain exists: REFUSED (two enrollment
        # authorities must never co-rule the tailnet)
        r = h.store.set_require_approval(True, actor="admin")
        assert r["status"] == "error" and r["code"] == "lock_active"
        # tailnet-wide disable (needs a recovery secret) releases the gate
        dis = eng.disable(displays[0])
        r = wire(h, {"action": "lock_aum_publish",
                     "aum": lk._b64e(cbor_encode(dis))}, a, uid_a)
        assert r["status"] == "ok"
        r = h.store.set_require_approval(True, actor="admin")
        assert r["status"] == "ok"
        # reverse direction: with the gate ON the coordinator advertises
        # approval_gate=true and `client lock init` refuses to start a
        # competing chain (client.py cmd_lock init gate check)
        hello = wire(h, {"action": "hello", "port": 51820}, a, uid_a)
        assert hello.get("approval_gate") is True
        assert hello.get("lock_disabled") is True
    finally:
        h.stop()


def test_e2e_tofu_adoption_over_the_wire(tmp_path):
    h = ServerHarness()
    try:
        a, uid_a = register_client(h, tmp_path, "node-a", "a")
        b, uid_b = register_client(h, tmp_path, "node-b", "b")
        eng_a = e2e_engine(tmp_path, "engine-a")
        wire_publish(h, a, uid_a, eng_a)
        # node B's daemon loop (client_daemon R2.6 block): hello shows an
        # advertised head, lock_aum_since + ingest move B's head from
        # NOTHING to the advertised chain — first sight = adoption under
        # TOFU, logged loudly so the operator verifies out-of-band.
        hello = wire(h, {"action": "hello", "port": 51821}, b, uid_b)
        assert hello.get("lock_head") == eng_a.head()
        eng_b = LockEngine(str(tmp_path / "engine-b"))
        assert eng_b.head() is None and not eng_b.enabled
        cs = wire(h, {"action": "lock_aum_since",
                      "head": eng_b.head()}, b, uid_b)
        assert cs["status"] == "ok"
        adopting = eng_b.head() is None and bool(cs["aums"])
        eng_b.ingest(cs["aums"])
        assert adopting
        assert eng_b.enabled and eng_b.head() == eng_a.head()
        # second sync must be a no-op (idempotent replay, not re-adoption)
        before = eng_b.head()
        eng_b.ingest(cs["aums"])
        assert eng_b.head() == before
    finally:
        h.stop()


def test_e2e_lock_verify_flags_a_diverging_coordinator(tmp_path):
    h = ServerHarness()
    try:
        a, uid_a = register_client(h, tmp_path, "node-a", "a")
        eng = e2e_engine(tmp_path, "engine-a")
        wire_publish(h, a, uid_a, eng)
        # honest coordinator: local chain and advertised chain agree
        cs = wire(h, {"action": "lock_aum_since",
                      "head": eng.head()}, a, uid_a)
        aums = [cbor_decode(lk._b64d(x)) for x in cs["aums"]]
        res = eng.verify_against(aums, cs["head"],
                                 bool(cs.get("disabled")))
        assert res["consistent"] is True and res["head_now"] == eng.head()
        # tampered coordinator: advertises a head no chain we can derive
        # will ever reach -> `lock verify` exits nonzero with a warning
        head = eng.head()
        bad_head = ("a" if head[0] != "a" else "b") + head[1:]
        res = eng.verify_against([], bad_head, False)
        assert res["consistent"] is False
        assert any("unknown head" in w for w in res["warnings"])
    finally:
        h.stop()


def test_e2e_reload_never_creates_an_aum(tmp_path):
    h = ServerHarness()
    try:
        a, uid_a = register_client(h, tmp_path, "node-a", "a")
        eng = e2e_engine(tmp_path, "engine-a")
        tl_b, _ = make_tlk()
        eng.add_key(tl_b)
        wire_publish(h, a, uid_a, eng)
        chain_before = list(h.store.lock_relay.raw_aums())
        assert len(chain_before) == 2
        eng_dir = str(tmp_path / "engine-a")
        digest = lambda p: __import__("hashlib").sha256(
            open(p, "rb").read()).hexdigest()
        tka = os.path.join(eng_dir, "tka.json")
        tka_before = digest(tka)
        relay_file = h.store.lock_relay.path
        relay_before = digest(relay_file)
        # a policy/state reload = construct fresh engine + relay over the
        # SAME state. Chain-only growth: reloading must append nothing.
        eng2 = LockEngine(eng_dir)
        relay2 = LockRelay(relay_file)
        assert eng2.head() == eng.head()
        assert len(eng2._aum_objs()) == 2      # no new AUM locally
        assert relay2.raw_aums() == chain_before   # nor on the carrier
        assert digest(tka) == tka_before      # reload writes nothing
        assert digest(relay_file) == relay_before
        # and the reloaded engine still enforces identically
        node_pub = rand_node_pub()
        sig = eng2.sign_peer_node_key(node_pub)
        assert eng.verify_peer({"pubkey": node_pub,
                                "node_key_sig": sig}) is True
    finally:
        h.stop()


class _RelaylessStore:
    """The PgStore shape: a backend that carries NO lock relay. The
    server must answer lock actions with an explicit not_supported —
    never a silent no-op that would let nodes believe they replicated."""
    _HIDDEN = {"lock_relay", "lock_advertisement", "lock_publish_aum",
               "lock_chain", "lock_publish_sig", "lock_own_sig",
               "lock_attach_sigs"}

    def __init__(self, inner):
        object.__setattr__(self, "_inner", inner)

    def __getattr__(self, name):
        if name in _RelaylessStore._HIDDEN:
            raise AttributeError(name)
        return getattr(object.__getattribute__(self, "_inner"), name)


def test_e2e_relayless_backend_reports_not_supported(tmp_path):
    h = ServerHarness()
    try:
        a, uid_a = register_client(h, tmp_path, "node-a", "a")
        eng = e2e_engine(tmp_path, "engine-a")
        aum_b64 = lk._b64e(cbor_encode(eng._aum_objs()[-1]))
        h.store = _RelaylessStore(h.store)    # coordinator loses relay
        hello = wire(h, {"action": "hello", "port": 51820}, a, uid_a)
        assert hello["status"] == "ok"        # plain ops unaffected
        assert "lock_head" not in hello       # advertises nothing fake
        for action, extra in (
                ("lock_aum_publish", {"aum": aum_b64}),
                ("lock_aum_since", {"head": None}),
                ("nodekey_sig_publish", {"node_pub": a["node_pub"],
                                         "tlpub": eng.tlpub,
                                         "sig": "x"})):
            req = {"action": action}
            req.update(extra)
            r = wire(h, req, a, uid_a)
            assert r["status"] == "error" and r["code"] == "not_supported",\
                (action, r)
    finally:
        h.stop()


def test_e2e_enforcement_drops_unapproved_peers_into_report(tmp_path):
    h = ServerHarness()
    try:
        a, uid_a = register_client(h, tmp_path, "node-a", "a")
        b, _uid_b = register_client(h, tmp_path, "node-b", "b")
        c, _uid_c = register_client(h, tmp_path, "node-c", "c")
        eng = e2e_engine(tmp_path, "engine-a")
        wire_publish(h, a, uid_a, eng)
        # daemon self-approval path: our OWN node key signed under the
        # local TLK, else WE are the peer everyone locks out
        own = eng.sign_own_node_key(a["node_pub"])
        assert own
        r = wire(h, {"action": "nodekey_sig_publish",
                     "node_pub": a["node_pub"], "tlpub": own["tlpub"],
                     "sig": own["sig"]}, a, uid_a)
        assert r["status"] == "ok"
        # approve B only; C stays unsigned
        sig = eng.sign_peer_node_key(b["node_pub"])
        r = wire(h, {"action": "nodekey_sig_publish",
                     "node_pub": b["node_pub"], "tlpub": sig["tlpub"],
                     "sig": sig["sig"]}, a, uid_a)
        assert r["status"] == "ok"
        gp = wire(h, {"action": "get_peers"}, a, uid_a)
        peers = gp["peers"]
        state_dir = str(tmp_path / "daemon-state")
        os.makedirs(state_dir)
        kept, dropped = lock_filter_peers(eng, peers, state_dir)
        kept_pubs = {p["pubkey"] for p in kept}
        # get_peers excludes the requester; B verified, C did not
        assert kept_pubs == {b["node_pub"]}
        assert c["node_pub"] not in kept_pubs
        assert [d["pubkey"] for d in dropped] == [c["node_pub"]]
        import json as _json
        with open(os.path.join(state_dir, lk.LOCKED_OUT_FILE)) as f:
            report = _json.load(f)
        ent = report["peers"][0]
        assert ent["pubkey"] == c["node_pub"]
        assert ent["name"] == "node-c"
        # the report carries the EXACT approval command (card §2)
        assert "lock sign" in ent["cmd"] and c["node_pub"] in ent["cmd"]
    finally:
        h.stop()
