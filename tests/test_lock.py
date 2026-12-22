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
