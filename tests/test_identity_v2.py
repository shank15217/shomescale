"""Key-hierarchy v2 (R2.2): client-generated keys, no server-side escrow.

Required coverage (card t_275ba4fc):
  1. No private key on disk server-side — grep assertion over EVERY
     file the server writes, plus a value-level check that the client's
     actual node private key never appears in server state.
  2. Rotation proof requires BOTH keys: current node key (auth-v1
     wg-keyproof, enforced at the wire gate) and device key Ed25519
     signature over the canonical rotate message (enforced by the store).
  3. A stale device record after a re-install is rejected.
  4. device_id is stable across three node-key rotations.
  5. Legacy migration removes the stored private key.

Plus: dual-accept window (register with device/node pubs OR legacy
name+pubkey), identity/IP/ACL position surviving rotation, and signed
device records.
"""

import json
import os
import sys
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_identity as ident
from shomescale_store import PeersStore
from shomescale_rotation import ESCROW_FILE, PUBKEYS_FILE

from tests.test_auth import ServerHarness, fake_generate_keypair

EP = "203.0.113.7:51820"


def make_store(tmp_path):
    base = tmp_path / "server"
    base.mkdir(parents=True, exist_ok=True)
    return PeersStore(str(base / "peers.json"))


def client_keys(tmp_path, tag="a"):
    """A client installation: device.key + node.key under state/<tag>."""
    state = tmp_path / "client" / tag
    state.mkdir(parents=True)
    device_pub, device_seed = ident.load_or_create_device_key(str(state))
    node_priv, node_pub = ident.load_or_create_node_key(str(state))
    return {"dir": str(state), "device_pub": device_pub,
            "device_seed": device_seed, "node_priv": node_priv,
            "node_pub": node_pub}


def enroll_fields(client, name):
    msg, sig = ident.sign_enroll(client["device_seed"], client["device_pub"],
                                 client["node_pub"], name)
    return msg, sig


def register_v2(store, name, client, endpoint=EP):
    msg, sig = enroll_fields(client, name)
    ok, resp = store.register_v2(name, client["device_pub"],
                                 client["node_pub"], endpoint,
                                 enroll_msg=msg, device_sig=sig)
    assert ok, resp
    return resp


def rotate_v2(store, uid, client, old_node_pub, new_node_pub,
              nonce="n1", device_pub=None, seed=None):
    msg, sig = ident.sign_rotate(seed or client["device_seed"], uid,
                                 old_node_pub, new_node_pub, nonce)
    return store.rotate_node(uid, new_node_pub, rotate_msg=msg,
                             device_sig=sig,
                             device_pub=device_pub if device_pub is not None
                             else client["device_pub"])


def server_written_files(store):
    """Every file the server persists (peers, pubkeys, escrow, devices,
    signing identity, ACLs...)."""
    out = []
    for root, _dirs, files in os.walk(os.path.dirname(store.peers_file)):
        for f in files:
            out.append(os.path.join(root, f))
    return out


# ---------------------------------------------------------------------------
# 1. No private material server-side
# ---------------------------------------------------------------------------

def test_no_private_key_ever_written_server_side(tmp_path):
    store = make_store(tmp_path)
    client = client_keys(tmp_path)
    resp = register_v2(store, "alice", client)

    # A full life: heartbeat, peer fetch, one node-key rotation.
    assert store.hello(resp["uuid"], EP)[0]
    np2 = ident.new_node_key()
    ok, r = rotate_v2(store, resp["uuid"], client, client["node_pub"],
                      ident.node_pub_for(np2))
    assert ok, r

    for path in server_written_files(store):
        text = open(path, "rb").read()
        assert b"privkey" not in text, \
            f"private-key field written to {path}"
        assert client["node_priv"].encode() not in text, \
            f"client node private key written to {path}"
        assert np2.encode() not in text, \
            f"rotated node private key written to {path}"
        assert b"device_seed" not in text

    # And the client's real node key must be in NO server file (values,
    # not just field names) — checked above; escrow must not exist at all
    # for a pure-v2 fleet.
    escrow = os.path.join(os.path.dirname(store.peers_file), ESCROW_FILE)
    assert not os.path.exists(escrow)


def test_device_record_holds_public_material_only(tmp_path):
    store = make_store(tmp_path)
    client = client_keys(tmp_path)
    resp = register_v2(store, "bob", client)
    rec = store.devices.get(resp["device_id"])
    assert rec and rec["node_pub"] == client["node_pub"]
    assert rec["device_pub"] == client["device_pub"]
    assert store.devices.verify_record(rec)
    tampered = dict(rec, tags=["liar"])
    assert not store.devices.verify_record(tampered)
    for forbidden in ("privkey", "seed", "private"):
        assert forbidden not in json.dumps(rec)


# ---------------------------------------------------------------------------
# 2. Rotation requires BOTH proofs
# ---------------------------------------------------------------------------

def test_rotation_requires_device_signature(tmp_path):
    store = make_store(tmp_path)
    client = client_keys(tmp_path)
    uid = register_v2(store, "carol", client)["uuid"]

    new_pub = ident.node_pub_for(ident.new_node_key())
    # No signature at all -> refused.
    ok, resp = store.rotate_node(uid, new_pub)
    assert not ok and resp["code"] == "auth_required"

    # Signature from the WRONG device key -> refused.
    rogue = client_keys(tmp_path, tag="rogue")
    ok, resp = rotate_v2(store, uid, client, client["node_pub"], new_pub,
                         seed=rogue["device_seed"])
    assert not ok and resp["code"] == "invalid_proof"

    # Signature over someone else's binding -> refused.
    msg, sig = ident.sign_rotate(client["device_seed"], "other-uid",
                                 client["node_pub"], new_pub, "n1")
    ok, resp = store.rotate_node(uid, new_pub, rotate_msg=msg,
                                 device_sig=sig,
                                 device_pub=client["device_pub"])
    assert not ok
    assert store.keys.get_pubkey(uid)[0] == client["node_pub"]

    # Both proofs present (node key proven at the wire gate upstream,
    # device signature here) -> accepted.
    ok, resp = rotate_v2(store, uid, client, client["node_pub"], new_pub)
    assert ok, resp


def test_wire_rotation_gate_requires_old_node_key(tmp_path):
    """The node-key half of the proof is enforced by auth-v1 itself."""
    from shomescale_auth import authed_request
    srv = ServerHarness()
    try:
        client = client_keys(tmp_path)
        msg, sig = enroll_fields(client, "dave")
        resp = srv.raw({"action": "register", "name": "dave", "port": 51820,
                        "device_pub": client["device_pub"],
                        "node_pub": client["node_pub"],
                        "enroll": msg, "device_sig": sig})
        assert resp["status"] == "ok", resp
        uid = resp["uuid"]

        new_pub = ident.node_pub_for(ident.new_node_key())

        def proof_fields(server_nonce):
            m, s = ident.sign_rotate(client["device_seed"], uid,
                                     client["node_pub"], new_pub,
                                     server_nonce)
            return {"new_node_pub": new_pub, "rotate": m, "device_sig": s}

        # Authenticated with the CURRENT node key -> rotate succeeds.
        resp = authed_request("127.0.0.1", srv.port,
                              {"action": "rotate", "uuid": uid},
                              peer={"uuid": uid, "privkey":
                                    client["node_priv"]},
                              proof_fields=proof_fields)
        assert resp["status"] == "ok", resp
        assert resp["key_generation"] == 2

        # A peer that does not hold the registered node key cannot even
        # reach the rotate logic: it dies at the wg-keyproof gate.
        resp = authed_request("127.0.0.1", srv.port,
                              {"action": "rotate", "uuid": uid},
                              peer={"uuid": uid,
                                    "privkey": ident.new_node_key()},
                              proof_fields=proof_fields)
        assert resp["status"] != "ok"
        assert resp.get("code") in ("invalid_proof", "auth_required")
    finally:
        srv.stop()


# ---------------------------------------------------------------------------
# 3. Stale device record after re-install is rejected
# ---------------------------------------------------------------------------

def test_reinstalled_device_cannot_speak_for_old_binding(tmp_path):
    store = make_store(tmp_path)
    client = client_keys(tmp_path)
    uid = register_v2(store, "erin", client)["uuid"]

    # The machine is reinstalled: fresh device key, old node key reused.
    fresh = client_keys(tmp_path, tag="reinstall")
    ok, resp = rotate_v2(store, uid, client, client["node_pub"],
                         ident.node_pub_for(ident.new_node_key()),
                         device_pub=fresh["device_pub"])
    assert not ok and resp["code"] == "stale_device"

    # Replaying the ORIGINAL enroll (device still enrolled, node key it
    # already replaced) must not roll the peer back to a dead key.
    np2 = ident.new_node_key()
    np2_pub = ident.node_pub_for(np2)
    ok, r = rotate_v2(store, uid, client, client["node_pub"], np2_pub)
    assert ok, r
    msg, sig = enroll_fields(client, "erin")  # node_pub = ORIGINAL key
    msg["node_pub"] = client["node_pub"]
    ok, resp = store.register_v2("erin", client["device_pub"],
                                 client["node_pub"], EP,
                                 enroll_msg=msg, device_sig=sig)
    assert not ok and resp["code"] == "stale_binding"


# ---------------------------------------------------------------------------
# 4. device_id stable across three rotations (identity survives churn)
# ---------------------------------------------------------------------------

def test_device_id_stable_across_three_rotations(tmp_path):
    store = make_store(tmp_path)
    client = client_keys(tmp_path)
    resp = register_v2(store, "frank", client)
    uid, device_id, ip = resp["uuid"], resp["device_id"], resp["internal_ip"]
    assert device_id == ident.device_id_for_pub(client["device_pub"])

    current_pub = client["node_pub"]
    pubs = []
    for gen in (2, 3, 4):
        npub = ident.node_pub_for(ident.new_node_key())
        ok, r = rotate_v2(store, uid, client, current_pub, npub,
                          nonce=f"n{gen}")
        assert ok, r
        assert r["device_id"] == device_id
        assert r["key_generation"] == gen
        current_pub = npub
        pubs.append(npub)

    info = store.peers[uid]
    assert info["pubkey"] == current_pub          # newest key installed
    assert info["device_id"] == device_id         # durable subject stable
    assert info["internal_ip"] == ip              # IP unchanged
    assert info["name"] == "frank"                # name unchanged
    assert info["uuid"] == device_id              # uuid alias unchanged
    # Viewed from another node (own identity is excluded from one's own
    # netmap by design), the peer still resolves to the same IP/name with
    # the NEWEST key.
    store.hello(uid, EP)
    witness = client_keys(tmp_path, tag="witness")
    wresp = register_v2(store, "witness", witness)
    store.hello(wresp["uuid"], EP)
    peers = store.get_peers(source_name="witness")
    me = [p for p in peers if p["name"] == "frank"][0]
    assert me["pubkey"] == current_pub
    assert me["allowed_ips"] == ip + "/32"        # ACL position unchanged


# ---------------------------------------------------------------------------
# 5. Legacy migration removes the private key
# ---------------------------------------------------------------------------

def test_legacy_migration_deletes_server_private_key(tmp_path):
    store = make_store(tmp_path)
    with unittest.mock.patch("shomescale_rotation.generate_keypair",
                             fake_generate_keypair):
        ok, resp = store.register("gina", "", EP)
    assert ok
    uid = resp["uuid"]
    assert resp.get("legacy_escrow") is not None or \
        store.peers[uid]["legacy_escrow"] is True
    escrow_path = os.path.join(os.path.dirname(store.peers_file),
                               ESCROW_FILE)
    assert store.keys.escrow.get(uid)
    # The escrow quarantine exists while migration is pending...
    assert os.path.exists(escrow_path)
    stored_priv = store.keys.escrow[uid]

    # ...and the first proven rotate (old node key via auth + fresh device
    # signature) removes it, per-peer.
    client = client_keys(tmp_path)
    old_pub = store.keys.get_pubkey(uid)[0]
    new_pub = ident.node_pub_for(ident.new_node_key())
    ok, r = rotate_v2(store, uid, client, old_pub, new_pub)
    assert ok, r
    assert store.keys.escrow.get(uid) is None
    assert not os.path.exists(escrow_path), \
        "empty quarantine must be deleted: a fleet with no escrow has no file"

    # Identity survived; provenance flipped to client; no private
    # material anywhere on disk anymore.
    assert store.peers[uid]["internal_ip"] == resp["internal_ip"]
    assert store.peers[uid]["legacy_escrow"] is False
    assert store.keys.provenance(uid) == "client"
    for path in server_written_files(store):
        text = open(path, "rb").read()
        assert b"privkey" not in text, path
        assert stored_priv.encode() not in text, path


def test_keystore_json_bulk_escrow_migrated_away(tmp_path):
    base = tmp_path / "server"
    base.mkdir()
    # Emulate an upgraded host that still holds the legacy bulk file.
    legacy = {
        "u1": {"privkey": "a" * 43 + "=", "pubkey": "b" * 43 + "=",
               "key_generation": 3, "revoked": False},
        "u2": {"privkey": "c" * 43 + "=", "pubkey": "d" * 43 + "=",
               "key_generation": 1, "revoked": True},
    }
    with open(base / "keystore.json", "w") as f:
        json.dump(legacy, f)
    store = PeersStore(str(base / "peers.json"))
    assert not (base / "keystore.json").exists(), \
        "bulk escrow file must be deleted on first load"
    assert store.keys.keystore["u1"]["provenance"] == "escrow"
    assert store.keys.escrow.get("u1") == "a" * 43 + "="
    assert "u2" not in store.keys.escrow, "revoked escrow dropped outright"
    pub_text = (base / PUBKEYS_FILE).read_bytes()
    assert b"privkey" not in pub_text


# ---------------------------------------------------------------------------
# Dual-accept window (the 10 Pis keep working)
# ---------------------------------------------------------------------------

def test_dual_accept_legacy_and_v2_coexist(tmp_path):
    srv = ServerHarness()
    from shomescale_auth import authed_request
    try:
        # OLD client: name+pubkey register, server hands back privkey.
        with unittest.mock.patch("shomescale_rotation.generate_keypair",
                                 fake_generate_keypair):
            legacy = srv.raw({"action": "register", "name": "pi-1",
                              "pubkey": "", "port": 51820})
        assert legacy["status"] == "ok"
        assert legacy.get("privkey") and legacy.get("legacy_escrow") is True

        # NEW client: full v2 enroll, nothing private comes back.
        client = client_keys(tmp_path)
        msg, sig = enroll_fields(client, "newbox")
        v2 = srv.raw({"action": "register", "name": "newbox", "port": 51820,
                      "device_pub": client["device_pub"],
                      "node_pub": client["node_pub"],
                      "enroll": msg, "device_sig": sig})
        assert v2["status"] == "ok", v2
        assert "privkey" not in v2
        assert v2["device_id"] == ident.device_id_for_pub(
            client["device_pub"])

        # Legacy peer still works on the old envelope...
        r = authed_request("127.0.0.1", srv.port,
                           {"action": "hello", "uuid": legacy["uuid"],
                            "port": 51820},
                           peer={"uuid": legacy["uuid"],
                                 "privkey": legacy["privkey"]})
        assert r["status"] == "ok", r
        # ...and they see each other in each other's netmaps (self is
        # excluded from one's own peer list by design — the WG config
        # section only carries the OTHER nodes).
        r = authed_request("127.0.0.1", srv.port, {"action": "get_peers"},
                           peer={"uuid": v2["uuid"],
                                 "privkey": client["node_priv"]})
        assert "pi-1" in {p["name"] for p in r["peers"]}
        r = authed_request("127.0.0.1", srv.port, {"action": "get_peers"},
                           peer={"uuid": legacy["uuid"],
                                 "privkey": legacy["privkey"]})
        newbox = [p for p in r["peers"] if p["name"] == "newbox"]
        assert newbox and newbox[0]["device_id"], \
            "v2 provenance must be visible in the netmap"
    finally:
        srv.stop()


def test_v2_enroll_rejects_forged_device_signature(tmp_path):
    srv = ServerHarness()
    try:
        client = client_keys(tmp_path)
        msg, sig = enroll_fields(client, "mallory")
        # Swap the claimed node_pub AFTER signing: signature no longer
        # covers what is being registered.
        bad = dict(msg, node_pub=ident.node_pub_for(ident.new_node_key()))
        resp = srv.raw({"action": "register", "name": "mallory",
                        "port": 51820, "device_pub": client["device_pub"],
                        "node_pub": bad["node_pub"],
                        "enroll": bad, "device_sig": sig})
        assert resp["status"] != "ok"
        assert resp.get("code") == "invalid_proof"
    finally:
        srv.stop()
