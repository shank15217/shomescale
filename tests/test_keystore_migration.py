"""F2: keystore migration must never put the pubkey in the privkey slot.

Legacy peers generated their WireGuard keypair client-side; the server
never held their private key. The original migration backfill wrote the
PUBKEY into the privkey field of the keystore entry, so any `get_keys`
handout returned a public key to be installed as a WireGuard private
key. Fixed contract: privkey=None + needs_rotation marker; key fetch
answers `rotation_required`; possession-proof auth keeps working
against the real pubkey.
"""

import json
import time
import uuid

from shomescale_store import PeersStore


def _legacy_peers_file(tmp_path, name="legacy-node"):
    peers = tmp_path / "peers.json"
    uid = str(uuid.uuid4())
    peers.write_text(json.dumps({
        uid: {
            "name": name,
            "uuid": uid,
            "pubkey": "dexYH8g1k0V+P9m2cQ8oZ3rJ5sL7tN9uV1wX3yZ5aBc=",
            "internal_ip": "100.64.0.5",
            "endpoint": "203.0.113.9:51820",
            "registered_at": time.time() - 86400,
            "last_hello": 0,
            "online": False,
        }
    }), encoding="utf-8")
    return peers, uid


def test_backfill_stores_pubkey_only(tmp_path):
    peers, uid = _legacy_peers_file(tmp_path)
    store = PeersStore(str(peers))
    entry = store.keys.keystore[uid]
    # R2.2: the server holds NO private slot at all for these peers
    # (the F2 bug — pubkey squatting in the privkey slot — is closed by
    # removing the slot entirely).
    assert "privkey" not in entry, \
        "F2/R2.2 regression: server must not carry a privkey slot"
    assert store.keys.escrow.get(uid) is None
    assert entry["pubkey"] == json.loads(peers.read_text())[uid]["pubkey"]
    assert entry.get("needs_rotation") is True
    assert entry["key_generation"] == 1


def test_get_peer_keys_refuses_placeholder(tmp_path):
    peers, uid = _legacy_peers_file(tmp_path)
    store = PeersStore(str(peers))
    # Never hand out pubkey-as-privkey key material...
    assert store.get_peer_keys(uid) is None
    # ...but a properly registered peer still gets its real privkey.
    store2 = PeersStore(str(tmp_path / "fresh.json"))
    ok, resp = store2.register("new-node", "A" * 43 + "=",
                               "203.0.113.1:51820")
    assert ok
    keys = store2.get_peer_keys(resp["uuid"])
    assert keys and keys["privkey"] != keys["pubkey"]


def test_get_keys_dispatch_reports_rotation_required(tmp_path):
    import server as server_mod
    peers, uid = _legacy_peers_file(tmp_path)
    store = PeersStore(str(peers))
    resp = server_mod._dispatch_peer(
        "get_keys", {"uuid": uid}, {"uuid": uid, "grace": False},
        ("203.0.113.9", 51820), store)
    assert resp["status"] == "error"
    assert resp["code"] == "rotation_required", resp
    assert "keys" not in resp
