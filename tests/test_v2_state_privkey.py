"""v1.0.0 deployment regression: v2 node key never persisted in state.json."""

import json

import client_daemon
import shomescale_identity as ident


def test_v2_load_config_attaches_node_key_and_persist_strips_it(tmp_path):
    state = tmp_path / "state.json"
    node_priv, node_pub = ident.load_or_create_node_key(str(tmp_path))
    state.write_text(json.dumps({
        "name": "n1", "uuid": "u1", "device_id": "d1", "key_schema": 2,
        "pubkey": node_pub, "internal_ip": "100.64.0.1",
        "listen_port": 51820, "key_generation": 1,
    }))
    cfg = client_daemon.load_config(str(state))
    assert cfg["privkey"] == node_priv
    # Persisting an in-memory config must never leak the v2 private key.
    client_daemon._save_config(str(state), cfg)
    disk = json.loads(state.read_text())
    assert "privkey" not in disk
    assert "privkey" not in state.read_text()
    # Reload still works from node.key after a save round-trip.
    assert client_daemon.load_config(str(state))["privkey"] == node_priv
