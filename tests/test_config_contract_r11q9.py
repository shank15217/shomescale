"""R11-Q9: config precedence + validation contract (R10-AUDIT-CODE §3.9).

Three promises pinned here:
1. Relay map: an operator-configured map is a STARTUP-TIME contract —
   ``validate_relay_map_config`` refuses a broken map; the lazy getter
   keeps its never-raise request-path contract but records the failure so
   callers can tell 'no map configured' from 'map file is broken'; and
   the lazy-load path no longer deadlocks (regression test, threaded).
2. Client config: unknown top-level keys in the state file produce a
   WARNING naming the keys — a typo must not silently become default
   behaviour — while known documents load warning-free.
3. docs/CLI.md carries the precedence table (presence gate; semantics of
   each row verified when the table was written).
"""
import json
import logging
import pathlib
import threading

import pytest

import client_daemon
import server
import shomescale_relaymap as relaymap

REPO = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture()
def clean_relay_map(monkeypatch):
    """Neutralize both the env var and the module-global map/error."""
    monkeypatch.delenv("SHOMESCALE_RELAY_MAP", raising=False)
    monkeypatch.setattr(server, "_RELAY_MAP", None)
    monkeypatch.setattr(server, "_RELAY_MAP_ERROR", None)
    yield


# ----------------------------------------------------- 1. relay map contract

def test_no_map_configured_is_healthy_absent(clean_relay_map):
    assert server.validate_relay_map_config() is None
    assert server.get_relay_map_object() is None
    assert server.get_relay_map_error() is None  # absent != broken


def test_valid_map_file_loads_and_installs(clean_relay_map, monkeypatch,
                                           tmp_path):
    path = tmp_path / "relaymap.json"
    path.write_text(relaymap.default_relay_map().to_json())
    monkeypatch.setenv("SHOMESCALE_RELAY_MAP", str(path))
    rmap = server.validate_relay_map_config()
    assert rmap is not None
    assert server.get_relay_map_object() is rmap
    assert server.get_relay_map_error() is None


def test_broken_map_is_a_startup_failure(clean_relay_map, monkeypatch,
                                         tmp_path):
    path = tmp_path / "relaymap.json"
    path.write_text("{ not json")
    monkeypatch.setenv("SHOMESCALE_RELAY_MAP", str(path))
    with pytest.raises(server.RelayMapConfigError) as exc:
        server.validate_relay_map_config()
    assert str(path) in str(exc.value)
    # ...and the runtime getter classifies it as BROKEN, not absent.
    assert server.get_relay_map_object() is None
    err = server.get_relay_map_error()
    assert err is not None, "broken map must be distinguishable from absent"


def test_repaired_map_clears_the_error(clean_relay_map, monkeypatch,
                                       tmp_path):
    path = tmp_path / "relaymap.json"
    path.write_text("{ not json")
    monkeypatch.setenv("SHOMESCALE_RELAY_MAP", str(path))
    with pytest.raises(server.RelayMapConfigError):
        server.validate_relay_map_config()
    assert server.get_relay_map_object() is None
    path.write_text(relaymap.default_relay_map().to_json())
    rmap = server.get_relay_map_object()   # lazy recovery, no restart
    assert rmap is not None
    assert server.get_relay_map_error() is None


def test_lazy_load_cannot_deadlock(clean_relay_map, monkeypatch, tmp_path):
    """Regression: the pre-R11-Q9 getter held _RELAY_MAP_LOCK, then
    load_relay_map() re-entered it through set_relay_map() (non-reentrant)
    — the first get_relay_map request with an env-configured map hung
    forever. Run the lazy path on a watchdog thread so a regression
    FAILS fast instead of hanging the suite."""
    path = tmp_path / "relaymap.json"
    path.write_text(relaymap.default_relay_map().to_json())
    monkeypatch.setenv("SHOMESCALE_RELAY_MAP", str(path))
    outcome = {}

    def getter():
        outcome["map"] = server.get_relay_map_object()

    t = threading.Thread(target=getter, daemon=True)
    t.start()
    t.join(timeout=10.0)
    assert not t.is_alive(), "get_relay_map_object() deadlocked"
    assert outcome.get("map") is not None


def test_set_relay_map_clears_stale_error(clean_relay_map, monkeypatch):
    monkeypatch.setattr(server, "_RELAY_MAP_ERROR", "old failure")
    server.set_relay_map(relaymap.default_relay_map())
    assert server.get_relay_map_error() is None


# -------------------------------------------------- 2. client config warnings

def _write_state(tmp_path, doc):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(doc))
    return str(path)


_FULL_STATE = {
    "name": "pi01", "uuid": "u-1", "device_id": "d-1", "key_schema": 2,
    "key_generation": 1, "pubkey": "pub", "internal_ip": "100.64.0.5",
    "listen_port": 51820, "server_host": "10.0.0.1", "server_port": 9443,
    "server_fingerprint": "aa", "safe_mode": False, "accept_dns": True,
    "peer_cache_ttl_seconds": 300, "last_good_epoch": 7,
}


def test_known_document_loads_without_warnings(tmp_path, caplog):
    cfg_path = _write_state(tmp_path, _FULL_STATE)
    with caplog.at_level(logging.WARNING, logger="shomescale-daemon"):
        cfg = client_daemon.load_config(cfg_path)
    assert cfg["name"] == "pi01"
    assert "unknown key" not in caplog.text


def test_unknown_keys_warn_but_never_break_loading(tmp_path, caplog):
    doc = dict(_FULL_STATE)
    doc["nat_travrsal"] = True          # typo: silently off before Q9
    doc["port_sprey"] = {"budget": 5}
    cfg_path = _write_state(tmp_path, doc)
    with caplog.at_level(logging.WARNING, logger="shomescale-daemon"):
        cfg = client_daemon.load_config(cfg_path)
    assert cfg is not None, "warnings must not refuse to load (V1.2 note)"
    assert "nat_travrsal" in caplog.text
    assert "port_sprey" in caplog.text


def test_missing_or_empty_config_is_quiet(tmp_path, caplog):
    missing = str(tmp_path / "nothing.json")
    with caplog.at_level(logging.WARNING, logger="shomescale-daemon"):
        assert client_daemon.load_config(missing) in (None, {})
    assert "unknown key" not in caplog.text


def test_every_known_key_is_referenced_in_runtime_sources():
    """The known set may not rot into a graveyard of phantom keys: each
    entry must be read or written somewhere in the client runtime code."""
    sources = "\n".join(p.read_text()
                        for p in sorted(REPO.glob("client*.py")))
    orphans = [k for k in client_daemon.KNOWN_CONFIG_KEYS
               if f'"{k}"' not in sources]
    assert not orphans, f"KNOWN_CONFIG_KEYS entries no longer used: {orphans}"


# ------------------------------------------------------ 3. docs precedence

def test_cli_docs_document_config_precedence():
    doc = (REPO / "docs" / "CLI.md").read_text()
    assert "Configuration precedence" in doc
    # The headline order and the two env-overridden knobs most likely to
    # surprise an operator must appear by name.
    assert "flag > environment > file" in doc or \
        "environment > flag" in doc or "flag > env" in doc
    for var in ("SHOMESCALE_STATE_DIR", "SHOMESCALE_RELAY_MAP",
                "SHOMESCALE_ENROLL_TOKEN"):
        assert var in doc
