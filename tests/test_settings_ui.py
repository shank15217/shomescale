"""P4 (t_d5c2e80d): per-device settings UI on the reserved stub address.

The UI binds ONLY device-local addresses (loopback + reserved Quad100
while placed), serves read-only status plus the single accept_dns
toggle, and refuses everything else. Tests bind 127.0.0.1 on ephemeral
ports inside the test process (G4 contract: loopback).
"""

import json
import os
import sys
import urllib.error
import urllib.request

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
import client_stub as client_stub_module
import client_settings_ui as ui


class FakeStub:
    def __init__(self, placed):
        self.placed = placed

    def runner(self, argv):
        out = ("inet %s/32" % shared.STUB_ADDRESS if self.placed
               else "inet 127.0.0.1/8")
        return 0, out


def _get(base, path):
    with urllib.request.urlopen(base + path, timeout=5) as r:
        return r.status, r.read()


def _post(base, path, body, raw=False):
    data = body if raw else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


@pytest.fixture
def server(tmp_path):
    config_file = tmp_path / "config.json"
    config_file.write_text(json.dumps(
        {"name": "dev1", "uuid": "abcd1234-0000", "accept_dns": True}))
    handle = ui.start(lambda: {"device": {"name": "dev1"},
                               "accept_dns": True,
                               "stub": {"address": shared.STUB_ADDRESS}},
                      str(config_file), hosts=["127.0.0.1"], port=0)
    assert handle, "loopback bind must succeed in the test world"
    port = handle["servers"][0].server_address[1]
    handle["base"] = "http://127.0.0.1:%d" % port
    handle["config_file"] = config_file
    yield handle
    ui.shutdown(handle)


def test_bind_addresses_device_local_only(monkeypatch):
    # The probe path uses shutil.which("ip"); the fake runner stands in
    # for iproute2 so this is deterministic on any runner.
    monkeypatch.setattr(client_stub_module.shutil, "which",
                        lambda name: "/usr/bin/ip")
    assert ui.bind_addresses(runner=FakeStub(False).runner) == ["127.0.0.1"]
    assert ui.bind_addresses(runner=FakeStub(True).runner) == \
        ["127.0.0.1", shared.STUB_ADDRESS]
    # Anything outside the device-local set is filtered, whoever asks.
    assert ui.bind_addresses(hosts=["0.0.0.0", "100.64.0.7",
                                    shared.STUB_ADDRESS]) == \
        [shared.STUB_ADDRESS]


def test_status_endpoint(server):
    code, body = _get(server["base"], "/api/v1/status")
    assert code == 200
    doc = json.loads(body)
    assert doc["device"]["name"] == "dev1"
    assert doc["stub"]["address"] == shared.STUB_ADDRESS


def test_index_page_mentions_reserved_address(server):
    code, body = _get(server["base"], "/")
    assert code == 200
    assert shared.STUB_ADDRESS in body.decode()


def test_accept_dns_toggle_persists_0600(server):
    code, body = _post(server["base"], "/api/v1/settings",
                       {"accept_dns": False})
    assert code == 200, body
    doc = json.loads(server["config_file"].read_text())
    assert doc["accept_dns"] is False
    mode = server["config_file"].stat().st_mode & 0o777
    assert mode == 0o600, "config with key material must stay owner-only"


def test_validation_rejects_and_changes_nothing(server):
    before = server["config_file"].read_bytes()
    for bad, why in (
        ({"accept_dns": "yes"}, "string not bool"),
        ({"accept_dns": True, "extra": 1}, "unexpected field"),
        ({"magicdns": True}, "not our setting"),
    ):
        code, _ = _post(server["base"], "/api/v1/settings", bad)
        assert code == 400, why
    code, _ = _post(server["base"], "/api/v1/settings", b"not json",
                    raw=True)
    assert code == 400
    assert server["config_file"].read_bytes() == before


def test_unknown_paths_and_methods(server):
    with pytest.raises(urllib.error.HTTPError) as e:
        _get(server["base"], "/etc/passwd")
    assert e.value.code == 404
    req = urllib.request.Request(server["base"] + "/api/v1/status",
                                 method="PUT", data=b"{}")
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(req, timeout=5)
    assert e.value.code == 405


def test_shutdown_idempotent(tmp_path):
    config = tmp_path / "c.json"
    config.write_text("{}")
    handle = ui.start(lambda: {}, str(config), hosts=["127.0.0.1"], port=0)
    ui.shutdown(handle)
    ui.shutdown(handle)
    ui.shutdown(None)


def test_start_refuses_when_nothing_can_bind(tmp_path):
    """Explicit refusal contract: no silent half-start. Port 70000 is
    unbindable -> handle is None, never a partial handle."""
    config = tmp_path / "c.json"
    config.write_text("{}")
    handle = ui.start(lambda: {}, str(config), hosts=["127.0.0.1"],
                      port=70000)
    assert handle is None
