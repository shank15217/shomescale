"""R2.8 L2 follow-up (t_396105fe): `server.py ca ...` CLI subprocess regression.

The `ca issue` CLI crash (AttributeError: Namespace has no 'kind' — only
`ca init`/`ca status` define --kind) was caught only by a manual smoke run.
These tests drive the CLI as a subprocess so the product surface stays
covered end-to-end: init -> issue -> cert parses, and unknown-peer denial
exits 2.
"""
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_ca
import shomescale_identity as ident
import shomescale_serve as serve
from shomescale_store import PeersStore

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_PY = os.path.join(REPO, "server.py")


def run_cli(cwd, *args):
    return subprocess.run([sys.executable, SERVER_PY, *args], cwd=cwd,
                          capture_output=True, text=True, timeout=120)


@pytest.fixture()
def coord(tmp_path):
    """Scratch coordinator state dir + one enrolled node with tls_pub."""
    d = tmp_path / "coord"
    d.mkdir()
    state = tmp_path / "node-state"
    state.mkdir()
    device_pub, seed = ident.load_or_create_device_key(str(state))
    _, node_pub = ident.load_or_create_node_key(str(state))
    msg, sig = ident.sign_enroll(seed, device_pub, node_pub, "node-b")
    _, tls_pub = serve.load_or_create_node_tls_key(str(state))
    store = PeersStore(str(d / "peers.json"))
    ok, resp = store.register_v2("node-b", device_pub, node_pub,
                                 "203.0.113.7:51820",
                                 enroll_msg=msg, device_sig=sig)
    assert ok, resp
    store.set_tls_pub(resp["uuid"], tls_pub)
    return str(d)


def test_ca_cli_init_then_issue_end_to_end(coord):
    r = run_cli(coord, "ca", "init")
    assert r.returncode == 0, r.stderr
    assert "fingerprint:  sha256:" in r.stdout

    # Regression: this crashed with AttributeError before the fix.
    r = run_cli(coord, "ca", "issue", "--name", "node-b", "--out", "node.crt")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "subject:     node-b.home.shomescale" in r.stderr

    with open(os.path.join(coord, "node.crt")) as f:
        pem = f.read()
    der = shomescale_ca.pem_decode(pem, "CERTIFICATE")
    assert b"node-b.home.shomescale" in der  # SAN baked in
    nb, na = shomescale_ca.parse_validity(der)
    assert na > nb  # sane 30-day window


def test_ca_cli_issue_unknown_peer_denied(coord):
    r = run_cli(coord, "ca", "init")
    assert r.returncode == 0, r.stderr
    r = run_cli(coord, "ca", "issue", "--name", "ghost")
    assert r.returncode == 2
    assert "Unknown peer name" in r.stdout
