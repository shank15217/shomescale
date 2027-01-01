"""R10-M3 real-kernel proof: co-located wg0 + wg-exit0 on the documented
port split (51820 mesh / 51821 exit) inside ONE network namespace.

Audit t_1122cfc9 M3 required an e2e row before any HA/co-located guidance.
Rows:
  1. both interfaces come UP in one netns with the split ports;
  2. client_exit._mesh_listen_port parses the REAL `wg show` output;
  3. a third interface attempting the already-bound 51820 FAILS — the
     collision is real (which is why enable_exit_serving refuses up
     front; the refusal unit rows live in tests/test_exit_serve_colocated.py).

SKIP-guarded exactly like tests/test_netns_exit_s3c.py: root +
SHOMESCALE_NETNS_TESTS=1 + wg tooling + kernel WG module (probed, not
assumed). Unique namespace name so sibling testbeds cannot collide.
"""

import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_exit  # noqa: E402

pytestmark = [
    pytest.mark.netns,
    pytest.mark.skipif(
    not (os.geteuid() == 0
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"
         and shutil.which("ip") and shutil.which("wg")
         and shutil.which("wg-quick")),
    reason="needs root + wg/wg-quick + SHOMESCALE_NETNS_TESTS=1")]

NS = "r10col"
# Ubuntu's AppArmor profile confines wg-quick to configs UNDER
# /etc/wireguard (same convention as tests/test_netns_exit_s3c.py — a key
# in /tmp dies fopen EACCES inside the confined profile).
CONF_DIR = "/etc/wireguard/r10col"


def _host(*cmd, check=False):
    return subprocess.run(list(cmd), capture_output=True, text=True,
                          check=check)


def _ns(*cmd, check=False):
    return _host("ip", "netns", "exec", NS, *cmd, check=check)


@pytest.fixture()
def netns():
    _host("ip", "netns", "del", NS)          # pre-clean a crashed prior run
    shutil.rmtree(CONF_DIR, ignore_errors=True)
    r = _host("ip", "netns", "add", NS)
    assert r.returncode == 0, r.stderr
    _ns("ip", "link", "set", "lo", "up")
    # probe the WireGuard kernel module INSIDE the namespace (absent
    # module => loud skip, not a red row)
    probe = _ns("ip", "link", "add", "wgprobe", "type", "wireguard")
    if probe.returncode != 0:
        _host("ip", "netns", "del", NS)
        pytest.skip("kernel WireGuard module unavailable: %s"
                    % probe.stderr.strip())
    _ns("ip", "link", "del", "wgprobe")
    os.makedirs(CONF_DIR, mode=0o700, exist_ok=True)
    yield
    _host("ip", "netns", "del", NS)
    shutil.rmtree(CONF_DIR, ignore_errors=True)


def _key():
    return _host("wg", "genkey", check=True).stdout.strip()


def _conf(name, port, addr):
    path = os.path.join(CONF_DIR, name + ".conf")
    with open(path, "w") as f:
        os.chmod(path, 0o600)                 # private-key bearing
        f.write("[Interface]\n"
                "PrivateKey = %s\n"
                "Address = %s\n"
                "ListenPort = %d\n" % (_key(), addr, port))
    return path


def test_split_ports_coloquate_and_collision_is_refused(netns):
    mesh_conf = _conf("wg0", 51820, "10.99.77.1/24")
    exit_conf = _conf("wg-exit0", 51821, "100.64.99.1/32")

    up1 = _ns("wg-quick", "up", mesh_conf)
    assert up1.returncode == 0, up1.stderr
    up2 = _ns("wg-quick", "up", exit_conf)
    assert up2.returncode == 0, up2.stderr
    try:
        both = _ns("wg", "show", check=True).stdout
        assert "wg0" in both and "wg-exit0" in both

        # the production parser against REAL wg state (netns runner)
        assert client_exit._mesh_listen_port(
            client_exit.netns_runner(NS)) == 51820
        assert client_exit._serve_listen_port(
            client_exit.netns_runner(NS)) == 51821

        # row 3: the collision the refusal guards against is real
        clash_conf = _conf("wg-clash", 51820, "10.99.78.1/24")
        clash = _ns("wg-quick", "up", clash_conf)
        assert clash.returncode != 0
        assert "already in use" in (clash.stderr + clash.stdout)
    finally:
        _ns("wg-quick", "down", exit_conf)
        _ns("wg-quick", "down", mesh_conf)
