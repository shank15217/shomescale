"""R8-P1C netns row: local-endpoint detection under a TUNNEL default
route. A dummy device named wg-exit0 owns the default route (exactly the
shape an enabled exit leaves behind), so the 8.8.8.8 connect-probe
answers with the tunnel address — get_local_ip must still return the
physical interface address. SKIP-guarded root + SHOMESCALE_NETNS_TESTS=1
like every other L2 lane here.
"""
import os
import shutil
import subprocess
import sys

import pytest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NS = "sh-r8ep"

pytestmark = [
    pytest.mark.netns,
    pytest.mark.skipif(
    not (os.geteuid() == 0 and shutil.which("ip")
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"),
    reason="needs root + iproute2 + SHOMESCALE_NETNS_TESTS=1"
    )
]


def _ip(*args, check=True):
    p = subprocess.run(["ip", "netns", "exec", NS, "ip"] + list(args),
                       capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError("ip %s: %s" % (" ".join(args), p.stderr.strip()))
    return p


@pytest.fixture(scope="module")
def ns():
    subprocess.run(["ip", "netns", "del", NS], capture_output=True)
    subprocess.run(["ip", "netns", "add", NS], check=True)
    try:
        # a physical iface and a DUMMY tunnel iface that owns :: default
        _ip("link", "add", "ethp", "type", "dummy")
        _ip("addr", "add", "192.168.77.5/24", "dev", "ethp")
        _ip("link", "set", "ethp", "up")
        _ip("link", "add", "wg-exit0", "type", "dummy")
        _ip("addr", "add", "100.64.77.9/32", "dev", "wg-exit0")
        _ip("link", "set", "wg-exit0", "up")
        _ip("route", "add", "default", "dev", "wg-exit0")
        yield NS
    finally:
        subprocess.run(["ip", "netns", "del", NS], capture_output=True)


def _probe_in_ns(script):
    p = subprocess.run(["ip", "netns", "exec", NS, sys.executable, "-c",
                        script], capture_output=True, text=True, cwd=REPO)
    assert p.returncode == 0, p.stderr
    return p.stdout.strip()


def test_probe_would_answer_tunnel_address(ns):
    """Prove the hazard first: the raw route probe DOES pick the tunnel
    source here — this is what the old get_local_ip advertised."""
    out = _probe_in_ns(
        "import socket;"
        "s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM);"
        "s.connect(('8.8.8.8', 80));print(s.getsockname()[0])")
    assert out == "100.64.77.9"


def test_get_local_ip_returns_physical_under_tunnel_default_route(ns):
    out = _probe_in_ns("import client_wireguard as cw;"
                       "print(cw.get_local_ip())")
    assert out == "192.168.77.5", (
        "R8-P1C regression: get_local_ip returned %r — the local_endpoint "
        "the server advertises to LAN peers is unreachable through the "
        "tunnel" % out)


def test_local_subnet_derivation_follows_physical(ns):
    # the daemon folds local_ip into local_subnet/24; prove the derived
    # subnet is the LAN one, never the mesh range
    out = _probe_in_ns(
        "import client_wireguard as cw;"
        "ip = cw.get_local_ip();print('.'.join(ip.split('.')[:3]) + '.0/24')")
    assert out == "192.168.77.0/24"
