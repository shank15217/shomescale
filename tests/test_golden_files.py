"""shomescale S1 tests: golden files for generated artefacts (§8 L1)."""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shomescale_net
from client_routes import RouteManager
from fake_net import FakeNet
from golden_files import assert_golden
from test_net_snapshot import seed  # noqa: F401  (reuse the seeded state)


FIXED_SYSCTL = {
    "net.ipv4.ip_forward": "1",
    "net.ipv4.conf.all.src_valid_mark": "1",
    "net.ipv4.conf.all.rp_filter": "2",
    "net.ipv4.conf.default.rp_filter": "0",
    "net.ipv4.conf.wg0.rp_filter": "0",
    "net.ipv4.conf.wg-exit0.rp_filter": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.default.send_redirects": "0",
}


def test_golden_sysctl_file():
    assert_golden("90-shomescale.conf",
                  shomescale_net.render_sysctl_file(FIXED_SYSCTL))


def test_golden_snapshot_manifest(tmp_path):
    fake = FakeNet()
    seed(fake)
    base = str(tmp_path / "snap")
    os.makedirs(base)
    snap = shomescale_net.snapshot(base=base, runner=fake.run, ts="FIXED")
    manifest_lines = []
    for name in sorted(os.listdir(snap)):
        if name == "meta.json":
            continue
        with open(os.path.join(snap, name), "rb") as f:
            digest = shomescale_net._sha256(f.read())
        manifest_lines.append("%s %s" % (name, digest))
    assert_golden("snapshot-manifest", "\n".join(manifest_lines) + "\n")


def test_golden_route_command_sequence():
    """The exact kernel commands the manager emits for a fixed scenario."""
    fake = FakeNet()
    fake.add_route("100.64.0.0/24", dev="wg0", protocol="kernel",
                   scope="link", prefsrc="100.64.0.1")
    fake.add_route("100.64.0.9/32", dev="wg0", protocol="static")   # stale
    mgr = RouteManager(runner=fake.run)
    mgr.set_desired([
        {"name": "a", "internal_ip": "100.64.0.2", "allowed_ips": "100.64.0.2/32"},
        {"name": "r", "internal_ip": "100.64.0.3",
         "allowed_ips": "100.64.0.3/32", "approved_routes": "10.9.0.0/24"},
    ], features={"subnet_routing": True})
    mgr.reconcile()
    cmds = [" ".join(c) for c in fake.calls if c[0] == "ip"
            and c[1:2] == ["route"] and c[2] in ("replace", "del")]
    assert_golden("route-commands", "\n".join(cmds) + "\n")


def test_golden_diag_text(tmp_path):
    fake = FakeNet()
    fake.add_route("100.64.0.0/24", dev="wg0", protocol="kernel",
                   scope="link", prefsrc="100.64.0.7")
    fake.add_route("100.64.0.5/32", dev="wg0", protocol="static")
    conf = "[Peer]\nAllowedIPs = 100.64.0.1/32\n[Peer]\nAllowedIPs = 100.64.0.5/32\n"
    from client_routes import route_diff
    d = route_diff(conf, runner=fake.run)
    text = "missing: %s\nextra: %s\n" % (d["missing"], d["extra"])
    assert_golden("diag-route-diff", text)
