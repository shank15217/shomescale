"""shomescale S1 tests: shomescale-net snapshot/apply/restore (§7.2–§7.3).

Proves the acceptance criteria: snapshot -> mutate -> restore returns the
exact prior route/rule/nft state, restore is idempotent, sysctl replay keeps
net.ipv4.ip_forward FIRST, and --safe-mode refuses default-route /
ip_forward changes with a clear error.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import pytest

import shomescale_net
from client_routes import SafeModeError
from fake_net import FakeNet


def seed(fake):
    """A realistic-enough starting state for a mesh node."""
    fake.add_route("default", dev="eth0", protocol="static",
                   gateway="192.168.35.1", metric=100)
    fake.add_route("192.168.35.0/24", dev="eth0", protocol="kernel",
                   scope="link", prefsrc="192.168.35.209")
    fake.add_route("100.64.0.0/24", dev="wg0", protocol="kernel",
                   scope="link", prefsrc="100.64.0.7")
    fake.add_route("100.64.0.1/32", dev="wg0", protocol="static")
    fake.add_route("100.64.0.2/32", dev="wg0", protocol="static")
    fake.add_rule(100, src="100.64.0.7/32", table="100")
    fake.add_rule(32766, table="main")
    fake.add_addr("lo", "127.0.0.1", 8)
    fake.add_addr("eth0", "192.168.35.209", 24)
    fake.add_addr("wg0", "100.64.0.7", 24)
    fake.nft = ("table inet shomescale {\n  chain ks { }\n}\n")
    fake.sysctl.update({
        "net.ipv4.ip_forward": "1",
        "net.ipv4.conf.all.src_valid_mark": "1",
        "net.ipv4.conf.all.rp_filter": "2",
        "net.ipv4.conf.wg0.rp_filter": "0",
    })
    fake.wg_confs["wg0"] = "[Interface]\nPrivateKey = redacted\nListenPort = 51820\n"


@pytest.fixture
def env(tmp_path):
    fake = FakeNet()
    seed(fake)
    base = str(tmp_path / "snap")
    os.makedirs(base)
    return fake, base, tmp_path


def restore(fake, snap, base, tmp_path, safe_mode=False):
    return shomescale_net.restore(snap, base=base, runner=fake.run,
                                  safe_mode=safe_mode,
                                  sysctl_dest=str(tmp_path / "90-shomescale.conf"))


class TestSnapshot:
    def test_writes_all_captured_artifacts(self, env):
        fake, base, _ = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        names = sorted(os.listdir(snap))
        assert names == ["addrs.json", "meta.json", "nft.ruleset",
                         "routes.json", "rules.json", "sysctl.conf",
                         "wg-showconf.conf"]
        meta = json.load(open(os.path.join(snap, "meta.json")))
        assert meta["tool"] == "shomescale-net"
        assert set(meta["files"]) == {"addrs.json", "nft.ruleset",
                                      "routes.json", "rules.json",
                                      "sysctl.conf", "wg-showconf.conf"}

    def test_latest_symlink_resolves(self, env):
        fake, base, _ = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        resolved = shomescale_net.resolve_snap("latest", base=base)
        assert os.path.realpath(resolved) == os.path.realpath(snap)

    def test_sysctl_file_puts_ip_forward_first(self, env):
        fake, base, _ = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        with open(os.path.join(snap, "sysctl.conf")) as f:
            lines = [l.strip() for l in f
                     if l.strip() and not l.strip().startswith("#")]
        assert lines[0] == "net.ipv4.ip_forward = 1"

    def test_optional_tools_marked_not_fatal(self, env):
        fake, base, _ = env
        fake.wg_confs.pop("wg0")           # wg0 not registered -> rc 2
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        meta = json.load(open(os.path.join(snap, "meta.json")))
        assert meta["optional_unavailable"] == ["wg-showconf.conf"]


class TestRestore:
    def test_mutate_then_restore_exact(self, env):
        fake, base, tmp_path = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        prior_routes = json.dumps(
            sorted([shomescale_net.route_key(r) for r in fake.routes]))
        prior_rules = json.dumps(
            sorted([shomescale_net.rule_key(r) for r in fake.rules]))
        prior_nft = fake.nft

        # --- drift: kill a mesh route, add a stray, retarget a rule,
        #     wreck the ruleset, flip rp_filter
        fake.remove_route("100.64.0.1/32")
        fake.add_route("100.64.99.0/24", dev="wg0", protocol="static")
        fake.add_rule(100, src="100.64.0.7/32", table="200")
        fake.nft = "table inet other { }\n"
        fake.sysctl["net.ipv4.conf.all.rp_filter"] = "0"

        report = restore(fake, snap, base, tmp_path)
        assert sorted(report["routes"]["deleted"]) == ["100.64.99.0/24"]
        assert report["routes"]["added"] == ["100.64.0.1/32"]
        assert 100 in report["rules"]["deleted"] and 100 in report["rules"]["added"]
        assert report["nft_applied"] is True
        assert report["sysctl_applied"] is True

        assert json.dumps(sorted([shomescale_net.route_key(r)
                                  for r in fake.routes])) == prior_routes
        assert json.dumps(sorted([shomescale_net.rule_key(r)
                                  for r in fake.rules])) == prior_rules
        assert fake.nft == prior_nft
        assert fake.sysctl["net.ipv4.conf.all.rp_filter"] == "2"

    def test_restore_is_idempotent(self, env):
        fake, base, tmp_path = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        fake.remove_route("100.64.0.1/32")
        fake.nft = "junk\n"
        restore(fake, snap, base, tmp_path)
        second = restore(fake, snap, base, tmp_path)
        assert second["routes"] == {"deleted": [], "added": []}
        assert second["rules"] == {"deleted": [], "added": []}
        assert second["addrs"] == {"added": []}
        assert second["nft_applied"] is False
        assert second["sysctl_applied"] is False
        assert second["skipped"] == []
        # and again a third time to be sure no state crept in
        third = restore(fake, snap, base, tmp_path)
        assert third == dict(second, snapshot=third["snapshot"])

    def test_sysctl_order_survives_kernel_reset_quirk(self, env):
        """Fake kernel resets conf/* when ip_forward is written; restoring a
        snapshot whose file lists ip_forward first must land ALL values."""
        fake, base, tmp_path = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        fake.sysctl.update({
            "net.ipv4.ip_forward": "0",
            "net.ipv4.conf.all.src_valid_mark": "0",
            "net.ipv4.conf.all.rp_filter": "0",
        })
        restore(fake, snap, base, tmp_path)
        assert fake.sysctl["net.ipv4.ip_forward"] == "1"
        assert fake.sysctl["net.ipv4.conf.all.src_valid_mark"] == "1"
        assert fake.sysctl["net.ipv4.conf.all.rp_filter"] == "2"
        # generated file itself landed on disk, ip_forward first
        dest = str(tmp_path / "90-shomescale.conf")
        with open(dest) as f:
            body = [l.strip() for l in f if l.strip() and not l.startswith("#")]
        assert body[0].startswith("net.ipv4.ip_forward")

    def test_addrs_restored_additively_only(self, env):
        fake, base, tmp_path = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        fake.add_addr("wg0", "100.64.0.7", 24)  # noop duplicate via helper? re-add
        report = restore(fake, snap, base, tmp_path)
        assert report["addrs"]["added"] == []

    def test_missing_addr_is_readded(self, env):
        fake, base, tmp_path = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        for iface in fake.addrs:
            if iface["ifname"] == "wg0":
                iface["addr_info"] = []
        report = restore(fake, snap, base, tmp_path)
        assert "100.64.0.7/24@wg0" in report["addrs"]["added"]


class TestSafeMode:
    def test_refuses_default_route_change(self, env):
        fake, base, tmp_path = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        # a hostile snapshot restore target: mutate live default route
        fake.remove_route("default")
        fake.add_route("default", dev="wg0", protocol="static",
                       gateway="100.64.0.254")
        with pytest.raises(SafeModeError) as exc:
            restore(fake, snap, base, tmp_path, safe_mode=True)
        assert "default route" in str(exc.value)
        # refusal is total: nothing was mutated
        assert any(r["dst"] == "default" and r.get("dev") == "wg0"
                   for r in fake.routes)

    def test_refuses_ip_forward_change(self, env):
        fake, base, tmp_path = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        fake.sysctl["net.ipv4.ip_forward"] = "0"
        with pytest.raises(SafeModeError) as exc:
            restore(fake, snap, base, tmp_path, safe_mode=True)
        assert "ip_forward" in str(exc.value)

    def test_clean_restore_succeeds_in_safe_mode(self, env):
        fake, base, tmp_path = env
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        fake.remove_route("100.64.0.1/32")   # mesh-only drift
        report = restore(fake, snap, base, tmp_path, safe_mode=True)
        assert report["routes"]["added"] == ["100.64.0.1/32"]

    def test_nft_counter_drift_alone_does_not_trigger_flush(self, env):
        """Live rulesets tick counters; identical ruleset != different ruleset."""
        fake, base, tmp_path = env
        fake.nft = ("table inet shomescale {\n  chain ks {\n"
                    "    ip daddr 10.0.0.0/8 counter packets 1 bytes 40 accept\n"
                    "  }\n}\n")
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        # only the counters tick (what `nft list ruleset` does on a live host)
        fake.nft = fake.nft.replace("packets 1 bytes 40", "packets 999 bytes 90909")
        report = restore(fake, snap, base, tmp_path)
        assert report["nft_applied"] is False

    def test_refuses_to_flush_ruleset_it_cannot_reapply(self, env):
        """xt-compat rules are listed by nft but rejected by nft -f; a
        flush-then-failure would destroy the host ruleset — refuse up front."""
        fake, base, tmp_path = env
        fake.nft = ('table ip filter {\n  chain postrouting {\n    meta mark & 0x00ff0000 == 0x00040000 counter packets 0 bytes 0 xt target "MASQUERADE"\n  }\n}\n')
        snap = shomescale_net.snapshot(base=base, runner=fake.run)
        fake.nft = "something else entirely\n"
        with pytest.raises(shomescale_net.RouteError) as exc:
            restore(fake, snap, base, tmp_path)
        assert "iptables-restore" in str(exc.value)
        # fail closed: the live ruleset was NOT flushed
        assert fake.nft == "something else entirely\n"

    def test_cli_reports_refusal_with_rc_2(self, env, capsys):
        fake, base, tmp_path = env
        snap_name = os.path.basename(shomescale_net.snapshot(base=base,
                                                             runner=fake.run))
        fake.sysctl["net.ipv4.ip_forward"] = "0"
        original = shomescale_net.default_runner
        shomescale_net.default_runner = fake.run
        try:
            rc = shomescale_net.main(["--base", base, "--safe-mode",
                                      "--sysctl-dest", str(tmp_path / "s.conf"),
                                      "restore", snap_name])
        finally:
            shomescale_net.default_runner = original
        assert rc == 2
        err = capsys.readouterr().err
        assert "REFUSED" in err and "ip_forward" in err


class TestRenderSysctl:
    def test_render_is_deterministic_and_ordered(self):
        values = {"net.ipv4.conf.all.rp_filter": "2",
                  "net.ipv4.ip_forward": "1",
                  "net.ipv4.conf.wg0.rp_filter": "0"}
        text = shomescale_net.render_sysctl_file(values)
        lines = [l for l in text.splitlines() if l and not l.startswith("#")]
        assert lines[0].startswith("net.ipv4.ip_forward")
        assert lines == sorted(lines, key=lambda l: shomescale_net.SYSCTL_KEYS.index(
            l.split("=")[0].strip()))
        assert shomescale_net.parse_sysctl_file(text)["net.ipv4.ip_forward"] == "1"
