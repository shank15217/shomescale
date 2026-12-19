"""shomescale S1 tests: route manager (design §4.1).

Covers the acceptance criteria that can be proven without a kernel:
one-pass convergence from arbitrary drift (property-based), no stale route
after a simulated syncconf tick, /32-only degraded fallback, and the
never-program-0.0.0.0/0 + safe-mode guards.
"""

import ipaddress
import os
import random
import sys
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import pytest

from client_routes import (RouteManager, RouteError, SafeModeError,
                           build_desired, is_default_dst, normalize_cidr,
                           parse_allowed_ips, parse_wg_conf_allowed, route_diff)
from fake_net import FakeNet


def make_peer(name, ip, allowed=None, approved=None, pubkey="A" * 43 + "="):
    peer = {"name": name, "internal_ip": ip, "pubkey": pubkey}
    if allowed is not None:
        peer["allowed_ips"] = allowed
    if approved is not None:
        peer["approved_routes"] = approved
    return peer


def mesh_ip(rng):
    return "100.64.%d.%d" % (rng.randint(0, 255), rng.randint(1, 254))


# --------------------------------------------------------------- pure helpers
class TestNormalize:
    def test_bare_address_becomes_host_route(self):
        assert normalize_cidr("100.64.0.5") == "100.64.0.5/32"

    def test_compressed_form(self):
        assert normalize_cidr("100.64.0.0/10") == "100.64.0.0/10"

    def test_garbage_returns_none(self):
        assert normalize_cidr("not-an-ip") is None
        assert normalize_cidr("") is None

    def test_parse_allowed_ips_mixed(self):
        got = parse_allowed_ips("100.64.0.5/32, garbage, 192.168.35.0/24")
        assert got == ["100.64.0.5/32", "192.168.35.0/24"]

    def test_is_default_dst(self):
        assert is_default_dst("0.0.0.0/0")
        assert is_default_dst("default")
        assert not is_default_dst("100.64.0.0/10")


class TestBuildDesired:
    def test_flags_off_yields_only_host_routes(self):
        peers = [make_peer("a", "100.64.0.2", allowed="100.64.0.2/32, 192.168.35.0/24")]
        desired = build_desired(peers, features={})
        assert desired == {"100.64.0.2/32": "a"}

    def test_subnet_flag_admits_wider_prefixes(self):
        peers = [make_peer("a", "100.64.0.2", allowed="100.64.0.2/32, 192.168.35.0/24")]
        desired = build_desired(peers, features={"subnet_routing": True})
        assert desired == {"100.64.0.2/32": "a", "192.168.35.0/24": "a"}

    def test_approved_routes_gated_on_flag(self):
        peers = [make_peer("r", "100.64.0.3", allowed="100.64.0.3/32",
                           approved="10.9.0.0/16")]
        assert "10.9.0.0/16" not in build_desired(peers, features={})
        assert "10.9.0.0/16" in build_desired(peers, features={"subnet_routing": True})

    def test_default_route_never_desired(self):
        peers = [make_peer("evil", "100.64.0.4", allowed="0.0.0.0/0, 100.64.0.4/32")]
        assert build_desired(peers, features={"subnet_routing": True}) == \
            {"100.64.0.4/32": "evil"}

    def test_self_excluded(self):
        peers = [make_peer("me", "100.64.0.5"), make_peer("b", "100.64.0.6")]
        assert build_desired(peers, me="me") == {"100.64.0.6/32": "b"}

    def test_falls_back_to_internal_ip_slash32(self):
        peers = [make_peer("legacy", "100.64.0.9")]  # no allowed_ips field
        assert build_desired(peers) == {"100.64.0.9/32": "legacy"}


# --------------------------------------------------------- converge in one pass
class TestReconcile:
    def _mgr(self, fake, **kw):
        return RouteManager(runner=fake.run, **kw)

    def test_adds_missing_removes_extra_one_pass(self):
        fake = FakeNet()
        fake.add_route("default", dev="eth0", protocol="static", gateway="192.168.1.1")
        fake.add_route("100.64.0.0/24", dev="wg0", protocol="kernel",
                       scope="link", prefsrc="100.64.0.1")
        fake.add_route("100.64.0.9/32", dev="wg0", protocol="static")  # stale peer
        mgr = self._mgr(fake)
        mgr.set_desired([make_peer("a", "100.64.0.2"), make_peer("b", "100.64.0.3")],
                        me=None)
        mgr.reconcile()
        assert mgr.verify()
        present = {r["dst"] for r in fake.routes if r.get("dev") == "wg0"}
        assert present == {"100.64.0.0/24", "100.64.0.2/32", "100.64.0.3/32"}
        assert "100.64.0.9/32" not in present

    def test_converges_in_one_pass_from_random_drift_property(self):
        """Property: after ONE reconcile() the manager's view always verifies."""
        rng = random.Random(20261218)
        for trial in range(200):
            fake = FakeNet()
            # fixed, protected system state
            fake.add_route("default", dev="eth0", protocol="static",
                           gateway="192.168.35.1")
            fake.add_route("192.168.35.0/24", dev="eth0", scope="link")
            fake.add_route("100.64.0.0/24", dev="wg0", protocol="kernel",
                           scope="link", prefsrc="100.64.0.1")
            # random desired set
            hosts = {mesh_ip(rng) for _ in range(rng.randint(0, 8))}
            peers = [make_peer("p%d" % i, ip, allowed="%s/32" % ip)
                     for i, ip in enumerate(sorted(hosts))]
            desired = {"%s/32" % ip for ip in hosts}
            # arbitrary drift: random extras (manager-ownable proto static),
            # random missing (desired routes absent), random duplicates of
            # desired already present
            for cidr in desired:
                if rng.random() < 0.5:
                    fake.add_route(cidr, dev="wg0", protocol="static")
            for _ in range(rng.randint(0, 6)):
                fake.add_route(mesh_ip(rng) + "/32", dev="wg0",
                               protocol="static")
            mgr = self._mgr(fake)
            mgr.set_desired(peers)
            mgr.reconcile()                      # ONE pass
            assert mgr.verify(), (trial, desired, fake.routes)
            on_wg0 = {r["dst"] for r in fake.routes if r.get("dev") == "wg0"
                      and r["protocol"] == "static"}
            assert on_wg0 == desired, (trial, on_wg0, desired)
            # protected routes always survive
            assert any(r["dst"] == "default" for r in fake.routes)
            assert any(r["dst"] == "100.64.0.0/24" and r["protocol"] == "kernel"
                       for r in fake.routes)
            assert any(r["dst"] == "192.168.35.0/24" for r in fake.routes)

    def test_never_touches_default_or_kernel_routes(self):
        fake = FakeNet()
        fake.add_route("default", dev="wg0", protocol="static", gateway="100.64.0.254")
        fake.add_route("100.64.0.0/24", dev="wg0", protocol="kernel", scope="link")
        mgr = self._mgr(fake)
        mgr.set_desired([make_peer("a", "100.64.0.2")])
        mgr.reconcile()
        assert any(r["dst"] == "default" for r in fake.routes)
        assert any(r["dst"] == "100.64.0.0/24" for r in fake.routes)

    def test_operator_boot_route_in_mesh_space_survives(self):
        fake = FakeNet()
        fake.add_route("100.64.7.7/32", dev="wg0", protocol="boot")
        mgr = self._mgr(fake)
        mgr.set_desired([make_peer("a", "100.64.0.2")])
        mgr.reconcile()
        assert any(r["dst"] == "100.64.7.7/32" for r in fake.routes)

    def test_out_of_mesh_route_removed_when_unwanted(self):
        """A /24 the manager itself programmed (S2 shape) is removed on revoke."""
        fake = FakeNet()
        mgr = self._mgr(fake)
        peers_on = [make_peer("r", "100.64.0.3", allowed="100.64.0.3/32, 10.9.0.0/24")]
        mgr.set_desired(peers_on, features={"subnet_routing": True})
        mgr.reconcile()
        assert any(r["dst"] == "10.9.0.0/24" for r in fake.routes)
        peers_off = [make_peer("r", "100.64.0.3", allowed="100.64.0.3/32")]
        mgr.set_desired(peers_off, features={"subnet_routing": True})
        mgr.reconcile()
        assert not any(r["dst"] == "10.9.0.0/24" for r in fake.routes)

    def test_stale_static_route_reaped_by_fresh_instance(self):
        """Daemon-restart shape: a proto-static route left by a PREVIOUS
        manager instance is still owned and removed once undesired (§7.4
        revoke must survive restarts; ownership is the kernel signature,
        not process memory)."""
        fake = FakeNet()
        fake.add_route("10.9.0.0/24", dev="wg0", protocol="static")
        mgr = self._mgr(fake)
        mgr.set_desired([make_peer("r", "100.64.0.3",
                                   allowed="100.64.0.3/32")],
                        features={"subnet_routing": True})
        mgr.reconcile()
        assert mgr.verify()
        assert not any(r["dst"] == "10.9.0.0/24" for r in fake.routes)

    def test_replace_command_uses_proto_static(self):
        fake = FakeNet()
        mgr = self._mgr(fake)
        mgr.set_desired([make_peer("a", "100.64.0.2")])
        mgr.reconcile()
        replaces = [c for c in fake.calls
                    if c[:3] == ["ip", "route", "replace"]]
        assert replaces == [["ip", "route", "replace", "100.64.0.2/32",
                             "dev", "wg0", "proto", "static"]]


class TestDefaultRouteGuards:
    def test_default_route_never_programmed_normal_mode(self):
        fake = FakeNet()
        mgr = self._mgr(fake)
        mgr.set_desired([make_peer("evil", "100.64.0.4",
                                   allowed="0.0.0.0/0, 100.64.0.4/32")])
        mgr.reconcile()
        assert not any(r["dst"] in ("0.0.0.0/0", "default") and
                       r.get("dev") == "wg0" and r["protocol"] == "static"
                       for r in fake.routes)

    def test_safe_mode_refuses_exit_advertisement(self):
        mgr = self._mgr(FakeNet(), safe_mode=True)
        with pytest.raises(SafeModeError) as exc:
            mgr.set_desired([make_peer("evil", "100.64.0.4",
                                       allowed="0.0.0.0/0, 100.64.0.4/32")])
        msg = str(exc.value)
        assert "safe-mode" in msg and "0.0.0.0/0" in msg

    def _mgr(self, fake, **kw):
        return RouteManager(runner=fake.run, **kw)


class TestTickAndDegraded:
    def _mgr(self, fake, **kw):
        return RouteManager(runner=fake.run, **kw)

    def test_syncconf_adding_peer_does_not_leave_stale_routes(self):
        """AC: simulated `wg syncconf` + one tick => kernel matches peers."""
        fake = FakeNet()
        fake.add_route("100.64.0.0/24", dev="wg0", protocol="kernel",
                       scope="link", prefsrc="100.64.0.1")
        fake.add_route("100.64.0.2/32", dev="wg0", protocol="static")
        mgr = self._mgr(fake)
        peers = [make_peer("a", "100.64.0.2", allowed="100.64.0.2/32"),
                 make_peer("b", "100.64.0.7", allowed="100.64.0.7/32")]
        # tick == the syncconf already happened in the kernel's WG side;
        # the route table still lacks 100.64.0.7/32 (the whole point of S1)
        assert mgr.tick(peers) is True
        present = {r["dst"] for r in fake.routes if r.get("dev") == "wg0"}
        assert "100.64.0.7/32" in present
        assert mgr.verify()

    def test_tick_removes_peer_route_same_tick(self):
        fake = FakeNet()
        fake.add_route("100.64.0.2/32", dev="wg0", protocol="static")
        mgr = self._mgr(fake)
        assert mgr.tick([make_peer("c", "100.64.0.8")]) is True
        present = {r["dst"] for r in fake.routes if r.get("dev") == "wg0"}
        assert present == {"100.64.0.8/32"}

    def test_two_consecutive_verify_failures_degrade_to_32_only(self):
        fake = FakeNet()
        mgr = self._mgr(fake)
        fake.fail_route_ops = True  # adds accepted but never stick
        peers = [make_peer("r", "100.64.0.3", allowed="100.64.0.3/32, 10.9.0.0/24")]
        features = {"subnet_routing": True}
        assert mgr.tick(peers, features) is False
        assert mgr.verify_failures == 1 and not mgr.degraded
        assert mgr.tick(peers, features) is False
        assert mgr.degraded is True
        # degraded desired: /32 only — fail closed toward LESS reachability
        assert mgr.desired == {"100.64.0.3/32": "r"}

    def test_degraded_recovers_when_routes_verify_again(self):
        fake = FakeNet()
        mgr = self._mgr(fake)
        fake.fail_route_ops = True
        peers = [make_peer("r", "100.64.0.3", allowed="100.64.0.3/32, 10.9.0.0/24")]
        features = {"subnet_routing": True}
        mgr.tick(peers, features)
        mgr.tick(peers, features)
        assert mgr.degraded
        fake.fail_route_ops = False
        assert mgr.tick(peers, features) is True
        assert mgr.degraded is False
        assert "10.9.0.0/24" in mgr.desired

    def test_reconcile_raises_on_hard_command_failure(self):
        fake = FakeNet()

        def failing_runner(argv):
            if argv[:3] == ["ip", "route", "replace"]:
                return 2, "RTNETLINK answers: Operation not permitted"
            return fake.run(argv)

        mgr = RouteManager(runner=failing_runner)
        mgr.set_desired([make_peer("a", "100.64.0.2")])
        with pytest.raises(RouteError, match="Operation not permitted"):
            mgr.reconcile()


class TestDiagDiff:
    def test_parse_wg_conf_allowed(self):
        text = ("[Interface]\nAddress = 100.64.0.7/24\n\n[Peer]\n"
                "PublicKey = x\nAllowedIPs = 100.64.0.1/32, 192.168.35.0/24\n"
                "[Peer]\nAllowedIPs = 100.64.0.2/32\n")
        assert parse_wg_conf_allowed(text) == \
            ["100.64.0.1/32", "192.168.35.0/24", "100.64.0.2/32"]

    def test_route_diff_reports_missing_and_extra_readonly(self):
        fake = FakeNet()
        fake.add_route("100.64.0.5/32", dev="wg0", protocol="static")  # stale
        conf = "[Peer]\nAllowedIPs = 100.64.0.1/32\n"
        d = route_diff(conf, runner=fake.run)
        assert d["missing"] == ["100.64.0.1/32"]
        assert d["extra"] == ["100.64.0.5/32"]
        # read-only: no mutation commands
        assert not [c for c in fake.calls if c[:2] == ["ip", "route"]
                    and c[2] in ("replace", "del", "add")]
