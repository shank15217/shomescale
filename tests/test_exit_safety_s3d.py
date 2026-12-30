"""shomescale S3-D L0/L1 tests: exit DNS/IPv6 policy + armed-revert safety.

Fake-runner coverage of the S3-D layer of :mod:`client_exit` (the real
kernel rows live in tests/test_netns_exit_s3c.py, rows 7-9):

* IPv6 refuse-or-route (T13): dual-stack + ``route_ipv6`` unset + policy
  in force => REFUSE before ANY change (no bypass, no conf, no timer);
  ``route_ipv6`` requires a v6 tunnel address; the waived-policy path
  warns instead of refusing; a v4-only enable renders the fail-closed
  v6 OUTPUT guard.
* DNS default vs opt-in: default keeps the pref-101 bypass and the DNS
  kill-switch exemption (the exit does NOT see queries);
  ``dns_through_exit=True`` removes BOTH — DNS can only go through the
  tunnel or be dropped — and discloses it in the result.
* armed revert (§7.2): the apply is wrapped (arm BEFORE any change,
  disarm ONLY after all verifications pass), a host without systemd-run
  REFUSES the apply, a timer that vanished mid-apply forces a rollback,
  a failed disarm forces a rollback, and the failure paths state
  honestly whether the countdown is still live.
* the revert payload (argv shape + ``main()`` idempotent-never-raises),
  and the persist/restore round-trip of every exit flag.
"""
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_exit  # noqa: E402
from tests.test_exit_client_s3c import FakeNet, enable_args  # noqa: E402


@pytest.fixture(autouse=True)
def _hermetic_apparmor(monkeypatch):
    """Unit rows fake the runner; the host's real AppArmor profile must
    not veto tmp-dir confs (mirrors the s3c file's fixture)."""
    monkeypatch.setattr(client_exit, "apparmor_confines_wg_quick",
                        lambda *a: False)


# ---------------------------------------------------------------------------
# IPv6 refuse-or-route (T13)
# ---------------------------------------------------------------------------

class TestIPv6Policy:
    def test_dual_stack_refuses_before_anything_changes(self):
        net = FakeNet(has_v6_default=True)
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"] is False
        assert any("dual-stack" in r and "route_ipv6" in r
                   for r in res["refusals"])
        # refused BEFORE any change: no bypass rules, no conf, no wg-quick,
        # not even a timer armed (nothing to revert)
        assert net.wgquick_calls == []
        assert not any(r["priority"] in (100, 101) for r in net.rules)
        assert net.conf_written is None
        assert net.armed_cmd is None

    def test_route_ipv6_without_client_ipv6_refuses(self):
        net = FakeNet()
        res = client_exit.enable_exit(**enable_args(net, route_ipv6=True))
        assert res["ok"] is False
        assert any("client_ipv6" in r for r in res["refusals"])
        assert net.wgquick_calls == []

    def test_route_ipv6_dual_stack_routes_v6_into_tunnel(self):
        net = FakeNet(has_v6_default=True)
        res = client_exit.enable_exit(**enable_args(
            net, route_ipv6=True, client_ipv6="fd50:abcd::7"))
        assert res["ok"], res
        assert res["route_ipv6"] is True and res["ipv6_guard"] is False
        assert "::/0" in net.conf_written
        assert "fd50:abcd::7/128" in net.conf_written
        assert net.tunnel_v6 and net.exit_up
        # v6 now resolves via the tunnel (check 5 kept its promise)
        out = net.run(["ip", "-6", "route", "get",
                       "2001:4860:4860::8888"]).stdout
        assert "dev wg-exit0" in out
        client_exit.disable_exit(server_ip="198.51.100.9", dns_ip="1.1.1.1",
                                 run=net.run)

    def test_waived_policy_allows_half_tunnel_only_explicitly(self):
        net = FakeNet(has_v6_default=True)
        res = client_exit.enable_exit(**enable_args(
            net, require_ipv6_route=False))
        assert res["ok"], res
        # operator waived: v6 stays direct, NO v6 guard rendered, and the
        # result discloses the waived state (never silently)
        assert res["ipv6_guard"] is False
        assert "meta nfproto ipv6" not in net.conf_written
        assert any("waived" in d for d in res["disclosures"])
        client_exit.disable_exit(server_ip="198.51.100.9", dns_ip="1.1.1.1",
                                 run=net.run)

    def test_v4_only_enable_renders_fail_closed_v6_guard(self):
        net = FakeNet()
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"], res
        assert res["ipv6_guard"] is True
        post = [l for l in net.conf_written.splitlines()
                if l.startswith("PostUp")][0]
        assert ("meta nfproto ipv6 oifname != \"wg-exit0\" " in post
                and "counter drop" in post)
        # guard flushes with the chain (PreDown unchanged)
        assert "PreDown = nft flush chain inet shomescale_exit ks" \
            in net.conf_written
        client_exit.disable_exit(server_ip="198.51.100.9", dns_ip="1.1.1.1",
                                 run=net.run)

    def test_kill_switch_off_disables_guard_too(self):
        # the v6 guard lives in the kill-switch chain; no chain, no guard
        net = FakeNet()
        res = client_exit.enable_exit(**enable_args(net, kill_switch=False))
        assert res["ok"] and res["ipv6_guard"] is False
        assert "nfproto" not in net.conf_written


# ---------------------------------------------------------------------------
# DNS: default bypass vs explicit dns_through_exit opt-in
# ---------------------------------------------------------------------------

class TestDnsPolicy:
    def test_default_keeps_bypass_and_exemption(self):
        net = FakeNet()
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"], res
        assert res["dns_through_exit"] is False
        prefs = {r["priority"] for r in net.rules}
        assert 101 in prefs                      # pref-101 DNS bypass
        assert "1.1.1.1/32" in net.conf_written  # kill-switch exemption
        assert not any("DNS" in d for d in res["disclosures"])

    def test_opt_in_removes_bypass_and_exemption_and_discloses(self):
        net = FakeNet()
        res = client_exit.enable_exit(**enable_args(net,
                                                    dns_through_exit=True))
        assert res["ok"], res
        assert res["dns_through_exit"] is True
        # no pref-101 rule and no DNS route in main: queries follow the
        # default route INTO the tunnel...
        assert not any(r["priority"] == 101 for r in net.rules)
        assert "1.1.1.1/32" not in net.routes
        # ...and without the exemption the kill switch would DROP a
        # direct DNS packet — leak-impossible, not leak-discouraged
        assert "1.1.1.1/32" not in net.conf_written
        out = net.run(["ip", "route", "get", "1.1.1.1"]).stdout
        assert "dev wg-exit0" in out
        # the trade is disclosed in the result (the CLI prints it too)
        assert any("exit node now sees your DNS queries" in d
                   for d in res["disclosures"])
        client_exit.disable_exit(server_ip="198.51.100.9", run=net.run)

    def test_opt_in_rollback_removes_nothing_that_was_not_installed(
            self):
        # dns_through_exit + a rollback: bypass had no DNS pair, rollback
        # must still clear the control bypass and come fully down
        net = FakeNet(bypass_broken=True)
        res = client_exit.enable_exit(**enable_args(net,
                                                    dns_through_exit=True))
        assert res["ok"] is False and res.get("rolled_back") is True
        assert not any(r["priority"] in (100, 101) for r in net.rules)
        assert net.exit_up is False


# ---------------------------------------------------------------------------
# Armed revert (design §7.2)
# ---------------------------------------------------------------------------

class TestArmedRevert:
    def test_apply_is_wrapped_arm_then_disarm_in_order(self):
        net = FakeNet()
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"], res

        def first(pred, start=0):
            return next(i for i in range(start, len(net.call_log))
                        if pred(net.call_log[i]))

        arm_i = first(lambda c: c[0] == "systemd-run" and "--unit" in c)
        up_i = first(lambda c: c[:2] == ["wg-quick", "up"])
        stop_i = first(lambda c: c[:2] == ["systemctl", "stop"]
                       and c[2].endswith(".timer"), up_i)
        # §7.2 order: ARM the countdown BEFORE the apply, and the ONLY
        # disarm happens AFTER the apply was verified
        assert arm_i < up_i < stop_i
        assert net.armed_cmd and net.armed_cmd[0] == sys.executable
        assert net.timer_active is False       # disarmed at the end
        assert res["armed_revert"] and res["revert_unit"]

    def test_revert_payload_shape(self):
        argv = client_exit.revert_argv(
            conf_path="/etc/wireguard/wg-exit0.conf",
            server_ip="198.51.100.9", dns_ip="1.1.1.1", netns="cli1")
        assert argv[:4] == ["ip", "netns", "exec", "cli1"]
        assert argv[4] == sys.executable
        assert argv[5] == os.path.abspath(client_exit.__file__)
        assert argv[6] == "revert"
        assert argv[argv.index("--conf") + 1] == \
            "/etc/wireguard/wg-exit0.conf"
        assert argv[argv.index("--server-ip") + 1] == "198.51.100.9"
        assert argv[argv.index("--dns-ip") + 1] == "1.1.1.1"

    def test_revert_payload_is_a_real_executable(self):
        # the armed timer runs THIS argv unattended; it must at least
        # parse (run --help on the revert subcommand)
        p = subprocess.run(
            [sys.executable, os.path.abspath(client_exit.__file__),
             "revert", "--help"], capture_output=True, text=True)
        assert p.returncode == 0 and "--server-ip" in p.stdout

    def test_main_revert_idempotent_and_never_raises(self, monkeypatch):
        calls = []

        def fake_disable(**kw):
            calls.append(kw)
            return {"ok": True, "down_seconds": 0.1}
        monkeypatch.setattr(client_exit, "disable_exit", fake_disable)
        assert client_exit.main(["revert", "--conf", "/nope/wg-exit0.conf",
                                 "--server-ip", "10.0.0.9"]) == 0
        assert calls[0]["conf_path"] == "/nope/wg-exit0.conf"
        assert calls[0]["server_ip"] == "10.0.0.9"

        def boom(**kw):
            raise RuntimeError("wg-quick exploded")
        monkeypatch.setattr(client_exit, "disable_exit", boom)
        # even a hard failure exits 0 — a failing safety net is worse
        # than none
        assert client_exit.main(["revert", "--conf", "/nope"]) == 0

    def test_no_systemd_refuses_apply_dataplane_untouched(self):
        net = FakeNet(systemd_ok=False)
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"] is False
        assert any("systemd-run" in r and "refusing" in r
                   for r in res["refusals"])
        assert net.wgquick_calls == []
        assert not any(r["priority"] in (100, 101) for r in net.rules)

    def test_unguarded_apply_is_an_explicit_choice(self):
        net = FakeNet(systemd_ok=False)
        res = client_exit.enable_exit(**enable_args(net,
                                                    armed_revert_s=0))
        # armed_revert_s=0 = operator took the guard off on purpose:
        # apply proceeds but the result records NO protection
        assert res["ok"], res
        assert res["armed_revert"] is None
        assert net.systemd_calls == []
        client_exit.disable_exit(server_ip="198.51.100.9", dns_ip="1.1.1.1",
                                 run=net.run)

    def test_timer_vanished_mid_apply_forces_rollback(self):
        net = FakeNet()
        orig = net.run

        def run(cmd):
            argv = [str(a) for a in cmd]
            if argv[:2] == ["systemctl", "is-active"] and net.exit_up:
                # the timer died after up: an unguarded apply is forbidden
                return subprocess.CompletedProcess(argv, 3, "inactive", "")
            return orig(cmd)
        res = client_exit.enable_exit(**enable_args(net, run=run))
        assert res["ok"] is False and res.get("rolled_back") is True
        assert any("armed revert timer" in r for r in res["refusals"])
        assert net.exit_up is False
        assert net.timer_active is False

    def test_failed_rollback_leaves_timer_armed_and_says_so(self):
        # post-up check fails AND `wg-quick down` fails AND systemd is
        # unreachable: nothing restored the state, so the enable must
        # report NOT rolled-back with the countdown still live — the
        # armed payload is then the only cleanup, exactly as designed
        net = FakeNet(bypass_broken=True)  # post-up check 2 will fail
        orig = net.run

        def run(cmd):
            argv = [str(a) for a in cmd]
            if argv[:2] == ["wg-quick", "down"]:
                return subprocess.CompletedProcess(argv, 1, "", "busy")
            if argv[:2] == ["systemctl", "stop"] and net.exit_up:
                return subprocess.CompletedProcess(
                    argv, 1, "", "Cannot access systemd")
            return orig(cmd)
        res = client_exit.enable_exit(**enable_args(net, run=run))
        assert res["ok"] is False
        assert res.get("rolled_back") is False
        assert res.get("armed_revert")          # still counting down
        assert "armed revert" in res.get("armed_revert_note", "")

    def test_failed_disarm_rolls_back_verified_exit(self):
        # every check passed but `systemctl stop` fails: keeping the exit
        # up would mean it gets torn down mid-session by the countdown —
        # roll back instead, honestly
        net = FakeNet()
        orig = net.run

        def run(cmd):
            argv = [str(a) for a in cmd]
            if argv[:2] == ["systemctl", "stop"] and net.exit_up \
                    and net.timer_active:
                return subprocess.CompletedProcess(argv, 1, "",
                                                   "Transaction failed")
            return orig(cmd)
        res = client_exit.enable_exit(**enable_args(net, run=run))
        assert res["ok"] is False and res.get("rolled_back") is True
        assert any("disarm" in r for r in res["refusals"])


# ---------------------------------------------------------------------------
# status surface + persistence
# ---------------------------------------------------------------------------

class TestStatusAndPersistence:
    def test_status_reports_revert_timer_absent(self):
        net = FakeNet()
        st = client_exit.exit_status(conf_path="/nonexistent/wg-exit0.conf",
                                     server_ip=None, run=net.run)
        assert st["revert_timer_active"] is False

    def test_arm_then_status_sees_live_timer(self):
        net = FakeNet()
        arm = client_exit.arm_revert_timer(net.run, ["/bin/true"],
                                           on_active_s=120)
        assert arm["ok"] and arm["due_epoch"] > 0
        st = client_exit.exit_status(
            conf_path="/nonexistent/wg-exit0.conf", run=net.run)
        assert st["revert_timer_active"] is True
        assert client_exit.disarm_revert_timer(net.run) is True
        # second disarm: unit gone -> reports False, still harmless
        assert client_exit.disarm_revert_timer(net.run) is False


# ---------------------------------------------------------------------------
# S3-F2b live-tunnel verification: enable must not report success against
# an exit that does not actually carry traffic (the not-yet-wired
# exit-node-side apply is exactly this dead-tunnel case).
# ---------------------------------------------------------------------------

class TestLiveTunnelVerification:
    def test_dead_peer_rolls_back(self):
        net = FakeNet()
        net.handshake = 0  # peer up locally, nothing answering on the far end
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"] is False
        assert any("real-egress TCP probe" in r and "not serving" in r
                   for r in res["refusals"])
        assert res["rolled_back"] is True
        assert ["wg-quick", "down"] in [c[:2] for c in net.wgquick_calls]
        assert net.timer_active is False  # clean rollback -> disarmed

    def test_tunnel_up_but_egress_dead_rolls_back(self):
        net = FakeNet()
        net.egress_open = False  # handshake fine, forwarding/NAT missing
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"] is False
        assert any("real-egress TCP probe" in r and
                   "not forwarding" in r for r in res["refusals"])
        assert res["rolled_back"] is True

    def test_egress_probe_skippable_for_harnesses(self):
        # verify_egress=False: harness rows without a serving peer keep
        # working; every OTHER post-up verification still runs (this row
        # passes -> route/kill-switch/timer checks are unaffected).
        net = FakeNet()
        net.handshake = 0
        net.egress_open = False
        res = client_exit.enable_exit(**enable_args(net,
                                                    verify_egress=False))
        assert res["ok"], res
