"""shomescale S3-C L0/L1 tests: client exit data-plane logic (no privileges).

Pure/fake-runner coverage of :mod:`client_exit` — the parts that must be
right before any netns touches them:

* the rendered wg-exit0.conf contract (Table=auto, 0.0.0.0/0 + ::/0 on the
  SINGLE peer, kill switch PostUp/PreDown, exemption set, fail-closed
  fwmark guard);
* the bypass plan (pref 100 control / 101 DNS, DNS skipped when local);
* preflight REFUSAL semantics (missing rule/route or dead control plane =>
  never enable) and enable ROLLBACK semantics (broken post-checks => down
  + bypass removed);
* sysctl order (ip_forward first) and the exit-side apply of the S3-B
  rendered contract (placeholder resolution, verbatim nft script);
* config.json state model + the exit CLI surface (confirmation policy,
  feature gate, status-only-without-config).

The real kernel behaviour lives in tests/test_netns_exit_s3c.py.
"""
import json
import os
import subprocess
import sys
import tempfile
import types

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_exit  # noqa: E402
from shomescale_exit import render_exit_dataplane  # noqa: E402


# ---------------------------------------------------------------------------
# Fake iproute2/nft/wg world
# ---------------------------------------------------------------------------

class FakeNet:
    """Tiny deterministic stand-in for iproute2 + nft + wg-quick."""

    def __init__(self, gw="192.168.1.1", dev="eth0", control_open=True,
                 has_default=True, bypass_broken=False,
                 has_v6_default=False, systemd_ok=True):
        self.gw = gw
        self.dev = dev
        self.has_default = has_default
        self.control_open = control_open
        self.bypass_broken = bypass_broken   # route get always exits tunnel
        self.has_v6_default = has_v6_default  # dual-stack client (S3-D)
        self.systemd_ok = systemd_ok          # host has systemd-run (§7.2)
        self.rules = [{"priority": 0, "dst": None, "table": "local"},
                      {"priority": 32766, "dst": None, "table": "main"}]
        self.routes = []          # main-table extra routes: {dst, via, dev}
        self.sysctls = {"net.ipv4.conf.all.rp_filter": 0,
                        "net.ipv4.conf.eth0.rp_filter": 0}
        self.sysctl_order = []
        self.exit_up = False
        self.handshake = 1798000000  # S3-F2b: wg latest handshake (0 = dead)
        self.egress_open = True      # S3-F2b: real-egress TCP probe target
        self.tunnel_v6 = False    # up conf parsed as ::/0 (parse at up)
        self.nft_ks_rule = False
        self.wgquick_calls = []
        self.conf_written = None
        self.conf_dir = None
        # armed-revert (§7.2) world: one transient unit, stop-on-absent
        # returns rc 5 like the real systemctl
        self.timer_active = False
        self.armed_cmd = None
        self.systemd_calls = []
        self.call_log = []        # every argv, in order (interleaving)

    # -- runner entrypoint -------------------------------------------------
    def run(self, cmd):
        argv = [str(a) for a in cmd]
        self.call_log.append(list(argv))
        out, err, rc = "", "", 0

        def j(payload):
            nonlocal out
            out = json.dumps(payload)

        if argv[:2] == [sys.executable, "-c"]:
            # TCP probe via runner: host is argv[3]. Control-plane probes
            # follow control_open; the S3-F2b live-egress probe (default
            # probe_dst 8.8.8.8) follows egress_open AND needs a live
            # peer (handshake != 0 => far end answering).
            host = argv[3] if len(argv) > 3 else ""
            rc = 0 if (self.control_open and (host != "8.8.8.8" or
                          (self.egress_open and self.handshake))) else 1
        elif argv[:2] == ["ip", "-j"] and argv[2:5] == ["route", "show",
                                                        "default"]:
            j([{"gateway": self.gw, "dev": self.dev, "table": "main"}]
              if self.has_default else [])
        elif argv[:2] == ["ip", "-j"] and argv[2:4] == ["rule", "show"]:
            j(self.rules)
        elif argv[:2] == ["ip", "-j"] and argv[2:4] == ["route", "show"]:
            dst = argv[4]
            j([{"match": dst, "dev": r["dev"]} for r in self.routes
               if r["dst"] == dst])
        elif argv[:2] == ["ip", "-j"] and argv[2:5] == ["-4", "addr",
                                                        "show"]:
            j([{"ifname": self.dev,
                "addr_info": [{"local": "192.168.1.5", "prefixlen": 24,
                               "scope": "global", "family": "inet"}]}])
        elif argv[:3] in (["ip", "rule", "replace"], ["ip", "rule", "add"]):
            assert argv[3] == "to"
            to, pref = argv[4], int(argv[-1])
            self.rules = [r for r in self.rules
                          if not (r["priority"] == pref
                                  or r["dst"] == to)]
            self.rules.append({"priority": pref, "dst": to,
                               "table": "main"})
        elif argv[:3] == ["ip", "rule", "del"]:
            assert argv[3] == "to"
            pref = int(argv[-1])
            self.rules = [r for r in self.rules
                          if not (r["priority"] == pref
                                  and r["dst"] == argv[4])]
        elif argv[:3] == ["ip", "route", "replace"]:
            dst, dev = argv[3], argv[-1]
            via = argv[argv.index("via") + 1] if "via" in argv else ""
            self.routes = [r for r in self.routes if r["dst"] != dst]
            self.routes.append({"dst": dst, "via": via, "dev": dev})
        elif argv[:3] == ["ip", "route", "del"]:
            self.routes = [r for r in self.routes if r["dst"] != argv[3]]
        elif argv[:2] == ["ip", "route"] and argv[2] == "get":
            ip = argv[3]
            if argv[4:6] == ["table", "local"]:
                rc = 1
            elif self.exit_up and not self._bypassed(ip):
                out = "%s dev wg-exit0" % ip
            else:
                out = "%s via %s dev %s" % (ip, self.gw, self.dev)
        elif argv[:3] == ["ip", "link", "show"]:
            if not self.exit_up:
                rc = 1
            else:
                out = "5: wg-exit0: <UP> state UP mode DEFAULT"
        elif argv[:1] == ["sysctl"]:
            if argv[1] == "-qw":
                k, v = argv[2].split("=", 1)
                self.sysctls[k] = int(v)
                self.sysctl_order.append((k, v))
            else:  # -ne
                v = self.sysctls.get(argv[2])
                out = "" if v is None else str(v)
                rc = 0 if v is not None else 255
        elif argv[:1] == ["wg-quick"]:
            self.wgquick_calls.append(argv)
            path = argv[2]
            if argv[1] == "up":
                with open(path) as f:
                    conf = f.read()
                self.conf_written = conf
                if "PostUp" in conf and "counter drop" in conf:
                    self.nft_ks_rule = True
                self.tunnel_v6 = "0.0.0.0/0, ::/0" in conf
                self.exit_up = True
            else:
                self.exit_up = False
                self.nft_ks_rule = False
        elif argv[:1] == ["wg"] and "handshake" in argv:
            # S3-F2b: `wg show wg-exit0 latest handshake` — 0 while no
            # peer is answering (exit node not serving).
            out = str(self.handshake) if self.exit_up else "0"
        elif argv[:1] == ["wg"] and "fwmark" in argv:
            out = "0xca6c" if self.exit_up else ""
            rc = 0 if self.exit_up else 1
        elif argv[:2] == ["nft", "-t"]:
            out = ("counter packets 3 drop" if self.nft_ks_rule else "")
        elif argv[:1] == ["nft"] and argv[1] == "-f":
            self.nft_script_path = argv[2]
        elif argv[:1] == ["nft"]:
            if argv[1:3] == ["add", "rule"]:
                self.nft_ks_rule = True
            elif argv[1:3] == ["flush", "chain"]:
                self.nft_ks_rule = False
        elif argv[:2] == ["ip", "-j"] and argv[2:6] == ["-6", "route",
                                                        "show", "default"]:
            j([{"gateway": "fe80::1", "dev": self.dev, "table": "main"}]
              if self.has_v6_default else [])
        elif argv[:3] == ["ip", "-6", "route"] and argv[3:4] == ["get"]:
            if self.exit_up and self.tunnel_v6:
                out = "%s dev wg-exit0" % argv[4]
            elif self.has_v6_default:
                out = "%s via fe80::1 dev %s" % (argv[4], self.dev)
            else:
                out = "unreachable %s dev lo" % argv[4]
        elif argv[:1] == ["systemd-run"] and argv[1:2] == ["--version"]:
            out = "systemd 255"
            rc = 0 if self.systemd_ok else 127
        elif argv[:1] == ["systemd-run"]:
            self.systemd_calls.append(argv)
            if not self.systemd_ok:
                rc = 1
            else:
                self.timer_active = True
                self.armed_cmd = (argv[argv.index("--") + 1:]
                                  if "--" in argv else list(argv[1:]))
        elif argv[:2] == ["systemctl", "stop"]:
            self.systemd_calls.append(argv)
            if self.timer_active:
                self.timer_active = False
            else:
                rc = 5  # real systemctl: unit not loaded
        elif argv[:2] == ["systemctl", "is-active"]:
            out = "active" if self.timer_active else "inactive"
            rc = 0 if self.timer_active else 3
        else:
            raise AssertionError("FakeNet: unhandled command %r" % argv)
        return subprocess.CompletedProcess(argv, rc, out, err)

    def _bypassed(self, ip):
        if self.bypass_broken:
            return False
        dst = ip + "/32"
        rule = any(r["dst"] == dst and r["priority"] < 5000
                   for r in self.rules)
        route = any(r["dst"] == dst for r in self.routes)
        return rule and route


TARGET = {"name": "exitbox", "uuid": "u-exit",
          "pubkey": "exitpubkey=", "endpoint": "203.0.113.7:51820"}


def enable_args(net, **kw):
    kw.setdefault("privkey", "clientprivkey=")
    kw.setdefault("client_ip", "100.64.0.5")
    kw.setdefault("target", TARGET)
    kw.setdefault("server_ip", "198.51.100.9")
    kw.setdefault("control_port", 10000)
    kw.setdefault("dns_ip", "1.1.1.1")
    kw.setdefault("lan_cidrs", ["192.168.1.0/24"])
    kw.setdefault("conf_dir", tempfile.mkdtemp(prefix="s3c-unit-"))
    kw.setdefault("run", net.run)
    return kw


@pytest.fixture(autouse=True)
def _hermetic_apparmor(monkeypatch):
    """Unit tests fake the runner; a REAL host AppArmor profile must not
    veto them (enable tests use tmp conf dirs). Gate tests re-patch it."""
    monkeypatch.setattr(client_exit, "apparmor_confines_wg_quick",
                        lambda *a: False)


_REAL_AA_PARSER = client_exit.apparmor_confines_wg_quick


def test_apparmor_profile_parser(tmp_path):
    p = tmp_path / "profiles"
    p.write_text("wg (enforce)\nwg-quick (enforce)\nwg-quick//nft (enforce)\n")
    assert _REAL_AA_PARSER(str(p)) is True
    p.write_text("wg-quick (complain)\n")
    assert _REAL_AA_PARSER(str(p)) is False
    assert _REAL_AA_PARSER(str(tmp_path / "absent")) is False


def test_enable_refuses_conf_outside_etc_wireguard_when_confined(monkeypatch):
    monkeypatch.setattr(client_exit, "apparmor_confines_wg_quick",
                        lambda *a: True)
    res = client_exit.enable_exit(**enable_args(FakeNet()))
    assert res["ok"] is False
    assert any("AppArmor" in r and "/etc/wireguard" in r
               for r in res["refusals"])


# ---------------------------------------------------------------------------
# Rendering contract (L1)
# ---------------------------------------------------------------------------

def render(**kw):
    kw.setdefault("privkey", "K3==")
    kw.setdefault("client_ip", "100.64.0.5")
    kw.setdefault("peer_pubkey", "abc=")
    kw.setdefault("peer_endpoint", "203.0.113.7:51820")
    kw.setdefault("server_ip", "198.51.100.9")
    kw.setdefault("lan_cidrs", ["192.168.35.0/24"])
    return client_exit.render_exit_wg_conf(**kw)


class TestRender:
    def test_interface_contract(self):
        conf = render(route_ipv6=True, client_ipv6="fd50:abcd::5")
        assert "Table = auto" in conf
        assert "Address = 100.64.0.5/32, fd50:abcd::5/128" in conf
        # the default-route decision lives on the SINGLE exit peer; ::/0
        # appears ONLY when route_ipv6 is explicitly opted in (S3-D):
        assert "AllowedIPs = 0.0.0.0/0, ::/0" in conf
        assert conf.count("[Peer]") == 1
        assert "Endpoint = 203.0.113.7:51820" in conf
        assert "PersistentKeepalive = 25" in conf

    def test_v4_only_default_never_claims_inet6(self):
        conf = render()
        assert "AllowedIPs = 0.0.0.0/0\n" in conf + "\n"
        assert "::/0" not in conf
        assert "Address = 100.64.0.5/32" in conf

    def test_route_ipv6_without_v6_address_refuses(self):
        # a ::/0 route without a v6 address is a silent no-op — refuse
        with pytest.raises(ValueError):
            render(route_ipv6=True)
        with pytest.raises(ValueError):
            render(route_ipv6=True, client_ipv6="10.0.0.5")

    def test_kill_switch_postup_predown(self):
        conf = render(dns_ip="1.1.1.1")
        post = [l for l in conf.splitlines() if l.startswith("PostUp")][0]
        pre = [l for l in conf.splitlines() if l.startswith("PreDown")][0]
        # wg-quick-documented fwmark predicate, nft form, counter for
        # attribution, fail-closed when the fwmark is missing:
        assert 'm="$(wg show wg-exit0 fwmark)"; test -n "$m" &&' in post
        assert 'oifname != "wg-exit0" meta mark != "$m"' in post
        assert "counter drop" in post
        # exemptions: LAN CIDR + control server /32 (+ DNS /32 when remote)
        assert "{ 192.168.35.0/24, 198.51.100.9/32, 1.1.1.1/32 }" in post
        # rp_filter pair lives in PostUp too (max(all, iface) — BOTH)
        assert "net.ipv4.conf.all.rp_filter=2" in post
        assert "net.ipv4.conf.wg-exit0.rp_filter=0" in post
        assert pre == ("PreDown = nft flush chain inet shomescale_exit ks")

    def test_kill_switch_off_renders_no_predown(self):
        conf = render(kill_switch=False)
        assert "PostUp" not in conf and "PreDown" not in conf

    def test_refuses_unsafe_material(self):
        with pytest.raises(ValueError):
            render(privkey="K3==\nPostUp = evil")
        with pytest.raises(ValueError):
            render(peer_endpoint="hostname.example:51820")
        with pytest.raises(ValueError):
            render(peer_endpoint="")

    def test_exempt_dedupe_and_garbage_drop(self):
        conf = render(lan_cidrs=["198.51.100.0/30", "198.51.100.0/30",
                                 "not-a-cidr"], server_ip="198.51.100.9")
        post = [l for l in conf.splitlines() if l.startswith("PostUp")][0]
        assert post.count("198.51.100.0/30") == 1
        assert "not-a-cidr" not in post

    def test_refuses_full_internet_exempt(self):
        # S3-F1b: a /0 exemption (e.g. --lan 0.0.0.0/0) would put a
        # match-everything member into the kill switch's
        # `ip daddr != { ... }` set, making the drop unmatchable — the
        # kill switch would silently never fire. That is a refusal, not a
        # silent drop of the operator's argument.
        for bad in ("0.0.0.0/0", "128.0.0.0/0"):
            with pytest.raises(ValueError, match="/0"):
                render(lan_cidrs=[bad])
        # a normal LAN-sized netword still passes
        conf = render(lan_cidrs=["10.0.0.0/8"])
        assert "10.0.0.0/8" in conf


# ---------------------------------------------------------------------------
# Bypass plan + preflight (pure)
# ---------------------------------------------------------------------------

class TestBypassPlan:
    def test_detect_lan_cidrs_masks_and_filters(self):
        net = FakeNet()
        # fake world: one global /24 on eth0
        assert client_exit.detect_lan_cidrs(net.run) == ["192.168.1.0/24"]

    def test_control_rule_always_dns_only_when_remote(self):
        p = client_exit.plan_bypass("10.0.0.9", "10.0.0.1", "eth0")
        assert [r["pref"] for r in p["rules"]] == [100]
        p2 = client_exit.plan_bypass("10.0.0.9", "10.0.0.1", "eth0",
                                     dns_ip="1.1.1.1")
        assert [r["pref"] for r in p2["rules"]] == [100, 101]
        assert [r["pref"] for r in client_exit.plan_bypass(
            "10.0.0.9", "10.0.0.1", "eth0", dns_ip="1.1.1.1",
            dns_local=True)["rules"]] == [100]

    def test_routes_pin_via_physical_gateway(self):
        p = client_exit.plan_bypass("10.0.0.9", "10.0.0.1", "eth0")
        assert p["routes"][0] == {"dst": "10.0.0.9/32", "gateway": "10.0.0.1",
                                  "dev": "eth0", "table": "main"}

    def test_garbage_ip_raises(self):
        with pytest.raises(ValueError):
            client_exit.plan_bypass("not-an-ip", "10.0.0.1", "eth0")


class TestEnableFailureBypassCleanupR8P1C:
    """R8-P1C: EVERY enable refusal path must remove the WHOLE bypass it
    installed — the DNS half (pref-101 rule + host route) included. A
    leaked DNS bypass sits under the tunnel default route and pins the
    OLD DNS server via the physical gateway after the exit dies."""

    def test_render_refusal_with_dns_ip_leaves_zero_bypass_state(self):
        net = FakeNet()
        bad = dict(TARGET, endpoint="203.0.113.7;nope")  # render -> ValueError
        res = client_exit.enable_exit(**enable_args(net, target=bad))
        assert res["ok"] is False
        assert any("endpoint" in r for r in res["refusals"])
        assert [r for r in net.rules if r["priority"] in (100, 101)] == []
        assert net.routes == []

    def test_preflight_refusal_with_dns_ip_leaves_zero_bypass_state(self):
        net = FakeNet(control_open=False)
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"] is False
        assert [r for r in net.rules if r["priority"] in (100, 101)] == []
        assert net.routes == []

    def test_disable_uses_persisted_dns_ip(self):
        """The enable result carries the bypass's DNS IP; the state
        round-trip must preserve it for disable (None = no DNS rule)."""
        cfg = client_exit.update_exit_config({}, {
            "enabled": True, "peer_name": "e", "dns_ip": "1.1.1.1"})
        st = client_exit.load_exit_state(cfg)
        assert st["dns_ip"] == "1.1.1.1" and st["dns_ip_persisted"] is True
        cfg2 = client_exit.update_exit_config({}, {
            "enabled": True, "peer_name": "e", "dns_ip": None})
        st2 = client_exit.load_exit_state(cfg2)
        assert st2["dns_ip"] is None and st2["dns_ip_persisted"] is True
        # legacy state written before R8-P1C: key ABSENT -> re-detect ok
        legacy = client_exit.load_exit_state({"exit": {"enabled": True}})
        assert legacy["dns_ip"] is None
        assert legacy["dns_ip_persisted"] is False
        # and the full enable->bypass->disable cycle removes both halves
        net = FakeNet()
        args = enable_args(net, conf_dir=tempfile.mkdtemp(
            prefix="s3c-dns-"))
        res = client_exit.enable_exit(**args)
        assert res["ok"], res
        assert res["bypass_dns"] == "1.1.1.1"
        assert any(r["priority"] == 101 for r in net.rules)
        client_exit.disable_exit(conf_path=res["conf_path"],
                                 server_ip="198.51.100.9",
                                 dns_ip=res["bypass_dns"], run=net.run)
        assert [r for r in net.rules if r["priority"] in (100, 101)] == []
        assert net.routes == []


class TestPreflight:
    def test_refuses_when_control_plane_dead(self):
        net = FakeNet(control_open=False)
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"] is False
        assert any("control-plane TCP connect" in r for r in res["refusals"])
        # refused BEFORE any dataplane change: no wg-quick, no wg-exit0,
        # and the bypass was rolled back
        assert net.exit_up is False
        assert net.wgquick_calls == []
        assert not any(r["priority"] == 100 for r in net.rules)

    def test_refuses_without_default_route(self):
        net = FakeNet(has_default=False)
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"] is False
        assert any("default route" in r for r in res["refusals"])


class TestEnableRollback:
    def test_broken_bypass_rolls_back(self):
        # route get for the SERVER resolves via wg-exit0 (tunnel rules won):
        # enable must come fully back down.
        net = FakeNet(bypass_broken=True)
        net.bypass_broken = True  # applies to server_ip lookups too
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"] is False and res.get("rolled_back") is True
        assert any("bypass broken" in r for r in res["refusals"])
        assert net.exit_up is False           # wg-quick down ran
        assert net.nft_ks_rule is False       # PreDown flushed
        assert not any(r["priority"] == 100 for r in net.rules)

    def test_control_dies_after_up_rolls_back(self):
        net = FakeNet(control_open=True)
        orig_run = net.run

        def run(cmd):
            argv = [str(a) for a in cmd]
            if argv[:2] == [sys.executable, "-c"] and net.exit_up:
                return subprocess.CompletedProcess(argv, 1, "", "")
            return orig_run(cmd)
        res = client_exit.enable_exit(**enable_args(net, run=run))
        assert res["ok"] is False and res.get("rolled_back") is True
        assert any("TCP connect FAILED" in r for r in res["refusals"])


class TestEnableHappy:
    def test_full_sequence(self):
        net = FakeNet()
        res = client_exit.enable_exit(**enable_args(net))
        assert res["ok"], res
        # bypass: pref 100 (server) + 101 (dns) rules + via-gw routes
        prefs = {r["priority"]: r["dst"] for r in net.rules}
        assert prefs[100] == "198.51.100.9/32"
        assert prefs[101] == "1.1.1.1/32"
        assert {r["dst"] for r in net.routes} == {"198.51.100.9/32",
                                                  "1.1.1.1/32"}
        # documented rp_filter pair applied by enable itself, ip_forward
        # FIRST (writing it resets conf/* defaults)
        order = [k for k, _ in net.sysctl_order]
        assert order[0] == "net.ipv4.ip_forward"
        assert net.sysctls["net.ipv4.conf.all.rp_filter"] == 2
        assert net.sysctls["net.ipv4.conf.wg-exit0.rp_filter"] == 0
        # conf written 0600, wg-quick up ran against it
        assert net.wgquick_calls[0][:2] == ["wg-quick", "up"]
        assert os.stat(net.wgquick_calls[0][2]).st_mode & 0o777 == 0o600
        assert net.exit_up and net.nft_ks_rule

    def test_dns_local_gets_no_pref101(self):
        net = FakeNet()
        res = client_exit.enable_exit(**enable_args(net, dns_ip="127.0.0.53"))
        assert res["ok"]
        assert not any(r["priority"] == 101 for r in net.rules)


class TestDisable:
    def test_down_reports_duration_and_flushes(self):
        net = FakeNet()
        assert client_exit.enable_exit(**enable_args(net))["ok"]
        res = client_exit.disable_exit(server_ip="198.51.100.9",
                                       dns_ip="1.1.1.1", run=net.run)
        assert res["ok"] and res["down_seconds"] < 1.0
        assert net.exit_up is False
        assert net.nft_ks_rule is False          # PreDown flushed the chain
        assert not any(r["priority"] in (100, 101) for r in net.rules)


# ---------------------------------------------------------------------------
# Target resolution + state model
# ---------------------------------------------------------------------------

PEERS = [
    {"name": "exitbox", "uuid": "u1", "pubkey": "A=",
     "endpoint": "203.0.113.7:51820"},
    {"name": "meshpeer", "uuid": "u2", "pubkey": "B=", "endpoint": ""},
    {"name": "nokeys", "uuid": "u3", "endpoint": "203.0.113.8:51820"},
    {"name": "hostnames", "uuid": "u4", "pubkey": "C=",
     "endpoint": "exit.example:51820"},
]


class TestResolveTarget:
    def test_ok_by_name_and_uuid(self):
        t, err = client_exit.resolve_exit_target(PEERS, "exitbox")
        assert err is None and t["pubkey"] == "A="
        t2, _ = client_exit.resolve_exit_target(PEERS, "u1")
        assert t2["endpoint"] == "203.0.113.7:51820"

    def test_refusals(self):
        assert "unknown" in client_exit.resolve_exit_target(
            PEERS, "nothere")[1]
        assert "own exit" in client_exit.resolve_exit_target(
            PEERS, "exitbox", own_name="exitbox")[1]
        assert "public key" in client_exit.resolve_exit_target(
            PEERS, "nokeys")[1]
        assert "canonical" in client_exit.resolve_exit_target(
            PEERS, "hostnames")[1]
        assert "endpoint" in client_exit.resolve_exit_target(
            PEERS, "meshpeer")[1]


class TestStateModel:
    def test_set_and_clear(self):
        cfg = {"name": "me", "exit_node": None}
        st = {"enabled": True, "peer_name": "exitbox", "peer_uuid": "u1",
              "kill_switch": True, "route_ipv6": False,
              "dns_through_exit": True, "armed_revert": 1798590000}
        out = client_exit.update_exit_config(cfg, st)
        assert out["exit_node"] == "exitbox" and out["exit"]["enabled"]
        # S3-D flags round-trip through the persistence contract
        back = client_exit.load_exit_state(out)
        assert back["dns_through_exit"] is True
        assert back["armed_revert"] == 1798590000
        assert back["route_ipv6"] is False and back["kill_switch"] is True
        # S3-B contract: clear is PRESENT-FALSY, not absent
        cleared = client_exit.update_exit_config(out, None)
        assert cleared["exit_node"] is None
        assert cleared["exit"] == {"enabled": False}
        reset = client_exit.load_exit_state(cleared)
        assert reset["dns_through_exit"] is False
        assert reset["armed_revert"] is None

    def test_load_defaults(self):
        s = client_exit.load_exit_state({})
        assert s["enabled"] is False and s["kill_switch"] is True
        assert s["dns_through_exit"] is False and s["route_ipv6"] is False
        assert s["armed_revert"] is None


# ---------------------------------------------------------------------------
# Exit-SIDE apply of the server-rendered contract
# ---------------------------------------------------------------------------

class TestApplyDataplane:
    def test_placeholder_resolved_sysctl_order_nft_loaded(self, tmp_path):
        net = FakeNet()
        dp = render_exit_dataplane("100.64.0.1", ["100.64.0.5"])
        path = str(tmp_path / "dp.nft")
        res = client_exit.apply_exit_dataplane(dp, run=net.run,
                                               nft_path=path)
        assert res["ok"] and res["egress"] == "eth0"
        script = open(path).read()
        assert "auto:default-route" not in script
        assert 'oifname "eth0"' in script
        assert script == dp["nft_script"].replace("auto:default-route",
                                                  "eth0")
        order = [k for k, _ in net.sysctl_order]
        assert order[0] == "net.ipv4.ip_forward"
        assert ("net.ipv4.conf.wg-exit0.rp_filter", "1") in net.sysctl_order

    def test_missing_script_raises(self):
        with pytest.raises(ValueError):
            client_exit.apply_exit_dataplane({"sysctls": {}},
                                             run=FakeNet().run)


# ---------------------------------------------------------------------------
# CLI surface (parser + guard rails, no dispatch into the dataplane)
# ---------------------------------------------------------------------------

class TestCli:
    def test_exit_verbs_exist_and_documented(self):
        import client
        parser = client.build_client_parser()
        for act in parser._actions:
            if isinstance(act, __import__("argparse")._SubParsersAction):
                assert "exit" in act.choices
                break
        else:
            pytest.fail("no exit verb")
        ns = parser.parse_args(["exit", "enable", "exitbox", "--yes"])
        assert ns.exit_command == "enable" and ns.yes
        ns2 = parser.parse_args(["exit", "status", "--json"])
        assert ns2.exit_command == "status"
        doc = open(os.path.join(os.path.dirname(__file__), "..", "docs",
                                "CLI.md")).read()
        for verb in ("enable", "disable", "status"):
            assert "`%s`" % verb in doc

    def test_status_without_config_still_works(self, tmp_path):
        import client
        ns = types.SimpleNamespace(exit_command="status", json=True)
        paths = {"config": str(tmp_path / "config.json")}
        assert client.cmd_exit(ns, paths) == 0

    def test_enable_requires_feature_gate_exit_2(self, tmp_path):
        import client
        cfg = tmp_path / "config.json"
        cfg.write_text(json.dumps({"uuid": "u", "privkey": "K",
                                   "internal_ip": "100.64.0.5",
                                   "exit_node": "exitbox"}))
        ns = types.SimpleNamespace(exit_command="enable", node=None,
                                   yes=True, lan=[], dns_ip=None,
                                   conf_dir=str(tmp_path))
        with pytest.raises(SystemExit) as e:
            client.cmd_exit(ns, {"config": str(cfg)})
        assert e.value.code == 2

    def test_enable_noninteractive_needs_yes(self, tmp_path):
        import client
        cfgdir = tmp_path
        (cfgdir / "features.json").write_text(json.dumps(
            {"exit": {"enabled": True}}))
        cfg = cfgdir / "config.json"
        cfg.write_text(json.dumps({"uuid": "u", "privkey": "K",
                                   "internal_ip": "100.64.0.5",
                                   "exit_node": "exitbox",
                                   "server_host": "127.0.0.1"}))
        ns = types.SimpleNamespace(exit_command="enable", node=None,
                                   yes=False, lan=[], dns_ip="1.1.1.1",
                                   conf_dir=str(tmp_path))
        with pytest.raises(SystemExit) as e:
            client.cmd_exit(ns, {"config": str(cfg)})
        # non-TTY (pytest captures stdin) without --yes must refuse;
        # non-root refuses one step earlier (root gate) — both are hard
        # refusals, never a silent proceed.
        assert e.value.code in (1, 2)
