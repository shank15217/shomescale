"""shomescale S4 L0/L1 tests: the SERVING-side apply of exit_self.dataplane.

Pure/fake-runner coverage of the S4 serving surface in :mod:`client_exit`
and the `exit serve` CLI verbs:

* ``render_serve_wg_conf`` — Table=off (the main table is NEVER touched),
  per-client /32 AllowedIPs only, listen port, fail-closed key/IP gates;
* ``enable_exit_serving`` — interface up, per-client /32 routes land in
  the DEDICATED table exit/100 (never main), ip rule pref 100 (iif
  wg-exit0) + pref 101 (fwmark return path), the golden contract applied
  verbatim beside the companion connmark table, sysctls backed up first;
* idempotent re-apply on a contract change (syncconf, no re-up) and
  REFUSAL on a live port change;
* verification failure => full rollback (never half-serves);
* ``disable_exit_serving`` — zero orphans: interface, table-100 routes,
  both rules and both nft tables gone, sysctls restored; idempotent;
* the config.json serve-state round-trip (advertisement + state) and the
  serve CLI surface.

Real-kernel coexistence with wg0 lives in tests/test_netns_exit_s3c.py
(rows 11-13).
"""
import base64
import json
import os
import subprocess
import sys
import types

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_exit  # noqa: E402
from shomescale_exit import render_exit_dataplane  # noqa: E402


class FakeServe:
    """Deterministic iproute2/nft/wg world for the serving applier."""

    def __init__(self, port_busy=False):
        self.iface_up = False
        self.live_port = None
        self.peers = {}            # pubkey -> set of allowed cidrs
        self.routes = {254: [], 255: [], 100: [], 253: []}  # table -> rows
        self.rules = ["0:\tfrom all lookup local",
                      "32766:\tfrom all lookup main",
                      "32767:\tfrom all lookup default"]
        self.nft_tables = {}       # name -> script text loaded
        self.sysctls = {"net.ipv4.ip_forward": "0",
                        "net.ipv4.conf.all.send_redirects": "1"}
        self.sysctl_order = []
        self.wgquick = []          # ("up"|"down", conf_text/path)
        self.syncconfs = 0
        self.main_writes = []      # any route mutation NOT naming a table
        self.up_fails = False
        self.route_add_fails = False   # table-100 installs silently fail
        self.link_delete_fails = False
        self.port_busy = port_busy

    # -- helpers ----------------------------------------------------------
    def conf_listen_port(self, text):
        for line in text.splitlines():
            if line.lower().startswith("listenport"):
                return int(line.split("=", 1)[1].strip())
        return None

    def parse_conf(self, text):
        self.peers = {}
        pub = None
        for line in text.splitlines():
            line = line.strip()
            if line == "[Peer]":
                pub = None
            elif line.startswith("PublicKey"):
                pub = line.split("=", 1)[1].strip()
                self.peers[pub] = set()
            elif line.startswith("AllowedIPs") and pub:
                self.peers[pub] = {s.strip()
                                   for s in line.split("=", 1)[1].split(",")}

    # -- runner -----------------------------------------------------------
    @staticmethod
    def _done(argv, out=""):
        return subprocess.CompletedProcess(argv, 0, out, "")

    @staticmethod
    def _fail(argv, err=""):
        return subprocess.CompletedProcess(argv, 1, "", err)

    def run(self, cmd):
        argv = [str(a) for a in cmd]

        def done(out=""):
            return self._done(argv, out)

        def fail(err=""):
            return self._fail(argv, err)

        if argv[:2] == ["wg-quick", "up"]:
            self.wgquick.append(("up", argv[2]))
            if self.up_fails:
                return fail("RTNETLINK answers: Address already in use")
            text = open(argv[2]).read()
            self.iface_up = True
            self.live_port = self.conf_listen_port(text)
            self.parse_conf(text)
            return done()
        if argv[:2] == ["wg-quick", "down"]:
            self.wgquick.append(("down", argv[2]))
            self.iface_up = False
            self.live_port = None
            return done()
        if argv[:2] == ["wg", "syncconf"]:
            self.syncconfs += 1
            self.parse_conf(open(argv[3]).read())
            return done()
        if argv[:2] == ["wg", "show"] and self.iface_up:
            return done("interface: wg-exit0\n"
                        "  listening port: %d\n" % (self.live_port or 0))
        if argv[:2] == ["wg", "show"]:
            return fail("Device not found")
        if argv[:2] == ["ip", "link"] and argv[2] == "show":
            return done() if self.iface_up else fail("Cannot find device")
        if argv[:3] == ["ip", "link", "del"]:
            if self.link_delete_fails:
                return fail("Operation not permitted")
            self.iface_up = False
            self.live_port = None
            return done()
        if argv[:2] == ["ip", "-j"] and argv[2:4] == ["route", "show"]:
            if "table" in argv:
                try:
                    table = int(argv[argv.index("table") + 1])
                except ValueError:   # 'ip -j route show default table main'
                    table = 254
            else:
                table = 254
            if table == 254 and "default" in argv:
                return done(json.dumps([{"dst": "default",
                                         "gateway": "192.168.1.1",
                                         "dev": "eth0"}]))
            rows = [{"dst": r["dst"], "dev": r.get("dev")}
                    for r in self.routes.get(table, [])]
            return done(json.dumps(rows))
        if argv[:3] == ["ip", "route", "replace"]:
            dst = argv[3]
            dev = argv[argv.index("dev") + 1] if "dev" in argv else None
            if "table" in argv:
                table = int(argv[argv.index("table") + 1])
            else:
                self.main_writes.append(argv)
                table = 254
            if self.route_add_fails and table == 100:
                return done()   # silent no-op -> verification must catch
            self.routes.setdefault(table, [])
            self.routes[table] = [r for r in self.routes[table]
                                  if r["dst"] != dst]
            self.routes[table].append({"dst": dst, "dev": dev})
            return done()
        if argv[:3] == ["ip", "route", "del"]:
            if "table" in argv:
                table = int(argv[argv.index("table") + 1])
            else:
                self.main_writes.append(argv)
                table = 254
            self.routes[table] = [r for r in self.routes.get(table, [])
                                  if r["dst"] != argv[3]]
            return done()
        if argv[:3] == ["ip", "rule", "replace"]:
            # real iproute2 has NO 'ip rule replace' (rc 255 'Command
            # "replace" is unknown', verified on iproute2-6.19)
            return fail('Command "replace" is unknown, try "ip rule help".')
        if argv[:3] == ["ip", "rule", "add"]:
            # the applier's idempotent placement is del-pref then add;
            # the kernel allows several rules per pref, so add just
            # appends (dup at pref is the applier's own bug to avoid)
            pref = int(argv[argv.index("priority") + 1])
            line = "%d:\tfrom all %s" % (pref, " ".join(argv[4:]))
            self.rules.append(line)
            self.rules.sort(key=lambda r: int(r.split(":")[0]))
            return done()
        if argv[:3] == ["ip", "rule", "del"]:
            # R8-P1C: real iproute2 accepts 'ip rule del pref N <selector>'
            # and deletes only rules MATCHING the selector (verified in a
            # netns). Ignoring the selector here would hide the bug the
            # fix closes: pref 100/101 also carry the exit-client bypass
            # rules, which a blanket pref delete used to wipe.
            idx = 3 if argv[3].isdigit() else argv.index("pref") + 1
            pref = int(argv[idx])
            selector = argv[idx + 1:]
            before = len(self.rules)
            self.rules = [r for r in self.rules
                          if not (r.strip().startswith("%d:" % pref)
                                  and all(tok in r for tok in selector))]
            if len(self.rules) == before:
                return fail("not found")
            return done()
        if argv[:2] == ["ip", "rule"] and argv[2] == "show":
            return done("\n".join(self.rules) + "\n")
        if argv[0] == "sysctl" and argv[1] == "-e":
            key = argv[-1]
            v = self.sysctls.get(key)
            return done(v + "\n" if v is not None else "")
        if argv[0] == "sysctl" and argv[1] == "-qw":
            key, _, value = argv[2].partition("=")
            if key == "net.ipv4.ip_forward":
                self.sysctl_order.insert(0, key)
            else:
                self.sysctl_order.append(key)
            self.sysctls[key] = value
            return done()
        if argv[0] == "nft":
            return self._nft(argv)
        raise AssertionError("FakeServe: unexpected command %r" % argv)

    def _nft(self, argv):
        def done(out=""):
            return self._done(argv, out)

        def fail(err=""):
            return self._fail(argv, err)

        if argv[1] == "-f":
            text = open(argv[2]).read()
            # a script may define the table; golden contract defines one
            name = None
            for line in text.splitlines():
                if line.startswith("table inet "):
                    name = line.split()[2].rstrip("{").strip()
                    break
            if name is None:
                return fail("no table")
            self.nft_tables[name] = text
            return done()
        if argv[1] == "list" and argv[2] == "table":
            return done(self.nft_tables.get(argv[-1], "")) \
                if argv[-1] in self.nft_tables else fail("No such file")
        if argv[1:3] == ["-a", "list"]:
            chain = argv[-1]
            if argv[-2] not in self.nft_tables:
                return fail("No such file")
            if chain == "forward":
                return done("counter packets 7 drop")
            return done("masquerade counter packets 3")
        if argv[1] == "delete" and argv[2] == "table":
            self.nft_tables.pop(argv[-1], None)
            return done()
        raise AssertionError("FakeServe nft: unexpected %r" % argv)


PRIV = "MUmC2Lcb4BbVvnKJxTPjCm+RRpe4gDuGrzkL7mEVl/djYSu2OdQ2Pa30="
PUB_A = "wgH5oY1lFNFXKEoRmIcNGZq6OgzLZnLW6Gy6Gc6Gy6E="
PUB_B = "kY0F0lFNFXKEoRmIcNGZq6OgzLZnLW6Gy6Gc6Gy6EwgH5oY1="
EXIT_IP = "100.64.71.1"
CLIENTS = [{"pubkey": PUB_A, "client_ip": "100.64.71.10"},
           {"pubkey": PUB_B, "client_ip": "100.64.71.11"}]


def dataplane(client_ips=("100.64.71.10", "100.64.71.11")):
    return render_exit_dataplane(EXIT_IP, list(client_ips))


# keep the unit lane hermetic on AppArmor-confined hosts (Ubuntu 25.x):
# the confine/refuse semantics of enable_exit_serving are the SAME gate
# the client-side rows pin in test_exit_client_s3c.py
@pytest.fixture(autouse=True)
def _hermetic_apparmor(monkeypatch):
    monkeypatch.setattr(client_exit, "apparmor_confines_wg_quick",
                        lambda path=None: False)


def enable(net, tmp_path, *, conf_dir=None, **kw):
    kw.setdefault("privkey", PRIV)
    kw.setdefault("exit_ip", EXIT_IP)
    kw.setdefault("client_peers", CLIENTS)
    kw.setdefault("dataplane", dataplane())
    kw.setdefault("run", net.run)
    kw.setdefault("conf_dir", str(conf_dir or tmp_path))
    kw.setdefault("nft_path", str(tmp_path / "serve.nft"))
    kw.setdefault("ct_nft_path", str(tmp_path / "serve-ct.nft"))
    # keep the unit lane off the host's rt_tables
    kw.setdefault("rt_tables_path", str(tmp_path / "rt_tables"))
    kw.setdefault("listen_port", 51820)
    return client_exit.enable_exit_serving(**kw)


# ---------------------------------------------------------------------------
# render_serve_wg_conf
# ---------------------------------------------------------------------------

class TestServeConf:
    def test_table_off_and_per_client_slash32(self, tmp_path):
        text = client_exit.render_serve_wg_conf(
            PRIV, EXIT_IP, CLIENTS, listen_port=51821)
        assert "Table = off" in text          # main table never touched
        assert "ListenPort = 51821" in text
        assert "Address = %s/32" % EXIT_IP in text
        assert text.count("[Peer]") == 2
        assert "AllowedIPs = 100.64.71.10/32" in text
        assert "0.0.0.0/0" not in text        # a SERVE peer never grabs a
        assert "::/0" not in text             # default route (client-side)

    def test_refuses_unsafe_material(self):
        with pytest.raises(ValueError):
            client_exit.render_serve_wg_conf(
                "not-a-key\nrm -rf /", EXIT_IP, CLIENTS, listen_port=1)
        with pytest.raises(ValueError):
            client_exit.render_serve_wg_conf(
                PRIV, "10.0.0;1", CLIENTS, listen_port=1)
        with pytest.raises(ValueError):
            client_exit.render_serve_wg_conf(
                PRIV, EXIT_IP, [{"pubkey": "x y", "client_ip":
                                 "100.64.71.10"}], listen_port=1)

    def test_duplicate_clients_collapse(self):
        text = client_exit.render_serve_wg_conf(
            PRIV, EXIT_IP, CLIENTS + [dict(CLIENTS[0])], listen_port=1)
        assert text.count("[Peer]") == 2


# ---------------------------------------------------------------------------
# enable_exit_serving (happy path + idempotency + refusal + rollback)
# ---------------------------------------------------------------------------

class TestServeApply:
    def test_happy_path_dedicated_table_main_untouched(self, tmp_path):
        net = FakeServe()
        res = enable(net, tmp_path)
        assert res["ok"], res
        assert res["egress"] == "eth0"        # auto:default-route resolved
        assert net.iface_up and net.live_port == 51820
        # /32 routes in table exit/100 ONLY
        dsts = {r["dst"] for r in net.routes[100]}
        assert dsts == {"100.64.71.10/32", "100.64.71.11/32"}
        assert all(r["dev"] == "wg-exit0" for r in net.routes[100])
        assert net.main_writes == []          # the main table was NEVER
        # both selection rules
        assert any(r.startswith("100:") and "iif wg-exit0" in r
                   and "lookup 100" in r for r in net.rules)
        assert any(r.startswith("101:") and "fwmark 0x1/0x1" in r
                   and "lookup 100" in r for r in net.rules)
        # golden contract loaded VERBATIM (egress placeholder aside),
        # companion table loaded SEPARATELY
        script = net.nft_tables["shomescale_exit"]
        assert 'iifname != "wg-exit0" accept' in script
        assert "shomescale_exit_serve" not in script
        assert "shomescale_exit_serve" in net.nft_tables
        assert "ct mark set" in net.nft_tables["shomescale_exit_serve"]
        # sysctls: backed up BEFORE apply, applied with ip_forward first
        assert res["sysctl_backup"] == {"net.ipv4.ip_forward": "0",
                                        "net.ipv4.conf.all.send_redirects":
                                            "1"}
        assert net.sysctl_order[0] == "net.ipv4.ip_forward"
        assert net.sysctls["net.ipv4.ip_forward"] == "1"

    def test_reapply_is_idempotent_and_syncs_peers_live(self, tmp_path):
        net = FakeServe()
        assert enable(net, tmp_path)["ok"]
        ups = len(net.wgquick)
        # contract change: one more client, same port
        more = CLIENTS + [{"pubkey": PUB_A.rstrip("=") + "A=",
                           "client_ip": "100.64.71.12"}]
        res = enable(net, tmp_path, client_peers=more,
                     dataplane=dataplane(("100.64.71.10", "100.64.71.11",
                                          "100.64.71.12")))
        assert res["ok"], res
        assert len(net.wgquick) == ups        # no re-up
        assert net.syncconfs == 1             # live peer sync instead
        assert "100.64.71.12/32" in {r["dst"] for r in net.routes[100]}
        assert net.main_writes == []
        # rules are REPLACED, never duplicated
        assert sum(1 for r in net.rules if r.startswith("100:")) == 1

    def test_listen_port_change_refuses_without_touching_state(self,
                                                               tmp_path):
        net = FakeServe()
        assert enable(net, tmp_path)["ok"]
        before_rules = list(net.rules)
        res = enable(net, tmp_path, listen_port=51821)
        assert res["ok"] is False and res["refused"]
        assert any("already up on port 51820" in f for f in res["failures"])
        assert net.live_port == 51820 and net.rules == before_rules

    def test_verification_failure_rolls_back_everything(self, tmp_path):
        net = FakeServe()
        net.route_add_fails = True            # table-100 installs no-op
        res = enable(net, tmp_path)
        assert res["ok"] is False
        assert any("missing route" in f for f in res["failures"])
        assert res["rolled_back"] is True
        # rollback left NOTHING behind
        assert net.iface_up is False
        assert net.routes[100] == []
        assert not any(r.startswith(("100:", "101:")) for r in net.rules)
        assert net.nft_tables == {}
        assert net.sysctls["net.ipv4.ip_forward"] == "0"  # restored

    def test_wgquick_up_failure_leaves_interface_down(self, tmp_path):
        net = FakeServe()
        net.up_fails = True
        res = enable(net, tmp_path)
        assert res["ok"] is False
        assert "wg-quick up failed" in res["failures"][0]
        assert net.iface_up is False


# ---------------------------------------------------------------------------
# disable: zero orphans + idempotent
# ---------------------------------------------------------------------------

class TestServeTeardown:
    def test_disable_removes_everything(self, tmp_path):
        net = FakeServe()
        res = enable(net, tmp_path)
        assert res["ok"]
        tear = client_exit.disable_exit_serving(
            run=net.run,
            conf_path=os.path.join(str(tmp_path), "wg-exit0.conf"),
            sysctl_backup=res["sysctl_backup"])
        assert tear["ok"], tear
        assert net.iface_up is False
        assert net.routes[100] == []
        assert not any(r.startswith(("100:", "101:")) for r in net.rules)
        assert set(net.nft_tables) == set()
        assert net.sysctls["net.ipv4.ip_forward"] == "0"
        assert net.sysctls["net.ipv4.conf.all.send_redirects"] == "1"
        # idempotent: a second teardown is a no-op success
        again = client_exit.disable_exit_serving(
            run=net.run,
            conf_path=os.path.join(str(tmp_path), "wg-exit0.conf"))
        assert again["ok"], again

    def test_disable_survives_missing_conf(self, tmp_path):
        """Fail-closed after a crash: teardown never NEEDS the conf."""
        net = FakeServe()
        net.iface_up = True
        net.nft_tables = {"shomescale_exit": "x",
                          "shomescale_exit_serve": "y"}
        net.rules.append("100:\tiif wg-exit0 fwmark None lookup 100")
        net.rules.append("101:\tfrom all fwmark 0x1/0x1 lookup 100")
        net.routes[100] = [{"dst": "100.64.71.10/32", "dev": "wg-exit0"}]
        tear = client_exit.disable_exit_serving(
            run=net.run, conf_path=str(tmp_path / "gone.conf"))
        assert tear["ok"], tear
        assert net.iface_up is False and net.nft_tables == {}
        assert net.routes[100] == []
        assert not any(r.startswith(("100:", "101:")) for r in net.rules)


# ---------------------------------------------------------------------------
# R8-P1C: serve rules and exit-CLIENT bypass rules share prefs 100/101.
# Serving enable/disable must delete ONLY its own rules (iif wg-exit0 /
# fwmark 0x1/0x1); a coexisting bypass is what keeps the control plane
# reachable, so wiping it by pref is a lockout.
# ---------------------------------------------------------------------------

class TestServeRuleOwnershipR8P1C:
    BYPASS = ["100:\tfrom all to 192.168.1.50 lookup main",
              "101:\tfrom all to 8.8.8.8 lookup main"]

    def _with_bypass(self, net):
        net.rules.extend(self.BYPASS)
        net.rules.sort(key=lambda r: int(r.split(":")[0]))

    def test_enable_disable_status_preserve_both_bypass_rules(self, tmp_path):
        net = FakeServe()
        self._with_bypass(net)
        res = enable(net, tmp_path)
        assert res["ok"], res
        # serve rules landed alongside the bypass at the SAME prefs
        assert any(r.startswith("100:") and "iif wg-exit0" in r
                   and "lookup 100" in r for r in net.rules)
        assert any(r.startswith("101:") and "fwmark 0x1/0x1" in r
                   and "lookup 100" in r for r in net.rules)
        for line in self.BYPASS:
            assert line in net.rules, "serve enable wiped %r" % line
        # status is read-only
        before = list(net.rules)
        client_exit.serve_status(
            run=net.run,
            conf_path=os.path.join(str(tmp_path), "wg-exit0.conf"))
        assert net.rules == before
        # teardown removes exactly the serve-owned rules, bypass survives
        tear = client_exit.disable_exit_serving(
            run=net.run,
            conf_path=os.path.join(str(tmp_path), "wg-exit0.conf"),
            sysctl_backup=res["sysctl_backup"])
        assert tear["ok"], tear
        for line in self.BYPASS:
            assert line in net.rules, "serve disable wiped %r" % line
        assert not any("iif wg-exit0" in r for r in net.rules)
        assert not any("fwmark" in r for r in net.rules)

    def test_reapply_with_bypass_never_duplicates_serve_rules(self,
                                                              tmp_path):
        net = FakeServe()
        self._with_bypass(net)
        assert enable(net, tmp_path)["ok"]
        assert enable(net, tmp_path)["ok"]
        assert sum(1 for r in net.rules
                   if r.startswith("100:") and "iif" in r) == 1
        assert sum(1 for r in net.rules
                   if r.startswith("101:") and "fwmark" in r) == 1
        for line in self.BYPASS:
            assert line in net.rules

    def test_rollback_with_bypass_keeps_bypass(self, tmp_path):
        net = FakeServe()
        net.route_add_fails = True            # verification must fail
        self._with_bypass(net)
        res = enable(net, tmp_path)
        assert res["ok"] is False and res["rolled_back"] is True
        # rollback tore the serve state down...
        assert not any("iif wg-exit0" in r or "fwmark" in r
                       for r in net.rules)
        # ...without touching the client bypass
        for line in self.BYPASS:
            assert line in net.rules


# ---------------------------------------------------------------------------
# serve_status + rt_tables alias + state model round-trip
# ---------------------------------------------------------------------------

def test_serve_status_reflects_reality(tmp_path):
    net = FakeServe()
    assert not client_exit.serving_active(run=net.run)
    enable(net, tmp_path)
    st = client_exit.serve_status(
        run=net.run, conf_path=os.path.join(str(tmp_path), "wg-exit0.conf"))
    assert st["serving_locally"] and st["interface_up"]
    assert st["listen_port"] == 51820
    # serve_status prints host routes the way the kernel does (no /32)
    assert sorted(st["table_routes"]) == ["100.64.71.10",
                                          "100.64.71.11"]
    assert st["rule_iif"] and st["rule_fwmark"]
    assert st["nft_contract_table"] and st["nft_companion_table"]
    assert st["antispoof_drop_packets"] == 7


def test_table_alias_is_append_only(tmp_path):
    path = str(tmp_path / "rt_tables")
    with open(path, "w") as f:
        f.write("254 main\n255 local\n")
    assert client_exit.ensure_table_alias(path) is True
    assert client_exit.ensure_table_alias(path) is True   # idempotent
    assert open(path).read().strip().endswith("100 exit")
    # a foreign mapping for 100 is NEVER rewritten
    other = str(tmp_path / "rt2")
    with open(other, "w") as f:
        f.write("100 mytable\n")
    assert client_exit.ensure_table_alias(other) is False
    assert open(other).read() == "100 mytable\n"


def test_serve_state_round_trip():
    config = {"uuid": "u"}
    state = {"enabled": True, "listen_port": 51820, "applied_at": 1,
             "contract_sha256": "ab", "clients": ["100.64.71.10"],
             "sysctl_backup": {"net.ipv4.ip_forward": "0"},
             "conf_path": "/etc/wireguard/wg-exit0.conf"}
    config = client_exit.update_serve_config(config, state)
    assert config["advertise_exit"] is True
    assert client_exit.load_serve_state(config) == state
    config = client_exit.update_serve_config(config, None)
    assert config["advertise_exit"] is False
    assert config["exit_serving"] is None
    assert client_exit.load_serve_state(config)["enabled"] is False
    # legacy config.json without the S4-D-1 field: conf_path absent ->
    # None (flag/default resolution keeps working, no crash)
    assert client_exit.load_serve_state(
        {"exit_serving": {"enabled": True}})["conf_path"] is None


# ---------------------------------------------------------------------------
# S4-D-1: persisted serve conf path — fail-closed --conf-dir mismatch
# (QA defect D-1: mismatched-flag teardown left the key-bearing conf on
# disk; the persisted path is now the single truth)
# ---------------------------------------------------------------------------

class TestServeConfPathPin:
    def test_enable_persists_resolved_conf_path(self, tmp_path):
        net = FakeServe()
        res = enable(net, tmp_path)
        assert res["ok"], res
        conf = os.path.join(str(tmp_path), "wg-exit0.conf")
        assert res["conf_path"] == conf
        # ...and it round-trips through the serve state the CLI saves
        state = {"enabled": True, "listen_port": 51820, "applied_at": 0,
                 "contract_sha256": "x", "clients": [],
                 "sysctl_backup": {}, "conf_path": res["conf_path"]}
        cfg = client_exit.update_serve_config({}, state)
        assert client_exit.load_serve_state(cfg)["conf_path"] == conf

    def test_resolver_flag_absent_uses_persisted(self, tmp_path):
        persisted = str(tmp_path / "enabled-side" / "wg-exit0.conf")
        path, err = client_exit.resolve_serve_conf_path(
            persisted=persisted, flag_conf_dir=None)
        assert err is None and path == persisted

    def test_resolver_no_state_falls_back_to_default(self):
        path, err = client_exit.resolve_serve_conf_path(
            persisted=None, flag_conf_dir=None)
        assert err is None
        assert path == os.path.join(client_exit.DEFAULT_CONF_DIR,
                                    client_exit.EXIT_CONF_NAME)

    def test_resolver_matching_flag_accepted(self, tmp_path):
        persisted = str(tmp_path / "wg-exit0.conf")
        path, err = client_exit.resolve_serve_conf_path(
            persisted=persisted, flag_conf_dir=str(tmp_path))
        assert err is None and path == persisted

    def test_resolver_mismatch_refused(self, tmp_path):
        persisted = str(tmp_path / "a-side" / "wg-exit0.conf")
        path, err = client_exit.resolve_serve_conf_path(
            persisted=persisted, flag_conf_dir=str(tmp_path / "b-side"))
        assert err is not None
        assert "does not match" in err and persisted in err
        # the refusal must name the way out (persisted dir)
        assert str(tmp_path / "a-side") in err

    def test_resolver_symlink_equivalent_not_refused(self, tmp_path):
        real = tmp_path / "real"
        real.mkdir()
        link = tmp_path / "link"
        os.symlink(str(real), str(link))
        persisted = str(real / "wg-exit0.conf")
        path, err = client_exit.resolve_serve_conf_path(
            persisted=persisted, flag_conf_dir=str(link))
        assert err is None
        assert os.path.realpath(path) == os.path.realpath(persisted)

    # -- CLI wiring: the resolver is actually in front of every verb ----

    @staticmethod
    def _disable_cfg(tmp_path, persisted):
        cfg = tmp_path / "config.json"
        cfg.write_text(json.dumps({
            "uuid": "u",
            "exit_serving": {"enabled": True, "listen_port": 51820,
                             "conf_path": persisted}}))
        return cfg

    def test_cli_disable_mismatch_refused_before_applier(
            self, tmp_path, monkeypatch):
        import client
        persisted = str(tmp_path / "enabled-side" / "wg-exit0.conf")
        cfg = self._disable_cfg(tmp_path, persisted)
        calls = []
        monkeypatch.setattr(client_exit, "disable_exit_serving",
                            lambda **kw: calls.append(kw))
        ns = types.SimpleNamespace(exit_command="serve",
                                   serve_command="disable",
                                   conf_dir=str(tmp_path / "elsewhere"))
        with pytest.raises(SystemExit) as e:
            client.cmd_exit(ns, {"config": str(cfg)})
        assert e.value.code == 2          # refusal, not teardown-guessing
        assert calls == []                # applier NEVER touched

    def test_cli_disable_unflagged_uses_persisted_path(
            self, tmp_path, monkeypatch):
        import client
        persisted = str(tmp_path / "enabled-side" / "wg-exit0.conf")
        cfg = self._disable_cfg(tmp_path, persisted)
        calls = []

        def fake_disable(**kw):
            calls.append(kw)
            return {"ok": True,
                    "removed": {"interface": True, "routes": 0, "rules": 0,
                                "nft_tables": [], "sysctls": 0},
                    "problems": []}
        monkeypatch.setattr(client_exit, "disable_exit_serving", fake_disable)
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        ns = types.SimpleNamespace(exit_command="serve",
                                   serve_command="disable", conf_dir=None)
        assert client.cmd_exit(ns, {"config": str(cfg)}) == 0
        assert calls and calls[0]["conf_path"] == persisted


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------

class TestServeCli:
    def test_parser_verbs(self):
        import client
        parser = client.build_client_parser()
        ns = parser.parse_args(["exit", "serve", "enable", "--yes",
                                "--listen-port", "51825"])
        assert ns.exit_command == "serve"
        assert ns.serve_command == "enable" and ns.listen_port == 51825
        ns2 = parser.parse_args(["exit", "serve", "status", "--json"])
        assert ns2.serve_command == "status"
        with pytest.raises(SystemExit):
            parser.parse_args(["exit", "serve"])

    def test_status_without_config_reports_disabled(self, tmp_path):
        import client
        ns = types.SimpleNamespace(exit_command="serve",
                                   serve_command="status", json=True,
                                   conf_dir=str(tmp_path))
        assert client.cmd_exit(ns, {"config": str(tmp_path /
                                                  "config.json")}) == 0

    def test_enable_requires_feature_gate_exit_2(self, tmp_path):
        import client
        cfg = tmp_path / "config.json"
        cfg.write_text(json.dumps({"uuid": "u", "privkey": PRIV,
                                   "internal_ip": EXIT_IP,
                                   "server_host": "127.0.0.1"}))
        ns = types.SimpleNamespace(exit_command="serve",
                                   serve_command="enable", yes=True,
                                   listen_port=None,
                                   conf_dir=str(tmp_path))
        with pytest.raises(SystemExit) as e:
            client.cmd_exit(ns, {"config": str(cfg)})
        assert e.value.code == 2

    def test_enable_refuses_while_using_an_exit(self, tmp_path):
        import client
        (tmp_path / "features.json").write_text(
            json.dumps({"exit": {"enabled": True}}))
        cfg = tmp_path / "config.json"
        cfg.write_text(json.dumps({"uuid": "u", "privkey": PRIV,
                                   "internal_ip": EXIT_IP,
                                   "server_host": "127.0.0.1",
                                   "exit": {"enabled": True}}))
        ns = types.SimpleNamespace(exit_command="serve",
                                   serve_command="enable", yes=True,
                                   listen_port=None,
                                   conf_dir=str(tmp_path))
        with pytest.raises(SystemExit) as e:
            client.cmd_exit(ns, {"config": str(cfg)})
        # role conflict refuses before the root gate (loud exit 2 either
        # way for non-root; root reaches the same refusal first)
        assert e.value.code == 2


# ---------------------------------------------------------------------------
# S4-D-2 / S4-D-3 (review t_8ee8ff1c): re-apply sysctl-backup poisoning
# and .sync private-key hygiene.
# ---------------------------------------------------------------------------

PUB_C = base64.b64encode(bytes(range(32))).decode()


class TestReapplySysctlPoisoning:
    """enable -> client-add re-apply -> disable must return the GLOBAL
    sysctls to their PRE-SERVE values: the re-apply sees the applier's
    own values and must never bank them over the first backup."""

    def test_reapply_keeps_first_backup_disable_restores(self, tmp_path):
        net = FakeServe()
        r1 = enable(net, tmp_path)
        assert r1["ok"], r1
        assert r1["sysctl_backup"] == {"net.ipv4.ip_forward": "0",
                                       "net.ipv4.conf.all.send_redirects":
                                           "1"}
        assert net.sysctls["net.ipv4.ip_forward"] == "1"   # contract live

        # client-add contract-change re-apply, carrying the PERSISTED
        # backup exactly like the CLI (load_serve_state -> enable)
        peers = list(CLIENTS) + [{"pubkey": PUB_C,
                                  "client_ip": "100.64.71.12"}]
        r2 = enable(net, tmp_path, client_peers=peers,
                    dataplane=dataplane(("100.64.71.10", "100.64.71.11",
                                         "100.64.71.12")),
                    prior_sysctl_backup=r1["sysctl_backup"])
        assert r2["ok"], r2
        assert net.syncconfs == 1                  # rode syncconf, not up
        # what the re-apply would persist is the FIRST-captured backup
        assert r2["sysctl_backup"] == r1["sysctl_backup"]

        tear = client_exit.disable_exit_serving(
            run=net.run, conf_path=r2["conf_path"],
            sysctl_backup=r2["sysctl_backup"])
        assert tear["ok"], tear
        # the D-2 symptom: WITHOUT the guard these stay 1/0 permanently
        assert net.sysctls["net.ipv4.ip_forward"] == "0"
        assert net.sysctls["net.ipv4.conf.all.send_redirects"] == "1"

    def test_reapply_trusts_value_the_applier_did_not_set(self, tmp_path):
        net = FakeServe()
        r1 = enable(net, tmp_path)
        assert r1["ok"], r1
        # an admin moves ip_forward mid-serve to something the contract
        # never renders (2): the next re-apply trusts the CURRENT value
        # as the baseline instead of the stale first capture
        net.sysctls["net.ipv4.ip_forward"] = "2"
        r2 = enable(net, tmp_path, prior_sysctl_backup=r1["sysctl_backup"])
        assert r2["ok"], r2
        assert r2["sysctl_backup"]["net.ipv4.ip_forward"] == "2"
        # a key still sitting at the contract's own value keeps its
        # original (first-captured) backup
        assert (r2["sysctl_backup"]["net.ipv4.conf.all.send_redirects"]
                == "1")


class TestSyncKeyHygiene:
    """S4-D-3: the .sync copy carries the PRIVATE KEY — 0600 on write,
    and disable sweeps conf + .sync so no key file ever outlives
    teardown."""

    def test_reapply_sync_copy_is_0600(self, tmp_path):
        net = FakeServe()
        r1 = enable(net, tmp_path)
        assert r1["ok"], r1
        modes = []

        def spy(cmd):
            argv = [str(a) for a in cmd]
            if argv[:2] == ["wg", "syncconf"]:
                modes.append(os.stat(argv[3]).st_mode & 0o777)
            return net.run(cmd)

        r2 = enable(net, tmp_path, run=spy,
                    prior_sysctl_backup=r1["sysctl_backup"])
        assert r2["ok"], r2
        assert modes, "re-apply did not ride wg syncconf"
        assert all(m == 0o600 for m in modes), modes
        # happy path leaves NO .sync/.tmp residue in the conf dir
        assert [p for p in os.listdir(str(tmp_path))
                if client_exit.EXIT_CONF_NAME in p
                and p != client_exit.EXIT_CONF_NAME] == []

    def test_disable_removes_conf_and_sync_orphan(self, tmp_path):
        net = FakeServe()
        r1 = enable(net, tmp_path)
        assert r1["ok"], r1
        # crash orphan: a key-bearing .sync the unlink never reached
        syncp = r1["conf_path"] + ".sync"
        with open(syncp, "w") as f:
            f.write("PrivateKey = crash-orphan\n")
        tear = client_exit.disable_exit_serving(
            run=net.run, conf_path=r1["conf_path"],
            sysctl_backup=r1["sysctl_backup"])
        assert tear["ok"], tear
        assert not os.path.exists(syncp)
        assert not os.path.exists(r1["conf_path"])
        assert [p for p in os.listdir(str(tmp_path))
                if p.startswith(client_exit.EXIT_CONF_NAME)] == []
