"""shomescale P3 tests: resolver adapters (t_58bbde0e).

Fixtures are FAKE worlds built from files + PATH shims — the three real
lab fixtures (resolved host, NetworkManager+resolved host, plain dhclient)
do NOT exist on this runner yet, and the container worlds of QA-L's
DNS-11/13/14/15 need podman, also absent. What is verified here is the
product logic against faithful fakes; the L1 lines that need real hosts
stay aspirational until the fixtures land (card caveat).

Coverage map (QA-L contract, matrix §3.3):
  DNS-11 accept_dns=false applies nothing        -> test_dns11_*
  DNS-13 foreign dnsmasq PID survives            -> test_dns13_*
  DNS-14 unreachable server = byte-unchanged     -> test_dns14_*
  DNS-15 preserve + no self-reference loop       -> test_dns15_*
  adapter detection order + refusal              -> TestDetection
  per-adapter apply/verify/rollback protocols    -> TestManagerAdapters
  G5: no sweep tokens anywhere in *.py           -> test_g5_gate_tree_clean
"""

import json
import os
import stat
import subprocess
import sys
import unittest.mock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_daemon
import client_dns
import client_resolvers
import shared

ORIGINAL_RESOLV = "nameserver 192.168.1.1\nsearch lab.local\n"

FAKE_RESOLVCTL = """#!/usr/bin/env python3
import os, sys
state = os.environ["SHS_FAKE_STATE"]
argv = sys.argv[1:]
log = os.environ.get("SHS_TOOL_LOG")
if log:
    with open(log, "a") as f:
        f.write("resolvectl " + " ".join(argv) + "\\n")
cmd = argv[0] if argv else ""
if cmd == "dns" and len(argv) >= 3:
    open(os.path.join(state, "dns"), "w").write(" ".join(argv[2:]))
    sys.exit(0)
if cmd == "dns":
    p = os.path.join(state, "dns")
    print(argv[1] + ": " + (open(p).read() if os.path.exists(p) else ""))
    sys.exit(0)
if cmd == "domain" and len(argv) >= 3:
    open(os.path.join(state, "domain"), "w").write(" ".join(argv[2:]))
    sys.exit(0)
if cmd == "revert":
    for name in ("dns", "domain"):
        try:
            os.remove(os.path.join(state, name))
        except OSError:
            pass
    sys.exit(0)
sys.exit(0)
"""

FAKE_NMCLI = """#!/usr/bin/env python3
import json, os, sys
state = os.environ["SHS_FAKE_STATE"]
argv = sys.argv[1:]
log = os.environ.get("SHS_TOOL_LOG")
if log:
    with open(log, "a") as f:
        f.write("nmcli " + " ".join(argv) + "\\n")
def props_path():
    return os.path.join(state, "nm_props.json")
def props():
    p = props_path()
    return json.load(open(p)) if os.path.exists(p) else {}
def save(d):
    json.dump(d, open(props_path(), "w"), sort_keys=True)
if argv[:2] == ["-t", "-f"]:  # connection show --active
    prof = os.path.join(state, "nm_profile")
    if os.path.exists(prof):
        print(open(prof).read().strip() + ":wg0")
    sys.exit(0)
if argv[:1] == ["-g"]:  # -g connection.id connection show -f KEY PROFILE
    key, profile = argv[-2], argv[-1]
    print(props().get(key, ""))
    sys.exit(0)
if argv[:2] == ["connection", "modify"]:
    profile = argv[2]
    d = props()
    pairs = argv[3:]
    for i in range(0, len(pairs) - 1, 2):
        if pairs[i + 1] == "":
            d.pop(pairs[i], None)
        else:
            d[pairs[i]] = pairs[i + 1]
    save(d)
    sys.exit(0)
if argv[:2] == ["connection", "up"]:
    sys.exit(1) if os.environ.get("SHS_NM_UP_FAIL") else sys.exit(0)
sys.exit(0)
"""

FAKE_RESOLVCONF = """#!/usr/bin/env python3
import os, sys
state = os.environ["SHS_FAKE_STATE"]
target = os.environ["SHS_RESOLV_TARGET"]
argv = sys.argv[1:]
log = os.environ.get("SHS_TOOL_LOG")
if log:
    with open(log, "a") as f:
        f.write("resolvconf " + " ".join(argv) + "\\n")
reg = os.path.join(state, "handles")
def handles():
    return sorted(os.listdir(os.path.join(reg))) if os.path.isdir(reg) else []
def rebuild():
    out = open(os.path.join(state, "baseline")).read()
    for h in handles():
        out += open(os.path.join(reg, h)).read()
    open(target, "w").write(out)
if argv[0] == "-a":
    os.makedirs(reg, exist_ok=True)
    frag = sys.stdin.read()
    keep = "".join(l + "\\n" for l in frag.splitlines()
                   if l.startswith(("nameserver", "search")))
    if not os.path.exists(os.path.join(state, "baseline")):
        open(os.path.join(state, "baseline"), "w").write(
            open(target).read() if os.path.exists(target) else "")
    open(os.path.join(reg, argv[-1]), "w").write(keep)
    rebuild()
    sys.exit(0)
if argv[0] == "-d":
    try:
        os.remove(os.path.join(reg, argv[-1]))
    except OSError:
        pass
    rebuild()
    sys.exit(0)
sys.exit(0)  # -u and anything else: no-op (rebuild already done)
"""


def _install_fake(bin_dir, name, source):
    path = os.path.join(bin_dir, name)
    with open(path, "w") as f:
        f.write(source)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC | stat.S_IXGRP)


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A fake host: sandbox resolver paths + tool world + process stubs."""
    root = tmp_path / "world"
    etc = root / "etc"
    etc.mkdir(parents=True)
    var = root / "var" / "lib" / "shomescale"
    var.mkdir(parents=True)
    resolv = etc / "resolv.conf"
    resolv.write_text(ORIGINAL_RESOLV)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()

    monkeypatch.setattr(client_dns, "RESOLV_CONF", str(resolv))
    monkeypatch.setattr(client_dns, "RESOLV_CONF_BACKUP",
                        str(etc / "resolv.conf.shomescale.bak"))
    monkeypatch.setattr(client_dns, "RESOLV_META",
                        str(etc / "resolv.conf.shomescale.bak.meta"))
    monkeypatch.setattr(client_dns, "DNSMASQ_CONF",
                        str(etc / "dnsmasq.d" / "shomescale.conf"))
    monkeypatch.setattr(client_dns, "DNSMASQ_PID",
                        str(var / "dnsmasq.pid"))
    monkeypatch.setattr(client_dns, "ADAPTER_STATE",
                        str(var / "dns-adapter.json"))
    monkeypatch.setattr(client_dns, "ADAPTER_ROOT", str(root))
    monkeypatch.setattr(client_dns, "PEER_HOSTS", str(var / "peer-hosts"))
    monkeypatch.setattr(client_dns, "ensure_dnsmasq", lambda: True)
    monkeypatch.setattr(client_resolvers, "ADAPTER_STATE",
                        str(var / "dns-adapter.json"))

    calls = {"start": 0, "stop": 0}
    calls["orig_stop"] = client_dns._stop_own_dnsmasq
    monkeypatch.setattr(client_dns, "_start_dnsmasq",
                        lambda: calls.__setitem__("start", calls["start"] + 1))
    monkeypatch.setattr(client_dns, "_stop_own_dnsmasq",
                        lambda timeout=5: calls.__setitem__(
                            "stop", calls["stop"] + 1))

    # P4: fake the reserved-address placement (the real placer shells
    # out to `ip`; a unit suite must never touch host addressing). The
    # recorders also prove refusal paths place NOTHING.
    calls["stub_place"] = 0
    calls["stub_remove"] = 0
    monkeypatch.setattr(
        client_dns, "STUB_PLACER",
        lambda *a, **kw: (calls.__setitem__(
            "stub_place", calls["stub_place"] + 1), {"ok": True})[1])
    monkeypatch.setattr(
        client_dns, "STUB_REMOVER",
        lambda *a, **kw: (calls.__setitem__(
            "stub_remove", calls["stub_remove"] + 1),
            {"ok": True, "removed": True})[1])

    old_path = os.environ.get("PATH", "")
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + old_path)
    monkeypatch.setenv("SHS_FAKE_STATE", str(tmp_path / "fake-state"))
    monkeypatch.setenv("SHS_TOOL_LOG", str(tmp_path / "tool.log"))
    os.makedirs(os.environ["SHS_FAKE_STATE"], exist_ok=True)
    monkeypatch.setenv("SHS_RESOLV_TARGET", str(resolv))

    yield {"root": root, "etc": etc, "resolv": resolv, "var": var,
           "bin": bin_dir, "calls": calls,
           "log": tmp_path / "tool.log", "tmp": tmp_path}


def _tool_log(world):
    try:
        with open(world["log"]) as f:
            return f.read()
    except OSError:
        return ""


class TestDetection:
    def test_plain_file_world_picks_plain_adapter(self, world):
        paths = client_dns._adapter_paths()
        adapter = client_dns._detect_adapter(paths)
        assert adapter.name == "resolv.conf"

    def test_resolved_world_picks_resolved(self, world):
        os.makedirs(world["root"] / "run" / "systemd" / "resolve")
        adapter = client_dns._detect_adapter(client_dns._adapter_paths())
        assert adapter.name == "systemd-resolved"

    def test_nm_world_picks_nm(self, world):
        os.makedirs(world["root"] / "run" / "NetworkManager")
        _install_fake(str(world["bin"]), "nmcli", FAKE_NMCLI)
        adapter = client_dns._detect_adapter(client_dns._adapter_paths())
        assert adapter.name == "networkmanager"

    def test_resolved_beats_nm_on_mixed_host(self, world):
        os.makedirs(world["root"] / "run" / "NetworkManager")
        os.makedirs(world["root"] / "run" / "systemd" / "resolve")
        _install_fake(str(world["bin"]), "nmcli", FAKE_NMCLI)
        adapter = client_dns._detect_adapter(client_dns._adapter_paths())
        assert adapter.name == "systemd-resolved"

    def test_openresolv_world_picks_openresolv(self, world):
        _install_fake(str(world["bin"]), "resolvconf", FAKE_RESOLVCONF)
        rc_dir = world["root"] / "run" / "resolvconf"
        rc_dir.mkdir(parents=True)
        target = rc_dir / "resolv.conf"
        target.write_text(ORIGINAL_RESOLV)
        world["resolv"].unlink()
        world["resolv"].symlink_to(target)
        adapter = client_dns._detect_adapter(client_dns._adapter_paths())
        assert adapter.name == "openresolv"

    def test_nothing_supported_refuses_without_touching(self, world):
        # resolv.conf path is a DIRECTORY: not a file, not our link —
        # no adapter can honestly own this host.
        world["resolv"].unlink()
        world["resolv"].mkdir()
        st = client_dns.setup_dns("100.64.0.10")
        assert st["applied"] is False
        assert "no supported resolver adapter" in st["reason"]
        assert world["calls"]["start"] == 0, "dnsmasq started on refusal"
        assert not os.path.exists(
            str(world["etc"] / "dnsmasq.d" / "shomescale.conf")), \
            "dnsmasq conf written on refusal"

    def test_missing_dnsmasq_refuses_without_touching(self, world,
                                                      monkeypatch):
        monkeypatch.setattr(client_dns, "ensure_dnsmasq", lambda: False)
        st = client_dns.setup_dns("100.64.0.10")
        assert st["applied"] is False
        assert "dnsmasq" in st["reason"]
        assert world["resolv"].read_text() == ORIGINAL_RESOLV
        assert world["calls"]["start"] == 0


class TestManagerAdapters:
    def test_resolved_apply_verify_rollback(self, world):
        _install_fake(str(world["bin"]), "resolvectl", FAKE_RESOLVCTL)
        os.makedirs(world["root"] / "run" / "systemd" / "resolve")
        stub = world["tmp"] / "run-resolved.conf"
        stub.write_text("# resolved stub\n")
        world["resolv"].unlink()
        world["resolv"].symlink_to(stub)

        st = client_dns.setup_dns("100.64.0.10")
        # P4: status carries the dnsmasq bind set (loopback + reserved).
        assert st == {"applied": True, "adapter": "systemd-resolved",
                      "listen_addresses": [client_dns.LISTEN_ADDRESS,
                                           client_dns.STUB_ADDRESS]}
        log = _tool_log(world)
        assert "resolvectl dns wg0 127.0.0.1" in log
        assert "resolvectl domain wg0 ~shomescale" in log
        # resolv.conf (the resolved stub link) was NOT replaced
        assert world["resolv"].is_symlink()
        state = client_resolvers.load_state(client_dns._adapter_paths())
        assert state["adapter"] == "systemd-resolved"

        client_dns.clean_dns()
        assert "resolvectl revert wg0" in _tool_log(world)
        assert client_resolvers.load_state(
            client_dns._adapter_paths()) is None
        assert world["resolv"].is_symlink()

    def test_nm_records_old_props_and_restores_them(self, world):
        _install_fake(str(world["bin"]), "nmcli", FAKE_NMCLI)
        os.makedirs(world["root"] / "run" / "NetworkManager")
        state_dir = os.environ["SHS_FAKE_STATE"]
        with open(os.path.join(state_dir, "nm_profile"), "w") as f:
            f.write("home-wifi")
        with open(os.path.join(state_dir, "nm_props.json"), "w") as f:
            json.dump({"ipv4.dns": "1.1.1.1",
                       "ipv4.dns-search": "corp.example",
                       "ipv4.never-default": "no"}, f)

        st = client_dns.setup_dns("100.64.0.10")
        assert st == {"applied": True, "adapter": "networkmanager",
                      "listen_addresses": [client_dns.LISTEN_ADDRESS,
                                           client_dns.STUB_ADDRESS]}
        props = json.load(open(os.path.join(state_dir, "nm_props.json")))
        assert props["ipv4.dns"] == "127.0.0.1"
        assert "shomescale" in props["ipv4.dns-search"]

        client_dns.clean_dns()
        props = json.load(open(os.path.join(state_dir, "nm_props.json")))
        assert props == {"ipv4.dns": "1.1.1.1",
                         "ipv4.dns-search": "corp.example",
                         "ipv4.never-default": "no"}

    def test_nm_without_profile_leaves_no_half_state(self, world,
                                                     monkeypatch):
        _install_fake(str(world["bin"]), "nmcli", FAKE_NMCLI)
        os.makedirs(world["root"] / "run" / "NetworkManager")

        st = client_dns.setup_dns("100.64.0.10")
        assert st["applied"] is False
        assert "refusing" in st["reason"]
        assert not os.path.exists(
            str(world["etc"] / "dnsmasq.d" / "shomescale.conf"))
        assert world["calls"]["stop"] >= 1  # our dnsmasq stopped again
        assert client_resolvers.load_state(
            client_dns._adapter_paths()) is None
        assert world["resolv"].read_text() == ORIGINAL_RESOLV

    def test_nm_activation_failure_restores_props(self, world, monkeypatch):
        _install_fake(str(world["bin"]), "nmcli", FAKE_NMCLI)
        os.makedirs(world["root"] / "run" / "NetworkManager")
        state_dir = os.environ["SHS_FAKE_STATE"]
        with open(os.path.join(state_dir, "nm_profile"), "w") as f:
            f.write("home-wifi")
        monkeypatch.setenv("SHS_NM_UP_FAIL", "1")

        st = client_dns.setup_dns("100.64.0.10")
        assert st["applied"] is False
        props = json.load(open(os.path.join(state_dir, "nm_props.json")))
        assert props.get("ipv4.dns") != "127.0.0.1"  # restored

    def test_openresolv_registers_and_de_registers(self, world):
        _install_fake(str(world["bin"]), "resolvconf", FAKE_RESOLVCONF)
        rc_dir = world["root"] / "run" / "resolvconf"
        rc_dir.mkdir(parents=True)
        target = rc_dir / "resolv.conf"
        target.write_text(ORIGINAL_RESOLV)
        world["resolv"].unlink()
        world["resolv"].symlink_to(target)

        st = client_dns.setup_dns("100.64.0.100")
        assert st == {"applied": True, "adapter": "openresolv",
                      "listen_addresses": [client_dns.LISTEN_ADDRESS,
                                           client_dns.STUB_ADDRESS]}
        log = _tool_log(world)
        assert "resolvconf -a -m 6 wg0.dnsmasq" in log
        assert "nameserver 127.0.0.1" in target.read_text()

        client_dns.clean_dns()
        assert "resolvconf -d wg0.dnsmasq" in _tool_log(world)
        assert target.read_text() == ORIGINAL_RESOLV, \
            "de-registration must leave exactly the pre-shomescale file"


class TestPlainAdapterContract:
    """QA-L DNS-11/13/14/15 semantics on the plain file world."""

    def _plain(self, world, monkeypatch=None):
        pass

    def test_dns11_accept_dns_false_applies_nothing(self, world,
                                                    monkeypatch):
        cfg = world["tmp"] / "config.json"
        cfg.write_text(json.dumps({"accept_dns": False}))
        monkeypatch.setattr(client_dns, "CONFIG_CANDIDATES", (str(cfg),))

        before = world["resolv"].read_bytes()
        st = client_dns.setup_dns("100.64.0.100")
        assert st["applied"] is False
        assert "accept_dns=false" in st["reason"]
        assert world["resolv"].read_bytes() == before
        assert not (world["etc"] / "dnsmasq.d" / "shomescale.conf").exists()
        assert world["calls"]["start"] == 0

        client_dns.clean_dns()
        assert world["resolv"].read_bytes() == before

    def test_dns11_explicit_accept_dns_false_arg(self, world):
        before = world["resolv"].read_bytes()
        st = client_dns.setup_dns("100.64.0.100", accept_dns=False)
        assert st["applied"] is False
        assert world["resolv"].read_bytes() == before
        assert world["calls"]["start"] == 0

    def test_dns13_foreign_process_pid_survives_full_cycle(self, world):
        """A foreign long-lived process (Pi-hole analogue) is never
        signalled across setup+clean. Real PID, real /proc check."""
        foreign = subprocess.Popen(["sleep", "60"])
        try:
            st = client_dns.setup_dns("100.64.0.100")
            assert st["applied"] is True
            assert os.path.exists(f"/proc/{foreign.pid}"), \
                "setup killed the foreign process (pid %d)" % foreign.pid
            client_dns.clean_dns()
            assert os.path.exists(f"/proc/{foreign.pid}"), \
                "clean killed the foreign process (pid %d)" % foreign.pid
            rc = foreign.poll()
            assert rc is None, "foreign process died (rc=%s)" % rc
        finally:
            foreign.kill()
            foreign.wait(timeout=5)

    def test_dns13_stop_targets_only_pidfile_verified_own_pid(self, world,
                                                              monkeypatch):
        pidfile = world["var"] / "dnsmasq.pid"
        monkeypatch.setattr(client_dns, "DNSMASQ_PID", str(pidfile))
        foreign = subprocess.Popen(["sleep", "60"])
        try:
            pidfile.write_text(str(foreign.pid))
            # cmdline is sleep, NOT our dnsmasq -> must not be killed
            world["calls"]["orig_stop"](timeout=1)
            assert os.path.exists(f"/proc/{foreign.pid}"), \
                "stale pidfile pointing at a foreign pid must never kill"
            assert not pidfile.exists(), "stale pidfile not cleaned up"
        finally:
            foreign.kill()
            foreign.wait(timeout=5)

    def test_dns14_daemon_start_unreachable_changes_nothing(self, world,
                                                            monkeypatch):
        config = {"name": "n", "uuid": "u-1", "privkey": "x", "pubkey": "y",
                  "key_generation": 1, "internal_ip": "100.64.0.9",
                  "listen_port": 51820}
        config_file = world["tmp"] / "config.json"
        config_file.write_text(json.dumps(config))

        def dead_send(host, port, req, timeout=10, peer_auth=None, **kw):
            raise ConnectionError("blackhole 203.0.113.7")

        setup_spy = unittest.mock.Mock()
        # P4: an unproven session must place NOTHING (no host addressing,
        # no settings UI listener) — same zero-mutation contract as DNS.
        place_spy = unittest.mock.Mock(return_value={"ok": False})
        ui_spy = unittest.mock.Mock(return_value=None)
        orig_stop = client_daemon._stop_requested
        try:
            client_daemon._stop_requested = False
            with unittest.mock.patch.object(client_daemon, "ensure_wg"), \
                 unittest.mock.patch.object(client_daemon, "setup_dns",
                                            setup_spy), \
                 unittest.mock.patch.object(client_daemon, "STUB_PLACER",
                                            place_spy), \
                 unittest.mock.patch.object(client_daemon, "STUB_UI_START",
                                            ui_spy), \
                 unittest.mock.patch.object(client_daemon, "resync_dns"), \
                 unittest.mock.patch.object(client_daemon, "get_local_ip",
                                            return_value=None), \
                 unittest.mock.patch.object(client_daemon, "send_request",
                                            dead_send), \
                 unittest.mock.patch.object(client_daemon.time, "sleep",
                                            side_effect=lambda s:
                                            setattr(client_daemon,
                                                    "_stop_requested", True)):
                try:
                    client_daemon.run(dict(config), str(config_file),
                                      "203.0.113.7", 1)
                except (ConnectionError, OSError):
                    pass
        finally:
            client_daemon._stop_requested = orig_stop

        setup_spy.assert_not_called()
        assert world["resolv"].read_bytes() == ORIGINAL_RESOLV.encode()
        assert world["calls"]["start"] == 0, "dnsmasq started without " \
                                             "server connectivity"
        assert not (world["etc"] / "dnsmasq.d" / "shomescale.conf").exists()
        # P4: the reserved stub surface is gated by the SAME proof —
        # no address placement, no settings UI listener, zero mutations.
        place_spy.assert_not_called()
        ui_spy.assert_not_called()
        assert world["calls"]["stub_place"] == 0

    def test_dns14b_dns_applied_after_accepted_payload(self, world,
                                                       monkeypatch):
        """The positive half of the gate: accepted payload + tunnel up ->
        setup_dns is invoked exactly once with accept_dns=True."""
        config = {"name": "n", "uuid": "u-1", "privkey": "x", "pubkey": "y",
                  "key_generation": 1, "internal_ip": "100.64.0.9",
                  "listen_port": 51820}
        config_file = world["tmp"] / "config.json"
        config_file.write_text(json.dumps(config))
        peers = [{"name": "b", "internal_ip": "100.64.0.2", "pubkey": "p",
                  "endpoint": "1.2.3.4:51820",
                  "allowed_ips": "100.64.0.2/32"}]

        def fake_send(host, port, req, timeout=10, peer_auth=None, **kw):
            if req["action"] == "get_peers":
                return {"status": "ok", "peers": list(peers)}
            return {"status": "ok"}

        setup_spy = unittest.mock.Mock(
            return_value={"applied": True, "adapter": "resolv.conf"})
        # P4 wiring spies: a proven tunnel + up interface must also
        # drive the device-local stub surface exactly once.
        place_spy = unittest.mock.Mock(return_value={"ok": True})
        ui_spy = unittest.mock.Mock(return_value={"bound": ["127.0.0.1"],
                                                  "servers": [],
                                                  "threads": [],
                                                  "refused": []})
        orig_stop = client_daemon._stop_requested
        try:
            client_daemon._stop_requested = False
            with unittest.mock.patch.object(client_daemon, "ensure_wg"), \
                 unittest.mock.patch.object(client_daemon, "setup_dns",
                                            setup_spy), \
                 unittest.mock.patch.object(client_daemon, "STUB_PLACER",
                                            place_spy), \
                 unittest.mock.patch.object(client_daemon, "STUB_UI_START",
                                            ui_spy), \
                 unittest.mock.patch.object(client_daemon, "resync_dns"), \
                 unittest.mock.patch.object(client_daemon, "is_up",
                                            return_value=True), \
                 unittest.mock.patch.object(client_daemon, "fetch_my_keys",
                                            return_value=None), \
                 unittest.mock.patch.object(client_daemon, "get_local_ip",
                                            return_value=None), \
                 unittest.mock.patch.object(client_daemon, "send_request",
                                            fake_send), \
                 unittest.mock.patch.object(client_daemon, "generate_conf",
                                            return_value=""), \
                 unittest.mock.patch.object(client_daemon, "wg_update"), \
                 unittest.mock.patch.object(client_daemon, "materialize_peer_dns"), \
                 unittest.mock.patch.object(client_daemon,
                                            "verify_listening_port",
                                            return_value=True), \
                 unittest.mock.patch.object(client_daemon.time, "sleep",
                                            side_effect=lambda s:
                                            setattr(client_daemon,
                                                    "_stop_requested", True)):
                client_daemon.run(dict(config), str(config_file),
                                  "127.0.0.1", 1)
        finally:
            client_daemon._stop_requested = orig_stop
        setup_spy.assert_called_once()
        kwargs = setup_spy.call_args.kwargs
        assert kwargs.get("accept_dns") is True
        # P4: the SAME proven session drives the device-local surface:
        # exactly one placement and one settings-UI start, at loop tail.
        place_spy.assert_called_once()
        ui_spy.assert_called_once()

    def test_dns15a_dhcp_rewrite_preserved_on_clean(self, world):
        dhcp_state = b"nameserver 192.0.2.53\nsearch dhcp.example\n"
        st = client_dns.setup_dns("100.64.0.100")
        assert st["applied"] is True
        # DHCP renew rewrites the file underneath us (marker gone)
        world["resolv"].write_bytes(dhcp_state)

        client_dns.clean_dns()
        assert world["resolv"].read_bytes() == dhcp_state, \
            "rollback clobbered DHCP-rewritten state with a stale baseline"

    def test_dns15b_orphan_managed_state_never_becomes_baseline(self, world):
        # backup removed by someone else, live file is OUR managed output
        bak = world["etc"] / "resolv.conf.shomescale.bak"
        if bak.exists():
            bak.unlink()
        world["resolv"].write_text(
            "# Managed by shomescale client\nnameserver 127.0.0.1\n")

        st = client_dns.setup_dns("100.64.0.100")
        assert st["applied"] is True
        backup = bak.read_text()
        assert "Managed by shomescale" not in backup, \
            "self-reference loop class: own managed output as baseline"
        assert "nameserver 127.0.0.1" not in backup

        client_dns.clean_dns()
        final = world["resolv"].read_text()
        assert "nameserver 127.0.0.1" not in final, \
            "final state still points at a dead 127.0.0.1"

    def test_resync_rebaselines_after_dhcp_renew(self, world):
        client_dns.setup_dns("100.64.0.100")
        dhcp_state = "nameserver 203.0.113.99\nsearch newdhcp.example\n"
        world["resolv"].write_text(dhcp_state)

        r = client_dns.resync_dns("100.64.0.10")
        assert r["resynced"] is True
        content = world["resolv"].read_text()
        assert client_dns.MANAGED_MARKER in content
        assert "nameserver 203.0.113.99" in content, \
            "resync must re-apply on top of the NEW upstream"

        client_dns.clean_dns()
        assert world["resolv"].read_text() == dhcp_state

    def test_clean_restores_byte_identically_when_still_ours(self, world):
        client_dns.setup_dns("100.64.0.100")
        client_dns.clean_dns()
        assert world["resolv"].read_bytes() == ORIGINAL_RESOLV.encode()
        assert not (world["etc"] / "resolv.conf.shomescale.bak").exists()
        assert not (world["etc"] /
                    "resolv.conf.shomescale.bak.meta").exists()
        assert client_resolvers.load_state(
            client_dns._adapter_paths()) is None

    def test_crash_recovery_second_process_restores_from_state(self, world):
        """Simulated crash: setup applied, then a FRESH process (we drop
        in-memory state by reimporting nothing — the state file + backup
        on disk are the whole contract) runs clean_dns()."""
        client_dns.setup_dns("100.64.0.100")
        # wipe module-level memory like a process restart would
        client_dns._upstream_ns = []
        client_dns._search_domains = []
        client_dns.clean_dns()
        assert world["resolv"].read_bytes() == ORIGINAL_RESOLV.encode()

    def test_resync_noop_when_nothing_applied(self, world):
        r = client_dns.resync_dns()
        assert r["resynced"] is False
        assert world["resolv"].read_bytes() == ORIGINAL_RESOLV.encode()


def test_g5_gate_tree_clean():
    """CI gate: no name-based process-sweep tokens anywhere in *.py.
    Vendored trees (.venv site-packages) are out of scope, same as .git:
    a shipped mypyc module had a process-kill local variable matching the
    literal on uv-run gate boxes (t_478bb840). .worktrees sibling checkouts
    are likewise out of scope (t_901c026e)."""
    repo = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    rc = subprocess.run(
        ["grep", "-rEl", "pk" "ill|kill" "all", "--include=*.py",
         "--exclude-dir=.git", "--exclude-dir=.venv",
         "--exclude-dir=node_modules", "--exclude-dir=.worktrees", repo],
        capture_output=True, text=True)
    assert rc.returncode != 0, \
        "G5: sweep tokens found in python sources:\n" + rc.stdout


class TestP4StubBinding:
    """P4 (t_d5c2e80d): dnsmasq binds the reserved device-local address
    alongside loopback, and placement obeys the zero-mutation contract
    on every refusal path."""

    def test_setup_binds_both_addresses(self, world):
        st = client_dns.setup_dns("100.64.0.10")
        assert st["applied"] is True
        assert st["listen_addresses"] == [client_dns.LISTEN_ADDRESS,
                                          client_dns.STUB_ADDRESS]
        conf = (world["etc"] / "dnsmasq.d" /
                "shomescale.conf").read_text()
        assert "listen-address=127.0.0.1\n" in conf
        assert "listen-address=%s\n" % client_dns.STUB_ADDRESS in conf
        assert world["calls"]["stub_place"] == 1

    def test_placement_failure_degrades_to_loopback_only(self, world,
                                                         monkeypatch):
        monkeypatch.setattr(client_dns, "STUB_PLACER",
                            lambda *a, **k: {"ok": False,
                                             "reason": "no iproute2"})
        st = client_dns.setup_dns("100.64.0.10")
        assert st["applied"] is True
        assert st["listen_addresses"] == [client_dns.LISTEN_ADDRESS]
        conf = (world["etc"] / "dnsmasq.d" /
                "shomescale.conf").read_text()
        assert client_dns.STUB_ADDRESS not in conf, \
            "conf must not claim an address that was never placed"

    def test_declined_device_places_nothing(self, world):
        st = client_dns.setup_dns("100.64.0.10", accept_dns=False)
        assert st["applied"] is False
        assert world["calls"]["stub_place"] == 0

    def test_no_dnsmasq_refusal_places_nothing(self, world, monkeypatch):
        monkeypatch.setattr(client_dns, "ensure_dnsmasq", lambda: False)
        st = client_dns.setup_dns("100.64.0.10")
        assert st["applied"] is False
        assert world["calls"]["stub_place"] == 0

    def test_apply_failure_rolls_back_the_stub_address(self, world,
                                                       monkeypatch):
        monkeypatch.setattr(
            client_dns, "_detect_adapter",
            lambda paths: unittest.mock.Mock(
                name="broken",
                apply=lambda p, s: (False, "simulated manager failure"),
                rollback=lambda p: (True, "")))
        st = client_dns.setup_dns("100.64.0.10")
        assert st["applied"] is False
        assert world["calls"]["stub_place"] == 1
        assert world["calls"]["stub_remove"] >= 1, \
            "rolled-back apply must undo its own address placement"

    def test_clean_dns_removes_the_stub_address(self, world):
        assert client_dns.setup_dns("100.64.0.10")["applied"] is True
        client_dns.clean_dns()
        assert world["calls"]["stub_remove"] >= 1


class TestP4NoOffhostProgramming:
    """The reserved address must never ride a WireGuard route/AllowedIPs
    (the off-host half of 'device-local')."""

    CFG = {"name": "victim", "internal_ip": "100.64.0.5",
           "privkey": "PRIVV=", "listen_port": 51820}
    PEERS = [{"name": "b", "pubkey": "PUBAAA=",
              "allowed_ips": "100.64.0.2/32",
              "endpoint": "203.0.113.9:51820", "local_endpoint": None},
             {"name": "c", "pubkey": "PUBBBB=",
              "allowed_ips": "100.64.0.0/24",
              "endpoint": "203.0.113.10:51820", "local_endpoint": None}]

    def test_generate_conf_never_mentions_the_stub_address(self):
        import client_wireguard as cw
        conf = cw.generate_conf(dict(self.CFG), list(self.PEERS),
                                include_interface=True)
        assert shared.STUB_ADDRESS not in conf
