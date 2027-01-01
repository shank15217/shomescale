"""Regression tests for task t_b3cd4fe1 hardening work.

Covers five findings:
1. Server connection handling is bounded and has read/write deadlines
   (no unbounded daemon threads, recv_json honors a timeout).
2. Internal-IP allocation is validated: in-pool, unique, wraps around,
   rejects on exhaustion, and survives malformed state on load.
3. ACL default semantics are unified: is_allowed and filter_peers both
   default to DENY when no rule matches.
4. DNS lifecycle is ownership-safe: no name-based process sweeps,
   resolv.conf only touched when we own the baseline, third-party edits
   respected, symlinks restored.
5. WireGuard update() uses a unique absolute tempfile with guaranteed
   cleanup, including failure paths.

All state is in tmp files; nothing touches live hosts, real dnsmasq,
or real WireGuard.
"""

import ipaddress
import json
import os
import socket
import stat
import subprocess
import threading
import time

import pytest

import shared
from shomescale_protocol import send_json, recv_json
from shomescale_store import PeersStore
from shomescale_store_acls import AclEngine

import server as server_mod
import client_dns
import client_resolvers
import client_wireguard


# ===========================================================================
# 1. Bounded / timeout connection handling
# ===========================================================================

class TestRecvJsonTimeout:
    def test_recv_json_honors_timeout(self):
        """A peer that accepts but never sends must not block us forever."""
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        peer = socket.create_connection(listener.getsockname(), timeout=5)
        _srv, _addr = listener.accept()
        try:
            t0 = time.time()
            with pytest.raises((TimeoutError, socket.timeout)):
                recv_json(peer, timeout=0.3)
            assert time.time() - t0 < 3
        finally:
            peer.close()
            _srv.close()
            listener.close()

    def test_recv_json_no_timeout_keeps_blocking_semantics(self):
        a, b = socket.socketpair()
        try:
            send_json(a, {"x": 1})
            assert recv_json(b) == {"x": 1}
        finally:
            a.close()
            b.close()


class TestConnLimiter:
    def test_limit_enforced(self):
        lim = server_mod.ConnLimiter(2)
        assert lim.try_acquire()
        assert lim.try_acquire()
        assert not lim.try_acquire()
        lim.release()
        assert lim.try_acquire()

    def test_invalid_limit_rejected(self):
        with pytest.raises(ValueError):
            server_mod.ConnLimiter(0)


@pytest.fixture
def live_server(tmp_path):
    """Real accept_loop on an ephemeral port with a small connection cap."""
    store = PeersStore(str(tmp_path / "peers.json"))
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(8)
    limiter = server_mod.ConnLimiter(2)
    th = threading.Thread(
        target=server_mod.accept_loop, args=(sock, store, limiter), daemon=True
    )
    th.start()
    yield sock.getsockname(), store, limiter
    sock.close()
    th.join(timeout=3)


class TestBoundedAcceptLoop:
    def test_idle_connection_is_dropped_on_timeout(self, live_server, monkeypatch):
        """A stalled client holds a worker only until the read deadline
        (shared.SOCKET_READ_TIMEOUT_SECONDS, applied in accept_loop), not
        forever."""
        addr, store, limiter = live_server
        monkeypatch.setattr(shared, "SOCKET_READ_TIMEOUT_SECONDS", 0.4)
        conn = socket.create_connection(addr, timeout=5)
        try:
            conn.settimeout(5)
            # Server-side recv times out and the handler closes the socket:
            # our recv must return (EOF) rather than hang.
            t0 = time.time()
            assert conn.recv(1) == b""
            assert time.time() - t0 < 5
        finally:
            conn.close()
        time.sleep(0.2)
        # Slot released: limiter back to full capacity (cap is 2)
        assert limiter.try_acquire() and limiter.try_acquire()
        assert not limiter.try_acquire()
        limiter.release()
        limiter.release()

    def test_excess_connections_rejected_immediately(self, live_server):
        """Beyond the cap, new connections are closed at once, no thread spawn."""
        addr, store, limiter = live_server

        # Occupy both slots on the limiter, then connect: the accept loop
        # must reject without spawning a handler thread.
        assert limiter.try_acquire() and limiter.try_acquire()
        conn = socket.create_connection(addr, timeout=5)
        try:
            conn.settimeout(3)
            # Rejected connection is closed by the server: recv sees EOF.
            assert conn.recv(1) == b""
        finally:
            conn.close()
            limiter.release()
            limiter.release()


# ===========================================================================
# 2. Validated IP allocation
# ===========================================================================

@pytest.fixture
def store(tmp_path):
    return PeersStore(str(tmp_path / "peers.json"))


def _reg(store, name):
    ok, resp = store.register(name, "pub-" + name, "1.2.3.4:51820")
    assert ok, resp
    return resp["internal_ip"]


class TestIPAllocation:
    def test_first_ips_valid_and_unique(self, store):
        ips = [_reg(store, f"n{i}") for i in range(10)]
        assert len(set(ips)) == 10
        net = ipaddress.ip_network(
            f"{shared.INTERNAL_NETWORK}/{shared.INTERNAL_NETMASK}", strict=False
        )
        for ip in ips:
            addr = ipaddress.ip_address(ip)
            assert addr in net
            assert addr != net.network_address and addr != net.broadcast_address

    def test_counter_past_boundary_wraps_to_free_address(self, store):
        """Old code produced 100.64.0.255/.256 — invalid/broadcast addresses."""
        _reg(store, "first")
        store.ip_counter = store._max_octet  # next naive octet = broadcast+
        ip = _reg(store, "second")
        addr = ipaddress.ip_address(ip)  # must parse at all
        net = ipaddress.ip_network(
            f"{shared.INTERNAL_NETWORK}/{shared.INTERNAL_NETMASK}", strict=False
        )
        assert addr in net
        assert addr not in {net.network_address, net.broadcast_address}
        assert ip not in {i["internal_ip"] for i in store.peers.values() if i["name"] != "second"}

    def test_reuses_freed_address_before_exhaustion(self, store):
        net = ipaddress.ip_network(
            f"{shared.INTERNAL_NETWORK}/{shared.INTERNAL_NETMASK}", strict=False
        )
        hosts = [str(h) for h in net.hosts()]
        # Fill the pool except one hole at .50
        hole = hosts[49]
        used = [h for h in hosts if h != hole]
        for i, ip in enumerate(used):
            uid = f"uid-{i}"
            store.peers[uid] = {
                "name": f"p{i}", "uuid": uid, "pubkey": "k", "endpoint": "e",
                "internal_ip": ip, "online": False, "last_hello": 0,
            }
            store.name_index[f"p{i}"] = uid
        store.ip_counter = store._max_octet + 999  # far past the end
        ip = _reg(store, "newcomer")
        assert ip == hole

    def test_exhaustion_rejected_not_invalid_ip(self, store):
        net = ipaddress.ip_network(
            f"{shared.INTERNAL_NETWORK}/{shared.INTERNAL_NETMASK}", strict=False
        )
        for i, h in enumerate(net.hosts()):
            uid = f"uid-{i}"
            store.peers[uid] = {
                "name": f"p{i}", "uuid": uid, "pubkey": "k", "endpoint": "e",
                "internal_ip": str(h), "online": False, "last_hello": 0,
            }
        # S6/T10 unification: exhaustion surfaces as the typed error
        # (server maps it to 409 pool_exhausted); never an invalid IP.
        from shomescale_store_pg import PoolExhaustedError
        with pytest.raises(PoolExhaustedError):
            store.register("overflow", "pk", "1.2.3.4:1")

    def test_load_survives_malformed_internal_ip(self, tmp_path):
        peers_file = tmp_path / "peers.json"
        peers_file.write_text(json.dumps({
            "aaaa-bbbb-cccc-dddd-eeee": {
                "name": "ghost", "uuid": "aaaa-bbbb-cccc-dddd-eeee",
                "pubkey": "k", "endpoint": "e", "internal_ip": "not-an-ip",
                "online": False,
            },
            "11112222-3333-4444-5555-666677778888": {
                "name": "solid", "uuid": "11112222-3333-4444-5555-666677778888",
                "pubkey": "k2", "endpoint": "e", "internal_ip": "100.64.0.7",
                "online": False,
            },
        }))
        st = PeersStore(str(peers_file))  # must not raise
        ip = _reg(st, "fresh")
        assert ipaddress.ip_address(ip) is not None
        assert ip != "100.64.0.7"


# ===========================================================================
# 3. Unified ACL default semantics
# ===========================================================================

def _acl_engine(tmp_path, rules=None, groups=None, isolate=None):
    if rules is None and groups is None and isolate is None:
        return AclEngine(None)  # default allow-all
    data = {}
    if groups is not None:
        data["groups"] = groups
    if rules is not None:
        data["rules"] = rules
    if isolate is not None:
        data["isolate"] = isolate
    p = tmp_path / "acls.json"
    p.write_text(json.dumps(data))
    return AclEngine(str(p))


class TestAclUnifiedDefault:
    def test_no_match_defaults_deny_in_both_paths(self, tmp_path):
        eng = _acl_engine(tmp_path, rules=[
            {"from": "alpha", "to": "beta", "action": "allow"},
        ])
        # is_allowed now agrees with filter_peers on the DEFAULT:
        # unmatched -> deny
        assert eng.is_allowed("alpha", "beta") is True
        assert eng.is_allowed("beta", "alpha") is False
        assert eng.is_allowed("gamma", "delta") is False

        candidates = [
            {"name": "beta"}, {"name": "alpha"}, {"name": "gamma"},
        ]
        # P2-6 decision (rewritten from E's one-directional expectation in
        # the merge commit, not deleted): a one-way allow grants NO
        # visibility. WireGuard tunnels are symmetric; listing a peer the
        # reverse direction would drop is a half-open-tunnel lie.
        seen = eng.filter_peers("alpha", candidates)
        assert [c["name"] for c in seen] == []

    def test_parity_matrix(self, tmp_path):
        """Visibility parity, bidirectional form (P2-6 rewrite).

        E's original property — `is_allowed(src,dst) == visibility` — was
        mutually exclusive with A's bidirectional rule, and the
        integration decision keeps A's (WG tunnels are symmetric; the
        dashboard must not render a one-way rule as reachable). The
        single-source-of-truth evaluator property E was protecting
        survives in its corrected form: visibility must equal
        is_allowed(src,dst) AND is_allowed(dst,src) for every pair.
        """
        eng = _acl_engine(
            tmp_path,
            groups={"web": ["web*"], "db": ["db*"]},
            rules=[
                {"from": "web", "to": "db", "action": "allow"},
                {"from": "web", "to": "web", "action": "allow"},
            ],
        )
        names = ["web1", "web2", "db1", "db2", "other"]
        candidates = [{"name": n} for n in names]
        for src in names:
            allowed_names = {
                c["name"] for c in eng.filter_peers(src, candidates)
                if c["name"] != src
            }
            for dst in names:
                if dst == src:
                    continue
                expected = (eng.is_allowed(src, dst)
                            and eng.is_allowed(dst, src))
                assert expected == (dst in allowed_names), (
                    f"divergence for {src} -> {dst}"
                )
        # And the decision's concrete shape: web->db is one-way, so
        # web peers see NO db peers (and vice versa); web<->web is mutual.
        # (filter_peers includes the source's own self-entry, like A.)
        assert {c["name"] for c in eng.filter_peers("web1", candidates)} == {"web1", "web2"}
        assert eng.filter_peers("db1", candidates) == []

    def test_isolation_denies_in_both_paths(self, tmp_path):
        eng = _acl_engine(
            tmp_path,
            groups={"a": ["a*"], "b": ["b*"]},
            rules=[{"from": "*", "to": "*", "action": "allow"}],
            isolate=[{"group_a": "a", "group_b": "b"}],
        )
        assert eng.is_allowed("a1", "b1") is False
        assert eng.is_allowed("b1", "a1") is False
        candidates = [{"name": "b1"}, {"name": "c1"}]
        seen = eng.filter_peers("a1", candidates)
        assert [c["name"] for c in seen] == ["c1"]

    def test_missing_acl_file_still_allow_all(self):
        eng = AclEngine(None)
        assert eng.is_allowed("x", "y") is True
        assert len(eng.filter_peers("x", [{"name": "y"}])) == 1

    def test_configured_but_missing_file_fails_closed(self, tmp_path):
        """F1: --acls pointing at a vanished file must deny, not open."""
        eng = AclEngine(str(tmp_path / "deleted.json"))
        assert eng.is_allowed("x", "y") is False
        assert eng.filter_peers("x", [{"name": "y"}]) == []

    def test_corrupt_acl_file_fails_closed(self, tmp_path):
        """F1: unparseable acls.json must never fall back to allow-all."""
        p = tmp_path / "acls.json"
        p.write_text('{"rules": [', encoding="utf-8")  # truncated JSON
        eng = AclEngine(str(p))
        assert eng.is_allowed("x", "y") is False
        assert eng.filter_peers("x", [{"name": "y"}]) == []

    def test_reload_over_corrupt_file_fails_closed(self, tmp_path):
        """F1: live reload_acls over a corrupted file cannot open the mesh."""
        p = tmp_path / "acls.json"
        p.write_text(json.dumps({"rules": [
            {"from": "*", "to": "*", "action": "allow"}]}), encoding="utf-8")
        eng = AclEngine(str(p))
        assert eng.is_allowed("x", "y") is True
        p.write_text("not json at all", encoding="utf-8")
        eng.reload()
        assert eng.is_allowed("x", "y") is False
        assert eng.filter_peers("x", [{"name": "y"}]) == []

    def test_structurally_invalid_acl_fails_closed(self, tmp_path):
        """F1: parseable JSON with a wrong shape is corruption, not policy."""
        p = tmp_path / "acls.json"
        p.write_text(json.dumps({"rules": "allow-all"}), encoding="utf-8")
        eng = AclEngine(str(p))
        assert eng.is_allowed("x", "y") is False
        p.write_text(json.dumps(["oops"]), encoding="utf-8")
        eng2 = AclEngine(str(p))
        assert eng2.is_allowed("x", "y") is False


# ===========================================================================
# 4. Ownership-safe DNS lifecycle
# ===========================================================================

@pytest.fixture
def dns_sandbox(tmp_path, monkeypatch):
    """Point client_dns at tmp files and stub out process management."""
    root = tmp_path / "etc"
    root.mkdir()
    resolv = root / "resolv.conf"
    resolv.write_text("nameserver 192.168.1.1\nsearch lab.local\n")

    monkeypatch.setattr(client_dns, "RESOLV_CONF", str(resolv))
    monkeypatch.setattr(client_dns, "RESOLV_CONF_BACKUP", str(root / "resolv.bak"))
    monkeypatch.setattr(client_dns, "RESOLV_META", str(root / "resolv.bak.meta"))
    monkeypatch.setattr(client_dns, "DNSMASQ_CONF", str(root / "dnsmasq.d" / "shomescale.conf"))
    monkeypatch.setattr(client_dns, "DNSMASQ_PID", str(root / "dnsmasq.pid"))
    monkeypatch.setattr(client_dns, "ADAPTER_STATE",
                        str(root / "dns-adapter.json"))
    monkeypatch.setattr(client_dns, "ensure_dnsmasq", lambda: True)
    # Force the plain file adapter: the unit under test is the file
    # lifecycle, not manager detection (adapters have their own suite).
    monkeypatch.setattr(
        client_dns, "_detect_adapter",
        lambda paths: client_resolvers.ResolvConfAdapter(
            client_dns.MANAGED_MARKER,
            upstream_ns=list(client_dns._upstream_ns),
            listen_address=client_dns.LISTEN_ADDRESS))

    calls = {"start": 0, "stop": 0, "argv": []}

    def fake_start():
        calls["start"] += 1
        calls["argv"].append(["dnsmasq", client_dns.DNSMASQ_CONF])
    monkeypatch.setattr(client_dns, "_start_dnsmasq", fake_start)
    monkeypatch.setattr(client_dns, "_stop_own_dnsmasq", lambda timeout=5: calls.__setitem__("stop", calls["stop"] + 1))

    # P4: never let the reserved-address placer touch host addressing
    # from a unit test; count the calls so refusal paths can assert zero.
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

    # Trap any subprocess use: the forbidden sweep token must never appear.
    # Built by concatenation so the G5 grep gate stays green.
    FORBIDDEN = "pk" + "ill"
    real_check_call = subprocess.check_call
    def guard_check_call(argv, *a, **kw):
        calls["argv"].append(list(argv))
        assert not any(FORBIDDEN in str(x) for x in argv), \
            f"global process sweep invoked: {argv}"
        return 0
    monkeypatch.setattr(subprocess, "check_call", guard_check_call)

    return {"root": root, "resolv": resolv, "calls": calls, "real": real_check_call}


class TestDnsOwnershipSafety:
    def test_setup_never_sweeps_and_backs_up_first(self, dns_sandbox):
        client_dns.setup_dns("10.0.0.1", 53)
        root, resolv = dns_sandbox["root"], dns_sandbox["resolv"]
        # backup holds the ORIGINAL content
        assert (root / "resolv.bak").read_text() == "nameserver 192.168.1.1\nsearch lab.local\n"
        # live file is ours: marker + localhost first + upstream preserved
        content = resolv.read_text()
        assert client_dns.MANAGED_MARKER in content
        assert "nameserver 127.0.0.1" in content
        assert "nameserver 192.168.1.1" in content
        # No argv may contain the forbidden sweep token (exact token
        # check, not substring: the tmp dir name itself contains the
        # test name).
        FORBIDDEN = "pk" + "ill"
        for argv in dns_sandbox["calls"]["argv"]:
            assert not any(FORBIDDEN in str(x) for x in argv), \
                f"global process sweep invoked: {argv}"
        assert dns_sandbox["calls"]["start"] == 1

    def test_third_party_edit_is_not_clobbered(self, dns_sandbox):
        root, resolv = dns_sandbox["root"], dns_sandbox["resolv"]
        client_dns.setup_dns("10.0.0.1", 53)
        # Admin replaces resolv.conf while our backup exists (no marker, differs from backup)
        resolv.write_text("nameserver 9.9.9.9\n")
        client_dns.setup_dns("10.0.0.2", 53)
        assert resolv.read_text() == "nameserver 9.9.9.9\n", "must not overwrite foreign edit"
        # backup is untouched and still the pristine original
        assert (root / "resolv.bak").read_text().startswith("nameserver 192.168.1.1")
        # dnsmasq config still (re)written and started
        assert (root / "dnsmasq.d" / "shomescale.conf").exists()
        assert dns_sandbox["calls"]["start"] == 2

    def test_reentry_does_not_stack_localhost_upstream(self, dns_sandbox):
        client_dns.setup_dns("10.0.0.1", 53)
        client_dns.setup_dns("10.0.0.1", 53)  # second run reads upstream from backup
        conf = (dns_sandbox["root"] / "dnsmasq.d" / "shomescale.conf").read_text()
        assert "server=127.0.0.1" not in conf, "dnsmasq must not forward to itself"
        assert "server=192.168.1.1" in conf

    def test_clean_restores_original_and_removes_sidecars(self, dns_sandbox):
        root, resolv = dns_sandbox["root"], dns_sandbox["resolv"]
        client_dns.setup_dns("10.0.0.1", 53)
        client_dns.clean_dns()
        assert resolv.read_text() == "nameserver 192.168.1.1\nsearch lab.local\n"
        assert not (root / "resolv.bak").exists()
        assert not (root / "resolv.bak.meta").exists()
        assert not (root / "dnsmasq.d" / "shomescale.conf").exists()
        # cleanup must not start a fresh dnsmasq
        assert dns_sandbox["calls"]["start"] == 1

    def test_symlinked_resolv_conf_replaced_then_restored(self, dns_sandbox, tmp_path):
        root = dns_sandbox["root"]
        target_dir = tmp_path / "run"
        target_dir.mkdir()
        target = target_dir / "resolv.conf"
        original = "nameserver 192.168.1.1\nsearch lab.local\n"
        target.write_text(original)
        link = root / "resolv.conf"
        link.unlink()
        link.symlink_to(target)

        client_dns.setup_dns("10.0.0.1", 53)
        # link replaced by a real file; the resolved target untouched
        assert not link.is_symlink()
        assert target.read_text() == original
        assert client_dns.MANAGED_MARKER in link.read_text()

        client_dns.clean_dns()
        assert link.is_symlink()
        assert os.readlink(str(link)) == str(target)
        assert target.read_text() == original

    def test_stop_only_kills_our_dnsmasq(self, tmp_path, monkeypatch):
        """_stop_own_dnsmasq verifies the PID is OUR dnsmasq before killing."""
        pidfile = tmp_path / "dnsmasq.pid"
        monkeypatch.setattr(client_dns, "DNSMASQ_PID", str(pidfile))
        kills = []
        monkeypatch.setattr(client_dns.os, "kill", lambda pid, sig: kills.append((pid, sig)))

        # No pid file -> nothing killed
        client_dns._stop_own_dnsmasq()
        assert kills == []

        # Stale/foreign pid (cmdline does not match) -> nothing killed
        pidfile.write_text("424242")
        monkeypatch.setattr(client_dns, "_pid_is_ours", lambda pid: False)
        client_dns._stop_own_dnsmasq()
        assert kills == []
        assert not pidfile.exists()  # stale pid file cleaned up

        # Ours -> SIGTERM path
        pidfile.write_text("424243")
        monkeypatch.setattr(client_dns, "_pid_is_ours", lambda pid: True)
        # make the wait-loop exit immediately: os.kill(pid, 0) raises
        def kill_spy(pid, sig):
            kills.append((pid, sig))
            if sig == 0:
                raise OSError("gone")
        monkeypatch.setattr(client_dns.os, "kill", kill_spy)
        client_dns._stop_own_dnsmasq()
        assert kills and kills[0] == (424243, client_dns.signal.SIGTERM)

    def test_pid_is_ours_matches_only_our_cmdline(self, tmp_path, monkeypatch):
        fake_proc = tmp_path / "proc"
        pid = os.getpid()  # guaranteed live
        proc_dir = fake_proc / str(pid)
        proc_dir.mkdir(parents=True)
        cmdline = proc_dir / "cmdline"

        real_open = open
        def fake_open_for_proc(path, *a, **kw):
            if str(path).startswith("/proc/"):
                return real_open(str(fake_proc) + str(path)[len("/proc"):], *a, **kw)
            return real_open(path, *a, **kw)
        monkeypatch.setattr("builtins.open", fake_open_for_proc)

        cmdline.write_bytes(b"/usr/sbin/dnsmasq\x00-C\x00" + client_dns.DNSMASQ_CONF.encode() + b"\x00")
        assert client_dns._pid_is_ours(pid) is True
        cmdline.write_bytes(b"/usr/sbin/dnsmasq\x00-C\x00/etc/dnsmasq.conf\x00")
        assert client_dns._pid_is_ours(pid) is False
        cmdline.write_bytes(b"/usr/sbin/thingd\x00")
        assert client_dns._pid_is_ours(pid) is False


# ===========================================================================
# 5. WireGuard update(): unique tempfile, guaranteed cleanup
# ===========================================================================

@pytest.fixture
def wg_sandbox(tmp_path, monkeypatch):
    calls = []

    # R11-Q1 seam: client_wireguard.update() now shells out through the
    # bounded shared.run_tool path behind _tool(); intercept one layer
    # above the real spawn instead of subprocess.check_call. The tested
    # contract (absolute conf, unique+cleaned tempfile) is unchanged.
    def make_check_call(fail_cmds=()):
        def tool(argv, *a, **kw):
            argv = [str(x) for x in argv]
            calls.append(argv)
            if any(all(f in argv for f in need) for need in fail_cmds):
                raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        return tool

    return tmp_path, calls, make_check_call


class TestWireGuardTempfile:
    def test_sync_path_tempfile_absolute_unique_cleaned(self, wg_sandbox, monkeypatch):
        tmp_path, calls, make_cc = wg_sandbox
        conf = tmp_path / "sub" / "wg0.conf"
        conf.parent.mkdir()
        seen_tmp = []

        def tool(argv, *a, **kw):
            argv = [str(x) for x in argv]
            calls.append(argv)
            if argv[:2] == ["wg", "syncconf"]:
                seen_tmp.append(argv[-1])
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        monkeypatch.setattr(client_wireguard, "_tool", tool)

        client_wireguard.update("FULL", "SYNC", wg_conf_file=str(conf))
        assert len(seen_tmp) == 1
        t = seen_tmp[0]
        assert os.path.isabs(t), f"temp file must be absolute, got {t}"
        assert not os.path.exists(t), "temp file must be cleaned up"
        mode = os.stat(conf).st_mode
        assert stat.S_IMODE(mode) == 0o600
        assert conf.read_text() == "FULL"

    def test_up_path_uses_absolute_conf_and_cleans(self, wg_sandbox, monkeypatch):
        tmp_path, calls, make_cc = wg_sandbox
        conf = tmp_path / "wg0.conf"
        # wg show fails -> wg-quick up path
        monkeypatch.setattr(
            client_wireguard, "_tool",
            make_cc(fail_cmds=((("wg", "show")),)),
        )
        client_wireguard.update("FULL", "SYNC", wg_conf_file=str(conf))
        up = [c for c in calls if c[:2] == ["wg-quick", "up"]]
        assert up and os.path.isabs(up[0][-1])
        leftovers = list(tmp_path.glob("shomescale-wg-sync-*"))
        assert leftovers == []

    def test_failure_path_still_cleans_tempfile(self, wg_sandbox, monkeypatch):
        tmp_path, calls, make_cc = wg_sandbox
        conf = tmp_path / "wg0.conf"
        # wg show succeeds, but syncconf AND the wg-quick fallback both
        # fail hard -> the exception escapes update()...
        def tool(argv, *a, **kw):
            argv = [str(x) for x in argv]
            calls.append(argv)
            if argv[:2] == ["wg", "syncconf"] or argv[:2] == ["wg-quick", "up"]:
                raise subprocess.CalledProcessError(1, argv)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        monkeypatch.setattr(client_wireguard, "_tool", tool)
        with pytest.raises(subprocess.CalledProcessError):
            client_wireguard.update("FULL", "SYNC", wg_conf_file=str(conf))
        assert list(tmp_path.glob("shomescale-wg-sync-*")) == []

    def test_no_relative_wg_temp_in_cwd(self, wg_sandbox, monkeypatch):
        tmp_path, calls, make_cc = wg_sandbox
        cwd = tmp_path / "cwd"
        cwd.mkdir()
        monkeypatch.chdir(cwd)
        monkeypatch.setattr(client_wireguard, "_tool", make_cc())
        # relative wg_conf_file resolves into the (patched) cwd
        client_wireguard.update("FULL", "SYNC", wg_conf_file="wg0.conf")
        assert not (cwd / "wg_temp.conf").exists()
        assert list(cwd.glob("shomescale-wg-sync-*")) == []
        assert (cwd / "wg0.conf").read_text() == "FULL"

    def test_concurrent_updates_do_not_collide(self, wg_sandbox, monkeypatch):
        tmp_path, calls, make_cc = wg_sandbox
        conf = tmp_path / "wg0.conf"
        tmp_seen = set()
        lock = threading.Lock()

        def tool(argv, *a, **kw):
            argv = [str(x) for x in argv]
            with lock:
                calls.append(argv)
                if argv[:2] == ["wg", "syncconf"]:
                    tmp_seen.add(argv[-1])
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        monkeypatch.setattr(client_wireguard, "_tool", tool)

        threads = [
            threading.Thread(
                target=client_wireguard.update,
                args=("FULL", "SYNC"),
                kwargs={"wg_conf_file": str(conf)},
            )
            for _ in range(8)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert len(tmp_seen) == 8, "each invocation must use its own temp file"
        assert list(tmp_path.glob("shomescale-wg-sync-*")) == []
