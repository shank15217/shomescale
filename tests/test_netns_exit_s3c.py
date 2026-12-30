"""shomescale S3-C L2 netns tests: the exit data plane on the real kernel.

Topology (design §8 L2; SKIP-guarded root + SHOMESCALE_NETNS_TESTS=1):

    [s3c_cli 172.16.0.2] --veth-- [s3c_net 172.16.0.1 = ROUTER+EXIT NODE]
        control server 172.16.9.9 and DNS 172.16.8.8 live on s3c_net's lo
        (REACHED ONLY VIA THE DEFAULT ROUTE — so the pref-100/101 bypass
        rules are load-bearing, exactly the T7 threat model);
        [s3c_net n1 10.99.91.1] --veth-- [s3c_int 10.99.91.2, lo 203.0.113.9
        fake internet with an HTTP sink on :8099].

Covers every S3-C acceptance row:
  * curl egresses via wg-exit0 (route lookup + real wg transfer counters);
  * `ip route get <server_ip>` does NOT use wg-exit0 (T7);
  * preflight REFUSES enable when the control plane is unreachable, and
    leaves no dataplane residue;
  * the documented rp_filter sysctls (all=2 + iface=0) are exactly what
    enable leaves applied, the exit works under them, and strict
    hardening does not lock the tunnel out on rescue-rule kernels
    (see test_4 docstring for the kernel evidence);
  * kill switch drops outbound (counter-attributed) when the exit dies
    under the client instead of leaking to the old default;
  * down restores the original default in <1 s and control stays
    reachable.

Driven through the real :mod:`client_exit` module via
``netns_runner(ns)`` — the same code path the CLI dispatches.

S3-D rows (7-9) add the policy/safety acceptance edges: dual-stack
REFUSAL with no residue (plus the explicit policy-waiver path), DNS
through the exit when opted in (and only then), and the §7.2 armed-revert
harness proving a real systemd timer restores the previous state inside
its window with no human action.
"""
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import client_exit  # noqa: E402
from shomescale_exit import render_exit_dataplane  # noqa: E402

pytestmark = pytest.mark.skipif(
    not (os.geteuid() == 0
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"
         and shutil.which("ip") and shutil.which("nft")
         and shutil.which("wg") and shutil.which("wg-quick")
         and shutil.which("curl") and shutil.which("systemd-run")),
    reason="needs root + ip/nft/wg/wg-quick/curl/systemd-run + "
           "SHOMESCALE_NETNS_TESTS=1")

CLI, NET, INT = "s3c_cli", "s3c_net", "s3c_int"
SCRATCH = "/tmp/s3ct"
# Ubuntu 24.04+/25.x ship an AppArmor profile confining /usr/bin/wg-quick
# in enforce mode (client_exit.apparmor_confines_wg_quick): it may read a
# conf ONLY under /etc/wireguard. Real-kernel rows therefore place both
# wg-exit0 confs there (subdirs keep the two sides from colliding); the
# unconfined helpers (nft -f via ip netns exec, python) still use SCRATCH.
CONF_DIR = "/etc/wireguard/s3c-client"
EXIT_CONF_DIR = "/etc/wireguard/s3c-exit-side"

CLIENT_IP = "100.64.71.10"
EXIT_IP = "100.64.71.1"
GW = "172.16.0.1"
SERVER_IP = "172.16.9.9"      # control plane, ONLY reachable via default
DNS_IP = "172.16.8.8"         # remote resolver, likewise
INTERNET = "203.0.113.9"
CTRL_PORT = 8443
HTTP_PORT = 8099


_IP_SUBCMDS = ("link", "addr", "route", "rule", "-j", "-4", "-6")


def _run(ns, argv, check=False):
    argv = [str(a) for a in argv]
    if argv[0] in _IP_SUBCMDS:
        argv = ["ip"] + argv
    proc = subprocess.run(["ip", "netns", "exec", ns] + argv,
                          capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise AssertionError("cmd %r in %s failed: %s"
                             % (argv, ns, proc.stderr.strip()))
    return proc


def _gj(ns, *argv):
    p = _run(ns, ["ip", "-j"] + [str(a) for a in argv])
    try:
        return json.loads(p.stdout or "[]")
    except json.JSONDecodeError:
        return []


def _keypair():
    priv = subprocess.run(["wg", "genkey"], capture_output=True,
                          text=True, check=True).stdout.strip()
    pub = subprocess.run(["wg", "pubkey"], input=priv, capture_output=True,
                         text=True, check=True).stdout.strip()
    return priv, pub


CTRL_SRC = (
    "import socket,sys\n"
    "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    "s.bind((sys.argv[1],int(sys.argv[2]))); s.listen(8)\n"
    "print('ready',flush=True)\n"
    "while True:\n"
    "    c,_=s.accept(); c.close()\n"
)
HTTP_SRC = (
    "import socket\n"
    "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    "s.bind(('0.0.0.0',%d)); s.listen(8)\n"
    "print('ready',flush=True)\n"
    "while True:\n"
    "    c,_=s.accept()\n"
    "    try:\n"
    "        c.recv(2048)\n"
    "        c.sendall(b'HTTP/1.0 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nOK')\n"
    "    except OSError: pass\n"
    "    c.close()\n" % HTTP_PORT
)


class Topo:
    def __init__(self):
        self.ctrl_proc = None
        self.http_proc = None
        self.client_priv, self.client_pub = _keypair()
        self.exit_priv, self.exit_pub = _keypair()
        self.run_cli = client_exit.netns_runner(CLI)
        self.run_net = client_exit.netns_runner(NET)
        self.enabled = False


def _wait_port(ns, host, port, want_open=True, timeout=6.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        p = _run(ns, [sys.executable, "-c", client_exit._PROBE_SRC, host,
                      str(port), "0.5"])
        if (p.returncode == 0) == want_open:
            return True
        time.sleep(0.2)
    return False


@pytest.fixture(scope="module")
def topo():
    subprocess.run(["modprobe", "wireguard"], capture_output=True)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    os.makedirs(CONF_DIR, exist_ok=True)
    os.makedirs(EXIT_CONF_DIR, exist_ok=True)
    for ns in (CLI, NET, INT):
        # pre-clean: an aborted earlier run (fixture error before teardown)
        # leaves these names behind and veth creation then fails RTNETLINK
        # "file exists"
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
    for ns in (CLI, NET, INT):
        subprocess.run(["ip", "netns", "add", ns], capture_output=True)
        _run(ns, ["link", "set", "lo", "up"])
    # underlay cli <-> net (created from the HOST netns; each end lands in
    # its own namespace)
    subprocess.run(["ip", "link", "add", "n0", "netns", NET, "type", "veth",
                    "peer", "name", "c0", "netns", CLI],
                   capture_output=True, text=True, check=True)
    _run(NET, ["link", "set", "n0", "up"], check=True)
    _run(CLI, ["link", "set", "c0", "up"], check=True)
    _run(NET, ["addr", "add", "%s/24" % GW, "dev", "n0"], check=True)
    _run(CLI, ["addr", "add", "172.16.0.2/24", "dev", "c0"], check=True)
    _run(CLI, ["route", "add", "default", "via", GW], check=True)
    # router <-> internet
    subprocess.run(["ip", "link", "add", "n1", "netns", NET, "type", "veth",
                    "peer", "name", "i0", "netns", INT],
                   capture_output=True, text=True, check=True)
    _run(NET, ["link", "set", "n1", "up"], check=True)
    _run(INT, ["link", "set", "i0", "up"], check=True)
    _run(NET, ["addr", "add", "10.99.91.1/24", "dev", "n1"], check=True)
    _run(INT, ["addr", "add", "10.99.91.2/24", "dev", "i0"], check=True)
    _run(INT, ["route", "add", "default", "via", "10.99.91.2"], check=True)
    _run(INT, ["addr", "add", "%s/32" % INTERNET, "dev", "lo"], check=True)
    # control plane + resolver on the router's lo, beyond the default route
    _run(NET, ["addr", "add", "%s/32" % SERVER_IP, "dev", "lo"], check=True)
    _run(NET, ["addr", "add", "%s/32" % DNS_IP, "dev", "lo"], check=True)
    _run(NET, ["route", "add", "default", "via", "10.99.91.2"], check=True)
    _run(NET, ["sysctl", "-qw", "net.ipv4.ip_forward=1"], check=True)
    # baseline router policy (pre-exit): everything forwards+masquerades.
    # (NOTE: a chain `policy accept` / `accept` here is NOT a final
    # verdict in nftables — chains from other tables on the same hook
    # still run. That is why the direct-underlay companion accept lives
    # INSIDE the exit table in ensure_exit_side(), not here.)
    base = os.path.join(SCRATCH, "baseline.nft")
    with open(base, "w") as f:
        f.write('table inet s3cbase {\n'
                '  chain f {\n'
                '    type filter hook forward priority filter; '
                'policy accept;\n'
                '  }\n'
                '  chain p {\n'
                '    type nat hook postrouting priority srcnat; '
                'policy accept;\n'
                '    oifname "n1" masquerade;\n'
                '  }\n'
                '}\n')
    subprocess.run(["ip", "netns", "exec", NET, "nft", "-f", base],
                   capture_output=True, text=True, check=True)
    t = Topo()
    t.http_proc = subprocess.Popen(
        ["ip", "netns", "exec", INT, sys.executable, "-c", HTTP_SRC])
    assert _wait_port(INT, "127.0.0.1", HTTP_PORT), "http sink did not start"
    t.ctrl_proc = subprocess.Popen(
        ["ip", "netns", "exec", NET, sys.executable, "-c", CTRL_SRC,
         SERVER_IP, str(CTRL_PORT)])
    assert _wait_port(CLI, SERVER_IP, CTRL_PORT), "control plane did start"
    yield t
    if os.environ.get("SHOMESCALE_S3C_KEEP") == "1":
        return
    for proc in (t.ctrl_proc, t.http_proc):
        if proc and proc.poll() is None:
            proc.kill()
    subprocess.run(["sh", "-c",
                    "nft delete table inet s3cbase 2>/dev/null;"
                    " nft delete table inet shomescale_exit 2>/dev/null"],
                   capture_output=True)
    for ns in (CLI, NET, INT):
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    shutil.rmtree(CONF_DIR, ignore_errors=True)
    shutil.rmtree(EXIT_CONF_DIR, ignore_errors=True)


def start_control(t):
    t.ctrl_proc = subprocess.Popen(
        ["ip", "netns", "exec", NET, sys.executable, "-c", CTRL_SRC,
         SERVER_IP, str(CTRL_PORT)])
    assert _wait_port(CLI, SERVER_IP, CTRL_PORT)


def ensure_exit_side(t):
    """Bring up the exit NODE side (NET namespace) once: dedicated
    interface + the S3-B rendered dataplane applied VERBATIM. Idempotent
    across rows, and every exit-client row calls it so rows stay
    individually runnable (standalone, not only in file order)."""
    exit_conf = os.path.join(EXIT_CONF_DIR, "wg-exit0.conf")
    if _run(NET, ["link", "show", "wg-exit0"]).returncode == 0:
        return
    os.makedirs(os.path.dirname(exit_conf), exist_ok=True)
    with open(exit_conf, "w") as f:
        f.write("[Interface]\nAddress = %s/32\nPrivateKey = %s\n"
                "ListenPort = 51820\n\n[Peer]\nPublicKey = %s\n"
                "AllowedIPs = %s/32\nPersistentKeepalive = 25\n"
                % (EXIT_IP, t.exit_priv, t.client_pub, CLIENT_IP))
    p = _run(NET, ["wg-quick", "up", exit_conf])
    assert p.returncode == 0, p.stderr
    dp = render_exit_dataplane(EXIT_IP, [CLIENT_IP])
    res = client_exit.apply_exit_dataplane(
        dp, run=t.run_net,
        nft_path=os.path.join(SCRATCH, "exit-dataplane.nft"))
    assert res["ok"], res
    assert res["egress"] == "n1"   # auto:default-route resolved on-host
    # Companion accept for the UNDERLAY direct path, INSIDE the exit
    # table: the S3-B forward chain is `policy drop`, and in nftables an
    # `accept` in another table is not a final verdict — every chain on
    # the forward hook still runs, so a policy-drop table drops ALL
    # non-exit forwarding on the host no matter what other tables say.
    # (On a real exit host that is a product residual — its renderer
    # comment claims mesh-to-mesh forwarding is "wg0 policy" but the
    # chain policy contradicts that; flagged to the orchestrator, out of
    # S3-D scope to change S3-B.) The harness NEEDS it because NET is
    # the only router and rows 7/9 assert the client's DIRECT egress
    # while the exit side is loaded. Scoped to iif n0 + underlay
    # sources: the tunnel path and the antispoof drop stay fully under
    # the exit table's control.
    _run(NET, ["nft", "add", "rule", "inet", "shomescale_exit", "forward",
               "iifname", "n0", "ip", "saddr", "172.16.0.0/24", "accept"],
         check=True)


def stop_control(t):
    t.ctrl_proc.terminate()
    t.ctrl_proc.wait(timeout=5)
    assert _wait_port(CLI, SERVER_IP, CTRL_PORT, want_open=False)


def enable(t, **kw):
    kw.setdefault("privkey", t.client_priv)
    kw.setdefault("client_ip", CLIENT_IP)
    kw.setdefault("target", {"name": "exitbox", "uuid": "u-exit",
                             "pubkey": t.exit_pub,
                             "endpoint": "%s:51820" % GW})
    kw.setdefault("server_ip", SERVER_IP)
    kw.setdefault("control_port", CTRL_PORT)
    kw.setdefault("dns_ip", DNS_IP)
    kw.setdefault("conf_dir", CONF_DIR)
    kw.setdefault("run", t.run_cli)
    kw.setdefault("probe_dst", INTERNET)
    return client_exit.enable_exit(**kw)


def curl(ns, dst=INTERNET, port=HTTP_PORT, timeout=4):
    p = _run(ns, ["curl", "-s", "-m", str(timeout), "-o", "/dev/null",
                  "-w", "%{http_code}", "http://%s:%d/" % (dst, port)])
    return p.returncode == 0 and p.stdout.strip() == "200"


# ---------------------------------------------------------------------------
# Acceptance rows (ordered: each leaves the state the next depends on)
# ---------------------------------------------------------------------------

def test_0_baseline_direct_egress(topo):
    """Pre-exit: the fake internet is reachable DIRECT (so later failures
    are attributable to the exit, never to the fixture)."""
    assert curl(CLI)


def test_1_preflight_refuses_dead_control_plane(topo):
    """Acceptance: refuse to enable when control connect fails — with NO
    dataplane residue (design §4.3.2, the no-lockout gate)."""
    stop_control(topo)
    try:
        res = enable(topo)
        assert res["ok"] is False
        assert any("control-plane TCP connect" in r for r in res["refusals"])
        assert _run(CLI, ["link", "show", "wg-exit0"]).returncode != 0
        prefs = [r.get("priority") for r in _gj(CLI, "rule", "show")]
        assert client_exit.RULE_PREF_CONTROL not in prefs  # bypass rolled back
        assert curl(CLI)  # the node still works exactly as before
    finally:
        start_control(topo)


def test_2_enable_and_egress_via_wg_exit0(topo):
    """Acceptance: curl egresses via wg-exit0 (route lookup AND the exit
    node's WireGuard transfer counters, not just a config claim)."""
    # bring up the exit node itself (idempotent helper, S3-D)
    ensure_exit_side(topo)

    rx_before = _wg_rx(NET)
    res = enable(topo)
    assert res["ok"], res
    topo.enabled = True
    got = _run(CLI, ["route", "get", INTERNET], check=True).stdout
    assert "dev wg-exit0" in got, got
    assert curl(CLI)
    assert _wg_rx(NET) > rx_before, "exit node counted no tunnel traffic"


def _wg_rx(ns):
    p = _run(ns, ["wg", "show", "wg-exit0", "transfer"])
    total = 0
    # `wg show <if> transfer` is MACHINE format: "<pubkey>\t<rx bytes>\t"
    # "<tx bytes>" per peer — plain integers, no "KiB" suffixes (those only
    # appear in the human `wg show` output; parsing for them silently
    # returned 0 and made real tunnel traffic look like none).
    for line in (p.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1].isdigit() and parts[2].isdigit():
            total += int(parts[1]) + int(parts[2])
    mult = {"B": 1, "KiB": 1024, "MiB": 1 << 20, "GiB": 1 << 30,
            "TiB": 1 << 40}
    for m in re.finditer(r"([\d.]+)\s*(TiB|GiB|MiB|KiB|B)\b",
                         p.stdout or ""):
        total += int(float(m.group(1)) * mult[m.group(2)])
    return total


def test_3_control_path_bypass_survives_active_exit(topo):
    """Acceptance (T7): ip route get <server_ip> does NOT use wg-exit0,
    the pref-100/101 rules exist, control answers through them, and the
    kill-switch drop rule is installed."""
    got = _run(CLI, ["route", "get", SERVER_IP], check=True).stdout
    assert "wg-exit0" not in got and "dev c0" in got, got
    got = _run(CLI, ["route", "get", DNS_IP], check=True).stdout
    assert "wg-exit0" not in got and "dev c0" in got, got
    # iproute2's JSON prints host destinations WITHOUT the /32 suffix,
    # so compare as networks (same tolerance as client_exit._same_dst).
    def _net(x):
        return ipaddress.ip_network(str(x), strict=False)
    rules = {r.get("priority"): r.get("dst") for r in _gj(CLI, "rule",
                                                          "show")}
    assert _net(rules[client_exit.RULE_PREF_CONTROL]) == _net(SERVER_IP)
    assert _net(rules[client_exit.RULE_PREF_DNS]) == _net(DNS_IP)
    assert client_exit.tcp_probe(topo.run_cli, SERVER_IP, CTRL_PORT)
    st = client_exit.exit_status(conf_path=os.path.join(CONF_DIR,
                                                        "wg-exit0.conf"),
                                 server_ip=SERVER_IP, run=topo.run_cli)
    assert st["interface_up"] and st["fwmark"]
    assert st["kill_switch_rule"] and not st["control_via_exit"]


def test_4_rp_filter_documented_pair_held_and_no_lockout(topo):
    """Acceptance (rp_filter row): the documented pair (wg-exit0=0 +
    all=2) is exactly what enable leaves applied, the exit works under
    it, and hardening to strict afterwards does NOT lock the tunnel out
    on kernels carrying wg-quick's reverse-path rescue rule.

    Kernel evidence (Ubuntu kernel 7.0.0-44, live netns 2026-12-29): the
    original S3-C assumption "strict rp_filter must break the exit" does
    NOT reproduce here. wg-quick installs a pref-99 *inverted-fwmark*
    rule (``not from all fwmark 0xca6c lookup <tunnel table>``) that the
    kernel's rp reverse-path lookup also consults, so the best reverse
    path for internet replies arriving on wg-exit0 is wg-exit0 itself —
    symmetric, nothing to drop (strict egress survived even after
    injecting reverse-only policy-rule hijacks). The pair remains
    load-bearing for routers whose main table gives asymmetric return
    paths (the classic strict-rp drop), but what THIS dataplane can
    promise is: documented values applied, clean restore via
    apply_sysctls, and no lockout under strict. This row pins that.
    """
    run = topo.run_cli
    assert curl(CLI)
    rp = client_exit.read_rp_filter(run)
    assert rp["net.ipv4.conf.all.rp_filter"] == 2
    assert rp["net.ipv4.conf.wg-exit0.rp_filter"] == 0
    # harden to strict: rescue-rule kernels keep flowing (evidence above)
    _run(CLI, ["sysctl", "-qw", "net.ipv4.conf.wg-exit0.rp_filter=1"],
         check=True)
    _run(CLI, ["sysctl", "-qw", "net.ipv4.conf.all.rp_filter=1"],
         check=True)
    assert curl(CLI), "strict rp_filter must not lock out the tunnel"
    # documented sysctls restore cleanly (no reconnect, no re-enable)
    assert not client_exit.apply_sysctls(run)
    rp = client_exit.read_rp_filter(run)
    assert rp["net.ipv4.conf.all.rp_filter"] == 2
    assert rp["net.ipv4.conf.wg-exit0.rp_filter"] == 0
    assert curl(CLI), "documented sysctls must keep the exit working"


def _drop_wgquick_rules():
    """Remove wg-quick's ip rules (leave local/main/default + our pref
    100/101): reproduces 'tunnel machinery gone, main default usable'
    WITHOUT running PreDown — the exact state a leaked exit ends in."""
    keep = {0, 100, 101, 32766, 32767}
    for r in _gj(CLI, "rule", "show"):
        prio = r.get("priority")
        if prio not in keep:
            _run(CLI, ["rule", "del", "pref", str(prio)])


def _ks_counter():
    p = _run(CLI, ["nft", "-t", "list", "chain", "inet", "shomescale_exit",
                   "ks"])
    out = p.stdout or ""
    if "counter" not in out:
        return None
    for tok in out.replace("counter packets", "counter").split():
        if tok.isdigit():
            return int(tok)
    return 0


def test_5_kill_switch_drops_instead_of_leaking(topo):
    """Acceptance: with the exit dead under the client (tunnel rules gone,
    main's default route usable again), outbound is DROPPED by the
    kill-switch chain — counter-attributed — not leaked to the old
    default path."""
    _drop_wgquick_rules()
    got = _run(CLI, ["route", "get", INTERNET], check=True).stdout
    assert "dev c0" in got, "fixture: leak-prone route not in place"
    assert not curl(CLI, timeout=3), "traffic LEAKED past the kill switch"
    counter = _ks_counter()
    assert counter is not None and counter >= 1, \
        "kill-switch chain recorded no drops (counter=%r)" % counter
    # exemptions still live while blocking: control plane answers direct
    assert client_exit.tcp_probe(topo.run_cli, SERVER_IP, CTRL_PORT)


def test_6_disable_restores_original_state_under_1s(topo):
    """Acceptance: down restores the original default route in <1 s, the
    kill switch is flushed, and the control plane stays reachable."""
    res = client_exit.disable_exit(
        conf_path=os.path.join(CONF_DIR, "wg-exit0.conf"),
        server_ip=SERVER_IP, dns_ip=DNS_IP, run=topo.run_cli)
    assert res["ok"]
    assert res["down_seconds"] < 1.0, res
    assert _run(CLI, ["link", "show", "wg-exit0"]).returncode != 0
    got = _run(CLI, ["route", "get", INTERNET], check=True).stdout
    assert ("via %s" % GW) in got and "dev c0" in got, got
    assert client_exit.tcp_probe(topo.run_cli, SERVER_IP, CTRL_PORT)
    st = client_exit.exit_status(conf_path=os.path.join(CONF_DIR,
                                                        "wg-exit0.conf"),
                                 server_ip=SERVER_IP, run=topo.run_cli)
    assert st["interface_up"] is False
    assert st["kill_switch_rule"] is False       # PreDown flushed the chain
    assert st["bypass_rules"] == []              # bypass fully removed


# ---------------------------------------------------------------------------
# S3-D rows: IPv6/DNS policy + armed-revert (each row is self-contained:
# these run after test_6, with the exit fully OFF and control ON)
# ---------------------------------------------------------------------------

def test_7_dual_stack_refusal_and_explicit_waiver(topo):
    """S3-D acceptance: a dual-stack client WITHOUT exit.route_ipv6
    REFUSES to enable the exit — before any change (no bypass, no conf,
    no interface) — because half-tunnelled v6 is a leak. An operator may
    waive the policy explicitly; that path enables with v6 staying
    direct and the conf never claiming ::/0."""
    ensure_exit_side(topo)
    conf = os.path.join(CONF_DIR, "wg-exit0.conf")
    # make the client dual-stack: a v6 default via the physical veth
    _run(CLI, ["-6", "route", "add", "default", "via", "fe80::1234",
               "dev", "c0"], check=True)
    try:
        # drop any conf left by earlier rows: the refusal must not CREATE
        # one (disable deliberately keeps the inert conf, so existence of
        # a stale file is not the assertion — creation is)
        try:
            os.remove(conf)
        except FileNotFoundError:
            pass
        res = enable(topo)
        assert res["ok"] is False
        assert any("dual-stack" in r for r in res["refusals"])
        assert _run(CLI, ["link", "show", "wg-exit0"]).returncode != 0
        prefs = [r.get("priority") for r in _gj(CLI, "rule", "show")]
        assert client_exit.RULE_PREF_CONTROL not in prefs
        assert not os.path.exists(conf)
        assert curl(CLI), "refusal must leave the node fully working"

        # explicit policy waiver = accepted half-tunnel by decision, with
        # the state HONEST about it (v6 direct, conf without ::/0)
        res = enable(topo, require_ipv6_route=False)
        assert res["ok"], res
        try:
            assert res["ipv6_guard"] is False
            assert any("waived" in d for d in res["disclosures"])
            text = open(conf).read()
            assert "AllowedIPs = 0.0.0.0/0" in text
            assert "::/0" not in text
            got = _run(CLI, ["-6", "route", "get", "2001:4860:4860::8888"],
                       check=True).stdout
            assert "dev c0" in got and "wg-exit0" not in got, got
            assert curl(CLI)
        finally:
            client_exit.disable_exit(conf_path=conf, server_ip=SERVER_IP,
                                     dns_ip=DNS_IP, run=topo.run_cli)
        prefs = [r.get("priority") for r in _gj(CLI, "rule", "show")]
        assert client_exit.RULE_PREF_CONTROL not in prefs
    finally:
        _run(CLI, ["-6", "route", "del", "default", "via", "fe80::1234",
                   "dev", "c0"])


def test_8_dns_default_vs_through_exit(topo):
    """S3-D DNS policy: DEFAULT keeps pref-101 bypass + DNS exemption
    (exit does NOT see queries); ``dns_through_exit=True`` removes both,
    so resolver traffic resolves via the tunnel and a direct DNS packet
    would be kill-switched, and it is disclosed."""
    ensure_exit_side(topo)
    conf = os.path.join(CONF_DIR, "wg-exit0.conf")

    res = enable(topo)
    assert res["ok"], res
    try:
        assert res["dns_through_exit"] is False
        rules = {r.get("priority") for r in _gj(CLI, "rule", "show")}
        assert client_exit.RULE_PREF_DNS in rules
        got = _run(CLI, ["route", "get", DNS_IP], check=True).stdout
        assert "dev c0" in got and "wg-exit0" not in got
        assert "meta nfproto ipv6" in open(conf).read()  # v6 guard live
    finally:
        client_exit.disable_exit(conf_path=conf, server_ip=SERVER_IP,
                                 dns_ip=DNS_IP, run=topo.run_cli)

    res = enable(topo, dns_through_exit=True)
    assert res["ok"], res
    try:
        assert res["dns_through_exit"] is True
        assert any("exit node now sees your DNS queries" in d
                   for d in res["disclosures"])
        # no pref-101 rule at all; control pref-100 stays (bypass is
        # still non-negotiable for the control plane)
        rules = {r.get("priority"): r.get("dst")
                 for r in _gj(CLI, "rule", "show")}
        assert client_exit.RULE_PREF_DNS not in rules
        assert client_exit.RULE_PREF_CONTROL in rules
        got = _run(CLI, ["route", "get", DNS_IP], check=True).stdout
        assert "dev wg-exit0" in got, got
        # DNS IP is NOT in the kill-switch exemption set: a direct query
        # cannot leak, only tunnel or drop
        assert ("%s/32" % DNS_IP) not in open(conf).read()
        # control plane still answers through pref-100 while DNS tunnels
        assert client_exit.tcp_probe(topo.run_cli, SERVER_IP, CTRL_PORT)
        assert curl(CLI)
    finally:
        client_exit.disable_exit(conf_path=conf, server_ip=SERVER_IP,
                                 run=topo.run_cli)
    assert client_exit.tcp_probe(topo.run_cli, SERVER_IP, CTRL_PORT)


def test_9_armed_revert_restores_without_human(topo):
    """§7.2 harness acceptance: the apply ran under the armed countdown,
    the countdown was NEVER disarmed (simulating a crashed confirmer),
    connectivity then breaks — and the systemd timer alone restores the
    pre-apply state inside its window: interface gone, bypass rules
    gone, direct egress and control reachable again. No human action.

    The BREAK is the realistic incident: the exit node DIES under the
    client (tunnel blackholed — and the kill switch correctly DROPS
    rather than leaks, so the client is locked out of internet egress
    until revert runs). Breaking the physical uplink instead would be
    testing the wrong promise: the kernel purges device-bound routes on
    link-down and never restores them; §7.2 restores the state the exit
    CHANGED, not the operator's cabling."""
    ensure_exit_side(topo)
    conf = os.path.join(CONF_DIR, "wg-exit0.conf")
    assert client_exit.systemd_available(topo.run_cli)

    res = enable(topo)
    assert res["ok"] and res["armed_revert"], res
    assert client_exit.exit_status(conf_path=conf, server_ip=SERVER_IP,
                                   run=topo.run_cli)["interface_up"]
    # re-arm a SHORT countdown running the module's real payload inside
    # the client namespace — exactly what an enable that never got its
    # confirmation leaves behind
    payload = client_exit.revert_argv(conf_path=conf, server_ip=SERVER_IP,
                                      dns_ip=DNS_IP, netns=CLI)
    arm = client_exit.arm_revert_timer(topo.run_cli, payload,
                                       on_active_s=6)
    assert arm["ok"], arm
    assert client_exit.revert_timer_active(topo.run_cli)
    t0 = time.time()
    try:
        # connectivity BREAKS after apply: the exit node dies. Egress is
        # now blackholed (kill-switch drop, not leak) — the state the
        # countdown must undo.
        _run(NET, ["link", "set", "wg-exit0", "down"], check=True)
        assert not curl(CLI, timeout=3), \
            "fixture: exit death must blackhole the tunnel"
        deadline = time.time() + 25
        done_at = None
        # poll for the revert COMPLETE (interface gone AND bypass prefs
        # gone) — the payload runs wg-quick down first and remove_bypass
        # second, so sampling prefs the instant the link vanishes races
        # the middle of disable_exit (seen as a flake on the first
        # S3-D run). The window assertion applies to full restoration.
        while time.time() < deadline:
            gone = _run(CLI, ["link", "show", "wg-exit0"]).returncode != 0
            prefs = [r.get("priority") for r in _gj(CLI, "rule", "show")]
            if (gone and client_exit.RULE_PREF_CONTROL not in prefs
                    and client_exit.RULE_PREF_DNS not in prefs):
                done_at = time.time() - t0
                break
            time.sleep(0.5)
        assert done_at is not None, \
            "armed revert did NOT fully restore state within the window"
        assert done_at < 15.0, \
            "revert completed outside its window (%.1fs)" % done_at
        assert not client_exit.revert_timer_active(topo.run_cli)
    finally:
        _run(NET, ["link", "set", "wg-exit0", "up"], check=True)
    # restored state == previous state: default egress direct again and
    # the control plane answers, with no human touching anything
    assert client_exit.tcp_probe(topo.run_cli, SERVER_IP, CTRL_PORT)
    assert curl(CLI)
