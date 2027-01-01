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

Row 10 (S3-F1b) pins the SCOPE of the exit contract on the real kernel:
with a wg0 hub-mesh and a transited LAN attached to the exit net, the
golden nft render is applied VERBATIM (no companion accepts) and must
keep mesh wg0->wg0, mesh->LAN and LAN->WAN forwarding alive while also
serving the exit client — and the antispoof drop must still fire for a
spoofed source that arrives on wg-exit0.

Rows 11-13 (S4) close the loop: the SERVING node consumes its own
exit_self.dataplane through the real applier (enable_exit_serving /
disable_exit_serving / serve_status — dedicated `exit`/100 routing table
plus the fwmark return path), side by side with a live wg0 mesh. The
main table is byte-identical across apply and teardown, a re-apply is
idempotent (replace, not add), the served client's egress NATs through
the uplink (attribution: the fake internet sees the UPLINK address)
while a spoofed source is attributed to the antispoof drop, the
client-side S3-F2b live-egress probe SUCCEEDS against a real S4-served
exit, and serve-disable leaves ZERO orphans with the mesh untouched.
"""
import base64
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

pytestmark = [
    pytest.mark.netns,
    pytest.mark.skipif(
    not (os.geteuid() == 0
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"
         and shutil.which("ip") and shutil.which("nft")
         and shutil.which("wg") and shutil.which("wg-quick")
         and shutil.which("curl") and shutil.which("systemd-run")),
    reason="needs root + ip/nft/wg/wg-quick/curl/systemd-run + "
           "SHOMESCALE_NETNS_TESTS=1"
    )
]

CLI, NET, INT = "s3c_cli", "s3c_net", "s3c_int"
# S3-F1b row: real wg0 MESH (hub on the exit net + two peers) and a
# transited LAN hang off the exit net too — the non-exit forwarding that
# the S3-B forward chain must NOT swallow.
M1, M2, LANN = "s3c_m1", "s3c_m2", "s3c_lan"
HUB_M1_U, M1_U = "10.99.95.1", "10.99.95.2"
HUB_M2_U, M2_U = "10.99.96.1", "10.99.96.2"
MESH_HUB_IP, MESH1_IP, MESH2_IP = "100.64.79.1", "100.64.79.2", "100.64.79.3"
LAN_GW, LAN_HOST = "172.16.77.1", "172.16.77.2"
SPOOF_SRC_IP = "198.18.0.1"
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
    for ns in (CLI, NET, INT, M1, M2, LANN):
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
    # The S3-B exit forward chain is `policy drop` but SCOPED: its first
    # rule accepts anything that did not arrive on wg-exit0 (accept is
    # not a final verdict in nftables, so the other tables keep their
    # full authority), and these baseline chains stay the verdict for the
    # mesh/LAN/underlay paths (S3-F1b — the harness relies on exactly
    # this, no companion rules).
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
    for ns in (CLI, NET, INT, M1, M2, LANN):
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
    shutil.rmtree(SCRATCH, ignore_errors=True)
    shutil.rmtree(CONF_DIR, ignore_errors=True)
    shutil.rmtree(EXIT_CONF_DIR, ignore_errors=True)
    shutil.rmtree("/etc/wireguard/s3c-mesh", ignore_errors=True)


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
    # S3-F2b live-egress probe: the fake internet serves HTTP on
    # HTTP_PORT (no 443 in the namespace); rows that ensure_exit_side
    # therefore verify the REAL tunnel end-to-end, test_1 refuses at
    # preflight before any probe runs.
    kw.setdefault("egress_probe_port", HTTP_PORT)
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
        # The transient service has exited its payload (state restored,
        # asserted above) but may still be RUNNING for a few ms; the
        # timer unit only leaves `active` when the service exits. Wait
        # for the unit to settle — same tail-end race that flaked the
        # first S3-D run, now pinned instead of sampled (the WINDOW
        # promise is asserted on done_at above, unchanged).
        settle = time.time() + 5
        while (time.time() < settle
               and client_exit.revert_timer_active(topo.run_cli)):
            time.sleep(0.2)
        assert not client_exit.revert_timer_active(topo.run_cli)
    finally:
        _run(NET, ["link", "set", "wg-exit0", "up"], check=True)
        # The kernel purges device-bound routes on link-down and never
        # restores them (the very fact this row's docstring cites for the
        # client side — it bites the EXIT side too). wg-quick had
        # installed the client's /32 tunnel route at up; re-add it so the
        # exit side is exactly as configured for later rows (their
        # return path depends on it — S3-F1b row 10 caught this).
        _run(NET, ["route", "add", "%s/32" % CLIENT_IP, "dev", "wg-exit0"])
    # restored state == previous state: default egress direct again and
    # the control plane answers, with no human touching anything
    assert client_exit.tcp_probe(topo.run_cli, SERVER_IP, CTRL_PORT)
    assert curl(CLI)


# ---------------------------------------------------------------------------
# S3-F1b row 10: the exit contract is SCOPED to wg-exit0 — mesh/LAN
# forwarding through the node survives the golden render applied VERBATIM,
# while the antispoof drop still fires inside the exit scope.
# ---------------------------------------------------------------------------

def _key_file(name, priv):
    # The AppArmor profile for /usr/bin/wg (Ubuntu 25.x) permits file I/O
    # ONLY under /etc/wireguard — a key in /tmp fails fopen EACCES inside
    # `ip netns exec`, even as root. Same confinement reason the wg-exit0
    # confs live under CONF_DIR/EXIT_CONF_DIR.
    key_dir = "/etc/wireguard/s3c-mesh"
    os.makedirs(key_dir, exist_ok=True)
    path = os.path.join(key_dir, name)
    with open(path, "w") as f:
        f.write(priv + "\n")
    os.chmod(path, 0o600)
    return path


# Minimal spoofed UDP packet (IP_HDRINCL, inner source NOT the client)
# aimed through the live wg-exit0 tunnel: the exit's contract must
# attribute this to the antispoof drop, counter-visible. Injection rides
# a /32 main-table route (added by the row) to a dedicated TEST dst —
# empirically the reliable path: a socket bound to the tunnel on this
# kernel never reaches the device, while a routed plain raw socket does.
SPOOF_SRC_PY = (
    "import os,socket,struct,sys\n"
    "def ck(b):\n"
    "    s=0\n"
    "    for i in range(0,len(b)-1,2): s+=(b[i]<<8)+b[i+1]\n"
    "    if len(b)%2: s+=b[-1]<<8\n"
    "    while s>>16: s=(s&0xffff)+(s>>16)\n"
    "    return (~s)&0xffff\n"
    "src,dst,n=sys.argv[1],sys.argv[2],int(sys.argv[3])\n"
    "pl=b's3f1b'\n"
    "udp=struct.pack('!HHHH',1345,9201,8+len(pl),0)+pl\n"
    "h=struct.pack('!BBHHHBBH',0x45,0,20+len(udp),os.getpid()&0xffff,0,"
    "64,17,0)\n"
    "h=h[:10]+struct.pack('!H',ck(h))+h[12:]\n"
    "pkt=h+socket.inet_aton(src)+socket.inet_aton(dst)+udp\n"
    "s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW)\n"
    "s.setsockopt(socket.IPPROTO_IP,socket.IP_HDRINCL,1)\n"
    "for _ in range(n): s.sendto(pkt,(dst,0))\n"
    "print('sent',n,flush=True)\n"
)
SPOOF_TEST_DST = "203.0.113.77"   # unrouted test dst, route-pinned


def _antispoof_counter():
    """Packets hit the contract's antispoof drop rule on the exit node."""
    p = _run(NET, ["nft", "-a", "list", "chain", "inet", "shomescale_exit",
                   "forward"])
    m = re.search(r"ip saddr != 100\.64\.0\.0/10 counter packets (\d+)",
                  p.stdout or "")
    return int(m.group(1)) if m else None


def _curl_retry(ns, dst=INTERNET, tries=5, timeout=3):
    """curl with retries — the first burst eats the WireGuard handshake."""
    for _ in range(tries):
        if curl(ns, dst=dst, timeout=timeout):
            return True
        time.sleep(0.4)
    return False


def build_mesh_and_lan(t):
    """Attach to the exit net (NET): a REAL wg0 hub-mesh with two peers
    (M1/M2 — traffic between them is wg0->wg0 transit through the node)
    and a transited LAN (LANN, default route via the node). WireGuard is
    configured manually (ip link + wg set): the row asserts nft verdicts,
    not wg-quick's routing table machinery."""
    for ns in (M1, M2, LANN):
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
        subprocess.run(["ip", "netns", "add", ns], capture_output=True)
        _run(ns, ["link", "set", "lo", "up"])
    # underlays: hub-mesh peers + LAN host, one veth each into NET
    for hub_name, peer_ns, peer_name, hub_ip, peer_ip in (
            ("mu1", M1, "u1", HUB_M1_U, M1_U),
            ("mu2", M2, "u2", HUB_M2_U, M2_U),
            ("l0", LANN, "l1", LAN_GW, LAN_HOST)):
        subprocess.run(["ip", "link", "add", hub_name, "netns", NET,
                        "type", "veth", "peer", "name", peer_name,
                        "netns", peer_ns], capture_output=True, text=True,
                       check=True)
        _run(NET, ["link", "set", hub_name, "up"], check=True)
        _run(peer_ns, ["link", "set", peer_name, "up"], check=True)
        _run(NET, ["addr", "add", "%s/24" % hub_ip, "dev", hub_name],
             check=True)
        _run(peer_ns, ["addr", "add", "%s/24" % peer_ip, "dev", peer_name],
             check=True)
    _run(LANN, ["route", "add", "default", "via", LAN_GW], check=True)
    # wg0 on every hub-peer trio: hub listens 51830, peers 51831
    hp_priv, hp_pub = _keypair()
    m1_priv, m1_pub = _keypair()
    m2_priv, m2_pub = _keypair()
    hub_key = _key_file("hub.key", hp_priv)
    _run(NET, ["link", "add", "wg0", "type", "wireguard"], check=True)
    _run(NET, ["addr", "add", "%s/32" % MESH_HUB_IP, "dev", "wg0"],
         check=True)
    _run(NET, ["wg", "set", "wg0", "private-key", hub_key,
               "listen-port", "51830",
               "peer", m1_pub, "allowed-ips", "%s/32" % MESH1_IP,
               "endpoint", "%s:51831" % M1_U,
               "peer", m2_pub, "allowed-ips", "%s/32" % MESH2_IP,
               "endpoint", "%s:51831" % M2_U], check=True)
    _run(NET, ["link", "set", "wg0", "up"], check=True)
    for peer_ip in (MESH1_IP, MESH2_IP):
        _run(NET, ["route", "add", "%s/32" % peer_ip, "dev", "wg0"],
             check=True)
    for ns, priv, mesh_ip, hub_u in ((M1, m1_priv, MESH1_IP, HUB_M1_U),
                                     (M2, m2_priv, MESH2_IP, HUB_M2_U)):
        kf = _key_file("%s.key" % ns, priv)
        _run(ns, ["link", "add", "wg0", "type", "wireguard"], check=True)
        _run(ns, ["addr", "add", "%s/32" % mesh_ip, "dev", "wg0"],
             check=True)
        # mesh-only + the LAN prefix the mesh announces through the hub
        # (the S2 subnet-route pattern) — never 0.0.0.0/0 on wg0
        _run(ns, ["wg", "set", "wg0", "private-key", kf,
                  "listen-port", "51831",
                  "peer", hp_pub,
                  "allowed-ips", "100.64.79.0/24,172.16.77.0/24",
                  "endpoint", "%s:51830" % hub_u], check=True)
        _run(ns, ["link", "set", "wg0", "up"], check=True)
        _run(ns, ["route", "add", "100.64.79.0/24", "dev", "wg0"],
             check=True)
        _run(ns, ["route", "add", "172.16.77.0/24", "dev", "wg0"],
             check=True)
    # sinks: M2 answers on its mesh IP, LAN host on its LAN IP
    t.mesh_sinks = [
        subprocess.Popen(["ip", "netns", "exec", ns, sys.executable,
                          "-c", HTTP_SRC])
        for ns in (M2, LANN)]
    assert _wait_port(M2, MESH2_IP, HTTP_PORT), "mesh sink did not start"
    assert _wait_port(LANN, LAN_HOST, HTTP_PORT), "LAN sink did not start"


def teardown_mesh_lan(t):
    for proc in getattr(t, "mesh_sinks", []):
        if proc.poll() is None:
            proc.kill()
    subprocess.run(["ip", "netns", "del", M1], capture_output=True)
    subprocess.run(["ip", "netns", "del", M2], capture_output=True)
    subprocess.run(["ip", "netns", "del", LANN], capture_output=True)
    _run(NET, ["link", "del", "wg0"])


def test_10_nonexit_forwarding_survives_exit_contract(topo):
    """S3-F1b acceptance: the golden exit contract, applied VERBATIM on a
    node that also forwards mesh (wg0->wg0), mesh->LAN and LAN->WAN
    traffic, keeps ALL of it alive while serving an exit client — and the
    antispoof drop STILL fires for a spoofed source entering wg-exit0."""
    t = topo
    ensure_exit_side(t)          # golden render, no companion accepts
    chain = _run(NET, ["nft", "list", "chain", "inet", "shomescale_exit",
                       "forward"]).stdout or ""
    # the scope rule really is in the applied contract (and first). NOTE:
    # the card's literal `iifname != "wg-exit0" return` is NOT what is
    # applied — a `return` in a base chain applies the chain's policy
    # (verified on this kernel: it DROPS all non-exit forwarding); the
    # scope must be an explicit, non-final accept. Rows 1/2 below are the
    # live proof.
    assert 'iifname != "wg-exit0" accept' in chain
    assert chain.index('iifname != "wg-exit0" accept') < \
        chain.index("ct state established")
    build_mesh_and_lan(t)
    try:
        fwd0 = _antispoof_counter()
        assert fwd0 is not None, "antispoof counter rule not applied"
        # 1. mesh wg0 -> wg0 transit through the exit node
        assert _curl_retry(M1, MESH2_IP), \
            "mesh wg0->wg0 transit DROPPED by the exit contract"
        # 2. mesh -> LAN transit (S2 subnet-route pattern)
        assert _curl_retry(M1, LAN_HOST), "mesh->LAN transit dropped"
        # 3. LAN -> WAN transit (masqueraded by the baseline table)
        assert _curl_retry(LANN, INTERNET), "LAN->WAN transit dropped"
        # forwarding legs must NOT consume exit-scope drops either
        assert _antispoof_counter() == fwd0
        # 4. the exit itself still serves the same node
        rx_before = _wg_rx(NET)
        res = enable(t)
        assert res["ok"], res
        t.enabled = True
        try:
            got = _run(CLI, ["route", "get", INTERNET], check=True).stdout
            assert "dev wg-exit0" in got, got
            assert _curl_retry(CLI), "exit-client egress broken"
            assert _wg_rx(NET) > rx_before, "tunnel path dead"
            # ... while non-exit forwarding keeps working UNDER a live exit
            assert _curl_retry(M1, MESH2_IP), "wg0->wg0 died under exit"
            assert _curl_retry(LANN, INTERNET), "LAN transit died under exit"
            # 5. antispoof STILL fires inside the exit scope: a spoofed
            #    non-tailnet source injected through the live tunnel is
            #    dropped by the contract. A decoy route makes the source
            #    rp_filter-symmetric, so the counter PROVES it is the nft
            #    rule dropping, not kernel reverse-path filtering (rp
            #    eats the packet before netfilter without it).
            _run(NET, ["route", "add", "198.18.0.0/24", "dev",
                       "wg-exit0"], check=True)
            _run(CLI, ["route", "add", "%s/32" % SPOOF_TEST_DST, "dev",
                       "wg-exit0"], check=True)
            # Defense in depth: the wg-exit0 peer's AllowedIPs
            # (CLIENT_IP/32) would drop the spoofed inner source inside
            # WireGuard ITSELF — before the packet ever reaches the
            # forward hook, so the nft antispoof counter could never
            # move. This row pins the CONTRACT rule, so the row
            # deliberately opens the wg layer (peer also accepts
            # 198.18.0.0/24) and leaves the contract's drop rule as the
            # only thing standing between the spoofed packet and the
            # WAN. If the counter moves, the nft rule dropped it.
            _run(NET, ["wg", "set", "wg-exit0", "peer", t.client_pub,
                       "allowed-ips", "%s/32,198.18.0.0/24" % CLIENT_IP],
                 check=True)
            try:
                before = _antispoof_counter()
                p = _run(CLI, [sys.executable, "-c", SPOOF_SRC_PY,
                               SPOOF_SRC_IP, SPOOF_TEST_DST, "5"])
                assert p.returncode == 0, p.stderr
                deadline = time.time() + 3
                while (time.time() < deadline
                       and _antispoof_counter() <= before):
                    time.sleep(0.2)
                after = _antispoof_counter()
                assert after > before, (
                    "spoofed wg-exit0 source NOT attributed to the "
                    "antispoof drop (%r -> %r)" % (before, after))
            finally:
                _run(CLI, ["route", "del", "%s/32" % SPOOF_TEST_DST,
                           "dev", "wg-exit0"])
                _run(NET, ["route", "del", "198.18.0.0/24", "dev",
                           "wg-exit0"])
        finally:
            client_exit.disable_exit(
                conf_path=os.path.join(CONF_DIR, "wg-exit0.conf"),
                server_ip=SERVER_IP, dns_ip=DNS_IP, run=t.run_cli)
    finally:
        teardown_mesh_lan(t)


# ---------------------------------------------------------------------------
# S4 rows 11-13: the serving node consumes exit_self.dataplane ITSELF
# (enable_exit_serving / disable_exit_serving / serve_status) while a wg0
# mesh is attached — exit serving is live end-to-end, with zero orphans.
# ---------------------------------------------------------------------------

SERVE_CONF_PATH = os.path.join(EXIT_CONF_DIR, "wg-exit0.conf")
UPLINK_IP = "10.99.91.1"
WHOAMI_PORT = 8100

# Answers with the PEER address it observed: NAT attribution without a
# counter on the contract's masquerade rule (the golden render is not
# ours to edit) — a served client's session must arrive SRC-NATed to the
# exit uplink, never with its tailnet source.
WHOAMI_SRC = (
    "import socket\n"
    "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    "s.bind(('0.0.0.0',%d)); s.listen(8)\n" % WHOAMI_PORT +
    "print('ready',flush=True)\n"
    "while True:\n"
    "    c,_=s.accept()\n"
    "    try: c.sendall(('%s\\n' % c.getpeername()[0]).encode())\n"
    "    except OSError: pass\n"
    "    c.close()\n"
)


def _main_routes(t):
    return _run(NET, ["route", "show", "table", "main"]).stdout or ""


def _rule_prefs(t):
    prefs = []
    for line in (_run(NET, ["rule", "show"]).stdout or "").splitlines():
        head = line.split(":", 1)[0].strip()
        if head.isdigit():
            prefs.append(int(head))
    return prefs


def _sysctl(ns, key):
    return (_run(ns, ["sysctl", "-e", "-n", key]).stdout or "").strip()


def _serve_rt_tables():
    # scratch copy: the rt_tables alias is host naming config, not
    # dataplane state — the rows must not scribble on the test HOST's
    # /etc/iproute2/rt_tables (the production applier uses that path).
    rt = os.path.join(SCRATCH, "rt_tables")
    try:
        shutil.copyfile("/etc/iproute2/rt_tables", rt)
    except OSError:
        with open(rt, "w") as f:
            f.write("0\tunspec\n254\tmain\n255\tlocal\n")
    return rt


def serve_exit_enable(t, *, extra_client=None, prior_sysctl_backup=None):
    """THE S4 apply path: the server-rendered contract, applied by the
    serving node through the production applier (no hand-rolled conf).
    ``extra_client=(pubkey, ip)`` models the contract GAINING a client
    (the D-2 main acceptance flow); ``prior_sysctl_backup`` is what the
    CLI carries from load_serve_state on a re-apply."""
    ips = [CLIENT_IP] + ([extra_client[1]] if extra_client else [])
    peers = [{"pubkey": t.client_pub, "client_ip": CLIENT_IP}]
    if extra_client:
        peers.append({"pubkey": extra_client[0],
                      "client_ip": extra_client[1]})
    dp = render_exit_dataplane(EXIT_IP, ips)
    return client_exit.enable_exit_serving(
        privkey=t.exit_priv, exit_ip=EXIT_IP,
        client_peers=peers,
        dataplane=dp, run=t.run_net,
        prior_sysctl_backup=prior_sysctl_backup,
        # S4-D-1: the serve conf MUST land under the harness isolation
        # dir (EXIT_CONF_DIR, removed post-run) — omitting conf_dir made
        # the applier write a PRIVATE-KEY-BEARING /etc/wireguard/wg-exit0.conf
        conf_dir=EXIT_CONF_DIR,
        nft_path=os.path.join(SCRATCH, "serve.nft"),
        ct_nft_path=os.path.join(SCRATCH, "serve-ct.nft"),
        rt_tables_path=_serve_rt_tables())


def ensure_serving_exit(t):
    """Idempotent across rows (standalone-runnable like ensure_exit_side):
    the exit node serves through the S4 applier. A manual S3 exit side
    from earlier rows comes DOWN first — the serve applier owns the
    interface, one wg-exit0, one truth."""
    if client_exit.serving_active(t.run_net):
        return None
    if _run(NET, ["link", "show", "wg-exit0"]).returncode == 0:
        r = client_exit.disable_exit_serving(run=t.run_net,
                                             conf_path=SERVE_CONF_PATH)
        assert r["ok"], r
    res = serve_exit_enable(t)
    assert res["ok"], res
    assert res["egress"] == "n1"
    return res


def test_11_serving_apply_coexists_with_mesh_main_untouched(topo):
    """S4 acceptance (a): wg0 mesh AND the consumed exit dataplane live on
    the same node — mesh wg0->wg0, mesh->LAN and LAN->WAN stay alive
    (row-10 forward-scope legs under a SERVED exit), the MAIN table is
    byte-identical (per-client /32s live ONLY in the dedicated exit/100
    table), and re-applying an unchanged contract is idempotent."""
    t = topo
    # Normalize BEFORE baselining main: an earlier row's manual S3 exit
    # side (wg-quick Table=auto) owns main-table routes that the serve
    # applier legitimately removes when it takes the interface over.
    # Those are harness state, not mesh state; the invariant under test
    # is "a SERVE apply never touches main", so main0 must capture the
    # state a serve apply starts from.
    if _run(NET, ["link", "show", "wg-exit0"]).returncode == 0:
        r0 = client_exit.disable_exit_serving(run=t.run_net,
                                              conf_path=SERVE_CONF_PATH)
        assert r0["ok"], r0
    build_mesh_and_lan(t)
    main0 = _main_routes(t)
    try:
        res = ensure_serving_exit(t)
        if res is None:
            res = serve_exit_enable(t)
            assert res["ok"], res
        st = client_exit.serve_status(run=t.run_net,
                                      conf_path=SERVE_CONF_PATH)
        assert st["serving_locally"], st
        assert st["rule_iif"] and st["rule_fwmark"], st
        assert st["nft_contract_table"] and st["nft_companion_table"], st
        assert st["table_routes"] == [CLIENT_IP], st
        assert st["listen_port"] == 51820, st
        assert _main_routes(t) == main0, "serve apply touched the MAIN table"
        fwd0 = _antispoof_counter()
        assert fwd0 is not None
        # the row-10 legs, now under a node that SERVES the exit itself
        assert _curl_retry(M1, MESH2_IP), "wg0->wg0 died under served exit"
        assert _curl_retry(M1, LAN_HOST), "mesh->LAN died under served exit"
        assert _curl_retry(LANN, INTERNET), "LAN->WAN died under served exit"
        assert _antispoof_counter() == fwd0, \
            "non-exit forwarding hit the exit-scope antispoof rule"
        # idempotent re-apply: replace, not add — exactly one /32 and one
        # rule per priority afterwards
        res2 = serve_exit_enable(t)
        assert res2["ok"], res2
        prefs = _rule_prefs(t)
        assert prefs.count(100) == 1 and prefs.count(101) == 1, prefs
        st2 = client_exit.serve_status(run=t.run_net,
                                       conf_path=SERVE_CONF_PATH)
        assert st2["table_routes"] == [CLIENT_IP], st2
        assert _main_routes(t) == main0
        assert _curl_retry(LANN, INTERNET), "forwarding died on re-apply"
    finally:
        teardown_mesh_lan(t)


def test_12_served_exit_egress_nat_antispoof_and_live_probe(topo):
    """S4 acceptance (b)+(d): the client-side S3-F2b live-egress probe
    SUCCEEDS against a REAL S4-served exit (loop closure pinned); the
    served session NATs through the exit uplink (the fake internet sees
    the UPLINK address, never the tailnet source) and replies route back
    via the fwmark/exit-100 path; a spoofed source entering wg-exit0 is
    attributed to the contract's antispoof drop."""
    t = topo
    ensure_serving_exit(t)
    who = subprocess.Popen(
        ["ip", "netns", "exec", INT, sys.executable, "-c", WHOAMI_SRC])
    try:
        assert _wait_port(INT, "127.0.0.1", WHOAMI_PORT), \
            "whoami sink did not start"
        fwd0 = _antispoof_counter()
        assert fwd0 is not None
        res = enable(t)
        assert res["ok"], res      # (d) live-egress probe vs REAL S4 exit
        t.enabled = True
        try:
            got = _run(CLI, ["route", "get", INTERNET], check=True).stdout
            assert "dev wg-exit0" in got, got
            # full round trip: forward via main default, REPLY via the
            # fwmark 0x1 -> table 100 return path (the S4 kernel pin)
            assert _curl_retry(CLI), \
                "exit-client session through the S4 exit dead"
            # --http0.9: the whoami sink answers with a RAW line, not
            # HTTP; curl >= 7.66 refuses HTTP/0.9 responses by default
            # and prints nothing (measured: seen == '' even though the
            # session round-trips fine).
            seen = _run(CLI, ["curl", "-s", "-m", "4", "--http0.9",
                              "http://%s:%d/" % (INTERNET,
                                                 WHOAMI_PORT)]).stdout
            seen = seen.strip()
            assert seen == UPLINK_IP, \
                "egress NOT NATed to the uplink (sink saw %r)" % seen
            assert _antispoof_counter() == fwd0, \
                "legit exit traffic hit the antispoof rule"
            # (b) spoofed-source attribution — the deliberate row-10
            # mechanism: open the peer's AllowedIPs for the spoof range
            # so WireGuard itself does not eat the packet before
            # netfilter, leaving the CONTRACT's drop rule as the only
            # thing between the forged source and the WAN.
            _run(NET, ["route", "add", "198.18.0.0/24", "dev",
                       "wg-exit0"], check=True)
            _run(CLI, ["route", "add", "%s/32" % SPOOF_TEST_DST, "dev",
                       "wg-exit0"], check=True)
            _run(NET, ["wg", "set", "wg-exit0", "peer", t.client_pub,
                       "allowed-ips",
                       "%s/32,198.18.0.0/24" % CLIENT_IP], check=True)
            try:
                before = _antispoof_counter()
                p = _run(CLI, [sys.executable, "-c", SPOOF_SRC_PY,
                               SPOOF_SRC_IP, SPOOF_TEST_DST, "5"])
                assert p.returncode == 0, p.stderr
                deadline = time.time() + 3
                while (time.time() < deadline
                       and _antispoof_counter() <= before):
                    time.sleep(0.2)
                after = _antispoof_counter()
                assert after > before, (
                    "spoofed source NOT attributed to the antispoof drop "
                    "under the S4 serve state (%r -> %r)"
                    % (before, after))
            finally:
                _run(CLI, ["route", "del", "%s/32" % SPOOF_TEST_DST,
                           "dev", "wg-exit0"])
                _run(NET, ["route", "del", "198.18.0.0/24", "dev",
                           "wg-exit0"])
        finally:
            client_exit.disable_exit(
                conf_path=os.path.join(CONF_DIR, "wg-exit0.conf"),
                server_ip=SERVER_IP, dns_ip=DNS_IP, run=t.run_cli)
    finally:
        if who.poll() is None:
            who.kill()


def test_13_serve_disable_zero_orphans_mesh_survives(topo):
    """S4 acceptance (c): serve-disable removes EVERYTHING the applier
    owns (interface, table-100 routes, both rules, both nft tables) and
    restores the global sysctls EXACTLY to the values captured before
    apply; the main table and the coexisting mesh are untouched; a second
    disable stays ok (safe after a crash)."""
    t = topo
    # fresh baseline regardless of earlier-row state (rows are ordered but
    # must each pin THEIR OWN acceptance edge from a known state)
    tear0 = client_exit.disable_exit_serving(run=t.run_net,
                                             conf_path=SERVE_CONF_PATH)
    assert tear0["ok"], tear0
    build_mesh_and_lan(t)
    # sentinel values: the teardown restore must land EXACTLY here — the
    # baseline is captured AFTER mesh bring-up because the kernel itself
    # moves conf/all values when interfaces come up (a link-up forces
    # conf.all.send_redirects=0, measured on this kernel), and the
    # applier's contract is "restore what APPLY saw", not history from
    # before unrelated harness bring-up.
    _run(NET, ["sysctl", "-qw", "net.ipv4.conf.all.send_redirects=1"],
         check=True)
    red0 = _sysctl(NET, "net.ipv4.conf.all.send_redirects")
    fwd0 = _sysctl(NET, "net.ipv4.ip_forward")
    main0 = _main_routes(t)
    try:
        res = serve_exit_enable(t)
        assert res["ok"], res
        assert res["sysctl_backup"] is not None
        assert _sysctl(NET, "net.ipv4.conf.all.send_redirects") == "0"
        assert client_exit.serving_active(t.run_net)
        assert _curl_retry(M1, MESH2_IP), "mesh died under the served exit"

        tear = client_exit.disable_exit_serving(
            run=t.run_net, conf_path=SERVE_CONF_PATH,
            sysctl_backup=res["sysctl_backup"])

        assert tear["ok"], tear
        # ZERO orphans: every applier-owned object is gone...
        assert _run(NET, ["link", "show", "wg-exit0"]).returncode != 0
        assert _gj(NET, "route", "show", "table",
                   str(client_exit.SERVE_RT_TABLE)) == []
        prefs = _rule_prefs(t)
        assert 100 not in prefs and 101 not in prefs, prefs
        for tbl in (client_exit.NFT_TABLE, client_exit.SERVE_CT_TABLE):
            assert _run(NET, ["nft", "list", "table", "inet",
                              tbl]).returncode != 0, tbl
        assert not client_exit.serving_active(t.run_net)
        # S4-D-3: zero KEY-BEARING orphans — the conf itself and any
        # .sync copy must not outlive teardown
        assert not os.path.exists(SERVE_CONF_PATH)
        assert not os.path.exists(SERVE_CONF_PATH + ".sync")
        # ... sysctls restored EXACTLY ...
        assert _sysctl(NET, "net.ipv4.conf.all.send_redirects") == red0
        assert _sysctl(NET, "net.ipv4.ip_forward") == fwd0
        # ... the main table never moved, and the mesh never noticed
        assert _main_routes(t) == main0, "teardown touched the MAIN table"
        assert _curl_retry(M1, MESH2_IP), "mesh died on serve teardown"
        assert _curl_retry(LANN, INTERNET), "LAN->WAN died on teardown"
        # teardown after everything is already gone: still ok, idempotent
        tear2 = client_exit.disable_exit_serving(run=t.run_net,
                                                 conf_path=SERVE_CONF_PATH)
        assert tear2["ok"], tear2
    finally:
        teardown_mesh_lan(t)


def test_14_reapply_lifecycle_disable_restores_pre_enable_sysctls(topo):
    """S4-D-2 acceptance (reviewer blind spot closed): the FULL re-apply
    lifecycle enable -> contract-GAINS-A-CLIENT re-apply -> disable
    restores the global sysctls to the EXACT pre-enable values. Without
    the poisoning guard the re-apply banks its own ip_forward=1 /
    send_redirects=0 as the 'prior' values and disable leaves them
    PERMANENTLY. Zero key-bearing orphans (.conf/.sync) after teardown."""
    t = topo
    # normalize first (standalone-runnable, own known starting state)
    tear0 = client_exit.disable_exit_serving(run=t.run_net,
                                             conf_path=SERVE_CONF_PATH)
    assert tear0["ok"], tear0
    build_mesh_and_lan(t)
    # sentinel baseline AFTER mesh bring-up (same reasoning as row 13:
    # a link-up moves conf.all.send_redirects; the restore must land on
    # what APPLY saw)
    _run(NET, ["sysctl", "-qw", "net.ipv4.conf.all.send_redirects=1"],
         check=True)
    red0 = _sysctl(NET, "net.ipv4.conf.all.send_redirects")
    fwd0 = _sysctl(NET, "net.ipv4.ip_forward")
    assert red0 == "1"
    try:
        res1 = serve_exit_enable(t)
        assert res1["ok"], res1
        assert _sysctl(NET, "net.ipv4.ip_forward") == "1"
        assert _sysctl(NET, "net.ipv4.conf.all.send_redirects") == "0"

        # THE main acceptance flow: the contract gains a client. The CLI
        # re-applies carrying the PERSISTED backup from load_serve_state.
        extra = (base64.b64encode(bytes(range(32))).decode(),
                 "100.64.71.77")
        res2 = serve_exit_enable(t, extra_client=extra,
                                 prior_sysctl_backup=res1["sysctl_backup"])
        assert res2["ok"], res2
        # the re-apply must NOT poison what it hands to persistence
        assert res2["sysctl_backup"] == res1["sysctl_backup"]
        assert _sysctl(NET, "net.ipv4.ip_forward") == "1"  # still serving

        tear = client_exit.disable_exit_serving(
            run=t.run_net, conf_path=SERVE_CONF_PATH,
            sysctl_backup=res2["sysctl_backup"])
        assert tear["ok"], tear
        # EXACT pre-enable values (the D-2 symptom: 1/0 forever) ...
        assert _sysctl(NET, "net.ipv4.ip_forward") == fwd0
        assert _sysctl(NET, "net.ipv4.conf.all.send_redirects") == red0
        # ... and zero key-bearing orphans in the conf dir (S4-D-3)
        assert not [f for f in os.listdir(EXIT_CONF_DIR)
                    if f.startswith("wg-exit0")]
    finally:
        teardown_mesh_lan(t)
