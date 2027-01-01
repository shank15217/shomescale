"""P4 (t_d5c2e80d) L1: the reserved Quad100 address NEVER leaves the host.

Real netns + WireGuard-kmod + nftables proof, hostile by construction:
BOTH devices route the whole mesh block 100.64.0.0/24 (which *contains*
the reserved .100) out via wg0 — exactly the condition that would make a
reserved address a self-inflicted leak. The defence is the kernel LOCAL
route created by ``ip addr add 100.64.0.100/32 dev lo`` (table ``local``
is consulted before ``main``), placed by the real ``client_stub.place()``.

Topology (underlay 172.16.99.0/24):

    [q100a 100.64.0.11] == wg0 == [q100b 100.64.0.12]

Covers the two counter-based acceptance lines verbatim:
  * nft counter snapshot inside the netns proves ZERO packets for
    100.64.0.100 egress wg0 while real traffic to the address flows
    (positive-control counter on lo proves the method sees packets);
  * a second shomescale device cannot reach the first device's stub:
    its own local route absorbs the attempt (ECONNREFUSED locally, zero
    wg0 egress on B, zero wg0 ingress on A), with a working mesh link as
    positive control. A hostile row (B without placement) MEASURES what
    the control plane must keep excluded and records it in the log.

SKIP-guarded exactly like tests/test_netns_s2.py: root + ip/nft/wg +
SHOMESCALE_NETNS_TESTS=1.
"""

import os
import re
import shutil
import signal
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
import client_stub

pytestmark = [
    pytest.mark.netns,
    pytest.mark.skipif(
    not (os.geteuid() == 0
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"
         and shutil.which("ip") and shutil.which("nft")
         and shutil.which("wg")),
    reason="needs root + ip/nft/wg + SHOMESCALE_NETNS_TESTS=1"
    )
]

A, B = "q100a", "q100b"
STUB = shared.STUB_ADDRESS          # 100.64.0.100
MESH_A, MESH_B = "100.64.0.11", "100.64.0.12"
UNDERLAY = ("172.16.99.1/24", "172.16.99.2/24")


def run(ns, argv, check=False):
    """Real runner inside a netns: bare ip-subcommands normalise to
    [\"ip\", ...] exactly like tests/test_netns_s2.py's contract."""
    argv = [str(a) for a in argv]
    if argv and argv[0] in ("link", "addr", "route", "rule", "-j", "sysctl"):
        argv = ["ip"] + argv
    proc = subprocess.run(["ip", "netns", "exec", ns] + argv,
                          capture_output=True, text=True)
    out = proc.stdout + proc.stderr
    if check and proc.returncode != 0:
        raise RuntimeError("%s in %s: %s" % (argv, ns, out.strip()))
    return proc.returncode, out


def wggen(ns):
    priv = run(ns, ["wg", "genkey"], check=True)[1].strip()
    pub = subprocess.run(["ip", "netns", "exec", ns, "wg", "pubkey"],
                         input=priv.encode(), capture_output=True,
                         check=True).stdout.decode().strip()
    return priv, pub


def nft_setup(ns):
    """Deterministic counters: wg0-egress / wg0-ingress / lo-absorb for
    the reserved address (and nothing else)."""
    script = (
        "table inet q100 {\n"
        "  chain qegress {\n"
        "    type filter hook output priority 0; policy accept;\n"
        "    ip daddr %s oifname \"wg0\" counter\n" % STUB
        + "    ip daddr %s oifname \"lo\" counter\n" % STUB
        + "  }\n"
        "  chain qingress {\n"
        "    type filter hook input priority 0; policy accept;\n"
        "    iifname \"wg0\" ip daddr %s counter\n" % STUB
        + "  }\n}\n"
    )
    proc = subprocess.run(["ip", "netns", "exec", ns, "nft", "-f", "-"],
                          input=script, capture_output=True, text=True,
                          check=True)
    assert proc.returncode == 0, proc.stderr


def counters(ns):
    """(wg0_egress, lo_absorbed, wg0_ingress) packet counts for .100."""
    out = run(ns, ["nft", "list", "table", "inet", "q100"], check=True)[1]
    egress = absorbed = ingress = 0
    for line in out.splitlines():
        if "counter packets" not in line:
            continue
        n = int(re.search(r"counter packets (\d+)", line).group(1))
        if "iifname \"wg0\"" in line:
            ingress = n
        elif "oifname \"wg0\"" in line:
            egress = n
        elif "oifname \"lo\"" in line:
            absorbed = n
    return egress, absorbed, ingress


def poke_stub(ns, times=8):
    """Real traffic to the reserved address: TCP connect attempts (port
    closed -> RST, packet still traverses the output hooks) plus ICMP."""
    code = (
        "import socket,sys\n"
        "for i in range(int(sys.argv[1])):\n"
        "    s=socket.socket(); s.settimeout(1.0)\n"
        "    try: s.connect(('%s',9993))\n"
        "    except Exception: pass\n"
        "    s.close()\n" % STUB
    )
    run(ns, [sys.executable, "-c", code, times], check=True)
    run(ns, ["ping", "-c", "3", "-W", "1", STUB])


class Topo:
    pass


@pytest.fixture(scope="module")
def topo():
    subprocess.run(["modprobe", "wireguard"], capture_output=True)
    t = Topo()
    for n in (A, B):
        r = subprocess.run(["ip", "netns", "add", n],
                           capture_output=True, text=True)
        assert r.returncode == 0 or "exists" in r.stderr
        # Fresh netns: lo is DOWN by default — LOCAL delivery to a
        # /32 on lo needs it up (output hook alone lies).
        run(n, ["link", "set", "lo", "up"], check=True)
    try:
        run(A, ["link", "add", "a0", "type", "veth", "peer", "name", "b0"])
        run(A, ["link", "set", "b0", "netns", B])
        run(A, ["addr", "add", UNDERLAY[0], "dev", "a0"], check=True)
        run(A, ["link", "set", "a0", "up"], check=True)
        run(B, ["addr", "add", UNDERLAY[1], "dev", "b0"], check=True)
        run(B, ["link", "set", "b0", "up"], check=True)
        for ns, mesh_ip, port, _peer_underlay, _peer_port in (
                (A, MESH_A, 51821, UNDERLAY[1].split("/")[0], 51822),
                (B, MESH_B, 51822, UNDERLAY[0].split("/")[0], 51821)):
            run(ns, ["link", "add", "wg0", "type", "wireguard"], check=True)
            priv, pub = wggen(ns)
            subprocess.run(
                ["ip", "netns", "exec", ns, "bash", "-c",
                 "wg set wg0 private-key <(echo %s) listen-port %d"
                 % (priv, port)], check=True, capture_output=True)
            run(ns, ["addr", "add", "%s/24" % mesh_ip, "dev", "wg0"],
                check=True)
            run(ns, ["link", "set", "wg0", "up"], check=True)
            t.__dict__.setdefault("pubs", {})[ns] = pub
        for ns, peer_ns, peer_underlay, peer_port in (
                (A, B, UNDERLAY[1].split("/")[0], 51822),
                (B, A, UNDERLAY[0].split("/")[0], 51821)):
            run(ns, ["bash", "-c",
                     "wg set wg0 peer %s endpoint %s:%d allowed-ips 100.64.0.0/24"
                     % (t.pubs[peer_ns], peer_underlay, peer_port)],
                check=True)
        nft_setup(A)
        nft_setup(B)
        # Positive control: the mesh works before we assert any zero.
        rc, out = run(A, ["ping", "-c", "2", "-W", "2", MESH_B])
        assert rc == 0, "wg0 mesh never came up: %s" % out
        yield t
    finally:
        for n in (A, B):
            subprocess.run(["ip", "netns", "del", n], capture_output=True)


def test_hostile_condition_main_routes_block_via_wg0(topo):
    """The whole /24 INCLUDING .100 routes via wg0 in main — the local
    route created by OUR production placement path must still win
    (precondition for every zero below)."""
    res = client_stub.place(runner=lambda argv: run(A, argv),
                            state_path="/tmp/q100_state_a.json")
    assert res.get("ok"), res
    assert client_stub.is_placed(runner=lambda argv: run(A, argv))
    # Pitfall: `ip route show main` is a SYNTAX ERROR ("any valid prefix
    # is expected rather than \"main\""); the table selector needs the
    # `table` keyword: `ip route show table main`.
    rc, out = run(A, ["route", "show", "table", "main"])
    assert "100.64.0.0/24 dev wg0" in out, out
    rc, out = run(A, ["ip", "route", "get", STUB])
    # Pitfall: this iproute2 prints the local-table answer as
    # "local <addr> dev lo ... cache <local>" — the literal string
    # "table local" only appears on some versions. Accept either form.
    assert "dev lo" in out and ("table local" in out or "cache <local>" in out \
                                or out.startswith("local ")), out


def test_no_packet_for_reserved_address_egresses_wg0(topo):
    client_stub.place(runner=lambda argv: run(A, argv),
                      state_path="/tmp/q100_state_a.json")
    before = counters(A)
    poke_stub(A)
    time.sleep(0.3)
    after = counters(A)
    assert after[0] - before[0] == 0, \
        "%d packet(s) for %s EGRESSSED wg0 (must be zero)" % (
            after[0] - before[0], STUB)
    assert after[1] - before[1] > 0, \
        "positive control: no packet for %s seen on lo at all — the poke " \
        "never ran, the zero above proves nothing" % STUB


def test_second_device_cannot_reach_first_devices_stub(topo):
    # Vendor reality: EVERY device places the address, so every device's
    # own local route absorbs its attempts. B places, then dials .100 —
    # where A has a live listener but B does not.
    res = client_stub.place(runner=lambda argv: run(B, argv),
                            state_path="/tmp/q100_state_b.json")
    assert res.get("ok"), res
    # A serves on its stub address (listener on .100 proves 'not reaching'
    # is about routing, not about an empty port) AND on its real mesh
    # address — one listener on all of A's addresses, so the positive
    # control below that dials MESH_A actually has a socket to hit.
    # Pitfalls: ThreadingHTTPServer lives in http.server, NOT socketserver;
    # terminate() of `ip netns exec` may leave the python grandchild, so
    # the server records its own pid (mount ns is shared — netns exec
    # switches NET only) and we signal it directly (bulk process-name
    # sweepers are banned repo-wide by the G5 gate).
    try:
        os.remove("/tmp/q100_srv.pid")
    except OSError:
        pass
    srv = subprocess.Popen(
        ["ip", "netns", "exec", A, sys.executable, "-c",
         "import os,http.server as h;"
         "open('/tmp/q100_srv.pid','w').write(str(os.getpid()));"
         "srv=h.ThreadingHTTPServer(('',9994),h.SimpleHTTPRequestHandler);"
         "srv.serve_forever()"])
    time.sleep(0.8)
    try:
        before_a, before_b = counters(A), counters(B)
        code, out = run(B, [sys.executable, "-c",
                            "import socket\n"
                            "s=socket.socket(); s.settimeout(2)\n"
                            "try:\n"
                            "    s.connect(('%s',9994))\n"
                            "    print('REACHED')\n"
                            "except ConnectionRefusedError:\n"
                            "    print('REFUSED_LOCAL')\n"
                            "except Exception as e:\n"
                            "    print('ERR', e)\n" % STUB])
        assert code == 0, out
        assert "REFUSED_LOCAL" in out, \
            "B's attempt to %s must die on B's own local route, got: %s\n%s" \
            % (STUB, out, run(B, ["ip", "route", "get", STUB])[1])
        time.sleep(0.3)
        after_a, after_b = counters(A), counters(B)
        assert after_b[0] - before_b[0] == 0, "B leaked toward wg0"
        assert after_a[2] - before_a[2] == 0, \
            "A received %d packet(s) for %s from wg0" % (
                after_a[2] - before_a[2], STUB)
        # Positive control: the same B reaches A's REAL mesh address.
        code, out = run(B, [sys.executable, "-c",
                            "import urllib.request as u;"
                            "print(u.urlopen('http://%s:9994/' ,timeout=3)"
                            ".status)" % MESH_A])
        assert code == 0 and "200" in out, \
            "mesh link dead — the negative above would be vacuous: %s" % out
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        try:
            with open("/tmp/q100_srv.pid") as f:
                os.kill(int(f.read().strip()), signal.SIGTERM)
        except (OSError, ValueError):
            pass


def test_hostile_peer_without_placement_is_measured(topo):
    """Honesty row (not an L1 criterion): a SECOND device that is NOT a
    shomescale device (no local placement) routes .100 via wg0 and its
    packets DO arrive at A's wg0 — containment for that case comes from
    the allocator register excluding the address from every peer view
    (S6b), not from the kernel. We log the measured ingress so the docs
    statement is evidence-backed either way."""
    run(B, ["ip", "addr", "del", "%s/32" % STUB, "dev", "lo"])  # un-place B
    before_a = counters(A)
    code, out = run(B, [sys.executable, "-c",
                        "import socket\n"
                        "s=socket.socket(); s.settimeout(2)\n"
                        "try:\n"
                        "    s.connect(('%s',9993))\n"
                        "    print('REACHED')\n"
                        "except Exception as e:\n"
                        "    print('ERR', e)\n" % STUB], check=False)
    time.sleep(0.3)
    after_a = counters(A)
    arrived = after_a[2] - before_a[2]
    print("hostile-row ingress on A for %s: %d packet(s); B outcome: %s"
          % (STUB, arrived, out.strip()))
    assert arrived >= 0  # measurement row: recorded, asserted in docs
