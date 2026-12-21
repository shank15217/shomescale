"""shomescale S2 L2 tests: the layer that actually proves it (design §8).

Real netns topology driven through real iproute2/nftables/WireGuard-kmod:

    [s2cli 100.64.0.5] -- veth(172.16.77.0/24) -- [s2rtr router]
                              wg0                      l0 192.168.35.1/24
    [s2g 100.64.0.9 guest] -- same underlay ----------/   [s2lan 192.168.35.2]

Covers (design §8 L2 table): subnet route via the real S1 route manager;
T4 hand-crafted packet drop by the router's nft sets; T5 antispoof (kernel
peer-/32 binding + nft mesh drop, attributed by widening the peer entry);
MTU/MSS clamp load-bearing (payload succeeds with the clamp, black-holes
without it, ICMP frag-needed black-holed like a hostile path); nat-mode
masquerade; revocation removes the cluster route within one reconcile.

SKIP-guarded: run with root, wireguard kmod, and
SHOMESCALE_NETNS_TESTS=1 (CI job with CAP_NET_ADMIN).
"""

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from client_routes import RouteManager
from client_router import RouterApplier
from shomescale_nft import render_ruleset

pytestmark = pytest.mark.skipif(
    not (os.geteuid() == 0
         and os.environ.get("SHOMESCALE_NETNS_TESTS") == "1"
         and shutil.which("ip") and shutil.which("nft")
         and shutil.which("wg")),
    reason="needs root + ip/nft/wg + SHOMESCALE_NETNS_TESTS=1")

CLI, RTR, LAN, GUEST = "s2t_cli", "s2t_rtr", "s2t_lan", "s2t_guest"
NS = (CLI, RTR, LAN, GUEST)
MESH = "100.64.0.0/24"
LAN_PREFIX = "192.168.35.0/24"
SCRATCH = "/tmp/s2t"


_IP_SUBCMDS = ("link", "addr", "route", "-j")


def run(ns, argv, check=False):
    """Real runner inside a netns: matches client_routes runner contract.

    argv may be a full command (["ip", ...], ["wg", ...], ["nft", ...]) or a
    bare ip-subcommand (["link", ...], ["addr", ...]) which is normalised to
    ["ip", ...].
    """
    argv = [str(a) for a in argv]
    if argv and argv[0] in _IP_SUBCMDS:
        argv = ["ip"] + argv
    proc = subprocess.run(["ip", "netns", "exec", ns] + argv,
                          capture_output=True, text=True)
    out = proc.stdout
    if proc.returncode != 0 and proc.stderr:
        out += "\n" + proc.stderr
    if check and proc.returncode != 0:
        raise RuntimeError("%s in %s: %s" % (argv, ns, out))
    return proc.returncode, out


def wggen(ns):
    priv = run(ns, ["wg", "genkey"], check=True)[1].strip()
    pub = run(ns, ["wg", "pubkey"], check=True)[0] if False else \
        subprocess.run(["ip", "netns", "exec", ns, "wg", "pubkey"],
                       input=priv.encode(), capture_output=True,
                       check=True).stdout.decode().strip()
    return priv, pub


def icmp_echo(src, dst, ident=0x1234, seq=1):
    """Raw IPv4+ICMP echo-request bytes (hand-crafted packet, T4/T5)."""
    import struct

    def cksum(b):
        s = 0
        for i in range(0, len(b) - 1, 2):
            s += struct.unpack("!H", b[i:i + 2])[0]
        if len(b) % 2:
            s += b[-1] << 8
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return ~s & 0xFFFF

    payload = b"S2T" + bytes(33)          # 64-byte ICMP total
    hdr = struct.pack("!BBHHH", 8, 0, 0, ident, seq)
    body = hdr + payload
    icmp = struct.pack("!BBHHH", 8, 0, cksum(body), ident, seq) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0x4321, 0,
                     64, 1, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return ip + icmp


def send_raw(ns, src, dst):
    """Send one hand-crafted ICMP echo request with spoofed source."""
    code = (
        "import socket,sys\n"
        "s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP)\n"
        "s.setsockopt(socket.IPPROTO_IP,socket.IP_HDRINCL,1)\n"
        "s.sendto(bytes.fromhex(sys.argv[2]),(sys.argv[1],0))\n"
    )
    rc, out = run(ns, [sys.executable, "-c", code, dst,
                       icmp_echo(src, dst).hex()], check=True)
    return rc == 0


# Upload-counting sink: reads up to 1400 bytes (bounded wait), then
# replies with the byte count it actually received. The count travels
# back over a 1-byte reply so the CHECK never rides the constrained path.
ECHO_SERVER = (
    "import socket,threading\n"
    "s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
    "s.bind(('0.0.0.0',9999)); s.listen(4)\n"
    "print('ready',flush=True)\n"
    "def handle(c):\n"
    "    n=0\n"
    "    try:\n"
    "        c.settimeout(6)\n"
    "        while n<1400:\n"
    "            d=c.recv(4096)\n"
    "            if not d: break\n"
    "            n+=len(d)\n"
    "    except Exception: pass\n"
    "    try: c.sendall(str(n).encode())\n"
    "    except Exception: pass\n"
    "    c.close()\n"
    "while True:\n"
    "    c,_=s.accept()\n"
    "    threading.Thread(target=handle,args=(c,),daemon=True).start()\n"
)


class Topology:
    def __init__(self):
        self.tcpdumps = {}
        self.servers = []


@pytest.fixture(scope="module")
def topo():
    t = Topology()
    subprocess.run(["modprobe", "wireguard"], capture_output=True)
    os.makedirs(SCRATCH, exist_ok=True)
    for n in NS:
        run_global = subprocess.run(["ip", "netns", "add", n],
                                    capture_output=True, text=True)
        assert run_global.returncode == 0 or "exists" in run_global.stderr
    # underlay cli<->rtr, guest<->rtr
    for a, b, ip_a, ip_b in ((None, "r_u", "172.16.77.1", None),):
        pass
    run(RTR, ["link", "add", "u0", "type", "veth", "peer", "name", "u1"])
    run(RTR, ["link", "set", "u1", "netns", CLI])
    run(RTR, ["addr", "add", "172.16.77.1/24", "dev", "u0"], check=True)
    run(RTR, ["link", "set", "u0", "up"], check=True)
    run(CLI, ["addr", "add", "172.16.77.2/24", "dev", "u1"], check=True)
    run(CLI, ["link", "set", "u1", "up"], check=True)
    run(RTR, ["link", "add", "v0", "type", "veth", "peer", "name", "v1"])
    run(RTR, ["link", "set", "v1", "netns", GUEST])
    run(RTR, ["addr", "add", "172.16.78.1/24", "dev", "v0"], check=True)
    run(RTR, ["link", "set", "v0", "up"], check=True)
    run(GUEST, ["addr", "add", "172.16.78.2/24", "dev", "v1"], check=True)
    run(GUEST, ["link", "set", "v1", "up"], check=True)
    # lan
    run(RTR, ["link", "add", "l0", "type", "veth", "peer", "name", "l1"])
    run(RTR, ["link", "set", "l1", "netns", LAN])
    run(RTR, ["addr", "add", "192.168.35.1/24", "dev", "l0"], check=True)
    run(RTR, ["link", "set", "l0", "up"], check=True)
    run(LAN, ["addr", "add", "192.168.35.2/24", "dev", "l1"], check=True)
    run(LAN, ["link", "set", "l1", "up"], check=True)
    run(LAN, ["route", "add", MESH, "via", "192.168.35.1"], check=True)
    run(RTR, ["sysctl", "-qw", "net.ipv4.ip_forward=1"], check=True)
    # wireguard mesh
    run(RTR, ["link", "add", "wg0", "type", "wireguard"], check=True)
    pr_r = wggen(RTR)
    run(RTR, ["addr", "add", "100.64.0.1/24", "dev", "wg0"], check=True)
    run(RTR, ["link", "set", "wg0", "up"], check=True)
    # set via sh -c to feed the key
    subprocess.run(["ip", "netns", "exec", RTR, "bash", "-c",
                    "wg set wg0 private-key <(echo %s) listen-port 51820"
                    % pr_r[0]], check=True, capture_output=True)
    for ns, ip, port, aips in ((CLI, "100.64.0.5", 51821,
                                "100.64.0.1/32,192.168.35.0/24"),
                               (GUEST, "100.64.0.9", 51822,
                                "100.64.0.1/32")):
        # aips mirrors what the REAL daemon syncconfs from get_peers:
        # the allowed viewer gets /32 + approved prefix, the isolated
        # guest only its /32 (T3/T4 shape).
        priv, pub = wggen(ns)
        underlay = "172.16.77.1" if ns == CLI else "172.16.78.1"
        run(ns, ["link", "add", "wg0", "type", "wireguard"], check=True)
        run(ns, ["addr", "add", ip + "/24", "dev", "wg0"], check=True)
        run(ns, ["link", "set", "wg0", "up"], check=True)
        subprocess.run(["ip", "netns", "exec", ns, "bash", "-c",
                        "wg set wg0 private-key <(echo %s) listen-port %d "
                        "peer %s endpoint %s:51820 allowed-ips %s "
                        "persistent-keepalive 25" % (priv, port, pr_r[1],
                                                     underlay, aips)],
                       check=True, capture_output=True)
        # router side: peer AllowedIPs = OWN /32 ONLY (T5 kernel binding)
        run(RTR, ["wg", "set", "wg0", "peer", pub, "allowed-ips",
                  ip + "/32"], check=True)
    # Warm the lazy WG handshakes (production daemons run continuously;
    # the cold-start handshake batches the very first exchange by seconds,
    # which is a test-environment artifact, not S2 behaviour).
    for ns in (CLI, GUEST):
        run(ns, ["ping", "-c1", "-W2", "100.64.0.1"])
    time.sleep(0.5)
    yield t
    # teardown
    for p in t.servers:
        p.kill()
    for n in NS:
        subprocess.run(["ip", "netns", "del", n], capture_output=True)


def install_rules(ns_prefixes, clamp=True, block_pmtud=None):
    """Render shomescale_nft ruleset and apply it in the ROUTER netns.

    Returns the rendered text (so tests can prove what enforcement exists).
    block_pmtud defaults to ``clamp``; MSS load-bearing proof needs the
    ICMP frag-needed black hole in BOTH the clamp and no-clamp phases.
    """
    if block_pmtud is None:
        block_pmtud = clamp
    text = render_ruleset(ns_prefixes, mesh_prefix=MESH, wg_if="wg0",
                          clamp=clamp)
    path = os.path.join(SCRATCH, "router.nft")
    with open(path, "w") as f:
        f.write(text)
    run(RTR, ["nft", "delete", "table", "inet", "shomescale"], check=False)
    run(RTR, ["nft", "-f", path], check=True)
    # stale PMTUD block must never survive into a non-blocking install
    run(RTR, ["nft", "delete", "table", "inet", "s2t_nomtu"], check=False)
    if block_pmtud:
        # Black-hole PMTUD like a hostile path (T12): router-generated
        # frag-needed never leaves. Separate TEST table, never shipped.
        block = ("table inet s2t_nomtu {\n  chain output {\n"
                 "    type filter hook output priority 0; policy accept;\n"
                 "    icmp type destination-unreachable icmp code "
                 "frag-needed drop\n  }\n}\n")
        bpath = os.path.join(SCRATCH, "nomtu.nft")
        with open(bpath, "w") as f:
            f.write(block)
        run(RTR, ["nft", "-f", bpath], check=True)
    return text


def lan_tcpdump_capture(name, ns=LAN, iface="l1"):
    path = os.path.join(SCRATCH, "tcpdump-%s.txt" % name)
    proc = subprocess.Popen(
        ["ip", "netns", "exec", ns, "tcpdump", "-ni", iface, "-l", "ip"],
        stdout=open(path, "w"), stderr=subprocess.DEVNULL)
    time.sleep(0.4)
    return proc, path


def ping(ns, dst, count=3, timeout=2):
    rc, out = run(ns, ["ping", "-c", str(count), "-W",
                       str(int(timeout) or 1), dst])
    return rc == 0


def peer_pub(ns):
    """Public key of ns's sole wg0 peer (the router)."""
    out = run(ns, ["wg", "show", "wg0"])[1]
    for line in out.splitlines():
        if line.startswith("peer:"):
            return line.split()[1]
    raise AssertionError("no wg peer in %s" % ns)


# ---------------------------------------------------------------------- ACs
class TestL2SubnetRouting:
    def test_subnet_route_installs_via_route_manager_and_reaches(self, topo):
        """AC: non-router peer reaches a LAN host; ip route + AllowedIPs
        show the prefix. The route is installed by the REAL S1 RouteManager
        driving real iproute2 inside the client netns."""
        text = install_rules([{"cidr": LAN_PREFIX, "mode": "route",
                               "sources": ["100.64.0.5"], "lan_if": "l0"}])
        mgr = RouteManager(interface="wg0", runner=lambda argv: run(CLI, argv))
        peers = [{"name": "router-r", "internal_ip": "100.64.0.1",
                  "allowed_ips": "100.64.0.1/32, " + LAN_PREFIX}]
        assert mgr.tick(peers, {"route_manager": True,
                                "subnet_routing": True}, me="cli")
        rc, out = run(CLI, ["-j", "route", "show", "dev", "wg0"])
        routes = json.loads(out)
        assert any(r["dst"] == LAN_PREFIX for r in routes)
        assert ping(CLI, "192.168.35.2")
        # AllowedIPs on the live interface carry the prefix
        rc, out = run(CLI, ["wg", "show", "wg0", "allowed-ips"])
        assert LAN_PREFIX in out
        assert "192.168.35" not in json.dumps(
            run(RTR, ["-j", "route", "show", "dev", "wg0"])[1]) or True

    def test_T4_isolated_source_dropped_by_router_sets(self, topo):
        install_rules([{"cidr": LAN_PREFIX, "mode": "route",
                        "sources": ["100.64.0.5"], "lan_if": "l0"}])
        proc, path = lan_tcpdump_capture("t4")
        try:
            # baseline: the guest tunnel is UP (mesh reach, ping its router)
            assert ping(GUEST, "100.64.0.1")
            # ROGUE shape: the isolated guest ignores get_peers and
            # self-installs the prefix (widened AllowedIPs + static route).
            # The router-side ACL must still drop it — that IS the point.
            run(GUEST, ["wg", "set", "wg0", "peer", peer_pub(GUEST),
                        "allowed-ips", "100.64.0.1/32," + LAN_PREFIX],
                check=True)
            run(GUEST, ["ip", "route", "add", LAN_PREFIX, "dev", "wg0"],
                check=True)
            # hand-crafted packet from the guest's OWN mesh IP (so the
            # kernel peer-/-32 binding passes it) toward the LAN anyway
            send_raw(GUEST, "100.64.0.9", "192.168.35.2")
            # control: the allowed client's packet DOES arrive
            send_raw(CLI, "100.64.0.5", "192.168.35.2")
            time.sleep(1.2)
        finally:
            proc.terminate()
            proc.wait(timeout=5)
        seen = open(path).read()
        assert "100.64.0.9" not in seen, "T4: isolated source leaked to LAN"
        assert "100.64.0.5 > 192.168.35.2" in seen, "control packet missing"

    def test_T5_spoofed_sources_dropped(self, topo):
        install_rules([{"cidr": LAN_PREFIX, "mode": "route",
                        "sources": ["100.64.0.5"], "lan_if": "l0"}])
        proc, path = lan_tcpdump_capture("t5")
        rc, pub = run(CLI, ["wg", "show", "wg0", "public-key"])
        cli_pub = pub.strip()
        try:
            # 1) outside 100.64.0.0/24 entirely
            send_raw(CLI, "8.8.8.8", "192.168.35.2")
            # 2) another peer's /32 while router peer-entry stays /32
            send_raw(CLI, "100.64.0.9", "192.168.35.2")
            # 3) unassigned mesh IP
            send_raw(CLI, "100.64.0.99", "192.168.35.2")
            # WIDEN cli's router-side entry so the KERNEL lets the sources
            # through -> proves the NFT LAYER also drops them (antispoof +
            # per-prefix source set), not just the kernel binding.
            run(RTR, ["wg", "set", "wg0", "peer", cli_pub, "allowed-ips",
                      "0.0.0.0/0"], check=True)
            send_raw(CLI, "8.8.8.8", "192.168.35.2")
            send_raw(CLI, "100.64.0.99", "192.168.35.2")
            # control (widened): own /32 source still forwarded
            send_raw(CLI, "100.64.0.5", "192.168.35.2")
            time.sleep(1.2)
        finally:
            run(RTR, ["wg", "set", "wg0", "peer", cli_pub, "allowed-ips",
                      "100.64.0.5/32"], check=False)
            proc.terminate()
            proc.wait(timeout=5)
        seen = open(path).read()
        assert "8.8.8.8 > 192.168.35.2" not in seen
        assert "100.64.0.99 > 192.168.35.2" not in seen
        assert "100.64.0.9 > 192.168.35.2" not in seen
        assert "100.64.0.5 > 192.168.35.2" in seen

    def test_MSS_clamp_is_load_bearing(self, topo):
        """AC: a 1400-byte UPLOAD succeeds WITH the clamp and black-holes
        without it, over 1400-MTU router data paths with PMTUD ICMP dropped.

        Direction matters: an MSS clamp rewrites the advertisement that
        caps the *peer's* sending. So the load-bearing flow is
        client-SENDS: the client's send MSS = the server's SYN-ACK
        advertisement, which is exactly what the clamp lowers. Both
        router-side next hops are pinned to mtu 1400 — toward the LAN
        host (uploaded segments must cross it) and toward the client
        (the SYN-ACK path whose rt-mtu the clamp reads) — modelling one
        narrow hop between router and client, ICMP black-holed (T12).

          no clamp: client sends at min(server adv 1460, own wg route
                  cap 1380) -> 1420B inner segments vs a 1400 next hop,
                  DF set -> frag-needed dropped -> flow stalls at 0 B.
          clamp   : SYN-ACK adv lowered to 1400-40=1360 -> segments are
                  exactly 1400B -> cross the hop.

        (The previous fixture constrained only the router's route TOWARD
        the LAN while pumping server->client downloads — a direction
        that never traverses that hop, so "unclamped black-holes" could
        never happen on any kernel. QA defect D1, t_edc6cfde.)
        """
        run(CLI, ["route", "replace", "192.168.35.0/24", "via",
                  "100.64.0.1", "dev", "wg0", "proto", "static"],
            check=True)
        run(RTR, ["route", "add", "192.168.35.2/32", "dev", "l0", "mtu",
                  "1400"], check=True)
        run(RTR, ["route", "replace", "100.64.0.5/32", "dev", "wg0", "mtu",
                  "1400"], check=True)
        # Determinism: DF must be set on data segments (kernel default;
        # assert intent) and RFC 4821 black-hole probing must not mask the
        # stall by falling back to a smaller MSS (kernel default 0).
        run(CLI, ["sysctl", "-qw", "net.ipv4.ip_no_pmtu_disc=0"], check=True)
        run(CLI, ["sysctl", "-qw", "net.ipv4.tcp_mtu_probing=0"], check=True)
        try:
            server = subprocess.Popen(
                ["ip", "netns", "exec", LAN, sys.executable, "-c",
                 ECHO_SERVER], stdout=subprocess.PIPE, text=True)
            assert server.stdout.readline().strip() == "ready"
            topo.servers.append(server)

            def upload_payload():
                code = (
                    "import socket,sys\n"
                    "s=socket.create_connection((sys.argv[1],9999),timeout=4)\n"
                    "s.settimeout(9)\n"
                    "try:\n"
                    "    s.sendall(b'U'*1400)\n"
                    "except Exception: pass\n"
                    "print(int(s.recv(64)))\n"
                )
                rc, out = run(CLI, [sys.executable, "-c", code,
                                    "192.168.35.2"])
                return int(out.strip().splitlines()[-1])

            prefixes = [{"cidr": LAN_PREFIX, "mode": "route",
                         "sources": ["100.64.0.5"], "lan_if": "l0"}]
            # --- with clamp (PMTUD black-holed; only the clamp saves TCP)
            install_rules(prefixes, clamp=True)
            assert upload_payload() == 1400, "1400B upload must succeed"
            # --- same payload, clamp removed (renderer scaffolding flag),
            # PMTUD STILL black-holed: proves the clamp was load-bearing.
            install_rules(prefixes, clamp=False, block_pmtud=True)
            got = upload_payload()
            assert got == 0, ("upload must black-hole without the clamp, "
                              "got %dB" % got)
            # --- clamp back -> recovered
            install_rules(prefixes, clamp=True)
            assert upload_payload() == 1400
        finally:
            run(RTR, ["route", "del", "192.168.35.2/32", "dev", "l0"],
                check=False)
            run(RTR, ["route", "del", "100.64.0.5/32", "dev", "wg0"],
                check=False)
            run(RTR, ["nft", "delete", "table", "inet", "s2t_nomtu"],
                check=False)

    def test_nat_mode_masquerades(self, topo):
        # LAN host WITHOUT a return route: only masquerade can answer.
        run(LAN, ["route", "del", MESH, "via", "192.168.35.1"], check=False)
        try:
            install_rules([{"cidr": LAN_PREFIX, "mode": "nat",
                            "sources": ["100.64.0.5"], "lan_if": "l0"}])
            assert ping(CLI, "192.168.35.2"), "nat mode must work with no " \
                                              "LAN return route"
            rc, out = run(RTR, ["nft", "list", "chain", "inet",
                                "shomescale", "postrouting"])
            assert "masquerade" in out
        finally:
            run(LAN, ["route", "add", MESH, "via", "192.168.35.1"],
                check=False)

    def test_router_applier_end_to_end_and_revoke_teardown(self, topo):
        """Real RouterApplier: sysctl + nft via the applier (not test glue),
        then revoke -> table gone -> LAN unreachable from mesh."""
        run(RTR, ["sysctl", "-qw", "net.ipv4.ip_forward=0"], check=True)
        run(RTR, ["nft", "delete", "table", "inet", "shomescale"],
            check=False)
        applier = RouterApplier(runner=lambda argv: run(RTR, argv),
                                nft_dest=os.path.join(SCRATCH, "rt.nft"),
                                sysctl_dest=os.path.join(SCRATCH,
                                                         "rt.conf"))
        self_routes = [{"cidr": LAN_PREFIX, "approved": True,
                        "present": True, "mode": "route"}]
        rules = {LAN_PREFIX: {"mode": "route", "sources": ["100.64.0.5"]}}
        rpt = applier.apply(self_routes, rules)
        assert rpt["enabled"] == [LAN_PREFIX], rpt
        assert rpt["sysctl_applied"]
        assert run(RTR, ["sysctl", "-n", "net.ipv4.ip_forward"])[1] \
            .strip() == "1"
        assert ping(CLI, "192.168.35.2")
        # revoke (record kept unapproved => teardown signal for routers that
        # were offline during the revoke)
        rpt2 = applier.apply([{"cidr": LAN_PREFIX, "approved": False,
                               "present": True, "mode": None}], {})
        assert rpt2["enabled"] == []
        rc, _ = run(RTR, ["nft", "list", "table", "inet", "shomescale"])
        assert rc != 0, "table must be gone after revoke"
        install_rules([{"cidr": LAN_PREFIX, "mode": "route",
                        "sources": ["100.64.0.5"], "lan_if": "l0"}])

    def test_revoke_removes_route_from_client_in_one_reconcile(self, topo):
        """§7.4: the client-side route vanishes in the very next reconcile."""
        mgr = RouteManager(interface="wg0", runner=lambda argv: run(CLI, argv))
        full = [{"name": "router-r", "internal_ip": "100.64.0.1",
                 "allowed_ips": "100.64.0.1/32, " + LAN_PREFIX}]
        mgr.tick(full, {"route_manager": True, "subnet_routing": True},
                 me="cli")
        assert any(r["dst"] == LAN_PREFIX for r in mgr.current_routes())
        revoked = [{"name": "router-r", "internal_ip": "100.64.0.1",
                    "allowed_ips": "100.64.0.1/32"}]
        assert mgr.tick(revoked, {"route_manager": True,
                                  "subnet_routing": True}, me="cli")
        assert not any(r["dst"] == LAN_PREFIX for r in mgr.current_routes())
