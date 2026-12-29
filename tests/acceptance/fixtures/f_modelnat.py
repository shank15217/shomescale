"""D8b L2: variance-NAT netns lab for the D13 harness (card t_4dc4388a).

Topology (disposable d13v-* namespaces; nothing persists past teardown)::

    d13v-c (wg) --10.249.0.0/24-- d13v-n1 ==transit 10.248.0.0/24 +
                                          infra 10.248.1.0/24== d13v-n2
                                          --10.249.1.0/24-- d13v-s

* Transit is an L2 bridge (router ns d13v-t). The 10.248.0.0/24 half is the
  peers' PUBLIC SURFACE (each peer's address IS its NAT's transit address,
  exactly as behind a real gateway); 10.248.1.0/24 is lab infrastructure
  (STUN responders 10.248.1.5/.6, DERP-shaped relay splice 10.248.1.4,
  harness control 10.248.1.250 on the host).
* Each NAT namespace carries the real kernel allocator the card names:
  ``nft ... masquerade random`` on the transit leg. The infra legs (STUN
  observation, relay tier) traverse it for real: STUN sees the genuinely
  randomized source port per destination tuple — that is the mapping
  VARIANCE that breaks a single-aimed hole-punch.
* The cone POLICY on the public surface is the model --mode the D8 design
  card declares (CARD-d8-birthday-spraying.md): "reply reflection creates
  the victim-side mapping that lets the WG handshake land". A raw+AF_PACKET
  daemon implements it:
    - every intercepted egress flow (src in priv net, dst in the public
      surface) gets a fresh random external port from 49152..65535 per
      destination tuple (variance) and is forwarded to the peer NAT;
    - inbound is accepted iff a protected-peer flow toward the packet's
      source address owns that external port (cone: address filter — the
      design premise; ``--filter symmetric`` restores the exact-tuple
      check for the AC4 realism rows);
    - accepted PUNCH datagrams (magic SHP1) are delivered to the flow's own
      socket (the reflection path); accepted WireGuard-class datagrams
      (u32 type 1..4) are delivered to the peer's WG port — this IS the
      declared premise that the mapping admits the WG handshake;
    - anything else is dropped (a wrong-port single aim never lands).

Run directly inside a namespace: ``python3 f_modelnat.py --role nat ...``
or ``--role punch ...`` (in-namespace spray+reflect helper). pytest glue
lives in tests/test_netns_d13_variance.py.
"""

import argparse
import ipaddress
import json
import os
import select
import socket
import struct
import sys
import threading
import time

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__),
                                         os.pardir, os.pardir, os.pardir))

# -- topology constants (fixed: the whole lab is disposable and named) -----
NS_T, NS_N1, NS_N2, NS_C, NS_S = ("d13v-t", "d13v-n1", "d13v-n2",
                                  "d13v-c", "d13v-s")
BR = "d13v-br"
VETHS = [("d13h0", "d13vt0"), ("d13n1t", "d13n1r"), ("d13n2t", "d13n2r")]
PUB_NET = "10.248.0.0/24"          # public surface (fully intercepted)
INFRA_NET = "10.248.1.0/24"        # lab infrastructure (no interception)
PUB = {"n1": "10.248.0.11", "n2": "10.248.0.12"}
INFRA = {"host": "10.248.1.250", "n1": "10.248.1.11", "n2": "10.248.1.12",
         "stun_c": "10.248.1.5", "stun_s": "10.248.1.6",
         "relay": "10.248.1.4"}
MAC = {"n1": "aa:1d:00:00:00:11", "n2": "aa:1d:00:00:00:12",
       "c": "aa:1d:00:00:00:01", "s": "aa:1d:00:00:00:02"}
PRIV = {"c": "10.249.0.0/24", "s": "10.249.1.0/24"}
PRIV_IP = {"c": "10.249.0.2", "s": "10.249.1.2",
           "gw_c": "10.249.0.1", "gw_s": "10.249.1.1"}
MESH = {"c": "100.127.46.11", "s": "100.127.46.12"}
WG_PORT = 51820
RELAY_EP = "%s:51821" % INFRA["relay"]
WINDOW = (49152, 65535)            # model allocation space (16384 = the
                                   # SPRAY_PORT_SPACE of client_path)
CTRL_PORT = 26411


def run(*argv, check=True, **kw):
    import subprocess
    r = subprocess.run([str(a) for a in argv], capture_output=True,
                       text=True, **kw)
    if check and r.returncode != 0:
        raise RuntimeError(" ".join(map(str, argv)) + " -> "
                           + (r.stderr or r.stdout).strip())
    return r


def ns_exec(ns, *argv, **kw):
    return run("ip", "netns", "exec", ns, *argv, **kw)


# ---------------------------------------------------------------------------
# checksums (AF_PACKET injection needs them valid: WireGuard checks UDP)
# ---------------------------------------------------------------------------

def _csum(data):
    if len(data) & 1:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def _udp_segment(src, dst, seg):
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src),
                         socket.inet_aton(dst), 0, 17, len(seg))
    return _csum(pseudo + seg)


class Rewriter:
    """Parse/rewrite an IPv4 UDP packet in place (no options expected)."""

    @staticmethod
    def split(pkt):
        ihl = (pkt[0] & 0x0F) * 4
        src = socket.inet_ntoa(pkt[12:16])
        dst = socket.inet_ntoa(pkt[16:20])
        udp = pkt[ihl:]
        sport, dport, ulen = struct.unpack("!HHH", udp[:6])
        return src, dst, sport, dport, udp[:8] + udp[8:ulen]

    @staticmethod
    def build(src, dst, sport, dport, payload):
        udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) \
            + payload
        c = _udp_segment(src, dst, udp)
        udp = udp[:6] + struct.pack("!H", c) + udp[8:]
        total = 20 + len(udp)
        ip = struct.pack("!BBHHHBBH", 0x45, 0, total, 0, 0, 64, 17, 0) \
            + socket.inet_aton(src) + socket.inet_aton(dst)
        ip = ip[:10] + struct.pack("!H", _csum(ip)) + ip[12:]
        return ip + udp


# ---------------------------------------------------------------------------
# role=nat — the variance model daemon (runs inside the NAT namespace)
# ---------------------------------------------------------------------------

class ModelNat(threading.Thread):
    def __init__(self, pub, priv_net, peer_pub, transit_dev, transit_mac,
                 priv_dev, host_mac, wg_port=WG_PORT, filt="cone",
                 window=WINDOW, log=None):
        super().__init__(daemon=True)
        self.pub = pub
        self.priv = ipaddress.ip_network(priv_net)
        self.peer_pub = peer_pub
        self.priv_dev, self.host_mac = priv_dev, host_mac
        self.wg_port, self.filter = wg_port, filt
        self.window = window
        self.log = log
        self.flows = {}     # (src_ip, sport, dst_ip, dport) -> ext port
        self.stats = {"egress": 0, "in_punch": 0, "in_wg": 0, "drop": 0}
        self._used = set()
        self._raw = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                                  socket.IPPROTO_UDP)
        self._tx = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                 socket.htons(0x0800))
        self._tx.bind((transit_dev, 0x0800))
        self._tx.settimeout(5.0)
        peer_mac = MAC["n2"] if peer_pub == PUB["n2"] else MAC["n1"]
        self._tp = (peer_mac, transit_mac)      # (dst, src) on the transit leg
        self._px = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                 socket.htons(0x0800))
        self._px.bind((priv_dev, 0x0800))
        self._pp = (host_mac, self._px.getsockname()[4], b"\x08\x00")
        self._ctrl = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._ctrl.bind((pub, CTRL_PORT))
        self._end = threading.Event()
        self._seq = window[0]

    def _alloc(self):
        import random
        lo, hi = self.window
        for _ in range(200):
            p = random.randint(lo, hi)
            if p not in self._used:
                self._used.add(p)
                return p
        self._seq = self._seq % hi or lo
        self._seq += 1
        return self._seq

    @staticmethod
    def _class(payload):
        if len(payload) == 69 and payload[:4] == b"SHP1":
            return "punch"
        if len(payload) >= 4:
            mtype = struct.unpack("<I", payload[:4])[0]
            if 1 <= mtype <= 4:
                return "wg"
        return None

    def _frame(self, pkt, dst_mac, src_mac):
        if isinstance(src_mac, str):
            src_mac = bytes.fromhex(src_mac.replace(":", ""))
        return bytes.fromhex(dst_mac.replace(":", "")) + src_mac + \
            b"\x08\x00" + pkt

    def handle(self, pkt):
        try:
            src, dst, sport, dport, udp = Rewriter.split(pkt)
        except (IndexError, struct.error):
            self.stats["drop"] += 1
            return
        payload = udp[8:]
        # NOTE: IPv4Network.contains_address() is newer than the venv's
        # 3.12 — `in` is the version-portable membership test (this crash
        # silently killed the policy thread and starved every D8b run).
        if ipaddress.ip_address(src) in self.priv:
            # egress of the protected peer toward the public surface
            key = (src, sport, dst, dport)
            ext = self.flows.get(key)
            if ext is None:
                ext = self._alloc()
                self.flows[key] = ext
            self.stats["egress"] += 1
            out = Rewriter.build(self.pub, dst, ext, dport, payload)
            self._tx.send(self._frame(out, self._tp[0], self._tp[1]))
            return
        # ingress on the public surface: cone policy over the flow table.
        # A packet is accepted iff the EXTERNAL port it targets belongs to a
        # protected-peer flow TOWARD the packet's source address (the cone
        # premise); --filter symmetric tightens it to the exact tuple.
        match = None
        for key, ext in self.flows.items():
            if ext != dport or key[2] != src:
                continue
            if self.filter == "symmetric" and key[3] != sport:
                continue
            match = key                     # newest match wins
        if match is None or self._class(payload) is None:
            self.stats["drop"] += 1
            return
        kind = self._class(payload)
        if kind == "punch":
            target_port = match[1]          # the punching socket itself
            self.stats["in_punch"] += 1
        else:
            target_port = self.wg_port      # DESIGN PREMISE: the accepted
            self.stats["in_wg"] += 1        # mapping admits the WG handshake
        out = Rewriter.build(src, match[0], sport, target_port, payload)
        self._px.send(self._frame(out, self._pp[0], self._pp[1]))

    def run(self):
        while not self._end.is_set():
            r, _, _ = select.select([self._raw, self._ctrl], [], [], 0.2)
            if self._ctrl in r:
                data, addr = self._ctrl.recvfrom(64)
                if data == b"PING":
                    self._ctrl.sendto(b"OK", addr)
                elif data == b"STATS":
                    self._ctrl.sendto(json.dumps(self.stats).encode(), addr)
                continue
            if self._raw in r:
                try:
                    pkt, _addr = self._raw.recvfrom(65535)
                except OSError:
                    continue
                try:
                    self.handle(pkt)
                except Exception as e:
                    # a malformed packet must never take the policy engine
                    # down with it (a dead model silently reads as variance
                    # passing and punch packets "never landing")
                    if self.log:
                        self.log("model handle failed: %r" % (e,))
                    self.stats["drop"] += 1

    def stop(self):
        self._end.set()


def _nat_main(a):
    if a.pidfile:
        with open(a.pidfile, "w") as f:
            f.write(str(os.getpid()))
    import logging
    logging.basicConfig(filename=a.log or "/dev/null", level=logging.DEBUG,
                        format="%(asctime)s %(message)s")
    log = logging.getLogger("modelnat").warning
    nat = ModelNat(a.pub, a.priv_net, a.peer_pub, a.transit_dev,
                   a.transit_mac, a.priv_dev, a.host_mac,
                   wg_port=a.wg_port, filt=a.filter,
                   window=(a.window_lo, a.window_hi), log=log)
    nat.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass


# ---------------------------------------------------------------------------
# role=punch — spray+reflect helper executed INSIDE a peer namespace
# ---------------------------------------------------------------------------

def _punch_main(a):
    if REPO_ROOT not in sys.path:
        sys.path.insert(0, REPO_ROOT)
    import client_punch
    ports = [int(p) for p in (a.ports.split(",") if a.ports else [])]
    deadline = time.monotonic() + a.timeout
    p = client_punch.Puncher(a.priv, a.pub, a.peer_pub, a.host,
                             budget=a.budget, rate=a.rate)
    sent = 0
    queue = list(ports)
    while time.monotonic() < deadline and not p.hits:
        if queue:
            chunk, queue = queue[:8], queue[8:]
            sent += p.spray(chunk)
        p.listen_once(timeout=0.2)
    out = {"hit": sorted(p.hits)[-1] if p.hits else None,
           "sent": sent, "stats": p.stats}
    p.close()
    print(json.dumps(out))


# ---------------------------------------------------------------------------
# pytest-side building blocks (imported by tests/test_netns_d13_variance.py)
# ---------------------------------------------------------------------------

def _ip_hdr_ready():                 # silence unused-import linters early
    return Rewriter.split(Rewriter.build("1.2.3.4", "5.6.7.8", 1, 2, b"x"))


class StunThread(threading.Thread):
    """Real-tuple STUN responder: answers with (announced_face, source-port
    as actually observed after the kernel's masquerade-random leg)."""

    def __init__(self, bind_ip, face_ip, only_from):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_ip, 3478))
        self.face = face_ip
        self.only = only_from
        self._end = threading.Event()

    def run(self):
        from tests.acceptance.fixtures import f_stun
        self.sock.settimeout(0.2)
        while not self._end.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except (socket.timeout, TimeoutError, OSError):
                continue
            if addr[0] != self.only:
                continue
            parsed = f_stun.parse_binding_request(data)
            if parsed:
                self.sock.sendto(
                    f_stun.build_binding_response(parsed[1], self.face,
                                                  addr[1]), addr)

    def stop(self):
        self._end.set()
        try:
            self.sock.close()
        except OSError:
            pass


class RelaySplice(threading.Thread):
    """DERP-shaped UDP relay (same splice semantics as the S4b lab): maps
    by post-NAT source address and forwards to the other side's tuple."""

    def __init__(self, bind_ip=INFRA["relay"], side=None):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind_ip, 51821))
        self.side = side or {INFRA["n1"]: INFRA["n2"],
                             INFRA["n2"]: INFRA["n1"]}
        self.peer = {}
        self._end = threading.Event()

    def run(self):
        self.sock.settimeout(0.2)
        while not self._end.is_set():
            try:
                d, src = self.sock.recvfrom(65535)
            except (socket.timeout, TimeoutError, OSError):
                continue
            self.peer[src[0]] = src
            other = self.side.get(src[0])
            if other and other in self.peer:
                self.sock.sendto(d, self.peer[other])

    def stop(self):
        self._end.set()
        try:
            self.sock.close()
        except OSError:
            pass


_STUN_PROBE = """
import sys, time
sys.path.insert(0, %r)
from tests.acceptance.fixtures import f_stun
import socket
import struct
req = struct.pack("!HHI", 0x0001, 0, f_stun.MAGIC_COOKIE) + b"d13vprobe12345"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# a FRESH source port per probe: same-5-tuple probes reuse one conntrack
# mapping and would hide the mapping variance the lab exists to measure
s.bind(("0.0.0.0", %d))
s.settimeout(%.1f)
s.sendto(req, (%r, 3478))
d, _ = s.recvfrom(2048)
assert len(d) >= 20 and d[:2] == b"\\x01\\x01", d[:8].hex()
off = 20
ip = port = None
while off + 4 <= len(d):
    t = int.from_bytes(d[off:off+2], "big")
    ln = int.from_bytes(d[off+2:off+4], "big")
    b = d[off+4:off+4+ln]
    if t == 0x0020 and len(b) >= 8:
        # XOR-MAPPED-ADDRESS body: reserved(1) family(1) port(2) addr(4)
        port = int.from_bytes(b[2:4], "big") ^ (f_stun.MAGIC_COOKIE >> 16)
        ip = bytes(x ^ y for x, y in
                   zip(b[4:8], __import__("struct").pack("!I",
                                                          f_stun.MAGIC_COOKIE)))
    off += 4 + ln + (ln %% 2)
sys.stdout.write("%%s:%%d" %% (".".join(map(str, ip)), port))
"""


def stun_probe(ns, server_ip, timeout=2.0):
    """STUN Binding from a namespace; returns the announced 'ip:port'.

    A fresh random source port per call forces a fresh NAT flow, which is
    exactly what exercises the variance-NAT premise."""
    import random
    sport = random.randint(20000, 60999)
    r = ns_exec(ns, sys.executable, "-c",
                _STUN_PROBE % (REPO_ROOT, sport, timeout, server_ip))
    if r.returncode != 0:
        raise RuntimeError("stun probe in %s failed: %s" % (ns, r.stderr))
    return r.stdout.strip()


def ctrl_probe(ns_ip, timeout=0.3):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(b"PING", (ns_ip, CTRL_PORT))
        return s.recvfrom(8)[0] == b"OK"
    except OSError:
        return False
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--role", required=True, choices=("nat", "punch"))
    # role=nat
    ap.add_argument("--pub")
    ap.add_argument("--priv-net", dest="priv_net")
    ap.add_argument("--peer-pub", dest="peer_pub")
    ap.add_argument("--transit-dev", dest="transit_dev")
    ap.add_argument("--transit-mac", dest="transit_mac")
    ap.add_argument("--priv-dev", dest="priv_dev")
    ap.add_argument("--host-mac", dest="host_mac")
    ap.add_argument("--wg-port", dest="wg_port", type=int, default=WG_PORT)
    ap.add_argument("--filter", default="cone", choices=("cone", "symmetric"))
    ap.add_argument("--window-lo", dest="window_lo", type=int,
                    default=WINDOW[0])
    ap.add_argument("--window-hi", dest="window_hi", type=int,
                    default=WINDOW[1])
    ap.add_argument("--log")
    ap.add_argument("--pidfile")
    # role=punch
    ap.add_argument("--priv")
    ap.add_argument("--pubkey")
    ap.add_argument("--peer-pubkey", dest="peer_pubkey")
    ap.add_argument("--host")
    ap.add_argument("--ports")
    ap.add_argument("--budget", type=int, default=256)
    ap.add_argument("--rate", type=float, default=40.0)
    ap.add_argument("--timeout", type=float, default=15.0)
    a = ap.parse_args()
    if a.role == "nat":
        _nat_main(a)
    else:
        a.pub = a.pubkey
        a.peer_pub = a.peer_pubkey
        _punch_main(a)


if __name__ == "__main__":
    main()
