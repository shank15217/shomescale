#!/usr/bin/env python3
"""Option B per-node user-space shim.

Sits between the kernel WireGuard interface (over loopback UDP) and the relay
(over the underlay):

  egress:  kernel WG sends to 127.0.0.1:<inject_port(peer)>  (one loopback
           port per peer, so the shim knows the destination key from the
           socket it arrived on) -> prepend the 70-byte SH header
           (src=self key, dst=peer key, vni) -> sendto relay.

  ingress: relay delivers frames to <underlay_port> -> verify magic/ver/vni
           and dst==self -> strip header -> sendto 127.0.0.1:<wg_listen_port>
           (kernel WG accepts any loopback source; identity is the crypto).

The kernel WG interface is configured with every peer's Endpoint pointing at
its loopback inject port, so from the kernel's point of view it is talking to
a local UDP socket. This is the "shim hop" whose cost this experiment
measures.
"""
import argparse
import errno
import select
import socket
import sys


def encode(vni: int, src: bytes, dst: bytes, payload: bytes) -> bytes:
    return (b"\x53\x48" + bytes([1]) + vni.to_bytes(3, "big") + src + dst + payload)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-key-hex", required=True, help="own WG pubkey, hex")
    ap.add_argument("--relay", required=True, help="relay underlay ip:port")
    ap.add_argument("--vni", type=int, default=1)
    ap.add_argument("--underlay-port", type=int, required=True, help="shim rx port from relay")
    ap.add_argument("--wg-port", type=int, default=51820, help="local kernel WG listen port")
    ap.add_argument("--peer", action="append", required=True, metavar="PORT=KEYHEX",
                    help="loopback inject port -> peer pubkey hex")
    args = ap.parse_args()

    self_key = bytes.fromhex(args.self_key_hex)
    relay_ip, relay_port = args.relay.rsplit(":", 1)
    relay_addr = (relay_ip, int(relay_port))

    under = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    under.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    under.setblocking(False)
    under.bind(("0.0.0.0", args.underlay_port))

    SZ = 70
    egress: dict[int, bytes] = {}
    inject = {}
    for spec in args.peer:
        port_s, key_s = spec.split("=")
        ps = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ps.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ps.bind(("127.0.0.1", int(port_s)))
        ps.setblocking(False)
        inject[ps] = int(port_s)
        egress[int(port_s)] = bytes.fromhex(key_s)

    to_wg = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)  # inject -> kernel WG

    adv = encode(args.vni, self_key, self_key, b"\x00")  # self-advertisement:
    # advertises (pubkey -> underlay tuple) at the relay so inbound sessions
    # can bootstrap; without it neither side of a fresh pair is known and
    # first handshakes deadlocks. A frame again — B cannot avoid framing even
    # for bootstrapping.

    while True:
        rf, _, _ = select.select([under] + list(inject.keys()), [], [], 1.0)
        if not rf:
            under.sendto(adv, relay_addr)  # 1 Hz advertisement/refresh
        for s in rf:
            try:
                buf, addr = s.recvfrom(65536)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                raise
            if s is under:
                if len(buf) < SZ + 1 or buf[0:2] != b"\x53\x48" or buf[2] != 1:
                    continue
                vni = int.from_bytes(buf[3:6], "big")
                src, dst = buf[6:38], buf[38:70]
                if vni != args.vni or dst != self_key:
                    continue
                to_wg.sendto(buf[SZ:], ("127.0.0.1", args.wg_port))
            else:
                port = inject[s]
                dst = egress[port]
                under.sendto(encode(args.vni, self_key, dst, buf), relay_addr)


if __name__ == "__main__":
    sys.exit(main())
