#!/usr/bin/env python3
"""Option B per-node user-space shim (v2).

Sits between the kernel WireGuard interface (over loopback UDP) and the relay
(over the underlay):

  egress:  kernel WG sends to 127.0.0.1:<inject_port(peer)>  (one loopback
           socket per peer, so the shim knows the destination key from the
           socket it arrived on) -> prepend the 70-byte SH header
           (src=self key, dst=peer key, vni) -> sendto relay.

  ingress: relay delivers frames to <underlay_port>; verify magic/ver/vni and
           dst==self; the frame's SRC key names the peer this is a reply for;
           inject the bare WG payload into kernel WG **from that peer's
           inject socket**, so kernel WG's last-seen-source for the peer is
           exactly 127.0.0.1:<inject_port(peer)> and all subsequent WG replies
           arrive back on that same inject socket (= egress path). One socket
           per peer carries both directions.

v1 bug (why B never handshaked): v1 injected from a separate `to_wg` socket,
so WG's replies went to to_wg's ephemeral port, which is not in the select
loop — the return path was a black hole. v1 also required hex keys while the
lab handed it base64 (startup crash). Both fixed here; netlab now passes hex.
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
    wg_addr = ("127.0.0.1", args.wg_port)
    inject: dict[socket.socket, bytes] = {}   # inject sock -> peer pubkey
    by_key: dict[bytes, socket.socket] = {}   # peer pubkey -> inject sock
    for spec in args.peer:
        port_s, key_s = spec.split("=")
        key = bytes.fromhex(key_s)
        ps = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ps.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ps.bind(("127.0.0.1", int(port_s)))
        ps.setblocking(False)
        inject[ps] = key
        by_key[key] = ps

    adv = encode(args.vni, self_key, self_key, b"\x00")  # self-advertisement:
    # advertises (pubkey -> underlay tuple) at the relay so inbound sessions
    # can bootstrap; without it neither side of a fresh pair is known and
    # first handshakes deadlock. A frame again — B cannot avoid framing even
    # for bootstrapping.
    under.sendto(adv, relay_addr)  # advertise once at once, then on 1 Hz idle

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
                ps = by_key.get(src)  # reply for peer `src`: inject from that
                # peer's inject socket so WG pins it as the peer's source
                if ps is None:
                    continue
                ps.sendto(buf[SZ:], wg_addr)
            else:
                dst = inject[s]
                under.sendto(encode(args.vni, self_key, dst, buf), relay_addr)


if __name__ == "__main__":
    sys.exit(main())
