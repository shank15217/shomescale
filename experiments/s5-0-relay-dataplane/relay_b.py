#!/usr/bin/env python3
"""Option B relay: single UDP port, cleartext overlay header routes by dst pubkey.

Wire format on the underlay (70 bytes, then the *untouched* kernel WireGuard
datagram):

    magic  2B  = 0x5348 ("SH")
    ver    1B  = 1
    vni    3B  = tailnet id (big-endian)
    src    32B = sender's WG public key (cleartext)
    dst    32B = destination WG public key (cleartext)
    payload      opaque WG datagram

The relay keeps src_pubkey -> last-seen underlay tuple, learned from any
valid frame whose src key it has not seen (or re-learned on tuple change).
Forwarding is a table lookup on the dst key. This mirrors DERP's
FrameSendPacket (clear 32-byte destination key) and the peer-relay Geneve
VNI allocation, simplified: no bind handshake yet (see ADR for the pair-auth
binding that must be added; the header alone is NOT authentication).
"""
import argparse
import errno
import select
import socket
import struct
import sys
import time

MAGIC = 0x5348


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--vni", type=int, default=1)
    ap.add_argument("--stats", type=int, default=0)
    args = ap.parse_args()

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind((args.bind, args.port))
    s.setblocking(False)

    # NOTE: vni field is 3 bytes: pack via 4-byte int masked. Adjust offset:
    # struct "!HBB32s32s" is magic2+ver1+onebyte... we encode vni as 3 bytes
    # by shifting: real layout magic(2) ver(1) vni(3) src(32) dst(32)=70.
    # Implement exact 70-byte codec:
    SZ = 2 + 1 + 3 + 32 + 32

    def decode(buf):
        if len(buf) < SZ + 1:
            return None
        if buf[0:2] != b"\x53\x48" or buf[2] != 1:
            return None
        vni = int.from_bytes(buf[3:6], "big")
        src = buf[6:38]
        dst = buf[38:70]
        return vni, src, dst, buf[SZ:]

    tuple_of: dict[bytes, tuple] = {}  # pubkey -> underlay tuple
    pkts = 0
    dropped_unknown = 0
    dropped_badhdr = 0
    bts = 0
    t0 = time.time()
    last_stats = t0

    while True:
        rf, _, _ = select.select([s], [], [], 1.0)
        if not rf:
            continue
        while True:
            try:
                buf, addr = s.recvfrom(65536)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                raise
            d = decode(buf)
            if d is None:
                dropped_badhdr += 1
                continue
            vni, src, dst, payload = d
            if vni != args.vni:
                dropped_badhdr += 1
                continue
            if tuple_of.get(src) != addr:
                tuple_of[src] = addr  # learn / refresh on move
            t = tuple_of.get(dst)
            if t is None:
                dropped_unknown += 1
                continue
            if dst == src:
                continue  # self-directed (punch/keepalive) — learn only
            s.sendto(buf[:SZ] + payload, t)  # header preserved, forwarded verbatim
            pkts += 1
            bts += len(buf)
        if args.stats and time.time() - last_stats >= args.stats:
            now = time.time()
            print(f"relay_b: fwd={pkts} bytes={bts} unknown_dst={dropped_unknown} "
                  f"badhdr={dropped_badhdr} nodes={len(tuple_of)} pps={pkts/(now-t0):.0f}",
                  flush=True)
            last_stats = now


if __name__ == "__main__":
    sys.exit(main())
