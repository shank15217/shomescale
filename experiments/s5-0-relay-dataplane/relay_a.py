#!/usr/bin/env python3
"""Option A relay: one UDP lane (port) per node, blind datagram forwarding.

Semantics (the strongest form of "relay_port(uuid)=BASE+slot, forward to
last-seen source tuple"):

  * Port S(i) = BASE + i is the *lane owned by* node i.
  * The owner keeps its lane fresh with a puncher (punch_a.py) that sends a
    tiny UDP packet to its own lane every second. First packet seen on a lane
    claims the owner tuple; later owner packets refresh it.
  * Any non-owner packet arriving on lane S(i) is forwarded verbatim to
    tuple(i) from the same lane socket (so the peer sees replies coming from
    the port it sent to).
  * The relay never parses the payload. Kernel WireGuard handshakes and data
    flow end-to-end between the two nodes; the relay is fully blind.

Known weaknesses (documented in the ADR, deliberately not fixed here):
  * first-packet-wins lane claim (a node that punches before the owner
    poisons the lane -> DoS-grade, mitigable only by adding auth to the
    punch packet, which is already framing);
  * tuple is the only identity: two nodes sharing a source tuple are
    indistinguishable;
  * no pair semantics: traffic arriving on lane S(i) is "for i" no matter
    which peer inside i's WG interface it belongs to.
"""
import argparse
import errno
import socket
import sys
import time


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--base", type=int, required=True, help="lane BASE; lane i is BASE+i")
    ap.add_argument("--slots", type=int, required=True, help="number of lanes")
    ap.add_argument("--stats", type=int, default=0, help="print stats every N s (0=off)")
    args = ap.parse_args()

    socks = {}
    for i in range(1, args.slots + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((args.bind, args.base + i))
        s.setblocking(False)
        socks[args.base + i] = s

    import select as _select
    by_fd = {s.fileno(): (port, s) for port, s in socks.items()}
    fdlist = list(by_fd.keys())

    owner: dict[int, tuple] = {}  # lane -> owner tuple (learned from punch)
    pkts = 0
    dropped = 0
    bts = 0
    t0 = time.time()
    last_stats = t0

    while True:
        rfd, _, _ = _select.select(fdlist, [], [], 1.0)
        for fd in rfd:
            port, s = by_fd[fd]
            try:
                data, addr = s.recvfrom(65536)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                raise
            if port not in owner:
                owner[port] = addr  # first packet claims the lane
                continue
            if owner[port] == addr:
                continue  # owner punch: refreshes tuple only
            try:
                s.sendto(data, owner[port])  # forward from the same lane socket
                pkts += 1
                bts += len(data)
            except OSError:
                dropped += 1
        if args.stats and time.time() - last_stats >= args.stats:
            now = time.time()
            print(f"relay_a: fwd={pkts} bytes={bts} dropped={dropped} "
                  f"lanes_known={len(owner)}/{args.slots} pps={pkts/(now-t0):.0f}",
                  flush=True)
            last_stats = now


if __name__ == "__main__":
    sys.exit(main())
