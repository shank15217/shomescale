#!/usr/bin/env python3
"""Option A relay v2: one UDP lane per node, blind per-FLOW forwarding.

v1 (forward from the lane socket, drop owner-sourced packets) was proven
NON-FUNCTIONAL end-to-end: kernel WireGuard replies to the *last-seen source*
of a peer, so every reply from the lane owner goes back to the relay socket
address the owner saw — which is the owner's own lane — where v1 dropped it as
a "punch refresh". Handshakes therefore never complete, even for one pair.

v2 keeps A's two axioms (relay never parses payloads; node side stays pure
kernel WG with `Endpoint = relay:BASE+slot`) and adds what a working blind UDP
relay structurally requires — per-flow ephemeral return ports (TURN-lite):

  * Lane S(i) = BASE + i is owned by node i; first packet on the lane claims
    the owner tuple (claim packet itself is dropped). Owner packets refresh.
  * First packet from foreign tuple X on lane S(i) allocates a fresh return
    socket R (ephemeral port). ALL flow traffic is forwarded through R:
    X->owner is sent from R, and owner replies arrive at R (owner's WG pins
    its last-seen source = relay:R) and are sent back to X.
  * After the first forward the lane is bootstrap-only; both endpoints pin R,
    so per-lane traffic from multiple peers no longer cross-delivers (v1's
    "one last-external-tuple per lane" collapsed pairs; there is still NO
    pair identity — flows are keyed by source tuple, not by WG key).
  * Idle flows are garbage-collected after --idle seconds.

The relay still never reads payload bytes: blindness holds; what v2 proves is
that option A is NOT stateless-per-port — the relay needs per-flow state and
ephemeral port allocation, i.e. a real allocation protocol anyway.
"""
import argparse
import errno
import select
import socket
import sys
import time


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--base", type=int, required=True, help="lane BASE; lane i is BASE+i")
    ap.add_argument("--slots", type=int, required=True, help="bind BASE+1..BASE+slots")
    ap.add_argument("--idle", type=int, default=60, help="flow idle GC seconds")
    ap.add_argument("--stats", type=int, default=0, help="print stats every N s (0=off)")
    ap.add_argument("--trace", action="store_true", help="log lane events (rate-limited)")
    args = ap.parse_args()

    socks = {}
    for i in range(1, args.slots + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((args.bind, args.base + i))
        s.setblocking(False)
        socks[args.base + i] = s

    # fd -> ("lane", lane_port, sock) | ("ret", flow_key, sock)
    fdmap = {s.fileno(): ("lane", port, s) for port, s in socks.items()}
    owner: dict[int, tuple] = {}          # lane -> owner tuple
    peer_flow: dict[tuple, socket.socket] = {}  # (lane, peer_tuple) -> ret sock
    flow_seen: dict[tuple, float] = {}

    pkts = dropped = flows_opened = flows_gc = 0
    bts = 0
    t0 = time.time()
    last_stats = t0

    def gc(now):
        nonlocal flows_gc
        for key, ts in list(flow_seen.items()):
            if now - ts < args.idle:
                continue
            rs = peer_flow.pop(key, None)
            flow_seen.pop(key, None)
            if rs is not None:
                fdmap.pop(rs.fileno(), None)
                rs.close()
                flows_gc += 1

    while True:
        rfd, _, _ = select.select(list(fdmap.keys()), [], [], 1.0)
        now = time.time()
        for fd in rfd:
            kind, port, s = fdmap[fd]
            try:
                data, addr = s.recvfrom(65536)
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    continue
                raise
            if kind == "lane":
                if port not in owner:
                    owner[port] = addr          # first packet claims the lane
                    print(f"relay_a: CLAIM lane={port} owner={addr}", flush=True)
                    continue
                if owner[port] == addr:
                    if args.trace:
                        print(f"relay_a: owner-pkt lane={port} from={addr}", flush=True)
                    continue                    # owner keepalive: refresh only
                key = (port, addr)
                rs = peer_flow.get(key)
                if args.trace:
                    print(f"relay_a: foreign lane={port} from={addr} "
                          f"owner={owner.get(port)} new={rs is None}", flush=True)
                if rs is None:
                    rs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    rs.bind((args.bind, 0))     # ephemeral return port
                    rs.setblocking(False)
                    peer_flow[key] = rs
                    fdmap[rs.fileno()] = ("ret", key, rs)
                    flows_opened += 1
                flow_seen[key] = now
                try:
                    rs.sendto(data, owner[port])  # forward to owner FROM R
                    pkts += 1
                    bts += len(data)
                except OSError:
                    dropped += 1
            else:
                lane_port, peer = port           # port slot = flow key here
                # SOURCE-BASED demux on the return socket: kernel WG roams,
                # so AFTER the first forward BOTH endpoints send their data to
                # R. Forwarding everything to the peer (v2.0) echoed the
                # peer's own packets back to it and the owner never received
                # post-handshake traffic (measured: session completes, relay
                # fwd>0 dropped=0, ping 100% loss, lanes go silent).
                o = owner.get(lane_port)
                if addr == peer and o is not None:
                    target = o                   # peer's data -> owner
                elif o is not None and addr == o:
                    target = peer                # owner's reply -> peer
                else:
                    dropped += 1
                    continue
                flow_seen[port] = now
                if args.trace:
                    print(f"relay_a: reply R={s.getsockname()[1]} -> {target}",
                          flush=True)
                try:
                    s.sendto(data, target)
                    pkts += 1
                    bts += len(data)
                except OSError:
                    dropped += 1
        gc(now)
        if args.stats and time.time() - last_stats >= args.stats:
            now = time.time()
            print(f"relay_a: fwd={pkts} bytes={bts} dropped={dropped} "
                  f"lanes={len(owner)}/{args.slots} flows={len(peer_flow)} "
                  f"(opened={flows_opened} gc={flows_gc}) pps={pkts/(now-t0):.0f}",
                  flush=True)
            last_stats = now


if __name__ == "__main__":
    sys.exit(main())
