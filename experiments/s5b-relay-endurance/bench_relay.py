#!/usr/bin/env python3
"""Endurance-bench relay process for the option-B relay (card t_4364a5bd).

Runs ``shomescale_relayb.RelayBServer`` with the CONFIGURED default policy
(per-source token bucket ``RATE_PPS``=1000 / burst 200, per-destination
bounded queue ``PEER_QUEUE_BOUND``=256 drop-oldest) — the module is not
modified or subclassed; this wrapper only plays the control-plane role:

* grants the single pair allocation at startup (``--grant`` JSON file),
* serves a loopback TCP channel that stands in for the node's
  authenticated control connection (same semantics as the tests'
  ``challenge_for`` fetcher, over a socket so the shims can live in a
  *separate* process and the relay's RSS stays free of driver memory):

      GET <vni> <my_pub_hex> <peer_pub_hex>  -> "<chal_hex>" | "NONE"
      STATS                                  -> stats JSON line
      STOP                                   -> "bye" then clean exit

Writes ``{"relay_port": .., "ctrl_port": .., "pid": ..}`` to ``--handshake``
once listening. All sockets are 127.0.0.1 loopback ephemerals; no state
file is used (nothing persists past this process).
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__),
                                                "..", "..")))

import shomescale_relayb as rb  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="bench_relay")
    ap.add_argument("--grant", required=True,
                    help="JSON {vni, a_hex, b_hex} allocation to grant")
    ap.add_argument("--handshake", required=True,
                    help="output JSON {relay_port, ctrl_port, pid}")
    args = ap.parse_args(argv)

    with open(args.grant) as fh:
        g = json.load(fh)
    vni = int(g["vni"])
    a = bytes.fromhex(g["a_hex"])
    b = bytes.fromhex(g["b_hex"])

    # Configured defaults on purpose: this run measures the policy as it
    # ships (rate_pps=1000, burst=200, queue bound 256 drop-oldest).
    srv = rb.RelayBServer(host="127.0.0.1", port=0)
    srv.grant(vni, a, b)
    srv.start()

    ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctrl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ctrl.bind(("127.0.0.1", 0))
    ctrl.listen(8)
    ctrl_port = ctrl.getsockname()[1]

    with open(args.handshake, "w") as fh:
        json.dump({"relay_port": srv.port, "ctrl_port": ctrl_port,
                   "pid": os.getpid()}, fh)

    stop = threading.Event()

    def serve(conn: socket.socket) -> None:
        buf = b""
        try:
            while not stop.is_set():
                chunk = conn.recv(256)
                if not chunk:
                    return
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    parts = line.decode().split()
                    if not parts:
                        continue
                    if parts[0] == "GET" and len(parts) == 4:
                        chal = srv.challenge_for(int(parts[1]),
                                                 bytes.fromhex(parts[2]))
                        conn.sendall(((chal.hex() if chal else "NONE")
                                      + "\n").encode())
                    elif parts[0] == "STATS":
                        conn.sendall((json.dumps(srv.stats()) + "\n").encode())
                    elif parts[0] == "STOP":
                        conn.sendall(b"bye\n")
                        stop.set()
                        return
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _ = ctrl.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    print("bench_relay ready pid=%d relay=%d ctrl=%d"
          % (os.getpid(), srv.port, ctrl_port), flush=True)
    stop.wait()
    srv.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
