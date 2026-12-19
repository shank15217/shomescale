#!/usr/bin/env python3
"""shomescale server - Thin CLI entry point.

Usage:
    python3 server.py start [--bg] [--host HOST] [--port PORT]
                            [--web-port PORT] [--dns-port PORT]
    python3 server.py status
    python3 server.py stop
"""

import argparse
import json
import logging
import os
import socket
import sys
import threading
import time

import shared
from shomescale_protocol import send_json, recv_json
from shomescale_store import PeersStore
from shomescale_dns import DNSServer
from shomescale_web import run_web_server

logger = logging.getLogger("shomescale-server")


# ---------------------------------------------------------------------------
# Client handler
# ---------------------------------------------------------------------------

def handle_client(conn, addr, store, observer_token=None):
    try:
        req = recv_json(conn)
    except (ConnectionError, Exception) as e:
        logger.debug("Bad request from %s: %s", addr, e)
        conn.close()
        return

    try:
        action = req.get("action")
        response = {}

        if action == "register":
            ok, response = store.register(
                req["name"],
                req["pubkey"],
                f"{addr[0]}:{req['port']}",
                local_endpoint=req.get("local_endpoint"),
            )
            if ok:
                # Include private key from server-generated keypair
                uid = response.get("uuid")
                if uid:
                    privkey, _, gen = store.keys.get_keypair(uid)
                    if privkey:
                        response["privkey"] = privkey
        elif action == "hello":
            ok, response = store.hello(
                req["name"],
                f"{addr[0]}:{req['port']}",
                local_endpoint=req.get("local_endpoint"),
                nat_type=req.get("nat_type"),
                observed_udp_endpoint=req.get("observed_udp_endpoint"),
            )
        elif action == "report_path":
            # S4: per-peer path state for the dashboard ("why relayed?").
            if store.record_path(req.get("uuid") or req.get("name", ""),
                                 req.get("paths") or {}):
                response = {"status": "ok"}
            else:
                response = {"status": "error", "msg": "Unknown node"}
        elif action == "report_observed":
            # S4: relay observer -> control plane. Internal action: requires
            # the observer token (deny when the server has none configured).
            if not observer_token or req.get("observer_token") != observer_token:
                response = {"status": "error", "msg": "unauthenticated observer"}
                logger.warning("report_observed rejected (bad/missing observer token) from %s", addr[0])
            else:
                matched = 0
                for item in req.get("observations", []):
                    if store.record_observed(item.get("pubkey"),
                                             item.get("observed"),
                                             item.get("last_seen")):
                        matched += 1
                response = {"status": "ok", "matched": matched}
        elif action == "get_peers":
            requestor = req.get("name", "")
            show_all = requestor != ""  # if client identifies, include their own entry
            response = {"status": "ok", "peers": store.get_peers(
                source_name=requestor,
                include_self=show_all,
            )}
        elif action == "get_keys":
            # Client requests its own keypair (server-generated)
            peer_uuid = req.get("uuid", "")
            keys = store.get_peer_keys(peer_uuid)
            if keys:
                response = {"status": "ok", "keys": keys}
            else:
                response = {"status": "error", "msg": "Unknown peer UUID"}
        elif action == "rotate_keys":
            # Admin trigger: rotate all keys
            rotated = store.rotate_keys()
            response = {"status": "ok", "rotated_count": len(rotated)}
            logger.info("Key rotation triggered: %d peers rotated", len(rotated))
        elif action == "reload_acls":
            store.reload_acls()
            response = {"status": "ok", "msg": "ACLs reloaded"}
        elif action == "get_status":
            response = {"status": "ok", "data": store.get_status()}
        else:
            response = {"status": "error", "msg": f"Unknown action: {action}"}
        send_json(conn, response)
    except KeyError as e:
        logger.warning("Missing key in request from %s: %s", addr, e)
        try:
            send_json(conn, {"status": "error", "msg": f"Missing field: {e}"})
        except Exception:
            pass
    except Exception as e:
        logger.exception("Error handling client %s", addr)
        try:
            send_json(conn, {"status": "error", "msg": str(e)})
        except Exception:
            pass
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Timeout checker
# ---------------------------------------------------------------------------

def run_timeout_checker(store):
    while True:
        store.timeout_check()
        time.sleep(shared.CHECK_INTERVAL)


# ---------------------------------------------------------------------------
# Daemon helpers
# ---------------------------------------------------------------------------

def check_stale_pid(pid_file):
    if not os.path.exists(pid_file):
        return False
    try:
        with open(pid_file, "r") as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return True
    except (ValueError, OSError):
        try:
            os.remove(pid_file)
        except OSError:
            pass
        return False


def create_pid(pid_file):
    with open(pid_file, "w") as f:
        f.write(str(os.getpid()))


def daemonize(log_file, pid_file):
    try:
        pid = os.fork()
        if pid > 0:
            sys.exit(0)
    except OSError as e:
        print(f"Fork #1 failed: {e}")
        sys.exit(1)

    os.chdir("/")
    os.setsid()
    os.umask(0)

    try:
        pid = os.fork()
        if pid > 0:
            sys.exit(0)
    except OSError as e:
        print(f"Fork #2 failed: {e}")
        sys.exit(1)

    sys.stdout.flush()
    sys.stderr.flush()

    with open("/dev/null", "r") as dev_null:
        os.dup2(dev_null.fileno(), sys.stdin.fileno())

    with open(log_file, "a") as log:
        os.dup2(log.fileno(), sys.stdout.fileno())
        os.dup2(log.fileno(), sys.stderr.fileno())

    create_pid(pid_file)


# ---------------------------------------------------------------------------
# Server commands
# ---------------------------------------------------------------------------

def run_stun_responder(port, host="0.0.0.0"):
    """Tiny RFC 5389 binding responder (classification helper, S4).

    NOT the beacon observer: this one answers, on its own port, so clients
    can classify their NAT against >= 2 independent responders. Never runs
    on the observer's 3478 by default.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    logger.info("STUN responder on %s:%d", host, port)
    while True:
        try:
            data, addr = sock.recvfrom(2048)
        except OSError:
            break
        resp = build_stun_response(data, addr)
        if resp:
            try:
                sock.sendto(resp, addr)
            except OSError:
                pass


def build_stun_response(request, addr):
    """Binding Success carrying XOR-MAPPED-ADDRESS for ``addr``, or None."""
    import struct
    if len(request) < 20:
        return None
    msg_type, _length, cookie = struct.unpack("!HHI", request[:8])
    if msg_type != 0x0001 or cookie != 0x2112A442:
        return None
    tid = request[8:20]
    import ipaddress
    ip = ipaddress.ip_address(addr[0])
    xor_port = addr[1] ^ (0x2112A442 >> 16)
    value = struct.pack("!BBHI", 0, 0x01, xor_port,
                        int.from_bytes(ip.packed, "big") ^ 0x2112A442)
    attr = struct.pack("!HH", 0x0020, len(value)) + value
    return struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + tid + attr


def start_observer(store, ledger_host, observe_port, observer_token,
                   report_interval=10.0):
    """Passive tuple recorder + periodic attribution into the store (S4).

    Same-process observer: attribute directly to the store as observations
    arrive; ``report_observed`` remains for out-of-process relays holding
    the observer token.
    """
    from shomescale_nat_observer import ObservationLedger, PassiveObserver

    ledger = ObservationLedger()

    def on_obs(pubkey, observed):
        store.record_observed(pubkey, observed)

    obs = PassiveObserver(ledger, host=ledger_host, port=observe_port,
                          on_observation=on_obs)
    obs.start()
    return obs, ledger


def start_server(host, port, bg, log_file, pid_file, peers_file, web_port,
                 dns_port, acls_file, observe_port=0, observer_token=None,
                 stun_port=0):
    store = PeersStore(peers_file, acls_file)

    if pid_file and check_stale_pid(pid_file):
        print(f"Server already running (check {pid_file})")
        sys.exit(1)

    if bg:
        daemonize(log_file, pid_file)
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
            handlers=[logging.FileHandler(log_file)],
        )
    else:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
        )
        if pid_file:
            create_pid(pid_file)

    logger.info("Starting shomescale server on %s:%d", host, port)

    # DNS on port 53 requires setcap or root
    if dns_port > 0 and dns_port < 1024 and os.geteuid() != 0:
        logger.info("DNS port %d (privileged). Ensure cap_net_bind_service is set.", dns_port)

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(5)
    logger.info("Coordination server listening on %s:%d", host, port)

    threading.Thread(target=run_timeout_checker, args=(store,), daemon=True).start()

    if dns_port > 0:
        dns = DNSServer(store, port=dns_port)
        threading.Thread(target=dns.run, daemon=True).start()

    if web_port > 0:
        threading.Thread(target=run_web_server, args=(store, web_port), daemon=True).start()

    if observe_port > 0:
        # Passive tuple recorder (S4). Never replies; attributes directly.
        start_observer(store, host, observe_port, observer_token)

    if stun_port > 0:
        threading.Thread(target=run_stun_responder, args=(stun_port,),
                         daemon=True).start()

    try:
        while True:
            conn, addr = server.accept()
            threading.Thread(target=handle_client,
                             args=(conn, addr, store, observer_token),
                             daemon=True).start()
    except KeyboardInterrupt:
        logger.info("Shutting down")
    finally:
        server.close()
        if pid_file and os.path.exists(pid_file):
            os.remove(pid_file)


def show_status(pid_file, peers_file):
    running = check_stale_pid(pid_file)
    print(f"Server running: {running}")
    if os.path.exists(peers_file):
        with open(peers_file) as f:
            peers_data = json.load(f)
        print("Registered peers:")
        for uid_or_name, info in peers_data.items():
            name = info.get("name", uid_or_name)
            uid = info.get("uuid", uid_or_name)
            online_str = "Online" if info.get("online") else "Offline"
            short_uuid = uid[:8] if len(uid) > 8 else uid
            print(f"  - {name} ({short_uuid}): {info['internal_ip']} [{online_str}]  Endpoint: {info.get('endpoint', 'N/A')}")
    else:
        print("No peers registered.")


def stop_server(pid_file):
    if not check_stale_pid(pid_file):
        print("Server not running.")
        return
    with open(pid_file) as f:
        pid = int(f.read().strip())
    try:
        os.kill(pid, 15)
        print(f"Sent SIGTERM to {pid}.")
    except OSError as e:
        print(f"Failed to stop: {e}")
    if os.path.exists(pid_file):
        os.remove(pid_file)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="shomescale server")
    subparsers = parser.add_subparsers(dest="command", required=True)

    sp = subparsers.add_parser("start", help="Start the server")
    sp.add_argument("--bg", action="store_true", help="Background mode (daemon)")
    sp.add_argument("--host", default="0.0.0.0")
    sp.add_argument("--port", type=int, default=shared.DEFAULT_PORT)
    sp.add_argument("--web-port", type=int, default=0, help="Web dashboard port (0=disabled)")
    sp.add_argument("--dns-port", type=int, default=0, help="DNS server port (0=disabled)")
    sp.add_argument("--acls", default=None, help="Path to acls.json")
    sp.add_argument("--observe-port", type=int, default=0,
                    help="Passive NAT tuple recorder (UDP, 0=disabled; use 3478)")
    sp.add_argument("--observer-token", default=None,
                    help="Shared token for out-of-process relays posting report_observed")
    sp.add_argument("--stun-port", type=int, default=0,
                    help="STUN binding responder for NAT classification (0=disabled)")

    subparsers.add_parser("status", help="Check server status")
    subparsers.add_parser("stop", help="Stop the server")

    args = parser.parse_args()

    pid_file = os.path.abspath("server.pid")
    log_file = os.path.abspath("server.log")
    peers_file = os.path.abspath("peers.json")

    if args.command == "start":
        start_server(
            args.host, args.port, args.bg,
            log_file, pid_file, peers_file,
            getattr(args, "web_port", 0), getattr(args, "dns_port", 0), args.acls,
            observe_port=getattr(args, "observe_port", 0),
            observer_token=getattr(args, "observer_token", None),
            stun_port=getattr(args, "stun_port", 0),
        )
    elif args.command == "status":
        show_status(pid_file, peers_file)
    elif args.command == "stop":
        stop_server(pid_file)


if __name__ == "__main__":
    main()
