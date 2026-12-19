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
from shomescale_ha import StoreUnavailable
from shomescale_store_pg import PgStore, PoolExhaustedError
from shomescale_dns import DNSServer
from shomescale_web import run_web_server

logger = logging.getLogger("shomescale-server")

# Actions that mutate authoritative state. A replica that lost the store
# refuses these (§4.6.6: reads only) with 503 store_unavailable.
MUTATING_ACTIONS = {"register", "rotate_keys", "reload_acls", "get_keys",
                    "hello"}


class ApiFront:
    """Stateless coordination front over an authoritative store.

    Holds NO mutable local state. When configured for the Postgres store
    but the store is unreachable at startup, it degrades to read-only
    from a startup snapshot; a background reconnect probe swaps the live
    store back in and adopts the STORE's epoch (never its own).
    """

    def __init__(self, store=None, read_only_snapshot=None,
                 reconnect_probe=None):
        self.store = store
        self.snapshot = read_only_snapshot or {}
        self.probe = reconnect_probe

    @property
    def read_only(self):
        return self.store is None

    def get_store(self):
        return self.store


# ---------------------------------------------------------------------------
# Client handler
# ---------------------------------------------------------------------------

def handle_client(conn, addr, api):
    # Back-compat: callers (and older tests) may pass a raw store object.
    if not isinstance(api, ApiFront):
        api = ApiFront(store=api)
    req = None
    try:
        req = recv_json(conn)
    except (ConnectionError, Exception) as e:
        logger.debug("Bad request from %s: %s", addr, e)
        conn.close()
        return

    try:
        action = req.get("action")
        response = {}

        if api.read_only and action in MUTATING_ACTIONS:
            # §4.6.6: replica without the store refuses allocation/approval.
            response = {"status": "error", "code": 503,
                        "msg": "store_unavailable (read-only replica)"}
            send_json(conn, response)
            return

        store = api.get_store()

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
                    privkey, _, gen = store.keys.get_keypair(uid) \
                        if hasattr(store, "keys") else store.get_keypair(uid)
                    if privkey:
                        response["privkey"] = privkey
        elif action == "hello":
            ok, response = store.hello(
                req["name"],
                f"{addr[0]}:{req['port']}",
                local_endpoint=req.get("local_endpoint"),
            )
        elif action == "get_peers":
            requestor = req.get("name", "")
            show_all = requestor != ""  # if client identifies, include their own entry
            if api.read_only:
                # Serve the snapshot; epoch None marks it uncertified so
                # clients keep their cached peer set instead of trusting it.
                response = {"status": "ok",
                            "peers": api.snapshot.get("peers", []),
                            "epoch": None}
            else:
                epoch, peers = store.get_peers_with_epoch(
                    source_name=requestor, include_self=show_all)
                response = {"status": "ok", "peers": peers, "epoch": epoch}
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
            if api.read_only:
                response = {"status": "ok",
                            "data": api.snapshot.get("status", {}),
                            "read_only": True}
            else:
                response = {"status": "ok", "data": store.get_status()}
        else:
            response = {"status": "error", "msg": f"Unknown action: {action}"}
        send_json(conn, response)
    except PoolExhaustedError as e:
        # Explicit pool-exhaustion contract (T10), not a generic error.
        logger.error("IP pool exhausted for %s: %s", addr, e)
        try:
            send_json(conn, {"status": "error", "code": 409,
                             "reason": "pool_exhausted", "msg": str(e)})
        except Exception:
            pass
    except StoreUnavailable as e:
        logger.error("Store unavailable handling %s from %s: %s",
                     req.get("action") if isinstance(req, dict) else "?",
                     addr, e)
        try:
            send_json(conn, {"status": "error", "code": 503,
                             "msg": "store_unavailable"})
        except Exception:
            pass
    except KeyError as e:
        logger.warning("Missing key in request from %s: %s", addr, e)
        try:
            send_json(conn, {"status": "error", "msg": f"Missing field: {e}"})
        except Exception:
            pass
    except Exception as e:
        logger.exception("Error handling client %s", addr)
        try:
            # Error contract §5.3: do not leak internal exception text.
            send_json(conn, {"status": "error", "code": 500,
                             "msg": "internal_error"})
        except Exception:
            pass
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Timeout checker + store reconnect probe
# ---------------------------------------------------------------------------

def run_timeout_checker(api):
    while True:
        store = api.get_store()
        if store is not None:
            try:
                store.timeout_check()
            except StoreUnavailable as e:
                logger.warning("timeout_check: store unavailable: %s", e)
        time.sleep(shared.CHECK_INTERVAL)


def run_store_reconnect(api, interval=5.0):
    """Degraded replica: probe for the store; on success adopt ITS epoch.

    Never resurrects a local epoch (§4.6.6): the swap-in store object
    carries the authoritative epoch; this process has none of its own.
    """
    if api.probe is None:
        return
    while True:
        store = api.probe()
        if store is not None:
            try:
                epoch = store.current_epoch()
                logger.error(
                    "HA: store RECONNECTED; adopting store epoch %d "
                    "(this replica serves no epoch of its own)", epoch)
                api.store = store
            except StoreUnavailable:
                pass
            else:
                return
        time.sleep(interval)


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

def start_server(host, port, bg, log_file, pid_file, peers_file, web_port,
                 dns_port, acls_file, backend="json", dsn=None,
                 read_only=False):
    if backend == "pg":
        if not dsn:
            print("--pg requires --dsn")
            sys.exit(2)

        def make_store():
            try:
                return PgStore(dsn, acls_file=acls_file)
            except StoreUnavailable as e:
                logger.warning("HA store unavailable: %s", e)
                return None

        store = None if read_only else make_store()
        if store is None:
            logger.error(
                "Starting DEGRADED: no store; serving snapshot reads only "
                "(reads may be stale; epoch withheld so clients keep their "
                "cached peer set). Reconnect probe every 5 s.")
            snapshot = {}
            try:
                # Snapshot comes from the shared store when it ever answers;
                # with no store at all the snapshot starts empty.
                pass
            except Exception:
                pass
            api = ApiFront(store=None, read_only_snapshot=snapshot,
                           reconnect_probe=make_store)
        else:
            api = ApiFront(store=store)
    else:
        api = ApiFront(store=PeersStore(peers_file, acls_file))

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

    threading.Thread(target=run_timeout_checker, args=(api,), daemon=True).start()
    if api.probe is not None:
        threading.Thread(target=run_store_reconnect, args=(api,),
                         daemon=True).start()

    if dns_port > 0:
        dns = DNSServer(api.get_store(), port=dns_port)
        threading.Thread(target=dns.run, daemon=True).start()

    if web_port > 0:
        threading.Thread(target=run_web_server, args=(api.get_store(), web_port),
                         daemon=True).start()

    try:
        while True:
            conn, addr = server.accept()
            threading.Thread(target=handle_client, args=(conn, addr, api),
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
    sp.add_argument("--pg", action="store_true",
                    help="Use the Postgres HA store (requires --dsn)")
    sp.add_argument("--dsn", default=None,
                    help="Postgres DSN, e.g. host=10.0.0.2 dbname=shomescale")
    sp.add_argument("--read-only", action="store_true",
                    help="Start degraded: reads only, wait for the store "
                         "(with --pg)")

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
            backend="pg" if getattr(args, "pg", False) else "json",
            dsn=getattr(args, "dsn", None),
            read_only=getattr(args, "read_only", False),
        )
    elif args.command == "status":
        show_status(pid_file, peers_file)
    elif args.command == "stop":
        stop_server(pid_file)


if __name__ == "__main__":
    main()
