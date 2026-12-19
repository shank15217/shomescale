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
# Route admin (design §4.2.2 step 4 — authenticated admin action, S2 gate)
# ---------------------------------------------------------------------------

def _handle_route_admin(store, action, req):
    ok, err = store.check_admin_token(req.get("admin_token"))
    if not ok:
        return err
    if action == "list_routes":
        return {"status": "ok", "routes": store.list_routes(),
                "epoch": store.epoch}
    if action == "approve_route":
        _, resp = store.approve_route(
            req.get("uuid") or req.get("name", ""),
            req.get("cidr", ""),
            mode=req.get("mode", "nat"),
        )
        return resp
    if action == "revoke_route":
        _, resp = store.revoke_route(
            req.get("uuid") or req.get("name", ""), req.get("cidr", ""))
        return resp
    return {"status": "error", "msg": "unreachable"}


# ---------------------------------------------------------------------------
# Client handler
# ---------------------------------------------------------------------------

def handle_client(conn, addr, store):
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
                adv = req.get("advertised_routes")
                if uid and adv is not None:
                    _, adv_resp = store.advertise(uid, adv)
                    response["routes"] = adv_resp
        elif action == "hello":
            ok, response = store.hello(
                req["name"],
                f"{addr[0]}:{req['port']}",
                local_endpoint=req.get("local_endpoint"),
            )
            if ok:
                response["epoch"] = store.epoch
                adv = req.get("advertised_routes")
                if adv is not None:
                    ok_a, adv_resp = store.advertise(req["name"], adv)
                    if ok_a and (adv_resp.get("accepted")
                                 or adv_resp.get("rejected")):
                        response["routes"] = adv_resp
        elif action == "get_peers":
            requestor = req.get("name", "")
            show_all = requestor != ""  # if client identifies, include their own entry
            response = {"status": "ok", "peers": store.get_peers(
                source_name=requestor,
                include_self=show_all,
            ), "epoch": store.epoch}
            if show_all:
                # Router-role payload (S2): own route state + server-rendered
                # per-prefix source sets so the router enforces the SAME ACL
                # the control plane advertises (design §4.2.4, T4).
                routes_self, router_rules = store.routes_self_and_rules(
                    requestor)
                if routes_self:
                    response["routes_self"] = routes_self
                if router_rules:
                    response["router_rules"] = router_rules
        elif action in ("approve_route", "revoke_route", "list_routes"):
            response = _handle_route_admin(store, action, req)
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

def start_server(host, port, bg, log_file, pid_file, peers_file, web_port, dns_port, acls_file,
                 admin_token=None):
    store = PeersStore(peers_file, acls_file, admin_token=admin_token)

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

    try:
        while True:
            conn, addr = server.accept()
            threading.Thread(target=handle_client, args=(conn, addr, store), daemon=True).start()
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
    sp.add_argument("--admin-token-file", default=None,
                    help="File holding the admin token (or set "
                         "SHOMESCALE_ADMIN_TOKEN). Unset => admin actions "
                         "refused (fail closed).")

    subparsers.add_parser("status", help="Check server status")
    subparsers.add_parser("stop", help="Stop the server")

    args = parser.parse_args()

    pid_file = os.path.abspath("server.pid")
    log_file = os.path.abspath("server.log")
    peers_file = os.path.abspath("peers.json")

    if args.command == "start":
        admin_token = os.environ.get("SHOMESCALE_ADMIN_TOKEN")
        if args.admin_token_file:
            with open(args.admin_token_file) as f:
                admin_token = f.read().strip()
        start_server(
            args.host, args.port, args.bg,
            log_file, pid_file, peers_file,
            getattr(args, "web_port", 0), getattr(args, "dns_port", 0), args.acls,
            admin_token=admin_token,
        )
    elif args.command == "status":
        show_status(pid_file, peers_file)
    elif args.command == "stop":
        stop_server(pid_file)


if __name__ == "__main__":
    main()
