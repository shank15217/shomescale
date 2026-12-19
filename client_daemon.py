"""shomescale client: daemon loop and background helpers."""

import hashlib
import json
import logging
import os
import signal
import socket
import sys
import time

import shared
from shomescale_protocol import send_json, recv_json
from client_wireguard import (ensure as ensure_wg, generate_conf, get_local_ip, is_up,
                               verify_listening_port, restart as wg_restart,
                               update as wg_update, wg_down)
from client_dns import setup_dns, clean_dns
from client_features import load_features, log_effective_features
from client_routes import RouteManager
from client_router import RouterApplier, enumerate_interfaces, \
    candidate_routes, filter_local_overlaps

logger = logging.getLogger("shomescale-daemon")

_stop_requested = False

def _signal_handler(signum, frame):
    global _stop_requested
    _stop_requested = True
    logger.info("Received signal %d, stopping gracefully.", signum)

def load_config(config_file):
    if os.path.exists(config_file):
        with open(config_file) as f:
            return json.load(f)
    return None

def send_request(server_host, server_port, req, timeout=10):
    """Send a JSON request to the server with length-prefixed framing."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((server_host, server_port))
    try:
        send_json(sock, req)
        resp = recv_json(sock)
    finally:
        sock.close()
    return resp

def fetch_my_keys(server_host, server_port, node_id):
    """Fetch current keypair from server. Updates config if server gen is newer."""
    keys_resp = send_request(server_host, server_port, {
        "action": "get_keys", "uuid": node_id
    })
    if keys_resp["status"] == "ok" and "keys" in keys_resp:
        return keys_resp["keys"]
    return None

def run(config, config_file, server_host, server_port):
    """Main daemon: heartbeat + peer sync + DNS setup + key rotation.
    Identifies to server via UUID for collision-proof tracking.
    """
    ensure_wg()

    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)

    # Use UUID for identity if available (newer servers), fall back to name
    node_id = config.get("uuid") or config["name"]

    # Detect local LAN IP for local mesh (direct LAN connections)
    local_ip = get_local_ip()
    if local_ip:
        config["local_ip"] = local_ip
        logger.info("Local mesh: detected LAN IP %s", local_ip)
    else:
        logger.warning("Local mesh: could not detect LAN IP")

    # Derive subnet from local IP (assume /24 for now)
    local_subnet = None
    if local_ip:
        parts = local_ip.split(".")
        local_subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"

    # Set up DNS forwarding (dnsmasq + resolv.conf)
    setup_dns(server_host, server_dns_port=53)

    # Fetch current keypair from server (handles key rotation recovery)
    keys = fetch_my_keys(server_host, server_port, node_id)
    if keys:
        local_gen = config.get("key_generation", 0)
        server_gen = keys["key_generation"]
        if server_gen > local_gen:
            logger.info("Key update: gen %d -> %d", local_gen, server_gen)
            config["privkey"] = keys["privkey"]
            config["pubkey"] = keys["pubkey"]
            config["key_generation"] = server_gen
            with open(config_file, "w") as f:
                json.dump(config, f, indent=2)
                os.chmod(config_file, 0o600)

    last_peers_hash = None
    last_key_gen = config.get("key_generation", 0)
    last_peer_check = 0
    reconnect_delay = shared.RECONNECT_BASE_DELAY
    consecutive_failures = 0
    wg_conf_file = os.path.join(os.path.dirname(config_file), "wg0.conf")

    logger.info("Starting daemon loop for %s (%s) ID=%s",
                config["name"], config["internal_ip"], node_id)
    logger.info("DNS: %s resolves via %s (port %d). FQDN: %s.shomescale",
                shared.DNS_DOMAIN, server_host, 53, config["name"])

    # Feature flags (§7.1): everything off by default => dataplane identical
    # to pre-S1. Effective set is logged on every start (support-bundle line).
    safe_mode = bool(config.get("safe_mode", False))
    features = load_features(os.path.join(os.path.dirname(config_file),
                                          "features.json"))
    log_effective_features(logger, features, safe_mode)
    route_mgr = None
    if features.get("route_manager"):
        route_mgr = RouteManager(interface=shared.WG_INTERFACE,
                                 safe_mode=safe_mode)
    # S2: router role is inert unless subnet_routing is on (design §7.1).
    router_applier = None
    if features.get("subnet_routing"):
        router_applier = RouterApplier(safe_mode=safe_mode)

    while not _stop_requested:
        try:
            req = {"action": "hello", "name": node_id, "port": config["listen_port"]}
            # Include local endpoint for LAN-direct mesh
            if local_ip:
                req["local_endpoint"] = f"{local_ip}:{config['listen_port']}"
            # S2: advertise LAN prefixes as REQUESTS (T3: approval gates them).
            if router_applier is not None:
                req["advertised_routes"] = [
                    c["cidr"] for c in candidate_routes(enumerate_interfaces())]
            response = send_request(server_host, server_port, req)
            if response["status"] != "ok":
                logger.warning("Heartbeat failed: %s", response.get("msg"))
                consecutive_failures += 1

            reconnect_delay = shared.RECONNECT_BASE_DELAY
            consecutive_failures = 0

            now = time.time()
            if now - last_peer_check > shared.PEER_CHECK_INTERVAL:
                # Fetch my latest keys from server
                keys = fetch_my_keys(server_host, server_port, node_id)
                if keys:
                    server_gen = keys["key_generation"]
                    if server_gen > last_key_gen:
                        logger.info("Key rotation detected: gen %d -> %d",
                                   last_key_gen, server_gen)
                        config["privkey"] = keys["privkey"]
                        config["pubkey"] = keys["pubkey"]
                        config["key_generation"] = server_gen
                        with open(config_file, "w") as f:
                            json.dump(config, f, indent=2)
                            os.chmod(config_file, 0o600)
                        last_key_gen = server_gen
                        # Force WG update regardless of peer hash
                        last_peers_hash = None

                # Fetch peer list. With subnet_routing the request carries
                # identity so the server can compute per-viewer AllowedIPs
                # (the prefix closure) and the router-role payload. Without
                # the flag the request is byte-identical to pre-S2.
                peers_req = {"action": "get_peers"}
                if features.get("subnet_routing"):
                    peers_req["name"] = config["name"]
                    peers_req["uuid"] = node_id
                peers_resp = send_request(server_host, server_port, peers_req)
                if peers_resp["status"] == "ok":
                    peers = peers_resp["peers"]
                    if features.get("subnet_routing"):
                        # Prefix-collision guard at APPLY time (two homes
                        # both on 192.168.1.0/24 must never install the
                        # foreign route over the local subnet).
                        peers, _skipped = filter_local_overlaps(
                            peers, enumerate_interfaces())
                    peers_json = json.dumps(peers, sort_keys=True)
                    peers_hash = hashlib.sha256(peers_json.encode()).hexdigest()

                    if peers_hash != last_peers_hash:
                        logger.info("Peers changed, updating WireGuard config...")
                        conf_full = generate_conf(config, peers, include_interface=True, subnet=local_subnet)
                        conf_sync = generate_conf(config, peers, include_interface=False, subnet=local_subnet)
                        wg_update(conf_full, conf_sync, wg_conf_file=wg_conf_file)

                        if not verify_listening_port(config):
                            wg_restart(wg_conf_file)
                            verify_listening_port(config)

                        # Order per tick (§4.1): wg syncconf -> reconcile ->
                        # verify. Runs immediately after any wg-quick up too.
                        if route_mgr:
                            try:
                                route_mgr.tick(peers, features,
                                               me=config["name"])
                            except Exception as e:
                                logger.error("Route reconcile failed: %s", e)

                        logger.info("WireGuard updated. DNS auto-resolves new peers.")
                        last_peers_hash = peers_hash

                    # Router-role reconcile runs EVERY peer check: a
                    # revocation changes routes_self without necessarily
                    # changing the peer list hash, and the rollback matrix
                    # (§7.4) promises "<= 1 peer-check interval" to remove a
                    # prefix cluster-wide.
                    if router_applier is not None:
                        try:
                            rpt = router_applier.apply(
                                peers_resp.get("routes_self"),
                                peers_resp.get("router_rules"))
                            for ref in rpt.get("refused", []):
                                logger.warning("router refused %s: %s",
                                               ref["cidr"], ref["reason"])
                        except Exception as e:
                            logger.error("router apply failed: %s", e)

                    last_peer_check = now

        except (ConnectionRefusedError, ConnectionError, OSError, RuntimeError) as e:
            consecutive_failures += 1
            logger.warning("Connection to server failed (%s). Retrying in %ds...",
                           e, reconnect_delay)
            time.sleep(reconnect_delay)
            reconnect_delay = min(reconnect_delay * 2, shared.RECONNECT_MAX_DELAY)
            continue

        except Exception as e:
            logger.exception("Unexpected daemon error: %s", e)
            consecutive_failures += 1

        time.sleep(shared.HEARTBEAT_INTERVAL)

    logger.info("Daemon loop exited.")

def stop(config_file):
    """Bring down WireGuard, clean DNS config."""
    if is_up():
        wg_conf_file = os.path.join(os.path.dirname(config_file), "wg0.conf")
        wg_down(wg_conf_file)
    clean_dns()

def daemonize(log_file, pid_file):
    """Double-fork into background."""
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
    with open("/dev/null") as dev_null:
        os.dup2(dev_null.fileno(), sys.stdin.fileno())
    with open(log_file, "a") as log:
        os.dup2(log.fileno(), sys.stdout.fileno())
        os.dup2(log.fileno(), sys.stderr.fileno())
    with open(pid_file, "w") as f:
        f.write(str(os.getpid()))

def daemonize_check_stale(pid_file):
    """Check if PID file refers to a running process. Remove if stale."""
    if not os.path.exists(pid_file):
        return False
    try:
        with open(pid_file) as f:
            pid = int(f.read().strip())
        os.kill(pid, 0)
        return True
    except (ValueError, OSError):
        logger.warning("Removing stale PID file.")
        os.remove(pid_file)
        return False
