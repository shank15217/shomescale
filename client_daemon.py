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
from shomescale_ha import (EpochGuard, FailoverManager, StoreUnavailable,
                           load_peer_cache, save_peer_cache,
                           servers_from_config)
from client_wireguard import (ensure as ensure_wg, generate_conf, get_local_ip, is_up,
                               verify_listening_port, restart as wg_restart,
                               update as wg_update, wg_down)
from client_dns import setup_dns, clean_dns, materialize_peer_dns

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

def _persist_config(config, config_file):
    with open(config_file, "w") as f:
        json.dump(config, f, indent=2)
    os.chmod(config_file, 0o600)


def run(config, config_file, server_host=None, server_port=None):
    """Main daemon: heartbeat + peer sync + DNS + key rotation, with HA.

    HA behaviour (design §4.6.3–4.6.5):
      * ``servers[]`` failover with jittered backoff; a candidate is used
        only if its epoch >= our last_good_epoch (pinned-identity auth
        hook lands with S0's shomescale_auth merge);
      * payloads with a lower epoch are REFUSED loudly; we keep running
        on the cached last-good peer set;
      * the last good peer set is cached on disk and re-materialised into
        dnsmasq, so a control-plane outage costs neither the mesh nor
        *.shomescale resolution.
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

    # --- HA state -------------------------------------------------------
    state_dir = os.path.dirname(config_file) or "."
    epoch_file = os.path.join(state_dir, "epoch.json")
    peer_cache_file = os.path.join(state_dir, "peers_cache.json")

    last_good_epoch = config.get("last_good_epoch")
    if last_good_epoch is None and os.path.exists(epoch_file):
        try:
            with open(epoch_file) as f:
                last_good_epoch = json.load(f).get("last_good_epoch")
        except (OSError, ValueError):
            last_good_epoch = None

    guard = EpochGuard(last_good_epoch=last_good_epoch)
    # S0 integration point: set authenticator=shomescale_auth verifier so
    # candidates must verify their pinned identity before their epoch counts.
    failover = FailoverManager(servers_from_config(config), guard=guard)

    cached = load_peer_cache(peer_cache_file)
    cached_peers = cached["peers"] if cached else []
    if cached and cached.get("epoch") is not None:
        if guard.last_good_epoch is None:
            guard.last_good_epoch = cached["epoch"]
        # Never regress below what our own cache certified.
        elif cached["epoch"] > guard.last_good_epoch:
            guard.last_good_epoch = cached["epoch"]
    if cached_peers:
        materialize_peer_dns(cached_peers)
        logger.info("HA: restored %d cached peers (epoch %s) from disk",
                    len(cached_peers), cached.get("epoch"))

    def _server():
        s = failover.active_server
        return s["host"], int(s.get("port", shared.DEFAULT_PORT))

    def _persist_epoch():
        try:
            with open(epoch_file, "w") as f:
                json.dump({"last_good_epoch": guard.last_good_epoch}, f)
        except OSError as e:
            logger.warning("Could not persist epoch: %s", e)

    # Set up DNS forwarding (dnsmasq + resolv.conf). Materialised records
    # answer first; the directory server is the fallback only.
    active_host, active_port = _server()
    setup_dns(active_host, server_dns_port=53)

    def _fetch_keys():
        """Fetch current keypair; returns keys dict or None."""
        h, p = _server()
        keys_resp = send_request(h, p, {"action": "get_keys", "uuid": node_id})
        if keys_resp.get("status") == "ok" and "keys" in keys_resp:
            return keys_resp["keys"]
        return None

    # Fetch current keypair from server (handles key rotation recovery)
    try:
        keys = _fetch_keys()
    except (OSError, RuntimeError):
        keys = None
    if keys:
        local_gen = config.get("key_generation", 0)
        server_gen = keys["key_generation"]
        if server_gen > local_gen:
            logger.info("Key update: gen %d -> %d", local_gen, server_gen)
            config["privkey"] = keys["privkey"]
            config["pubkey"] = keys["pubkey"]
            config["key_generation"] = server_gen
            _persist_config(config, config_file)

    last_peers_hash = None
    last_key_gen = config.get("key_generation", 0)
    last_peer_check = 0
    consecutive_failures = 0
    wg_conf_file = os.path.join(os.path.dirname(config_file), "wg0.conf")

    def _apply_peers(peers, apply_epoch=True):
        """Push a peer set into WireGuard + dnsmasq + disk cache."""
        nonlocal last_peers_hash, last_peer_check
        peers_json = json.dumps(peers, sort_keys=True)
        peers_hash = hashlib.sha256(peers_json.encode()).hexdigest()
        materialize_peer_dns(peers)
        if peers_hash != last_peers_hash:
            logger.info("Peers changed, updating WireGuard config...")
            conf_full = generate_conf(config, peers, include_interface=True,
                                      subnet=local_subnet)
            conf_sync = generate_conf(config, peers, include_interface=False,
                                      subnet=local_subnet)
            wg_update(conf_full, conf_sync, wg_conf_file=wg_conf_file)
            if not verify_listening_port(config):
                wg_restart(wg_conf_file)
                verify_listening_port(config)
            logger.info("WireGuard updated. DNS auto-resolves new peers.")
            last_peers_hash = peers_hash
        save_peer_cache(peer_cache_file, peers,
                        epoch=guard.last_good_epoch)
        if apply_epoch:
            _persist_epoch()
        last_peer_check = time.time()

    logger.info("Starting daemon loop for %s (%s) ID=%s",
                config["name"], config["internal_ip"], node_id)
    logger.info("DNS: materialised records primary, %s fallback. "
                "FQDN: %s.shomescale", shared.DNS_DOMAIN, config["name"])

    while not _stop_requested:
        active_host, active_port = _server()
        try:
            req = {"action": "hello", "name": node_id,
                   "port": config["listen_port"]}
            # Include local endpoint for LAN-direct mesh
            if local_ip:
                req["local_endpoint"] = f"{local_ip}:{config['listen_port']}"
            response = send_request(active_host, active_port, req)
            if response.get("status") != "ok":
                logger.warning("Heartbeat failed: %s", response.get("msg"))
                consecutive_failures += 1
                _idx, delay = failover.mark_failure()
                logger.info("HA: backing off %.1fs before next server", delay)
                time.sleep(delay)
                continue

            failover.mark_success(response)  # keeps epoch bookkeeping warm
            consecutive_failures = 0

            now = time.time()
            if now - last_peer_check > shared.PEER_CHECK_INTERVAL:
                # Fetch my latest keys from server
                try:
                    keys = _fetch_keys()
                except (OSError, RuntimeError):
                    keys = None
                if keys:
                    server_gen = keys["key_generation"]
                    if server_gen > last_key_gen:
                        logger.info("Key rotation detected: gen %d -> %d",
                                   last_key_gen, server_gen)
                        config["privkey"] = keys["privkey"]
                        config["pubkey"] = keys["pubkey"]
                        config["key_generation"] = server_gen
                        _persist_config(config, config_file)
                        last_key_gen = server_gen
                        # Force WG update regardless of peer hash
                        last_peers_hash = None

                # Fetch peer list (epoch-certified)
                peers_resp = send_request(active_host, active_port,
                                          {"action": "get_peers"})
                if peers_resp.get("status") == "ok":
                    accept, reason = guard.consider(peers_resp)
                    if accept:
                        _apply_peers(peers_resp["peers"])
                    else:
                        # T10: stale payload. LOUD. Stay on cached peers;
                        # we do NOT touch wg0/DNS from a rejected payload.
                        logger.error(
                            "REFUSING peer payload (reason=%s). Keeping %d "
                            "cached peers at epoch %s.", reason,
                            len(cached_peers), guard.last_good_epoch)
                        last_peer_check = now
                elif peers_resp.get("code") == 503:
                    logger.warning("Active server is store-unavailable; "
                                   "keeping cached peer set")
                    last_peer_check = now

        except (ConnectionRefusedError, ConnectionError, OSError, RuntimeError) as e:
            consecutive_failures += 1
            idx, delay = failover.mark_failure()
            logger.warning("Connection to server failed (%s). Trying server "
                           "%d/%d in %.1fs...", e, idx + 1,
                           len(failover.servers), delay)
            # Control-plane outage: NO teardown. wg0 keeps AllowedIPs,
            # routes and tunnels; dnsmasq keeps materialised records.
            time.sleep(delay)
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
