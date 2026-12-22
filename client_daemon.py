"""shomescale client: daemon loop and background helpers."""

import hashlib
import json
import logging
import os
import signal
import sys
import time

import shared
from client_wireguard import (ensure as ensure_wg, generate_conf, get_local_ip, is_up,
                               verify_listening_port, restart as wg_restart,
                               update as wg_update, wg_down)
from client_dns import setup_dns, clean_dns

logger = logging.getLogger("shomescale-daemon")

_stop_requested = False


class PeerRevokedError(RuntimeError):
    """The server reports this node's credentials revoked."""


def _signal_handler(signum, frame):
    global _stop_requested
    _stop_requested = True
    logger.info("Received signal %d, stopping gracefully.", signum)

def load_config(config_file):
    if os.path.exists(config_file):
        with open(config_file) as f:
            return json.load(f)
    return None

def send_request(server_host, server_port, req, timeout=10, peer_auth=None):
    """Send a JSON request to the server, transparently authenticating.

    peer_auth: {"uuid": ..., "privkey": ...} - proves possession of our
    WireGuard private key (shomescale-auth-v1 wg-keyproof). The key itself
    is never sent.
    """
    from shomescale_auth import authed_request
    return authed_request(server_host, server_port, req,
                          peer=peer_auth, timeout=timeout)

def fetch_my_keys(server_host, server_port, node_id, peer_auth=None):
    """Fetch current keypair from server. Updates config if server gen is newer.

    Raises PeerRevokedError when the server reports this node revoked.
    A v2 (client-generated key) peer gets no private material back: the
    server answers `rotation_required` plus the current generation, and
    the daemon must drive v2_key_sync() itself.
    """
    keys_resp = send_request(server_host, server_port, {
        "action": "get_keys", "uuid": node_id
    }, peer_auth=peer_auth)
    if keys_resp.get("revoked"):
        raise PeerRevokedError(keys_resp.get("msg", "Peer revoked"))
    if keys_resp["status"] == "ok" and "keys" in keys_resp:
        return keys_resp["keys"]
    if keys_resp.get("code") == "rotation_required":
        return {"rotation_required": True,
                "key_generation": keys_resp.get("key_generation", 0)}
    if keys_resp.get("key_expired") or keys_resp.get("code") == "key_expired":
        # R2.5: the node key is out of life. Credentials are NOT
        # fetchable; the daemon must drive a proven rotate to
        # re-authenticate (admin extend is the offline rescue).
        return {"key_expired": True,
                "key_generation": keys_resp.get("key_generation", 0)}
    return None


def _save_config(config_file, config):
    with open(config_file, "w") as f:
        json.dump(config, f, indent=2)
    os.chmod(config_file, 0o600)


def v2_key_sync(server_host, server_port, config, config_file, peer_auth,
                migrate=False):
    """Client-side node-key rotation for key hierarchy v2 (R2.2).

    Generates a fresh node key and proves possession of BOTH keys, as
    Tailscale does for key replacement: the CURRENT node key answers the
    auth-v1 wg-keyproof challenge, and the DEVICE key signs the canonical
    rotate message bound to this connection's server nonce.

    migrate=True is the one-time hop off the legacy server escrow: the
    auth envelope is answered with the old (server-minted) private key
    still held in config.json and the rotate message carries device_pub
    for the first device binding; the server then DELETES its quarantined
    private key. The node keeps its uuid, IP, name and ACL position.

    Returns True when the server accepted the new node key and local
    state was updated.
    """
    import shomescale_identity as ident
    from shomescale_auth import authed_request
    state_dir = os.path.dirname(config_file) or "."
    device_pub, device_seed = ident.load_or_create_device_key(state_dir)
    if migrate:
        # The current (server-minted) key rides the auth envelope from
        # config.json; our fresh node key is only PERSISTED once the
        # server accepts it — a half-written node.key the server has
        # never seen would poison the next boot.
        old_pub = config.get("pubkey") or ident.node_pub_for(
            config["privkey"])
    else:
        _old_priv, old_pub = ident.load_or_create_node_key(state_dir)
    new_priv = ident.new_node_key()
    new_pub = ident.node_pub_for(new_priv)
    uid = config["uuid"]

    def proof_fields(server_nonce):
        msg, sig = ident.sign_rotate(device_seed, uid, old_pub, new_pub,
                                     server_nonce)
        fields = {"new_node_pub": new_pub, "rotate": msg,
                  "device_sig": sig}
        if migrate:
            fields["device_pub"] = device_pub
        return fields

    try:
        resp = authed_request(server_host, server_port,
                              {"action": "rotate", "uuid": uid},
                              peer=peer_auth, proof_fields=proof_fields)
    except Exception as e:
        # Coordinator unreachable / protocol too old to even answer /
        # unusable local state: migration is opportunistic, the node
        # keeps its current keys and retries next boot.
        logger.info("v2 migration attempt failed (continuing as-is): %s", e)
        return False
    if resp.get("status") != "ok":
        logger.warning("v2 node-key rotation not accepted (%s): %s",
                       resp.get("code") or resp.get("status"),
                       resp.get("msg", ""))
        return False
    ident.save_node_key(state_dir, new_priv)
    config["pubkey"] = new_pub
    config["key_generation"] = resp.get("key_generation",
                                        config.get("key_generation", 0) + 1)
    config["key_schema"] = 2
    if resp.get("device_id"):
        config["device_id"] = resp["device_id"]
    if config.get("privkey"):
        config["privkey"] = ""  # drop the local copy of the old escrowed key
    _save_config(config_file, config)
    peer_auth["privkey"] = new_priv
    logger.info("Node key rotated client-side (gen %s, device %s)",
                config["key_generation"], config.get("device_id", uid))
    return True


def handle_revocation(config_file, wg_conf_file=None):
    """This node was revoked: remove local WireGuard state.

    Brings the interface down (which removes keys/routes from the kernel),
    deletes the WG config file, and wipes the private key from config.json.
    """
    logger.error("REVOKED by server: tearing down local WireGuard state.")
    if wg_conf_file is None:
        wg_conf_file = os.path.join(os.path.dirname(config_file), "wg0.conf")
    try:
        if is_up():
            wg_down(wg_conf_file)
    except Exception as e:
        logger.warning("WireGuard teardown failed: %s", e)
    try:
        clean_dns()
    except Exception as e:
        logger.warning("DNS cleanup failed: %s", e)
    for path in (wg_conf_file,):
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass
    # Key hierarchy v2: the node identity lives in state files — a
    # revoked node must lose them too, or revocation is decorative.
    # Re-enrollment mints fresh device/node keys (the server refuses the
    # revoked device record anyway).
    try:
        import shomescale_identity as ident
        state_dir = os.path.dirname(config_file) or "."
        for name in (ident.NODE_KEY_FILE, ident.DEVICE_KEY_FILE):
            p = os.path.join(state_dir, name)
            if os.path.exists(p):
                os.remove(p)
    except Exception as e:
        logger.warning("Could not remove local key files: %s", e)
    try:
        config = load_config(config_file)
        if config:
            config["privkey"] = ""
            with open(config_file, "w") as f:
                json.dump(config, f, indent=2)
                os.chmod(config_file, 0o600)
    except Exception as e:
        logger.warning("Could not wipe private key from config: %s", e)

def run(config, config_file, server_host, server_port):
    """Main daemon: heartbeat + peer sync + DNS setup + key rotation.
    Identifies to server via UUID for collision-proof tracking.
    """
    ensure_wg()

    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)

    # Use UUID for identity if available (newer servers), fall back to name
    node_id = config.get("uuid") or config["name"]
    # Authenticated identity for every coordination request
    # (shomescale-auth-v1). Key hierarchy v2 (R2.2): the node key comes
    # from the local state/node.key, NEVER from the server. A legacy node
    # whose config still holds the server-minted private key makes a
    # one-time migration attempt now (proving BOTH the old node key and a
    # fresh device key); if that cannot complete this run the node keeps
    # operating on the legacy dual-accept path.
    import shomescale_identity as ident
    state_dir = os.path.dirname(config_file) or "."
    has_node_key = os.path.exists(os.path.join(state_dir,
                                               ident.NODE_KEY_FILE))
    if config.get("uuid") and config.get("privkey") and not has_node_key:
        peer_auth = {"uuid": config["uuid"], "privkey": config["privkey"]}
        if v2_key_sync(server_host, server_port, config, config_file,
                       peer_auth, migrate=True):
            config = load_config(config_file)
            logger.info("Migrated to client-generated keys; the server "
                        "deleted its quarantined private key for this node")
    elif has_node_key or config.get("key_schema") == 2:
        node_priv, _node_pub = ident.load_or_create_node_key(state_dir)
        peer_auth = {"uuid": config["uuid"], "privkey": node_priv}
    else:
        logger.error("config.json lacks uuid/privkey and no local node.key "
                     "exists; server requires authenticated requests. If "
                     "this node was revoked, unrevoking it on the server "
                     "does NOT restore local credentials — the daemon "
                     "never re-registers itself. Recover manually (README "
                     "'Recovering a revoked node') or re-enroll via "
                     "'register'.")
        return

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

    # Reconcile our key generation with the server (handles rotation
    # recovery). v2 peers drive their own client-side rotation; legacy
    # escrowed peers fetch the server-minted keypair.
    keys = fetch_my_keys(server_host, server_port, node_id,
                         peer_auth=peer_auth)
    if keys and keys.get("key_expired"):
        # R2.5 self-recovery: expired key + both keys still on disk =
        # rotate to re-authenticate. This is exactly what an ONLINE
        # expired node is supposed to do without operator help.
        logger.warning("Node key expired at boot; driving client-side "
                       "rotation to re-authenticate...")
        if v2_key_sync(server_host, server_port, config, config_file,
                       peer_auth):
            config = load_config(config_file)
    elif keys and keys.get("rotation_required"):
        if keys["key_generation"] > config.get("key_generation", 0) or \
                config.get("key_schema") != 2:
            v2_key_sync(server_host, server_port, config, config_file,
                        peer_auth)
            config = load_config(config_file)
    elif keys:
        local_gen = config.get("key_generation", 0)
        server_gen = keys["key_generation"]
        if server_gen > local_gen:
            logger.info("Key update: gen %d -> %d", local_gen, server_gen)
            config["privkey"] = keys["privkey"]
            config["pubkey"] = keys["pubkey"]
            config["key_generation"] = server_gen
            peer_auth["privkey"] = keys["privkey"]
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

    while not _stop_requested:
        try:
            req = {"action": "hello", "uuid": node_id, "port": config["listen_port"]}
            # Include local endpoint for LAN-direct mesh
            if local_ip:
                req["local_endpoint"] = f"{local_ip}:{config['listen_port']}"
            response = send_request(server_host, server_port, req,
                                    peer_auth=peer_auth)
            if response.get("revoked"):
                raise PeerRevokedError("server rejected heartbeat: peer revoked")
            if response.get("key_expired"):
                # R2.5: our node key expired while running. The server
                # still accepts our proofs but confines us to the re-auth
                # path; rotate NOW (both keys are on disk) to rejoin in
                # the same heartbeat cycle. NOT a teardown: keep wg0.
                logger.warning("Node key EXPIRED (server heartbeat). "
                               "Driving client-side rotation to "
                               "re-authenticate...")
                if v2_key_sync(server_host, server_port, config,
                               config_file, peer_auth):
                    config = load_config(config_file)
                    last_key_gen = config.get("key_generation",
                                              last_key_gen)
                    last_peers_hash = None
                else:
                    logger.error("Re-auth rotation failed; staying out of "
                                 "the mesh. Offline rescue: admin runs "
                                 "'server extend %s --minutes 30' (see "
                                 "docs/KEY-LIFECYCLE.md).", node_id)
            if response["status"] != "ok":
                logger.warning("Heartbeat failed: %s", response.get("msg"))
                consecutive_failures += 1

            reconnect_delay = shared.RECONNECT_BASE_DELAY
            consecutive_failures = 0

            now = time.time()
            if now - last_peer_check > shared.PEER_CHECK_INTERVAL:
                # Reconcile our keys with the server: legacy escrowed
                # peers FETCH the server-minted keypair; v2 peers answer
                # a generation bump with their own proven client-side
                # rotation (the server cannot mint keys for them).
                keys = fetch_my_keys(server_host, server_port, node_id,
                                     peer_auth=peer_auth)
                if keys and keys.get("key_expired"):
                    logger.info("Server reports our key expired "
                                "(gen %s): rotating client-side to "
                                "re-authenticate",
                                keys.get("key_generation"))
                    if v2_key_sync(server_host, server_port, config,
                                   config_file, peer_auth):
                        config = load_config(config_file)
                        last_key_gen = config.get("key_generation",
                                                  last_key_gen)
                        last_peers_hash = None
                elif keys and keys.get("rotation_required"):
                    if keys["key_generation"] > last_key_gen:
                        logger.info("Forced rotation requested by server: "
                                    "gen %d -> %d (client-side)",
                                    last_key_gen, keys["key_generation"])
                        if v2_key_sync(server_host, server_port, config,
                                       config_file, peer_auth):
                            config = load_config(config_file)
                            last_key_gen = config.get("key_generation",
                                                      keys["key_generation"])
                            last_peers_hash = None
                elif keys:
                    server_gen = keys["key_generation"]
                    if server_gen > last_key_gen:
                        logger.info("Key rotation detected: gen %d -> %d",
                                   last_key_gen, server_gen)
                        config["privkey"] = keys["privkey"]
                        config["pubkey"] = keys["pubkey"]
                        config["key_generation"] = server_gen
                        # Keep our auth identity in sync with the rotated key.
                        peer_auth["privkey"] = keys["privkey"]
                        with open(config_file, "w") as f:
                            json.dump(config, f, indent=2)
                            os.chmod(config_file, 0o600)
                        last_key_gen = server_gen
                        # Force WG update regardless of peer hash
                        last_peers_hash = None

                # Fetch peer list
                peers_resp = send_request(server_host, server_port, {"action": "get_peers"},
                                          peer_auth=peer_auth)
                if peers_resp.get("revoked"):
                    raise PeerRevokedError("server denied peer list: peer revoked")
                if peers_resp["status"] == "ok":
                    peers = peers_resp["peers"]
                    peers_json = json.dumps(peers, sort_keys=True)
                    peers_hash = hashlib.sha256(peers_json.encode()).hexdigest()

                    if peers_hash != last_peers_hash:
                        logger.info("Peers changed, updating WireGuard config...")
                        # Revoked peers are absent from the list; wg syncconf
                        # removes them from the live interface automatically.
                        conf_full = generate_conf(config, peers, include_interface=True, subnet=local_subnet)
                        conf_sync = generate_conf(config, peers, include_interface=False, subnet=local_subnet)
                        wg_update(conf_full, conf_sync, wg_conf_file=wg_conf_file)

                        if not verify_listening_port(config):
                            wg_restart(wg_conf_file)
                            verify_listening_port(config)

                        logger.info("WireGuard updated. DNS auto-resolves new peers.")
                        last_peers_hash = peers_hash

                    last_peer_check = now
                else:
                    logger.error("Peer fetch rejected: %s", peers_resp.get("msg"))

        except PeerRevokedError as e:
            handle_revocation(config_file, wg_conf_file=wg_conf_file)
            logger.error("This node is revoked (%s). Daemon stopping.", e)
            break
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
