"""shomescale client: daemon loop and background helpers."""

import hashlib
import json
import logging
import os
import signal
import sys
import time

import shared
from shomescale_ha import (EpochGuard, FailoverManager, load_peer_cache,
                           save_peer_cache, servers_from_config)
from client_wireguard import (ensure as ensure_wg, generate_conf, get_local_ip, is_configured, is_up,
                               verify_listening_port, restart as wg_restart,
                               update as wg_update, wg_down)
from client_dns import setup_dns, clean_dns, materialize_peer_dns
from client_features import load_features, log_effective_features
from client_routes import RouteManager
from client_router import RouterApplier, enumerate_interfaces, \
    candidate_routes, filter_local_overlaps
from client_path import PathManager
import client_nat

logger = logging.getLogger("shomescale-daemon")

_stop_requested = False


class PeerRevokedError(RuntimeError):
    """The server reports this node's credentials revoked."""


def _signal_handler(signum, frame):
    global _stop_requested
    _stop_requested = True
    logger.info("Received signal %d, stopping gracefully.", signum)


def _write_route_ha_diag(path, route_mgr, route_ha):
    """S2b: persist the route-HA snapshot `shomescale diag` reads.

    The hairpin line is the standby footgun made visible (R1 §2.8/D10):
    a router that advertises a prefix AND sees it served via a peer is
    suppressing the tunnel route instead of hairpinning its own LAN.
    """
    line = ("route-ha-hairpin: %s SUPPRESSED (own advertised prefix served "
            "via tunnel — standby)" % ",".join(sorted(route_mgr.hairpin_suppressed))
            if route_mgr.hairpin_suppressed else "route-ha-hairpin: clear")
    doc = {"line": line,
           "policy": route_ha.get("policy"),
           "failover_s": route_ha.get("failover_s"),
           "settle_s": route_ha.get("settle_s"),
           "prefixes": route_ha.get("prefixes") or [],
           "blackholes": sorted(route_mgr.blackholes),
           "hairpin_events": route_mgr.hairpin_events}
    try:
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(doc, f, sort_keys=True)
        os.replace(tmp, path)
    except OSError as e:
        logger.warning("could not persist route-HA diag: %s", e)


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
    """
    keys_resp = send_request(server_host, server_port, {
        "action": "get_keys", "uuid": node_id
    }, peer_auth=peer_auth)
    if keys_resp.get("revoked"):
        raise PeerRevokedError(keys_resp.get("msg", "Peer revoked"))
    if keys_resp["status"] == "ok" and "keys" in keys_resp:
        return keys_resp["keys"]
    return None


def handle_revocation(config_file, wg_conf_file=None):
    """This node was revoked: remove local WireGuard state.

    Brings the interface down (which removes keys/routes from the kernel),
    deletes the WG config file, and wipes the private key from config.json.
    """
    logger.error("REVOKED by server: tearing down local WireGuard state.")
    if wg_conf_file is None:
        wg_conf_file = os.path.join(os.path.dirname(config_file), "wg0.conf")
    try:
        if is_configured():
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
    try:
        config = load_config(config_file)
        if config:
            config["privkey"] = ""
            with open(config_file, "w") as f:
                json.dump(config, f, indent=2)
                os.chmod(config_file, 0o600)
    except Exception as e:
        logger.warning("Could not wipe private key from config: %s", e)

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
    # Authenticated identity for every coordination request (shomescale-auth-v1).
    if not (config.get("uuid") and config.get("privkey")):
        logger.error("config.json lacks uuid/privkey; server now requires "
                     "authenticated requests. If this node was revoked, "
                     "unrevoking it on the server does NOT restore local "
                     "credentials — the daemon never re-registers itself. "
                     "Recover manually (README 'Recovering a revoked node'): "
                     "restore the escrowed keypair into config.json, or "
                     "re-enroll this node via 'register' behind the "
                     "enrollment gate.")
        return
    peer_auth = {"uuid": config["uuid"], "privkey": config["privkey"]}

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
    # S2b: route-HA snapshot `shomescale diag` reads (daemon writes,
    # CLI read-only — same pattern as peers_cache.json).
    route_ha_diag_file = os.path.join(state_dir, "route_ha.json")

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

    # Fetch current keypair from server (handles key rotation recovery).
    # A PeerRevokedError here is fatal-by-design: it propagates.
    keys = fetch_my_keys(*_server(), node_id, peer_auth=peer_auth)
    if keys:
        local_gen = config.get("key_generation", 0)
        server_gen = keys["key_generation"]
        if server_gen > local_gen:
            logger.info("Key update: gen %d -> %d", local_gen, server_gen)
            config["privkey"] = keys["privkey"]
            config["pubkey"] = keys["pubkey"]
            config["key_generation"] = server_gen
            peer_auth["privkey"] = keys["privkey"]
            _persist_config(config, config_file)

    last_peers_hash = None
    last_key_gen = config.get("key_generation", 0)
    last_peer_check = 0
    consecutive_failures = 0
    wg_conf_file = os.path.join(os.path.dirname(config_file), "wg0.conf")

    def _apply_peers(peers, nat=None, apply_epoch=True):
        """Push a peer set into WireGuard + dnsmasq + disk cache.

        ``nat`` (S4 path-manager payload) participates in the hash: a path
        transition re-aims a peer and must re-sync the WG config.
        """
        nonlocal last_peers_hash, last_peer_check
        peers_json = json.dumps([peers, nat], sort_keys=True)
        peers_hash = hashlib.sha256(peers_json.encode()).hexdigest()
        materialize_peer_dns(peers)
        if peers_hash != last_peers_hash:
            logger.info("Peers changed, updating WireGuard config...")
            # Revoked peers are absent from the list; wg syncconf
            # removes them from the live interface automatically.
            conf_full = generate_conf(config, peers, include_interface=True,
                                      subnet=local_subnet, nat=nat)
            conf_sync = generate_conf(config, peers, include_interface=False,
                                      subnet=local_subnet, nat=nat)
            wg_update(conf_full, conf_sync, wg_conf_file=wg_conf_file)
            if not verify_listening_port(config):
                wg_restart(wg_conf_file)
                verify_listening_port(config)
            # Order per tick (§4.1): wg syncconf -> reconcile -> verify.
            # Runs immediately after any wg-quick up too.
            if route_mgr:
                try:
                    route_mgr.tick(peers, features, me=config["name"])
                except Exception as e:
                    logger.error("Route reconcile failed: %s", e)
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

    # S4: NAT traversal. Off by default => no STUN, no beacon peer, no path
    # manager; generated wg0.conf is byte-identical to pre-S4.
    nat_mgr = None
    nat_type = None
    beacon_endpoint = None
    if features.get("nat_traversal"):
        responders = config.get("stun_responders") or []
        if responders:
            nat_type, evidence = client_nat.classify_nat(
                responders, local_ip=local_ip)
            logger.info("NAT classification: %s (%s)", nat_type,
                        evidence.get("reason"))
        else:
            nat_type = client_nat.NAT_UNKNOWN
            logger.info("nat_traversal on, no stun_responders configured: "
                        "nat_type=unknown (observed-direct stays off)")
        beacon_endpoint = (config.get("beacon_endpoint")
                           or client_nat.beacon_endpoint_for(server_host))
        # Config trust boundary: an operator typo (or worse) in
        # beacon_endpoint must never reach wg0.conf raw. Refuse + log and
        # fall back to the derived server endpoint.
        canon_beacon = client_nat.canonical_beacon_endpoint(beacon_endpoint)
        if canon_beacon is None:
            logger.warning("Ignoring non-canonical beacon_endpoint %r in "
                           "config; falling back to %s", beacon_endpoint,
                           client_nat.beacon_endpoint_for(server_host))
            canon_beacon = client_nat.canonical_beacon_endpoint(
                client_nat.beacon_endpoint_for(server_host))
        beacon_endpoint = canon_beacon
        nat_mgr = PathManager(interface=shared.WG_INTERFACE)

    while not _stop_requested:
        active_host, active_port = _server()
        try:
            req = {"action": "hello", "uuid": node_id,
                   "port": config["listen_port"]}
            # Include local endpoint for LAN-direct mesh
            if local_ip:
                req["local_endpoint"] = f"{local_ip}:{config['listen_port']}"
            # S2: advertise LAN prefixes as REQUESTS (T3: approval gates them).
            if router_applier is not None:
                prefixes = [c["cidr"] for c in
                            candidate_routes(enumerate_interfaces())]
                # S2b presence gate: with wg0 down this node CANNOT serve a
                # prefix, so it withdraws its advertisements instead of
                # staying electable. Withdraw is the fast failover trigger
                # (ROUTE_FAILOVER_WITHDRAW_S path, client_routes.py); the
                # FailoverRig mirrors this exact gate.
                if prefixes and not is_up():
                    logger.info("wg0 not up: withdrawing advertised routes "
                                "(S2b HA presence gate)")
                    prefixes = []
                req["advertised_routes"] = prefixes
            if nat_mgr:
                req["nat_type"] = nat_type
            response = send_request(active_host, active_port, req,
                                    peer_auth=peer_auth)
            if response.get("revoked"):
                raise PeerRevokedError("server rejected heartbeat: peer revoked")

            if response["status"] != "ok":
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
                keys = fetch_my_keys(active_host, active_port, node_id,
                                     peer_auth=peer_auth)
                if keys:
                    server_gen = keys["key_generation"]
                    if server_gen > last_key_gen:
                        logger.info("Key rotation detected: gen %d -> %d",
                                   last_key_gen, server_gen)
                        config["privkey"] = keys["privkey"]
                        config["pubkey"] = keys["pubkey"]
                        config["key_generation"] = server_gen
                        # Keep our auth identity in sync with the rotated key.
                        peer_auth["privkey"] = keys["privkey"]
                        _persist_config(config, config_file)
                        last_key_gen = server_gen
                        # Force WG update regardless of peer hash
                        last_peers_hash = None

                # Fetch peer list. Identity rides the AUTH ENVELOPE
                # (security-train wg-keyproof), so the server can compute
                # per-viewer AllowedIPs (the prefix closure) and the
                # router-role payload without any client-claimed name.
                # S6 HA: only an epoch-certified payload may touch the
                # dataplane; stale payloads are refused loudly and we keep
                # running on the cached last-good peer set.
                peers_resp = send_request(active_host, active_port,
                                          {"action": "get_peers"},
                                          peer_auth=peer_auth)
                if peers_resp.get("revoked"):
                    raise PeerRevokedError("server denied peer list: peer revoked")
                if peers_resp.get("code") == 503:
                    logger.warning("Active server is store-unavailable; "
                                   "keeping cached peer set")
                elif peers_resp.get("status") == "ok":
                    accept, reason = guard.consider(peers_resp)
                    if not accept:
                        # T10: stale payload. LOUD. Stay on cached peers;
                        # we do NOT touch wg0/DNS from a rejected payload.
                        logger.error(
                            "REFUSING peer payload (reason=%s). Keeping %d "
                            "cached peers at epoch %s.", reason,
                            len(cached_peers), guard.last_good_epoch)
                    else:
                        peers = peers_resp["peers"]
                        if features.get("subnet_routing"):
                            # Prefix-collision guard at APPLY time (two homes
                            # both on 192.168.1.0/24 must never install the
                            # foreign route over the local subnet).
                            peers, _skipped = filter_local_overlaps(
                                peers, enumerate_interfaces())

                        # S2b route-HA wiring. Only when the server actually
                        # ships route_ha (a pre-S2b server keeps the old
                        # code path untouched): own approved prefixes arm
                        # the hairpin guard (warning + diag line), and the
                        # per-prefix blackhole pins carry the no-fallback
                        # rule (R1 D10).
                        route_ha = peers_resp.get("route_ha")
                        if route_mgr is not None and route_ha is not None:
                            own = sorted({
                                r["cidr"] for r in
                                (peers_resp.get("routes_self") or [])
                                if r.get("approved") and r.get("present")})
                            route_mgr.set_own_prefixes(own)
                            route_mgr.set_blackholes(
                                route_ha.get("blackholes") or [])

                        nat = None
                        if nat_mgr:
                            contexts = nat_mgr.peer_contexts(
                                peers, local_subnet=local_subnet,
                                my_nat=nat_type, local_ip=local_ip,
                                exclude_name=config["name"])
                            nat_mgr.sync(contexts)
                            nat = {"beacon_endpoint": beacon_endpoint,
                                   "aims": nat_mgr.aims()}

                        _apply_peers(peers, nat=nat)

                        # Router-role reconcile runs EVERY peer check: a
                        # revocation changes routes_self without necessarily
                        # changing the peer list hash, and the rollback matrix
                        # (§7.4) promises "<= 1 peer-check interval" to remove
                        # a prefix cluster-wide. It rides the SAME accepted
                        # payload as the peers: a rejected epoch never moves
                        # the routing plane either.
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

                        # S2b: the HA selection state (which router is
                        # primary, which prefixes are blackholed) can change
                        # without the peer hash changing — with route_ha in
                        # the netmap, routes reconcile EVERY peer check,
                        # the same rollback contract as the router role
                        # (§7.4: "<= 1 peer-check interval"). The diag
                        # snapshot feeds `shomescale diag` (hairpin line +
                        # per-prefix primary visibility).
                        if route_mgr is not None and route_ha is not None:
                            try:
                                route_mgr.tick(peers, features,
                                               me=config["name"])
                                _write_route_ha_diag(route_ha_diag_file,
                                                     route_mgr, route_ha)
                            except Exception as e:
                                logger.error("route HA reconcile failed: %s",
                                             e)
                    last_peer_check = now
                else:
                    logger.error("Peer fetch rejected: %s", peers_resp.get("msg"))

            # S4: per-peer path state machine. Health evidence is read-only
            # wg-show output; 10 s probe spacing is enforced inside tick().
            if nat_mgr:
                try:
                    transitions = nat_mgr.tick()
                    if transitions:
                        for t in transitions:
                            logger.info("PATH %s: %s -> %s kind=%s evidence=%s",
                                        t["peer"], t["from"], t["to"],
                                        t["kind"], t["evidence"])
                        try:
                            send_request(active_host, active_port, {
                                "action": "report_path",
                                "uuid": node_id,
                                "paths": nat_mgr.state_snapshot(),
                                "changed": transitions,
                            }, peer_auth=peer_auth)
                        except (ConnectionRefusedError, ConnectionError,
                                OSError, RuntimeError) as e:
                            logger.warning("report_path failed: %s", e)
                        # Re-aim takes effect on the next config sync: force it.
                        last_peers_hash = None
                        last_peer_check = 0
                except Exception as e:
                    logger.error("Path manager tick failed: %s", e)

        except PeerRevokedError as e:
            handle_revocation(config_file, wg_conf_file=wg_conf_file)
            logger.error("This node is revoked (%s). Daemon stopping.", e)
            break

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
    if is_configured():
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
