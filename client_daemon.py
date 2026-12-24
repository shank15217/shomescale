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
from client_wireguard import (ensure as ensure_wg, generate_conf, get_local_ip, is_up,
                               verify_listening_port, restart as wg_restart,
                               update as wg_update, wg_down)
from client_dns import setup_dns, clean_dns, materialize_peer_dns
from client_features import load_features, log_effective_features
from client_routes import RouteManager
from client_router import RouterApplier, enumerate_interfaces, \
    candidate_routes, filter_local_overlaps
from client_path import PathManager
import client_nat
import shomescale_lock as lockmod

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

# R2.1 TLS transport options for the daemon: populated from config.json by
# run() at daemon start; every send_request inherits them. An EMPTY dict
# means the legacy plaintext harness mode used by embedded unit tests —
# production daemons always go through run(), which sets these explicitly
# (tls=True unless config.server_plaintext opted into the hatch).
_TLS_OPTS: "dict[str, object]" = {}


def _transport_from_config(config):
    """Derive R2.1 transport kwargs from config.json (pin / plaintext)."""
    global _TLS_OPTS
    insecure = bool((config or {}).get("server_plaintext"))
    _TLS_OPTS = {
        "server_fingerprint": (config or {}).get("server_fingerprint"),
        "insecure_plaintext": insecure,
        "tls": not insecure,
    }
    if not (config or {}).get("server_fingerprint") and not insecure:
        logger.warning(
            "Server certificate is NOT pinned (TOFU). Re-register with "
            "--server-fingerprint or copy server.crt's sha256 into "
            "config.json['server_fingerprint'] to pin server identity.")
    return _TLS_OPTS


def send_request(server_host, server_port, req, timeout=10, peer_auth=None):
    """Send a JSON request to the server, transparently authenticating.

    peer_auth: {"uuid": ..., "privkey": ...} - proves possession of our
    WireGuard private key (shomescale-auth-v1 wg-keyproof). The key itself
    is never sent. Transport: TLS 1.3 with pinned server identity per
    _TLS_OPTS (R2.1).
    """
    from shomescale_auth import authed_request
    return authed_request(server_host, server_port, req,
                          peer=peer_auth, timeout=timeout, **_TLS_OPTS)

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

def lock_filter_peers(engine, peers, state_dir):
    """R2.6 data-path enforcement: split the netmap by node-key sig.

    A peer whose node key does NOT carry a valid approval signature from
    a TLK trusted at OUR local head never reaches wg0, dnsmasq or the
    peer cache. Dropped peers are written to state/locked_out.json with
    the EXACT approval command an operator must run on a signing node.
    Pure over `peers`; the only side effect is the locked_out report.
    """
    kept, dropped = [], []
    for p in peers:
        (kept if engine.verify_peer(p) else dropped).append(p)
    locked_out = [{"pubkey": p.get("pubkey"), "name": p.get("name"),
                   "cmd": "client lock sign nodekey:%s tlpub:%s"
                          % (p.get("pubkey"), engine.tlpub)}
                  for p in dropped]
    shared.write_private_json(
        os.path.join(state_dir, lockmod.LOCKED_OUT_FILE),
        {"updated": time.time(), "head": engine.head(),
         "peers": locked_out})
    return kept, locked_out


def _persist_config(config, config_file):
    with open(config_file, "w") as f:
        json.dump(config, f, indent=2)
    os.chmod(config_file, 0o600)


def run(config, config_file, server_host=None, server_port=None):
    """Public entry: scope the R2.1 transport policy to this run().

    _TLS_OPTS is process-global so that every helper in the daemon loop
    inherits the pin/plaintext policy; scoping it to run()'s lifetime (and
    resetting to the legacy-harness default on exit) keeps embedded tests
    that call fetch_my_keys/send_request directly unaffected by a
    previously-executed run().
    """
    try:
        return _run_daemon(config, config_file, server_host, server_port)
    finally:
        global _TLS_OPTS
        _TLS_OPTS = {}


def _run_daemon(config, config_file, server_host=None, server_port=None):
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
    # R2.1: transport policy (TLS + pin, or the explicit plaintext hatch)
    # comes from config.json and applies to every request this daemon makes.
    _transport_from_config(config)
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

    # Reconcile our key generation with the server (handles rotation
    # recovery). v2 peers drive their own client-side rotation; legacy
    # escrowed peers fetch the server-minted keypair.
    # A PeerRevokedError here is fatal-by-design: it propagates.
    keys = fetch_my_keys(*_server(), node_id, peer_auth=peer_auth)
    if keys and keys.get("key_expired"):
        # R2.5 self-recovery: expired key + both keys still on disk =
        # rotate to re-authenticate. This is exactly what an ONLINE
        # expired node is supposed to do without operator help.
        logger.warning("Node key expired at boot; driving client-side "
                       "rotation to re-authenticate...")
        if v2_key_sync(*_server(), config, config_file, peer_auth):
            config = load_config(config_file)
    elif keys and keys.get("rotation_required"):
        if keys["key_generation"] > config.get("key_generation", 0) or \
                config.get("key_schema") != 2:
            v2_key_sync(*_server(), config, config_file, peer_auth)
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

    # --- R2.6 tailnet lock ------------------------------------------------
    # The TLK is ALWAYS load-or-create (LockEngine ctor does it even when
    # the lock is off) so this node can sign the moment a chain appears.
    # Enforcement state lives in our own tka.json: the coordinator only
    # relays opaque bytes. Adoption of a coordinator-advertised chain is
    # TOFU-at-enablement (documented limitation, docs/THREAT_MODEL.md).
    lock_engine = lockmod.LockEngine(state_dir,
                                     no_state=bool(
                                         config.get("lock_no_state")))
    if lock_engine.enabled:
        logger.info("lock: ENFORCING (head %s, %d signing key(s), "
                    "can_sign=%s)", str(lock_engine.head())[:12],
                    lock_engine.key_count(), lock_engine.can_sign())
    lock_warned = set()   # log-once discipline per warning key

    def _lock_warn_once(key, msg, *args):
        if key not in lock_warned:
            lock_warned.add(key)
            logger.warning(msg, *args)
    # --- R2.8 Serve: TLS material lifecycle + publisher -----------------
    # CA pin (TOFU) at daemon start; node-cert renewal at 2/3 lifetime on
    # the peer-check interval; live listeners reconciled against serve.json
    # every loop tick. Bind address comes STRICTLY from the netmap-issued
    # tailnet IP (config['internal_ip']) — never from an operator flag.
    import shomescale_serve as serve
    serve_mgr = None
    try:
        fp = serve.fetch_ca(state_dir, server_host, server_port, peer_auth)
        if fp:
            logger.info("Serve: CA pinned sha256:%s…", fp[:12])
    except Exception as e:
        logger.error("Serve: CA fetch failed: %s", e)
    try:
        def _gate_factory(spec, _auth=peer_auth, _host=server_host,
                          _port=server_port, _name=config["name"]):
            provider = serve.make_coordinator_policy_provider(
                _host, _port, _auth)
            return serve.PolicyGate(_name, provider)
        serve_mgr = serve.ServeManager(
            state_dir, lambda: config["internal_ip"], _gate_factory)
        if serve.load_serve_config(state_dir)["services"]:
            serve_mgr.tick()
    except Exception as e:
        logger.error("Serve manager init failed: %s", e)
        serve_mgr = None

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
                req["advertised_routes"] = [
                    c["cidr"] for c in candidate_routes(enumerate_interfaces())]
            if nat_mgr:
                req["nat_type"] = nat_type
            response = send_request(active_host, active_port, req,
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
                if v2_key_sync(*_server(), config, config_file, peer_auth):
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
                _idx, delay = failover.mark_failure()
                logger.info("HA: backing off %.1fs before next server", delay)
                time.sleep(delay)
                continue

            failover.mark_success(response)  # keeps epoch bookkeeping warm
            consecutive_failures = 0

            # R2.8 Serve: listeners follow serve.json every tick (cheap
            # content hash; per-service errors are retried here).
            if serve_mgr is not None:
                try:
                    serve_mgr.tick()
                except Exception as e:
                    logger.error("Serve tick failed: %s", e)

            # R2.8 Serve: renew the node cert at 2/3 lifetime. Independent
            # of serve.json: renew whenever a cert exists, so a cert stays
            # valid even if services come and go.
            try:
                if serve.renew_node_cert_if_needed(
                        state_dir, active_host, active_port, peer_auth):
                    logger.info("Serve: node TLS cert renewed (2/3 "
                                "lifetime reached)")
            except Exception as e:
                logger.warning("Serve cert renewal failed: %s", e)

            now = time.time()
            if now - last_peer_check > shared.PEER_CHECK_INTERVAL:
                # Reconcile our keys with the server: legacy escrowed
                # peers FETCH the server-minted keypair; v2 peers answer
                # a generation bump with their own proven client-side
                # rotation (the server cannot mint keys for them).
                keys = fetch_my_keys(active_host, active_port, node_id,
                                     peer_auth=peer_auth)
                if keys and keys.get("key_expired"):
                    logger.info("Server reports our key expired "
                                "(gen %s): rotating client-side to "
                                "re-authenticate",
                                keys.get("key_generation"))
                    if v2_key_sync(active_host, active_port, config,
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
                        _persist_config(config, config_file)
                        last_key_gen = server_gen
                        # Force WG update regardless of peer hash
                        last_peers_hash = None

                # --- R2.6 lock: replicate chain + self-approval ----------
                # Fetch (and TOFU-adopt) the AUM chain BEFORE enforcing,
                # so verification runs against the freshest head we know.
                if lock_engine.enabled or response.get("lock_head"):
                    try:
                        cs = send_request(active_host, active_port,
                                          {"action": "lock_aum_since",
                                           "head": lock_engine.head()},
                                          peer_auth=peer_auth)
                        if cs.get("status") == "ok":
                            old_head = lock_engine.head()
                            adopting = (old_head is None
                                        and bool(cs.get("aums")))
                            if cs.get("aums"):
                                lock_engine.ingest(cs["aums"])
                            if lock_engine.head() != old_head:
                                logger.info("lock: chain head -> %s (%d "
                                            "signing key(s))",
                                            str(lock_engine.head())[:12],
                                            lock_engine.key_count())
                                if adopting:
                                    logger.warning(
                                        "lock: ADOPTED the coordinator's "
                                        "chain (head %s) — first sight is "
                                        "TOFU. Verify the hash out-of-band: "
                                        "`client lock verify`",
                                        str(lock_engine.head())[:12])
                                # Head move can change who verifies: force
                                # a wg0 re-sync this tick.
                                last_peers_hash = None
                        elif cs.get("code") == "not_supported":
                            _lock_warn_once(
                                "backend",
                                "lock is ON locally but this coordinator's "
                                "store backend carries no lock relay; the "
                                "chain cannot replicate — nodes will "
                                "diverge")
                    except (ConnectionError, OSError, RuntimeError) as e:
                        logger.warning("lock chain fetch failed (%s); "
                                       "enforcing on local TKA state", e)
                    # Our OWN node key must carry a valid sig too, else WE
                    # are the peer everyone locks out. Auto self-approve
                    # iff our TLK is trusted (covers post-rotation re-sig).
                    if lock_engine.enforcing:
                        own = config.get("pubkey", "")
                        own_ok = lock_engine.verify_peer(
                            {"pubkey": own,
                             "node_key_sig":
                                 response.get("own_node_key_sig") or {}})
                        if not own_ok:
                            own_sig = lock_engine.sign_own_node_key(own)
                            if own_sig:
                                try:
                                    sig_resp = send_request(
                                        active_host, active_port,
                                        {"action": "nodekey_sig_publish",
                                         "node_pub": own,
                                         "tlpub": own_sig["tlpub"],
                                         "sig": own_sig["sig"]},
                                        peer_auth=peer_auth)
                                    if sig_resp.get("status") == "ok":
                                        logger.info(
                                            "lock: self-approved own node "
                                            "key under TLK %s",
                                            own_sig["tlpub"][:24])
                                    else:
                                        logger.warning(
                                            "lock: self-approval publish "
                                            "failed: %s",
                                            sig_resp.get("msg"))
                                except (ConnectionError, OSError,
                                        RuntimeError) as e:
                                    logger.warning(
                                        "lock: self-approval publish error:"
                                        " %s", e)
                            else:
                                _lock_warn_once(
                                    "own-unsigned",
                                    "lock: own node key %s… is NOT approved "
                                    "and local TLK %s… is not in the "
                                    "signing set. On a signing node run: "
                                    "`client lock sign nodekey:%s`",
                                    own[:12], lock_engine.tlpub[:24], own)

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
                elif peers_resp.get("status") == "pending_approval":
                    # R2.4: enrolled but awaiting operator approval — the
                    # server refuses every netmap until `server approve`.
                    logger.warning(
                        "Device %s awaits approval (operator: shomescale "
                        "server approve %s); no peers served yet.",
                        config.get("name"),
                        config.get("device_id") or config.get("uuid", "?"))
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
                        # R2.6 data-path enforcement BEFORE wg0/DNS/cache:
                        # a peer without a valid node-key approval sig is
                        # dropped into state/locked_out.json (with the
                        # exact sign command) and never touches wg0.
                        if lock_engine.enabled:
                            peers, locked_out = lock_filter_peers(
                                lock_engine, peers, state_dir)
                            if lock_engine.enforcing:
                                for ent in locked_out:
                                    _lock_warn_once(
                                        "drop:" + str(ent["pubkey"]),
                                        "lock: dropped peer %s (%s…): node "
                                        "key has no valid approval "
                                        "signature. Approve it on a signing "
                                        "node: %s",
                                        ent["name"],
                                        str(ent["pubkey"])[:12], ent["cmd"])
                        if features.get("subnet_routing"):
                            # Prefix-collision guard at APPLY time (two homes
                            # both on 192.168.1.0/24 must never install the
                            # foreign route over the local subnet).
                            peers, _skipped = filter_local_overlaps(
                                peers, enumerate_interfaces())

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

    if serve_mgr is not None:
        try:
            serve_mgr.stop_all()
            logger.info("Serve: listeners stopped.")
        except Exception as e:
            logger.error("Serve shutdown failed: %s", e)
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
