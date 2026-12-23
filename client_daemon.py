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
from client_dns import (setup_dns, clean_dns, resync_dns,
                        materialize_peer_dns,
                        apply_dns_policy, load_dns_policy, PEER_HOSTS)
import client_dns
import client_stub
import client_settings_ui
from client_features import load_features, log_effective_features
from client_routes import RouteManager
from client_router import RouterApplier, enumerate_interfaces, \
    candidate_routes, filter_local_overlaps
from client_path import PathManager
import client_nat

logger = logging.getLogger("shomescale-daemon")

_stop_requested = False

# P4: device-local stub surface entry points as MODULE attributes (same
# patchable convention as client_dns.STUB_PLACER): daemon-loop tests that
# simulate a proven tunnel must never touch real host addressing.
STUB_PLACER = client_stub.place
STUB_UI_START = client_settings_ui.start
STUB_UI_SHUTDOWN = client_settings_ui.shutdown

# P3: how often the applied resolver state is re-asserted (DHCP-renew /
# manager-restart drift recovery).
DNS_RESYNC_INTERVAL = 60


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

    S6b HA-03: failures are TYPED. A dead/unreachable control plane and a
    503 store_unavailable response (standby without the write lease) both
    raise StoreUnavailable instead of leaking a raw socket error — every
    caller (add/remove/ACL-change/get_peers) rides this same clean-fail
    contract, and the daemon loop treats it like a connection failure:
    back off, fail over, stay on the cached peer set.
    """
    from shomescale_auth import authed_request
    from shomescale_ha import StoreUnavailable
    try:
        resp = authed_request(server_host, server_port, req,
                              peer=peer_auth, timeout=timeout)
    except StoreUnavailable:
        raise
    except OSError as e:
        raise StoreUnavailable(
            "control plane unreachable (%s:%s): %s" % (server_host,
                                                       server_port, e)) from e
    if isinstance(resp, dict) and resp.get("code") == 503:
        raise StoreUnavailable(
            "store_unavailable from %s:%s: %s" % (server_host, server_port,
                                                  resp.get("msg", "")))
    return resp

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
    deletes the WG config file, wipes the private key from config.json AND
    destroys the durable peer cache + epoch file (S6b KEY-05: a revoked
    node's cached mesh must not survive to be advertised on a later boot —
    the durable cache can never outlive the key that certified it).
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
    state_dir = os.path.dirname(config_file)
    for path in (wg_conf_file,
                 os.path.join(state_dir, "peers_cache.json"),
                 os.path.join(state_dir, "epoch.json")):
        try:
            if os.path.exists(path):
                os.remove(path)
        except OSError:
            pass
    logger.error("Durable peer cache and epoch file destroyed with the "
                 "revoked identity (they must never outlive the key).")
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

    # S6b: the cache is SEALED under our node key (HMAC integrity) — a
    # local write-access attacker cannot edit the cached mesh and re-grant
    # revoked peers without breaking the tag, and a cache can never be
    # certified past our key's own expiry.
    cached = load_peer_cache(peer_cache_file, node_key=config.get("privkey"))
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
    # P2: re-apply the CACHED dns policy at boot. DNS state lives in the
    # netmap, but the rendered config and the policy cache are local —
    # so a directory-server outage costs neither resolution nor policy
    # (client-side materialisation decision, design §4.6.5).
    cached_dns_policy = load_dns_policy()
    if cached_dns_policy is not None:
        apply_dns_policy(cached_dns_policy,
                         accept_dns=config.get("accept_dns", True),
                         hosts_file=PEER_HOSTS,
                         zone_server=(servers_from_config(config) or
                                      [{"host": None}])[0]["host"])

    def _server():
        s = failover.active_server
        return s["host"], int(s.get("port", shared.DEFAULT_PORT))

    def _persist_epoch():
        try:
            with open(epoch_file, "w") as f:
                json.dump({"last_good_epoch": guard.last_good_epoch}, f)
        except OSError as e:
            logger.warning("Could not persist epoch: %s", e)

    # P3 (t_58bbde0e): DNS is applied ONLY once the session is proven:
    # tunnel up AND at least one guard-accepted server payload. A daemon
    # start against an unreachable directory server therefore leaves the
    # host resolver state byte-unchanged and never starts dnsmasq
    # (QA-L DNS-14). resync re-asserts the resolver after network
    # changes (DHCP renew) via the active adapter.
    payload_proven = {"ok": False}
    dns_gate = {"applied": None, "resync_at": 0.0}

    def _dns_apply_once():
        if dns_gate["applied"] is not None:
            return
        if not config.get("accept_dns", True):
            dns_gate["applied"] = False
            logger.info("accept_dns=false: device opted out of DNS "
                        "management; nothing applied (rollback-only)")
            try:
                clean_dns()
            except Exception as e:
                logger.warning("declined-DNS cleanup pass failed: %s", e)
            return
        if not payload_proven["ok"]:
            return
        try:
            up = is_up()
        except Exception:
            up = False
        if not up:
            logger.info("DNS apply deferred: tunnel not up yet")
            return
        try:
            st = setup_dns(_server()[0], server_dns_port=53,
                           accept_dns=True)
        except Exception as e:
            logger.error("DNS setup failed: %s", e)
            return
        dns_gate["applied"] = bool(st.get("applied"))
        if st.get("applied"):
            logger.info("DNS applied via %s adapter", st.get("adapter"))
        else:
            logger.warning("DNS not applied: %s", st.get("reason"))

    def _dns_resync():
        now = time.time()
        if dns_gate["applied"] and now >= dns_gate["resync_at"]:
            dns_gate["resync_at"] = now + DNS_RESYNC_INTERVAL
            try:
                resync_dns(_server()[0])
            except Exception as e:
                logger.warning("dns resync failed: %s", e)

    # --- P4: device-local stub surface (reserved Quad100 address) --------
    # The stub address + settings UI are the mesh-address/settings plane,
    # NOT the DNS-management plane: they run even when the device
    # declined accept_dns (the UI is where the flip happens). They still
    # ride the P3 connectivity gate — a daemon against an unreachable
    # control plane mutates NOTHING on the host.
    stub_gate = {"placed": None, "ui": None, "ui_retry_at": 0.0}

    def _stub_state():
        """State document for the settings UI (never raises)."""
        st = {"device": {"name": config.get("name"),
                         "uuid": (config.get("uuid") or "")[:8],
                         "internal_ip": config.get("internal_ip")},
              "accept_dns": bool(config.get("accept_dns", True)),
              "last_good_epoch": guard.last_good_epoch}
        for key, fn in (
            ("tunnel_up", lambda: is_up()),
            ("dns_applied", lambda: dns_gate["applied"]),
            ("dns_adapter", lambda: (client_dns._adapter_state_snapshot()
                                     or {}).get("adapter")),
            ("dns_policy", lambda: (lambda d: {
                "epoch": d.get("epoch"), "zone": d.get("zone"),
                "magicdns": d.get("magicdns")} if d else None)(
                    load_dns_policy())),
            ("stub", lambda: {"address": shared.STUB_ADDRESS,
                              "interface": client_stub.STUB_INTERFACE,
                              "placed": client_stub.is_placed(),
                              "ui_port": shared.STUB_UI_PORT,
                              "ui_bound": (stub_gate["ui"] or {}).get(
                                  "bound", [])}),
        ):
            try:
                st[key] = fn()
            except Exception as e:
                st[key] = {"error": str(e)}
        try:
            with open(PEER_HOSTS) as f:
                st["peers_resolvable"] = sum(
                    1 for line in f if line.strip()
                    and not line.startswith("#"))
        except OSError:
            st["peers_resolvable"] = 0
        return st

    def _ensure_stub_surface():
        if stub_gate["placed"] is None:
            if not payload_proven["ok"]:
                return
            try:
                up = is_up()
            except Exception:
                up = False
            if not up:
                return
            stub_gate["placed"] = bool(
                STUB_PLACER().get("ok"))
        if stub_gate["placed"] and stub_gate["ui"] is None:
            now = time.time()
            if now >= stub_gate["ui_retry_at"]:
                stub_gate["ui_retry_at"] = now + DNS_RESYNC_INTERVAL
                handle = STUB_UI_START(_stub_state, config_file)
                if handle:
                    stub_gate["ui"] = handle
                else:
                    logger.warning("stub settings UI start refused; retrying "
                                   "in %ds", DNS_RESYNC_INTERVAL)

    # A device that DECLINED DNS management runs its rollback-only pass at
    # boot even if the server is never reached (cleanup never needs the
    # control plane; application does).
    if not config.get("accept_dns", True):
        _dns_apply_once()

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
    # S6b: certification bound for the durable cache — the node key's own
    # expiry, when the control plane reports one (get_keys.expires_at);
    # None means "no server-side expiry known" (config TTL only).
    my_key_expires = keys.get("expires_at") if keys else None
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
                        epoch=guard.last_good_epoch,
                        # S6b certification: seal under our node key and
                        # bind the usable window to min(config TTL, our
                        # key's expiry). Peers added after this write are
                        # unreachable until a map refresh — that is the
                        # documented control-plane-outage bound (HA-03).
                        node_key=config.get("privkey"),
                        key_expires_at=my_key_expires,
                        config_ttl=config.get("peer_cache_ttl_seconds"))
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
        nat_mgr = PathManager(interface=shared.WG_INTERFACE)

    while not _stop_requested:
        active_host, active_port = _server()
        # P4: the settings UI flips accept_dns by rewriting config.json;
        # notice it here and re-run the standard apply/rollback pass
        # (resetting the applied gate is the ONLY re-entry point — no
        # second DNS code path exists).
        disk = load_config(config_file) or {}
        if "accept_dns" in disk and bool(disk["accept_dns"]) != \
                bool(config.get("accept_dns", True)):
            logger.info("accept_dns changed on disk (%s -> %s, settings UI); "
                        "re-evaluating DNS state",
                        config.get("accept_dns", True), disk["accept_dns"])
            config["accept_dns"] = bool(disk["accept_dns"])
            dns_gate["applied"] = None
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
                        # Fresh key material may carry a fresh expiry —
                        # re-bind the cache certification to it (S6b).
                        my_key_expires = keys.get("expires_at")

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
                # (A 503 standby never reaches here: send_request raises
                # StoreUnavailable — the loop's failover handler rotates
                # to the next server and the cached peer set stands.)
                if peers_resp.get("status") == "ok":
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

                        # P2: the DNS policy document rides the SAME
                        # accepted payload as the peers (DNS is state, not
                        # config files). A rejected epoch never moves DNS
                        # either — this sits inside the guard-approved
                        # branch. apply_dns_policy materialises the doc to
                        # the local cache itself, so everything after this
                        # point (rendering, `dns status`, `dns query`)
                        # reads local state; a directory-server outage
                        # strands nothing. Idempotent: identical bytes are
                        # not rewritten, so sequential updates never flap
                        # the resolver and nothing is ever restarted.
                        dns_doc = peers_resp.get("dns")
                        if dns_doc is not None:
                            try:
                                st = apply_dns_policy(
                                    dns_doc,
                                    accept_dns=config.get("accept_dns", True),
                                    hosts_file=PEER_HOSTS,
                                    zone_server=active_host)
                                if not st.get("applied"):
                                    logger.warning("dns policy not applied: %s",
                                                   st.get("reason"))
                            except Exception as e:
                                logger.error("dns policy apply failed: %s", e)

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

                        # P3: a guard-ACCEPTED payload is the connectivity
                        # proof. DNS may now be applied (if the tunnel is
                        # up too). Rejected epochs never reach this line.
                        payload_proven["ok"] = True
                        _dns_apply_once()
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

        _dns_resync()
        _ensure_stub_surface()
        time.sleep(shared.HEARTBEAT_INTERVAL)

    STUB_UI_SHUTDOWN(stub_gate["ui"])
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
