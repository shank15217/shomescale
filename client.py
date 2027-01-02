#!/usr/bin/env python3
"""shomescale client CLI entry point.

Thin dispatch to the actual modules:
  - client_daemon    (heartbeat loop, reconnection)
  - client_wireguard (WG install, keys, config, interface)
  - client_dns       (dnsmasq + resolv.conf)
"""

import argparse
import json
import logging
import os
import sys
import time
from typing import NoReturn

import shared
from shomescale_protocol import send_json, recv_json

logger = logging.getLogger("shomescale-client")


def _wait_timeout_default(fallback=10.0, env=None):
    """R10-M10: ``shomescale wait --timeout`` default from the environment.

    The ``shomescale-online`` unit sets ``SHOMESCALE_WAIT_TIMEOUT`` (300 s
    shipped) so operators can retune the boot wait with a systemd drop-in
    instead of editing the unit. An explicit ``--timeout`` on the command
    line still wins (argparse default is only consulted when the flag is
    absent); a non-numeric value warns on stderr and falls back — the CLI
    must never die on a typo'd env value.
    """
    env = os.environ if env is None else env
    raw = (env.get("SHOMESCALE_WAIT_TIMEOUT") or "").strip()
    if not raw:
        return fallback
    try:
        return float(raw)
    except ValueError:
        print("warning: ignoring non-numeric SHOMESCALE_WAIT_TIMEOUT=%r"
              % raw, file=sys.stderr)
        return fallback


def _resolve_paths():
    """Resolve file paths to absolute.

    P9: packaged installs run with ``StateDirectory=shomescale`` — if
    ``SHOMESCALE_STATE_DIR`` is set (or the production state dir exists),
    identity lives at ``<state-dir>/state.json``; dev checkouts keep the
    historical script-directory layout.
    """
    env_dir = os.environ.get("SHOMESCALE_STATE_DIR")
    if env_dir:
        d = env_dir
        name = "state.json"
    else:
        d = os.path.dirname(os.path.realpath(__file__))
        name = "config.json"
    return {
        "config":  os.path.join(d, name),
        "wg_conf": os.path.join(d, "wg0.conf"),
        "pid":     os.path.join(d, "client.pid"),
        "log":     os.path.join(d, "client.log"),
        # P7 snapshot files maintained by the daemon (atomic writes)
        "health":  os.path.join(d, "health.json"),
        "metrics": os.path.join(d, "metrics.prom"),
        # P8 flow store (created only when flows_enabled)
        "flows":   os.path.join(d, "flows.db"),
    }


def _load_config(path):
    import shomescale_state
    obj, recovered = shomescale_state.read_json_with_fallback(path)
    if recovered:
        logger.warning("state at %s was missing/corrupt; recovered from %s",
                       path, recovered)
    return obj


def _save_config(path, config):
    # G7 / QA-L DEP-01: live state only via os.replace-backed atomic write.
    import shomescale_state
    shomescale_state.write_json_atomic(path, config)


def _send_request(host, port, req, timeout=10, pin=None,
                  insecure_plaintext=False):
    """One request over the R2.1 transport. Returns (response, fingerprint).

    TLS 1.3 + ALPN shomescale/2 by default; `pin` (sha256 of the server
    certificate) is enforced when given, and the observed fingerprint is
    returned for trust-on-first-use storage. insecure_plaintext is the
    explicit, loudly-logged plaintext hatch, removed at
    shared.PLAINTEXT_HATCH_REMOVAL.
    """
    import shomescale_transport
    sock, observed_fp = shomescale_transport.connect(
        host, port, timeout=timeout, pin=pin,
        insecure_plaintext=insecure_plaintext)
    try:
        send_json(sock, req)
        return recv_json(sock), observed_fp
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_register(server_host, server_port, name, listen_port, paths,
                 legacy=False, auth_key=None, key_expiry_days=None,
                 server_fingerprint=None, insecure_plaintext=False):
    if key_expiry_days is not None:
        import shomescale_lifecycle as lifecycle
        try:
            key_expiry_days = lifecycle.validate_expiry_days(key_expiry_days)
        except ValueError as e:
            logger.error("Bad --key-expiry: %s (allowed: 1..180 days)", e)
            sys.exit(2)
    import shomescale_transport
    from client_wireguard import ensure, get_local_ip
    ensure()
    state_dir = os.path.dirname(paths["config"]) or "."
    config = _load_config(paths["config"])
    if config:
        v2_installed = os.path.exists(os.path.join(state_dir, "node.key")) \
            or config.get("key_schema") == 2
        if v2_installed and config.get("uuid"):
            logger.warning("Already registered as %s (%s) with "
                           "client-generated keys", config["name"],
                           config.get("internal_ip", "?"))
            return
        if not config.get("privkey"):
            # Revocation wipe (client_daemon.handle_revocation): config keeps
            # name/uuid but holds no credentials AND no local key files
            # survive. Unrevoking server-side does NOT restore them;
            # recovery is a manual operator step.
            logger.error(
                "config.json exists but holds no credentials (node was "
                "revoked?). Unrevoking on the server does not restore them. "
                "To RE-ENROLL (new identity): delete %s and %s, then run "
                "register again (set SHOMESCALE_ENROLL_TOKEN if the server "
                "requires one). To restore the SAME identity instead, follow "
                "README 'Recovering a revoked node' (Path A).",
                paths["config"], paths["wg_conf"])
            return
        logger.warning("Already registered as %s (%s)", config["name"], config["internal_ip"])
        return

    # Detect local IP for local mesh
    local_ip = get_local_ip()
    local_endpoint = f"{local_ip}:{listen_port}" if local_ip else None

    # Registration is the bootstrap trust anchor; if the server sets
    # SHOMESCALE_ENROLL_TOKEN, present it from our environment (never in
    # source or config on disk).
    from shomescale_auth import ENROLL_TOKEN_ENV
    enroll = os.environ.get(ENROLL_TOKEN_ENV)

    if legacy and auth_key:
        logger.error("--auth-key requires key-hierarchy v2: drop --legacy")
        return
    if legacy:
        # LEGACY path (pre-R2.2 coordinator): the server generates the
        # keypair and hands back the private half. Only needed when the
        # coordination host predates key-hierarchy v2; the private key
        # lands in config.json and the node stays in the escrow
        # quarantine until it migrates.
        req = {
            "action": "register", "name": name, "pubkey": "",
            "port": listen_port,
        }
        if key_expiry_days is not None:
            req["key_expiry_days"] = key_expiry_days
        if enroll:
            req["enroll_token"] = enroll
        if local_endpoint:
            req["local_endpoint"] = local_endpoint
        resp = _send_request(server_host, server_port, req)
        if resp["status"] == "ok":
            config = {
                "name": name,
                "uuid": resp.get("uuid", ""),
                "privkey": resp.get("privkey", ""),
                "pubkey": resp.get("pubkey", ""),
                "key_generation": 1,
                "internal_ip": resp["internal_ip"],
                "listen_port": listen_port,
                "server_host": server_host, "server_port": server_port,
            }
            if local_ip:
                config["local_ip"] = local_ip
            _save_config(paths["config"], config)
            logger.info("Registered (LEGACY escrow) as %s (ID: %s) with IP %s",
                        name, config["uuid"], config["internal_ip"])
            logger.warning("This node holds a SERVER-generated private key; "
                           "upgrade the coordinator and restart the daemon "
                           "to migrate to client-generated keys.")
        else:
            logger.error("Registration failed: %s", resp.get("msg", "Unknown error"))
        return

    # KEY-HIERARCHY v2 (R2.2): the client generates EVERYTHING. The
    # device key (Ed25519) is this machine's durable identity; the node
    # key (X25519 = WireGuard key) never leaves this host — only its
    # public half is transmitted, signed by the device key.
    import shomescale_identity as ident
    import shomescale_serve as serve
    device_pub, device_seed = ident.load_or_create_device_key(state_dir)
    node_priv, node_pub = ident.load_or_create_node_key(state_dir)
    enroll_msg, device_sig = ident.sign_enroll(device_seed, device_pub,
                                               node_pub, name)
    # R2.8 Serve: the node TLS keypair is generated HERE; only the public
    # half goes on the wire (the CA never sees a TLS private key).
    _, tls_pub = serve.load_or_create_node_tls_key(state_dir)
    req = {
        "action": "register", "name": name, "port": listen_port,
        "device_pub": device_pub, "node_pub": node_pub,
        "enroll": enroll_msg, "device_sig": device_sig,
        "tls_pub": tls_pub,
    }
    if key_expiry_days is not None:
        req["key_expiry_days"] = key_expiry_days
    if auth_key:
        # R2.4: the auth key REPLACES the shared enrollment token and is
        # NEVER persisted — it lives only inside this one request.
        req["auth_key"] = auth_key
    elif enroll:
        req["enroll_token"] = enroll
    if local_endpoint:
        req["local_endpoint"] = local_endpoint
    try:
        resp, observed_fp = _send_request(
            server_host, server_port, req,
            pin=server_fingerprint, insecure_plaintext=insecure_plaintext)
    except shomescale_transport.TransportError as e:
        # Pin mismatch / ALPN / server-refused-plaintext: LOUD and non-zero
        # (acceptance: wrong pin => pinned_cert_mismatch + exit != 0).
        logger.error("Registration refused [%s]: %s", e.code, e)
        sys.exit(1)
    if resp["status"] == "ok":
        config = {
            "name": name,
            "uuid": resp.get("uuid", ""),
            "device_id": resp.get("device_id", ""),
            "key_schema": 2,
            "pubkey": node_pub,
            "key_generation": resp.get("key_generation", 1),
            "internal_ip": resp["internal_ip"],
            "listen_port": listen_port,
            "server_host": server_host, "server_port": server_port,
            # R2.1: server identity pin. TOFU-on-first-register: whatever
            # the server presented on this first trusted exchange becomes
            # the pin enforced on every later connection.
            "server_fingerprint": observed_fp or "",
        }
        if insecure_plaintext:
            config["server_plaintext"] = True
        # Identity-proof anchor for the Serve edge: pinned server signing
        # public key (verifies signed device records in peer entries).
        if resp.get("server_pub"):
            config["server_pub"] = resp["server_pub"]
        if local_ip:
            config["local_ip"] = local_ip
        _save_config(paths["config"], config)
        # R2.8 auto-issue at enrollment: install the signed node cert and
        # TOFU-pin the CA. Serve material failing must NEVER fail the mesh
        # enrollment — the daemon retries via ca_issue/get_ca.
        try:
            if resp.get("cert_pem"):
                serve.install_node_cert(state_dir, resp["cert_pem"],
                                        float(resp["not_before"]),
                                        float(resp["not_after"]))
            ca_pem = resp.get("ca_cert")
            if ca_pem:
                serve.install_ca_cert(state_dir, ca_pem)
        except serve.ServeError as e:
            logger.error("Serve TLS material not installed: %s "
                         "(mesh enrollment itself succeeded)", e)
        if resp.get("tls_issue_error"):
            logger.warning("Coordinator did not issue a Serve cert: %s",
                           resp["tls_issue_error"])
        logger.info("Registered as %s (device %s) with IP %s — node key is "
                     "local-only (state/node.key)", name,
                     config["device_id"] or config["uuid"],
                     config["internal_ip"])
        if config["server_fingerprint"]:
            logger.info("Server identity pinned: sha256:%s "
                        "(stored in %s as server_fingerprint)",
                        config["server_fingerprint"], paths["config"])
        if local_ip:
            logger.info("Local mesh: LAN IP %s, local endpoint %s",
                        local_ip, local_endpoint)
        logger.info("DNS names: %s.shomescale, %s.shomescale",
                     name, config["uuid"][:8])
    elif resp["status"] == "pending_approval":
        # R2.4 device approval: identity + credentials are provisioned,
        # but the server refuses netmaps until an operator approves.
        config = {
            "name": name,
            "uuid": resp.get("uuid", ""),
            "device_id": resp.get("device_id", ""),
            "key_schema": 2,
            "pubkey": node_pub,
            "key_generation": resp.get("key_generation", 1),
            "internal_ip": resp.get("internal_ip", ""),
            "listen_port": listen_port,
            "server_host": server_host, "server_port": server_port,
            "pending_approval": True,
        }
        if local_ip:
            config["local_ip"] = local_ip
        _save_config(paths["config"], config)
        logger.warning("Enrolled as %s but AWAITING APPROVAL: the server "
                       "refuses netmaps until an operator runs "
                       "`shomescale server approve %s`",
                       name, config["device_id"] or config["uuid"])
    else:
        logger.error("Registration failed: %s", resp.get("msg", "Unknown error"))


def cmd_rotate(server_host, server_port, paths):
    """`client rotate` (R2.5): client-driven node-key rotation proving
    BOTH the current node key (auth-v1 proof-of-possession) and the
    device key (Ed25519 over the canonical rotate message). This is the
    operator one-liner for routine key churn AND the sanctioned re-auth
    for a node whose key just expired.
    """
    from client_daemon import v2_key_sync, load_config
    config = load_config(paths["config"])
    if not config or not config.get("uuid"):
        logger.error("Not registered (no config.json with uuid). Run "
                     "'register' first.")
        sys.exit(1)
    host = server_host or config.get("server_host")
    port = server_port or config.get("server_port") or shared.DEFAULT_PORT
    if not host:
        logger.error("No server host: pass --server or register first.")
        sys.exit(1)
    import shomescale_identity as ident
    state_dir = os.path.dirname(paths["config"]) or "."
    has_node_key = os.path.exists(os.path.join(state_dir,
                                               ident.NODE_KEY_FILE))
    if has_node_key or config.get("key_schema") == 2:
        node_priv, _node_pub = ident.load_or_create_node_key(state_dir)
        peer_auth = {"uuid": config["uuid"], "privkey": node_priv}
        migrate = False
    elif config.get("privkey"):
        # Legacy escrowed node: rotate doubles as the one-time migration
        # off the server-held private key.
        peer_auth = {"uuid": config["uuid"], "privkey": config["privkey"]}
        migrate = True
    else:
        logger.error("No usable node key (and no escrowed privkey to "
                     "migrate from). If this node was revoked, re-enroll "
                     "(README 'Recovering a revoked node').")
        sys.exit(1)
    ok = v2_key_sync(host, port, config, paths["config"], peer_auth,
                     migrate=migrate)
    if ok:
        config = load_config(paths["config"])
        from shomescale_auth import AUTH_GRACE_SECONDS
        logger.info("Node key rotated (generation %s). The old key may "
                    "still fetch keys for %ds, then dies.",
                    config.get("key_generation"), AUTH_GRACE_SECONDS)
    else:
        logger.error("Rotation refused by the server (see messages above). "
                     "If the node key is EXPIRED and rotation failed, ask "
                     "an admin: server extend <name> --minutes 30.")
        sys.exit(1)


def cmd_start(server_host, server_port, bg=False, paths=None):
    from client_daemon import run, daemonize, daemonize_check_stale, load_config

    config = load_config(paths["config"])
    if not config:
        logger.error("Not registered. Run 'register' first.")
        return

    if bg:
        if daemonize_check_stale(paths["pid"]):
            print("Daemon already running.")
            sys.exit(1)
        daemonize(paths["log"], paths["pid"])
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
            handlers=[logging.FileHandler(paths["log"])],
        )
    else:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(levelname)s %(message)s",
        )

    run(config, paths["config"], server_host, server_port)


def cmd_stop(paths):
    from client_daemon import stop as daemon_stop
    from client_wireguard import is_configured, wg_down

    if is_configured():
        wg_down(paths["wg_conf"])

    daemon_stop(paths["config"])

    if os.path.exists(paths["pid"]):
        try:
            with open(paths["pid"]) as f:
                pid = int(f.read().strip())
            os.kill(pid, 15)
            logger.info("Sent SIGTERM to daemon (PID %d).", pid)
        except OSError:
            pass
        os.remove(paths["pid"])


def _paths_status(config_file):
    """R10-DIAG: per-peer ladder summary for ``status`` (read-only).

    Reads the daemon-written ``path_state.json`` — no daemon round-trip,
    so it answers "why is this pair local/public/relayed/blocked?" even
    during a control-plane outage. None when the ladder has never run.
    Values are already bounded metadata on disk (daemon-sanitized);
    nothing here re-emits secrets, only rung facts + reasons.
    """
    path = os.path.join(os.path.dirname(config_file) or ".",
                        "path_state.json")
    try:
        with open(path) as f:
            payload = json.load(f)
    except (OSError, ValueError):
        return None
    peers = {}
    counts = {}
    for name, p in sorted((payload.get("peers") or {}).items()):
        ev = p.get("evidence") or {}
        entry = {
            "state": p.get("state"),
            "sub_label": p.get("sub_label"),
            "aim": p.get("aim"),
            "endpoint": p.get("aim_endpoint"),
            "ladder": p.get("ladder"),
            "blocked_reason": p.get("blocked_reason"),
            "handshake_age_s": p.get("handshake_age_s",
                                     ev.get("last_handshake_age")),
            "rx_bytes": p.get("rx_bytes", ev.get("rx_bytes")),
            "tx_bytes": p.get("tx_bytes", ev.get("tx_bytes")),
            "transfer_age_s": p.get("transfer_age_s"),
            "reason": p.get("reason"),
            "kick": p.get("kick"),
            "last_transition": p.get("last_transition"),
            "transitions": (p.get("transitions") or [])[-5:],
        }
        peers[name] = entry
        rung = p.get("state") or "UNKNOWN"
        counts[rung] = counts.get(rung, 0) + 1
    return {"updated": payload.get("updated"),
            "thresholds": payload.get("thresholds"),
            "counts": counts, "peers": peers,
            "note": "RELAY_TLS reserved-empty: no TLS relay tier in "
                    "this release"}


def cmd_status(server_host, server_port, paths, as_json=False):
    from client_wireguard import is_up
    from client_daemon import daemonize_check_stale, load_config as load_conf

    config = load_conf(paths["config"])
    running = daemonize_check_stale(paths["pid"])
    iface_up = is_up()

    if as_json:
        # P7: machine-readable status. The health array is the SAME
        # object the daemon's gauge is computed from (health.json),
        # plus locally observed conditions. No server round-trip —
        # `status --json` must work during a control-plane outage.
        import shomescale_health
        health_msgs = []
        if os.path.exists(paths["health"]):
            try:
                with open(paths["health"]) as f:
                    health_msgs = json.load(f).get("messages", [])
            except (OSError, ValueError):
                health_msgs = []
        seen = {m.get("code") for m in health_msgs}
        for code, active in (("daemon_stopped", not running),
                             ("interface_down", not iface_up),
                             ("not_registered", not config)):
            if active and code not in seen:
                meta = shomescale_health.HEALTH_CODES[code]
                health_msgs.append({"code": code,
                                    "severity": meta["severity"],
                                    "title": meta["title"],
                                    "since": None, "ids": {},
                                    "fields": {"observed_by": "cli"}})
                seen.add(code)
        paths_status = _paths_status(paths["config"])
        print(json.dumps({
            "daemon_running": running,
            "interface_up": iface_up,
            "name": config["name"] if config else None,
            "internal_ip": config["internal_ip"] if config else None,
            "listen_port": config["listen_port"] if config else None,
            "health": health_msgs,
            "paths": paths_status,
            "metrics_file": paths["metrics"]
                            if os.path.exists(paths["metrics"]) else None,
        }, indent=2))
        return

    print(f"Daemon running: {running}")
    print(f"WireGuard interface up: {iface_up}")
    if config:
        print(f"Name: {config['name']}")
        print(f"Internal IP: {config['internal_ip']}")
        print(f"Listen Port: {config['listen_port']}")
    else:
        print("Not registered.")
    # R10-DIAG: one-line ladder posture; `diag` renders the full why.
    ps = _paths_status(paths["config"])
    if ps and ps["peers"]:
        print("Paths: %s (shomescale diag for the per-peer why)"
              % (", ".join("%s=%d" % kv
                           for kv in sorted(ps["counts"].items()))))
    elif ps:
        print("Paths: ladder on, no peers yet")
    else:
        print("Paths: no ladder state (daemon not started, or "
              "nat_traversal off)")
    # R2.6: peers this node's lock enforcement dropped, with the exact
    # approval command (card §2: status shows the exact lock sign command).
    import shomescale_lock as lockmod
    lo_path = os.path.join(os.path.dirname(paths["config"]) or ".",
                           lockmod.LOCKED_OUT_FILE)
    if os.path.exists(lo_path):
        try:
            with open(lo_path) as f:
                lo = json.load(f)
        except (OSError, ValueError):
            lo = {}
        entries = lo.get("peers") or []
        if entries:
            print(f"Locked out by tailnet lock ({len(entries)}) — approve "
                  f"on a signing node:")
            for ent in entries:
                print(f"  - {ent.get('name')} "
                      f"({str(ent.get('pubkey'))[:12]}…): {ent.get('cmd')}")
    if server_host:
        # get_peers now requires an authenticated peer identity; anonymous
        # callers get auth_required (ACL bypass via anonymous name is gone).
        from shomescale_auth import authed_request
        peer_auth = None
        if config and config.get("uuid"):
            if config.get("privkey"):
                peer_auth = {"uuid": config["uuid"],
                             "privkey": config["privkey"]}
            else:
                # v2 node: the private node key lives in state/node.key.
                import shomescale_identity as ident
                state_dir = os.path.dirname(paths["config"]) or "."
                if os.path.exists(os.path.join(state_dir,
                                               ident.NODE_KEY_FILE)):
                    node_priv, _ = ident.load_or_create_node_key(state_dir)
                    peer_auth = {"uuid": config["uuid"],
                                 "privkey": node_priv}
        if peer_auth is None:
            print("Register first: get_peers requires an authenticated identity.")
        else:
            import shomescale_transport
            # R2.1 transport from config.json: pinned TLS by default, the
            # plaintext hatch only if register-time opted in explicitly.
            insecure = bool(config.get("server_plaintext"))
            try:
                resp = authed_request(server_host, server_port,
                                      {"action": "get_peers"}, peer=peer_auth,
                                      server_fingerprint=(
                                          config.get("server_fingerprint") or None),
                                      insecure_plaintext=insecure,
                                      tls=not insecure)
            except shomescale_transport.TransportError as e:
                print(f"Transport error [{e.code}]: {e}")
                sys.exit(1)
            if resp["status"] == "ok":
                print(f"Visible online peers ({len(resp['peers'])}):")
                for p in resp["peers"]:
                    print(f"  - {p['name']}: {p['internal_ip']} @ {p['endpoint']}")
            else:
                print(f"Peer fetch failed: {resp.get('msg', resp.get('code'))}")
    else:
        print("Provide --server to fetch online peers.")


def cmd_metrics(operation, args, paths):
    """P7: expose the daemon's Prometheus snapshot (print | write <file>).

    The daemon publishes metrics.prom atomically every tick; this command
    either shows it or copies it into the node-exporter textfile
    directory — also atomically (tmp + rename), so a collector never
    reads a torn file.
    """
    import shomescale_metrics
    source = paths["metrics"]
    if not os.path.exists(source):
        print("No metrics snapshot yet (daemon not running with "
              "metrics_port configured?).")
        sys.exit(1)
    with open(source, encoding="utf-8") as f:
        text = f.read()
    if operation == "print":
        sys.stdout.write(text)
        return
    # "write": re-publish atomically at the requested path
    shomescale_metrics.write_textfile(args.file, text)
    print(f"Metrics written to {args.file}")


def cmd_flows(args, paths):
    """P8: read the local flow store (created only when flows_enabled).

    Table by default; --json for machines; --reconcile shows the
    double-entry pairing hint; --export/--ingest move reports between
    nodes (ingested rows are labelled provenance=reported and can never
    shadow a locally observed row). Exit-node columns stay empty unless
    flows_exit_fields was configured on the recording node.
    """
    import shomescale_flows
    if not os.path.exists(paths["flows"]):
        print("No flow store yet — flow visibility is off by default. "
              "Set flows_enabled=true in config.json and restart the "
              "daemon to start recording.")
        sys.exit(1)
    cfg = _load_config(paths["config"]) or {}
    node = str(cfg.get("uuid") or "local")
    store = shomescale_flows.FlowStore(
        paths["flows"], node=node,
        exit_fields=bool(cfg.get("flows_exit_fields", False)))
    try:
        if args.ingest:
            with open(args.ingest, encoding="utf-8") as f:
                report = json.load(f)
            rows = report.get("rows", report) if isinstance(report, dict) \
                else report
            from_node = str(report.get("node", args.from_node)) \
                if isinstance(report, dict) else args.from_node
            stats = store.ingest_reported(rows, from_node=from_node)
            print(f"Ingested {stats['ingested']} reported rows from "
                  f"{from_node}; {stats['shadowed_local']} shadowed by "
                  f"local rows; {stats['rejected']} rejected.")
            return
        since = time.time() - args.since * 3600.0 if args.since else None
        if args.export:
            report = {"node": node,
                      "rows": store.export_report(since=since)}
            with open(args.export, "w", encoding="utf-8") as f:
                json.dump(report, f)
            print(f"Exported {len(report['rows'])} local rows to "
                  f"{args.export}")
            return
        if args.reconcile:
            data = store.reconcile()
            if args.json:
                print(json.dumps(data, indent=2))
            else:
                print(shomescale_flows.render_table(data))
            return
        data = store.rows(limit=args.limit, since=since)
        if args.json:
            print(json.dumps(data, indent=2))
        else:
            print(shomescale_flows.render_table(data))
    finally:
        store.close()


def cmd_diag(paths):
    """Read-only dataplane snapshot (§7.5): features, route diff, sysctl, wg."""
    from client_features import (load_features, effective_feature_set,
                                 feature_warnings)
    from client_routes import route_diff

    config = _load_config(paths["config"])
    safe_mode = bool(config.get("safe_mode", False)) if config else False
    features = load_features(os.path.join(os.path.dirname(paths["config"]),
                                          "features.json"))
    print("features: %s" % effective_feature_set(features, safe_mode))
    # R11-Q3: surface feature-file validation warnings (mistyped values,
    # unknown keys, clamped bounds) right on the diag snapshot — a typo
    # in features.json must be visible, not silently inert.
    for w in feature_warnings():
        print("features warning: %s" % w)

    # S4c: netcheck-equivalent report (daemon-cached; read-only here) and
    # the port-mapping posture. The report is a SELF-REPORT for diagnosis.
    nc_path = os.path.join(os.path.dirname(paths["config"]),
                           "netcheck.json")
    try:
        with open(nc_path) as f:
            print("netcheck: %s" % json.dumps(json.load(f), sort_keys=True))
    except (OSError, ValueError):
        print("netcheck: no cached report (run the daemon with "
              "nat_traversal or port_mapping on)")
    pm = features.get("port_mapping") or {}
    print("port_mapping: enabled=%s upnp=%s gateway=%s"
          % (pm.get("enabled", False), pm.get("upnp", False),
             pm.get("gateway") or "default-gw"))

    # R7-T7: bounded diagnostic counters + last-errors ring. The daemon
    # writes diagnostics.json; this stays read-only (no live probes), and
    # a corrupt/hand-edited file degrades to sanitized lines, never a
    # traceback.
    from client_daemon import load_diagnostics, format_diagnostics
    diag_file = os.path.join(os.path.dirname(paths["config"]),
                             "diagnostics.json")
    for line in format_diagnostics(load_diagnostics(diag_file)):
        print(line)

    wg_text = ""
    if os.path.exists(paths["wg_conf"]):
        with open(paths["wg_conf"]) as f:
            wg_text = f.read()
    d = route_diff(wg_text)
    print("route diff (desired from wg0.conf vs kernel on wg0):")
    print("  missing: %s" % (d["missing"] or "none"))
    print("  extra:   %s" % (d["extra"] or "none"))

    # S2b: route-HA snapshot written by the daemon (hairpin guard state +
    # per-prefix primary visibility). Read-only; absent = no HA state yet.
    ha_file = os.path.join(os.path.dirname(paths["config"]), "route_ha.json")
    try:
        with open(ha_file) as f:
            ha = json.load(f)
        print(ha.get("line", "route-ha-hairpin: clear"))
        print("route-ha: policy=%s failover_s=%s prefixes=%s blackholes=%s"
              % (ha.get("policy"), ha.get("failover_s"),
                 ", ".join("%s@%s" % (p.get("cidr"), p.get("primary"))
                           for p in ha.get("prefixes") or []) or "none",
                 ", ".join(ha.get("blackholes") or []) or "none"))
    except FileNotFoundError:
        print("route-ha-hairpin: no route-HA state (manager/router role off, "
              "or no HA netmap received yet)")
    except (OSError, ValueError) as e:
        print("route-ha-hairpin: state unreadable (%s)" % e)

    for key in ("net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter",
                "net.ipv4.conf.wg0.rp_filter",
                "net.ipv4.conf.all.src_valid_mark"):
        try:
            value = shared.run_tool(["sysctl", "-n", key],
                                    timeout=shared.TOOL_TIMEOUT_QUICK,
                                    capture_output=True,
                                    text=True).stdout.strip() or "?"
        except (OSError, shared.ToolTimeout):
            value = "?"
        print("sysctl %s = %s" % (key, value))

    # S4b: per-peer connection ladder (tier + evidence). Written by the
    # daemon next to the config whenever the ladder ticks; a dashboard or a
    # human can answer "why is this pair relayed?" from this alone.
    ladder_file = os.path.join(os.path.dirname(paths["config"]),
                               "path_state.json")
    try:
        from client_path import render_ladder
        with open(ladder_file) as f:
            payload = json.load(f)
        print(render_ladder(payload.get("peers") or {},
                            payload.get("thresholds")))
        print("  updated: %s" % payload.get("updated"))
    except FileNotFoundError:
        print("connection ladder: no path state yet "
              "(nat_traversal off or daemon not started)")
    except (OSError, ValueError) as e:
        print("connection ladder: path state unreadable (%s)" % e)

    try:
        dump = shared.run_tool(["wg", "show", "wg0"],
                               timeout=shared.TOOL_TIMEOUT_QUICK,
                               capture_output=True,
                               text=True)
        print("wg show wg0:\n%s" % (dump.stdout.strip() or dump.stderr.strip()))
    except (OSError, shared.ToolTimeout) as e:
        print("wg show wg0: unavailable (%s)" % e)


# ---------------------------------------------------------------------------
# R2.8 Serve: publish a local service to the tailnet (client side)
# ---------------------------------------------------------------------------

def cmd_serve(args, paths):
    """`serve <port> [--https-port N]` / `serve status` / `serve --remove`.

    The CLI only WRITES config (serve.json) and reports; the DAEMON's
    ServeManager reconciles live listeners against it. That split keeps a
    crashed CLI from orphaning a TLS listener and keeps one owner for the
    tailnet-IP-only bind policy.
    """
    import shomescale_serve as serve
    from client_daemon import daemonize_check_stale

    state_dir = os.path.dirname(paths["config"]) or "."
    daemon_running = daemonize_check_stale(paths["pid"])

    if args.target == "status":
        return _serve_status(state_dir, daemon_running)

    config = _load_config(paths["config"])
    if not config:
        logger.error("Not registered. Run 'register' first.")
        return

    if args.remove:
        cfg = serve.load_serve_config(state_dir)
        before = len(cfg["services"])
        cfg["services"] = [s for s in cfg["services"]
                           if s["name"] != args.remove]
        if len(cfg["services"]) == before:
            logger.error("No published service named %r.", args.remove)
            return
        serve.save_serve_config(state_dir, cfg)
        print("Removed %r; the daemon drops the listener on its next tick."
              % args.remove)
        return

    try:
        local_port = int(args.target)
    except ValueError:
        logger.error("serve takes a LOCAL PORT, 'status', or --remove NAME")
        return
    tailnet_port = args.https_port or local_port
    name = args.name or "svc-%d" % local_port

    # Fail fast on the two classic footguns BEFORE the daemon has to say
    # it (S13 trap): backend not running, and backend on a wildcard bind
    # (directly reachable = identity headers forgeable).
    try:
        serve.check_backend(local_port, args.allow_public_backend)
    except serve.ServeError as e:
        logger.error("%s", e)
        return

    svc = serve.upsert_service(state_dir, {
        "name": name, "local_port": local_port,
        "tailnet_port": tailnet_port})
    print("Published %s: tailnet %s:%d -> 127.0.0.1:%d"
          % (svc["name"], config["internal_ip"], svc["tailnet_port"],
             svc["local_port"]))
    if not daemon_running:
        logger.warning("Daemon is NOT running — no listener yet. Start it "
                       "('client.py start --bg'); Serve picks the service "
                       "up when the daemon next ticks.")
    else:
        print("Daemon will bring the listener up on its next tick "
              "('serve status' to confirm).")


def _serve_status(state_dir, daemon_running):
    import shomescale_serve as serve
    cfg = serve.load_serve_config(state_dir)
    status_path = os.path.join(state_dir, serve.SERVE_STATUS_FILE)
    live = {}
    if os.path.exists(status_path):
        with open(status_path) as f:
            data = json.load(f)
        for row in data.get("services", []):
            live[row["name"]] = row
    cert = serve.node_cert_status(state_dir)
    print("Daemon running: %s" % daemon_running)
    if cert.get("installed"):
        print("Node TLS cert: expires in %s days%s"
              % (cert["expires_in_days"],
                 "  (RENEWAL DUE — daemon renews automatically)"
                 if cert["renew_due"] else ""))
    else:
        print("Node TLS cert: none (enroll with a Serve-aware client; "
              "the CA issues at enrollment)")
    if not cfg["services"]:
        print("Published services: none")
        return
    print("Published services:")
    for s in cfg["services"]:
        row = live.get(s["name"], {})
        state = "UP   %s" % row.get("bound") if row.get("running") \
            else "DOWN %s" % (("— " + str(row.get("error")))
                              if row.get("error") else "")
        print("  %-16s tailnet :%-5d -> local :%-5d  %s"
              % (s["name"], s["tailnet_port"], s["local_port"], state))


# ---------------------------------------------------------------------------
# R5.1: SSH via short-lived certificates (client side)
# ---------------------------------------------------------------------------

def _ssh_dir():
    """Dedicated key/cert dir — deliberately NOT ~/.ssh/id_ed25519*.
    A cert next to the DEFAULT identity key is auto-picked-up and offered
    to every host (R5 card: do not). In a separate dir ssh only ever sees
    it via the explicit -o CertificateFile/IdentityFile we pass."""
    return os.environ.get("SHOMESCALE_SSH_DIR") \
        or os.path.join(os.path.expanduser("~"), ".ssh", "shomescale")


def _peer_auth(config, state_dir):
    """The v2 peer identity for the wg-keyproof envelope: uuid + node key
    (same resolution as 'status')."""
    if not config or not config.get("uuid"):
        return None
    import shomescale_identity as ident
    if config.get("privkey"):
        return {"uuid": config["uuid"], "privkey": config["privkey"]}
    if os.path.exists(os.path.join(state_dir, ident.NODE_KEY_FILE)):
        node_priv, _ = ident.load_or_create_node_key(state_dir)
        return {"uuid": config["uuid"], "privkey": node_priv}
    return None


def _ensure_ssh_identity(ssh_dir, name):
    """The user key the cert gets bound to. Generated once, private half
    never leaves this directory. Returns (identity_path, pub_key_line)."""
    import subprocess
    os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
    key = os.path.join(ssh_dir, "id_ed25519")
    if not os.path.exists(key):
        proc = shared.run_tool(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
             "-C", "shomescale@%s" % name, "-f", key],
            timeout=shared.TOOL_TIMEOUT_DEFAULT,
            stdin=subprocess.DEVNULL, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError("ssh-keygen failed: %s" % proc.stderr.strip())
        os.chmod(key, 0o600)
        os.chmod(key + ".pub", 0o644)
    with open(key + ".pub") as f:
        return key, f.read().strip()


def _parse_ttl(text):
    """--ttl accepts plain seconds or an s/m/h suffix ('300', '5m', '1h').
    The SERVER refuses over-cap values; the client never clamps silently."""
    import re
    if text is None:
        return None
    m = re.fullmatch(r"(\d+)([smh]?)", text.strip().lower())
    if not m:
        raise ValueError("bad --ttl %r (use seconds, or 5m / 1h)" % text)
    mult = {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]
    return int(m.group(1)) * mult


def _ssh_target(host, config, peer_auth, server, port):
    """Mesh NAME -> tailnet IP if the coordinator knows it; anything that
    already looks like an address/DNS name (or an unknown name that mesh
    DNS may resolve) passes through. The POLICY dst stays the ORIGINAL
    host argument — that is the name the ssh rule and the signed payload
    carry, never the resolved IP."""
    import re
    if re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host) or ":" in host \
            or "." in host:
        return host, None
    try:
        from shomescale_auth import authed_request
        resp = authed_request(server, port, {"action": "get_peers"},
                              peer=peer_auth)
        for p in (resp.get("peers") or []):
            if p.get("name") == host or str(p.get("uuid", "")).startswith(host):
                return p["internal_ip"], "%s -> %s" % (host, p["internal_ip"])
    except OSError:
        pass
    return host, ("coordinator has no peer named %r; connecting as-is "
                  "(mesh DNS may still resolve it)" % host)


def cmd_ssh(args, paths):
    """`ssh <host> [--user U] [--ttl T] [--print-cert] [--request-only]`

    Request a short-lived cert from the coordinator (device-signed, dst
    INSIDE the signed payload), store it as
    ~/.ssh/shomescale/<host>-cert.pub, then exec the REAL ssh binary with
    CertificateFile/IdentityFile/IdentitiesOnly pinned to the shomescale
    key — so the cert can never be offered to another host by agent or
    auto-pickup. Any args after `--` are passed through to ssh."""
    import getpass
    import time
    from shomescale_auth import authed_request
    import shomescale_identity as ident

    config = _load_config(paths["config"])
    if not config or not config.get("uuid"):
        logger.error("Not registered. Run 'register' first.")
        return 1
    state_dir = os.path.dirname(paths["config"]) or "."
    peer_auth = _peer_auth(config, state_dir)
    if peer_auth is None:
        logger.error("No node key found (state/node.key). Re-register or "
                     "restore client state.")
        return 1
    server = args.server or config.get("server_host")
    port = args.server_port or config.get("server_port") \
        or shared.DEFAULT_PORT
    if not server:
        logger.error("No coordinator: pass --server or re-register.")
        return 1

    try:
        want_ttl = _parse_ttl(args.ttl)
        ssh_dir = _ssh_dir()
        identity, user_pub = _ensure_ssh_identity(ssh_dir, config["name"])
    except (ValueError, RuntimeError) as e:
        logger.error("%s", e)
        return 1

    principal = args.user or getpass.getuser()
    device_pub, device_seed = ident.load_or_create_device_key(state_dir)
    msg = {"device_id": config.get("device_id") or config["uuid"],
           "dst": args.host, "user_pub": user_pub, "principal": principal,
           "nonce": os.urandom(16).hex(), "ts": int(time.time())}
    if want_ttl is not None:
        msg["want_ttl_s"] = want_ttl
    req = {"action": "sshcert", "sshcert": msg,
           "device_sig": ident.ed25519_sign(device_seed,
                                            ident.canonical_bytes(
                                                "sshcert", msg))}
    resp = authed_request(server, port, req, peer=peer_auth)
    if resp.get("status") != "ok":
        logger.error("Coordinator refused to mint a cert (%s): %s",
                     resp.get("code", "?"), resp.get("msg", ""))
        return 2

    safe = "".join(c if (c.isalnum() or c in "._-") else "_"
                   for c in args.host) or "host"
    cert_path = os.path.join(ssh_dir, "%s-cert.pub" % safe)
    tmp = cert_path + ".tmp"
    with open(tmp, "w") as f:
        f.write(resp["cert"].rstrip() + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, cert_path)
    logger.info("Cert %s serial %s valid %s -> %s (audit id %s)",
                resp.get("key_id"), resp.get("serial"),
                time.strftime("%H:%M:%S", time.gmtime(resp.get("not_before", 0))),
                time.strftime("%H:%M:%S", time.gmtime(resp.get("not_after", 0))),
                resp.get("audit_id"))

    if args.print_cert:
        proc = shared.run_tool(["ssh-keygen", "-Lf", cert_path],
                               timeout=shared.TOOL_TIMEOUT_QUICK,
                               capture_output=True, text=True)
        print(proc.stdout.strip() or proc.stderr.strip())
        return proc.returncode
    if args.request_only:
        print("Cert written to %s (not connecting; --request-only)"
              % cert_path)
        return 0

    target, note = _ssh_target(args.host, config, peer_auth, server, port)
    if note:
        logger.info("%s", note)
    argv = ["ssh",
            "-o", "CertificateFile=%s" % cert_path,
            "-o", "IdentityFile=%s" % identity,
            "-o", "IdentitiesOnly=yes",
            "%s@%s" % (principal, target)] + list(args.extra)
    os.execvp("ssh", argv)  # replaces this process; nothing runs after


def cmd_install_host(args, paths):
    """Fetch CA + KRL from the coordinator and enrol THIS host (R5.1)."""
    import shomescale_sshhost as sshhost
    config = _load_config(paths["config"])
    state_dir = os.path.dirname(paths["config"]) or "."
    peer_auth = _peer_auth(config, state_dir)
    if peer_auth is None:
        logger.error("Not registered (no node key): install-host must run "
                     "on a mesh node so get_krl can authenticate.")
        return 1
    server = args.server or (config or {}).get("server_host")
    port = args.server_port or (config or {}).get("server_port") \
        or shared.DEFAULT_PORT
    try:
        res = sshhost.install_host_cli(server, port, peer_auth,
                                       root=args.root,
                                       no_reload=args.no_reload)
    except sshhost.SshHostError as e:
        logger.error("install-host failed: %s", e)
        return 1
    print("Enrolled host (root=%s):" % res.get("principals_dir", args.root))
    sshhost.print_result(res)
    print("  principals dir: %s  (EMPTY by design — add the Unix names "
          "that may log in via certificate, one per line)"
          % res["principals_dir"])
    return 0


def cmd_uninstall_host(args, paths):
    import shomescale_sshhost as sshhost
    try:
        res = sshhost.uninstall_host_cli(root=args.root,
                                         no_reload=args.no_reload,
                                         purge_principals=args.purge_principals)
    except sshhost.SshHostError as e:
        logger.error("uninstall-host failed: %s", e)
        return 1
    print("Removed shomescale SSH host artefacts (root=%s):" % args.root)
    sshhost.print_result(res)
    return 0


# DNS policy CLI (P2): per-device opt-out + policy-aware status/query
# ---------------------------------------------------------------------------

def _tristate(value):
    """Parse --accept-dns=true/false. Strict: garbage is an error, not False."""
    v = str(value).strip().lower()
    if v in ("true", "yes", "on", "1"):
        return True
    if v in ("false", "no", "off", "0"):
        return False
    raise argparse.ArgumentTypeError(
        f"--accept-dns expects true/false, got {value!r}")


def _hosts_from_peers_cache(cache_file, zone):
    """name -> ip map for materialised peer records (FQDN + uuid8 form)."""
    hosts = {}
    try:
        with open(cache_file) as f:
            doc = json.load(f)
    except (OSError, ValueError):
        return hosts
    for p in doc.get("peers", []):
        ip = p.get("internal_ip")
        name = (p.get("name") or "").lower()
        uid = (p.get("uuid") or "")[:8]
        if not ip or not name:
            continue
        hosts[f"{name}.{zone}"] = ip
        if uid:
            hosts[f"{uid}.{zone}"] = ip
    return hosts


def cmd_set(args, paths):
    """`shomescale set --accept-dns=...` — PARTIAL update semantics.

    Only the flags actually present are sent and changed; unspecified
    prefs are untouched. The server-side store is the source of truth;
    the local config + applied resolver state follow immediately (an
    opt-out takes effect without waiting for the next peer poll).
    """
    cfg = _load_config(paths["config"])
    if cfg is None:
        print("Not registered: config.json not found.")
        return 1
    if args.accept_dns is None:
        print("Nothing to do: pass at least one preference "
              "(--accept-dns=true|false).")
        return 2
    prefs = {}
    if args.accept_dns is not None:
        prefs["accept_dns"] = args.accept_dns

    from client_daemon import send_request
    host = args.server
    port = args.server_port or 0
    if not host:
        from shomescale_ha import servers_from_config
        servers = servers_from_config(cfg)
        if not servers:
            print("No server configured (config.json has no server/servers).")
            return 2
        host = servers[0]["host"]
        port = port or int(servers[0].get("port", shared.DEFAULT_PORT))
    peer_auth = None
    if cfg.get("uuid") and cfg.get("privkey"):
        peer_auth = {"uuid": cfg["uuid"], "privkey": cfg["privkey"]}
    if peer_auth is None:
        print("config.json lacks uuid/privkey; set_prefs requires an "
              "authenticated identity.")
        return 1
    try:
        resp = send_request(host, port,
                            {"action": "set_device_prefs", "prefs": prefs},
                            peer_auth=peer_auth)
    except OSError as e:
        print(f"Server unreachable: {e}")
        return 1
    if resp.get("status") != "ok":
        print(f"Rejected: {resp.get('msg') or resp}")
        return 1

    if "accept_dns" in prefs:
        cfg["accept_dns"] = prefs["accept_dns"]
        _save_config(paths["config"], cfg)
        # Apply locally NOW from the cached policy (file-level only;
        # never restarts a resolver).
        import client_dns
        policy_doc = client_dns.load_dns_policy()
        accept = prefs["accept_dns"]
        if policy_doc is not None or not accept:
            status = client_dns.apply_dns_policy(
                policy_doc or {}, accept_dns=accept,
                zone_server=host)
            print(f"accept_dns={accept}: " +
                  ("applied (rendered " + str(status.get('path')) + ")"
                   if status.get("applied") else
                   f"nothing applied ({status.get('reason')})"))
        else:
            print(f"accept_dns={accept} recorded (no cached policy yet; "
                  "the daemon will render on the next accepted payload).")
    return 0


def cmd_dns(args, paths):
    """`shomescale dns status|query` — renders strictly from local state:
    the cached policy document + local prefs. No control-plane read."""
    import client_dns
    from shomescale_dns_policy import DnsPolicy, PolicyError, PolicyResolver

    cfg = _load_config(paths["config"]) or {}
    policy_doc = client_dns.load_dns_policy()
    accept_dns = bool(cfg.get("accept_dns", True))

    if args.dns_command == "status":
        out = {
            "accept_dns": accept_dns,
            "policy_cache": client_dns.DNS_POLICY_CACHE,
            "policy": policy_doc,
            "rendered_conf": client_dns.RENDERED_POLICY_CONF,
            "rendered_present": os.path.exists(
                client_dns.RENDERED_POLICY_CONF),
        }
        if policy_doc:
            out["policy_epoch"] = policy_doc.get("epoch")
            out["nameservers"] = policy_doc.get("nameservers", [])
            out["search_domains"] = policy_doc.get("search_domains", [])
            out["magicdns"] = policy_doc.get("magicdns")
            out["zone"] = policy_doc.get("zone")
            out["upstreams_kept"] = not any(
                ns.get("override") and not ns.get("domains")
                for ns in policy_doc.get("nameservers", []))
        if args.json:
            print(json.dumps(out, indent=2, sort_keys=True))
        else:
            print(f"accept_dns:    {accept_dns}")
            if policy_doc:
                print(f"policy epoch:  {policy_doc.get('epoch')} "
                      f"(zone={policy_doc.get('zone')}, "
                      f"magicdns={'on' if policy_doc.get('magicdns') else 'off'})")
                for ns in policy_doc.get("nameservers", []):
                    scope = ",".join(ns["domains"]) or "ALL (global)"
                    print(f"  nameserver {ns['addr']:24s} for {scope}"
                          + ("  [override]" if ns.get("override") else ""))
                    if ns.get("use_with_exit_node"):
                        print("    [reserved: exit-node behaviour not "
                              "wired]")
                if policy_doc.get("search_domains"):
                    print("search:        " +
                          " ".join(policy_doc["search_domains"]))
                print(f"upstreams:     "
                      f"{'preserved' if out['upstreams_kept'] else 'OVERRIDDEN'}")
            else:
                print("policy:        none cached (daemon has not "
                      "received a netmap dns payload yet)")
            print(f"rendered conf: {client_dns.RENDERED_POLICY_CONF} "
                  f"({'present' if out['rendered_present'] else 'absent'})")
        return 0

    if args.dns_command == "query":
        if policy_doc is None:
            print("No cached dns policy; start the daemon and let it "
                  "accept a netmap payload first.")
            return 1
            # (deny-by-default: we do NOT silently fall back to the
            # system resolver.)
        try:
            policy = DnsPolicy.from_dict(policy_doc)
        except PolicyError as e:
            print(f"Cached policy invalid: {e}")
            return 1
        zone = policy.zone
        cache_dir = os.path.dirname(paths["config"]) or "."
        hosts = _hosts_from_peers_cache(
            os.path.join(cache_dir, "peers_cache.json"), zone)
        resolver = PolicyResolver(
            policy, upstream_ns=client_dns.get_upstream_ns(),
            hosts=hosts if policy.magicdns else {})
        if not accept_dns:
            # Opted-out device: do NOT touch the wire at all.
            result = {"name": args.name, "qtype": args.type, "via": None,
                      "rcode": None, "answers": [],
                      "error": "accept_dns=false (device opted out)"}
        else:
            result = resolver.resolve(args.name, qtype=args.type)
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            if result.get("error"):
                print(f"{args.name}: {result['error']} "
                      f"(via={result.get('via')})")
                return 1
            print(f"{args.name} rcode={result['rcode']} via={result['via']}")
            for a in result["answers"]:
                print(f"  {a['type']:5s} {a['data']}")
        return 0
    return 2


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# R2.6 tailnet lock CLI (`client lock ...`)
#
# The engine state (tka.json, tlk.key) is LOCAL; the coordinator only
# relays opaque AUM bytes. Every op applies locally first, then publishes
# to the carrier — a publish failure is LOUD (local vs tailnet divergence)
# rather than silently half-done.
# ---------------------------------------------------------------------------

def _lock_peer_auth(config, paths):
    """Authenticated peer identity for the lock wire ops (same resolution
    as `status`: v2 node.key first, legacy config privkey fallback)."""
    if not config or not config.get("uuid"):
        return None
    from shomescale_identity import NODE_KEY_FILE, load_or_create_node_key
    state_dir = os.path.dirname(paths["config"]) or "."
    if os.path.exists(os.path.join(state_dir, NODE_KEY_FILE)):
        node_priv, _pub = load_or_create_node_key(state_dir)
        return {"uuid": config["uuid"], "privkey": node_priv}
    if config.get("privkey"):
        return {"uuid": config["uuid"], "privkey": config["privkey"]}
    return None


def _lock_conn(args, paths):
    """Resolve (engine, peer_auth, server, port); SystemExit if unusable."""
    import shomescale_lock as lockmod
    config = _load_config(paths["config"])
    if not config or not config.get("uuid"):
        print("lock: register first (no node identity in config.json)")
        raise SystemExit(1)
    auth = _lock_peer_auth(config, paths)
    if auth is None:
        print("lock: no node key found; register or rotate first")
        raise SystemExit(1)
    server = getattr(args, "server", None) or config.get("server_host")
    port = (getattr(args, "server_port", None)
            or config.get("server_port") or shared.DEFAULT_PORT)
    state_dir = os.path.dirname(paths["config"]) or "."
    engine = lockmod.LockEngine(state_dir)
    return engine, auth, server, port


def _lock_request(server, port, req, auth):
    from shomescale_auth import authed_request
    resp = authed_request(server, port, dict(req), peer=auth)
    if resp.get("revoked"):
        print("lock: this node is REVOKED — it cannot publish anything")
        raise SystemExit(1)
    return resp


def _lock_publish(server, port, auth, aums):
    import base64
    import shomescale_lock as lockmod
    for aum in aums:
        aum_b64 = base64.b64encode(lockmod.cbor_encode(aum)).decode()
        resp = _lock_request(server, port,
                             {"action": "lock_aum_publish",
                              "aum": aum_b64}, auth)
        if resp.get("status") != "ok":
            print("lock: publish FAILED (%s: %s)"
                  % (resp.get("code"), resp.get("msg")))
            print("lock: the change applied LOCALLY but is NOT replicated "
                  "to the coordinator. Other nodes will not see it until "
                  "it publishes; re-run the command to retry.")
            raise SystemExit(2)


def _lock_server_chain(server, port, auth, engine):
    """Fetch the coordinator's opaque chain; returns decoded AUM list."""
    import base64
    import shomescale_lock as lockmod
    resp = _lock_request(server, port,
                         {"action": "lock_aum_since",
                          "head": engine.head()}, auth)
    if resp.get("status") != "ok":
        print("lock: chain fetch failed (%s: %s)"
              % (resp.get("code"), resp.get("msg")))
        raise SystemExit(1)
    out = []
    for b64 in resp.get("aums") or []:
        try:
            out.append(lockmod.cbor_decode(base64.b64decode(b64)))
        except lockmod.LockError:
            continue   # carrier forwards garbage too; nodes ignore it
    return out, resp.get("head"), bool(resp.get("disabled"))


def _parse_trust(spec):
    """`tlpub[:weight],tlpub:weight` -> [(tlpub, weight)]."""
    out = []
    for item in (spec or "").split(","):
        item = item.strip()
        if not item:
            continue
        head, sep, tail = item.rpartition(":")
        if sep and tail.isdigit():
            out.append((head, int(tail)))
        else:
            out.append((item, 1))
    return out


def _exit_detect_dns_ip():
    """First routable nameserver from resolv.conf (bypass candidate)."""
    import ipaddress
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    ip = parts[1]
                    try:
                        ipaddress.ip_address(ip)
                    except ValueError:
                        continue
                    if not ip.startswith("127.") and ip != "::1":
                        return ip
    except OSError:
        pass
    return None


def _exit_peer_auth(config, state_dir):
    """Authenticated peer identity for get_peers (same rules as status)."""
    if not config.get("uuid"):
        return None
    if config.get("privkey"):
        return {"uuid": config["uuid"], "privkey": config["privkey"]}
    import shomescale_identity as ident
    if os.path.exists(os.path.join(state_dir, ident.NODE_KEY_FILE)):
        node_priv, _ = ident.load_or_create_node_key(state_dir)
        return {"uuid": config["uuid"], "privkey": node_priv}
    return None


def cmd_exit(args, paths):
    """`shomescale exit enable|disable|status` — S3-C exit data plane.

    enable is the dangerous direction and CONFIRMS: it routes ALL
    internet egress through a third-party node. It also refuses without
    the feature grant (features.json exit.enabled), without root, and —
    non-interactively — without --yes. The module-level preflight then
    refuses again unless the control-path bypass is installed AND the
    control plane answers through it.
    """
    import client_exit
    import socket
    from client_features import load_features

    state_dir = os.path.dirname(paths["config"]) or "."
    config = _load_config(paths["config"]) or {}
    feats = load_features(os.path.join(state_dir, "features.json"))
    exit_feats = feats.get("exit") or {}
    verb = args.exit_command

    def _fail(msg, code=1) -> NoReturn:
        # R11-Q5: NoReturn is load-bearing — mypy narrows target/server_ip
        # through every _fail() call below (exit-enable Optional handling).
        print(f"error: {msg}", file=sys.stderr)
        sys.exit(code)

    server_host = config.get("server_host")
    server_port = config.get("server_port", shared.DEFAULT_PORT)
    server_ip = None
    if server_host:
        try:
            server_ip = socket.gethostbyname(str(server_host))
        except OSError:
            _fail(f"cannot resolve control server {server_host!r}")

    if verb == "serve":
        return cmd_exit_serve(args, paths, config, feats)

    if verb == "status":
        out = dict(client_exit.load_exit_state(config))
        out.update(client_exit.exit_status(server_ip=server_ip))
        if getattr(args, "json", False):
            print(json.dumps(out, indent=2, sort_keys=True))
        else:
            print(f"exit enabled:    {out['enabled']} "
                  f"(peer: {out.get('peer_name') or out.get('peer_uuid') or '-'}, "
                  f"kill switch: {out['kill_switch']}, "
                  f"route_ipv6: {out['route_ipv6']}, "
                  f"dns_through_exit: {out['dns_through_exit']})")
            if out.get("armed_revert"):
                print(f"armed revert:    due epoch {out['armed_revert']} "
                      f"(timer active: {out.get('revert_timer_active')})")
            print(f"interface up:    {out['interface_up']} "
                  f"(fwmark {out['fwmark'] or '-'})")
            print(f"kill switch:     "
                  f"{'drop rule installed' if out['kill_switch_rule'] else 'ABSENT'}")
            print(f"bypass rules:    {out['bypass_rules'] or 'none'}")
            if out["control_route_get"]:
                via = client_exit.EXIT_INTERFACE
                print(f"control route:   {out['control_route_get']}"
                      + ("   <== LEAK: via " + via
                         if out["control_via_exit"] else ""))
        return 0

    if verb == "disable":
        if os.geteuid() != 0:
            _fail("exit disable needs root (wg-quick down)")
        persisted = client_exit.load_exit_state(config)
        # R8-P1C: clean exactly what enable INSTALLED. The persisted
        # enable-time dns_ip is authoritative (None = no DNS bypass was
        # installed); only a legacy pre-R8-P1C state without the key
        # falls back to re-detection.
        dns_ip = (_exit_detect_dns_ip()
                  if not persisted["dns_ip_persisted"]
                  else persisted["dns_ip"])
        res = client_exit.disable_exit(server_ip=server_ip, dns_ip=dns_ip)
        _save_config(paths["config"],
                     client_exit.update_exit_config(config, None))
        print("exit disabled: wg-quick down in %.2fs, bypass removed, "
              "selection cleared in config.json" % res["down_seconds"])
        return 0 if res["ok"] else 1

    # --- enable ----------------------------------------------------------
    if not exit_feats.get("enabled"):
        _fail("exit feature is not enabled for this node (features.json: "
              'exit.enabled = true)', code=2)
    kill_switch = bool(exit_feats.get("kill_switch", True))
    node = args.node or config.get("exit_node")
    if not node:
        _fail("no exit node named and none selected in config.json",
              code=2)
    if not config.get("privkey") or not config.get("internal_ip"):
        _fail("register first (need WG keys + internal_ip in config.json)",
              code=2)
    if os.geteuid() != 0:
        _fail("exit enable needs root (wg-quick, ip rule, sysctl, nft)")
    if client_exit.load_serve_state(config)["enabled"] \
            or client_exit.serving_active():
        _fail("this node is currently SERVING as an exit ('exit serve "
              "disable' first) — a serving exit does not itself take an "
              "exit (wg-exit0 is one interface with one job)", code=2)
    if not args.yes:
        print("This routes ALL internet egress through "
              f"'{node}'. The control plane, LAN{'' if not kill_switch else ' and kill-switch exemptions'} "
              "stay direct.")
        if sys.stdin.isatty():
            if input("Proceed? [y/N] ").strip().lower() not in ("y", "yes"):
                print("aborted")
                return 1
        else:
            _fail("non-interactive enable requires --yes", code=2)

    peer_auth = _exit_peer_auth(config, state_dir)
    if peer_auth is None:
        _fail("no authenticated identity (uuid + node key) — re-register",
              code=2)
    from shomescale_auth import authed_request
    import shomescale_transport
    insecure = bool(config.get("server_plaintext"))
    try:
        resp = authed_request(server_host, server_port,
                              {"action": "get_peers"}, peer=peer_auth,
                              server_fingerprint=(
                                  config.get("server_fingerprint") or None),
                              insecure_plaintext=insecure,
                              tls=not insecure)
    except (shomescale_transport.TransportError, OSError) as e:
        _fail(f"control-plane fetch failed: {e}")
    if resp.get("status") != "ok":
        _fail("get_peers failed: %s"
              % resp.get("msg", resp.get("code")))
    target, err = client_exit.resolve_exit_target(
        resp["peers"], str(node), own_name=config.get("name"))
    if err or target is None:
        # R11-Q5: explicit `target is None` makes the failure (and mypy
        # narrowing through the NoReturn _fail) total for this call.
        _fail(err or "exit target could not be resolved")
    # S4: wg-exit0 on the SERVING node listens on its own port (the well-
    # known serve port by default, see `exit serve status`); when it is not
    # the netmap (wg0 mesh) port, the operator aligns it explicitly.
    if getattr(args, "exit_port", None):
        host = str(target["endpoint"]).rsplit(":", 1)[0]
        cand = shared.canonical_ipv4_endpoint(
            "%s:%d" % (host, int(args.exit_port)))
        if cand is None:
            _fail("bad --exit-port %r" % args.exit_port)
        target = dict(target, endpoint=cand)
    # S3-F2b: when the server sends its authorization view, validate the
    # target against exit_available (approved + serving + policy-granted).
    # resolve_exit_target above only proves the netmap entry exists; without
    # this the enable could build a tunnel to a node the server never
    # offered. No view (old server / no usage grant) falls back to the raw
    # netmap resolve — LOUDLY, because that bypasses server-side authz.
    avail = resp.get("exit_available")
    if avail is not None:
        offered = {str(e.get("name")) for e in avail} | \
            {str(e.get("uuid")) for e in avail}
        if str(node) not in offered:
            _fail(f"'{node}' is not an available exit for this node "
                  f"(server offers: {', '.join(sorted(n for n in offered if n)) or 'none'}); "
                  "needs an admin-approved serving exit and an "
                  "exit-node usage grant (autogroup:internet)", code=2)
    else:
        print("warning: server sent no exit_available view — resolving "
              f"'{node}' from the raw netmap only (server-side exit "
              "authorization NOT checked locally)", file=sys.stderr)

    dns_ip = args.dns_ip or _exit_detect_dns_ip()
    persisted = client_exit.load_exit_state(config)
    route_ipv6 = bool(args.route_ipv6 or persisted["route_ipv6"])
    client_ipv6 = args.client_ipv6 or config.get("internal_ip6") or None
    dns_through_exit = bool(args.dns_through_exit
                            or exit_feats.get("dns_through_exit", False))
    require_ipv6_route = bool(exit_feats.get("require_ipv6_route", True))
    armed_s = (args.armed_revert_seconds
               if args.armed_revert_seconds is not None
               else int(exit_feats.get("armed_revert_seconds",
                                       client_exit.ARMED_REVERT_DEFAULT_S)))
    if dns_through_exit:
        print("NOTICE: --dns-through-exit — the exit node now sees your "
              "DNS queries (that is what the opt-in buys; default keeps "
              "DNS on the direct bypass).")
    if server_ip is None:
        # R11-Q5: without this guard the None reaches
        # client_exit.plan_bypass -> ipaddress.ip_address(None) and the
        # operator sees "refused: ... is not a valid IPv4" for what is
        # actually a missing server_host in config. Fail with the cause.
        _fail("no control server configured (server_host unset): the "
              "control-plane bypass needs the coordinator address", code=2)
    try:
        res = client_exit.enable_exit(
            privkey=config["privkey"], client_ip=config["internal_ip"],
            target=target, server_ip=server_ip, control_port=server_port,
            dns_ip=dns_ip, lan_cidrs=list(args.lan) or None,
            kill_switch=kill_switch, conf_dir=args.conf_dir,
            route_ipv6=route_ipv6, client_ipv6=client_ipv6,
            require_ipv6_route=require_ipv6_route,
            dns_through_exit=dns_through_exit,
            armed_revert_s=armed_s)
    except ValueError as e:
        # Config refusals (unsafe endpoint/IPs, /0 kill-switch exempt
        # S3-F1b): loud, exit 2, no traceback.
        print(f"refused: {e}", file=sys.stderr)
        return 2
    if not res["ok"]:
        for r in res["refusals"]:
            print(f"refused: {r}", file=sys.stderr)
        return 1
    state = {"enabled": True, "peer_uuid": target.get("uuid"),
             "peer_name": target.get("name"),
             "kill_switch": kill_switch,
             "route_ipv6": bool(res["route_ipv6"]),
             "dns_through_exit": bool(res["dns_through_exit"]),
             # R8-P1C: persist the DNS IP the bypass actually protects
             # (None when DNS rides the exit or is materialised locally)
             # so disable removes exactly this — never a re-detected
             # different server, never a stranded pref-101 rule.
             "dns_ip": res.get("bypass_dns"),
             "armed_revert": res.get("armed_revert"),
             "applied_at": int(time.time())}
    _save_config(paths["config"],
                 client_exit.update_exit_config(config, state))
    print(f"exit ENABLED via {target['name']} ({target['endpoint']}): "
          f"{client_exit.EXIT_INTERFACE} up, default egress through the "
          f"exit; kill switch {'on' if kill_switch else 'OFF'}; "
          "control bypass pref %d%s"
          % (client_exit.RULE_PREF_CONTROL,
             ("/%d" % client_exit.RULE_PREF_DNS)
             if res.get("dns_through_exit") is False and dns_ip else ""))
    for d in res.get("disclosures") or []:
        print("note: %s" % d)
    if res.get("armed_revert"):
        print("armed revert: timer %s armed, would have fired at epoch "
              "%d; disarmed after verification — the apply is safe now"
              % (res.get("revert_unit"), res["armed_revert"]))
    else:
        print("WARNING: apply ran UNGUARDED (no armed revert timer)")
    return 0


def cmd_exit_serve(args, paths, config, feats):
    """`shomescale exit serve enable|disable|status` — S4 serving side.

    enable drives the SAME authenticated get_peers fetch that carries the
    server's ``exit_self`` view: the node advertises the wish (the daemon
    hello turns it into the request), the admin approves, and once the
    server says "you are serving" the rendered contract
    (``exit_self.dataplane``) is applied on THIS node by
    :func:`client_exit.enable_exit_serving`. disable is fully local +
    withdraws the advertisement (fail-closed teardown must never be
    blocked by a network). status reconciles fail-closed: a locally
    enabled serving state whose server view no longer says
    serving+dataplane (revoked or withdrawn) is torn down to zero orphans
    the moment the view is fetched.
    """
    import client_exit
    import hashlib

    state_dir = os.path.dirname(paths["config"]) or "."
    verb = args.serve_command

    def _fail(msg, code=1):
        print(f"error: {msg}", file=sys.stderr)
        sys.exit(code)

    # S4-D-1: fail-closed conf path. --conf-dir defaults to the path
    # enable persisted (NOT a guessed default); an explicit flag that
    # mismatches the persisted path is refused outright, so teardown
    # never leaves the key-bearing conf behind at a mismatched path.
    conf_path, conf_err = client_exit.resolve_serve_conf_path(
        persisted=client_exit.load_serve_state(config)["conf_path"],
        flag_conf_dir=args.conf_dir)
    if conf_err:
        _fail(conf_err, code=2)

    server_host = config.get("server_host")
    server_port = config.get("server_port", shared.DEFAULT_PORT)

    def _fetch_peers(soft=False):
        """Authenticated get_peers — the fetch that carries exit_self."""
        from shomescale_auth import authed_request
        import shomescale_transport
        peer_auth = _exit_peer_auth(config, state_dir)
        if peer_auth is None:
            if soft:
                print("warning: no authenticated identity — skipping "
                      "control-plane view", file=sys.stderr)
                return None
            _fail("no authenticated identity (uuid + node key) — re-register",
                  code=2)
        insecure = bool(config.get("server_plaintext"))
        try:
            resp = authed_request(server_host, server_port,
                                  {"action": "get_peers"}, peer=peer_auth,
                                  server_fingerprint=(
                                      config.get("server_fingerprint") or None),
                                  insecure_plaintext=insecure,
                                  tls=not insecure)
        except (shomescale_transport.TransportError, OSError) as e:
            if soft:
                print("warning: control-plane fetch failed (%s) — showing "
                      "local state only" % e, file=sys.stderr)
                return None
            _fail("control-plane fetch failed: %s" % e)
        if resp.get("status") != "ok":
            if soft:
                print("warning: get_peers failed (%s) — local state only"
                      % resp.get("msg", resp.get("code")), file=sys.stderr)
                return None
            _fail("get_peers failed: %s" % resp.get("msg", resp.get("code")))
        return resp

    if verb == "status":
        out = dict(client_exit.load_serve_state(config))
        out.update(client_exit.serve_status(conf_path=conf_path))
        server_view = None
        torn_down = None
        if config.get("uuid") and server_host:
            resp = _fetch_peers(soft=True)
            if resp is not None:
                server_view = resp.get("exit_self") or {}
                if out["enabled"] and not (server_view.get("serving")
                                           and server_view.get("dataplane")):
                    # The authority says this node is NO LONGER a serving
                    # exit (admin revoke, withdrawn request, policy change):
                    # tear everything down fail-closed.
                    tear = client_exit.disable_exit_serving(
                        conf_path=conf_path,
                        sysctl_backup=out["sysctl_backup"] or None)
                    _save_config(paths["config"], client_exit
                                 .update_serve_config(config, None))
                    torn_down = {"server_view": server_view,
                                 "removed": tear["removed"],
                                 "clean": bool(tear["ok"]),
                                 "problems": tear["problems"]}
                    out["enabled"] = False
        if getattr(args, "json", False):
            print(json.dumps({"local": out, "server_view": server_view,
                              "torn_down": torn_down},
                             indent=2, sort_keys=True))
        else:
            print("exit serving:  %s" % ("ENABLED" if out["enabled"]
                                         else "disabled"))
            print("interface up:  %s (listen port %s)"
                  % (out["interface_up"], out["listen_port"] or "-"))
            print("table %d (%s): %d client route(s)%s"
                  % (out["route_table"], client_exit.SERVE_RT_TABLE_NAME,
                     len(out["table_routes"]),
                     (" [" + ", ".join(out["table_routes"]) + "]")
                     if out["table_routes"] else ""))
            print("ip rules:      iif=%s fwmark-return=%s"
                  % (out["rule_iif"], out["rule_fwmark"]))
            print("nft:           contract=%s companion=%s "
                  "(antispoof drops: %s)"
                  % (out["nft_contract_table"], out["nft_companion_table"],
                     out["antispoof_drop_packets"]))
            if server_view:
                print("server view:   requested=%s approved=%s serving=%s"
                      % (server_view.get("requested"),
                         server_view.get("approved"),
                         server_view.get("serving")))
            if torn_down is not None:
                print("RECONCILED: server no longer lists this node as a "
                      "serving exit — everything was removed "
                      "(clean=%s)" % torn_down["clean"])
                for p in torn_down["problems"]:
                    print("  problem: %s" % p)
        return 0

    if verb == "disable":
        if os.geteuid() != 0:
            _fail("exit serve disable needs root (wg-quick down, nft, ip)")
        st = client_exit.load_serve_state(config)
        tear = client_exit.disable_exit_serving(
            conf_path=conf_path, sysctl_backup=st["sysctl_backup"] or None)
        _save_config(paths["config"],
                     client_exit.update_serve_config(config, None))
        r = tear["removed"]
        print("exit serving disabled: interface=%s routes=%d rules=%d "
              "nft=%s sysctls restored=%d%s"
              % ("gone" if r["interface"] else "check",
                 r["routes"], r["rules"],
                 ",".join(r["nft_tables"]) or "none",
                 r["sysctls"],
                 " — advertisement WITHDRAWN" if config.get("advertise_exit")
                 is not False else ""))
        for p in tear["problems"]:
            print("  problem: %s" % p, file=sys.stderr)
        return 0 if tear["ok"] else 1

    # --- serve enable ------------------------------------------------------
    exit_feats = feats.get("exit") or {}
    if not exit_feats.get("enabled"):
        _fail("exit feature is not enabled for this node (features.json: "
              'exit.enabled = true) — serving an exit is exactly the '
              'ip_forward-class change the safe-mode gate forbids', code=2)
    if client_exit.load_exit_state(config)["enabled"]:
        _fail("this node is itself USING an exit (exit enable is on) — a "
              "node cannot serve exit traffic while tunnelling its own; "
              "run 'exit disable' first", code=2)
    if not config.get("privkey") or not config.get("internal_ip"):
        _fail("register first (need WG keys + internal_ip in config.json)",
              code=2)
    if os.geteuid() != 0:
        _fail("exit serve enable needs root (wg-quick, ip rule, sysctl, nft)")
    if not args.yes:
        print("This SERVES exit traffic: policy-approved tailnet clients "
              "will route their internet egress through this node "
              "(NAT/masquerade + antispoof + MSS clamp per the "
              "server-rendered contract; the mesh and main routing table "
              "are untouched).")
        if sys.stdin.isatty():
            if input("Proceed? [y/N] ").strip().lower() not in ("y", "yes"):
                print("aborted")
                return 1
        else:
            _fail("non-interactive serve enable requires --yes", code=2)

    # 1) the advertisement (telemetry; the admin approval is the config
    #    change). Persisted FIRST so the daemon's next hello carries it.
    if not config.get("advertise_exit"):
        config["advertise_exit"] = True
        _save_config(paths["config"], config)
        print("advertised exit-node request (config advertise_exit=true); "
              "the daemon's next hello delivers it to the server")

    # 2) the same authenticated fetch that carries exit_self
    resp = _fetch_peers()
    view = resp.get("exit_self") or {}
    if not view or not (view.get("requested") and view.get("present")):
        _fail("the server has no live exit request for this node yet — "
              "start the daemon (its hello carries advertise_exit) and "
              "re-run; then an admin must approve: server approve-exit %s"
              % config.get("name"), code=3)
    if not view.get("approved"):
        _fail("exit request on file but NOT approved — an admin must "
              "approve it (server approve-exit %s), and the policy must "
              "name this node in the exit-offering set"
              % config.get("name"), code=3)
    if not view.get("serving"):
        _fail("approved but not currently serving (offline, withdrawn, or "
              "policy offering set changed)", code=3)
    dataplane = view.get("dataplane") or {}
    if not dataplane.get("nft_script"):
        _fail("server says serving but the exit_self view carries no "
              "dataplane contract", code=3)

    # 3) contract clients -> netmap pubkeys (fail closed on unknown IPs)
    want = [str(p.get("endpoint_internal_ip"))
            for p in ((dataplane.get("interface") or {}).get("peers") or [])
            if p.get("endpoint_internal_ip")]
    pk = {}
    for p in resp.get("peers") or []:
        if p.get("internal_ip"):
            pk[str(p["internal_ip"])] = str(p.get("pubkey")
                                            or p.get("public_key") or "")
    missing = sorted(ip for ip in want if not pk.get(ip))
    if missing:
        _fail("contract clients not in the netmap (no public key): %s"
              % ", ".join(missing), code=3)
    client_peers = [{"pubkey": pk[ip], "client_ip": ip} for ip in want]

    persisted = client_exit.load_serve_state(config)
    port = int(args.listen_port or persisted["listen_port"]
               or client_exit.SERVE_DEFAULT_PORT)
    res = client_exit.enable_exit_serving(
        privkey=config["privkey"], exit_ip=config["internal_ip"],
        client_peers=client_peers, dataplane=dataplane,
        listen_port=port, conf_dir=os.path.dirname(conf_path),
        # S4-D-2: carry the PERSISTED backup into the applier so a
        # re-apply keeps the FIRST-captured pre-serve values instead of
        # banking its own (which would poison the disable restore).
        prior_sysctl_backup=persisted["sysctl_backup"] or None)
    if not res["ok"]:
        for r in res["failures"]:
            print("refused: %s" % r, file=sys.stderr)
        if res.get("rolled_back") is False and "failures" in res \
                and res.get("refused"):
            return 2
        return 1
    contract_hash = hashlib.sha256(
        (dataplane["nft_script"] + "|" + ",".join(sorted(want)))
        .encode()).hexdigest()
    state = {"enabled": True, "listen_port": res["listen_port"],
             "applied_at": int(time.time()),
             "contract_sha256": contract_hash,
             "clients": res["clients"],
             "sysctl_backup": res["sysctl_backup"],
             # the exact path the apply wrote (S4-D-1): disable/status
             # resolve to THIS, a mismatched --conf-dir is refused
             "conf_path": res["conf_path"]}
    _save_config(paths["config"],
                 client_exit.update_serve_config(config, state))
    print("exit serving ENABLED on %s:%d — %d client(s) %s; NAT via %s, "
          "antispoof + MSS contract applied VERBATIM; per-client /32 "
          "routes in table %d (%s), main table untouched"
          % (client_exit.EXIT_INTERFACE, res["listen_port"],
             len(res["clients"]), ", ".join(res["clients"]) or "-",
             res["egress"], client_exit.SERVE_RT_TABLE,
             client_exit.SERVE_RT_TABLE_NAME))
    print("exit clients must reach this node at <physical-ip>:%d; if "
          "their netmap endpoint port differs, they pass --exit-port %d"
          % (port, port))
    return 0


def cmd_lock(args, paths):
    import shomescale_lock as lockmod
    op = args.lock_command
    engine, auth, server, port = _lock_conn(args, paths)
    try:
        _cmd_lock(op, args, engine, auth, server, port, paths)
    except lockmod.LockError as e:
        print("lock: %s — %s" % (e.code, e.msg))
        raise SystemExit(1) from None


def _cmd_lock(op, args, engine, auth, server, port, paths):
    import json as _json
    import shomescale_lock as lockmod

    if op == "init":
        gate = _lock_request(server, port, {"action": "get_peers"}, auth)
        if gate.get("approval_gate"):
            print("lock init: REFUSED — device-approval gate is ON on the "
                  "coordinator. Lock and device approval are mutually "
                  "exclusive; turn the gate off first "
                  "(`server approval off`).")
            raise SystemExit(1)
        if gate.get("lock_head"):
            print("lock init: REFUSED — the coordinator already carries a "
                  "lock chain (head %s…). This node should ADOPT it: start "
                  "the daemon (it syncs automatically) or `lock verify`."
                  % str(gate.get("lock_head"))[:12])
            raise SystemExit(1)
        _aum, secrets_list, _payload = engine.init_lock(
            trust_tlpubs=_parse_trust(args.trust),
            n_secrets=args.secrets or lockmod.SECRETS_AT_INIT)
        print("Tailnet lock ENABLED.")
        print("  head:        %s" % engine.head())
        print("  local TLK:   %s" % engine.tlpub)
        print("  signing keys: %d" % engine.key_count())
        for tl in sorted(engine.st["keys"]):
            print("    " + tl)
        print()
        print("Disablement secrets — shown ONCE, digests-only are stored. "
              "Store them OFFLINE; any one of them disables the lock "
              "tailnet-wide:")
        for s in secrets_list:
            print("  " + s)
        print()
        _lock_publish(server, port, auth,
                      [engine._aum_objs()[-1]])
        print("Genesis published to the coordinator. Other nodes adopt "
              "the lock on their next daemon sync (verify the head hash "
              "out-of-band with `lock verify`).")

    elif op == "status":
        st = engine.status()
        print("Lock enabled:  %s" % st["enabled"])
        if not st["enabled"]:
            print("  (no chain locally; a coordinator-advertised chain is "
                  "adopted by the daemon — TOFU at enablement)")
        else:
            print("Enforcing:     %s%s" % (
                st["enforcing"],
                "" if st["enforcing"] else "  (local-disable: "
                                           "`lock local-enable` to resume)"))
            print("Disabled:      %s" % st["disabled"])
            print("Head:          %s" % st["head"])
            print("This TLK:      %s (trusted: %s)"
                  % (st["tlpub"], st["can_sign"]))
            print("Signing keys:  %d%s" % (
                st["n_keys"],
                "  WARNING: >%d keys" % lockmod.WARN_SIGNING_KEYS
                if st["n_keys"] > lockmod.WARN_SIGNING_KEYS else ""))
            for tl, k in sorted(st["keys"].items()):
                print("    %s weight=%d" % (tl, k["weight"]))
            print("Recovery digests: %d   chain records: %d"
                  % (st["n_digests"], st["changelog_len"]))
            if st["fork_warnings"]:
                print("Fork events (latest):")
                for ev in st["fork_warnings"][-3:]:
                    print("    %s" % ev)
            if st["expected_head"]:
                print("Pinned head:   %s" % st["expected_head"])
        try:
            resp = _lock_request(server, port,
                                 {"action": "get_peers"}, auth)
            srv_head = resp.get("lock_head")
            print("Coordinator head: %s%s" % (
                srv_head or "(no chain)",
                "  DISABLED" if resp.get("lock_disabled") else ""))
            if srv_head and st["head"] and srv_head != st["head"]:
                print("  DIVERGENT from local head — run `lock verify` NOW "
                      "and compare the hash out-of-band before trusting it.")
        except (ConnectionRefusedError, ConnectionError, OSError,
                RuntimeError) as e:
            print("Coordinator: unreachable (%s)" % e)
        lo_path = os.path.join(os.path.dirname(paths["config"]) or ".",
                               lockmod.LOCKED_OUT_FILE)
        if os.path.exists(lo_path):
            try:
                with open(lo_path) as f:
                    lo = _json.load(f)
            except (OSError, ValueError):
                lo = {}
            entries = lo.get("peers") or []
            if entries:
                print("Locked out by this node (%d) — approve on a signing "
                      "node:" % len(entries))
                for ent in entries:
                    print("  - %s (%s…): %s" % (ent.get("name"),
                                                str(ent.get("pubkey"))[:12],
                                                ent.get("cmd")))

    elif op == "sign":
        node = args.nodekey
        if node.startswith("nodekey:"):
            node = node[len("nodekey:"):]
        sig = engine.sign_peer_node_key(node)
        if args.tlpub and args.tlpub != sig["tlpub"]:
            print("note: requested %s but this node holds only %s; signed "
                  "with the local TLK." % (args.tlpub, sig["tlpub"]))
        resp = _lock_request(server, port,
                             {"action": "nodekey_sig_publish",
                              "node_pub": node,
                              "tlpub": sig["tlpub"],
                              "sig": sig["sig"]}, auth)
        if resp.get("status") != "ok":
            print("lock sign: publish FAILED (%s: %s)"
                  % (resp.get("code"), resp.get("msg")))
            raise SystemExit(1)
        print("Approved node key %s… under %s. The peer is accepted by "
              "every lock-enforcing node on its next peer check."
              % (node[:12], sig["tlpub"]))

    elif op == "add":
        aum = engine.add_key(args.tlpub, int(args.weight or 1))
        if aum.get("_warning"):
            print("warning: %s" % aum["_warning"])
        _lock_publish(server, port, auth,
                      [engine._aum_objs()[-1]])
        print("TLK added; head now %s (%d signing keys)"
              % (engine.head(), engine.key_count()))

    elif op == "remove":
        aum = engine.remove_key(args.tlpub)
        _lock_publish(server, port, auth,
                      [engine._aum_objs()[-1]])
        print("TLK removed; head now %s (%d signing keys). Node-key "
              "signatures made under it are INVALID from now on."
              % (engine.head(), engine.key_count()))

    elif op == "disable":
        aum = engine.disable(args.secret)
        _lock_publish(server, port, auth,
                      [engine._aum_objs()[-1]])
        print("Tailnet lock DISABLED (head %s). Enforcement stops on every"
              " node as the disable AUM replicates." % engine.head())

    elif op == "local-disable":
        r = engine.local_disable()
        print("local lock enforcement OFF on THIS node only: %s"
              % r["note"])

    elif op == "local-enable":
        engine.local_enable()
        print("local lock enforcement back ON (head %s)" % engine.head())

    elif op == "verify":
        aums, srv_head, srv_disabled = _lock_server_chain(
            server, port, auth, engine)
        res = engine.verify_against(aums, srv_head, srv_disabled)
        print("Local head:  %s" % res.get("head_now"))
        print("Server head: %s%s" % (srv_head or "(no chain)",
                                     "  DISABLED" if srv_disabled else ""))
        if res["consistent"]:
            print("CONSISTENT: local chain and coordinator agree.")
        else:
            print("DIVERGENCE DETECTED:")
            for w in res["warnings"]:
                print("  ! " + w)
            print("Do NOT trust the coordinator: compare the head hash "
                  "out-of-band (second node, operator copy) before any "
                  "decision. Consider `lock local-disable` on this node "
                  "while investigating.")
            raise SystemExit(1)


def build_client_parser() -> argparse.ArgumentParser:
    """Build the canonical `shomescale` CLI surface (O1 consolidation).

    Single source of truth for the verb list: tests/test_cli_parity.py
    cross-checks these verbs against docs/CLI.md, so any new verb must be
    documented there in the same commit. Exit-code convention:
    0 = success, 1 = operational failure, 2 = usage/config error.
    """
    parser = argparse.ArgumentParser(
        prog="shomescale",
        description="shomescale client (mesh node agent)")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_reg = subparsers.add_parser(
        "register", help="enrol this node with the coordinator")
    p_reg.add_argument("--server", required=True)
    p_reg.add_argument("--server-port", type=int, default=shared.DEFAULT_PORT)
    p_reg.add_argument("--name", required=True)
    p_reg.add_argument("--listen-port", type=int, default=51820)
    p_reg.add_argument("--server-fingerprint", default=None,
                       help="sha256 fingerprint of the server TLS "
                            "certificate (printed by 'server cert show'). "
                            "Omit for trust-on-first-use: the observed "
                            "fingerprint is then pinned in config.json.")
    p_reg.add_argument("--insecure-plaintext", action="store_true",
                       help="DEPRECATED plaintext hatch, removed at "
                            "shared.PLAINTEXT_HATCH_REMOVAL: talk plaintext "
                            "instead of TLS (logged loudly; requires the "
                            "server to run --allow-plaintext)")
    p_reg.add_argument("--auth-key", default=None,
                       help="enrollment auth key (skey-...) minted with "
                            "`server keys create` (R2.4; replaces "
                            "$SHOMESCALE_ENROLL_TOKEN)")
    p_reg.add_argument("--key-expiry", type=int, default=None,
                       metavar="DAYS",
                       help="node-key lifetime in days, 1..180 (default "
                            "180; tagged devices default to expiry-disabled "
                            "server-side — passing this overrides that)")
    p_reg.add_argument("--legacy", action="store_true",
                       help="use the pre-R2.2 protocol where the SERVER "
                            "mints the WireGuard keypair and hands back the "
                            "private half (only for coordinators that "
                            "predate key-hierarchy v2; the node will sit in "
                            "the escrow quarantine until it migrates)")
    p_reg.add_argument("--encrypt-state", action="store_true",
                       help="TPM-2.0-seal the state file (refuses without TPM)")
    p_reg.add_argument("--ephemeral", action="store_true",
                       help="memory-only identity; never write state to disk")

    p_up = subparsers.add_parser(
        "up", help="register (if needed) with an auth key, then start")
    p_up.add_argument("--server", required=True)
    p_up.add_argument("--server-port", type=int, default=shared.DEFAULT_PORT)
    p_up.add_argument("--name", required=True)
    p_up.add_argument("--listen-port", type=int, default=51820)
    p_up.add_argument("--auth-key", default=None,
                      help="enrollment auth key (skey-...)")
    p_up.add_argument("--bg", action="store_true", help="Background daemon mode")

    p_rot = subparsers.add_parser(
        "rotate",
        help="client-driven node-key rotation proving BOTH keys (routine "
             "churn and the re-auth path for an expired node key)")
    p_rot.add_argument("--server", default=None,
                       help="coordinator host (default: from config.json)")
    p_rot.add_argument("--server-port", type=int, default=None)

    p_start = subparsers.add_parser(
        "start", help="start the mesh client (foreground, or --bg daemon)")
    p_start.add_argument("--server", required=True)
    p_start.add_argument("--server-port", type=int, default=shared.DEFAULT_PORT)
    p_start.add_argument("--bg", action="store_true", help="Background daemon mode")
    p_start.add_argument("--safe-mode", action="store_true",
                         help="refuse any change touching the default route or ip_forward")
    p_start.add_argument("--encrypt-state", action="store_true",
                         help="TPM-2.0-seal the state file (refuses without TPM)")
    p_start.add_argument("--ephemeral", action="store_true",
                         help="memory-only identity; never write state to disk")

    subparsers.add_parser("stop", help="stop the mesh client daemon")

    p_stat = subparsers.add_parser(
        "status", help="show node/daemon state ('--json' for machines)")
    p_stat.add_argument("--server")
    p_stat.add_argument("--server-port", type=int, default=shared.DEFAULT_PORT)
    p_stat.add_argument("--json", action="store_true",
                        help="machine-readable status incl. the P7 health "
                             "array (local only; works offline)")

    p_metrics = subparsers.add_parser(
        "metrics", help="P7 metrics snapshot (node-exporter textfile)")
    metrics_sub = p_metrics.add_subparsers(dest="metrics_command",
                                           required=True)
    metrics_sub.add_parser("print", help="Print current Prometheus text")
    m_write = metrics_sub.add_parser(
        "write", help="Atomically publish for the textfile collector")
    m_write.add_argument("file", help="Target .prom file path")

    p_flows = subparsers.add_parser(
        "flows", help="P8 opt-in local flow visibility (off by default)")
    p_flows.add_argument("--json", action="store_true",
                         help="machine-readable rows / reconcile")
    p_flows.add_argument("--limit", type=int, default=200)
    p_flows.add_argument("--since", type=float, metavar="HOURS",
                         help="only flows active in the last HOURS hours")
    p_flows.add_argument("--reconcile", action="store_true",
                         help="double-entry pairing hint (local vs "
                              "peer-reported)")
    p_flows.add_argument("--export", metavar="FILE",
                         help="write local rows as a JSON report for a peer")
    p_flows.add_argument("--ingest", metavar="FILE",
                         help="ingest a peer report as provenance=reported")
    p_flows.add_argument("--from-node", default="peer",
                         help="peer identity for --ingest (trusted "
                              "transport context, clamps row claims)")

    subparsers.add_parser("diag", help="read-only dataplane diagnostics")

    p_lock = subparsers.add_parser(
        "lock", help="R2.6 tailnet lock (TLK signing, node-key approval, "
                     "disablement)")
    lsub = p_lock.add_subparsers(dest="lock_command", required=True)
    for name, hlp in (("init", "Enable the lock (genesis AUM); prints "
                               "disablement secrets ONCE"),
                      ("local-disable", "Stop enforcing the lock on THIS "
                                        "node only"),
                      ("local-enable", "Resume enforcing after "
                                       "local-disable"),
                      ("verify", "Compare local chain vs the coordinator "
                                 "(divergence => exit 1)")):
        lsub.add_parser(name, help=hlp)
    p_lock_init = lsub.choices["init"]
    p_lock_init.add_argument("--trust", default=None,
                             help="extra trusted TLKs: tlpub[:weight],...")
    p_lock_init.add_argument("--secrets", type=int, default=None,
                             help="disablement secrets to generate "
                                  "(default %d)" % 10)
    lsub.add_parser("status", help="lock state + locked-out peers")
    p_lsign = lsub.add_parser("sign", help="approve a peer's node key")
    p_lsign.add_argument("nodekey", help="node key to approve "
                                         "(nodekey:<base64> or <base64>)")
    p_lsign.add_argument("tlpub", nargs="?", default=None,
                         help="informational: which TLK you expect to sign "
                              "with (signing always uses the local TLK)")
    p_ladd = lsub.add_parser("add", help="trust an additional TLK")
    p_ladd.add_argument("tlpub")
    p_ladd.add_argument("weight", nargs="?", default="1")
    p_lrm = lsub.add_parser("remove", help="distrust a TLK (its past node-"
                                           "key sigs become invalid)")
    p_lrm.add_argument("tlpub")
    p_ldis = lsub.add_parser("disable", help="TAILNET-WIDE disable with a "
                                             "recovery secret")
    p_ldis.add_argument("--secret", required=True,
                        help="one of the disablement secrets printed at "
                             "`lock init`")
    for name in ("init", "status", "sign", "add", "remove", "disable",
                 "verify"):
        sp = lsub.choices[name]
        sp.add_argument("--server", default=None)
        sp.add_argument("--server-port", type=int, default=None)
    p_serve = subparsers.add_parser(
        "serve", help="publish a LOCAL service to the tailnet over HTTPS "
                      "(R2.8; tailnet-IP-only listener, identity headers, "
                      "edge ACL)")
    p_serve.add_argument("target",
                         help="local port to publish (e.g. 8080), or "
                              "'status'")
    p_serve.add_argument("--https-port", type=int, default=None,
                         help="tailnet listener port (default: same as the "
                              "local port)")
    p_serve.add_argument("--name", default=None,
                         help="service name (default: svc-<port>)")
    p_serve.add_argument("--remove", metavar="NAME", default=None,
                         help="remove a published service by name")
    p_serve.add_argument("--allow-public-backend", action="store_true",
                         help="accept a WILDCARD-bound backend: anyone who "
                              "can reach it bypasses TLS and forges "
                              "identity headers (S13). Bind the backend to "
                              "127.0.0.1 instead.")

    p_ssh = subparsers.add_parser(
        "ssh", help="SSH to a mesh host with a short-lived certificate "
                    "minted by the coordinator (R5.1). Extra ssh args go "
                    "after `--`")
    p_ssh.add_argument("host", help="mesh peer NAME (preferred: policy and "
                                    "the signed request key on it), a "
                                    "tailnet IP, or a DNS name")
    p_ssh.add_argument("--user", default=None,
                       help="Unix principal to request (default: current "
                            "user). The host's AuthorizedPrincipalsFile is "
                            "the second gate.")
    p_ssh.add_argument("--ttl", default=None,
                       help="wanted cert lifetime: seconds or 5m/1h "
                            "(default 5m; the ssh rule's maxTTL refuses "
                            "anything over its cap)")
    p_ssh.add_argument("--print-cert", action="store_true",
                       help="mint/store the cert and print it "
                            "(ssh-keygen -Lf) instead of connecting")
    p_ssh.add_argument("--request-only", action="store_true",
                       help="mint/store the cert, do NOT connect")
    p_ssh.add_argument("--server", default=None,
                       help="coordinator host (default: registered one)")
    p_ssh.add_argument("--server-port", type=int, default=None)
    p_ssh.add_argument("extra", nargs="*", metavar="SSH_ARG",
                       help="passed through to ssh (put them after --)")

    p_ih = subparsers.add_parser(
        "install-host", help="enrol THIS host for certificate SSH: fetch "
                             "the two SSH CA keys + KRL from the "
                             "coordinator, write /etc/shomescale/ssh-ca/* "
                             "and /etc/ssh/sshd_config.d/"
                             "60-shomescale-ssh.conf, sshd -t then RELOAD "
                             "(never restart). Must run as root on a "
                             "registered mesh node.")
    p_ih.add_argument("--server", default=None)
    p_ih.add_argument("--server-port", type=int, default=None)
    p_ih.add_argument("--root", default="/",
                      help="install under this prefix (staging/image "
                           "builds/tests); paths inside the drop-in "
                           "resolve under it too")
    p_ih.add_argument("--no-reload", action="store_true",
                      help="stage files + validate only; reload manually")

    p_uh = subparsers.add_parser(
        "uninstall-host", help="remove EXACTLY the artefacts install-host "
                               "wrote, sshd -t, reload. The principals dir "
                               "is kept unless empty.")
    p_uh.add_argument("--root", default="/")
    p_uh.add_argument("--no-reload", action="store_true")
    p_uh.add_argument("--purge-principals", action="store_true",
                      help="also delete the principals dir even when it "
                           "holds operator files (default: keep + warn)")


    p_set = subparsers.add_parser(
        "set", help="update device preferences (partial: only given "
                    "flags change)")
    p_set.add_argument("--server")
    p_set.add_argument("--server-port", type=int, default=0)
    p_set.add_argument("--accept-dns", type=_tristate, default=None,
                       metavar="true|false",
                       help="apply the network DNS policy on this device")

    p_dns = subparsers.add_parser(
        "dns", help="DNS policy status / policy-aware queries")
    dns_sub = p_dns.add_subparsers(dest="dns_command", required=True)
    p_dns_status = dns_sub.add_parser("status", help="effective DNS policy")
    p_dns_status.add_argument("--json", action="store_true")
    p_dns_query = dns_sub.add_parser(
        "query", help="resolve a name through the policy-aware resolver")
    p_dns_query.add_argument("name")
    p_dns_query.add_argument("--type", default="A", choices=("A", "AAAA"))
    p_dns_query.add_argument("--json", action="store_true")

    # --- S3-C: exit node data plane --------------------------------------
    p_exit = subparsers.add_parser(
        "exit", help="exit node: enable|disable|status (dedicated wg-exit0)")
    exit_sub = p_exit.add_subparsers(dest="exit_command", required=True)
    p_ex_en = exit_sub.add_parser(
        "enable", help="route ALL internet egress through an approved "
                       "exit node (confirmation required)")
    p_ex_en.add_argument("node", nargs="?", default=None,
                         help="exit node name/uuid (default: current "
                              "exit_node selection in config.json)")
    p_ex_en.add_argument("--yes", action="store_true",
                         help="skip the confirmation prompt (required "
                              "non-interactively)")
    p_ex_en.add_argument("--lan", action="append", default=[],
                         metavar="CIDR",
                         help="extra LAN CIDR exempted from the kill "
                              "switch (repeatable)")
    p_ex_en.add_argument("--dns-ip", default=None,
                         help="remote DNS server to bypass (default: "
                              "auto-detect from resolv.conf)")
    p_ex_en.add_argument("--conf-dir", default="/etc/wireguard",
                         help="directory for the rendered wg-exit0.conf")
    p_ex_en.add_argument("--route-ipv6", action="store_true",
                         help="route ::/0 through the exit (needs a v6 "
                              "tunnel address); without it a dual-stack "
                              "client REFUSES to enable (no half-tunnel)")
    p_ex_en.add_argument("--client-ipv6", default=None, metavar="ADDR",
                         help="v6 tunnel address for --route-ipv6 "
                              "(required with it)")
    p_ex_en.add_argument("--dns-through-exit", action="store_true",
                         help="opt in: send DNS through the exit — THE "
                              "EXIT NODE THEN SEES YOUR QUERIES (default "
                              "keeps the pref-101 DNS bypass)")
    p_ex_en.add_argument("--armed-revert-seconds", type=int, default=None,
                         help="armed revert countdown guarding the apply "
                              "(default 180; 0 applies UNGUARDED — "
                              "discouraged)")
    p_ex_en.add_argument("--exit-port", type=int, default=None, metavar="PORT",
                         help="serve port of the exit's wg-exit0 when it "
                              "differs from the netmap (wg0) endpoint port "
                              "(see 'exit serve status' on the exit node)")
    exit_sub.add_parser(
        "disable", help="wg-quick down wg-exit0, restore the original "
                        "default route, flush the kill switch")
    p_ex_st = exit_sub.add_parser(
        "status", help="local exit dataplane state (no control-plane "
                       "round-trip)")
    p_ex_st.add_argument("--json", action="store_true")
    # --- S4: SERVING side (consume exit_self.dataplane) ------------------
    p_ex_serve = exit_sub.add_parser(
        "serve", help="serve as an exit node: enable|disable|status "
                      "(dedicated wg-exit0 + table exit/100, main table "
                      "never touched)")
    serve_sub = p_ex_serve.add_subparsers(dest="serve_command", required=True)
    p_sv_en = serve_sub.add_parser(
        "enable", help="advertise + (once approved and serving) apply the "
                       "server-rendered exit dataplane on this node")
    p_sv_en.add_argument("--yes", action="store_true",
                         help="skip the confirmation prompt (required "
                              "non-interactively)")
    p_sv_en.add_argument("--listen-port", type=int, default=None,
                         metavar="PORT",
                         help="wg-exit0 UDP port (default: well-known %d; "
                              "persisted across re-applies)" % 51820)
    p_sv_en.add_argument("--conf-dir", default=None,
                         help="directory for the rendered serving "
                              "wg-exit0.conf (default: %s; a re-apply must "
                              "match the dir persisted at enable — a "
                              "mismatch is refused)" % "/etc/wireguard")
    p_sv_dis = serve_sub.add_parser(
        "disable", help="remove EVERYTHING the serve apply installed "
                        "(routes, rules, NAT, nft, wg-exit0) and withdraw "
                        "the advertisement")
    p_sv_dis.add_argument("--conf-dir", default=None,
                          help="default: the conf dir persisted at serve "
                               "enable; an explicit mismatch is refused")
    p_sv_st = serve_sub.add_parser(
        "status", help="serving dataplane state + fail-closed reconcile "
                       "against the server's exit_self view")
    p_sv_st.add_argument("--conf-dir", default=None,
                         help="default: the conf dir persisted at serve "
                              "enable; an explicit mismatch is refused")
    p_sv_st.add_argument("--json", action="store_true")

    # --- P9: service lifecycle -------------------------------------------
    p_wait = subparsers.add_parser(
        "wait", help="block until this node is online (exit 0) or timeout")
    p_wait.add_argument("--timeout", type=float,
                        default=_wait_timeout_default())
    p_wait.add_argument("--interval", type=float, default=0.25)

    p_state = subparsers.add_parser("state", help="export/import device state")
    state_sub = p_state.add_subparsers(dest="state_command", required=True)
    p_st_exp = state_sub.add_parser(
        "export", help="print a state envelope (no key material by default)")
    p_st_exp.add_argument("-o", "--out", default="-")
    p_st_exp.add_argument("--with-key", action="store_true",
                          help="include private key material (default: NO)")
    p_st_imp = state_sub.add_parser("import",
                                    help="rotate-then-adopt restore")
    p_st_imp.add_argument("file")
    state_sub.add_parser("status", help="state dir, backups, duplicate info")

    p_upd = subparsers.add_parser(
        "update", help="install a local release artifact with snapshot guard")
    p_upd.add_argument("--dry-run", action="store_true")
    p_upd.add_argument("--yes", action="store_true")
    p_upd.add_argument("--version", dest="target_version")
    p_upd.add_argument("--artifact")
    p_upd.add_argument("--recover", action="store_true",
                       help="undo an interrupted update and exit")

    subparsers.add_parser(
        "uninstall-dns",
        help="revert the resolver adapter (package prerm hook; idempotent)")

    parser.add_argument("--version", action="version",
                        version=f"shomescale {shared.VERSION}")
    return parser


def main():
    parser = build_client_parser()
    args = parser.parse_args()
    paths = _resolve_paths()

    if args.command == "register":
        _apply_state_mode(args)
        cmd_register(args.server, args.server_port, args.name,
                     args.listen_port, paths, legacy=args.legacy,
                     auth_key=args.auth_key,
                     key_expiry_days=args.key_expiry,
                     server_fingerprint=args.server_fingerprint,
                     insecure_plaintext=args.insecure_plaintext)
    elif args.command == "up":
        cmd_register(args.server, args.server_port, args.name,
                     args.listen_port, paths, auth_key=args.auth_key,
                     server_fingerprint=args.server_fingerprint,
                     insecure_plaintext=args.insecure_plaintext)
        cfg = _load_config(paths["config"])
        if not cfg or not cfg.get("pubkey"):
            logger.error("up: not registered (see errors above); not "
                         "starting")
            sys.exit(1)  # O1: 'up' must not exit 0 when it did not come up
        cmd_start(args.server, args.server_port, args.bg, paths)
    elif args.command == "rotate":
        cmd_rotate(args.server, args.server_port, paths)
    elif args.command == "start":
        _apply_state_mode(args)
        if args.safe_mode:
            cfg = _load_config(paths["config"])
            if cfg is not None and not cfg.get("safe_mode"):
                cfg["safe_mode"] = True
                _save_config(paths["config"], cfg)
        cmd_start(args.server, args.server_port, args.bg, paths)
    elif args.command == "stop":
        cmd_stop(paths)
    elif args.command == "status":
        cmd_status(args.server, args.server_port, paths,
                   as_json=args.json)
    elif args.command == "metrics":
        cmd_metrics(args.metrics_command, args, paths)
    elif args.command == "flows":
        cmd_flows(args, paths)
    elif args.command == "diag":
        cmd_diag(paths)
    elif args.command == "lock":
        cmd_lock(args, paths)
    elif args.command == "serve":
        cmd_serve(args, paths)
    elif args.command == "ssh":
        sys.exit(cmd_ssh(args, paths) or 0)
    elif args.command == "install-host":
        sys.exit(cmd_install_host(args, paths) or 0)
    elif args.command == "uninstall-host":
        sys.exit(cmd_uninstall_host(args, paths) or 0)


    elif args.command == "set":
        sys.exit(cmd_set(args, paths))
    elif args.command == "dns":
        sys.exit(cmd_dns(args, paths))
    elif args.command == "exit":
        sys.exit(cmd_exit(args, paths))
    elif args.command == "wait":
        import shomescale_lifecycle
        ok = shomescale_lifecycle.wait_online(
            timeout=args.timeout, interval=args.interval,
            config_path=paths["config"])
        print("online" if ok else "NOT online within timeout")
        sys.exit(0 if ok else 1)
    elif args.command == "state":
        sys.exit(cmd_state(args, paths))
    elif args.command == "update":
        import shomescale_lifecycle
        sys.exit(shomescale_lifecycle.run_update(
            target_version=args.target_version, artifact=args.artifact,
            dry_run=args.dry_run, assume_yes=args.yes, recover=args.recover))
    elif args.command == "uninstall-dns":
        import shomescale_lifecycle
        sys.exit(shomescale_lifecycle.uninstall_dns())


def _apply_state_mode(args) -> None:
    """Honour --encrypt-state / --ephemeral BEFORE any state is touched."""
    import shomescale_state
    try:
        shomescale_state.assert_encrypt_state_allowed(
            getattr(args, "encrypt_state", False))
    except shomescale_state.TpmSealError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)
    if getattr(args, "ephemeral", False):
        shomescale_state.set_ephemeral(True)
        print("ephemeral mode: identity lives in this process only")


def cmd_state(args, paths) -> int:
    import shomescale_lifecycle
    import shomescale_state
    if args.state_command == "export":
        env = shomescale_lifecycle.export_state(paths["config"],
                                                with_key=args.with_key)
        if not args.with_key:
            shomescale_lifecycle.assert_no_private_material(env)
        text = json.dumps(env, indent=2, sort_keys=True)
        if args.out == "-":
            print(text)
        else:
            with open(args.out, "w") as f:
                f.write(text + "\n")
        return 0
    if args.state_command == "import":
        with open(args.file) as f:
            envelope = json.load(f)
        result = shomescale_lifecycle.import_state(paths["config"], envelope)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    # state status
    st = paths["config"]
    obj, recovered = shomescale_state.read_json_with_fallback(st)
    out = {
        "state_file": st,
        "state_dir": shomescale_state.state_dir(),
        "parseable": obj is not None,
        "recovered_from": recovered,
        "backups": shomescale_state.backup_paths(st),
        "uuid": (obj or {}).get("uuid"),
        "encrypted": os.path.exists(st + ".enc"),
        "tpm_available": shomescale_state.tpm_available(),
        "ephemeral": shomescale_state.is_ephemeral(),
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if obj is not None or shomescale_state.is_ephemeral() else 1


if __name__ == "__main__":
    main()
