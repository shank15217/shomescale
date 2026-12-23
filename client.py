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

import shared
from shomescale_protocol import send_json, recv_json

logger = logging.getLogger("shomescale-client")


def _resolve_paths():
    """Resolve file paths to absolute based on script directory."""
    d = os.path.dirname(os.path.realpath(__file__))
    return {
        "config":  os.path.join(d, "config.json"),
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
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return None


def _save_config(path, config):
    with open(path, "w") as f:
        json.dump(config, f, indent=2)
    os.chmod(path, 0o600)


def _send_request(host, port, req, timeout=10, pin=None,
                  insecure_plaintext=False):
    """One request over the R2.1 transport. Returns (response, fingerprint).

    TLS 1.3 + ALPN shomescale/2 by default; `pin` (sha256 of the server
    certificate) is enforced when given, and the observed fingerprint is
    returned for trust-on-first-use storage. insecure_plaintext is the
    explicit, loudly-logged one-release hatch.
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
                 server_fingerprint=None, insecure_plaintext=False,
                 legacy=False):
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
    device_pub, device_seed = ident.load_or_create_device_key(state_dir)
    node_priv, node_pub = ident.load_or_create_node_key(state_dir)
    enroll_msg, device_sig = ident.sign_enroll(device_seed, device_pub,
                                               node_pub, name)
    req = {
        "action": "register", "name": name, "port": listen_port,
        "device_pub": device_pub, "node_pub": node_pub,
        "enroll": enroll_msg, "device_sig": device_sig,
    }
    if enroll:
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
        if local_ip:
            config["local_ip"] = local_ip
        _save_config(paths["config"], config)
        logger.info("Registered as %s (device %s) with IP %s — node key is "
                     "local-only (state/node.key)", name,
                     config.get("device_id") or config["uuid"],
                     config["internal_ip"])
        if config.get("server_fingerprint"):
            logger.info("Server identity pinned: sha256:%s "
                        "(stored in %s as server_fingerprint)",
                        config["server_fingerprint"], paths["config"])
        if local_ip:
            logger.info("Local mesh: LAN IP %s, local endpoint %s",
                        local_ip, local_endpoint)
        logger.info("DNS names: %s.shomescale, %s.shomescale",
                     name, config["uuid"][:8])
    else:
        logger.error("Registration failed: %s", resp.get("msg", "Unknown error"))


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
    from client_wireguard import is_up, wg_down

    if is_up():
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
        print(json.dumps({
            "daemon_running": running,
            "interface_up": iface_up,
            "name": config["name"] if config else None,
            "internal_ip": config["internal_ip"] if config else None,
            "listen_port": config["listen_port"] if config else None,
            "health": health_msgs,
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
    import subprocess
    from client_features import load_features, effective_feature_set
    from client_routes import route_diff

    config = _load_config(paths["config"])
    safe_mode = bool(config.get("safe_mode", False)) if config else False
    features = load_features(os.path.join(os.path.dirname(paths["config"]),
                                          "features.json"))
    print("features: %s" % effective_feature_set(features, safe_mode))

    wg_text = ""
    if os.path.exists(paths["wg_conf"]):
        with open(paths["wg_conf"]) as f:
            wg_text = f.read()
    d = route_diff(wg_text)
    print("route diff (desired from wg0.conf vs kernel on wg0):")
    print("  missing: %s" % (d["missing"] or "none"))
    print("  extra:   %s" % (d["extra"] or "none"))

    for key in ("net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter",
                "net.ipv4.conf.wg0.rp_filter",
                "net.ipv4.conf.all.src_valid_mark"):
        try:
            value = subprocess.run(["sysctl", "-n", key], capture_output=True,
                                   text=True).stdout.strip() or "?"
        except OSError:
            value = "?"
        print("sysctl %s = %s" % (key, value))

    try:
        dump = subprocess.run(["wg", "show", "wg0"], capture_output=True,
                              text=True)
        print("wg show wg0:\n%s" % (dump.stdout.strip() or dump.stderr.strip()))
    except OSError as e:
        print("wg show wg0: unavailable (%s)" % e)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="shomescale client")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_reg = subparsers.add_parser("register")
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
                       help="DEPRECATED one-release hatch: talk plaintext "
                            "instead of TLS (logged loudly; requires the "
                            "server to run --allow-plaintext)")
    p_reg.add_argument("--legacy", action="store_true",
                       help="use the pre-R2.2 protocol where the SERVER "
                            "mints the WireGuard keypair and hands back the "
                            "private half (only for coordinators that "
                            "predate key-hierarchy v2; the node will sit in "
                            "the escrow quarantine until it migrates)")

    p_start = subparsers.add_parser("start")
    p_start.add_argument("--server", required=True)
    p_start.add_argument("--server-port", type=int, default=shared.DEFAULT_PORT)
    p_start.add_argument("--bg", action="store_true", help="Background daemon mode")
    p_start.add_argument("--safe-mode", action="store_true",
                         help="refuse any change touching the default route or ip_forward")

    subparsers.add_parser("stop")

    p_stat = subparsers.add_parser("status")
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

    args = parser.parse_args()
    paths = _resolve_paths()

    if args.command == "register":
        cmd_register(args.server, args.server_port, args.name,
                     args.listen_port, paths,
                     server_fingerprint=args.server_fingerprint,
                     insecure_plaintext=args.insecure_plaintext,
                     legacy=args.legacy)
    elif args.command == "start":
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


if __name__ == "__main__":
    main()
