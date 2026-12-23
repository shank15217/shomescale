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


def _send_request(host, port, req, timeout=10):
    import socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect((host, port))
    try:
        send_json(sock, req)
        return recv_json(sock)
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_register(server_host, server_port, name, listen_port, paths,
                 legacy=False):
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
    if enroll:
        req["enroll_token"] = enroll
    if local_endpoint:
        req["local_endpoint"] = local_endpoint
    resp = _send_request(server_host, server_port, req)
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
        }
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


def cmd_status(server_host, server_port, paths):
    from client_wireguard import is_up
    from client_daemon import daemonize_check_stale, load_config as load_conf

    config = load_conf(paths["config"])
    running = daemonize_check_stale(paths["pid"])
    print(f"Daemon running: {running}")
    print(f"WireGuard interface up: {is_up()}")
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
            resp = authed_request(server_host, server_port,
                                  {"action": "get_peers"}, peer=peer_auth)
            if resp["status"] == "ok":
                print(f"Visible online peers ({len(resp['peers'])}):")
                for p in resp["peers"]:
                    print(f"  - {p['name']}: {p['internal_ip']} @ {p['endpoint']}")
            else:
                print(f"Peer fetch failed: {resp.get('msg', resp.get('code'))}")
    else:
        print("Provide --server to fetch online peers.")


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

    subparsers.add_parser("diag", help="read-only dataplane diagnostics")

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

    args = parser.parse_args()
    paths = _resolve_paths()

    if args.command == "register":
        cmd_register(args.server, args.server_port, args.name,
                     args.listen_port, paths, legacy=args.legacy)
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
        cmd_status(args.server, args.server_port, paths)
    elif args.command == "diag":
        cmd_diag(paths)
    elif args.command == "serve":
        cmd_serve(args, paths)


if __name__ == "__main__":
    main()
