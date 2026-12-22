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
                 server_fingerprint=None, insecure_plaintext=False):
    import shomescale_transport
    from client_wireguard import ensure, get_local_ip
    ensure()
    config = _load_config(paths["config"])
    if config:
        if not config.get("privkey"):
            # Revocation wipe (client_daemon.handle_revocation): config keeps
            # name/uuid but holds no credentials. Unrevoking server-side does
            # NOT restore them; recovery is a manual operator step.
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

    # Server generates keypair and returns privkey+pubkey.
    # Registration is the bootstrap trust anchor; if the server sets
    # SHOMESCALE_ENROLL_TOKEN, present it from our environment (never in
    # source or config on disk).
    req = {
        "action": "register", "name": name, "pubkey": "", "port": listen_port,
    }
    from shomescale_auth import ENROLL_TOKEN_ENV
    enroll = os.environ.get(ENROLL_TOKEN_ENV)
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
            "privkey": resp.get("privkey", ""),
            "pubkey": resp.get("pubkey", ""),
            "key_generation": 1,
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
        logger.info("Registered as %s (ID: %s) with IP %s",
                     name, config["uuid"], config["internal_ip"])
        if config["server_fingerprint"]:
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
        if config and config.get("uuid") and config.get("privkey"):
            peer_auth = {"uuid": config["uuid"], "privkey": config["privkey"]}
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

    args = parser.parse_args()
    paths = _resolve_paths()

    if args.command == "register":
        cmd_register(args.server, args.server_port, args.name,
                     args.listen_port, paths,
                     server_fingerprint=args.server_fingerprint,
                     insecure_plaintext=args.insecure_plaintext)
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


if __name__ == "__main__":
    main()
