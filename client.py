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

def cmd_register(server_host, server_port, name, listen_port, paths):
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
        logger.info("Registered as %s (ID: %s) with IP %s",
                     name, config["uuid"], config["internal_ip"])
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
                        print("    [unverified: exit-node behaviour lands "
                              "with S3]")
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

def main():
    parser = argparse.ArgumentParser(description="shomescale client")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_reg = subparsers.add_parser("register")
    p_reg.add_argument("--server", required=True)
    p_reg.add_argument("--server-port", type=int, default=shared.DEFAULT_PORT)
    p_reg.add_argument("--name", required=True)
    p_reg.add_argument("--listen-port", type=int, default=51820)
    p_reg.add_argument("--encrypt-state", action="store_true",
                       help="TPM-2.0-seal the state file (refuses without TPM)")
    p_reg.add_argument("--ephemeral", action="store_true",
                       help="memory-only identity; never write state to disk")

    p_start = subparsers.add_parser("start")
    p_start.add_argument("--server", required=True)
    p_start.add_argument("--server-port", type=int, default=shared.DEFAULT_PORT)
    p_start.add_argument("--bg", action="store_true", help="Background daemon mode")
    p_start.add_argument("--safe-mode", action="store_true",
                         help="refuse any change touching the default route or ip_forward")
    p_start.add_argument("--encrypt-state", action="store_true",
                         help="TPM-2.0-seal the state file (refuses without TPM)")
    p_start.add_argument("--ephemeral", action="store_true",
                         help="memory-only identity; never write state to disk")

    subparsers.add_parser("stop")

    p_stat = subparsers.add_parser("status")
    p_stat.add_argument("--server")
    p_stat.add_argument("--server-port", type=int, default=shared.DEFAULT_PORT)

    subparsers.add_parser("diag", help="read-only dataplane diagnostics")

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
    p_dns_status = dns_sub.add_parser("status")
    p_dns_status.add_argument("--json", action="store_true")
    p_dns_query = dns_sub.add_parser("query")
    p_dns_query.add_argument("name")
    p_dns_query.add_argument("--type", default="A", choices=("A", "AAAA"))
    p_dns_query.add_argument("--json", action="store_true")

    # --- P9: service lifecycle -------------------------------------------
    p_wait = subparsers.add_parser(
        "wait", help="block until this node is online (exit 0) or timeout")
    p_wait.add_argument("--timeout", type=float, default=10.0)
    p_wait.add_argument("--interval", type=float, default=0.25)

    p_state = subparsers.add_parser("state", help="export/import device state")
    state_sub = p_state.add_subparsers(dest="state_command", required=True)
    p_st_exp = state_sub.add_parser("export")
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

    args = parser.parse_args()
    paths = _resolve_paths()

    if args.command == "register":
        _apply_state_mode(args)
        cmd_register(args.server, args.server_port, args.name,
                     args.listen_port, paths)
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
        cmd_status(args.server, args.server_port, paths)
    elif args.command == "diag":
        cmd_diag(paths)
    elif args.command == "set":
        sys.exit(cmd_set(args, paths))
    elif args.command == "dns":
        sys.exit(cmd_dns(args, paths))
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
