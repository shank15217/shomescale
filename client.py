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
    device_pub, device_seed = ident.load_or_create_device_key(state_dir)
    node_priv, node_pub = ident.load_or_create_node_key(state_dir)
    enroll_msg, device_sig = ident.sign_enroll(device_seed, device_pub,
                                               node_pub, name)
    req = {
        "action": "register", "name": name, "port": listen_port,
        "device_pub": device_pub, "node_pub": node_pub,
        "enroll": enroll_msg, "device_sig": device_sig,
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
        if local_ip:
            config["local_ip"] = local_ip
        _save_config(paths["config"], config)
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

    args = parser.parse_args()
    paths = _resolve_paths()

    if args.command == "register":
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
            return
        cmd_start(args.server, args.server_port, args.bg, paths)
    elif args.command == "rotate":
        cmd_rotate(args.server, args.server_port, paths)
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
    elif args.command == "lock":
        cmd_lock(args, paths)


if __name__ == "__main__":
    main()
