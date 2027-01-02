"""shomescale client: daemon loop and background helpers."""

import hashlib
import json
import logging
import os
import signal
import subprocess
import sys
import threading
import time

import shared
from shomescale_ha import (EpochGuard, FailoverManager, load_peer_cache,
                           save_peer_cache, servers_from_config)
from client_wireguard import (ensure as ensure_wg, generate_conf, get_local_ip, is_configured, is_up,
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
from client_path import (HYSTERESIS, REFETCH_BURST, REFETCH_MIN_GAP,
                         RELAY_TIERS, PathManager, spray_config)
import client_candidates
import client_nat
import client_telemetry
import shomescale_lock as lockmod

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

# R10 (audit t_1122cfc9 §2): single source for the responder-probe wait
# (was two inline 1.5 s literals on the hello and netcheck-resync paths).
DNS_PROBE_TIMEOUT = 1.5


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


# R11-Q9: every top-level key a client state file may legitimately carry —
# the union of what client.py register/enroll WRITES and what the
# client*/daemon modules READ. Adding a config key means adding it here in
# the same change as the reader; load_config() warns on everything else.
# Grouped by origin, comments carry release context.
KNOWN_CONFIG_KEYS = frozenset({
    # identity / registration (client.py)
    "name", "uuid", "device_id", "key_schema", "key_generation",
    "pubkey", "privkey",                      # privkey: legacy escrow
    "pending_approval",
    # addressing
    "internal_ip", "internal_ip6", "local_ip", "listen_port",
    # coordinator pin
    "server_host", "server_port", "server_fingerprint", "server_pub",
    "server_plaintext",                       # DEPRECATED hatch marker
    # operator knobs read by the daemon / feature modules
    "safe_mode", "accept_dns", "beacon_endpoint", "stun_responders",
    "peer_cache_ttl_seconds", "path_profile", "relay_b", "relay_tls",
    "advertise_exit", "exit_node",
    "flows_enabled", "flows_exit_fields",
    "metrics_bind", "metrics_port",
    # daemon-maintained state living in the same file
    "last_good_epoch", "lock_no_state",
})


def load_config(config_file):
    import shomescale_state
    obj, recovered = shomescale_state.read_json_with_fallback(config_file)
    if recovered:
        logger.warning("config %s missing/corrupt; recovered from %s",
                       config_file, recovered)
    # R11-Q9 (R10-AUDIT-CODE §3.9): a typo'd top-level key silently
    # becomes default behaviour — the invisible half-configured node.
    # WARN, never refuse: state files written by older releases must
    # still boot (V1.2-PLAN risk note for this card).
    if obj:
        unknown = sorted(set(obj) - KNOWN_CONFIG_KEYS)
        if unknown:
            logger.warning(
                "config %s carries unknown key(s): %s — they have NO "
                "effect; check the spelling (known set: client_daemon."
                "KNOWN_CONFIG_KEYS)", config_file, ", ".join(unknown))
    # v2 identity (R2.2): the WireGuard private key lives ONLY in state/node.key,
    # never in state.json. Attach it to the in-memory config for the WG config
    # renderer/paths that expect config["privkey"]; persistence strips it again.
    if obj and obj.get("key_schema") == 2 and not obj.get("privkey"):
        import shomescale_identity as ident
        state_dir = os.path.dirname(os.path.abspath(config_file)) or "."
        node_file = os.path.join(state_dir, ident.NODE_KEY_FILE)
        if os.path.exists(node_file):
            node_priv, _node_pub = ident.load_or_create_node_key(state_dir)
            obj["privkey"] = node_priv
    return obj


def _persistable(config):
    """Return a copy safe to write to state.json (never a v2 private key)."""
    if config.get("key_schema") == 2 and config.get("privkey"):
        obvious = dict(config)
        obvious.pop("privkey", None)
        return obvious
    return config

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
                              peer=peer_auth, timeout=timeout, **_TLS_OPTS)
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
    # G7 / QA-L DEP-01: route through the single crash-proof writer
    # (tmp+fsync+os.replace, rotating .bak{1..5}); mode 0600 matches the
    # old explicit chmod. The live path is never opened for direct write.
    import shomescale_state
    shomescale_state.write_json_atomic(config_file, _persistable(config))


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
        config["privkey"] = new_priv  # in-memory only; persistence strips v2 keys
    _save_config(config_file, config)
    peer_auth["privkey"] = new_priv
    logger.info("Node key rotated client-side (gen %s, device %s)",
                config["key_generation"], config.get("device_id", uid))
    return True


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
        if is_configured():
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
    # Key hierarchy v2: the node identity lives in state files — a
    # revoked node must lose them too, or revocation is decorative.
    # Re-enrollment mints fresh device/node keys (the server refuses the
    # revoked device record anyway).
    try:
        import shomescale_identity as ident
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
            _persist_config(config, config_file)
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
        {"updated": shared.CLOCK.wall(), "head": engine.head(),
         "peers": locked_out})
    return kept, locked_out


def _persist_config(config, config_file):
    # G7 / QA-L DEP-01: single crash-proof writer (tmp+fsync+os.replace,
    # rotating .bak{1..5}). The live path is never opened for direct write.
    import shomescale_state
    shomescale_state.write_json_atomic(config_file, _persistable(config))


# --- R7-T6: bounded periodic self-reports (visibility, not event hunting) --
# The control plane must see CURRENT connectivity state, not only deltas:
# a full ladder snapshot goes out via report_path at startup, on a bounded
# cadence, and immediately after control reconnect/failover — transitions
# keep their own immediate reports. Netcheck refreshes on a cadence and on
# local endpoint/interface change, not only at daemon start. Both cadences
# are config-overridable (path_snapshot_interval_s /
# netcheck_refresh_interval_s) and clamped into [5s, 24h] so a bad value
# can cause neither a report storm nor a permanently stale view.
PATH_SNAPSHOT_INTERVAL_S = 60.0
NETCHECK_REFRESH_INTERVAL_S = 900.0
NETCHECK_RETRY_BACKOFF_S = 60.0
SCHED_INTERVAL_MIN = 5.0
SCHED_INTERVAL_MAX = 86400.0


class _Cadence:
    """Deadline scheduler for one periodic self-report (R7-T6).

    The clock is a parameter, never read here: the daemon passes
    ``shared.CLOCK.now()`` — the monotonic deadline clock (R11-Q8: an NTP
    step must not stall or storm a self-report cadence); tests pass a fake
    clock. ``due()`` answers whether a
    report is owed now; ``mark()`` records that one went out and sets the
    next deadline ``interval_s`` out (``retry_s`` out when ``ok`` is
    False, so a failed diagnostic probe retries sooner than the full
    cadence without degrading to per-tick probing). ``force=True``
    (control reconnect/failover, endpoint change) makes it due regardless
    of the deadline — that is the reconnect/endpoint-change trigger.
    """

    def __init__(self, interval_s: float, retry_s: float = 0.0) -> None:
        self.interval_s = float(interval_s)
        self.retry_s = float(retry_s)
        self._next = 0.0

    def due(self, now: float, force: bool = False) -> bool:
        return bool(force) or now >= self._next

    def mark(self, now: float, ok: bool = True) -> None:
        self._next = now + (self.interval_s if ok else self.retry_s)


def _sched_interval(config, key: str, default: float) -> float:
    """Config-overridable cadence, bounded. Garbage falls back to the
    default; numbers clamp into [SCHED_INTERVAL_MIN, SCHED_INTERVAL_MAX]."""
    try:
        val = float((config or {}).get(key, default))
    except (TypeError, ValueError):
        return float(default)
    return max(SCHED_INTERVAL_MIN, min(SCHED_INTERVAL_MAX, val))


def _write_path_state(nat_mgr, config_file, force=False):
    """Persist the ladder snapshot for ``shomescale diag`` (D12: surface the
    per-peer tier + evidence locally, not just to the control plane).

    Best-effort and throttled: diagnostics must never take the data plane
    down. A temp-file-plus-rename keeps readers off half-written JSON.
    R7-T6 adds content dedup: an unchanged peer snapshot is NOT rewritten
    (the ``updated`` stamp alone must not drive periodic file churn).
    """
    now = shared.CLOCK.now()  # R11-Q8: throttle is a DEADLINE, monotonic
    if not force and now - getattr(nat_mgr, "_s4b_last_write", 0.0) < 5.0:
        return
    nat_mgr._s4b_last_write = now
    try:
        peers = nat_mgr.state_snapshot()
        # Dedup key ignores the wall-clock stamp: same facts => no rewrite.
        key = json.dumps(peers, sort_keys=True)
        if not force and key == getattr(nat_mgr, "_s4b_last_key", None):
            return
        nat_mgr._s4b_last_key = key
        # R11-Q8: ``updated`` is a PERSISTED timestamp — wall is correct
        # here (diag readers compare it across restarts), never a deadline.
        payload = {"thresholds": dict(HYSTERESIS),
                   "updated": shared.CLOCK.wall(),
                   "peers": peers}
        dst = os.path.join(os.path.dirname(config_file), "path_state.json")
        tmp = dst + ".tmp"
        with open(tmp, "w") as f:
            json.dump(payload, f, indent=1, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dst)
    except OSError as e:
        logger.warning("path_state write failed: %s", e)


class _RefetchBucket:
    """R10 decision 7: coalesce transition/roam-driven FORCED netmap
    refetches per node (audit risk 2: every demote yanking the netmap is
    a self-inflicted control-plane flap).

    Token bucket: burst ``REFETCH_BURST`` immediate refetches, then at
    most one per ``REFETCH_MIN_GAP``. A denied take is NOT lost — the
    natural peer-check cadence re-fetches anyway, and the ladder's own
    ``wg set`` re-aim already moved the data plane; only a conf rebuild
    (AllowedIPs changes) waits for the next fetch.
    """

    def __init__(self, burst=REFETCH_BURST, gap=REFETCH_MIN_GAP,
                 clock=time.monotonic):
        self.burst = max(1, int(burst))
        self.gap = max(1.0, float(gap))
        self.clock = clock
        self.tokens = float(self.burst)
        self.last = self.clock()

    def take(self):
        now = self.clock()
        self.tokens = min(self.burst, self.tokens + (now - self.last) / self.gap)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


def _write_diagnostics(diag, config_file, force=False):
    """R7-T7: persist counters + error ring for ``shomescale diag``.

    Same daemon-writes / CLI-reads-only pattern as netcheck.json and
    path_state.json. Content-deduped (the payload only changes when a
    counter or ring entry changes, so idle ticks never rewrite the file)
    and temp-file-plus-rename under 0600 — a diagnostic snapshot must
    never expose state nor churn disk. Failure is logged at debug and
    swallowed: diagnostics never gate the loop."""
    try:
        payload = diag.to_payload()
        key = json.dumps(payload, sort_keys=True)
        # Dedup key lives ON THE DIAG OBJECT (per daemon run), not on the
        # function: two daemons/tests in one process never shadow each other.
        if not force and key == getattr(diag, "_file_key", None):
            return
        diag._file_key = key
        dst = os.path.join(os.path.dirname(os.path.abspath(config_file)),
                           "diagnostics.json")
        tmp = dst + ".tmp"
        with open(tmp, "w") as f:
            json.dump(payload, f, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dst)
    except Exception as e:
        logger.debug("diagnostics write failed: %s", e)


def load_diagnostics(path):
    """Read the persisted diagnostics snapshot; None when absent/corrupt.

    Re-runs the payload through client_telemetry's reader so a tampered
    state file cannot smuggle multi-line/over-long values into a
    terminal (or the metrics bridge)."""
    import client_telemetry
    try:
        with open(path) as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return None
    return client_telemetry.diagnostics_from_payload(raw)


def format_diagnostics(snap):
    """Human-readable ``shomescale diag`` lines for a diagnostics snapshot."""
    lines = []
    if not snap:
        return ["counters: no daemon diagnostics yet (start the daemon)"]
    counters = snap.get("counters") or {}
    lines.append("counters: %s" % (json.dumps(counters, sort_keys=True)
                                   if counters else "none"))
    for err in snap.get("last_errors") or []:
        ts = err.get("ts")
        stamp = time.strftime("%Y-%m-%d %H:%M:%S",
                              time.localtime(ts)) if ts else "?"
        lines.append("last_error: [%s] %s%s" % (
            stamp, err.get("code", "error"),
            " — " + err["msg"] if err.get("msg") else ""))
    return lines


def _diag_metrics(metrics, diag):
    """Bridge the diagnostic counters into the P7 registry (R7-T7).

    A gauge family holds the absolute per-process values (``set``, not
    ``inc``: the source of truth is the counter map itself, so a missed
    or duplicated bridge tick cannot corrupt the series). The ring is
    intentionally NOT exported — error text belongs in diag/heartbeat,
    not in metric labels (label-cardinality rule)."""
    if metrics is None or diag is None:
        return
    try:
        for name, value in diag.counters_snapshot().items():
            metrics.set("shomescaled_diag_counter", value, {"name": name})
    except Exception as e:
        logger.debug("diagnostics metrics bridge failed: %s", e)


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


# ---------------------------------------------------------------------------
# P7 observability: /metrics endpoint, health object, snapshot files
# ---------------------------------------------------------------------------

def _state_dir(config_file):
    return os.path.dirname(os.path.abspath(config_file)) or "."


def _wg_transfer_snapshot(interface):
    """{pubkey: (rx, tx)} from `wg show` — empty when wg is absent/down."""
    import client_path
    rc, text = client_path.default_runner(
        ["wg", "show", interface, "transfer"])
    if rc != 0:
        return {}
    return client_path.parse_transfer(text)


def _init_observability(config, config_file):
    """Build the P7 registries and (when configured) start /metrics.

    ``metrics_port`` in config.json enables the scrape endpoint; the bind
    is guarded to loopback or the reserved CGNAT range (G4) — a bad bind
    disables metrics with an error, never kills the mesh. Health is
    restored from the last snapshot so a restart does not erase an
    active condition.
    """
    import shomescale_health
    import shomescale_metrics
    metrics = shomescale_metrics.get_default_registry()
    health = shomescale_health.HealthRegistry()
    state = _state_dir(config_file)
    paths = {
        "health": os.path.join(state, "health.json"),
        "metrics": os.path.join(state, "metrics.prom"),
    }
    health.load(paths["health"])
    port = int(config.get("metrics_port") or 0)
    if port > 0:
        try:
            bind = config.get("metrics_bind", "127.0.0.1")
            shomescale_metrics.MetricsHTTPServer(
                metrics, host=bind, port=port).serve_in_thread()
            logger.info("P7 /metrics listening on http://%s:%d%s",
                        bind, port, shomescale_metrics.METRICS_PATH)
        except ValueError as e:
            logger.error("metrics endpoint disabled: %s", e)
    # P8: flow visibility is OFF by default — the store is not even
    # constructed unless flows_enabled is true, so a disabled node pays
    # zero (no file, no rows, no per-packet call site active).
    flows = None
    if config.get("flows_enabled"):
        import shomescale_flows
        try:
            flows = shomescale_flows.FlowStore(
                os.path.join(state, "flows.db"),
                node=str(config.get("uuid") or "local"),
                retention_days=float(config.get(
                    "flows_retention_days",
                    shomescale_flows.DEFAULT_RETENTION_DAYS)),
                max_rows=int(config.get(
                    "flows_max_rows", shomescale_flows.DEFAULT_MAX_ROWS)),
                exit_fields=bool(config.get("flows_exit_fields", False)))
            logger.info("P8 flow visibility ON (retention %.1fd, cap %d, "
                        "exit fields %s)", flows.retention_days,
                        flows.max_rows, flows.exit_fields)
        except (shomescale_flows.FlowError, ValueError, OSError) as e:
            logger.error("flow visibility disabled: %s", e)
    return metrics, health, paths, flows


def _path_metrics(metrics, nat_mgr):
    """R10-DIAG: bridge the connection ladder into the P7 registry.

    Rebuild pattern: RESET the peer-labelled families, then set from the
    COMPLETE snapshot — a peer that disappears (or changes rung) never
    strands a stale series. Runs on the observability tick only; any
    failure is swallowed (metrics never gate the ladder or the loop)."""
    if metrics is None or nat_mgr is None:
        return
    try:
        import client_path
        snap = nat_mgr.state_snapshot()
        metrics.reset("shomescaled_peer_path_rung")
        metrics.reset("shomescaled_peer_path_blocked")
        metrics.reset("shomescaled_peer_handshake_age_seconds")
        for name, p in snap.items():
            rung = p.get("state")
            metrics.set("shomescaled_peer_path_rung",
                        float(client_path.RUNG_RANK.get(rung, 0)),
                        {"peer": name})
            if rung == client_path.BLOCKED:
                metrics.set("shomescaled_peer_path_blocked", 1.0,
                            {"peer": name,
                             "blocked_reason": p.get("blocked_reason")
                            or "no_path"})
            age = p.get("handshake_age_s")
            if isinstance(age, (int, float)):
                metrics.set("shomescaled_peer_handshake_age_seconds",
                            float(age), {"peer": name})
    except Exception as e:
        logger.debug("path metrics bridge failed: %s", e)


def _obs_tick(metrics, health, paths, nat_mgr, apply_state, flows=None,
              diag=None):
    """One observability refresh: gauges, health sync, snapshot files."""
    import shomescale_metrics
    # R7-T7: diagnostic counters ride the same tick as the wg gauges.
    _diag_metrics(metrics, diag)
    # R10-DIAG: per-peer ladder gauges (rung rank, blocked, hs age).
    _path_metrics(metrics, nat_mgr)
    if is_up():
        health.clear_code("interface_down")
    else:
        health.add("interface_down")
    try:
        transfer = _wg_transfer_snapshot(shared.WG_INTERFACE)
        if nat_mgr is not None:
            path_of = nat_mgr.path_labels()
        else:
            path_of = {pub: "direct_ipv4" for pub in transfer}
        metrics.update_transfer(transfer, path_of)
    except Exception as e:
        logger.debug("wg transfer snapshot failed: %s", e)
    peers = apply_state.get("peers")
    if peers is not None:
        blocked = 0
        if nat_mgr is not None:
            try:
                # R10-DIAG fix: rung names are UPPERCASE (client_path.
                # BLOCKED); the old lowercase compare counted nothing.
                blocked = sum(
                    1 for s in nat_mgr.state_snapshot().values()
                    if s.get("state") == "BLOCKED")
            except Exception:
                blocked = 0
        online = max(0, len(peers) - blocked)
        metrics.set("shomescaled_peer_connections", online,
                    {"state": "online"})
        metrics.set("shomescaled_peer_connections", blocked,
                    {"state": "offline"})
    health.publish_to(metrics)
    try:
        shomescale_metrics.write_textfile(paths["metrics"],
                                          metrics.render())
        health.save(paths["health"])
    except OSError as e:
        logger.warning("observability snapshot write failed: %s", e)
    if flows is not None:
        # P8: flush the accumulator and enforce retention every tick —
        # both are indexed deletes, negligible next to the wg snapshot.
        try:
            flows.flush()
            flows.prune()
        except Exception as e:
            logger.warning("flow retention/prune failed: %s", e)


def _run_daemon(config, config_file, server_host=None, server_port=None):
    """Main daemon: heartbeat + peer sync + DNS + key rotation, with HA.

    HA behaviour (design §4.6.3–4.6.5):
      * ``servers[]`` failover with jittered backoff; a candidate is used
        only if its epoch >= our last_good_epoch (pinned-identity auth
        hook shipped with shomescale_auth in S0);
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

    # R10: derive the REAL interface prefix for the LAN path. The old
    # "assume /24 for now" guess broke every non-/24 site (a /22 peer on
    # the same VLAN was demoted to lan_routed at best); the /24 form
    # survives only as the documented fallback when the netmask cannot be
    # read (shared with the flap re-derive below via ONE function, so a
    # DHCP renewal on a /22 can never resurrect the /24 guess).
    local_subnet = client_candidates.derive_local_subnet(local_ip)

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

    def _server() -> "tuple[str, int]":
        # R11-Q5: the fixed 2-tuple annotation lets mypy verify the
        # `fetch_my_keys(*_server(), node_id, ...)` unpacks below
        # (untyped inference here read as variable-arity → call-arg).
        s = failover.active_server
        return s["host"], int(s.get("port", shared.DEFAULT_PORT))

    def _persist_epoch():
        try:
            import shomescale_state
            shomescale_state.write_json_atomic(
                epoch_file, {"last_good_epoch": guard.last_good_epoch},
                rotate=False)
        except OSError as e:
            logger.warning("Could not persist epoch: %s", e)

    # P3 (t_58bbde0e): DNS is applied ONLY once the session is proven:
    # tunnel up AND at least one guard-accepted server payload. A daemon
    # start against an unreachable directory server therefore leaves the
    # host resolver state byte-unchanged and never starts dnsmasq
    # (QA-L DNS-14). resync re-asserts the resolver after network
    # changes (DHCP renew) via the active adapter.
    payload_proven = {"ok": False}
    dns_gate: "dict" = {"applied": None, "resync_at": 0.0}  # R11-Q5 heterogeneous gate state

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
        now = shared.CLOCK.now()  # R11-Q8 deadline clock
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
    # R11-Q5: values mix None/float/handle/dict — plain dict on purpose
    stub_gate: "dict" = {"placed": None, "ui": None, "ui_retry_at": 0.0}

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
            now = shared.CLOCK.now()  # R11-Q8 deadline clock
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

    # Reconcile our key generation with the server (handles rotation
    # recovery). v2 peers drive their own client-side rotation; legacy
    # escrowed peers fetch the server-minted keypair.
    # A PeerRevokedError here is fatal-by-design: it propagates.
    # D8b: lazily-built spray sender (needs the node's WG keypair, which a
    # first-run node only has after registration).
    spray_runner = None
    spray_hits_seen = 0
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
            if spray_runner is not None:      # punch secrets follow the key
                spray_runner.stop()
                spray_runner = None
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
    # P7: registries + (optional) /metrics server + snapshot file paths.
    obs_metrics, obs_health, obs_paths, obs_flows = _init_observability(
        config, config_file)
    obs_apply = {"peers": None}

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
        last_peer_check = shared.CLOCK.now()  # R11-Q8 deadline clock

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

    # S4: NAT traversal. nat_traversal off => no STUN, no beacon peer, no
    # spray. R10 (decision D3): the PATH ENGINE itself is built when
    # adaptive_path OR nat_traversal is on — adaptive_path defaults ON, so
    # a stock node runs the local-first ladder with automatic fallback;
    # the observed "byte-identical with flags off" era ends by contract
    # (CHANGELOG). safe_mode does not disable the ladder: re-aiming
    # per-peer endpoints never touches the default route or ip_forward.
    nat_mgr = None
    nat_type = None
    beacon_endpoint = None
    responders = []
    spray_cfg = None
    adaptive_on = bool(features.get("adaptive_path"))
    if adaptive_on or features.get("nat_traversal"):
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
            # D8b: birthday-attack port spraying behind the bounded
            # port_spray feature (default ON as of R10, but still requires
            # nat_traversal to be on — no observed candidates, no spray).
            # The ladder only marks a DIRECT_WAN attempt spray-due;
            # client_punch.SprayRunner is the sole sender. Promotion
            # evidence stays 100% WireGuard handshakes, so spraying can
            # never fake a direct claim (AC4's guarantee).
            spray_cfg = spray_config(features.get("port_spray"))
        # R10 active handshake kick (audit M3a / decision 5): one ping
        # packet per peer per probe tick toward the peer's MESH address to
        # force a kernel handshake attempt; completion is then judged on
        # the next wg-show read. It NEVER promotes anything (AC4) and it
        # is skipped on relay rungs. No internal_ip in the netmap => no
        # kick (the handshake_max_age backstop still detects death).
        def _kick_peer(peer_name, internal_ip):
            # Reply bool matters: real kernel WG does not re-handshake on
            # pings, so a ping answer is the kick's live-path evidence.
            try:
                r = subprocess.run(
                    ["ping", "-c", "1", "-W", "1", str(internal_ip)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=2)
                return r.returncode == 0
            except Exception as e:  # noqa: BLE001 — kick is best-effort
                logger.debug("handshake kick to %s failed: %s",
                             internal_ip, e)
                return False

        nat_mgr = PathManager(interface=shared.WG_INTERFACE,
                              spray=spray_cfg, kicker=_kick_peer,
                              profile=config.get("path_profile") or "desktop")
        logger.info("adaptive path engine ON (adaptive_path=%s, "
                    "nat_traversal=%s, path_profile=%s) — local-first "
                    "ladder with automatic fallback",
                    adaptive_on, bool(features.get("nat_traversal")),
                    config.get("path_profile") or "desktop")
        if spray_cfg:
            logger.info("port_spray on: bounded birthday spray "
                        "(budget=%d pps=%.1f max_peers=%d)",
                        spray_cfg["budget"], spray_cfg["rate"],
                        spray_cfg["max_peers"])

    # R6.2b/R10-IMPL-RELAY: option-B relay -> ladder bridge (RELAY_UDP
    # candidates). R10 moved the endpoint source from "hand-edited
    # config.json at startup" to the RelayBService precedence chain:
    # netmap-distributed relay_b.endpoint (wins) > config.relay_b.endpoint
    # (operator override) > cached last-known-good (directory outage must
    # not kill the tier). The service is built unconditionally and stays
    # inert until an endpoint exists; capability announcement and the
    # ladder call sites keep their old shape. PATH-card note
    # (t_622988db): ticking this OUTSIDE the nat_mgr gate (adaptive_path
    # de-nesting, audit §4.4) is yours — the service itself is gate-free.
    relay_b_bridge = None
    try:
        import client_relayb
        relay_b_bridge = client_relayb.RelayBService(
            config,
            os.path.join(state_dir, client_relayb.RELAYB_CACHE_FILE),
            lambda vni, my, peer: client_relayb.control_channel_challenge(
                send_request, active_host, active_port, peer_auth,
                vni, my, peer))
    except Exception as e:
        logger.error("relay_b service unusable: %s", e)

    # R10-FOLLOWUP-RELAYC (v1.1.x): TLS relay -> ladder bridge
    # (RELAY_TLS candidates). Exact mirror of the service above with the
    # TLS-relay sources: netmap relay_tls.endpoint/pin (wins) >
    # config.relay_tls (operator override) > cached last-known-good. No
    # challenge fetcher — possession on a TLS relay is the connection
    # itself (admission is the revocable directory check; see
    # client_relayc module docstring). Built unconditionally, inert until
    # an endpoint exists; the capability announcement below stays honest
    # (CAPABLE only with a live shim).
    relay_tls_bridge = None
    try:
        import client_relayc
        relay_tls_bridge = client_relayc.RelayCService(
            config,
            os.path.join(state_dir, client_relayc.RELAYC_CACHE_FILE))
    except Exception as e:
        logger.error("relay_tls service unusable: %s", e)

    # --- R10 path engine thread + link watch (t_622988db) ------------------
    # The production ladder cadence (PROBE_INTERVAL=10 s, plus an
    # immediate wg-level re-aim the moment an aim changes) cannot ride the
    # 30 s heartbeat loop — that mismatch is half of the measured
    # 240-290 s mid-session detection. A dedicated daemon thread therefore
    # owns ``tick()`` + ``sync_aims()``; the main loop keeps report_path
    # (R7-T6 coalescing), diagnostics, and the BOUNDED forced refetch
    # (decision 7). The thread touches nat_mgr only through its
    # public methods (client_path documents the main-loop sync()/tick()
    # interleaving; both iterate over copies).
    path_q = {"events": [], "link": False, "lock": threading.Lock()}
    path_stop = threading.Event()
    refetch_bucket = _RefetchBucket()

    def _path_wg_set_endpoint(pubkey, endpoint):
        """Fast re-aim between netmap syncs: move the kernel peer to the
        ladder's current aim WITHOUT rewriting wg0.conf. Auth is unchanged
        (the peer is still keyed by PublicKey); re-aiming at a wrong
        address yields no handshake, which is exactly the evidence the
        ladder then acts on — no spoofing surface is added."""
        try:
            subprocess.run(
                ["wg", "set", shared.WG_INTERFACE, "peer", pubkey,
                 "endpoint", endpoint],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=5)
        except Exception as e:
            logger.debug("path re-aim wg set peer failed (%s): %s",
                         endpoint, e)

    def _path_loop():
        while not path_stop.is_set():
            try:
                transitions = nat_mgr.tick()
            except Exception as e:
                logger.error("Path manager tick failed: %s", e)
                transitions = []
            if transitions:
                # publish FIRST: the main loop's report/diag drain must
                # not sit behind the state-file write or the log pass
                with path_q["lock"]:
                    path_q["events"].extend(transitions)
            try:
                nat_mgr.sync_aims(_path_wg_set_endpoint)
            except Exception as e:
                logger.error("Path aim apply failed: %s", e)
            try:
                _write_path_state(nat_mgr, config_file,
                                  force=bool(transitions))
            except Exception as e:
                logger.debug("path_state tick write failed: %s", e)
            if transitions:
                for t in transitions:
                    logger.info("PATH %s: %s -> %s kind=%s evidence=%s",
                                t["peer"], t["from"], t["to"], t["kind"],
                                t["evidence"])
            path_stop.wait(1.0)

    def _link_watch():
        """R10 decision 6 (audit M4): the 30 s/60 s cadences cannot meet
        the <=5 s roam target, and pre-R10 an interface change only forced
        a netcheck refresh — the ladder kept the OLD network's evidence
        and cooldowns. This ~2 s poll of get_local_ip() + the interface
        table re-derives the real prefix, exempts the ladder from
        cooldowns with an immediate re-probe+kick (re-probes, never
        promotes), and queues one bucketed forced refetch so the
        new-subnet conf lands fast. Cooldown-exemption is scoped to the
        link-change event only — the anti-flap floors still apply to
        everything else."""
        nonlocal local_ip, local_subnet
        try:
            last_sig = (get_local_ip(),
                        tuple(sorted(client_candidates.iface_table().items())))
        except Exception:
            last_sig = None
        while not path_stop.wait(2.0):
            try:
                cur = get_local_ip()
                table = client_candidates.iface_table()
            except Exception:  # noqa: S112 — next poll retries the read
                continue
            sig = (cur, tuple(sorted(table.items())))
            if last_sig is None:
                last_sig = sig
                continue
            if sig == last_sig:
                continue
            last_sig = sig
            if not cur or cur == local_ip:
                continue
            logger.info("link change %s -> %s (watch <=5 s): re-derive "
                        "prefix, re-arm ladder, bucketed refetch",
                        local_ip, cur)
            local_ip = cur
            config["local_ip"] = cur
            local_subnet = client_candidates.derive_local_subnet(cur)
            try:
                nat_mgr.link_change()
            except Exception as e:
                logger.debug("link_change on path manager failed: %s", e)
            with path_q["lock"]:
                path_q["link"] = True

    if nat_mgr is not None:
        threading.Thread(target=_path_loop, name="shomescale-path",
                         daemon=True).start()
        threading.Thread(target=_link_watch, name="shomescale-linkwatch",
                         daemon=True).start()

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
    # R8-P1C: the failover-resolved ACTIVE coordinator, not the CLI-start
    # address. The loop re-resolves every tick below; the startup CA pin
    # and the serve policy gate must follow the same source of truth,
    # otherwise a primary that is down at boot pins the CA / gates
    # policies against a server we are NOT talking to.
    startup_host, startup_port = _server()
    try:
        fp = serve.fetch_ca(state_dir, startup_host, startup_port, peer_auth)
        if fp:
            logger.info("Serve: CA pinned sha256:%s…", fp[:12])
    except Exception as e:
        logger.error("Serve: CA fetch failed: %s", e)
    try:
        def _gate_factory(spec, _auth=peer_auth, _resolve=_server,
                          _name=config["name"]):
            # _resolve (not a captured host) so gate policy fetches
            # follow the ACTIVE coordinator after every rotation.
            provider = serve.make_coordinator_policy_provider(
                _resolve, 0, _auth)
            return serve.PolicyGate(_name, provider)
        serve_mgr = serve.ServeManager(
            state_dir, lambda: config["internal_ip"], _gate_factory)
        if serve.load_serve_config(state_dir)["services"]:
            serve_mgr.tick()
    except Exception as e:
        logger.error("Serve manager init failed: %s", e)
        serve_mgr = None

    # S4c (R1 D7): router port mapping for the WireGuard listen port.
    # port_mapping.enabled defaults OFF — the router protocols it drives
    # "can allow in and forward all traffic" — and with it off no
    # PortMapper object exists at all, so nothing can touch UDP 5351/1900.
    # The mapping is recorded as a CANDIDATE endpoint for a stable direct
    # path; path evidence remains the WireGuard handshake.
    port_mapper = None
    netcheck_report = None
    pm_features = features.get("port_mapping") or {}
    if pm_features.get("enabled"):
        from client_portmap import PortMapper
        port_mapper = PortMapper.from_features(
            pm_features, wg_listen_port=config["listen_port"])
        if port_mapper is not None:
            port_mapper.map_internal(internal_port=config["listen_port"],
                                     external_port=config["listen_port"])
            logger.info("port_mapping on: PCP/NAT-PMP MAP requested for WG "
                        "listen port %d (candidate endpoint only)",
                        config["listen_port"])

    # S4c (R1 D6): netcheck report — was once per daemon start; R7-T6 keeps
    # it a startup report too, but now on a refresh cadence (below). The
    # control plane records it (hello.netcheck) for diagnosis ONLY.
    # R7-T6: schedulers for the two periodic self-reports. Cadences come
    # from config (bounded); the deadline clock is wall time, injected per
    # call so the semantics are unit-testable without sleeps.
    snap_cadence = _Cadence(_sched_interval(
        config, "path_snapshot_interval_s", PATH_SNAPSHOT_INTERVAL_S))
    netcheck_cadence = _Cadence(
        _sched_interval(config, "netcheck_refresh_interval_s",
                        NETCHECK_REFRESH_INTERVAL_S),
        retry_s=NETCHECK_RETRY_BACKOFF_S)
    control_recovered = False   # this tick's hello = reconnect/failover
    last_ok_server = None       # (host, port) of the last OK heartbeat
    if responders or port_mapper is not None:
        try:
            import shomescale_netcheck
            netcheck_report = shomescale_netcheck.netcheck(
                servers=responders, timeout=DNS_PROBE_TIMEOUT,
                source_ip=local_ip,
                port_mapper=port_mapper)
            _cache_netcheck(config_file, netcheck_report)
            netcheck_cadence.mark(shared.CLOCK.now(), ok=True)
            logger.info("netcheck: %s", netcheck_report)
        except Exception as e:  # diagnostics must never gate the daemon
            netcheck_cadence.mark(shared.CLOCK.now(), ok=False)
            logger.warning("netcheck failed: %s", e)

    # R7-T5: hello telemetry state (diagnosis only, v1 schema). Built from
    # feature NAMES and applied-state facts — config secrets are never an
    # input. A construction failure simply disables emission (telemetry
    # must never affect connectivity or heartbeats).
    # R7-T7: the diagnostics object (counters + error ring) is constructed
    # FIRST and stands alone: even if the telemetry object itself cannot be
    # built, local diag/metrics/file still get the counters, and every
    # failure site below calls diag unconditionally (all methods total).
    diag = client_telemetry.ClientDiagnostics()

    def _diag_flush(force=False):
        """Persist the diagnostics snapshot (content-deduped; no-op on
        unchanged state). Never raises."""
        try:
            _write_diagnostics(diag, config_file, force=force)
        except Exception as e:
            logger.debug("diagnostics flush failed: %s", e)

    try:
        telemetry = client_telemetry.ClientTelemetry(features=features,
                                                     diagnostics=diag)
    except Exception as e:
        logger.debug("telemetry disabled: %s", e)
        telemetry = None

    # R7-T7 attribution context: which control request was in flight when
    # a loop-level exception fired, so the connection-failure handler can
    # charge peer_fetch_failures vs control_request_failures precisely.
    in_flight: "list" = [None]  # R11-Q5: holds None or the in-flight action name

    while not _stop_requested:
        active_host, active_port = _server()
        in_flight[0] = None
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
        # R7-T6: interface/endpoint watch. get_local_ip() is a cheap
        # connect-and-close UDP probe; a changed LAN IP updates
        # hello.local_endpoint on THIS tick and forces a netcheck refresh
        # below (the cached report was probed from a source that is gone).
        # Guarded: endpoint detection must never sink a heartbeat.
        try:
            cur_ip = get_local_ip()
        except Exception as e:
            logger.debug("local endpoint recheck failed: %s", e)
            cur_ip = None
        endpoint_changed = False
        if cur_ip and cur_ip != local_ip:
            logger.info("local endpoint changed %s -> %s (interface change); "
                        "hello and netcheck will follow", local_ip, cur_ip)
            local_ip = cur_ip
            config["local_ip"] = cur_ip
            # R10: re-derive the REAL prefix from the NEW interface table
            # (this is the flap path the audit flagged: the old /24 guess
            # here silently regressed a /22 site on every DHCP renewal —
            # same single function as startup, so both sites move together).
            local_subnet = client_candidates.derive_local_subnet(cur_ip)
            endpoint_changed = True
            # R10 (decision 6 / audit M4): an interface change is MORE than
            # a netcheck trigger — the old network's evidence and attempt
            # cooldowns are stale. Re-arm the ladder (cooldown-exempt
            # re-probe + kick; never a promotion), and force a fresh peer
            # fetch on this tick so the new-subnet conf lands. (The 2 s
            # link watch normally beats this 30 s fallback here; both are
            # idempotent.)
            if nat_mgr is not None:
                try:
                    nat_mgr.link_change()
                except Exception as e:
                    logger.debug("link_change on path manager failed: %s", e)
                with path_q["lock"]:
                    path_q["link"] = True
            last_peers_hash = None
            last_peer_check = 0
        try:
            req = {"action": "hello", "uuid": node_id,
                   "port": config["listen_port"]}
            # R6.2c: announce that this node runs a relay-B shim. The
            # server marks the AUTHENTICATED node key capable and only
            # then projects pair allocations (relay_b_vni) into the
            # netmap; nodes without the field never see a RELAY_UDP
            # candidate (client_relayb keys the rung off that field).
            # R10: the service only turns CAPABLE once it actually has a
            # shim (endpoint from netmap/config/cache) — announcing a
            # capability the node cannot serve would mint dead grants.
            if relay_b_bridge is not None and relay_b_bridge.active:
                req["relay_b"] = True
            # R10-FOLLOWUP-RELAYC: same discipline for the TLS relay —
            # only a node with a LIVE shim claims the capability, so the
            # control plane never mints RELAY_TLS grants toward a node
            # that cannot connect to its own relay.
            if relay_tls_bridge is not None and relay_tls_bridge.active:
                req["relay_tls"] = True
            # Include local endpoint for LAN-direct mesh
            if local_ip:
                req["local_endpoint"] = f"{local_ip}:{config['listen_port']}"
            # R10: additive multi-address advertisement. Every PHYSICAL
            # RFC1918 interface address (not the 8.8.8.8 probe pick alone)
            # so a peer on a routed-local subnet still gets a LAN_DIRECT
            # candidate. Enumerated, not probed: an island LAN with no
            # default route advertises too. The single local_endpoint
            # above stays the primary for older servers/clients; the
            # server fail-soft filters this list (invalid entry dropped,
            # hello never sunk). Detection must never sink a heartbeat.
            try:
                local_eps = client_candidates.advertise_local_endpoints(
                    config["listen_port"], primary_ip=local_ip)
            except Exception as e:
                logger.debug("local_endpoints enumeration failed: %s", e)
                local_eps = []
            if local_eps:
                req["local_endpoints"] = local_eps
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
            # S3-B exit node: config.json pass-through of the exit REQUEST
            # ({"advertise_exit": true}) and exit SELECTION
            # ({"exit_node": "<name|uuid>"}). Control-plane only — the
            # wg-exit0/kill-switch datapath shipped in S3-C. The server
            # validates both (request is telemetry; selection is checked
            # against the admin-approved set). features.json exit block
            # (default disabled) gates even the wire traffic: an
            # exit-free client never sends these keys.
            if (features.get("exit") or {}).get("enabled"):
                if "advertise_exit" in config:
                    req["advertise_exit"] = bool(config["advertise_exit"])
                if "exit_node" in config:
                    req["exit_node"] = config["exit_node"] or None
            if features.get("nat_traversal"):
                # R10: nat_type is STUN-class evidence — it stays under
                # nat_traversal so a default v1.1.0 hello keeps the exact
                # pre-R10 key set (absent-not-null; R6 wire-compat).
                req["nat_type"] = nat_type
            # S4c (R1 D6): diagnostic SELF-REPORT. The server records it;
            # path selection is driven by handshake evidence elsewhere.
            if netcheck_report is not None:
                req["netcheck"] = netcheck_report.to_dict()
            # R7-T5: v1 telemetry self-report. attach NEVER raises; when
            # telemetry is unavailable the key is simply absent (the pre-T5
            # hello, byte-for-byte) and an old server is unaffected. The
            # belt-and-braces guard keeps that promise even if attach itself
            # regressed: telemetry must never affect a heartbeat.
            try:
                client_telemetry.attach_telemetry(
                    req, telemetry, now=shared.CLOCK.wall(),
                    coordinator=(active_host, active_port))
            except Exception as e:
                logger.debug("telemetry attach skipped: %s", e)
            response = send_request(active_host, active_port, req,
                                    peer_auth=peer_auth)
            in_flight[0] = "hello"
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
                # R7-T7: control-plane failure diagnosis. The server msg is
                # untrusted text but goes through the ring sanitizer (one
                # line, <=128 chars) — never a log-injection channel.
                diag.bump("control_request_failures")
                diag.record_error("control_status", response.get("msg"))
                _diag_flush()
                consecutive_failures += 1
                _idx, delay = failover.mark_failure()
                logger.info("HA: backing off %.1fs before next server", delay)
                time.sleep(delay)
                continue

            failover.mark_success(response)  # keeps epoch bookkeeping warm
            # R7-T6: control-health transition for the snapshot trigger.
            # RECONNECT = a success after at least one failed exchange;
            # FAILOVER = a success against a different server than the last
            # OK one. Either forces a full path snapshot this tick, so the
            # (possibly new) coordinator sees current state immediately.
            control_recovered = bool(consecutive_failures) or (
                last_ok_server is not None
                and (active_host, active_port) != last_ok_server)
            last_ok_server = (active_host, active_port)
            # R7-T6: refresh netcheck on its cadence, and immediately on a
            # local endpoint/interface change — not only at daemon start.
            # The next hello carries the fresh report and netcheck.json is
            # re-cached (unchanged cache-as-today contract); a failing
            # probe keeps the last good report and retries after the short
            # backoff. Never allowed to disturb the heartbeat.
            if (responders or port_mapper is not None) and \
                    netcheck_cadence.due(shared.CLOCK.now(),
                                         force=endpoint_changed):
                try:
                    import shomescale_netcheck
                    report = shomescale_netcheck.netcheck(
                        servers=responders, timeout=DNS_PROBE_TIMEOUT,
                        source_ip=local_ip,
                        port_mapper=port_mapper)
                    netcheck_report = report
                    _cache_netcheck(config_file, report)
                    netcheck_cadence.mark(shared.CLOCK.now(), ok=True)
                    logger.info("netcheck refresh: %s", report)
                except Exception as e:
                    netcheck_cadence.mark(shared.CLOCK.now(), ok=False)
                    logger.warning("netcheck refresh failed: %s", e)
            # R7-T5: control-plane health facts. A success that follows any
            # failed exchange is one reconnect (recovery event).
            if telemetry is not None:
                if consecutive_failures:
                    telemetry.note_reconnect()
                telemetry.note_control_ok()
            consecutive_failures = 0
            in_flight[0] = None  # hellos OK: later raises are not request errors
            obs_health.remove("coordination_unreachable",
                              {"server": active_host})
            obs_metrics.set("shomescaled_advertised_routes",
                            len(req.get("advertised_routes", [])))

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

            now = shared.CLOCK.now()  # R11-Q8 deadline clock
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
                        # R8-P1C: the ACTIVE coordinator answered the
                        # fetch_my_keys above — the rotation MUST go to
                        # that same server, not the CLI-start address.
                        # After a failover the old primary is precisely
                        # where this request cannot be served.
                        if v2_key_sync(active_host, active_port, config,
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
                        # Fresh key material may carry a fresh expiry —
                        # re-bind the cache certification to it (S6b).
                        my_key_expires = keys.get("expires_at")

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
                in_flight[0] = "get_peers"
                if peers_resp.get("revoked"):
                    raise PeerRevokedError("server denied peer list: peer revoked")
                # (A 503 standby never reaches here: send_request raises
                # StoreUnavailable — the loop's failover handler rotates
                # to the next server and the cached peer set stands.)
                if peers_resp.get("status") == "pending_approval":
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
                        # R7-T7: a refused payload = the netmap we could
                        # NOT fetch/apply this tick.
                        diag.bump("peer_fetch_failures")
                        diag.record_error("peer_epoch_stale",
                                          "reason=%s" % reason)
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

                        # R10-IMPL-RELAY: consume the response-level
                        # relay_b endpoint BEFORE the tick that may bind
                        # peers (netmap wins over config/cache; see
                        # client_relayb.RelayBService). Outside the
                        # nat_mgr gate on purpose: learning the endpoint
                        # must not depend on nat_traversal.
                        if relay_b_bridge is not None:
                            relay_b_bridge.observe_netmap(
                                peers_resp.get("relay_b"))
                        # R10-FOLLOWUP-RELAYC: TLS relay endpoint + pin
                        # consumed before the tick that may grow the
                        # rung (netmap wins; gate-free like relay B).
                        if relay_tls_bridge is not None:
                            relay_tls_bridge.observe_netmap(
                                peers_resp.get("relay_tls"))

                        nat = None
                        if nat_mgr:
                            if relay_b_bridge:
                                try:
                                    relay_b_bridge.sync_peers(peers)
                                except Exception as e:
                                    logger.warning("relay_b bridge tick "
                                                   "failed: %s", e)
                            if relay_tls_bridge:
                                try:
                                    relay_tls_bridge.sync_peers(peers)
                                except Exception as e:
                                    logger.warning("relay_tls bridge tick "
                                                   "failed: %s", e)
                            contexts = nat_mgr.peer_contexts(
                                peers, local_subnet=local_subnet,
                                my_nat=nat_type, local_ip=local_ip,
                                exclude_name=config["name"],
                                peer_relay=bool(features.get("relay")),
                                relay_b=(relay_b_bridge.ladder_endpoints()
                                         if relay_b_bridge else None),
                                relay_tls=(relay_tls_bridge
                                           .ladder_endpoints()
                                           if relay_tls_bridge else None))
                            nat_mgr.sync(contexts)
                            nat = {"beacon_endpoint": beacon_endpoint,
                                   "aims": nat_mgr.aims()}

                        _apply_peers(peers, nat=nat)
                        # R7-T5: remember the netmap seq/epoch we actually
                        # run on (guard-ACCEPTED + applied only — a refused
                        # payload never moves this number).
                        if telemetry is not None:
                            telemetry.note_netmap(peers_resp.get("epoch"))
                        obs_apply["peers"] = peers
                        obs_metrics.set(
                            "shomescaled_approved_routes",
                            len(peers_resp.get("routes_self") or []))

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
                                    # R11.1 DEFECT-EDGE-RX cosmetic:
                                    # accept_dns=false is an OPERATOR
                                    # CHOICE (steady state), not an apply
                                    # failure. It must not live in
                                    # last_error / dns_apply_failures —
                                    # v1.1.1 clients re-classed it as an
                                    # error every peer-check minute
                                    # (dns_not_applied spam in diag).
                                    if not config.get("accept_dns", True):
                                        logger.debug(
                                            "dns policy not applied "
                                            "(operator choice): %s",
                                            st.get("reason"))
                                    else:
                                        logger.warning(
                                            "dns policy not applied: %s",
                                            st.get("reason"))
                                        # R7-T7: refused-to-apply is a
                                        # DNS apply failure (local reason
                                        # code).
                                        diag.bump("dns_apply_failures")
                                        diag.record_error("dns_not_applied",
                                                          st.get("reason"))
                                elif telemetry is not None:
                                    # R7-T5: the last policy epoch actually
                                    # applied locally (P2 policy plane).
                                    telemetry.note_policy(st.get("epoch"))
                            except Exception as e:
                                logger.error("dns policy apply failed: %s", e)
                                diag.bump("dns_apply_failures")
                                diag.record_error("dns_apply", type(e).__name__)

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
                                if rpt.get("refused"):
                                    # R7-T7: each refused prefix is a route
                                    # that did NOT apply this tick.
                                    diag.bump("route_apply_failures",
                                              len(rpt["refused"]))
                                    first = rpt["refused"][0]
                                    diag.record_error(
                                        "router_refused", "%s: %s" % (
                                            first.get("cidr"),
                                            first.get("reason")))
                            except Exception as e:
                                logger.error("router apply failed: %s", e)
                                diag.bump("route_apply_failures")
                                diag.record_error("router_apply",
                                                  type(e).__name__)

                        # P3: a guard-ACCEPTED payload is the connectivity
                        # proof. DNS may now be applied (if the tunnel is
                        # up too). Rejected epochs never reach this line.
                        payload_proven["ok"] = True
                        _dns_apply_once()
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
                                diag.bump("route_apply_failures")
                                diag.record_error("route_ha",
                                                  type(e).__name__)
                    last_peer_check = now
                else:
                    logger.error("Peer fetch rejected: %s", peers_resp.get("msg"))
                    # R7-T7: server actively refused the peer fetch.
                    diag.bump("peer_fetch_failures")
                    diag.record_error("peer_fetch", peers_resp.get("msg"))

            # S4b/R10: per-peer connection ladder. The probe loop and the
            # fast wg-level re-aim live in the dedicated path thread
            # (production 10 s cadence + immediate `wg set` when an aim
            # changes — a 30 s heartbeat cannot express either). This loop
            # drains the thread's transition queue for reporting and
            # diagnostics, and applies the BOUNDED forced refetch
            # (decision 7: burst REFETCH_BURST then at most one per
            # REFETCH_MIN_GAP; denied refetches ride the natural peer
            # cadence — the data plane already moved via the thread's
            # sync_aims, only the conf rebuild waits).
            if nat_mgr:
                if nat_mgr.spray and spray_runner is None and \
                        config.get("pubkey") and peer_auth.get("privkey"):
                    from client_punch import SprayRunner
                    spray_runner = SprayRunner(
                        nat_mgr, peer_auth["privkey"], config["pubkey"],
                        lambda name: next(
                            (p.get("pubkey") for p in obs_apply["peers"]
                             if p.get("name") == name), None),
                        log=logging.getLogger("shomescale-spray"))
                    spray_runner.start()
                with path_q["lock"]:
                    transitions = list(path_q["events"])
                    del path_q["events"][:]
                    link_roamed = path_q["link"]
                    path_q["link"] = False
                for t in transitions:
                    # R7-T7: ladder downgrades are the dataplane failures
                    # an operator asks about first. Tier names are the
                    # client_path ladder constants.
                    to = t.get("to")
                    if to == "BLOCKED":
                        diag.bump("path_failures")
                        diag.record_error(
                            "path_blocked",
                            "peer=%s from=%s" % (t.get("peer"),
                                                 t.get("from")))
                    elif (to in RELAY_TIERS and
                          t.get("from") not in
                          (None, "", "BLOCKED") and
                          t.get("from") not in RELAY_TIERS):
                        # Only a DOWNGRADE into the relay tier counts;
                        # recovery out of BLOCKED through relay is the
                        # ladder doing its job (reconnect_count covers the
                        # rest). R10: RELAY_UDP/TLS join the set — and the
                        # DIRECT rungs (LAN/OBSERVED/PUBLIC) explicitly do
                        # NOT: falling back to the peer's public endpoint
                        # is a direct path, not a relay fallback.
                        diag.bump("relay_fallbacks")
                        diag.record_error(
                            "relay_fallback",
                            "peer=%s from=%s" % (t.get("peer"),
                                                 t.get("from")))
                # R7-T6: exactly ONE report_path per tick, COALESCED:
                # a transition report already carries the full snapshot,
                # so it counts as this period's snapshot; otherwise a
                # full snapshot goes out on the bounded cadence and
                # immediately after control reconnect/failover (even
                # with no transitions). Send failure only logs — the
                # data plane is never gated on reporting (and a failed
                # send leaves the snapshot due for the next tick).
                if transitions or snap_cadence.due(
                        shared.CLOCK.now(), force=control_recovered):
                    try:
                        send_request(active_host, active_port, {
                            "action": "report_path",
                            "uuid": node_id,
                            # R10-DIAG privacy bound: rung/sub-label/
                            # timings/reasons ONLY (shared sanitizer
                            # whitelist). Send-side sanitize so the wire
                            # itself never carries more than metadata;
                            # the coordinator re-sanitizes regardless.
                            "paths": shared.sanitize_path_report(
                                nat_mgr.state_snapshot()),
                            "changed": shared.sanitize_path_transitions(
                                transitions),
                        }, peer_auth=peer_auth)
                        snap_cadence.mark(shared.CLOCK.now())
                    except (ConnectionRefusedError, ConnectionError,
                            OSError, RuntimeError) as e:
                        logger.warning("report_path failed: %s", e)
                        # R7-T7: report_path is a control request too.
                        diag.bump("control_request_failures")
                        diag.record_error("report_path", type(e).__name__)
                if transitions and refetch_bucket.take():
                    # R10 decision 7: the transition-driven conf-rebuild
                    # refetch is now bounded per node (was: every tick
                    # with transitions yanked the netmap — a control-plane
                    # flap amplifier when a flapping peer flaps the ladder).
                    last_peers_hash = None
                    last_peer_check = 0
                if link_roamed and refetch_bucket.take():
                    # R10 decision 6: roam re-fetch (new-subnet AllowedIPs
                    # / pin in the conf), also bucketed; the ladder itself
                    # was re-armed instantly by the link watch.
                    last_peers_hash = None
                    last_peer_check = 0
                if spray_runner and \
                        spray_runner.stats["hits"] > spray_hits_seen:
                    # D8b: a fresh PONG-confirmed endpoint must reach
                    # wg0.conf: force the same config-sync as a real
                    # transition (rare by construction — at most one per
                    # spray attempt). The ladder itself still only
                    # promotes on handshake evidence.
                    spray_hits_seen = spray_runner.stats["hits"]
                    last_peers_hash = None
                    last_peer_check = 0

        except PeerRevokedError as e:
            handle_revocation(config_file, wg_conf_file=wg_conf_file)
            logger.error("This node is revoked (%s). Daemon stopping.", e)
            break

        except (ConnectionRefusedError, ConnectionError, OSError, RuntimeError) as e:
            # R7-T7: attribute the outage to the request that was actually
            # in flight (a get_peers failure is a peer-fetch failure; a
            # hello/report_path failure is a control-request failure).
            if in_flight[0] == "get_peers":
                diag.bump("peer_fetch_failures")
                diag.record_error("peer_fetch_connect", type(e).__name__)
            else:
                diag.bump("control_request_failures")
                diag.record_error("control_connect", type(e).__name__)
            _diag_flush()
            consecutive_failures += 1
            idx, delay = failover.mark_failure()
            obs_health.add("coordination_unreachable",
                           {"server": active_host})
            logger.warning("Connection to server failed (%s). Trying server "
                           "%d/%d in %.1fs...", e, idx + 1,
                           len(failover.servers), delay)
            # Control-plane outage: NO teardown. wg0 keeps AllowedIPs,
            # routes and tunnels; dnsmasq keeps materialised records.
            time.sleep(delay)
            continue

        except Exception as e:
            logger.exception("Unexpected daemon error: %s", e)
            # R7-T7: class name only — an exception repr can carry paths
            # or values; the ring stays generic.
            diag.record_error("daemon_error", type(e).__name__)
            consecutive_failures += 1

        _dns_resync()
        _ensure_stub_surface()
        # R7-T7: every tick (including failure legs that reach the loop
        # bottom) persists the bounded snapshot for `shomescale diag`.
        _diag_flush()
        try:
            _obs_tick(obs_metrics, obs_health, obs_paths, nat_mgr,
                      obs_apply, obs_flows, diag=diag)
        except Exception as e:
            logger.debug("observability tick failed: %s", e)

        time.sleep(shared.HEARTBEAT_INTERVAL)

    # R10: stop the path + link-watch threads (daemon threads: a hard exit
    # still dies with the process; this is the clean shutdown path).
    path_stop.set()
    if port_mapper is not None:
        try:
            port_mapper.close()
        except Exception as e:
            logger.warning("port_mapper close failed: %s", e)
    if serve_mgr is not None:
        try:
            serve_mgr.stop_all()
            logger.info("Serve: listeners stopped.")
        except Exception as e:
            logger.error("Serve shutdown failed: %s", e)
    STUB_UI_SHUTDOWN(stub_gate["ui"])
    logger.info("Daemon loop exited.")


def _cache_netcheck(config_file, report):
    """Persist the latest NetcheckReport next to the client config so
    `shomescale diag` is a read-only operation (no live probes needed)."""
    path = os.path.join(os.path.dirname(config_file), "netcheck.json")
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(report.to_dict(), f, sort_keys=True)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)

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
    # R8-P1C: umask(0) made EVERY file the daemon created without an
    # explicit mode (and every temp file BEFORE its chmod) world-
    # readable — private-key-bearing WireGuard configs included. 077
    # keeps daemon-owned state owner-only by default; key files
    # additionally pin 0600 at creation time, so nothing may rely on
    # the old permissive default.
    os.umask(0o077)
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
