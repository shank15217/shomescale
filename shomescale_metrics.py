"""shomescale P7: Prometheus metrics — registry, /metrics endpoint, textfile.

Vendor-shaped families (R4 parity O5/O6). Everything is ``shomescaled_*``
so an operator's Prometheus sees one consistent prefix:

  shomescaled_advertised_routes            gauge   (no labels)
  shomescaled_approved_routes              gauge   (no labels)
  shomescaled_inbound_packets_total        counter {path}
  shomescaled_inbound_bytes_total          counter {path}
  shomescaled_outbound_packets_total       counter {path}
  shomescaled_outbound_bytes_total         counter {path}
  shomescaled_inbound_dropped_packets_total  counter {reason}
  shomescaled_outbound_dropped_packets_total counter {reason}
  shomescaled_health_messages              gauge   {type}
  shomescaled_peer_connections             gauge   {state}

Closed label sets (the split the vendor uses — acceptance L1):

  path   : direct_ipv4 | direct_ipv6 | relay
  reason : acl | multicast | fragment | too_short | unknown_protocol | error

Drop classification order (documented, pinned by tests):
``too_short`` (cannot even parse) -> ``multicast`` -> ``fragment`` ->
``unknown_protocol`` -> then the caller's ACL verdict adds ``acl``;
``error`` is reserved for parser/IO failures the caller observed.

G4 bind guard: :func:`assert_bind_allowed` refuses every address that is
not loopback or inside the CGNAT reserved range (100.64.0.0/10 — the
"reserved address" of the roadmap). A public bind is a hard error, no
opt-out flag, matching the P1 DNS and dashboard precedents.

Textfile output (node-exporter collector) is atomic: temp file in the
target directory + fsync + ``os.replace``. A SIGKILL mid-write can only
leave the previous complete file, never a torn one.

Counters here are process-local; persistence across restarts is NOT a
goal (Prometheus handles rate). This module never starts services by
itself — callers build the server and decide when to run it.
"""

import ipaddress
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, Optional, Tuple

# ---------------------------------------------------------------------------
# Closed label sets (acceptance L1: the vendor's path/reason split)
# ---------------------------------------------------------------------------

PATHS = ("direct_ipv4", "direct_ipv6", "relay")
DROP_REASONS = ("acl", "multicast", "fragment", "too_short",
                "unknown_protocol", "error")

# Peer-connection states we publish. Kept explicit so dashboards cannot
# invent drifted labels.
PEER_STATES = ("online", "offline")

CGNAT_RESERVED = ipaddress.ip_network("100.64.0.0/10")

METRICS_PATH = "/metrics"
TEXT_FORMAT = "text/plain; version=0.0.4; charset=utf-8"

# family -> (type, help, label names)
FAMILIES: Dict[str, Tuple[str, str, Tuple[str, ...]]] = {
    "shomescaled_advertised_routes": (
        "gauge", "Subnet routes advertised by this node.", ()),
    "shomescaled_approved_routes": (
        "gauge", "Subnet routes approved for this node.", ()),
    "shomescaled_inbound_packets_total": (
        "counter", "Inbound packets observed, by path.", ("path",)),
    "shomescaled_inbound_bytes_total": (
        "counter", "Inbound payload bytes observed, by path.", ("path",)),
    "shomescaled_outbound_packets_total": (
        "counter", "Outbound packets observed, by path.", ("path",)),
    "shomescaled_outbound_bytes_total": (
        "counter", "Outbound payload bytes observed, by path.", ("path",)),
    "shomescaled_inbound_dropped_packets_total": (
        "counter", "Inbound packets dropped, by reason.", ("reason",)),
    "shomescaled_outbound_dropped_packets_total": (
        "counter", "Outbound packets dropped, by reason.", ("reason",)),
    "shomescaled_health_messages": (
        "gauge", "Health messages currently reported, by type.", ("type",)),
    "shomescaled_peer_connections": (
        "gauge", "Peer connections by state.", ("state",)),
    # --- R6.10a: coordinator (server-side) families -------------------------
    # Names are STABLE contract (docs/METRICS.md); adding one is fine,
    # renaming or removing one is a breaking change.
    "shomescale_coord_netmap_nodes": (
        "gauge", "Active nodes served in the netmap "
        "(not revoked, not pending approval).", ()),
    "shomescale_coord_known_nodes": (
        "gauge", "All known nodes, including pending-approval "
        "(excludes revoked).", ()),
    "shomescale_coord_connected_nodes": (
        "gauge", "Active nodes marked online by liveness.", ()),
    "shomescale_coord_key_earliest_expiry_seconds": (
        "gauge", "Seconds until the earliest key expiry among active "
        "nodes (negative = already past); no sample when no key carries "
        "an expiry.", ()),
    "shomescale_coord_keys_expiring": (
        "gauge", "Active nodes whose node key expires within the window.",
        ("window",)),
    "shomescale_coord_pending_registrations": (
        "gauge", "Nodes waiting for device approval (registration queue).",
        ()),
    "shomescale_coord_pending_route_approvals": (
        "gauge", "Advertised subnet routes awaiting approval.", ()),
    "shomescale_coord_lease_allocations": (
        "gauge", "Lease allocations in use, by kind.", ("kind",)),
    "shomescale_coord_audit_chain_length": (
        "gauge", "Audit hash-chain head sequence (events appended).", ()),
    "shomescale_coord_audit_chain_valid": (
        "gauge", "1 if the last audit-chain verify passed, 0 if it found "
        "problems; no sample before the first verify.", ()),
    "shomescale_coord_audit_last_verify_timestamp": (
        "gauge", "Unix seconds of the last audit-chain verify "
        "(0 = never).", ()),
    "shomescale_coord_health_messages": (
        "gauge", "Coordinator health messages currently reported, by "
        "type.", ("type",)),
    "shomescale_coord_scrape_stale": (
        "gauge", "1 = this scrape is last-known data (store unreachable "
        "at scrape time); 0 = fresh.", ()),
    "shomescale_coord_scrape_age_seconds": (
        "gauge", "Age in seconds of the values served by this scrape.",
        ()),
    "shomescale_coord_scrapes_total": (
        "counter", "Scrapes served, by outcome.", ("result",)),
}

# Key-expiry horizon windows (R6.10a). Closed so dashboards cannot invent
# drifted windows; the seconds are fixed constants.
EXPIRY_WINDOWS: Dict[str, int] = {
    "24h": 24 * 3600,
    "7d": 7 * 86400,
    "30d": 30 * 86400,
}

# Lease kinds (R6.10a): mesh IP allocations vs the S6b writer lease.
LEASE_KINDS = ("ip_address", "writer_ha")

# Scrape outcomes (R6.10a scrape semantics).
SCRAPE_RESULTS = ("fresh", "stale", "starting")

# label name -> closed value set (None = documented but open)
_CLOSED_LABEL_VALUES = {
    "path": PATHS,
    "reason": DROP_REASONS,
    "state": PEER_STATES,
    "window": tuple(EXPIRY_WINDOWS),
    "kind": LEASE_KINDS,
    "result": SCRAPE_RESULTS,
}


class MetricError(ValueError):
    """Raised on unknown family/label or a value outside a closed set."""


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

class MetricsRegistry:
    """Thread-safe counter/gauge registry rendering Prometheus text format.

    Every family in :data:`FAMILIES` renders with HELP and TYPE lines
    (acceptance L1). Families with no samples yet render header-only —
    that is valid exposition and keeps ``promtool check metrics`` happy.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # family -> {label-tuple (parallel to family labels): value}
        self._counters: Dict[str, Dict[Tuple[str, ...], float]] = {}
        self._gauges: Dict[str, Dict[Tuple[str, ...], float]] = {}

    # -- mutation ----------------------------------------------------------

    def _validate(self, name: str, labels: Dict[str, str]) -> Tuple[str, ...]:
        if name not in FAMILIES:
            raise MetricError(f"unknown metric family: {name}")
        want = FAMILIES[name][2]
        if set(labels) != set(want):
            raise MetricError(
                f"{name}: labels {sorted(labels)} != required {sorted(want)}")
        for key, val in labels.items():
            closed = _CLOSED_LABEL_VALUES.get(key)
            if closed is not None and val not in closed:
                raise MetricError(
                    f"{name}: label {key}={val!r} outside closed set {closed}")
        return tuple(labels[k] for k in want)

    def inc(self, name: str, labels: Optional[Dict[str, str]] = None,
            value: float = 1) -> None:
        """Add ``value`` to a counter. ``value`` must be non-negative."""
        if name not in FAMILIES or FAMILIES[name][0] != "counter":
            raise MetricError(f"{name} is not a counter")
        if value < 0:
            raise MetricError("counters are monotonic; use set() for gauges")
        key = self._validate(name, labels or {})
        with self._lock:
            fam = self._counters.setdefault(name, {})
            fam[key] = fam.get(key, 0.0) + value

    def set(self, name: str, value: float,
            labels: Optional[Dict[str, str]] = None) -> None:
        """Set a gauge to ``value``."""
        if name not in FAMILIES or FAMILIES[name][0] != "gauge":
            raise MetricError(f"{name} is not a gauge")
        key = self._validate(name, labels or {})
        with self._lock:
            self._gauges.setdefault(name, {})[key] = float(value)

    # -- packet observation (data-plane hook) --------------------------------

    def observe_packet(self, direction: str, raw: bytes, path: str,
                       acl_allowed: bool = True) -> Optional[str]:
        """Record one packet. Returns the drop reason, or None if counted.

        ``direction`` is "inbound" or "outbound". Classification is
        :func:`classify_packet`; the caller's ACL verdict contributes
        ``acl``. A caller that caught its own exception on this packet
        should call :meth:`observe_drop` with reason="error" instead.
        """
        if direction not in ("inbound", "outbound"):
            raise MetricError(f"bad direction: {direction}")
        reason = classify_packet(raw)
        if reason is None and not acl_allowed:
            reason = "acl"
        if reason is not None:
            self.observe_drop(direction, reason)
            return reason
        self.inc(f"shomescaled_{direction}_packets_total", {"path": path})
        self.inc(f"shomescaled_{direction}_bytes_total", {"path": path},
                 value=len(raw))
        return None

    def observe_drop(self, direction: str, reason: str) -> None:
        if direction not in ("inbound", "outbound"):
            raise MetricError(f"bad direction: {direction}")
        if reason not in DROP_REASONS:
            raise MetricError(f"drop reason {reason!r} outside closed set")
        self.inc(f"shomescaled_{direction}_dropped_packets_total",
                 {"reason": reason})

    # -- kernel WireGuard byte counters (path-labelled) ----------------------

    def update_transfer(self, transfer: Dict[str, Tuple[int, int]],
                        path_of: Dict[str, str]) -> None:
        """Fold ``wg show transfer`` deltas into per-path byte counters.

        ``transfer`` maps peer pubkey -> (rx, tx) as parsed by
        ``client_path.parse_transfer``; ``path_of`` maps pubkey -> path
        label from the connection ladder. Only increases are counted; a
        counter regression (peer removed/rekeyed) just rebaselines.
        Packets are not observable from ``wg show`` — packet counters
        ride on the observe_packet hook (documented honestly).
        """
        if not hasattr(self, "_transfer_prev"):
            self._transfer_prev: Dict[str, Tuple[int, int]] = {}
        for pub, (rx, tx) in transfer.items():
            path = path_of.get(pub)
            if path not in PATHS:
                continue
            prev_rx, prev_tx = self._transfer_prev.get(pub, (0, 0))
            self._transfer_prev[pub] = (rx, tx)
            if rx < prev_rx or tx < prev_tx:
                continue  # rebaseline silently
            if rx > prev_rx:
                self.inc("shomescaled_inbound_bytes_total", {"path": path},
                         value=rx - prev_rx)
            if tx > prev_tx:
                self.inc("shomescaled_outbound_bytes_total", {"path": path},
                         value=tx - prev_tx)

    # -- rendering -----------------------------------------------------------

    def snapshot(self) -> Dict[str, Dict[str, float]]:
        """{family: {"label=val,label2=val2": value}} — for status --json."""
        with self._lock:
            out: Dict[str, Dict[str, float]] = {}
            for store in (self._counters, self._gauges):
                for name, series in store.items():
                    labels = FAMILIES[name][2]
                    fam = out.setdefault(name, {})
                    for key, value in series.items():
                        label = ",".join(f'{k}="{v}"'
                                         for k, v in zip(labels, key))
                        fam[label or "-"] = value
            return out

    def render(self) -> str:
        """Full Prometheus text exposition (HELP/TYPE for every family)."""
        lines = []
        with self._lock:
            for name, (mtype, help_text, labels) in FAMILIES.items():
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} {mtype}")
                store = (self._counters
                         if mtype == "counter" else self._gauges).get(name)
                if not store:
                    continue
                for key in sorted(store):
                    label = ",".join(
                        f'{k}="{_escape_label_value(v)}"'
                        for k, v in zip(labels, key))
                    suffix = f"{{{label}}}" if label else ""
                    lines.append(f"{name}{suffix} {_fmt_value(store[key])}")
        return "\n".join(lines) + "\n"


def _escape_label_value(value: str) -> str:
    return (value.replace("\\", "\\\\").replace('"', '\\"')
            .replace("\n", "\\n"))


def _fmt_value(value: float) -> str:
    if float(value).is_integer():
        return "%d" % int(value)
    return repr(float(value))


# ---------------------------------------------------------------------------
# Packet classification (pure, byte-level; acceptance L1 fixture target)
# ---------------------------------------------------------------------------

_IPV4_MULTICAST_FIRST_OCTET_MIN = 0xE0  # 224.0.0.0/4


def classify_packet(raw: bytes) -> Optional[str]:
    """Return a drop reason for a raw IP packet, or None if it passes.

    Order (documented in module docstring and pinned by tests):
      1. too_short         — cannot parse an IP header
      2. multicast         — IPv4 224/4 + broadcast, IPv6 ff00::/8
      3. fragment          — MF set or non-zero fragment offset (IPv4),
                             any fragment extension header (IPv6)
      4. unknown_protocol  — not one of icmp/icmpv6/tcp/udp/esp
      5. (caller)          — acl verdict, or error for its own faults

    Never raises on malformed input: the worst case is ``too_short``.
    """
    if len(raw) < 20:
        return "too_short"
    version = raw[0] >> 4
    if version == 4:
        return _classify_ipv4(raw)
    if version == 6:
        return _classify_ipv6(raw)
    return "unknown_protocol"


def _classify_ipv4(raw: bytes) -> Optional[str]:
    ihl = (raw[0] & 0x0F) * 4
    if ihl < 20 or len(raw) < ihl:
        return "too_short"
    total_len = int.from_bytes(raw[2:4], "big")
    if total_len and len(raw) < total_len:
        return "too_short"  # truncated capture is not a deliverable packet
    dst = raw[16:20]
    if dst[0] >= _IPV4_MULTICAST_FIRST_OCTET_MIN or dst == b"\xff\xff\xff\xff":
        return "multicast"
    frag = int.from_bytes(raw[6:8], "big")
    if (frag & 0x2000) or (frag & 0x1FFF):  # MF or non-zero offset
        return "fragment"
    proto = raw[9]
    if proto not in (1, 6, 17, 50):  # icmp, tcp, udp, esp
        return "unknown_protocol"
    return None


def _classify_ipv6(raw: bytes) -> Optional[str]:
    if len(raw) < 40:
        return "too_short"
    dst = raw[24:40]
    if dst[:1] == b"\xff":
        return "multicast"
    next_header = raw[6]
    # Extension headers we treat as fragmentation when present in the
    # first position (0 = Hop-by-Hop, 44 = Fragment, 60 = Destination).
    if next_header == 44:
        return "fragment"
    if next_header in (0, 60):
        # chained ext header: parse minimally, bounded to avoid loops
        offset = 40
        for _ in range(8):
            if offset + 2 > len(raw):
                return "fragment"  # header chain claims more than we have
            nh, length = raw[offset], raw[offset + 1]
            if nh == 44:
                return "fragment"
            if nh not in (0, 43, 60):
                break
            offset += 2 + length * 8
        next_header = raw[offset - 2] if offset >= 42 else next_header
    if next_header not in (6, 17, 58, 50, 51):  # tcp udp icmpv6 esp ahp
        return "unknown_protocol"
    return None


# ---------------------------------------------------------------------------
# G4 bind guard + /metrics HTTP surface
# ---------------------------------------------------------------------------

def assert_bind_allowed(host: str) -> str:
    """Return the bind host if it is loopback or CGNAT-reserved.

    Raises ValueError for the wildcard addresses and anything public.
    This is a pure gate — call it before binding (tests need no socket).
    """
    host = (host or "").strip()
    if host in ("", "0.0.0.0", "::"):
        raise ValueError(
            f"refusing wildcard metrics bind {host!r}: /metrics may only "
            "listen on loopback or the reserved CGNAT address (G4)")
    candidate = host
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError as e:
        raise ValueError(f"metrics bind host is not an IP literal: {host!r}"
                         ) from e
    if ip.is_loopback:
        return host
    if ip.version == 4 and ip in CGNAT_RESERVED:
        return host
    raise ValueError(
        f"refusing to bind /metrics on public address {host}: only "
        "loopback and 100.64.0.0/10 are permitted (G4)")


class MetricsHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bound to a MetricsRegistry (daemon threads)."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, registry: MetricsRegistry, host: str = "127.0.0.1",
                 port: int = 0,
                 collector: Optional[Callable[["MetricsRegistry"],
                                              None]] = None) -> None:
        assert_bind_allowed(host)
        self.registry = registry
        self.collector = collector  # optional: refresh gauges before render
        handler = _make_handler(registry, self.collector)
        ThreadingHTTPServer.__init__(self, (host, port), handler)

    def serve_in_thread(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever,
                             name="shomescale-metrics", daemon=True)
        t.start()
        return t


def _make_handler(registry: MetricsRegistry,
                  collector: Optional[Callable[[MetricsRegistry],
                                               None]]) -> type:
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 (http.server API)
            if self.path.split("?", 1)[0] != METRICS_PATH:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"not found\n")
                return
            if collector is not None:
                try:
                    collector(registry)
                except Exception:  # a broken collector must not kill scrapes
                    registry.observe_drop("inbound", "error")
            body = registry.render().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", TEXT_FORMAT)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):  # silence stderr chatter
            pass

    return _Handler


# ---------------------------------------------------------------------------
# Textfile collector output (node-exporter contract): atomic replace
# ---------------------------------------------------------------------------

def write_textfile(path: str, text: str) -> None:
    """Atomically publish ``text`` at ``path`` (tmp + fsync + rename).

    A crash between tmp-write and rename leaves the PREVIOUS file
    untouched; readers never observe a torn file. Temp files carry a
    ``.tmp-`` infix and no ``.prom`` suffix so node-exporter ignores them.
    """
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    tmp = os.path.join(
        directory, f".{os.path.basename(path)}.tmp-{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    # best-effort durability of the rename itself
    try:
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Server-side gauge collector (coordination store -> registry)
# ---------------------------------------------------------------------------

def collect_server_gauges(registry: MetricsRegistry, store) -> None:
    """Refresh advertised/approved/peer gauges from a PeerStore.

    Defensive by design: a metrics scrape must never raise or mutate
    store state; anything unreadable is skipped.
    """
    advertised = approved = 0
    online = offline = 0
    try:
        peers = list(store.peers.values()) if hasattr(store, "peers") else []
        for peer in peers:
            adv = str(peer.get("advertised_routes", "") or "")
            appr = str(peer.get("approved_routes", "") or "")
            advertised += len([x for x in re.split(r"[,\s]+", adv) if x])
            approved += len([x for x in re.split(r"[,\s]+", appr) if x])
            if peer.get("revoked"):
                continue
            if peer.get("online"):
                online += 1
            else:
                offline += 1
    except Exception:
        return
    registry.set("shomescaled_advertised_routes", advertised)
    registry.set("shomescaled_approved_routes", approved)
    registry.set("shomescaled_peer_connections", online, {"state": "online"})
    registry.set("shomescaled_peer_connections", offline, {"state": "offline"})


# ---------------------------------------------------------------------------
# Process default registry (daemon/server use one instance)
# ---------------------------------------------------------------------------

_DEFAULT: Optional[MetricsRegistry] = None
_DEFAULT_LOCK = threading.Lock()


def get_default_registry() -> MetricsRegistry:
    global _DEFAULT
    with _DEFAULT_LOCK:
        if _DEFAULT is None:
            _DEFAULT = MetricsRegistry()
        return _DEFAULT


def snapshot_json(registry: MetricsRegistry) -> Dict[str, object]:
    """Machine-readable snapshot for ``status --json``."""
    return {
        "generated_at": time.time(),
        "series": registry.snapshot(),
    }


# keep the public surface explicit
__all__ = [
    "PATHS", "DROP_REASONS", "PEER_STATES", "FAMILIES", "MetricError",
    "MetricsRegistry", "MetricsHTTPServer", "classify_packet",
    "assert_bind_allowed", "write_textfile", "collect_server_gauges",
    "get_default_registry", "snapshot_json",
]
