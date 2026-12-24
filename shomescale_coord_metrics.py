"""shomescale R6.10a: coordinator metrics + health object.

Server-side (coordination server) companion to the P7 client metrics.
Same conventions, reused machinery:

  * single :class:`shomescale_metrics.MetricsRegistry` (families and
    closed label sets live there; names are a stable contract)
  * :func:`shomescale_metrics.assert_bind_allowed` G4 bind guard
  * :class:`shomescale_health.HealthRegistry` closed-code health object
  * same Prometheus text exposition + header-only empty families

New surface this module adds:

  * :func:`collect_coord_gauges` — netmap size, connected nodes,
    key-expiry horizon, registration/approval queue depth, lease
    allocations, audit-chain facts. Defensive by contract: a scrape
    must never raise and never mutate coordinator state.
  * :class:`CoordinatorMetricsService` — the restart scrape semantics
    (acceptance L1: "a scrape during a coordinator restart never
    errors"):
      - store readable            -> 200, fresh values, stale=0
      - store unreachable AND we
        served at least one fresh scrape before restart -> 200 with the
        LAST-KNOWN values plus ``shomescale_coord_scrape_stale 1`` and
        ``shomescale_coord_scrape_age_seconds``
      - before the first fresh scrape (starting up) -> 503 with
        ``Retry-After``; the socket answers instantly either way
      - never a hang: the read path is dict/file reads under the
        registry lock only; every collector fault is caught. Audit
        chain verification is NOT run inline — it is refreshed by an
        optional background verifier thread and the scrape only reads
        the cached verdict.
  * :class:`CoordinatorMetricsHTTPServer` — ``/metrics`` (scrape) and
    ``/healthz`` (the health object as JSON, same closed codes).

This module never starts services by itself; callers construct the
server and decide when to run it (P7 precedent).
"""

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from shomescale_metrics import (
    EXPIRY_WINDOWS,
    METRICS_PATH,
    TEXT_FORMAT,
    MetricsRegistry,
    assert_bind_allowed,
    collect_server_gauges,
)

CoordStoreGetter = Callable[[], Any]

HEALTHZ_PATH = "/healthz"


def _iter_peers(store) -> list:
    try:
        return list(store.peers.values()) if hasattr(store, "peers") else []
    except Exception:
        return []


def _count_route_strings(value) -> int:
    """Route count from either store shape: list of records or CSV str."""
    import re
    if isinstance(value, str):
        return len([x for x in re.split(r"[,\s]+", value) if x])
    if isinstance(value, (list, tuple)):
        return len(value)
    return 0


def collect_coord_gauges(registry: MetricsRegistry, store,
                         audit=None, writer_lease=None,
                         verify_cache: Optional[Dict[str, float]] = None,
                         now: Optional[float] = None) -> None:
    """Refresh coordinator gauges from the coordination store.

    ``audit`` is an :class:`shomescale_audit.AuditLog` (or anything with
    ``head()``); ``verify_cache`` is the service's cached verify verdict
    ``{"ok": 0|1, "at": epoch}`` — verify is NEVER called here (a slow
    full-chain hash walk must not delay a scrape; the service refreshes
    the cache on its own thread).

    Defensive by contract: catches everything, mutates only the
    registry. Callers may pass partially-initialised stores.
    """
    if now is None:
        now = time.time()
    peers = _iter_peers(store)

    netmap = known = connected = pending_reg = 0
    ips = set()
    pending_routes = 0
    earliest: Optional[float] = None
    window_counts = {w: 0 for w in EXPIRY_WINDOWS}

    for info in peers:
        try:
            if info.get("revoked"):
                continue
            known += 1
            pending = bool(info.get("pending_approval"))
            if pending:
                pending_reg += 1
            else:
                netmap += 1
                if info.get("online"):
                    connected += 1
            # IP leases are held by pending nodes too (allocated at
            # registration), so count every non-revoked node.
            ip = info.get("internal_ip")
            if ip:
                ips.add(str(ip))
            if not pending:
                # key-expiry horizon (active nodes only)
                raw_exp = info.get("key_expires_at")
                if raw_exp:
                    try:
                        exp = float(raw_exp)
                    except (TypeError, ValueError):
                        exp = None
                    if exp is not None:
                        if earliest is None or exp < earliest:
                            earliest = exp
                        remaining = exp - now
                        for w, secs in EXPIRY_WINDOWS.items():
                            if remaining <= secs:
                                window_counts[w] += 1
                # route-approval queue: advertised records not approved
                adv = info.get("advertised_routes")
                if isinstance(adv, (list, tuple)):
                    for rec in adv:
                        if isinstance(rec, dict):
                            if not rec.get("approved"):
                                pending_routes += 1
                        else:
                            pending_routes += 1
        except Exception:
            continue  # one bad peer record must not sink the scrape

    # CSV-shaped stores (collect_server_gauges precedent): count
    # advertised strings not present in approved strings.
    if not any(isinstance(i.get("advertised_routes"), (list, tuple))
               for i in peers if isinstance(i, dict)):
        for info in peers:
            try:
                adv = str(info.get("advertised_routes", "") or "")
                appr = str(info.get("approved_routes", "") or "")
            except Exception:
                continue
            import re
            adv_set = {x for x in re.split(r"[,\s]+", adv) if x}
            appr_set = {x for x in re.split(r"[,\s]+", appr) if x}
            pending_routes += len(adv_set - appr_set)

    registry.set("shomescale_coord_netmap_nodes", netmap)
    registry.set("shomescale_coord_known_nodes", known)
    registry.set("shomescale_coord_connected_nodes", connected)
    registry.set("shomescale_coord_pending_registrations", pending_reg)
    registry.set("shomescale_coord_pending_route_approvals", pending_routes)
    if earliest is not None:
        registry.set("shomescale_coord_key_earliest_expiry_seconds",
                     earliest - now)
    for w, count in window_counts.items():
        registry.set("shomescale_coord_keys_expiring", count, {"window": w})
    registry.set("shomescale_coord_lease_allocations", len(ips),
                 {"kind": "ip_address"})
    if writer_lease is not None:
        try:
            held = bool(writer_lease.record().get("holder"))
        except Exception:
            held = False
        registry.set("shomescale_coord_lease_allocations",
                     1 if held else 0, {"kind": "writer_ha"})

    if audit is not None:
        try:
            seq, _hash = audit.head()
            registry.set("shomescale_coord_audit_chain_length", max(0, seq - 1))
        except Exception:
            pass
        if verify_cache is not None:
            at = float(verify_cache.get("at", 0.0))
            registry.set("shomescale_coord_audit_last_verify_timestamp", at)
            if at > 0:
                registry.set("shomescale_coord_audit_chain_valid",
                             1 if verify_cache.get("ok") else 0)


# ---------------------------------------------------------------------------
# Scrape service: fresh / last-known+staleness / 503-while-starting
# ---------------------------------------------------------------------------

class CoordinatorMetricsService:
    """Scrape surface with restart-safe semantics (R6.10a acceptance).

    ``store_getter`` returns the live store or None/raises while the
    coordination store is not readable. One fresh scrape latches the
    last-known baseline; from then on a scrape NEVER errors — it either
    renders fresh values or the last-known ones with ``scrape_stale 1``
    + age. Before the first fresh scrape it answers 503 + Retry-After
    (still never a hang, still never a connection reset).
    """

    def __init__(self, registry: MetricsRegistry,
                 store_getter: CoordStoreGetter,
                 health=None, audit=None, writer_lease=None,
                 verify_interval: float = 300.0,
                 clock: Callable[[], float] = time.time) -> None:
        self.registry = registry
        self.store_getter = store_getter
        self.audit = audit
        self.writer_lease = writer_lease
        self.verify_interval = float(verify_interval)
        self.clock = clock
        if health is None:
            import shomescale_health
            health = shomescale_health.HealthRegistry(clock=clock)
        self.health = health
        self._lock = threading.Lock()
        self._last_fresh: Optional[float] = None
        self._verify_cache: Dict[str, float] = {}
        self._verifying = False

    # -- collection ----------------------------------------------------

    def _read_store(self):
        try:
            store = self.store_getter()
        except Exception:
            return None
        return store

    def collect(self) -> bool:
        """Refresh gauges once. Returns True when values are fresh."""
        store = self._read_store()
        if store is None:
            self._mark_unavailable()
            return False
        now = self.clock()
        try:
            collect_server_gauges(self.registry, store)
            collect_coord_gauges(self.registry, store, audit=self.audit,
                                 writer_lease=self.writer_lease,
                                 verify_cache=self._verify_cache, now=now)
        except Exception:
            self._mark_unavailable()
            return False
        self.health.clear_code("store_unavailable")
        self._sync_health()
        with self._lock:
            self._last_fresh = now
        return True

    def _mark_unavailable(self) -> None:
        self.health.add("store_unavailable")
        self._sync_health()

    def _sync_health(self) -> None:
        counts = self.health.count_by_type()
        for msg in self.health.messages():
            self.registry.set("shomescale_coord_health_messages", 1,
                              {"type": str(msg["code"])})
        # explicit zeros for reported-but-cleared codes keeps `up`-style
        # alerts on missing series honest without exploding label space:
        # we only zero-out codes WE ever emit from this service.
        for code in ("store_unavailable", "audit_chain_invalid",
                     "writer_standby", "key_expiry_soon"):
            if code not in counts:
                self.registry.set("shomescale_coord_health_messages", 0,
                                  {"type": code})

    # -- audit verify (background; NEVER inline in a scrape) --------------

    def refresh_verify(self) -> Optional[Dict[str, float]]:
        """Run a full audit-chain verify if due. Safe from any thread."""
        if self.audit is None:
            return None
        now = self.clock()
        with self._lock:
            due = (now - float(self._verify_cache.get("at", 0.0))
                   >= self.verify_interval) and not self._verifying
            if due:
                self._verifying = True
        if not due:
            return dict(self._verify_cache)
        try:
            result = self.audit.verify()
            verdict = {"ok": 1.0 if result.ok else 0.0, "at": self.clock()}
            if result.ok:
                self.health.clear_code("audit_chain_invalid")
            else:
                self.health.add("audit_chain_invalid",
                                fields={"problems": len(result.problems)})
        except Exception:
            verdict = {"ok": 0.0, "at": self.clock()}
            self.health.add("audit_chain_invalid")
        with self._lock:
            self._verify_cache = verdict
            self._verifying = False
        return dict(verdict)

    def start_verifier(self, interval: Optional[float] = None
                       ) -> Optional[threading.Thread]:
        """Background verify loop (daemon). No-op without an audit log."""
        if self.audit is None:
            return None
        step = interval or max(1.0, self.verify_interval)

        def _loop():
            while True:
                self.refresh_verify()
                self._sync_health()
                time.sleep(step)

        t = threading.Thread(target=_loop, name="shomescale-audit-verify",
                             daemon=True)
        t.start()
        return t

    # -- the scrape -------------------------------------------------------

    def scrape(self) -> Tuple[int, str, Dict[str, str]]:
        """Return (status, body, headers). Never raises, never blocks."""
        fresh = self.collect()
        now = self.clock()
        if fresh:
            self.registry.set("shomescale_coord_scrape_stale", 0)
            self.registry.set("shomescale_coord_scrape_age_seconds", 0)
            self.registry.inc("shomescale_coord_scrapes_total",
                              {"result": "fresh"})
            return (200, self.registry.render(),
                    {"Content-Type": TEXT_FORMAT})
        with self._lock:
            last = self._last_fresh
        if last is not None:
            # last-known + staleness marker (acceptance: never errors)
            self.registry.set("shomescale_coord_scrape_stale", 1)
            self.registry.set("shomescale_coord_scrape_age_seconds",
                              max(0.0, now - last))
            self.registry.inc("shomescale_coord_scrapes_total",
                              {"result": "stale"})
            return (200, self.registry.render(),
                    {"Content-Type": TEXT_FORMAT})
        # starting up: no baseline yet -> 503 + Retry-After (never hang)
        self.registry.inc("shomescale_coord_scrapes_total",
                          {"result": "starting"})
        body = ("shomescale coordinator is starting: no metrics baseline "
                "yet, scrape again shortly\n")
        return (503, body, {"Retry-After": "5",
                            "Content-Type": "text/plain; charset=utf-8"})

    def healthz(self) -> Dict[str, object]:
        """The health object (same closed codes as the gauge surface)."""
        messages = self.health.messages()
        worst = "ok"
        rank = {"ok": 0, "info": 1, "warning": 2, "error": 3}
        for msg in messages:
            if rank[str(msg.get("severity", "info"))] > rank[worst]:
                worst = str(msg.get("severity"))
        return {"status": worst, "generated_at": self.clock(),
                "messages": messages}


# ---------------------------------------------------------------------------
# HTTP surface (reuses the P7 bind guard + threading server shape)
# ---------------------------------------------------------------------------

class CoordinatorMetricsHTTPServer(ThreadingHTTPServer):
    """/metrics + /healthz for the coordinator. G4-guarded bind (G4)."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, service: CoordinatorMetricsService,
                 host: str = "127.0.0.1", port: int = 0) -> None:
        assert_bind_allowed(host)
        self.service = service
        handler = _make_handler(service)
        ThreadingHTTPServer.__init__(self, (host, port), handler)

    def serve_in_thread(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever,
                             name="shomescale-coord-metrics", daemon=True)
        t.start()
        return t


def _make_handler(service: CoordinatorMetricsService) -> type:
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802 (http.server API)
            path = self.path.split("?", 1)[0]
            if path == METRICS_PATH:
                try:
                    status, body, headers = service.scrape()
                except Exception:  # belt: even a registry bug -> 503, no hang
                    status, body = 503, "metrics unavailable\n"
                    headers = {"Retry-After": "5",
                               "Content-Type": "text/plain; charset=utf-8"}
                data = body.encode("utf-8")
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if path == HEALTHZ_PATH:
                import json
                data = json.dumps(service.healthz(), sort_keys=True,
                                  default=str).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type",
                                 "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"not found\n")

        def log_message(self, fmt, *args):  # silence stderr chatter
            pass

    return _Handler
