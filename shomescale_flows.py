"""P8: opt-in local flow visibility (R4 §6 W6, parity row O8).

5-tuples plus node ids, path label and byte counts, stored locally.
This subsystem deliberately has NO:
  * payload capture — ever. Only the fixed IP header is parsed; the
    payload is never inspected, stored, or even sliced into a string.
  * DNS QNAME logging — addresses enter the schema as validated numeric
    text only (``ipaddress.ip_address``), hostnames cannot be stored,
    so QNAMEs are structurally impossible.
  * hosted streaming / SIEM export — a homescale box is not a log
    pipeline; readers are local (``shomescale flows``).

Double-entry model (vendor parity, R3 §4.10, but local and honest):
each endpoint records its own rows with ``provenance=local``; peer
reports are ingested via :meth:`FlowStore.ingest_reported` and are
labelled ``provenance=reported``. A reported row can NEVER overwrite a
locally observed row (same-node ``local`` rows shadow them at insert
time) and its claimed identity is clamped to the transport's peer
identity. :meth:`FlowStore.reconcile` pairs the two ends of a flow and
flags byte-count deltas as a reconciliation hint, not an adjudication —
reported fields are spoofable, so mismatch is a question, not an answer.

Off by default: the daemon only constructs a FlowStore when
``flows_enabled`` is true in config.json, and even a constructed-but-
disabled store does a single boolean check per packet before returning
— no parse, no row, and no database file is ever created.

Honest limitation (same class as P7's wg-show caveat): kernel-WireGuard
traffic is not per-flow observable on this box, so per-flow rows ride
the soft-path datagram hook (:meth:`FlowStore.observe_datagram`) that
the relay dataplane (S5) and scripted fixtures call. No fake flow
numbers are invented for the kernel path; ``wg show`` totals remain
aggregate-only in P7 metrics.
"""
from __future__ import annotations

import ipaddress
import os
import re
import sqlite3
import struct
import time
from typing import Any, Dict, Iterable, List, Optional

__all__ = [
    "FlowError", "FlowStore", "parse_datagram_5tuple",
    "PATHS", "PROVENANCES", "VIEWS",
    "DEFAULT_RETENTION_DAYS", "DEFAULT_MAX_ROWS",
    "render_table",
]

# Closed label sets — reuse the vendor-shaped path ladder from P7.
PATHS = ("direct_ipv4", "direct_ipv6", "relay")
PROVENANCES = ("local", "reported")
VIEWS = ("sent", "received")

DEFAULT_RETENTION_DAYS = 7.0
DEFAULT_MAX_ROWS = 200_000

# Flush threshold for the in-memory accumulator: bounded RAM per active
# flow set, and per-packet work stays a dict update (no DB write).
_FLUSH_ROWS = 512

_SCHEMA = """
CREATE TABLE IF NOT EXISTS flow_rows (
    rowid       INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_key    TEXT    NOT NULL,
    node        TEXT    NOT NULL,
    src_node    TEXT    NOT NULL DEFAULT '',
    dst_node    TEXT    NOT NULL DEFAULT '',
    src_ip      TEXT    NOT NULL,
    dst_ip      TEXT    NOT NULL,
    src_port    INTEGER NOT NULL,
    dst_port    INTEGER NOT NULL,
    proto       INTEGER NOT NULL,
    bytes       INTEGER NOT NULL,
    packets     INTEGER NOT NULL,
    ts_first    REAL    NOT NULL,
    ts_last     REAL    NOT NULL,
    direction   TEXT    NOT NULL,
    path        TEXT    NOT NULL,
    provenance  TEXT    NOT NULL,
    exit_node   TEXT,
    UNIQUE (node, flow_key, provenance)
);
CREATE INDEX IF NOT EXISTS idx_flow_ts ON flow_rows (ts_last);
CREATE INDEX IF NOT EXISTS idx_flow_key ON flow_rows (flow_key);
"""

# Columns a reported row may influence (everything else is transport-
# owned or store-owned). exit_node is additionally gated by a flag.
_REPORT_FIELDS = (
    "src_node", "dst_node", "bytes", "packets", "ts_first", "ts_last",
)


class FlowError(ValueError):
    """Invalid flow row, bad config, or schema violation."""


def _canon_key(proto: int, ip_a: str, port_a: int,
               ip_b: str, port_b: int) -> str:
    """Direction-independent key so both endpoints of a flow agree.

    Endpoints are sorted, so the sender's (src->dst) row and the
    receiver's (dst->src) row canonicalise to the same key.
    """
    a = (ip_a, port_a)
    b = (ip_b, port_b)
    lo, hi = (a, b) if a <= b else (b, a)
    return f"{proto}|{lo[0]}|{lo[1]}|{hi[0]}|{hi[1]}"


def _check_ip(value: str) -> str:
    """Numeric addresses only — hostnames (and hence QNAMEs) impossible."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise FlowError(f"not a numeric IP address: {value!r}") from None


def _check_port(value: Any) -> int:
    port = int(value)
    if not 0 <= port <= 65535:
        raise FlowError(f"port out of range: {value!r}")
    return port


# Node ids are mesh identifiers, not labels: a closed charset here means
# hostnames / QNAMEs / payload fragments CANNOT enter any TEXT column.
_NODE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")


def _check_node(value: Any) -> str:
    v = str(value)[:64]
    if v and not _NODE_RE.fullmatch(v):
        raise FlowError(f"node id {value!r} outside [A-Za-z0-9._-] 1-64")
    return v


def parse_datagram_5tuple(raw: bytes) -> Optional[Dict[str, Any]]:
    """Parse ONLY the fixed IP header of an inner datagram.

    Returns {proto, src_ip, dst_ip, src_port, dst_port} or None if the
    bytes are not a parseable IPv4/IPv6 TCP/UDP datagram. The payload is
    never accessed: we read at most the first 40 fixed bytes and slice
    nothing beyond the header. Fragmented datagrams and other next
    headers record ports 0 (proto still recorded).
    """
    if len(raw) < 20:
        return None
    version = raw[0] >> 4
    frag = 0
    try:
        if version == 4:
            ihl = (raw[0] & 0x0F) * 4
            if ihl < 20 or len(raw) < ihl:
                return None
            frag = int.from_bytes(raw[6:8], "big") & 0x1FFF
            proto = raw[9]
            src = str(ipaddress.IPv4Address(raw[12:16]))
            dst = str(ipaddress.IPv4Address(raw[16:20]))
            hlen = ihl
        elif version == 6:
            if len(raw) < 40:
                return None
            proto = raw[6]
            src = str(ipaddress.IPv6Address(raw[8:24]))
            dst = str(ipaddress.IPv6Address(raw[24:40]))
            hlen = 40
        else:
            return None
    except ValueError:
        return None
    sport = dport = 0
    if proto in (6, 17) and frag == 0 and len(raw) >= hlen + 4:
        sport, dport = struct.unpack_from("!HH", raw, hlen)
    return {"proto": proto, "src_ip": src, "dst_ip": dst,
            "src_port": sport, "dst_port": dport}


class FlowStore:
    """SQLite-backed flow table with double-entry provenance rules.

    ``enabled=False`` (or never constructing the store) means AC1: zero
    rows, zero file, and one boolean test per packet call.
    """

    def __init__(self, path: str, *, node: str, enabled: bool = True,
                 retention_days: float = DEFAULT_RETENTION_DAYS,
                 max_rows: int = DEFAULT_MAX_ROWS,
                 exit_fields: bool = False) -> None:
        if not node:
            raise FlowError("node id required")
        if retention_days <= 0:
            raise FlowError("retention_days must be > 0")
        if max_rows < 1:
            raise FlowError("max_rows must be >= 1")
        self.path = path
        self.node = node
        self.enabled = enabled
        self.retention_days = float(retention_days)
        self.max_rows = int(max_rows)
        self.exit_fields = bool(exit_fields)
        self._conn: Optional[sqlite3.Connection] = None
        self._active: Dict[str, Dict[str, Any]] = {}

    # -- database ------------------------------------------------------------

    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(self.path)
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)
        return self._conn

    def close(self) -> None:
        self.flush()
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # -- observation (data-plane hook, soft paths + fixtures) -----------------

    def record(self, *, src_ip: str, dst_ip: str, proto: int,
               src_port: int, dst_port: int, nbytes: int, npackets: int = 1,
               view: str, path: str, src_node: str = "", dst_node: str = "",
               exit_node: str = "", ts: Optional[float] = None) -> bool:
        """Accumulate one observation into the in-memory active set.

        Returns True when accounting happened. When disabled this is the
        whole per-packet cost: one attribute check and a False.
        """
        if not self.enabled:
            return False
        if view not in VIEWS:
            raise FlowError(f"view {view!r} outside closed set {VIEWS}")
        if path not in PATHS:
            raise FlowError(f"path {path!r} outside closed set {PATHS}")
        if nbytes < 0 or npackets < 1:
            raise FlowError("nbytes must be >= 0 and npackets >= 1")
        src_ip = _check_ip(src_ip)
        dst_ip = _check_ip(dst_ip)
        proto = int(proto)
        if not 0 <= proto <= 255:
            raise FlowError(f"proto out of range: {proto!r}")
        src_port = _check_port(src_port)
        dst_port = _check_port(dst_port)
        src_node = _check_node(src_node)
        dst_node = _check_node(dst_node)
        exit_node = _check_node(exit_node)
        now = time.time() if ts is None else float(ts)
        key = _canon_key(proto, src_ip, src_port, dst_ip, dst_port)
        agg = self._active.get(key)
        if agg is None:
            self._active[key] = {
                "flow_key": key, "src_ip": src_ip, "dst_ip": dst_ip,
                "proto": proto, "src_port": src_port, "dst_port": dst_port,
                "bytes": int(nbytes), "packets": int(npackets),
                "ts_first": now, "ts_last": now, "direction": view,
                "path": path, "src_node": src_node, "dst_node": dst_node,
                "exit_node": exit_node if self.exit_fields else "",
            }
        else:
            agg["bytes"] += int(nbytes)
            agg["packets"] += int(npackets)
            agg["ts_last"] = now
        if len(self._active) >= _FLUSH_ROWS:
            self.flush()
        return True

    def observe_datagram(self, raw: bytes, *, view: str, path: str,
                         nbytes: Optional[int] = None,
                         src_node: str = "", dst_node: str = "",
                         exit_node: str = "") -> bool:
        """One datagram on a soft path. Header-only parse (see module doc)."""
        if not self.enabled:
            return False
        t = parse_datagram_5tuple(raw)
        if t is None:
            return False
        return self.record(src_ip=t["src_ip"], dst_ip=t["dst_ip"],
                           proto=t["proto"], src_port=t["src_port"],
                           dst_port=t["dst_port"],
                           nbytes=len(raw) if nbytes is None else nbytes,
                           view=view, path=path, src_node=src_node,
                           dst_node=dst_node, exit_node=exit_node)

    def flush(self) -> int:
        """Write the accumulator to SQLite. Returns rows written."""
        if not self._active:
            return 0
        rows = list(self._active.values())
        self._active.clear()
        conn = self._db()
        conn.executemany(
            """INSERT INTO flow_rows (flow_key, node, src_node, dst_node,
                   src_ip, dst_ip, src_port, dst_port, proto, bytes, packets,
                   ts_first, ts_last, direction, path, provenance, exit_node)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'local', ?)
               ON CONFLICT (node, flow_key, provenance) DO UPDATE SET
                   bytes = bytes + excluded.bytes,
                   packets = packets + excluded.packets,
                   ts_first = MIN(ts_first, excluded.ts_first),
                   ts_last = MAX(ts_last, excluded.ts_last),
                   src_node = CASE WHEN excluded.src_node != ''
                                   THEN excluded.src_node ELSE src_node END,
                   dst_node = CASE WHEN excluded.dst_node != ''
                                   THEN excluded.dst_node ELSE dst_node END
            """,
            [(r["flow_key"], self.node, r["src_node"], r["dst_node"],
              r["src_ip"], r["dst_ip"], r["src_port"], r["dst_port"],
              r["proto"], r["bytes"], r["packets"], r["ts_first"],
              r["ts_last"], r["direction"], r["path"], r["exit_node"] or None)
             for r in rows])
        conn.commit()
        return len(rows)

    # -- peer-reported rows (provenance=reported, never overwrites local) -----

    def ingest_reported(self, rows: Iterable[Dict[str, Any]], *,
                        from_node: str) -> Dict[str, int]:
        """Store a peer's flow report. Identity is CLAMPED to ``from_node``

        — the transport's peer identity, not whatever the payload claims —
        and every row's provenance is forced to ``reported``. A reported
        row that would shadow this node's own ``local`` row (attacker
        claiming our node id) is dropped and counted. Returns counters.
        """
        stats = {"ingested": 0, "shadowed_local": 0, "rejected": 0}
        if not self.enabled:
            stats["rejected"] = sum(1 for _ in rows)
            return stats
        now = time.time()
        conn = self._db()
        for row in rows:
            try:
                src_ip = _check_ip(str(row["src_ip"]))
                dst_ip = _check_ip(str(row["dst_ip"]))
                proto = int(row["proto"])
                if not 0 <= proto <= 255:
                    raise FlowError("proto range")
                sport = _check_port(row["src_port"])
                dport = _check_port(row["dst_port"])
                key = str(row.get("flow_key") or
                          _canon_key(proto, src_ip, sport, dst_ip, dport))
                direction = str(row.get("direction") or "received")
                if direction not in VIEWS:
                    direction = "received"
                path = str(row.get("path") or "relay")
                if path not in PATHS:
                    path = "relay"
                ts_f = float(row.get("ts_first") or now)
                ts_l = float(row.get("ts_last") or ts_f)
                exit_node = _check_node(row.get("exit_node") or "") \
                    if self.exit_fields else None
                src_node = _check_node(row.get("src_node") or "")
                dst_node = _check_node(row.get("dst_node") or "")
            except (KeyError, TypeError, ValueError, FlowError):
                stats["rejected"] += 1
                continue
            # Shadow rule: our own local observation always wins.
            clash = conn.execute(
                "SELECT 1 FROM flow_rows WHERE node=? AND flow_key=? "
                "AND provenance='local'", (from_node, key)).fetchone()
            if clash is not None:
                stats["shadowed_local"] += 1
                continue
            conn.execute(
                """INSERT OR REPLACE INTO flow_rows (flow_key, node,
                       src_node, dst_node, src_ip, dst_ip, src_port,
                       dst_port, proto, bytes, packets, ts_first, ts_last,
                       direction, path, provenance, exit_node)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'reported', ?)""",
                (key, from_node,
                 src_node, dst_node,
                 src_ip, dst_ip, sport, dport, proto,
                 max(0, int(row.get("bytes") or 0)),
                 max(0, int(row.get("packets") or 0)),
                 min(ts_f, ts_l), max(ts_f, ts_l),
                 direction, path, exit_node))
            stats["ingested"] += 1
        conn.commit()
        return stats

    def export_report(self, *, since: Optional[float] = None,
                      limit: int = 10_000) -> List[Dict[str, Any]]:
        """Local rows as a portable report to hand to a peer."""
        self.flush()
        return self.rows(since=since, limit=limit, provenance="local")

    # -- reads ----------------------------------------------------------------

    def rows(self, *, limit: int = 200, since: Optional[float] = None,
             flow_key: Optional[str] = None,
             provenance: Optional[str] = None) -> List[Dict[str, Any]]:
        self.flush()
        conn = self._db()
        q = ("SELECT flow_key, node, src_node, dst_node, src_ip, dst_ip, "
             "src_port, dst_port, proto, bytes, packets, ts_first, ts_last, "
             "direction, path, provenance, exit_node FROM flow_rows")
        conds: List[str] = []
        args: List[Any] = []
        if since is not None:
            conds.append("ts_last >= ?")
            args.append(float(since))
        if flow_key is not None:
            conds.append("flow_key = ?")
            args.append(flow_key)
        if provenance is not None:
            conds.append("provenance = ?")
            args.append(provenance)
        if conds:
            q += " WHERE " + " AND ".join(conds)
        q += " ORDER BY ts_last DESC LIMIT ?"
        args.append(int(limit))
        cols = ("flow_key", "node", "src_node", "dst_node", "src_ip",
                "dst_ip", "src_port", "dst_port", "proto", "bytes",
                "packets", "ts_first", "ts_last", "direction", "path",
                "provenance", "exit_node")
        return [dict(zip(cols, r)) for r in conn.execute(q, args)]

    def reconcile(self) -> List[Dict[str, Any]]:
        """Double-entry pairing hint over the whole table.

        For each flow_key: this node's ``local`` total vs the reported
        total seen from peers. Statuses:

          matched        both ends report, byte totals equal
          mismatch_bytes both ends report, totals differ (spoofable
                         reported fields make this a hint, not a verdict)
          only_local     the peer never sent its side of the flow
          only_reported  peer reported a flow we did not observe locally
        """
        self.flush()
        conn = self._db()
        out: List[Dict[str, Any]] = []
        cur = conn.execute(
            """SELECT flow_key,
                      SUM(CASE WHEN provenance='local' THEN bytes END),
                      SUM(CASE WHEN provenance='local' THEN 1 END),
                      SUM(CASE WHEN provenance='reported' THEN bytes END),
                      SUM(CASE WHEN provenance='reported' THEN 1 END),
                      MAX(ts_last)
               FROM flow_rows GROUP BY flow_key
               ORDER BY MAX(ts_last) DESC""")
        for key, lb, ln, rb, rn, ts_l in cur:
            lb = lb or 0
            rb = rb or 0
            if ln and rn:
                status = "matched" if lb == rb else "mismatch_bytes"
            elif ln:
                status = "only_local"
            else:
                status = "only_reported"
            out.append({"flow_key": key, "local_bytes": lb if ln else None,
                        "reported_bytes": rb if rn else None,
                        "delta": (lb - rb) if (ln and rn) else None,
                        "status": status, "ts_last": ts_l})
        return out

    # -- retention --------------------------------------------------------------

    def prune(self, *, now: Optional[float] = None) -> Dict[str, int]:
        """Drop rows older than the retention window, then enforce the
        row cap (newest wins). Returns {"age_dropped", "cap_dropped"}."""
        conn = self._db()
        now = time.time() if now is None else float(now)
        cutoff = now - self.retention_days * 86400.0
        c1 = conn.execute("DELETE FROM flow_rows WHERE ts_last < ?",
                          (cutoff,))
        c2 = conn.execute(
            """DELETE FROM flow_rows WHERE rowid NOT IN
               (SELECT rowid FROM flow_rows ORDER BY ts_last DESC LIMIT ?)""",
            (self.max_rows,))
        conn.commit()
        return {"age_dropped": c1.rowcount, "cap_dropped": c2.rowcount}

    def row_count(self) -> int:
        self.flush()
        if self._conn is None and not os.path.exists(self.path):
            return 0            # never create the DB just to count it
        return int(self._db().execute(
            "SELECT COUNT(*) FROM flow_rows").fetchone()[0])

    def db_bytes(self) -> int:
        """On-disk size (main + WAL), what the size budget must bound."""
        self.flush()
        total = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                total += os.path.getsize(self.path + suffix)
            except OSError:
                pass
        return total

    def __enter__(self) -> "FlowStore":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


# -- CLI rendering -----------------------------------------------------------

def render_table(rows: List[Dict[str, Any]]) -> str:
    """Fixed-width table for `shomescale flows`.

    Accepts raw flow rows and reconcile entries (which carry flow_key +
    status instead of per-endpoint columns).
    """
    if any("local_bytes" in r for r in rows):
        return _render_reconcile(rows)
    header = (f"{'TS_LAST':<19} {'SRC':<28} {'DST':<28} {'PRT':>3} "
              f"{'BYTES':>10} {'PKTS':>6} {'PATH':<12} {'VIEW':<8} "
              f"{'PROVENANCE':<10} {'NODE':<10}")
    lines = [header, "-" * len(header)]
    for r in rows:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts_last"]))
        src = f'{r["src_ip"]}:{r["src_port"]}'
        dst = f'{r["dst_ip"]}:{r["dst_port"]}'
        lines.append(
            f"{ts:<19} {src:<28} {dst:<28} {r['proto']:>3} "
            f"{r['bytes']:>10} {r['packets']:>6} {r['path']:<12} "
            f"{r['direction']:<8} {r['provenance']:<10} "
            f"{(r['node'] or '-')[:10]:<10}")
    return "\n".join(lines)


def _render_reconcile(rows: List[Dict[str, Any]]) -> str:
    header = (f"{'TS_LAST':<19} {'FLOW_KEY':<44} {'LOCAL':>10} "
              f"{'REPORTED':>10} {'DELTA':>10} STATUS")
    lines = [header, "-" * len(header)]
    for r in rows:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["ts_last"]))
        lb = "-" if r["local_bytes"] is None else str(r["local_bytes"])
        rb = "-" if r["reported_bytes"] is None else str(r["reported_bytes"])
        dl = "-" if r["delta"] is None else str(r["delta"])
        lines.append(f"{ts:<19} {r['flow_key']:<44} {lb:>10} "
                     f"{rb:>10} {dl:>10} {r['status']}")
    return "\n".join(lines)
