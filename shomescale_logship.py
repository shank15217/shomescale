"""R6.10c: generic JSONL audit/flow log shipping (bounded, non-blocking).

Newline-delimited JSON records shipped to file / socket / HTTP sinks with:

* a stable schema id stamped on every record (``shomescale.log/1``);
* rotation without loss for file sinks — internal size rotation renames
  whole files (never truncates a file mid-line), and an externally
  rotated file (mv + recreate, logrotate ``create`` mode) is detected by
  inode change and reopened;
* a bounded per-sink buffer with a drop counter — a downstream that is
  down never blocks the coordinator: ``submit()`` is a ``put_nowait``
  that swallows ``Queue.Full`` and increments ``dropped``;
* a secret schema walk on every record (R6.10c security rule, extends
  G1): private keys, tokens and passwords are removed by key name and
  scrubbed by value (``shomescale_logging.redact``) before they can
  leave the process.

Out of scope by design (R6.10c): SIEM/cloud SDKs, hosted retention,
dashboards. This module speaks plain JSONL over plain transports so an
external collector (vector, rsyslog, Filebeat, curl) can take it from
here — see docs/LOG-SHIPPING.md and docs/examples/ for collector
configs.

Transport semantics: at-least-once per sink. The worker retries the
head record with exponential backoff while the rest of the bounded
buffer absorbs the burst; a record that exceeds ``retry_budget`` is
dropped and counted. Order per sink is preserved (the worker never
requeues a held record behind newer ones).
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import signal
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from shomescale_logging import redact

log = logging.getLogger("shomescale.logship")

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

#: Stable schema id. Bump the trailing integer ONLY on a breaking change;
#: additive fields do not require a bump (R6.10c L0: schema-versioned).
SCHEMA_ID = "shomescale.log/1"
SCHEMA_VERSION = 1

KIND_AUDIT = "audit"
KIND_FLOW = "flow"
KIND_EVENT = "event"
KIND_DROP = "logship_drop"

#: Cap sanitisation depth/width/size so a hostile or buggy producer
#: cannot make the shipper choke or emit megabyte lines.
_MAX_DEPTH = 12
_MAX_LIST = 256
_MAX_STR = 2048
_MAX_KEY = 64

#: Normalised key-name substrings whose values must never ship (R6.10c:
#: "Flow/log shipping must not carry private keys or auth tokens").
_FORBIDDEN_KEY_TOKENS = (
    "privkey", "privatekey", "password", "passwd", "secret", "token",
    "psk", "preshared", "authorization", "cookie", "apikey",
)


def _key_is_forbidden(key: str) -> bool:
    norm = key.lower().replace("_", "").replace("-", "").replace(".", "")
    return any(tok in norm for tok in _FORBIDDEN_KEY_TOKENS)


def sanitize(obj: Any, _depth: int = 0) -> Any:
    """Recursively strip secret-looking keys and scrub secret values.

    Drops any mapping entry whose key contains a forbidden token, runs
    every string through ``shomescale_logging.redact`` (registered
    secrets + wireguard/API-key patterns), bounds depth, list width, key
    length and string length. Anything non-JSON-native is coerced with
    ``str()`` so a record can always be serialised.
    """
    if _depth >= _MAX_DEPTH:
        return "[depth-limit]"
    if isinstance(obj, Mapping):
        out: Dict[str, Any] = {}
        for i, (k, v) in enumerate(obj.items()):
            if i >= _MAX_LIST:
                out["..."] = "[width-limit]"
                break
            key = str(k)[:_MAX_KEY]
            if _key_is_forbidden(key):
                continue
            out[key] = sanitize(v, _depth + 1)
        return out
    if isinstance(obj, (list, tuple, set, frozenset)):
        items = list(obj)[:_MAX_LIST]
        out_list = [sanitize(v, _depth + 1) for v in items]
        if len(obj) > _MAX_LIST:
            out_list.append("[width-limit]")
        return out_list
    if isinstance(obj, str):
        text = redact(obj)
        if len(text) > _MAX_STR:
            text = text[:_MAX_STR] + "...[truncated]"
        return text
    if obj is None or isinstance(obj, (bool, int, float)):
        # finite floats only; JSON has no inf/nan
        if isinstance(obj, float) and (obj != obj or obj in (float("inf"), float("-inf"))):
            return "[non-finite]"
        return obj
    return redact(str(obj))[:_MAX_STR]


def envelope(record: Mapping[str, Any], *, source: str, kind: str = KIND_EVENT,
             seq: Optional[int] = None, ts: Optional[str] = None) -> Dict[str, Any]:
    """Wrap a producer record in the stable shipping envelope."""
    env: Dict[str, Any] = {
        "schema": SCHEMA_ID,
        "ts": ts or _now_iso(),
        "source": redact(str(source))[:_MAX_KEY],
        "kind": kind,
        "record": sanitize(record),
    }
    if seq is not None:
        env["seq"] = int(seq)
    return env


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + \
        ".%06dZ" % (int(time.time() * 1_000_000) % 1_000_000)


def encode_line(rec: Mapping[str, Any]) -> str:
    """One JSON object per line; never raises on odd values."""
    return json.dumps(rec, sort_keys=True, separators=(",", ":"), default=str)


# ---------------------------------------------------------------------------
# Sinks
# ---------------------------------------------------------------------------

class SinkError(Exception):
    """Transient sink failure — the lane retries and eventually drops."""


class Sink:
    """Minimal sink interface: whole lines only (newline added here)."""

    name = "sink"

    def emit_line(self, line: str) -> None:
        raise NotImplementedError

    def close(self) -> None:  # pragma: no cover - default no-op
        pass


class FileSink(Sink):
    """Append JSONL to a file, rotating at ``max_bytes`` without loss.

    Two rotation paths, both whole-file:
      * internal: when the next line would cross ``max_bytes`` the file
        is renamed to ``<path>.1`` (shifting older backups up to
        ``backup_count``) before the line is written;
      * external: if ``<path>`` disappears or changes inode (logrotate
        ``mv``/``create``, ``copytruncate`` recreates the path) the fd
        is reopened so later lines do not chase a rotated-away inode.
    """

    name = "file"

    def __init__(self, path: str, max_bytes: int = 10 * 1024 * 1024,
                 backup_count: int = 5, fsync: bool = False):
        self.path = os.path.abspath(path)
        self.max_bytes = int(max_bytes)
        self.backup_count = max(0, int(backup_count))
        self.fsync = bool(fsync)
        self.rotations = 0
        self._fd: Optional[int] = None
        self._ino: Optional[int] = None
        self._lock = threading.Lock()

    def _open(self) -> None:
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND,
                           0o600)
        self._ino = os.fstat(self._fd).st_ino

    def _size(self) -> int:
        assert self._fd is not None
        return os.fstat(self._fd).st_size

    def _rotate(self) -> None:
        """path -> path.1 -> ... -> path.N (oldest beyond N deleted)."""
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        oldest = f"{self.path}.{self.backup_count}"
        if self.backup_count and os.path.exists(oldest):
            os.unlink(oldest)
        for i in range(self.backup_count - 1, 0, -1):
            src = f"{self.path}.{i}"
            if os.path.exists(src):
                os.replace(src, f"{self.path}.{i + 1}")
        if os.path.exists(self.path):
            os.replace(self.path, f"{self.path}.1")
        self.rotations += 1
        self._open()

    def emit_line(self, line: str) -> None:
        data = (line + "\n").encode("utf-8")
        with self._lock:
            if self._fd is None:
                self._open()
            assert self._fd is not None and self._ino is not None
            try:
                st = os.stat(self.path)
                externally_rotated = st.st_ino != self._ino
            except OSError:
                externally_rotated = True
            if externally_rotated:
                os.close(self._fd)
                self._fd = None
                self._open()
            assert self._fd is not None
            if self.max_bytes > 0 and self._size() + len(data) > self.max_bytes \
                    and self._size() > 0:
                self._rotate()
            view = memoryview(data)
            while view:
                written = os.write(self._fd, view)
                view = view[written:]
            if self.fsync:
                os.fsync(self._fd)

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None


class SocketSink(Sink):
    """Newline-delimited JSON to a TCP endpoint or a unix socket path.

    Lazy connect; a failed connect or send closes the socket and raises
    ``SinkError`` so the lane reconnects on the next retry. A record may
    be delivered twice if the peer dies after receiving it (at-least-once).
    """

    name = "socket"

    def __init__(self, host: Optional[str] = None, port: int = 0,
                 path: Optional[str] = None, timeout: float = 2.0):
        if path:
            self.family = socket.AF_UNIX
            self.addr: Any = path
            self.name = f"unix:{path}"
        elif host and port:
            self.family = socket.AF_INET
            self.addr = (host, int(port))
            self.name = f"tcp:{host}:{port}"
        else:
            raise ValueError("SocketSink needs host+port or a unix path")
        self.timeout = float(timeout)
        self._sock: Optional[socket.socket] = None

    def _connect(self) -> socket.socket:
        if self._sock is None:
            s = socket.socket(self.family, socket.SOCK_STREAM)
            s.settimeout(self.timeout)
            s.connect(self.addr)
            self._sock = s
        return self._sock

    def emit_line(self, line: str) -> None:
        data = (line + "\n").encode("utf-8")
        try:
            self._connect().sendall(data)
        except OSError as e:
            self.close()
            raise SinkError(f"{self.name}: {e}") from e

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None


class HttpSink(Sink):
    """POST one JSONL batch (here: one line) per request via stdlib urllib.

    ``application/x-ndjson`` body terminated by ``\\n``. Any non-2xx or
    transport error raises ``SinkError`` for the lane to retry. Optional
    static headers (e.g. an auth header read from the environment by the
    config loader — the module itself never embeds credentials).
    """

    name = "http"

    def __init__(self, url: str, timeout: float = 5.0,
                 headers: Optional[Mapping[str, str]] = None):
        self.url = url
        self.timeout = float(timeout)
        self.headers = {"Content-Type": "application/x-ndjson"}
        if headers:
            self.headers.update({str(k): str(v) for k, v in headers.items()})
        self.name = f"http:{url}"

    def emit_line(self, line: str) -> None:
        req = urllib.request.Request(
            self.url, data=(line + "\n").encode("utf-8"), method="POST",
            headers=dict(self.headers))
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = getattr(resp, "status", 200)
                if not 200 <= int(status) < 300:
                    raise SinkError(f"{self.name}: HTTP {status}")
        except urllib.error.HTTPError as e:
            raise SinkError(f"{self.name}: HTTP {e.code}") from e
        except (urllib.error.URLError, OSError, ValueError) as e:
            raise SinkError(f"{self.name}: {e}") from e


def build_sink(spec: Mapping[str, Any]) -> Sink:
    """Build a sink from a config dict: {type: file|socket|http, ...}."""
    kind = str(spec.get("type", "file"))
    if kind == "file":
        return FileSink(str(spec.get("path", "shomescale-shipping.jsonl")),
                        int(spec.get("max_bytes", 10 * 1024 * 1024)),
                        int(spec.get("backup_count", 5)),
                        bool(spec.get("fsync", False)))
    if kind == "socket":
        return SocketSink(host=spec.get("host"), port=int(spec.get("port", 0)),
                          path=spec.get("path"),
                          timeout=float(spec.get("timeout", 2.0)))
    if kind == "http":
        headers: Dict[str, str] = {}
        for k, v in (spec.get("headers") or {}).items():
            v = str(v)
            if v.startswith("env:"):  # keep credentials out of the config file
                headers[str(k)] = os.environ.get(v[4:], "")
        return HttpSink(str(spec["url"]),
                        timeout=float(spec.get("timeout", 5.0)),
                        headers=headers)
    raise ValueError(f"unknown sink type: {kind!r}")


# ---------------------------------------------------------------------------
# Shipper: bounded, non-blocking fan-out
# ---------------------------------------------------------------------------

@dataclass
class LaneStats:
    submitted: int = 0
    shipped: int = 0
    dropped: int = 0        # buffer overflow (downstream behind)
    retry_dropped: int = 0  # record aged out of retry_budget
    errors: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {"submitted": self.submitted, "shipped": self.shipped,
                "dropped": self.dropped, "retry_dropped": self.retry_dropped,
                "errors": self.errors}


class _Lane:
    """One queue + worker thread per sink: isolated backpressure."""

    def __init__(self, sink: Sink, max_buffer: int, retry_budget: float,
                 source: str, max_backoff: float = 5.0):
        self.sink = sink
        self.source = source
        self.q: "queue.Queue[str]" = queue.Queue(maxsize=max_buffer)
        self.retry_budget = float(retry_budget)
        self.max_backoff = float(max_backoff)
        self.stats = LaneStats()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=f"logship-{sink.name}")
        self._drops_since_notice = 0

    def submit(self, line: str) -> bool:
        try:
            self.q.put_nowait(line)
            self.stats.submitted += 1
            return True
        except queue.Full:
            self.stats.dropped += 1
            self._drops_since_notice += 1
            return False

    def buffered(self) -> int:
        return self.q.qsize()

    def _notice(self) -> Optional[str]:
        n = self._drops_since_notice
        if n <= 0:
            return None
        self._drops_since_notice = 0
        return encode_line(envelope(
            {"dropped": n, "reason": "buffer_full"},
            source=self.source, kind=KIND_DROP))

    def _send_with_notice(self, line: str) -> None:
        """Send ``line``; when catching up after drops, precede it with a
        self-describing drop-summary record so downstream sees the gap."""
        notice = self._notice()
        if notice is not None:
            try:
                self.sink.emit_line(notice)
                self.stats.shipped += 1
            except SinkError:
                self._drops_since_notice += 1
                raise
        self.sink.emit_line(line)
        self.stats.shipped += 1

    def _run(self) -> None:
        backoff = 0.05
        while not self._stop.is_set() or not self.q.empty():
            try:
                line = self.q.get(timeout=0.05)
            except queue.Empty:
                continue
            deadline = time.monotonic() + self.retry_budget
            while True:
                try:
                    self._send_with_notice(line)
                    backoff = 0.05
                    break
                except SinkError as e:
                    self.stats.errors += 1
                    if time.monotonic() >= deadline:
                        self.stats.retry_dropped += 1
                        self._drops_since_notice += 1
                        backoff = 0.05  # next record starts a fresh ladder
                        log.warning("logship %s: dropping record after "
                                    "retry budget: %s", self.sink.name, e)
                        break
                    if self._stop.is_set():
                        # shutting down: do not hold the line hostage
                        self.stats.retry_dropped += 1
                        self._drops_since_notice += 1
                        backoff = 0.05
                        break
                    time.sleep(backoff)
                    backoff = min(backoff * 2, self.max_backoff)

    def start(self) -> None:
        self._thread.start()

    def stop(self, drain_timeout: float) -> None:
        self._stop.set()
        self._thread.join(timeout=drain_timeout)
        try:
            self.sink.close()
        except Exception:  # noqa: BLE001 - close must never raise
            pass


class LogShipper:
    """Fan-out shipper: one bounded, non-blocking lane per sink.

    ``submit()`` is the coordinator-facing API: it sanitizes, envelopes
    and enqueues without ever blocking and without ever raising — the
    worst case is a counted drop. Sinks are isolated: a dead HTTP sink
    fills only its own buffer; the healthy file lane keeps shipping.
    """

    def __init__(self, sinks: Sequence[Sink], *, source: str = "coordinator",
                 max_buffer: int = 10_000, retry_budget: float = 60.0):
        if not sinks:
            raise ValueError("LogShipper needs at least one sink")
        self.source = source
        self._lanes = [_Lane(s, max_buffer, retry_budget, self.source)
                       for s in sinks]
        self._started = False

    def start(self) -> None:
        if not self._started:
            for lane in self._lanes:
                lane.start()
            self._started = True

    def submit(self, record: Mapping[str, Any], *, kind: str = KIND_EVENT,
               seq: Optional[int] = None, ts: Optional[str] = None) -> bool:
        """Queue one record for shipping. Never blocks; never raises.

        Returns True iff EVERY lane accepted the record (drops are still
        reflected in ``stats()``; the boolean is a hint, not a promise).
        """
        try:
            line = encode_line(envelope(record, source=self.source,
                                        kind=kind, seq=seq, ts=ts))
        except Exception as e:  # noqa: BLE001 - producer bugs must not hurt us
            log.warning("logship: undeliverable record (%s); dropped", e)
            for lane in self._lanes:
                lane.stats.retry_dropped += 1
            return False
        ok = True
        for lane in self._lanes:
            if not lane.submit(line):
                ok = False
        return ok

    def buffered(self) -> int:
        return max(lane.buffered() for lane in self._lanes)

    def stats(self) -> Dict[str, Any]:
        lanes = {}
        total = LaneStats()
        for lane in self._lanes:
            lanes[lane.sink.name] = lane.stats.to_dict()
            for k, v in lane.stats.to_dict().items():
                setattr(total, k, getattr(total, k) + v)
        return {"schema": SCHEMA_ID, "source": self.source,
                "buffered": self.buffered(), "sinks": lanes,
                "total": total.to_dict()}

    def wait_idle(self, timeout: float = 5.0) -> bool:
        """Block (test/admin only) until all lanes are drained."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if all(lane.buffered() == 0 for lane in self._lanes):
                # a record may sit in the worker between get() and send()
                time.sleep(0.02)
                if all(lane.buffered() == 0 for lane in self._lanes):
                    return True
            time.sleep(0.02)
        return False

    def close(self, drain_timeout: float = 5.0) -> Dict[str, Any]:
        for lane in self._lanes:
            lane.stop(drain_timeout / max(1, len(self._lanes)))
        return self.stats()


# ---------------------------------------------------------------------------
# Sources: read-only tailers (never import server state, never block it)
# ---------------------------------------------------------------------------

SubmitFn = Callable[..., bool]


class AuditChainTailer(threading.Thread):
    """Ship new ``audit.jsonl`` chain events by polling the file read-only.

    Tracks the highest shipped ``seq``; a retention archive that rewrites
    the live file (chain shrinks, anchor resumes) is handled by seq
    comparison, not byte offsets, so no event is lost or replayed.
    """

    def __init__(self, submit: SubmitFn, audit_path: str, *,
                 interval: float = 1.0, from_head: bool = True):
        super().__init__(daemon=True, name="logship-audit-tail")
        self.submit = submit
        self.audit_path = audit_path
        self.interval = float(interval)
        self.last_seq = self._initial_seq() if from_head else 0
        self.stopped = threading.Event()

    def _initial_seq(self) -> int:
        try:
            with open(self.audit_path, "r") as f:
                tail = None
                for _tail in f:
                    tail = _tail
                if tail:
                    return int(json.loads(tail).get("seq", 0))
        except (OSError, ValueError):
            pass
        return 0

    def poll_once(self) -> int:
        """Ship all records with seq > last_seq. Returns count shipped."""
        try:
            with open(self.audit_path, "r") as f:
                lines = f.readlines()
        except OSError:
            return 0
        shipped = 0
        for raw in lines:
            try:
                event = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(event, dict):
                continue
            seq = int(event.get("seq", 0) or 0)
            if seq <= self.last_seq:
                continue
            if self.submit(event, kind=KIND_AUDIT, seq=seq,
                           ts=event.get("ts")):
                self.last_seq = seq
                shipped += 1
        return shipped

    def run(self) -> None:
        while not self.stopped.is_set():
            try:
                self.poll_once()
            except Exception as e:  # noqa: BLE001 - tailer must survive
                log.warning("logship audit tail error: %s", e)
            self.stopped.wait(self.interval)

    def stop(self) -> None:
        self.stopped.set()


_FLOW_COLUMNS = ("flow_key", "node", "src_node", "dst_node", "src_ip",
                 "dst_ip", "src_port", "dst_port", "proto", "bytes",
                 "packets", "ts_first", "ts_last", "direction", "path",
                 "provenance", "exit_node")


class FlowTailer(threading.Thread):
    """Ship flow-store rows by polling the SQLite DB read-only (mode=ro).

    Cursor is the max ``ts_last`` shipped; aggregated rows reappear as
    their counters grow and are shipped again (flow updates, not
    duplicates — each row update is a newer observation). WAL lets this
    reader coexist with the coordinator writer without blocking it.
    """

    def __init__(self, submit: SubmitFn, flow_db_path: str, *,
                 interval: float = 5.0, batch: int = 1000):
        super().__init__(daemon=True, name="logship-flow-tail")
        self.submit = submit
        self.flow_db_path = flow_db_path
        self.interval = float(interval)
        self.batch = int(batch)
        self.cursor = 0.0
        self.stopped = threading.Event()

    def poll_once(self) -> int:
        if not os.path.exists(self.flow_db_path):
            return 0
        try:
            conn = sqlite3.connect(f"file:{self.flow_db_path}?mode=ro",
                                   uri=True, timeout=0.5)
        except sqlite3.Error:
            return 0
        try:
            rows = conn.execute(
                "SELECT %s FROM flow_rows WHERE ts_last > ? "
                "ORDER BY ts_last ASC LIMIT ?" % ",".join(_FLOW_COLUMNS),
                (self.cursor, self.batch)).fetchall()
        except sqlite3.Error:
            conn.close()
            return 0
        conn.close()
        shipped = 0
        for row in rows:
            rec = dict(zip(_FLOW_COLUMNS, row))
            ts_last = float(rec.get("ts_last") or 0.0)
            if self.submit(rec, kind=KIND_FLOW):
                shipped += 1
            self.cursor = max(self.cursor, ts_last)
        return shipped

    def run(self) -> None:
        while not self.stopped.is_set():
            try:
                self.poll_once()
            except Exception as e:  # noqa: BLE001 - tailer must survive
                log.warning("logship flow tail error: %s", e)
            self.stopped.wait(self.interval)

    def stop(self) -> None:
        self.stopped.set()


# ---------------------------------------------------------------------------
# Standalone runner: shomescale-logship --config logship.json
# ---------------------------------------------------------------------------

def _apply_env_secrets(cfg: Mapping[str, Any]) -> None:
    """register_secret() each value named in config ``secret_env`` so the
    redactor scrubs them from shipped values (config stores NAMES only)."""
    from shomescale_logging import register_secret
    for name in cfg.get("secret_env") or []:
        value = os.environ.get(str(name), "")
        if value:
            register_secret(value)


def build_from_config(cfg: Mapping[str, Any]) -> Tuple[LogShipper,
                                                       List[threading.Thread]]:
    _apply_env_secrets(cfg)
    buf = cfg.get("buffer") or {}
    shipper = LogShipper(
        [build_sink(s) for s in cfg.get("sinks") or []],
        source=str(cfg.get("source", "coordinator")),
        max_buffer=int(buf.get("max_buffer", 10_000)),
        retry_budget=float(buf.get("retry_budget", 60.0)),
    )
    tailers: List[threading.Thread] = []
    src = cfg.get("sources") or {}
    audit_cfg = src.get("audit") or {}
    if audit_cfg.get("path"):
        tailers.append(AuditChainTailer(
            shipper.submit, str(audit_cfg["path"]),
            interval=float(audit_cfg.get("interval", 1.0)),
            from_head=bool(audit_cfg.get("from", "head") == "head")))
    flows_cfg = src.get("flows") or {}
    if flows_cfg.get("path"):
        tailers.append(FlowTailer(
            shipper.submit, str(flows_cfg["path"]),
            interval=float(flows_cfg.get("interval", 5.0))))
    return shipper, tailers


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="shomescale-logship",
        description="Ship shomescale audit/flow records as schema-versioned "
                    "JSONL to file/socket/HTTP sinks (read-only tailers; "
                    "never blocks the coordinator).")
    ap.add_argument("--config", required=True,
                    help="JSON config file (see docs/examples/logship.json)")
    ap.add_argument("--once", action="store_true",
                    help="single poll pass, then exit (cron mode)")
    ap.add_argument("--stats-file", default=None,
                    help="also write JSON stats to this file on exit/polls")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr)

    with open(args.config) as f:
        cfg = json.load(f)
    shipper, tailers = build_from_config(cfg)

    def _stats() -> None:
        snap = shipper.stats()
        log.info("stats: %s", json.dumps(snap, sort_keys=True))
        if args.stats_file:
            tmp = args.stats_file + ".tmp"
            with open(tmp, "w") as f:
                json.dump(snap, f, sort_keys=True)
            os.replace(tmp, args.stats_file)

    if args.once:
        shipper.start()
        for t in tailers:
            if isinstance(t, AuditChainTailer):
                t.poll_once()
            elif isinstance(t, FlowTailer):
                t.poll_once()
        shipper.wait_idle(timeout=float(cfg.get("buffer", {})
                                        .get("once_drain_timeout", 10.0)))
        _stats()
        shipper.close()
        return 0

    shipper.start()
    for t in tailers:
        t.start()
    stop = threading.Event()

    def _halt(signum: int, _frame: Any) -> None:  # pragma: no cover
        log.info("signal %d: shutting down", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _halt)
    signal.signal(signal.SIGINT, _halt)
    stats_interval = float(cfg.get("stats_interval", 300.0))
    next_stats = time.monotonic() + stats_interval
    try:
        while not stop.wait(0.25):
            if time.monotonic() >= next_stats:
                _stats()
                next_stats = time.monotonic() + stats_interval
    finally:
        for t in tailers:
            if isinstance(t, (AuditChainTailer, FlowTailer)):
                t.stop()
        _stats()
        shipper.close(drain_timeout=10.0)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
