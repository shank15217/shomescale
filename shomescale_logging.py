"""shomescale P7: structured JSON logs — one object per line, redacted.

Contract (acceptance L1):
  * every line is one JSON object: ``ts``, ``level``, ``component``,
    ``event``, ``ids`` (+ optional ``fields``) — machine keys, never a
    free-text-only blob;
  * rotation via RotatingFileHandler (size-based, ``backupCount``);
  * redaction sweeps the FINAL rendered line, so secrets that leak via
    exception strings, repr() of config dicts or third-party logger
    output are still caught: token/secret/password/privkey-style
    ``key: value`` pairs, vendor credential shapes (``ssk_…``,
    ``sat1.…``), WireGuard-style 44-char base64 private keys, and any
    exact value registered at runtime with :func:`register_secret`
    (server tokens, API secrets handed to subprocesses).

Legacy free-text logging (the whole existing codebase) keeps working:
a call like ``logger.info("peers applied: %d", n)`` is emitted as::

    {"ts": ..., "level": "INFO", "component": "shomescale",
     "event": "peers_applied", "ids": {}, "fields": {"detail": "peers applied: 3"}}

New P7 code should use :func:`log_event` for fully-structured lines::

    log_event(logger, "info", "packet", "inbound_drop",
              ids={"peer": pub}, fields={"reason": "acl", "bytes": 512})

``event`` is always a snake_case machine token; human text rides in
``fields.detail`` (redacted like everything else).
"""

import json
import logging
import logging.handlers
import os
import re
import threading
import time
from typing import Any, Dict, Optional, Set

REDACTED = "[REDACTED]"

# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

# "token: X", "password=X", "admin_secret: X" — key-suffix matching so
# compound key names (admin_secret, tls_key_fingerprint) are caught too.
# No \b between prefix and keyword: they are one word token.
_KV_SECRET_RE = re.compile(
    r"(?i)([A-Za-z0-9_-]*(?:token|secret|password|passwd|credential|"
    r"credentials|preauthkey|preauth[_ -]?key|private[_ -]?key|privkey|"
    r"nodekey|node[_ -]?key|fingerprint|api[_ -]?key))"
    r"(\s*[=:]\s*)('[^']*'|\"[^\"]*\"|[^\s,;\"']+)")

# Vendor credential shapes (P5 API keys / OAuth tokens).
_API_KEY_RE = re.compile(r"ssk_[0-9A-Za-z]{4,}_[0-9A-Za-z]{8,}")
_OAUTH_RE = re.compile(r"sat1\.[0-9A-Za-z._=-]{8,}")
# WireGuard-style private key: exactly 44 base64 chars ending in '='.
_WG_PRIVKEY_RE = re.compile(
    r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")

_secret_values: Set[str] = set()
_secret_lock = threading.Lock()


def register_secret(value: str) -> None:
    """Register an exact runtime secret to scrub from every log line.

    Call sites that hold a bearer token / API secret pass it here once;
    the redactor then replaces it wherever it appears in output.
    """
    value = (value or "").strip()
    if len(value) >= 8:  # ignore short strings: too many false positives
        with _secret_lock:
            _secret_values.add(value)


def clear_secrets() -> None:
    with _secret_lock:
        _secret_values.clear()


def redact(text: str) -> str:
    """Scrub secrets from an arbitrary string (idempotent)."""
    out = _KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}",
                            text)
    out = _API_KEY_RE.sub(REDACTED, out)
    out = _OAUTH_RE.sub(REDACTED, out)
    out = _WG_PRIVKEY_RE.sub(REDACTED, out)
    if _secret_values:
        with _secret_lock:
            values = list(_secret_values)
        for value in values:
            if value in out:
                out = out.replace(value, REDACTED)
    return out


# ---------------------------------------------------------------------------
# Formatter
# ---------------------------------------------------------------------------

_EVENT_TOKEN_RE = re.compile(r"[^a-z0-9]+")


def _event_from_message(message: str) -> str:
    slug = _EVENT_TOKEN_RE.sub("_", message.lower()).strip("_")
    parts = [p for p in slug.split("_") if p][:4]
    return "_".join(parts) or "log_line"


class JsonFormatter(logging.Formatter):
    """One JSON object per line: ts/level/component/event/ids/fields.

    ``component`` defaults to the configured name; loggers may override
    per record with ``extra={"component": ...}`` or ``extra={"event":
    ...}`` / ``extra={"ids": {...}}`` / ``extra={"fields": {...}}``.
    Redaction is applied to the final serialized line.
    """

    def __init__(self, component: str = "shomescale"):
        logging.Formatter.__init__(self)
        self.component = component

    def format(self, record: logging.LogRecord) -> str:
        detail = record.getMessage()
        event = getattr(record, "event", None)
        ids = getattr(record, "ids", None)
        fields = getattr(record, "fields", None)
        obj: Dict[str, Any] = {
            "ts": _iso(record.created),
            "level": record.levelname,
            "component": getattr(record, "component", self.component),
            "event": event or _event_from_message(detail),
            "ids": dict(ids) if ids else {},
        }
        out_fields: Dict[str, Any] = dict(fields) if fields else {}
        if event is None:
            # legacy free-text call: keep the text, but never as the
            # whole line — machine keys above always exist
            out_fields["detail"] = detail
        else:
            source = getattr(record, "pathname", "")
            if record.levelno >= logging.WARNING and source:
                out_fields.setdefault("source",
                                      os.path.basename(source)
                                      + ":" + str(record.lineno))
        if out_fields:
            obj["fields"] = out_fields
        if record.exc_info:
            obj["fields"] = obj.get("fields", {})
            obj["fields"]["exception"] = self.formatException(
                record.exc_info)
        return redact(json.dumps(obj, ensure_ascii=False,
                                 default=str, sort_keys=True))


def _iso(created: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(created)) + \
        ".%03dZ" % int((created % 1) * 1000)


class RedactingStreamFormatter(logging.Formatter):
    """For humans/streams that keep classic format — still redacted."""

    def format(self, record: logging.LogRecord) -> str:
        return redact(logging.Formatter.format(self, record))


# ---------------------------------------------------------------------------
# Helpers for new code
# ---------------------------------------------------------------------------

def log_event(logger: logging.Logger, level: str, component: str,
              event: str, ids: Optional[Dict[str, str]] = None,
              fields: Optional[Dict[str, Any]] = None,
              exc_info: bool = False) -> None:
    """Emit one fully-structured line (never call .info with %s soup)."""
    logger.log(getattr(logging, level.upper(), logging.INFO), event,
               extra={"event": event, "component": component,
                      "ids": ids or {}, "fields": fields or {}},
               exc_info=exc_info)


# ---------------------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------------------

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_BACKUPS = 5


def setup_logging(component: str, logfile: Optional[str] = None,
                  level: int = logging.INFO, json_format: bool = True,
                  max_bytes: int = DEFAULT_MAX_BYTES,
                  backups: int = DEFAULT_BACKUPS,
                  stream: bool = True) -> Optional[logging.Handler]:
    """Attach P7 handlers to the root logger (idempotent per process).

    Returns the rotating file handler when ``logfile`` was given. The
    function never raises on an unwritable log target — it degrades to
    stream-only and reports through the lastResort logger.
    """
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    root.setLevel(level)

    if stream:
        stream_handler = logging.StreamHandler()
        if json_format:
            stream_handler.setFormatter(JsonFormatter(component))
        else:
            stream_handler.setFormatter(RedactingStreamFormatter(
                "%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(stream_handler)

    file_handler: Optional[logging.Handler] = None
    if logfile:
        try:
            directory = os.path.dirname(os.path.abspath(logfile))
            if directory:
                os.makedirs(directory, exist_ok=True)
            file_handler = logging.handlers.RotatingFileHandler(
                logfile, maxBytes=max_bytes, backupCount=backups,
                encoding="utf-8")
            file_handler.setFormatter(JsonFormatter(component))
            root.addHandler(file_handler)
        except OSError as e:  # lab boxes lie about disks
            logging.getLogger("shomescale-logging").warning(
                "log file %s unavailable (%s); stream-only logging",
                logfile, e)
            file_handler = None
    if not root.handlers:  # keep logging loud rather than silent
        root.addHandler(logging.StreamHandler())
    return file_handler
