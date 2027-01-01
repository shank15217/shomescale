"""shomescale policy file v3 — parse, validate, compile (R2.3, t_4f29e7d0).

Design: ``shomescale-r2-identity-acl-design.md`` §6/§8. The v3 policy file is
a single declarative document (HuJSON or plain JSON) that is *compiled*
server-side into per-node netmap IP:port filters; nodes never evaluate the
policy language themselves::

    parse(HuJSON) -> schema -> referential validation
      -> selector expansion -> allow-matrix -> tests evaluation
      -> per-device netmap (+filters) -> atomic swap (last-good kept on failure)

Core semantics (Tailscale references S9/S10):

* **Deny-by-default.** ``grants`` are the only verb; there is no ``action``
  field and no ordered deny chain. A pair with no covering grant is denied.
* **Additive union.** Grants add capability; they never cancel each other.
* **Port/proto dimension.** ``ip`` entries are ``"*"``, ``"tcp"``, ``"udp"``,
  ``"tcp:443"``, ``"8000-8080"``, ``"443"`` (bare port = tcp+udp). Omission of
  ``ip`` is an error (must be explicit), unlike Tailscale legacy ACLs.
* **Compile-time ``tests``.** A failing assertion rejects the whole file.
* **Fail-closed.** Any parse/schema/referential/test/budget failure raises
  :class:`PolicyRejected` naming the exact path (``grants[2].dst[0]:
  tag:prod not defined in tagOwners``); the previous policy keeps serving and
  a ``policy_rejected`` audit event is recorded.

Two accepted v3 document flavors:

``grants`` (preferred)
    ``{"version": 3, "grants": [{src[], dst[], ip[], srcPosture?, via?}], ...}``

``acls`` (compat flavor used by the QA-H mirror and lazy migration)
    ``{"version": 3, "acls": [{action: "accept"|"drop", src, dst, ports?}], ...}``
    Ordered, first-match-wins. The verb ``deny`` is rejected outright (use
    ``drop``); no-match denies. This keeps the migration mirror honest without
    reintroducing an allow/deny ambiguity into ``grants`` documents.

Legacy documents (no ``version``; ``{groups, rules, isolate}``) are
auto-migrated through :func:`migrate_legacy`, which enumerates the current
device universe and emits complementary allow-only grants plus ``tests``
proving both directions of every isolation pair fail.

Out of scope for v3 (documented substitutes in design §8.5): ``app``
capability grants, posture enforcement (``srcPosture`` is parsed and
reserved), ``via`` routing devices, nested groups.

Exit-node authorization (S3-A, Tailscale semantics): ``autogroup:internet``
is valid **only** as the sole ``dst`` of a grants[] entry. Such a grant
authorizes the source devices to use *an* exit node; it names no mesh
destination, never matches a concrete device, and grants no peer visibility
(dst-only semantics). Deny-by-default holds: no covering exit grant means
no exit access. ``engine.exit_access(name)`` / ``engine.can_use_exit_node``
consume these grants; ``engine.may_offer_exit`` reads the admin-approved
offering set (``autoApprovers.exitNode`` + ``nodeAttrs`` ``exit-node``).

Public API:

* :func:`compile_policy` — file/bytes -> :class:`PolicyEngine` (pure).
* :class:`PolicyManager` — last-good retention + ``policy_applied`` /
  ``policy_rejected`` audit events; this is the server-facing surface.
* :meth:`PolicyEngine.check` — typed refusal surface (reason codes) that
  R2.8 Serve edge-ACL and R5.1 SSH check-mode consume.
* :meth:`PolicyEngine.compile` — per-node netmap with ``filters`` (§6.3).
"""

from __future__ import annotations

import contextlib
import copy
import fnmatch
import hashlib
import ipaddress
import json
import logging

import shared
import os
import re
import signal
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger("shomescale-policy")

# --------------------------------------------------------------------------
# Robustness limits (card R2.3 item 7)
# --------------------------------------------------------------------------
MAX_POLICY_BYTES = 1 << 20          # 1 MiB file cap
MAX_DEPTH = 64                      # nesting depth cap (HuJSON scanner)
COMPILE_BUDGET_S = 5.0              # whole-pipeline compile budget
MAX_GRANTS = 4096                   # policy size sanity caps
MAX_SELECTORS = 32768
MAX_TESTS = 8192

# R10-M1: single source shared.MESH_SECURITY_CIDR (full RFC 6598 space,
# deliberately a superset of the /24 allocation pool — see shared.py).
MESH_CIDR = shared.MESH_SECURITY_CIDR

_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_NODE_ATTRS = {"serve", "funnel", "router", "exit-node"}
_AUTOGROUPS = {"member", "tagged", "self", "owner", "admin"}
# Exit-node pseudo-destination (S3-A). NOT a mesh selector: valid only as
# the sole dst of a grants[] exit-node grant; rejected in every other
# position by parse_selector.
AUTOGROUP_INTERNET = "autogroup:internet"
_SECTIONS = {
    "version", "grants", "acls", "ssh", "sshTests", "tagOwners", "groups",
    "hosts", "ipsets", "autoApprovers", "nodeAttrs", "tests",
}


class PolicyRejected(Exception):
    """Policy file rejected; the last-good policy keeps serving.

    ``path`` is the precise in-document location (``grants[2].dst[0]``);
    ``str(exc)`` additionally carries the source file name when raised via
    :func:`compile_policy` so audit events can name the failing file.
    """

    def __init__(self, path: str, message: str):
        self.path = path
        super().__init__("%s: %s" % (path, message) if path else message)

    @classmethod
    def with_source(cls, exc: "PolicyRejected", source_name: str) -> "PolicyRejected":
        """Re-raise naming the failing file, without doubling the path prefix."""
        msg = str(exc)
        prefix = exc.path + ": "
        if exc.path and msg.startswith(prefix):
            msg = msg[len(prefix):]
        return cls(exc.path, "%s in %s" % (msg, source_name))


# --------------------------------------------------------------------------
# Typed refusal surface (drift item D3 / R5 §5.2)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class CheckDecision:
    """Machine-readable policy decision for R2.8 edge ACL / R5.1 check-mode."""

    allowed: bool
    reason: str                       # one of the REFUSAL_* codes below
    detail: str = ""
    policy_hash: str = ""

    def __bool__(self) -> bool:       # truthy == allowed
        return self.allowed


REFUSAL_OK = "ok"
REFUSAL_ANONYMOUS = "anonymous_source"
REFUSAL_NO_GRANT = "no_matching_grant"
REFUSAL_PORT_PROTO = "port_or_protocol_not_granted"
REFUSAL_DROPPED = "dropped_by_rule"
REFUSAL_EXIT_NO_GRANT = "no_exit_node_grant"
REFUSAL_SSH_NO_RULE = "ssh_no_rule"
REFUSAL_SSH_PRINCIPAL = "ssh_principal_not_permitted"
REFUSAL_SSH_TTL = "ssh_ttl_exceeds_max"

# ---------------------------------------------------------------------------
# R5.1 ssh section: rules are compiled at load time and enforced by
# PolicyEngine.evaluate_ssh, consumed by the shomescale_sshcert issuance
# path (which ALSO requires the tcp:22 network grant — belt AND braces).
# ---------------------------------------------------------------------------

SSH_DEFAULT_MAX_TTL = 15 * 60      # per-rule maxTTL default (R5 card D6)
SSH_MAX_TTL_CEILING = 60 * 60      # hard ceiling: over it the file REJECTS
SSH_NONROOT = "autogroup:nonroot"
# nonroot = any principal except root and these stock system accounts.
# The host AuthorizedPrincipalsFile is the real bound (R5 D4); this is the
# issuer-side denylist the autogroup can never widen past.
SSH_PRINCIPAL_DENYLIST = frozenset({
    "root", "daemon", "bin", "sys", "sync", "shutdown", "halt",
    "operator", "man", "messagehub", "syslog", "guest", "nobody",
})
_SSH_PRINCIPAL_RE = re.compile(r"^[a-z_][a-z0-9._-]{0,31}$")


def is_valid_ssh_principal(name: Any) -> bool:
    """Classic Unix account shape: lowercase, 1-32 chars, safe charset."""
    return (isinstance(name, str)
            and bool(_SSH_PRINCIPAL_RE.match(name)))


def principal_in_users(users: Sequence[str], principal: str) -> bool:
    """users = Unix names | root | autogroup:nonroot (R5 §3 users spec)."""
    for u in users:
        if u == SSH_NONROOT:
            if (is_valid_ssh_principal(principal)
                    and principal not in SSH_PRINCIPAL_DENYLIST):
                return True
        elif u == principal:
            return True
    return False


@dataclass
class SshRule:
    """Compiled ssh rule: selector algebra on src/dst, principals, TTL cap."""

    src: List[Selector]
    dst: List[Selector]
    users: List[str]
    max_ttl: int
    src_path: str


_SSH_RULE_KEYS = {"action", "src", "dst", "users", "maxTTL"}
_SSH_DURATION_RE = re.compile(r"^(\d+)([smh]?)$")


def parse_ssh_max_ttl(raw: Any, path: str) -> int:
    """maxTTL duration: bare seconds or Ns/Nm/Nh; default 15m, ceiling 60m.

    An over-ceiling maxTTL REJECTS the whole file (fail-closed): silently
    capping an operator's stated 4h to 1h would hide a policy the issuer
    cannot honour (R5 D6).
    """
    if isinstance(raw, bool):
        raise PolicyRejected(path, "maxTTL must be a duration string or "
                                   "a whole number of seconds")
    if isinstance(raw, int):
        secs = raw
    elif isinstance(raw, str):
        m = _SSH_DURATION_RE.match(raw.strip())
        if not m:
            raise PolicyRejected(path,
                                 "maxTTL %r must look like 900, 45s, 15m "
                                 "or 1h" % raw)
        secs = int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600}[m.group(2)]
    else:
        raise PolicyRejected(path, "maxTTL must be a duration string or "
                                   "a whole number of seconds")
    if not 0 < secs <= SSH_MAX_TTL_CEILING:
        raise PolicyRejected(path,
                             "maxTTL %ds out of range: must be > 0 and <= "
                             "the %d-minute hard ceiling (R5 D6)"
                             % (secs, SSH_MAX_TTL_CEILING // 60))
    return secs


def compile_ssh_rules(ssh: Sequence[Any], ctx: Dict[str, Any],
                      defined_tags: Set[str]) -> List[SshRule]:
    """Validate + compile the ssh block. Raises PolicyRejected on anything
    it cannot enforce — no parse-but-ignore (that was the pre-R5 bug)."""
    out: List[SshRule] = []
    for i, rule in enumerate(ssh):
        path = "ssh[%d]" % i
        for key in rule:
            if key not in _SSH_RULE_KEYS:
                raise PolicyRejected(path, "unknown ssh rule field %r "
                                     "(valid: action, src, dst, users, "
                                     "maxTTL)" % key)
        action = rule.get("action")
        if action == "check":
            # R5 D5: there is no IdP to verify an external identity
            # assertion against, and silently downgrading check->accept is
            # a security regression. REFUSE with the typed name.
            raise PolicyRejected(
                path + ".action",
                "check_unavailable: ssh action 'check' needs an external "
                "identity provider shomescale does not have; use "
                "action 'accept'")
        if action != "accept":
            raise PolicyRejected(path + ".action",
                                 "unknown action %r (valid: accept; 'check' "
                                 "is refused: check_unavailable)" % action)
        src = _validate_selector_lists(rule.get("src"), path + ".src", ctx,
                                       True, defined_tags)
        dst = _validate_selector_lists(rule.get("dst"), path + ".dst", ctx,
                                       True, defined_tags)
        users = rule.get("users")
        if not isinstance(users, list) or not users:
            raise PolicyRejected(path + ".users",
                                 "must be a non-empty list of Unix "
                                 "principals")
        for j, u in enumerate(users):
            up = "%s.users[%d]" % (path, j)
            if not isinstance(u, str) or not u:
                raise PolicyRejected(up, "principal must be a non-empty "
                                         "string")
            if u == SSH_NONROOT:
                continue
            if ":" in u:
                raise PolicyRejected(
                    up, "unsupported ssh principal %r (valid: Unix user "
                        "names, 'root', '%s')" % (u, SSH_NONROOT))
            if not is_valid_ssh_principal(u):
                raise PolicyRejected(up, "%r is not a valid Unix user name"
                                     % u)
        max_ttl = parse_ssh_max_ttl(rule.get("maxTTL", SSH_DEFAULT_MAX_TTL),
                                    path + ".maxTTL")
        out.append(SshRule(src, dst, list(users), max_ttl, path))
    return out


_SSH_TEST_KEYS = {"src", "dst", "users", "deny"}


def run_ssh_tests(engine: "PolicyEngine", tests: List[Any],
                  dl: Optional[_Deadline] = None) -> None:
    """sshTests: same fail-closed compile-time contract as tests, run
    against evaluate_ssh. Any failing assertion rejects the file (S9)."""
    for i, t in enumerate(tests):
        if dl:
            dl.check("sshTests")
        path = "sshTests[%d]" % i
        if not isinstance(t, dict):
            raise PolicyRejected(path, "test must be an object")
        for key in t:
            if key not in _SSH_TEST_KEYS:
                raise PolicyRejected(path, "unknown sshTests field %r "
                                     "(valid: src, dst, users, deny)" % key)
        src, dst = t.get("src"), t.get("dst")
        if not isinstance(src, str) or not src:
            raise PolicyRejected(path + ".src", "must be a non-empty string")
        if not isinstance(dst, str) or not dst:
            raise PolicyRejected(path + ".dst", "must be a non-empty string")
        users = t.get("users")
        if (not isinstance(users, list) or not users
                or not all(isinstance(u, str) and u for u in users)):
            raise PolicyRejected(path + ".users",
                                 "must be a non-empty list of principals")
        deny = t.get("deny", False)
        if not isinstance(deny, bool):
            raise PolicyRejected(path + ".deny", "must be a boolean")
        for u in users:
            dec = engine.evaluate_ssh(src, dst, u)
            want = not deny
            if dec.allowed != want:
                raise PolicyRejected(
                    path,
                    "sshTests: %s -> %s as %r expected %s but policy says "
                    "%s (%s)" % (src, dst, u,
                                 "allow" if want else "deny",
                                 "allow" if dec.allowed else "deny",
                                 dec.reason))


class _Deadline:
    """Cooperative deadline + best-effort hard SIGALRM timeout (main thread)."""

    def __init__(self, budget: float):
        self.budget = budget
        self.deadline = time.monotonic() + budget
        self._prev_handler: Any = None
        self._armed = False

    def _on_alarm(self, signum: Any, frame: Any) -> None:  # pragma: no cover
        raise TimeoutError("compile hard timeout")

    def __enter__(self) -> "_Deadline":
        if self.budget > 0 and threading.current_thread() is threading.main_thread():
            with contextlib.suppress(ValueError, AttributeError, RuntimeError):
                self._prev_handler = signal.signal(signal.SIGALRM, self._on_alarm)
                signal.setitimer(signal.ITIMER_REAL, self.budget)
                self._armed = True
        return self

    def __exit__(self, *exc: Any) -> None:
        if self._armed:
            with contextlib.suppress(ValueError, AttributeError, RuntimeError):
                signal.setitimer(signal.ITIMER_REAL, 0)
                if self._prev_handler is not None:
                    signal.signal(signal.SIGALRM, self._prev_handler)
            self._armed = False

    def check(self, where: str) -> None:
        if self.budget > 0 and time.monotonic() > self.deadline:
            raise PolicyRejected("", "compile budget exceeded (%.1fs) in %s"
                                 % (self.budget, where))


# --------------------------------------------------------------------------
# HuJSON scanner: strip // and /* */ comments, trailing commas, BOM
# --------------------------------------------------------------------------

def strip_hujson(text: str, path_prefix: str = "policy") -> Tuple[str, List[str]]:
    """Return ``(json_text, comments)`` for HuJSON-flavoured input.

    Rejects: nesting deeper than :data:`MAX_DEPTH`, unterminated block
    comments/comments-inside-strings handled positionally, content that is
    not a single JSON document (trailing garbage is caught later by
    ``json.loads``; we catch structural HuJSON errors here).
    """
    if text.startswith("\ufeff"):
        text = text[1:]
    out: List[str] = []
    comments: List[str] = []
    depth = 0
    i, n = 0, len(text)
    # positions of commas in out (for trailing-comma removal)
    while i < n:
        ch = text[i]
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            if j < 0:
                j = n
            comments.append(text[i:j].lstrip("/ ").rstrip())
            out.append(" " * (j - i))
            i = j
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end < 0:
                raise PolicyRejected(path_prefix,
                                     "unterminated block comment at offset %d" % i)
            block = text[i + 2:end]
            comments.append(block.strip())
            out.append("".join(c if c == "\n" else " " for c in text[i:end + 2]))
            i = end + 2
            continue
        if ch in "{[":
            depth += 1
            if depth > MAX_DEPTH:
                raise PolicyRejected(path_prefix,
                                     "nesting depth exceeds %d at offset %d"
                                     % (MAX_DEPTH, i))
            out.append(ch)
            i += 1
            continue
        if ch in "}]":
            # trailing-comma removal (HuJSON tolerance): back-walk whitespace
            depth -= 1
            k = len(out) - 1
            while k >= 0 and out[k].strip() == "":
                k -= 1
            if k >= 0 and out[k] == ",":
                out[k] = " "
            out.append(ch)
            i += 1
            continue
        out.append(ch)
        i += 1
    if depth != 0:
        raise PolicyRejected(path_prefix, "unbalanced brackets in document")
    return "".join(out), comments


# --------------------------------------------------------------------------
# Selectors
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Selector:
    kind: str                         # all|tag|group|user|autogroup|host|ipset|net|name
    value: Any                        # str for most; ipaddress network for net
    raw: str

    def __str__(self) -> str:
        return self.raw


def _looks_ip_or_cidr(s: str) -> bool:
    if "/" in s:
        try:
            ipaddress.ip_network(s, strict=False)
            return True
        except ValueError:
            return False
    # bare IPv4/IPv6 literal without prefix (avoid matching plain names)
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def parse_selector(raw: Any, path: str, groups: Dict[str, List[str]],
                   hosts: Dict[str, str], ipsets: Dict[str, List[str]],
                   strict: bool,
                   allow_internet: bool = False) -> Selector:
    """Parse one selector string. ``strict`` = v3 grants flavor (no globs).

    ``allow_internet`` is set ONLY for grants ``dst`` lists: there
    ``autogroup:internet`` compiles to a Selector of kind ``internet`` (the
    exit-node pseudo-destination). Everywhere else — src, ssh rules, the
    compat acls flavor, nodeAttrs — it is rejected with a placement error.
    """
    if not isinstance(raw, str) or not raw:
        raise PolicyRejected(path, "selector must be a non-empty string")
    s = raw.strip()
    if s == "*":
        return Selector("all", None, s)
    if s.startswith("autogroup:"):
        kind = s[len("autogroup:"):]
        if kind == "internet":
            if not allow_internet:
                raise PolicyRejected(
                    path,
                    "autogroup:internet is only valid as the sole 'dst' of a "
                    "grants[] exit-node grant (src and all other positions "
                    "select mesh devices)")
            return Selector("internet", "internet", s)
        if kind not in _AUTOGROUPS:
            raise PolicyRejected(
                path, "unknown autogroup %r (valid: %s)"
                % (kind, ", ".join(sorted(_AUTOGROUPS))))
        return Selector("autogroup", kind, s)
    if s.startswith("tag:"):
        name = s[len("tag:"):]
        if not _TAG_RE.match(name):
            raise PolicyRejected(
                path, "invalid tag name %r: letters, digits, '-' and '_' "
                "only, must not be empty or start with a separator" % name)
        return Selector("tag", name.lower(), s)
    if s.startswith("group:"):
        name = s[len("group:"):]
        if name not in groups:
            raise PolicyRejected(path, "group:%s not defined in groups" % name)
        return Selector("group", name, s)
    if s.startswith("host:"):
        name = s[len("host:"):]
        if name not in hosts:
            raise PolicyRejected(path, "host:%s not defined in hosts" % name)
        return Selector("host", name, s)
    if s.startswith("ipset:"):
        name = s[len("ipset:"):]
        if name not in ipsets:
            raise PolicyRejected(path, "ipset:%s not defined in ipsets" % name)
        return Selector("ipset", name, s)
    if s.startswith("user:"):
        pat = s[len("user:"):]
        if not pat:
            raise PolicyRejected(path, "empty user selector")
        return Selector("user", pat.lower(), s)
    if "@" in s:
        if not re.match(r"^[^@\s*]*(\*[^@\s]*)?@[^@\s]+$", s):
            raise PolicyRejected(path, "invalid user/email selector %r" % s)
        return Selector("user", s.lower(), s)
    if _looks_ip_or_cidr(s):
        net = (ipaddress.ip_network(s, strict=False) if "/" in s
               else ipaddress.ip_network(s))
        return Selector("net", net, s)
    if strict and re.search(r"[*?\[\]]", s):
        raise PolicyRejected(
            path, "glob selector %r is not allowed in v3 grants "
            "(use tag:/group:/host:/ipset: selectors)" % s)
    return Selector("name", s, s)


# --------------------------------------------------------------------------
# Port/proto specs
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class PortSpec:
    protos: Tuple[str, ...]           # subset of ("tcp", "udp")
    ranges: Tuple[Tuple[int, int], ...]

    def matches(self, proto: Optional[str], port: Optional[int]) -> bool:
        for p in self.protos:
            if proto is not None and proto != p:
                continue
            if port is None:
                return True
            for lo, hi in self.ranges:
                if lo <= port <= hi:
                    return True
        return False

    def as_filters(self) -> List[Dict[str, Any]]:
        return [{"proto": p, "port_from": lo, "port_to": hi}
                for p in self.protos for lo, hi in self.ranges]


def parse_ip_entry(raw: Any, path: str) -> PortSpec:
    """`"*" | "tcp" | "udp" | 80 | "80" | "tcp:443" | "tcp:8000-8080" | "6:443"`."""
    if isinstance(raw, bool):
        raise PolicyRejected(path, "invalid ip entry %r" % (raw,))
    if isinstance(raw, int):
        raw = str(raw)
    if not isinstance(raw, str) or not raw:
        raise PolicyRejected(path, "invalid ip entry %r" % (raw,))
    s = raw.strip().lower()
    proto_alias = {"tcp": "tcp", "udp": "udp", "6": "tcp", "17": "udp"}
    if s == "*":
        return PortSpec(("tcp", "udp"), ((1, 65535),))
    proto_part: Optional[str] = None
    port_part = s
    if ":" in s:
        proto_part, port_part = s.split(":", 1)
    protos: Optional[Tuple[str, ...]] = None
    if proto_part is not None:
        if proto_part not in proto_alias:
            raise PolicyRejected(
                path, "ip entry %r: protocol %r unsupported in v3 (tcp/udp "
                "only; other protocols cannot be expressed as WG filters)"
                % (raw, proto_part))
        protos = (proto_alias[proto_part],)
    if protos is None:
        protos = ("tcp", "udp")
    if port_part == "*":
        ranges: Tuple[Tuple[int, int], ...] = ((1, 65535),)
    else:
        def _port(tok: str, whole: str) -> int:
            try:
                v = int(tok)
            except ValueError:
                raise PolicyRejected(path, "ip entry %r: invalid port %r"
                                     % (whole, tok)) from None
            if not 1 <= v <= 65535:
                raise PolicyRejected(path, "ip entry %r: port %d out of range"
                                     % (whole, v))
            return v
        if "-" in port_part:
            lo_s, _, hi_s = port_part.partition("-")
            lo, hi = _port(lo_s, s), _port(hi_s, s)
            if lo > hi:
                raise PolicyRejected(path, "ip entry %r: port range reversed"
                                     % raw)
            ranges = ((lo, hi),)
        else:
            p = _port(port_part, s)
            ranges = ((p, p),)
    return PortSpec(protos, ranges)


def parse_ip_list(entries: Sequence[Any], path: str) -> PortSpec:
    specs = [parse_ip_entry(e, "%s[%d]" % (path, i))
             for i, e in enumerate(entries)]
    protos: Set[str] = set()
    ranges: List[Tuple[int, int]] = []
    for sp in specs:
        protos.update(sp.protos)
        ranges.extend(sp.ranges)
    ranges.sort()
    merged: List[Tuple[int, int]] = []
    for lo, hi in ranges:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return PortSpec(tuple(p for p in ("tcp", "udp") if p in protos),
                    tuple(merged))


# --------------------------------------------------------------------------
# Devices: duck-typed view over store peer dicts
# --------------------------------------------------------------------------

def _as_device(obj: Any) -> Dict[str, Any]:
    if not isinstance(obj, dict):
        obj = {"name": str(obj)}
    tags = obj.get("tags") or []
    if isinstance(tags, str):
        tags = [tags]
    return {
        "name": obj.get("name", "") or "",
        "tags": [str(t).lower().lstrip() for t in tags],
        "owner": str(obj.get("owner") or obj.get("user") or "").lower(),
        "role": str(obj.get("role") or "").lower(),
        "ip": obj.get("internal_ip") or obj.get("ip") or "",
        "raw": obj,
    }


def _ip_in_selector(dev_ip: str, net: Any) -> bool:
    if not dev_ip:
        return False
    try:
        return ipaddress.ip_address(dev_ip.split("/")[0]) in net
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Compiled rule model
# --------------------------------------------------------------------------

@dataclass
class CompiledRule:
    src: List[Selector]
    dst: List[Selector]
    ports: PortSpec
    action: str                       # "allow" | "drop"
    src_path: str
    note: str = ""                    # e.g. "srcPosture ignored in v3"


class PolicyEngine:
    """Compiled policy with the ACL-engine duck-type (filter_peers et al.).

    Deny-by-default in both flavors; peer visibility requires the pair to be
    allowed in BOTH directions (WireGuard tunnels are symmetric — P2-6).
    """

    def __init__(self, doc: Dict[str, Any], mode: str,
                 policy_hash: str, raw_text: str = "",
                 comments: Optional[List[str]] = None,
                 devices: Optional[Sequence[Any]] = None,
                 source_path: str = ""):
        self.doc = doc
        self.mode = mode                     # "grants" | "ordered" | "legacy-migrated"
        self.policy_hash = policy_hash
        self.policy_version = 3
        self.raw_text = raw_text
        self.comments = comments or []
        self.source_path = source_path
        self._devices_src: List[Any] = list(devices or [])
        self._static_devices: Dict[str, Dict[str, Any]] = {}
        self.groups: Dict[str, List[str]] = {k: list(v)
                                             for k, v in (doc.get("groups") or {}).items()}
        self.hosts: Dict[str, str] = dict(doc.get("hosts") or {})
        self.ipsets: Dict[str, List[str]] = {k: list(v)
                                             for k, v in (doc.get("ipsets") or {}).items()}
        self.tag_owners: Dict[str, List[str]] = dict(doc.get("tagOwners") or {})
        self.auto_approvers = copy.deepcopy(doc.get("autoApprovers") or {})
        self.node_attrs = copy.deepcopy(doc.get("nodeAttrs") or [])
        self.ssh = copy.deepcopy(doc.get("ssh") or [])
        # Compiled SshRule list, set by _validate_and_compile (empty until
        # the file compiles: no ssh section = no ssh access, deny-by-default).
        self.ssh_rules: List[SshRule] = []
        self.rules: List[CompiledRule] = []
        for r in doc.get("_compiled_rules") or []:
            self.rules.append(r)
        # Compiled autoApprovers.exitNode selectors (S3-A). Empty = nobody
        # may offer exit service (deny-by-default); assigned by
        # _validate_and_compile at compile time.
        self.exit_offer_selectors: List[Selector] = []
        for d in self._devices_src:
            dev = _as_device(d)
            if dev["name"]:
                self._static_devices[dev["name"]] = dev

    # -- device resolution ------------------------------------------------

    @classmethod
    def deny_all(cls) -> "PolicyEngine":
        """Fail-closed engine for a rejected initial policy load: no rules = deny-all."""
        eng = cls({"version": 3, "grants": []}, "grants", "deny-all")
        eng.rules = []
        return eng

    def _device(self, name: str, hint: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        dev = self._static_devices.get(name)
        if dev is not None:
            if hint is None:
                return dev
            # Registry WINS for identity (tags/owner/role); the candidate
            # hint only fills gaps the registry does not know (R2.4 fix:
            # netmap candidates carry no tags field, so a hint-only read
            # silently stripped TAG identity from tagged devices).
            merged = dict(dev)
            h = _as_device(hint)
            for f in ("ip", "owner", "role"):
                if not merged[f] and h[f]:
                    merged[f] = h[f]
            if not merged["tags"] and h["tags"]:
                merged["tags"] = h["tags"]
            if merged["raw"] is None:
                merged["raw"] = hint
            return merged
        if hint is not None:
            return _as_device(hint)
        return {"name": name, "tags": [], "owner": "", "role": "", "ip": "", "raw": None}

    def set_devices(self, devices: Sequence[Any]) -> None:
        """Refresh the concrete device table (tags/owners/IPs) without recompiling."""
        self._static_devices = {}
        for d in devices:
            dev = _as_device(d)
            if dev["name"]:
                self._static_devices[dev["name"]] = dev

    # -- tagOwners minting gate (R2.4) --------------------------------------

    def can_mint_tag(self, principal: str, tag: str) -> Tuple[bool, str]:
        """May `principal` create an auth key carrying `tag`? Fail-closed.

        Tailscale rule (S16): "a key may only carry tags its creator
        owns". Ownership is defined EXCLUSIVELY by the policy's tagOwners
        map; anything the map does not grant is refused:

          * `tag` not defined in tagOwners        -> refuse (no orphan tags)
          * owners entry == principal             -> allow (email/principal)
          * owners entry "tag:P"                  -> allow iff the SAME
            principal transitively owns P (ownership hierarchy; cycles
            terminate as deny)
          * owners entry "group:G"                -> allow iff principal
            equals/matches a group member pattern
          * "autogroup:member"                    -> allow for any
            authenticated creator (this tailnet has one operator; every
            credential holder is a member — OIDC-ready per design 7.4.6)
          * "autogroup:owner"/"autogroup:admin"   -> allow iff principal
            asserts that literal; only reachable behind the enroll:manage
            admin gate, i.e. a full-scope operator credential

        A deny-all engine (policy rejected) therefore refuses ALL tagged
        minting — the correct fail-closed behavior.
        """
        tag = (tag or "").removeprefix("tag:").strip().lower()
        if not tag:
            return False, "empty tag"
        if not principal or not principal.strip():
            return False, "creator principal required for tag minting"
        principal = principal.strip().lower()
        return self._owns_tag(principal, tag, set())

    def _owns_tag(self, principal: str, tag: str,
                  seen: set) -> Tuple[bool, str]:
        if tag in seen:                      # ownership cycle -> deny
            return False, "tag ownership cycle at %r" % tag
        seen = seen | {tag}
        owners = self.tag_owners.get(tag)
        if owners is None:
            return False, ("tag %r not defined in tagOwners"
                           " (fail-closed: undeclared tags cannot be minted)"
                           % tag)
        for owner in owners:
            o = owner.strip().lower()
            if o == principal:
                return True, ""
            if o.startswith("tag:"):
                ok, _why = self._owns_tag(principal, o[4:], seen)
                if ok:
                    return True, ""
            elif o.startswith("group:"):
                for member in self.groups.get(o[len("group:"):], []):
                    m = member.strip().lower()
                    if m == principal or ("@" not in m
                                          and fnmatch.fnmatchcase(principal, m)):
                        return True, ""
            elif o == "autogroup:member":
                return True, ""
            elif o in ("autogroup:owner", "autogroup:admin"):
                if principal == o:
                    return True, ""
        return False, ("principal %r does not own tag %r per tagOwners %r"
                       % (principal, tag, owners))

    # -- selector evaluation ------------------------------------------------

    def _selector_matches(self, sel: Selector, dev: Dict[str, Any],
                          src_dev: Optional[Dict[str, Any]]) -> bool:
        kind = sel.kind
        if kind == "all":
            return True
        if kind == "internet":
            # Exit-node pseudo-destination: never a mesh device. Pair
            # evaluation and netmap CIDR expansion must not match it;
            # exit_access() is the only consumer of these selectors.
            return False
        if kind == "name":
            return fnmatch.fnmatchcase(dev["name"], sel.value)
        if kind == "tag":
            return sel.value in dev["tags"]
        if kind == "user":
            if not dev["owner"]:
                return False
            pat = sel.value
            if pat.startswith("*@"):
                return dev["owner"].endswith(pat[1:])
            return dev["owner"] == pat
        if kind == "group":
            for member in self.groups.get(sel.value, []):
                m = member.lower()
                if "@" in member:
                    if pat_domain_match(m, dev["owner"]):
                        return True
                elif fnmatch.fnmatchcase(dev["name"], member):
                    return True
            return False
        if kind == "host":
            return _ip_in_selector(dev["ip"], self._host_net(sel.value))
        if kind == "ipset":
            return any(_ip_in_selector(dev["ip"], ipaddress.ip_network(c, strict=False))
                       for c in self.ipsets.get(sel.value, []))
        if kind == "net":
            return _ip_in_selector(dev["ip"], sel.value)
        if kind == "autogroup":
            ag = sel.value
            if ag == "tagged":
                return bool(dev["tags"])
            if ag == "member":
                return bool(dev["owner"]) and not dev["tags"]
            if ag in ("owner", "admin"):
                return bool(dev["owner"]) or dev["role"] in ("owner", "admin")
            if ag == "self":
                # S9: "does not apply to tags" — with a tagged source (or a
                # tagged device in general) it matches nothing.
                if src_dev is None or dev["tags"] or src_dev["tags"]:
                    return False
                return bool(dev["owner"]) and dev["owner"] == src_dev["owner"]
        return False

    def _host_net(self, alias: str) -> Any:
        val = self.hosts.get(alias, "")
        return ipaddress.ip_network(val if "/" in val else val + "/32" if ":" not in val
                                    else val + "/128", strict=False)

    # -- pair evaluation ---------------------------------------------------

    def _rule_matches(self, rule: CompiledRule, src_dev: Dict[str, Any],
                      dst_dev: Dict[str, Any], dst_ip_hint: Optional[str],
                      proto: Optional[str], port: Optional[int]) -> bool:
        ports = rule.ports
        if not ports.matches(proto, port):
            return False
        return self._rule_endpoints_match(rule, src_dev, dst_dev, dst_ip_hint)

    def _rule_endpoints_match(self, rule: CompiledRule, src_dev: Dict[str, Any],
                              dst_dev: Dict[str, Any],
                              dst_ip_hint: Optional[str]) -> bool:
        if not any(self._selector_matches(s, src_dev, None) for s in rule.src):
            return False
        for d in rule.dst:
            if d.kind == "net" and dst_ip_hint and _ip_in_selector(dst_ip_hint, d.value):
                return True
            if self._selector_matches(d, dst_dev, src_dev):
                return True
        return False

    def _decide(self, src_name: str, dst_name: str, dst_hint: Optional[Dict[str, Any]],
                proto: Optional[str], port: Optional[int]) -> CheckDecision:
        src_dev = self._device(src_name)
        dst_dev = self._device(dst_name, dst_hint)
        dst_ip = dst_dev["ip"] or (dst_name if _looks_ip_or_cidr(dst_name) else "")
        if self.mode == "ordered":
            for rule in self.rules:
                if self._rule_matches(rule, src_dev, dst_dev, dst_ip, proto, port):
                    if rule.action == "allow":
                        return CheckDecision(True, REFUSAL_OK, policy_hash=self.policy_hash)
                    return CheckDecision(False, REFUSAL_DROPPED,
                                         "matched %s" % rule.src_path,
                                         self.policy_hash)
            return CheckDecision(False, REFUSAL_NO_GRANT,
                                 "no grant covers %s -> %s" % (src_name, dst_name),
                                 self.policy_hash)
        # grants / legacy-migrated: additive union, deny-by-default
        covered = False
        pair_covered = False
        for rule in self.rules:
            if not self._rule_endpoints_match(rule, src_dev, dst_dev, dst_ip):
                continue
            pair_covered = True
            if rule.ports.matches(proto, port):
                covered = True
                break
        if covered:
            return CheckDecision(True, REFUSAL_OK, policy_hash=self.policy_hash)
        reason = REFUSAL_PORT_PROTO if pair_covered else REFUSAL_NO_GRANT
        return CheckDecision(False, reason,
                             "no grant covers %s -> %s [%s/%s]"
                             % (src_name, dst_name, proto or "*", port or "*"),
                             self.policy_hash)

    # -- ACL-engine duck-type ----------------------------------------------

    def check(self, source_name: Optional[str], dest_name: Optional[str],
              port: Optional[int] = None, proto: Optional[str] = None) -> CheckDecision:
        """Typed refusal: R2.8 Serve and R5.1 SSH check-mode consume this.

        Deny-by-default: an unidentified source (None/empty) is refused with
        :data:`REFUSAL_ANONYMOUS`; no covering grant yields
        :data:`REFUSAL_NO_GRANT`.
        """
        if proto is not None:
            proto = str(proto).lower()
            if proto not in ("tcp", "udp"):
                return CheckDecision(False, REFUSAL_PORT_PROTO,
                                     "proto %r unsupported in v3" % proto,
                                     self.policy_hash)
        if port is not None:
            try:
                port = int(port)
            except (TypeError, ValueError):
                return CheckDecision(False, REFUSAL_PORT_PROTO,
                                     "port %r invalid" % (port,), self.policy_hash)
            if not 1 <= port <= 65535:
                return CheckDecision(False, REFUSAL_PORT_PROTO,
                                     "port %d out of range" % port,
                                     self.policy_hash)
        if not source_name or not dest_name:
            return CheckDecision(False, REFUSAL_ANONYMOUS,
                                 "anonymous or destination-less request",
                                 self.policy_hash)
        if str(dest_name).strip().lower() == AUTOGROUP_INTERNET:
            # Exit-node question, not a mesh pair: route to the dst-only
            # exit semantics (also serves `tests` entries whose dst is
            # autogroup:internet).
            return self.exit_access(source_name, proto, port)
        return self._decide(str(source_name), str(dest_name), None, proto, port)

    def is_allowed(self, source_name: Optional[str], dest_name: Optional[str],
                   port: Optional[int] = None,
                   proto: Optional[str] = None) -> bool:
        """Single-direction allow with optional port/proto. No-match denies.

        With ``port``/``proto`` omitted the question is "is *any* traffic
        allowed between the pair" — same existential semantics as
        :meth:`filter_peers` visibility.
        """
        return bool(self.check(source_name, dest_name, port, proto))

    # -- R5.1 ssh evaluation -------------------------------------------------

    def evaluate_ssh(self, src_name: Optional[str], dst_name: Optional[str],
                     principal: str,
                     want_ttl_s: Optional[int] = None) -> CheckDecision:
        """ssh-rule gate for certificate issuance (R5.1).

        Additive like grants: ANY accept rule whose src/dst selectors match
        AND whose users list admits the principal can mint the cert. The
        effective TTL cap is the largest maxTTL over rules that admit the
        principal; an EXPLICIT want_ttl_s over the cap is REFUSED, never
        silently clamped (R5 D6; a defaulted TTL is clamped down instead).
        Network reachability (the tcp:22 grant) is the second AND-check the
        caller performs via check() — passing here alone must not mint.

        On allow, ``detail`` carries ``max_ttl=<secs>`` for the caller.
        """
        if not src_name or not dst_name:
            return CheckDecision(False, REFUSAL_ANONYMOUS,
                                 "anonymous or destination-less ssh request",
                                 self.policy_hash)
        src_dev = self._device(str(src_name))
        dst_dev = self._device(str(dst_name))
        matched = False
        cap = 0
        for rule in self.ssh_rules:
            if not any(self._selector_matches(s, src_dev, None)
                       for s in rule.src):
                continue
            if not any(self._selector_matches(d, dst_dev, src_dev)
                       for d in rule.dst):
                continue
            matched = True
            if principal_in_users(rule.users, principal):
                cap = max(cap, rule.max_ttl)
        if not matched:
            return CheckDecision(False, REFUSAL_SSH_NO_RULE,
                                 "no ssh rule covers %s -> %s"
                                 % (src_name, dst_name), self.policy_hash)
        if cap <= 0:
            return CheckDecision(False, REFUSAL_SSH_PRINCIPAL,
                                 "a matching ssh rule exists but none of "
                                 "its users lists admits principal %r"
                                 % principal, self.policy_hash)
        if want_ttl_s is not None and int(want_ttl_s) > cap:
            return CheckDecision(False, REFUSAL_SSH_TTL,
                                 "requested ttl %ds exceeds the %ds maxTTL "
                                 "cap of the matching ssh rule(s)"
                                 % (int(want_ttl_s), cap), self.policy_hash)
        return CheckDecision(True, REFUSAL_OK, "max_ttl=%d" % cap,
                             self.policy_hash)

    def _pair_visible(self, src_name: str, candidate: Dict[str, Any]) -> bool:
        dst_name = candidate.get("name", "") if isinstance(candidate, dict) else str(candidate)
        if not dst_name:
            return False
        fwd = self._decide(src_name, dst_name, candidate if isinstance(candidate, dict) else None,
                           None, None)
        if not fwd.allowed:
            return False
        rev = self._decide(dst_name, src_name, None, None, None)
        return bool(rev.allowed)

    def filter_peers(self, source_name: Optional[str],
                     candidates: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Bidirectional visibility; anonymous sources see nothing (ACL-02)."""
        if not source_name:
            return []
        return [p for p in candidates if self._pair_visible(str(source_name), p)]

    def route_allowed(self, viewer_name: Optional[str], router_name: str,
                      member_names: Optional[Iterable[str]] = None) -> bool:
        """Router/subnet-route enforcement (S2): every leg must be allowed."""
        if not viewer_name:
            return False
        if not self.is_allowed(viewer_name, router_name):
            return False
        for member in member_names or []:
            if member == router_name:
                continue
            if not self.is_allowed(viewer_name, member):
                return False
        return True

    # -- exit-node authorization (S3-A) --------------------------------------

    def exit_access(self, src_name: Optional[str],
                    proto: Optional[str] = None,
                    port: Optional[int] = None) -> CheckDecision:
        """May ``src_name`` use an exit node (dst ``autogroup:internet``)?

        Additive union over exit grants, deny-by-default: a device without a
        covering grant is refused with :data:`REFUSAL_EXIT_NO_GRANT`. When a
        grant covers the source but the requested proto/port falls outside
        its ``ip`` list the reason is :data:`REFUSAL_PORT_PROTO`. On allow,
        ``detail`` names the covering grant path (explain output).

        This is usage authorization only — which node actually serves as the
        exit is the S3-B server decision (admin-approved offering set).
        """
        if not src_name:
            return CheckDecision(False, REFUSAL_ANONYMOUS,
                                 "anonymous or unnamed device",
                                 self.policy_hash)
        src_dev = self._device(str(src_name))
        src_covered = False
        for rule in self.rules:
            if rule.action != "allow":
                continue
            if not any(d.kind == "internet" for d in rule.dst):
                continue
            if not any(self._selector_matches(s, src_dev, None)
                       for s in rule.src):
                continue
            src_covered = True
            if rule.ports.matches(proto, port):
                return CheckDecision(True, REFUSAL_OK,
                                     "covered by %s" % rule.src_path,
                                     self.policy_hash)
        reason = REFUSAL_PORT_PROTO if src_covered else REFUSAL_EXIT_NO_GRANT
        return CheckDecision(False, reason,
                             "no exit-node grant covers %s [%s/%s]"
                             % (src_name, proto or "*", port or "*"),
                             self.policy_hash)

    def can_use_exit_node(self, src_name: Optional[str]) -> bool:
        """Boolean form of :meth:`exit_access` for the S3-B server gate."""
        return bool(self.exit_access(src_name))

    def may_offer_exit(self, name: Optional[str]) -> bool:
        """Is ``name`` in the admin-approved exit-offering set?

        Two policy surfaces mark a device as an allowed exit node:
        ``autoApprovers.exitNode`` selectors and ``nodeAttrs`` entries
        carrying the ``exit-node`` attr. Neither configured = nobody may
        offer (deny-by-default; the directory server is only offered if the
        operator names it).
        """
        if not name:
            return False
        dev = self._device(str(name))
        if any(self._selector_matches(s, dev, None)
               for s in self.exit_offer_selectors):
            return True
        for entry in self.node_attrs:
            if "exit-node" in (entry.get("attr") or []):
                for target in entry.get("target") or []:
                    t = str(target)
                    if t.startswith("tag:") and t[4:].lower() in dev["tags"]:
                        return True
        return False

    def exit_nodes_allowed(self) -> List[str]:
        """Names of known devices permitted to offer exit (sorted)."""
        return sorted(n for n in self._static_devices
                      if self.may_offer_exit(n))

    # -- netmap compilation (§6.3) ------------------------------------------

    def _dst_cidrs(self, sel: Selector, src_dev: Dict[str, Any]) -> List[str]:
        if sel.kind == "internet":
            return []        # exit grants are reported via exit_node, never
                             # as mesh netmap CIDRs (no 0.0.0.0/0 on wg0)
        if sel.kind == "net":
            return [str(sel.value)]
        if sel.kind == "host":
            return [str(self._host_net(sel.value))]
        if sel.kind == "ipset":
            return [str(ipaddress.ip_network(c, strict=False))
                    for c in self.ipsets.get(sel.value, [])]
        # device-class selector: concrete /32s for known devices. With a known
        # device table we ship ONLY those (never 0.0.0.0/0, never a mesh-wide
        # guess); the mesh CIDR fallback applies only when no device table is
        # available (e.g. compile-before-register), so the server never ships
        # a filter broader than what it can name.
        cidrs: List[str] = []
        for dev in self._static_devices.values():
            if dev is src_dev:
                continue
            if dev["ip"]:
                if self._selector_matches(sel, dev, src_dev):
                    with contextlib.suppress(ValueError):
                        v = ipaddress.ip_address(dev["ip"])
                        cidrs.append(str(ipaddress.ip_network(v)))
        if not cidrs and not self._static_devices:
            cidrs = [MESH_CIDR]
        return cidrs

    def netmap_filters(self, name: str) -> List[Dict[str, Any]]:
        """Compiled egress IP:port filters for node ``name`` (S1: IP:port list)."""
        src_dev = self._device(name)
        out: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for rule in self.rules:
            if rule.action != "allow":
                continue
            if not any(self._selector_matches(s, src_dev, None) for s in rule.src):
                continue
            for dsel in rule.dst:
                for cidr in self._dst_cidrs(dsel, src_dev):
                    for f in rule.ports.as_filters():
                        f = {"proto": f["proto"], "dst_cidr": cidr,
                             "port_from": f["port_from"], "port_to": f["port_to"]}
                        key = json.dumps(f, sort_keys=True)
                        if key not in seen:
                            seen.add(key)
                            out.append(f)
        out.sort(key=lambda f: (f["dst_cidr"], f["proto"], f["port_from"], f["port_to"]))
        return out

    def compile(self, name: str, peers: Optional[Sequence[Dict[str, Any]]] = None,
                policy_epoch: int = 0) -> Dict[str, Any]:
        """Per-node netmap for ``name`` (design §6.3): minimal, deny-by-default.

        Only peers visible in both directions are included; each peer carries
        its ``allowed_ips`` and the compiled ``filters`` the node may install.
        """
        visible = [p for p in (peers or [])
                   if self._pair_visible(name, p) and p.get("name") != name]
        out_peers = []
        for p in visible:
            pname = p.get("name", "")
            ip = p.get("internal_ip") or p.get("ip") or ""
            per_peer = [f for f in self.netmap_filters(name)
                        if not ip or f["dst_cidr"] == "%s/32" % ip
                        or f["dst_cidr"] == MESH_CIDR]
            out_peers.append({
                "device_id": p.get("device_id", ""),
                "name": pname,
                "node_pub": p.get("node_pub") or p.get("pubkey") or "",
                "endpoint": p.get("endpoint", ""),
                "allowed_ips": ["%s/32" % ip] if ip else [],
                "filters": per_peer,
            })
        out_peers.sort(key=lambda e: e["name"])
        exit_dec = self.exit_access(name)
        return {
            "peers": out_peers,
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "policy_epoch": policy_epoch,
            # S3-A: per-device exit authorization (S3-B gates wg-exit0 on
            # this). Deliberately NOT a peer entry — 0.0.0.0/0 never rides
            # on wg0.
            "exit_node": {
                "allowed": bool(exit_dec),
                "reason": exit_dec.reason,
                "detail": exit_dec.detail,
            },
        }

    # -- dashboard duck-type -------------------------------------------------

    def get_rules_summary(self) -> str:
        lines = []
        for i, rule in enumerate(self.rules):
            srcs = ",".join(str(s) for s in rule.src)
            dsts = ",".join(str(d) for d in rule.dst)
            ports = ",".join("%s:%d-%d" % (f["proto"], f["port_from"], f["port_to"])
                             for f in rule.ports.as_filters())
            lines.append("  Grant %d: %s -> %s [%s]" % (i + 1, srcs, dsts, ports))
        return "\n".join(lines) or "  (no grants — deny-all)"

    def get_rules_data(self, peers_info: Optional[Iterable[str]] = None) -> Dict[str, Any]:
        names = list(peers_info or [])
        resolved_groups = {}
        for gname, members in self.groups.items():
            resolved = set()
            for pattern in members:
                for n in names or [pattern]:
                    if fnmatch.fnmatchcase(n, pattern):
                        resolved.add(n)
                if not names and ("*" not in pattern and "?" not in pattern):
                    resolved.add(pattern)
            resolved_groups[gname] = sorted(resolved)
        isolations: List[Dict[str, Any]] = []
        return {
            "groups": resolved_groups,
            "isolations": isolations,
            "grants": self.get_rules_summary().splitlines(),
            "policy_hash": self.policy_hash,
        }


def pat_domain_match(member_lower: str, owner: str) -> bool:
    if member_lower.startswith("*@"):
        return owner.endswith(member_lower[1:])
    return owner == member_lower


# --------------------------------------------------------------------------
# Validation + compilation pipeline
# --------------------------------------------------------------------------

def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def policy_hash_of(doc: Dict[str, Any]) -> str:
    """Stable content hash — whitespace/comments/key-order cannot move it."""
    material = {k: v for k, v in doc.items() if not k.startswith("_")}
    return "sha256:" + hashlib.sha256(_canonical_json(material).encode()).hexdigest()


def _validate_selector_lists(items: Any, path: str, ctx: Dict[str, Any],
                             strict: bool, defined_tags: Set[str],
                             allow_internet: bool = False) -> List[Selector]:
    if isinstance(items, str):
        items = [items]
    if not isinstance(items, list) or not items:
        raise PolicyRejected(path, "must be a non-empty array of selectors")
    out = []
    for i, raw in enumerate(items):
        sel = parse_selector(raw, "%s[%d]" % (path, i), ctx["groups"],
                             ctx["hosts"], ctx["ipsets"], strict,
                             allow_internet)
        if sel.kind == "tag" and sel.value not in defined_tags:
            raise PolicyRejected("%s[%d]" % (path, i),
                                 "%s not defined in tagOwners" % sel.raw)
        out.append(sel)
    return out


def _tag_key(key: Any, path: str) -> str:
    if not isinstance(key, str) or not key:
        raise PolicyRejected(path, "tag key must be a non-empty string")
    name = key[4:] if key.startswith("tag:") else key
    if not _TAG_RE.match(name):
        raise PolicyRejected(path, "invalid tag name %r: letters, digits, '-' "
                             "and '_' only" % key)
    return name.lower()


def validate_and_compile(doc: Dict[str, Any], raw_text: str = "",
                         comments: Optional[List[str]] = None,
                         devices: Optional[Sequence[Any]] = None,
                         source_path: str = "",
                         budget: Optional[float] = None) -> PolicyEngine:
    """Schema + referential validation and rule compilation. Fail-closed."""
    dl = _Deadline(COMPILE_BUDGET_S if budget is None else budget)
    with dl:
        return _validate_and_compile(dl, doc, raw_text, comments, devices, source_path)


def _validate_and_compile(dl: _Deadline, doc: Dict[str, Any], raw_text: str,
                          comments: Optional[List[str]],
                          devices: Optional[Sequence[Any]],
                          source_path: str) -> PolicyEngine:
    dl.check("schema")
    if not isinstance(doc, dict):
        raise PolicyRejected("document", "top level must be a JSON object")
    for key in doc:
        if key not in _SECTIONS:
            raise PolicyRejected("document",
                                 "unknown section %r (valid: %s)"
                                 % (key, ", ".join(sorted(_SECTIONS))))

    version = doc.get("version", 3)
    if not isinstance(version, int) or isinstance(version, bool):
        raise PolicyRejected("version", "must be an integer")

    # -- groups ------------------------------------------------------------
    groups_raw = doc.get("groups") or {}
    if not isinstance(groups_raw, dict):
        raise PolicyRejected("groups", "must be an object")
    groups: Dict[str, List[str]] = {}
    for gname, members in groups_raw.items():
        path = "groups.%s" % gname
        if not isinstance(members, list) or not all(isinstance(m, str) for m in members):
            raise PolicyRejected(path, "must be a list of strings")
        if not members:
            raise PolicyRejected(path, "group is empty (fail-closed: an empty "
                                 "group can never be referenced usefully)")
        clean: List[str] = []
        for i, m in enumerate(members):
            mp = "%s[%d]" % (path, i)
            if not m or not isinstance(m, str):
                raise PolicyRejected(mp, "group member must be a non-empty string")
            if m.startswith("group:") or m in groups_raw:
                raise PolicyRejected(
                    mp, "group member %r references another group; groups "
                    "must stay flat (no nested groups, S9)" % m)
            if m.startswith("tag:") or m.startswith("autogroup:"):
                raise PolicyRejected(
                    mp, "group member %r is invalid: groups hold users/emails "
                    "and device name patterns, not tags or autogroups" % m)
            if "@" in m and not m.startswith("*"):
                if not _EMAIL_RE.match(m):
                    raise PolicyRejected(mp, "invalid email member %r" % m)
            clean.append(m)
        groups[gname] = clean
    doc["groups"] = groups

    # -- hosts / ipsets ------------------------------------------------------
    hosts_raw = doc.get("hosts") or {}
    if not isinstance(hosts_raw, dict):
        raise PolicyRejected("hosts", "must be an object")
    hosts: Dict[str, str] = {}
    for alias, val in hosts_raw.items():
        path = "hosts.%s" % alias
        if not _HOST_RE.match(alias):
            raise PolicyRejected(path, "invalid host alias (lowercase letters, "
                                 "digits, dashes)")
        if isinstance(val, dict):
            val = val.get("cidr")
        if not isinstance(val, str) or not _looks_ip_or_cidr(val):
            raise PolicyRejected(path, "host value %r is not an IP or CIDR" % (val,))
        hosts[alias] = val
    doc["hosts"] = hosts

    ipsets_raw = doc.get("ipsets") or {}
    if not isinstance(ipsets_raw, dict):
        raise PolicyRejected("ipsets", "must be an object")
    ipsets: Dict[str, List[str]] = {}
    for name, members in ipsets_raw.items():
        path = "ipsets.%s" % name
        plain = name[len("ipset:"):] if name.startswith("ipset:") else name
        if not isinstance(members, list) or not members:
            raise PolicyRejected(path, "must be a non-empty list of IP/CIDR strings")
        vals: List[str] = []
        for i, m in enumerate(members):
            if not isinstance(m, str) or m.startswith("ipset:"):
                raise PolicyRejected("%s[%d]" % (path, i),
                                     "ipset members must be IP/CIDR literals "
                                     "(no nested ipsets)")
            if not _looks_ip_or_cidr(m):
                raise PolicyRejected("%s[%d]" % (path, i), "invalid IP/CIDR %r" % m)
            vals.append(m)
        ipsets[plain] = vals
    doc["ipsets"] = ipsets

    # -- tagOwners -----------------------------------------------------------
    tag_owners_raw = doc.get("tagOwners") or {}
    if not isinstance(tag_owners_raw, dict):
        raise PolicyRejected("tagOwners", "must be an object")
    tag_owners: Dict[str, List[str]] = {}
    defined_tags: Set[str] = set()
    for key, owners in tag_owners_raw.items():
        path = "tagOwners.%s" % key
        tag = _tag_key(key, path)
        defined_tags.add(tag)
        if not isinstance(owners, list) or not owners:
            raise PolicyRejected(path, "tagOwners entries must be a non-empty list")
        for i, owner in enumerate(owners):
            op = "%s[%d]" % (path, i)
            if not isinstance(owner, str) or not owner:
                raise PolicyRejected(op, "owner must be a non-empty string")
            if owner.startswith("group:"):
                # valid ONLY if the group is defined; a defined group must
                # not fall through to the email branch (R2.4 fix: minting
                # gate needs group: owners to parse at all)
                if owner[len("group:"):] not in groups:
                    raise PolicyRejected(op, "%s not defined in groups"
                                         % owner)
            elif owner.startswith("tag:"):
                _tag_key(owner, op)      # ownership hierarchy allowed (S16)
            elif owner.startswith("autogroup:"):
                if owner[len("autogroup:"):] not in ("member", "owner", "admin"):
                    raise PolicyRejected(op, "unsupported autogroup owner %r" % owner)
            elif "@" not in owner:
                raise PolicyRejected(op, "owner %r must be an email, group:, "
                                     "tag: or autogroup:" % owner)
        tag_owners[tag] = list(owners)
    doc["tagOwners"] = tag_owners

    # -- nodeAttrs / autoApprovers / ssh (parse; enforcement is R2.6+/R5) ----
    node_attrs = doc.get("nodeAttrs") or []
    if not isinstance(node_attrs, list):
        raise PolicyRejected("nodeAttrs", "must be a list")
    for i, entry in enumerate(node_attrs):
        path = "nodeAttrs[%d]" % i
        if not isinstance(entry, dict):
            raise PolicyRejected(path, "must be an object")
        targets = entry.get("target") or []
        attrs = entry.get("attr") or []
        if not isinstance(targets, list) or not targets:
            raise PolicyRejected(path + ".target", "must be a non-empty list of tags")
        for j, t in enumerate(targets):
            parse_selector(t, "%s.target[%d]" % (path, j), groups, hosts, ipsets, True)
            if not (isinstance(t, str) and t.startswith("tag:")):
                raise PolicyRejected("%s.target[%d]" % (path, j),
                                     "nodeAttrs targets must be tag selectors")
        if not isinstance(attrs, list) or not all(isinstance(a, str) for a in attrs) or not attrs:
            raise PolicyRejected(path + ".attr", "must be a non-empty list of strings")
        for a in attrs:
            if a not in _NODE_ATTRS:
                raise PolicyRejected(path + ".attr", "unknown nodeAttr %r (valid: %s)"
                                     % (a, ", ".join(sorted(_NODE_ATTRS))))
    auto_appr = doc.get("autoApprovers") or {}
    if not isinstance(auto_appr, dict):
        raise PolicyRejected("autoApprovers", "must be an object")
    for k in auto_appr:
        if k not in ("routes", "exitNode"):
            raise PolicyRejected("autoApprovers",
                                 "unknown key %r (valid: routes, exitNode)" % k)
    routes = auto_appr.get("routes") or {}
    if not isinstance(routes, dict):
        raise PolicyRejected("autoApprovers.routes", "must be an object")
    for cidr, targets in routes.items():
        if not _looks_ip_or_cidr(cidr) or "/" not in cidr:
            raise PolicyRejected("autoApprovers.routes.%s" % cidr, "key must be a CIDR")
        if not isinstance(targets, list) or not targets:
            raise PolicyRejected("autoApprovers.routes.%s" % cidr,
                                 "must be a non-empty list of targets")
    exit_node = auto_appr.get("exitNode") or []
    if not isinstance(exit_node, list):
        raise PolicyRejected("autoApprovers.exitNode", "must be a list")
    # S3-A: compile the offering selectors now (fail-closed on bad entries);
    # PolicyEngine.may_offer_exit consumes them. autogroup:internet is NOT
    # valid here — it is a usage dst, not a device selector.
    exit_offer_selectors: List[Selector] = []
    for i, raw in enumerate(exit_node):
        exit_offer_selectors.append(
            parse_selector(raw, "autoApprovers.exitNode[%d]" % i,
                           groups, hosts, ipsets, True))
    ssh = doc.get("ssh") or []
    if not isinstance(ssh, list) or not all(isinstance(e, dict) for e in ssh):
        raise PolicyRejected("ssh", "must be a list of objects")
    ssh_tests = doc.get("sshTests") or []
    if not isinstance(ssh_tests, list):
        raise PolicyRejected("sshTests", "must be a list")

    # -- rule flavor -----------------------------------------------------------
    has_grants = "grants" in doc
    has_acls = "acls" in doc
    if has_grants and has_acls:
        raise PolicyRejected("document",
                             "'grants' and 'acls' are mutually exclusive; pick one flavor")
    if not has_grants and not has_acls:
        raise PolicyRejected("document",
                             "a v3 policy needs a non-empty 'grants' or compat 'acls' section")

    ctx = {"groups": groups, "hosts": hosts, "ipsets": ipsets}
    rules: List[CompiledRule] = []
    if has_grants:
        mode = "grants"
        grants = doc["grants"]
        if not isinstance(grants, list):
            raise PolicyRejected("grants", "must be a list")
        # an empty grants list is a legal explicit deny-all policy
        if len(grants) > MAX_GRANTS:
            raise PolicyRejected("grants", "too many grants (> %d)" % MAX_GRANTS)
        for i, g in enumerate(grants):
            dl.check("grants")
            path = "grants[%d]" % i
            if not isinstance(g, dict):
                raise PolicyRejected(path, "grant must be an object")
            for key in g:
                if key == "action":
                    raise PolicyRejected(path,
                                         "grants have no 'action' field — v3 is "
                                         "deny-by-default allow-only (S10)")
                if key == "app":
                    raise PolicyRejected(path,
                                         "'app' capability grants are out of scope "
                                         "for v3 (design §8.5)")
                if key not in ("src", "dst", "ip", "srcPosture", "via"):
                    raise PolicyRejected(path, "unknown grant field %r "
                                         "(valid: src, dst, ip, srcPosture, via)" % key)
            if "ip" not in g:
                raise PolicyRejected(path, "'ip' is required — ports/protocols "
                                     "must be explicit in v3")
            src = _validate_selector_lists(g.get("src"), path + ".src", ctx, True, defined_tags)
            dst = _validate_selector_lists(g.get("dst"), path + ".dst", ctx, True,
                                           defined_tags, allow_internet=True)
            if any(d.kind == "internet" for d in dst) and len(dst) != 1:
                raise PolicyRejected(
                    path + ".dst",
                    "an exit-node grant's dst must be exactly "
                    "['autogroup:internet'] — exit access is dst-only and "
                    "cannot name mesh destinations in the same grant")
            ip = g["ip"]
            if isinstance(ip, str):
                ip = [ip]
            if not isinstance(ip, list) or not ip:
                raise PolicyRejected(path + ".ip", "must be a non-empty array")
            ports = parse_ip_list(ip, path + ".ip")
            note = ""
            for opt in ("srcPosture", "via"):
                val = g.get(opt)
                if val is not None:
                    if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                        raise PolicyRejected(path + "." + opt, "must be a list of strings")
                    note = "%s declared but not enforced in v3 (reserved)" % opt
            rules.append(CompiledRule(src, dst, ports, "allow", path, note))
    else:
        mode = "ordered"
        acls = doc["acls"]
        if not isinstance(acls, list):
            raise PolicyRejected("acls", "must be a list")
        if len(acls) > MAX_GRANTS:
            raise PolicyRejected("acls", "too many rules (> %d)" % MAX_GRANTS)
        for i, r in enumerate(acls):
            dl.check("acls")
            path = "acls[%d]" % i
            if not isinstance(r, dict):
                raise PolicyRejected(path, "rule must be an object")
            action = r.get("action", "accept")
            if action == "deny":
                raise PolicyRejected(
                    path + ".action",
                    "the verb 'deny' is not an ACL action in v3 — grants are "
                    "allow-only (S10); the compat 'acls' flavor uses 'drop'")
            if action not in ("accept", "drop"):
                raise PolicyRejected(path + ".action",
                                     "unknown action %r (valid: accept, drop)" % action)
            src = _validate_selector_lists(r.get("src", "*"), path + ".src", ctx,
                                           False, defined_tags)
            dst = _validate_selector_lists(r.get("dst", "*"), path + ".dst", ctx,
                                           False, defined_tags)
            ports_spec = r.get("ports")
            if ports_spec is None:
                ports = PortSpec(("tcp", "udp"), ((1, 65535),))
            else:
                if isinstance(ports_spec, str):
                    ports_spec = [ports_spec]
                if not isinstance(ports_spec, list) or not ports_spec:
                    raise PolicyRejected(path + ".ports", "must be a non-empty array")
                ports = parse_ip_list(ports_spec, path + ".ports")
            rules.append(CompiledRule(src, dst, ports,
                                      "allow" if action == "accept" else "drop", path))

    if len(rules) * max(1, len(groups)) > MAX_SELECTORS:
        raise PolicyRejected("document", "policy expansion exceeds %d selector "
                             "units" % MAX_SELECTORS)

    engine = PolicyEngine(doc, mode, policy_hash_of(doc), raw_text, comments,
                          devices, source_path)
    engine.rules = rules
    engine.exit_offer_selectors = exit_offer_selectors
    # R5.1: ssh rules compile (and REFUSE check-mode / over-ceiling maxTTL)
    # at load time — a file that compiles is a file the issuer can honour.
    engine.ssh_rules = compile_ssh_rules(ssh, ctx, defined_tags)

    # -- tests block -----------------------------------------------------------
    tests = doc.get("tests") or []
    if not isinstance(tests, list):
        raise PolicyRejected("tests", "must be a list")
    if len(tests) > MAX_TESTS:
        raise PolicyRejected("tests", "too many assertions (> %d)" % MAX_TESTS)
    run_policy_tests(engine, tests, dl)
    if ssh_tests:
        # R5.1: sshTests are enforced at compile time, same fail-closed
        # contract as tests (a failing assertion rejects the whole file).
        run_ssh_tests(engine, ssh_tests, dl)
    return engine


def _parse_test_target(raw: Any, path: str) -> Tuple[str, Optional[int]]:
    if not isinstance(raw, str) or not raw:
        raise PolicyRejected(path, "test target must be a non-empty string")
    head, sep, tail = raw.rpartition(":")
    if sep and tail.isdigit():
        return head, int(tail)
    return raw, None


def run_policy_tests(engine: PolicyEngine, tests: List[Any],
                     dl: Optional[_Deadline] = None) -> None:
    """In-process evaluator: any failing assertion rejects the whole file (S9)."""
    for i, t in enumerate(tests):
        if dl:
            dl.check("tests")
        path = "tests[%d]" % i
        if not isinstance(t, dict):
            raise PolicyRejected(path, "test must be an object")
        src = t.get("src")
        proto = t.get("proto")
        fmt = t.get("allow")
        if fmt is not None:
            # QA-P shape: {src, dst, allow, port?, proto?}
            if not isinstance(fmt, bool):
                raise PolicyRejected(path + ".allow", "must be a boolean")
            dst = t.get("dst")
            if not isinstance(dst, str) or not dst:
                raise PolicyRejected(path + ".dst", "must be a non-empty string")
            port = t.get("port")
            if port is not None and (isinstance(port, bool) or not isinstance(port, int)):
                raise PolicyRejected(path + ".port", "must be an integer")
            _assert_test(engine, path, str(src), dst, port,
                         proto, fmt)
            continue
        if proto is not None and not isinstance(proto, str):
            raise PolicyRejected(path + ".proto", "must be a string (tcp/udp)")
        accepts = t.get("accept") or []
        denies = t.get("deny") or []
        if not isinstance(accepts, list) or not isinstance(denies, list):
            raise PolicyRejected(path, "accept/deny must be lists")
        if not accepts and not denies and "src" not in t:
            raise PolicyRejected(path, "test entry has neither allow-form nor "
                                 "accept/deny lists")
        for kind, expect in ((accepts, True), (denies, False)):
            for j, target in enumerate(kind):
                dst, port = _parse_test_target(
                    target, "%s.%s[%d]" % (path, "accept" if expect else "deny", j))
                _assert_test(engine, "%s.%s[%d]" % (path, "accept" if expect else "deny", j),
                             str(src), dst, port, proto, expect)


def _assert_test(engine: PolicyEngine, path: str, src: str, dst: str,
                 port: Optional[int], proto: Optional[str], expect: bool) -> None:
    got = engine.check(src, dst, port, proto)
    if bool(expect) != got.allowed:
        raise PolicyRejected(
            path, "policy test failed: %s -> %s port=%s proto=%s expected %s, "
            "got %s (%s)" % (src, dst, port, proto or "*",
                             "accept" if expect else "deny",
                             "accept" if got.allowed else "deny", got.reason))


# --------------------------------------------------------------------------
# Legacy migration shim ({groups, rules, isolate} -> v3 grants)
# --------------------------------------------------------------------------

def _is_legacy_doc(doc: Dict[str, Any]) -> bool:
    if doc.get("version"):
        return False
    return any(k in doc for k in ("rules", "isolate", "groups"))


def migrate_legacy(doc: Dict[str, Any],
                   device_names: Optional[Sequence[str]] = None,
                   legacy_engine: Any = None) -> Dict[str, Any]:
    """Translate a legacy acls.json document into an allow-only v3 grants doc.

    The oracle for pair visibility is the legacy document evaluator
    (:class:`_LegacyOracle`, a faithful in-memory mirror of
    :class:`shomescale_store_acls.AclEngine` load-time normalization) so the
    migration cannot drift from the semantics it replaces; equivalence with
    the old engine on the 10-node fixture is asserted separately
    (test_acl04 + tests/test_policy_v3.py).

    Because v3 is allow-only, each isolation pair becomes "everything except
    across the pair": for the concrete device universe we emit complementary
    grants over the non-isolated sets, plus a ``tests`` block proving both
    directions of every isolation edge fail.

    Grants are emitted as the DIRECTED allow matrix of the legacy engine, so
    ``is_allowed()`` keeps one-direction semantics identical to the old
    engine while ``filter_peers()`` (which requires both directions, P2-6)
    yields byte-identical visibility. Sources whose directed set is empty
    simply appear in no grant (deny-by-default).
    """
    if device_names is None:
        mentioned: Set[str] = set()
        for members in (doc.get("groups") or {}).values():
            for m in members if isinstance(members, list) else []:
                if isinstance(m, str) and not re.search(r"[*?\[\]]", m):
                    mentioned.add(m)
        for rule in doc.get("rules") or []:
            for key in ("from", "to"):
                v = rule.get(key)
                if isinstance(v, str) and v not in (doc.get("groups") or {}) \
                        and v != "*" and not re.search(r"[*?\[\]]", v):
                    mentioned.add(v)
        if any(re.search(r"[*?\[\]]", m)
               for members in (doc.get("groups") or {}).values()
               if isinstance(members, list) for m in members
               if isinstance(m, str)):
            raise PolicyRejected(
                "document", "legacy migration of glob group members requires "
                "an explicit device_names universe (globs cannot be "
                "complemented exactly)")
        device_names = sorted(mentioned)

    universe = sorted({str(n) for n in device_names if n})
    if legacy_engine is None:
        legacy_engine = _LegacyOracle(doc)
    groups = {k: list(v) for k, v in (doc.get("groups") or {}).items() if v}
    grants: List[Dict[str, Any]] = []
    tests: List[Dict[str, Any]] = []
    visible: Dict[str, List[str]] = {}
    for src in universe:
        # directed allow set (self included when legacy allows it), so the
        # compiled grants reproduce the legacy one-direction matrix exactly
        visible[src] = sorted(dst for dst in universe
                              if legacy_engine.pair_allowed(src, dst))

    # complementary grants: src -> all devices it may actually send to.
    # Sources sharing an identical allow set are collapsed into one grant.
    by_dst: Dict[Tuple[str, ...], List[str]] = {}
    for src, vis in visible.items():
        if not vis:
            continue      # deny-all for this src: absence is the grant
        by_dst.setdefault(tuple(vis), []).append(src)
    for dst_set, srcs in sorted(by_dst.items()):
        grants.append({"src": sorted(srcs), "dst": sorted(dst_set), "ip": ["*"]})

    # tests block: every isolation edge must fail in both directions
    for iso in doc.get("isolate") or []:
        ga, gb = iso.get("group_a"), iso.get("group_b")
        for x in universe:
            if not _legacy_member(legacy_engine, ga, x):
                continue
            for y in universe:
                if not _legacy_member(legacy_engine, gb, y):
                    continue
                tests.append({"src": x, "dst": y, "allow": False})
                tests.append({"src": y, "dst": x, "allow": False})
    for rule in doc.get("rules") or []:
        if rule.get("action") == "deny":
            a, b = rule.get("from"), rule.get("to")
            for x in universe:
                if _legacy_member(legacy_engine, a, x):
                    for y in universe:
                        if _legacy_member(legacy_engine, b, y) and x != y:
                            tests.append({"src": x, "dst": y, "allow": False})

    out: Dict[str, Any] = {"version": 3, "grants": grants}
    if groups:
        out["groups"] = groups
    if tests:
        out["tests"] = tests
    return out


def _legacy_member(engine: Any, spec: Any, name: str) -> bool:
    if spec is None:
        return True
    groups = getattr(engine, "groups", {})
    if isinstance(spec, str) and spec in groups:
        return any(fnmatch.fnmatchcase(name, p) for p in groups[spec])
    if isinstance(spec, list):
        return any(fnmatch.fnmatchcase(name, p) for p in spec)
    return fnmatch.fnmatchcase(name, str(spec))


class _LegacyOracle:
    """First-match + isolation evaluation of a legacy doc *without* touching disk.

    Mirrors :class:`shomescale_store_acls.AclEngine` load-time normalization
    exactly (deny rules -> symmetric isolation; empty rules -> wildcard allow)
    so migration can run against in-memory documents.
    """

    def __init__(self, doc: Dict[str, Any]):
        self.groups: Dict[str, List[str]] = dict(doc.get("groups") or {})
        self.rules: List[Dict[str, Any]] = [dict(r) for r in (doc.get("rules") or [])]
        self.isolation_pairs: List[Dict[str, Any]] = [dict(i) for i in (doc.get("isolate") or [])]
        if not self.rules:
            self.rules = [{"from": "*", "to": "*", "action": "allow"}]
        else:
            seen: Set[Tuple[str, str]] = set()
            for rule in list(self.rules):
                if rule.get("action") == "deny":
                    a, b = rule.get("from", "*"), rule.get("to", "*")
                    lo, hi = sorted((str(a), str(b)))
                    pair = (lo, hi)
                    if pair not in seen:
                        seen.add(pair)
                        self.isolation_pairs.append({"group_a": a, "group_b": b})
            self.rules = [r for r in self.rules if r.get("action") != "deny"]
            if not self.rules:
                self.rules = [{"from": "*", "to": "*", "action": "allow"}]

    # AclEngine duck-type used by _legacy_member:
    def _match(self, pattern: str, name: Optional[str]) -> bool:
        if pattern == "*":
            return True
        if name is None:
            return False
        return fnmatch.fnmatch(name, pattern)

    def _peers_in_set(self, spec: Any, name: Optional[str]) -> bool:
        if isinstance(spec, str) and spec in self.groups:
            return any(self._match(p, name) for p in self.groups[spec])
        if isinstance(spec, list):
            return any(self._match(p, name) for p in spec)
        if isinstance(spec, str):
            return self._match(spec, name)
        return False

    def _is_isolated(self, src: Optional[str], dst: Optional[str]) -> bool:
        for iso in self.isolation_pairs:
            a = iso.get("group_a", "*")
            b = iso.get("group_b", "*")
            src_a = self._in_group(a, src)
            src_b = self._in_group(b, src)
            dst_a = self._in_group(a, dst)
            dst_b = self._in_group(b, dst)
            if (src_a and dst_b) or (src_b and dst_a):
                return True
        return False

    def _in_group(self, group_name: Any, name: Optional[str]) -> bool:
        if name is None:
            return False
        if group_name == "*":
            return True
        patterns = self.groups.get(str(group_name), [str(group_name)])
        return any(self._match(p, name) for p in patterns)

    def pair_allowed(self, src: str, dst: str) -> bool:
        if self._is_isolated(src, dst):
            return False
        for rule in self.rules:
            if (self._peers_in_set(rule.get("from", "*"), src)
                    and self._peers_in_set(rule.get("to", "*"), dst)):
                return rule.get("action", "allow") == "allow"
        return False     # legacy on the train: no-match denies


# --------------------------------------------------------------------------
# Entry points
# --------------------------------------------------------------------------

def _looks_like_path(s: str) -> bool:
    """A path is anything that isn't inline policy text (no leading '{')."""
    stripped = s.strip()
    if stripped.startswith("{"):
        return False
    return os.path.sep in s or s.endswith(".json") or s.endswith(".hujson")


def _load_text(path_or_text: Any) -> Tuple[str, str]:
    """Return ``(text, source_path)``; enforce the 1 MiB cap."""
    if isinstance(path_or_text, (bytes, bytearray)):
        path_or_text = path_or_text.decode("utf-8")
    if len(path_or_text) > MAX_POLICY_BYTES:
        raise PolicyRejected("document", "policy exceeds %d byte cap"
                             % MAX_POLICY_BYTES)
    if _looks_like_path(path_or_text):
        path = str(path_or_text)
        if os.path.exists(path):
            size = os.path.getsize(path)
            if size > MAX_POLICY_BYTES:
                raise PolicyRejected(path, "policy file is %d bytes; cap is %d"
                                     % (size, MAX_POLICY_BYTES))
            with open(path, "r", encoding="utf-8") as f:
                return f.read(), path
        raise PolicyRejected(path, "policy file not found")
    return str(path_or_text), ""


def parse_policy_file(path: Any) -> Tuple[Dict[str, Any], str, List[str], str]:
    text, source_path = _load_text(path)
    json_text, comments = strip_hujson(text)
    try:
        doc = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise PolicyRejected("document",
                             "invalid JSON after comment stripping: %s" % exc) from exc
    if not isinstance(doc, dict):
        raise PolicyRejected("document", "top level must be a JSON object")
    return doc, text, comments, source_path


def compile_policy(path: Any, devices: Optional[Sequence[Any]] = None,
                   device_names: Optional[Sequence[str]] = None,
                   budget: Optional[float] = None) -> PolicyEngine:
    """Compile a policy file (v3 or legacy) into a :class:`PolicyEngine`.

    Pure function: no global state, no disk writes. Raises
    :class:`PolicyRejected` on any validation/test failure; the caller
    (typically :class:`PolicyManager`) is responsible for last-good retention
    and the ``policy_rejected`` audit event.
    """
    try:
        doc, text, comments, source_path = parse_policy_file(path)
        if _is_legacy_doc(doc):
            doc = migrate_legacy(doc, device_names=device_names)
            return _compile_validated(doc, text, comments, devices, source_path, budget)
        return _compile_validated(doc, text, comments, devices, source_path, budget)
    except PolicyRejected as exc:
        name = ""
        if isinstance(path, str) and _looks_like_path(path) and os.path.exists(path):
            name = os.path.basename(path)   # parse may have failed before source_path bound
        if name and name not in str(exc):
            raise PolicyRejected.with_source(exc, name) from exc
        raise
    except TimeoutError as exc:       # hard SIGALRM budget
        raise PolicyRejected("document",
                             "compile budget exceeded (%.1fs hard timeout)"
                             % (COMPILE_BUDGET_S if budget is None else budget)) from exc


def _compile_validated(doc: Dict[str, Any], text: str, comments: List[str],
                       devices: Optional[Sequence[Any]], source_path: str,
                       budget: Optional[float]) -> PolicyEngine:
    version = doc.get("version", 3)
    if version != 3:
        raise PolicyRejected("version", "unsupported policy version %r "
                             "(v3 only)" % (version,))
    return validate_and_compile(copy.deepcopy(doc), raw_text=text, comments=comments,
                                devices=devices, source_path=source_path,
                                budget=budget)


# --------------------------------------------------------------------------
# PolicyManager: last-good retention + audit events (server-facing surface)
# --------------------------------------------------------------------------

AuditSink = Callable[[str, Dict[str, Any]], None]


class PolicyManager:
    """Owns the serving policy: apply-if-valid, keep-last-good otherwise.

    ``audit`` receives ``("policy_applied" | "policy_rejected", details)``;
    wire it to the store's audit surface (upgraded to the R2.7 hash chain
    unchanged — event names and fields are the contract).
    """

    def __init__(self, path: Any, devices: Optional[Sequence[Any]] = None,
                 audit: Optional[AuditSink] = None,
                 devices_fn: Optional[Callable[[], Sequence[Any]]] = None):
        self.path = path
        self._devices = list(devices or [])
        self._devices_fn = devices_fn
        self._audit = audit
        self.engine: Optional[PolicyEngine] = None
        self.last_error: Optional[str] = None

    def _devices_now(self) -> List[Any]:
        if self._devices_fn is not None:
            return list(self._devices_fn())
        return list(self._devices)

    def _emit(self, event: str, details: Dict[str, Any]) -> None:
        if self._audit is not None:
            try:
                self._audit(event, details)
            except Exception:      # audit must never break the data path
                logger.exception("audit sink failed for %s", event)
        logger.info("policy event %s: %s", event, details)

    def apply(self, path: Any = None) -> PolicyEngine:
        """Validate+compile ``path`` (default: configured path).

        On success the new engine is swapped in atomically. On any failure
        the previous engine keeps serving and ``policy_rejected`` names the
        precise failing path.
        """
        target = path if path is not None else self.path
        try:
            engine = compile_policy(target, devices=self._devices_now())
        except PolicyRejected as exc:
            self.last_error = str(exc)
            self._emit("policy_rejected", {
                "path": str(target),
                "error": str(exc),
                "error_path": exc.path,
                "serving_hash": self.engine.policy_hash if self.engine else None,
            })
            raise
        self.engine = engine
        self.last_error = None
        self._emit("policy_applied", {
            "path": str(target),
            "policy_hash": engine.policy_hash,
            "grants": len(engine.rules),
        })
        return engine

    def current(self) -> Optional[PolicyEngine]:
        return self.engine


def persist_policy_atomic(path: str, text: str) -> None:
    """Versioned immutable save: tmp + fsync + rename (repo peers.json pattern)."""
    if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
        raise PolicyRejected(path, "policy exceeds %d byte cap" % MAX_POLICY_BYTES)
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    dirfd = os.open(os.path.dirname(os.path.abspath(path)) or ".", os.O_RDONLY)
    try:
        os.fsync(dirfd)
    finally:
        os.close(dirfd)


# --------------------------------------------------------------------------
# CLI: python3 shomescale_policy.py policy.json  -> validate + summary
# --------------------------------------------------------------------------

def _main(argv: List[str]) -> int:
    import sys
    if len(argv) != 2 or argv[1] in ("-h", "--help"):
        print("usage: python3 shomescale_policy.py POLICY.json")
        print("       validates a policy file (v3 or legacy) without touching"
              " the running server")
        return 2
    try:
        engine = compile_policy(argv[1])
    except PolicyRejected as exc:
        print("REJECTED %s" % exc, file=sys.stderr)
        return 1
    print("OK policy_hash=%s mode=%s rules=%d" % (engine.policy_hash,
                                                  engine.mode, len(engine.rules)))
    summary = engine.get_rules_summary()
    if summary:
        print(summary)
    return 0


if __name__ == "__main__":
    import sys
    raise SystemExit(_main(sys.argv))
