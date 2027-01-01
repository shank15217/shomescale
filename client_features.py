"""shomescale client: effective feature set (design §7.1, R11-Q3 schema).

One ``features.json`` lives next to the client config. Everything is OFF by
default: with the defaults, the client's dataplane behaviour is byte-identical
to the pre-S1 code — the route manager never runs, no routes are programmed,
no sysctl is touched. A node only applies what it is granted, and every daemon
start logs the effective feature set (the single most useful line in a support
bundle).

Schema (all keys optional; unknown TOP-LEVEL keys are kept and passed through
for forward-compat, but each one now produces a WARNING naming the key, so a
typo of a shipped feature — ``nat_travrsal`` — is visible in ``shomescale
diag`` instead of silently producing an all-off node)::

    {"route_manager": false, "subnet_routing": false, "nat_traversal": false,
     "relay": false, "ha_epochs": false,
     "port_mapping": {"enabled": false, "upnp": false, "gateway": null},
     "port_spray": {"enabled": false, "budget": 128, "rate_pps": 10,
                    "max_peers": 8},
     "exit": {"enabled": false, "allow_peers": [], "kill_switch": true,
              "require_ipv6_route": true, "dns_through_exit": false,
              "armed_revert_seconds": 180}}

R11-Q3 (audit t_5afb1831 §3.3): every KNOWN leaf is type- and range-checked
by :func:`validate_features` before the daemon ever reads it. A mistyped
value — ``{"nat_traversal": "no"}`` (a truthy string!) — no longer
half-enables the feature: it falls back to the schema default (off) and the
warning is logged at WARNING level so it lands in the daemon log and in
``shomescale diag``. Out-of-range spray bounds are clamped to the same
hard limits ``client_path.spray_config`` enforces at the use site, with a
warning; the effective string is rendered FROM THE VALIDATED SCHEMA
(:class:`EffectiveFeatures`), so what is reported is what runs.
"""

import copy
import json
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

logger = logging.getLogger("shomescale-features")

DEFAULT_FEATURES: Dict[str, Any] = {
    "route_manager": False,
    "subnet_routing": False,
    "nat_traversal": False,
    "relay": False,
    "ha_epochs": False,
    # D8b (R1 parity audit row D8): birthday-attack port spraying for peers
    # whose mapping VARIES. OFF by default; every knob is a bound, clamped
    # hard in client_path.spray_config() (budget <= 512 packets/attempt,
    # pacing <= 20 pps, concurrency <= 16 peers) — a features.json typo
    # cannot turn the node into a port scanner. R11-Q3: the SAME bounds are
    # now also validated at load time (clamp + warning), so the operator's
    # file is never silently wrong about what will actually be used.
    "port_spray": {
        "enabled": False,
        "budget": 128,
        "rate_pps": 10,
        "max_peers": 8,
    },
    # S4c (R1 D7): router port mapping for the WireGuard listen port.
    # OFF by default on purpose — enabling NAT-PMP/UPnP on the router
    # "can allow in and forward all traffic". upnp is a second gate
    # inside an already-enabled port_mapping block.
    "port_mapping": {
        "enabled": False,
        "upnp": False,
        "gateway": None,       # explicit "host[:port]"; None = default GW
    },
    "exit": {
        "enabled": False,
        "allow_peers": [],
        "kill_switch": True,
        "require_ipv6_route": True,
        # S3-D policy: DNS default keeps the bypass (the exit does NOT
        # see queries); flipping this is documented as "the exit node now
        # sees your queries".
        "dns_through_exit": False,
        # §7.2 armed-revert countdown wrapping every apply (0 = unguarded).
        "armed_revert_seconds": 180,
    },
}

# ---------------------------------------------------------------------------
# Schema (R11-Q3). Leaf kinds:
#   "bool"        strict bool — a truthy STRING is an error, not an enable
#   ("int", lo,hi) int (not bool), clamped into [lo, hi] with a warning
#   "gateway"     None or non-empty string
#   "peerlist"    list of strings (all-or-default; never per-item guessing)
# ---------------------------------------------------------------------------
_SCHEMA: Dict[str, Any] = {
    "route_manager": "bool",
    "subnet_routing": "bool",
    "nat_traversal": "bool",
    "relay": "bool",
    "ha_epochs": "bool",
    "port_spray": {
        "enabled": "bool",
        "budget": ("int", 1, 512),
        "rate_pps": ("int", 1, 20),
        "max_peers": ("int", 1, 16),
    },
    "port_mapping": {
        "enabled": "bool",
        "upnp": "bool",
        "gateway": "gateway",
    },
    "exit": {
        "enabled": "bool",
        "allow_peers": "peerlist",
        "kill_switch": "bool",
        "require_ipv6_route": "bool",
        "dns_through_exit": "bool",
        "armed_revert_seconds": ("int", 0, 86400),
    },
}


def _coerce(kind: Any, value: Any, key: str,
            warnings: List[str], default: Any) -> Any:
    """Validate/normalise one known leaf; never guess a mistyped value on."""
    if kind == "bool":
        if isinstance(value, bool):
            return value
        warnings.append(
            "feature %s: expected true/false, got %r (%s); using default %s"
            % (key, value, type(value).__name__,
               str(default).lower()))
        return default
    if isinstance(kind, tuple) and kind[0] == "int":
        _, lo, hi = kind
        if isinstance(value, bool) or not isinstance(value, int):
            warnings.append(
                "feature %s: expected an integer, got %r (%s); using "
                "default %r" % (key, value, type(value).__name__, default))
            return default
        if value < lo or value > hi:
            clamped = max(lo, min(hi, value))
            warnings.append(
                "feature %s: %r is out of the supported range [%d, %d]; "
                "clamped to %d (same bound the engine enforces)"
                % (key, value, lo, hi, clamped))
            return clamped
        return value
    if kind == "gateway":
        if value is None or (isinstance(value, str) and value.strip()):
            return value
        warnings.append("feature %s: gateway must be null or a non-empty "
                        "string, got %r; using default null" % (key, value))
        return None
    if kind == "peerlist":
        if isinstance(value, list) and all(isinstance(v, str) and v
                                           for v in value):
            return list(value)
        warnings.append("feature %s: expected a list of peer-name strings, "
                        "got %r; using default %r"
                        % (key, value, default))
        return copy.deepcopy(default)
    # Unreachable for schema-authored kinds; fail safe to the default.
    warnings.append("feature %s: unknown schema kind %r; using default %r"
                    % (key, kind, default))
    return copy.deepcopy(default)


@dataclass
class EffectiveFeatures:
    """Validated, normalised feature set — the single source of truth.

    ``load_features`` builds one of these, the effective-set STRING is
    rendered from it (R11-Q3: what is reported is what runs), and the
    daemon-facing plain dict comes from :meth:`to_dict` so existing
    ``features.get(...)`` read sites keep working unchanged.
    """
    route_manager: bool = False
    subnet_routing: bool = False
    nat_traversal: bool = False
    relay: bool = False
    ha_epochs: bool = False
    port_spray: Dict[str, Any] = field(
        default_factory=lambda: copy.deepcopy(DEFAULT_FEATURES["port_spray"]))
    port_mapping: Dict[str, Any] = field(
        default_factory=lambda: copy.deepcopy(DEFAULT_FEATURES["port_mapping"]))
    exit: Dict[str, Any] = field(
        default_factory=lambda: copy.deepcopy(DEFAULT_FEATURES["exit"]))
    # Forward-compat: unknown top-level keys, kept verbatim, warned about.
    unknown: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "route_manager": self.route_manager,
            "subnet_routing": self.subnet_routing,
            "nat_traversal": self.nat_traversal,
            "relay": self.relay,
            "ha_epochs": self.ha_epochs,
            "port_spray": copy.deepcopy(self.port_spray),
            "port_mapping": copy.deepcopy(self.port_mapping),
            "exit": copy.deepcopy(self.exit),
        }
        # unknown keys are disjoint from the schema by construction
        out.update(copy.deepcopy(self.unknown))
        return out

    def render(self, safe_mode: bool = False) -> str:
        """Compact, sorted, stable, COMMA-SAFE effective-set string.

        The string is a comma-separated contract (split(",")-sorted must
        equal itself); every token is produced from the validated schema,
        so a nested dict can never reach a repr branch again. In
        ``--safe-mode`` the exit feature is reported OFF regardless of
        config: safe mode refuses any change that touches the default route
        or ``ip_forward``, and the exit node is exactly such a change
        (design §7.1).
        """
        parts = [
            "route_manager=%s" % ("on" if self.route_manager else "off"),
            "subnet_routing=%s" % ("on" if self.subnet_routing else "off"),
            "nat_traversal=%s" % ("on" if self.nat_traversal else "off"),
            "relay=%s" % ("on" if self.relay else "off"),
            "ha_epochs=%s" % ("on" if self.ha_epochs else "off"),
            "exit=%s" % ("on" if (self.exit.get("enabled") and not safe_mode)
                         else "off"),
            "port_mapping=%s" % ("on"
                                 if self.port_mapping.get("enabled")
                                 else "off"),
            "port_mapping_upnp=%s" % ("on"
                                      if self.port_mapping.get("upnp")
                                      else "off"),
            "port_spray=%s" % ("on" if self.port_spray.get("enabled")
                               else "off"),
            "safe_mode=%d" % (1 if safe_mode else 0),
        ]
        for key in sorted(self.unknown):
            parts.append("%s=%s" % (key, _token(self.unknown[key])))
        return ",".join(sorted(parts))


def _token(value: Any) -> str:
    """Comma-safe scalar token for unknown pass-through keys."""
    if isinstance(value, bool):
        return "on" if value else "off"
    if value is None:
        return "null"
    s = json.dumps(value, sort_keys=True)
    return s.replace(",", ";").replace(" ", "")


def validate_features(doc: Any) -> Tuple[EffectiveFeatures, List[str]]:
    """Validate a raw features document against the schema.

    Returns ``(EffectiveFeatures, warnings)``. Every known leaf is
    type-checked (and int leaves range-clamped to the bounds the engine
    itself enforces); a violation falls back to the SCHEMA DEFAULT — never
    a guessed "on" — and produces a human-readable warning. Unknown
    top-level keys are kept for forward-compat but always warned about, so
    a typo of a shipped feature is visible instead of silently inert.
    """
    warnings: List[str] = []
    eff = EffectiveFeatures()
    if doc is None:
        doc = {}
    if not isinstance(doc, dict):
        warnings.append("features document is not a JSON object (%s); "
                        "using all-off defaults" % type(doc).__name__)
        return eff, warnings

    for key, spec in _SCHEMA.items():
        default = DEFAULT_FEATURES[key]
        if key not in doc:
            continue
        value = doc[key]
        if isinstance(spec, dict):
            if not isinstance(value, dict):
                warnings.append(
                    "feature %s: expected an object, got %r (%s); using "
                    "defaults for the whole block"
                    % (key, value, type(value).__name__))
                continue
            merged = copy.deepcopy(default)
            for sub, subval in value.items():
                if sub not in spec:
                    warnings.append(
                        "feature %s.%s: unknown sub-key (dropped; check "
                        "spelling)" % (key, sub))
                    continue
                merged[sub] = _coerce(spec[sub], subval, "%s.%s" % (key, sub),
                                      warnings, default.get(sub))
            setattr(eff, key, merged)
        else:
            setattr(eff, key,
                    _coerce(spec, value, key, warnings, default))

    for key in doc:
        if key not in _SCHEMA:
            warnings.append("unknown feature key %r (kept for "
                            "forward-compat; check spelling)" % key)
            eff.unknown[key] = doc[key]
    return eff, warnings


# Warnings from the most recent load_features() call — what `shomescale
# diag` prints so a mistyped operator file is visible without journal access.
_LAST_LOAD_WARNINGS: List[str] = []


def feature_warnings() -> List[str]:
    """Warnings produced by the most recent load_features() in this process."""
    return list(_LAST_LOAD_WARNINGS)


def load_features(path=None):
    """Load the effective feature dict, validated against the schema.

    A missing or corrupt file yields the all-off defaults — feature loading
    must never take the daemon down, and never guessing means never defaulting
    to *on*. Every validation warning is logged at WARNING level (daemon log,
    hence ``shomescale diag``) and recorded in :func:`feature_warnings`.
    """
    global _LAST_LOAD_WARNINGS
    loaded = None
    load_warning = None
    if path and os.path.exists(path):
        try:
            with open(path) as f:
                loaded = json.load(f)
            if not isinstance(loaded, dict):
                load_warning = ("features.json is not a JSON object (%s); "
                                "using defaults" % type(loaded).__name__)
                loaded = None
        except (json.JSONDecodeError, OSError) as e:
            logger.warning("Could not read features.json (%s); using "
                           "defaults", e)
            load_warning = ("could not read features.json (%s); using "
                            "defaults" % e)
            loaded = None
    eff, warnings = validate_features(loaded)
    if load_warning:
        warnings.insert(0, load_warning)
    _LAST_LOAD_WARNINGS = warnings
    for w in warnings:
        logger.warning("features.json: %s", w)
    return eff.to_dict()


def effective_feature_set(features=None, safe_mode=False):
    """Render the effective set as one compact, sorted, stable string.

    Rendered FROM THE VALIDATED SCHEMA (R11-Q3): input is re-validated
    (idempotent for already-loaded dicts), so a raw dict with a mistyped
    value renders as OFF with the operator's file fixed by the load-time
    warning — never as a half-enabled truthy string. Comma-safe by
    construction; see :meth:`EffectiveFeatures.render`.
    """
    eff, _ = validate_features(features)
    return eff.render(safe_mode=safe_mode)


def log_effective_features(logger_=None, features=None, safe_mode=False):
    msg = "Effective features: %s" % effective_feature_set(features, safe_mode)
    (logger_ or logger).info(msg)
    return msg
