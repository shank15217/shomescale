"""shomescale client: effective feature set (design §7.1).

One ``features.json`` lives next to the client config. Everything is OFF by
default: with the defaults, the client's dataplane behaviour is byte-identical
to the pre-S1 code — the route manager never runs, no routes are programmed,
no sysctl is touched. A node only applies what it is granted, and every daemon
start logs the effective feature set (the single most useful line in a support
bundle).

Schema (all keys optional, unknown keys are kept and passed through)::

    {"route_manager": false, "subnet_routing": false, "nat_traversal": false,
     "relay": false, "ha_epochs": false,
     "port_mapping": {"enabled": false, "upnp": false, "gateway": null},
     "exit": {"enabled": false, "allow_peers": [], "kill_switch": true,
              "require_ipv6_route": true}}
"""

import copy
import json
import logging
import os

logger = logging.getLogger("shomescale-features")

DEFAULT_FEATURES = {
    "route_manager": False,
    "subnet_routing": False,
    "nat_traversal": False,
    "relay": False,
    "ha_epochs": False,
    # D8b (R1 parity audit row D8): birthday-attack port spraying for peers
    # whose mapping VARIES. OFF by default; every knob is a bound, clamped
    # hard in client_path.spray_config() (budget <= 512 packets/attempt,
    # pacing <= 20 pps, concurrency <= 16 peers) — a features.json typo
    # cannot turn the node into a port scanner.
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


def _merge(base, override):
    """Recursively merge ``override`` onto ``base`` (returns a new dict)."""
    out = copy.deepcopy(base)
    for key, value in (override or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load_features(path=None):
    """Load the effective feature dict, filling defaults for anything absent.

    A missing or corrupt file yields the all-off defaults — feature loading
    must never take the daemon down, and never guessing means never defaulting
    to *on*.
    """
    features = copy.deepcopy(DEFAULT_FEATURES)
    if path and os.path.exists(path):
        try:
            with open(path) as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                features = _merge(features, loaded)
            else:
                logger.warning("features.json is not a JSON object; using defaults")
        except (json.JSONDecodeError, OSError) as e:
            logger.warning("Could not read features.json (%s); using defaults", e)
    return features


def effective_feature_set(features, safe_mode=False):
    """Render the effective set as one compact, sorted, stable string.

    In ``--safe-mode`` the exit feature is reported OFF regardless of config:
    safe mode refuses any change that touches the default route or
    ``ip_forward``, and the exit node is exactly such a change (design §7.1).
    """
    effective = _merge(DEFAULT_FEATURES, features or {})
    exit_cfg = dict(effective.get("exit") or {})
    if safe_mode:
        exit_cfg["enabled"] = False
        effective["exit"] = exit_cfg

    parts = []
    for key in sorted(effective):
        value = effective[key]
        if key == "exit":
            parts.append("exit=%s" % ("on" if exit_cfg.get("enabled") else "off"))
        elif key == "port_mapping":
            # comma-safe flattening (S4c): the string is a comma-separated
            # contract; the nested dict must never reach the %r branch.
            pm = value or {}
            parts.append("port_mapping=%s" %
                         ("on" if pm.get("enabled") else "off"))
            parts.append("port_mapping_upnp=%s" %
                         ("on" if pm.get("upnp") else "off"))
        elif key == "port_spray":
            # comma-safe flattening (D8b, same contract as port_mapping):
            # the nested dict must never reach the %r branch — its repr
            # carries commas and breaks the split(",")-sorted invariant.
            ps = value or {}
            parts.append("port_spray=%s" %
                         ("on" if ps.get("enabled") else "off"))
        elif isinstance(value, bool):
            parts.append("%s=%s" % (key, "on" if value else "off"))
        else:
            parts.append("%s=%r" % (key, value))
    parts.append("safe_mode=%d" % (1 if safe_mode else 0))
    return ",".join(sorted(parts))


def log_effective_features(logger_=None, features=None, safe_mode=False):
    msg = "Effective features: %s" % effective_feature_set(features, safe_mode)
    (logger_ or logger).info(msg)
    return msg
