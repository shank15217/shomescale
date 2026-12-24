#!/usr/bin/env python3
"""shomescale-net: operator snapshot / apply / restore CLI (design §7.2–§7.3).

Before any dataplane change, capture the full reversible state::

    shomescale-net snapshot              # -> /var/lib/shomescale/snap/<ts>/
      ip -j route show   ip -j rule show  ip -j addr show
      nft list ruleset   wg showconf wg0  <relevant sysctls>
    shomescale-net restore <ts|latest>   # replays, idempotently

``apply`` and ``revert`` are aliases for ``restore`` — revert is the *same
code path*, so the emergency path is exercised every time an operation is
armed (§7.3). ``--safe-mode`` refuses any restore that would change the
default route or ``net.ipv4.ip_forward``.

Sysctl replay order is load-bearing: writing ``net.ipv4.ip_forward`` resets
other ``conf/*`` values to their defaults (kernel ip-sysctl docs), so the
generated file sets it **first** and everything else after it.
"""

import argparse
import datetime
import hashlib
import json
import logging
import os
import re
import socket
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from client_routes import (DEFAULT_DSTS, RouteError, SafeModeError,  # noqa: E402
                           default_runner)

logger = logging.getLogger("shomescale-net")

DEFAULT_SNAP_BASE = "/var/lib/shomescale/snap"
DEFAULT_INTERFACE = "wg0"
SYSCTL_DEST_DEFAULT = "/etc/sysctl.d/90-shomescale.conf"

# Capture order == replay order. ip_forward MUST be first: writing it resets
# other conf/* values to defaults (kernel ip-sysctl docs, design §6.5).
SYSCTL_KEYS = [
    "net.ipv4.ip_forward",
    "net.ipv4.conf.all.src_valid_mark",
    "net.ipv4.conf.all.forwarding",
    "net.ipv4.conf.all.rp_filter",
    "net.ipv4.conf.default.rp_filter",
    "net.ipv4.conf.wg0.rp_filter",
    "net.ipv4.conf.wg-exit0.rp_filter",
    "net.ipv4.conf.all.send_redirects",
    "net.ipv4.conf.default.send_redirects",
]

ROUTE_FIELDS = ("dst", "dev", "protocol", "scope", "src", "metric", "table",
                "type", "gateway")
RULE_FIELDS = ("priority", "src", "dst", "table", "type", "fwmark",
               "suppress_prefixlength")


# --------------------------------------------------------------------- utils
_COUNTER_RE = re.compile(r"\bcounter packets \d+ bytes \d+")


def _nft_canonical(text):
    """Ruleset text with volatile packet/byte counters removed."""
    return _COUNTER_RE.sub("counter", text or "")


def _sha256(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def _capture_json(runner, argv):
    rc, out = runner(list(argv))
    if rc != 0:
        raise RouteError("`%s` failed (rc=%d): %s" % (" ".join(argv), rc, out.strip()))
    try:
        return json.loads(out or "[]")
    except json.JSONDecodeError as e:
        raise RouteError(
            "`%s` returned unparseable JSON: %s" % (" ".join(argv), e)
        ) from e


def _capture_text(runner, argv, optional=False):
    rc, out = runner(list(argv))
    if rc != 0:
        if optional:
            return None
        raise RouteError("`%s` failed (rc=%d): %s" % (" ".join(argv), rc, out.strip()))
    return out


def route_key(entry):
    """Stable identity/comparison tuple for an `ip -j route` entry."""
    norm = {}
    for field in ROUTE_FIELDS:
        value = entry.get(field)
        if field == "dst" and value is None:
            value = "default"
        if field == "src" and value is None:
            value = entry.get("prefsrc")
        if field == "protocol" and value is None:
            value = "none"
        if field == "table" and str(value) in ("main", "254"):
            value = None      # table main is the implicit default
        norm[field] = str(value) if value is not None else None
    return tuple(norm[f] for f in ROUTE_FIELDS)


def route_spec(entry):
    """argv tail for `ip route add|replace` replaying a captured route."""
    argv = []
    dst = entry.get("dst") or "default"
    argv.append(str(dst))
    if entry.get("dev"):
        argv += ["dev", str(entry["dev"])]
    if entry.get("gateway"):
        argv += ["via", str(entry["gateway"])]
    proto = entry.get("protocol")
    if proto and proto not in ("none",):
        argv += ["proto", str(proto)]
    scope = entry.get("scope")
    if scope and scope != "global":
        argv += ["scope", str(scope)]
    src = entry.get("prefsrc") or entry.get("src")
    if src:
        argv += ["src", str(src)]
    if entry.get("metric") is not None:
        argv += ["metric", str(entry["metric"])]
    table = entry.get("table")
    if table is not None and str(table) not in ("main", "254"):
        argv += ["table", str(table)]
    return argv


def rule_key(entry):
    def norm(field):
        value = entry.get(field)
        if field == "table" and str(value) in ("main", "254"):
            return None          # table main is the implicit default
        return str(value) if value is not None else None
    return tuple(norm(f) for f in RULE_FIELDS)


def rule_spec(entry):
    argv = []
    if entry.get("src"):
        argv += ["from", str(entry["src"])]
    if entry.get("dst"):
        argv += ["to", str(entry["dst"])]
    if entry.get("fwmark"):
        argv += ["fwmark", str(entry["fwmark"])]
    table = entry.get("table")
    if table is not None and str(table) not in ("main", "254"):
        argv += ["table", str(table)]
    if entry.get("type") and str(entry["type"]) not in ("goto",):
        argv += ["type", str(entry["type"])]
    if entry.get("suppress_prefixlength") is not None:
        argv += ["suppress_prefixlength", str(entry["suppress_prefixlength"])]
    argv += ["prio", str(entry.get("priority", entry.get("pref", 0)))]
    return argv


def render_sysctl_file(values):
    """Deterministic sysctl file with net.ipv4.ip_forward FIRST (§6.5)."""
    lines = [
        "# /etc/sysctl.d/90-shomescale.conf - generated by shomescale-net.",
        "# DO NOT EDIT BY HAND; re-apply with `sysctl -p` or `shomescale-net restore`.",
        "# Order matters: writing net.ipv4.ip_forward resets other conf/* values",
        "# to their defaults, so it must be set first.",
    ]
    for key in SYSCTL_KEYS:
        if key in values and values[key] is not None:
            lines.append("%s = %s" % (key, values[key]))
    return "\n".join(lines) + "\n"


def parse_sysctl_file(text):
    values = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


# ------------------------------------------------------------------ snapshot
def snapshot(base=DEFAULT_SNAP_BASE, runner=None, interface=DEFAULT_INTERFACE,
             ts=None):
    """Capture route/rule/addr/nft/wgconf/sysctl into <base>/<ts>/; return path."""
    runner = runner or default_runner
    ts = ts or datetime.datetime.now(
        datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    snap_dir = os.path.join(base, ts)
    os.makedirs(snap_dir, exist_ok=True)

    routes = _capture_json(runner, ["ip", "-j", "route", "show"])
    rules = _capture_json(runner, ["ip", "-j", "rule", "show"])
    addrs = _capture_json(runner, ["ip", "-j", "addr", "show"])
    try:
        nft = _capture_text(runner, ["nft", "list", "ruleset"], optional=True)
    except FileNotFoundError:
        nft = None
    try:
        wgconf = _capture_text(runner, ["wg", "showconf", interface],
                               optional=True)
    except FileNotFoundError:
        wgconf = None

    sysctl_values = {}
    for key in SYSCTL_KEYS:
        rc, out = runner(["sysctl", "-n", key])
        if rc == 0 and out.strip():
            sysctl_values[key] = out.strip()

    files = {
        "routes.json": json.dumps(routes, indent=2, sort_keys=True) + "\n",
        "rules.json": json.dumps(rules, indent=2, sort_keys=True) + "\n",
        "addrs.json": json.dumps(addrs, indent=2, sort_keys=True) + "\n",
        "nft.ruleset": nft if nft is not None else "# nft unavailable at snapshot time\n",
        "wg-showconf.conf": wgconf if wgconf is not None else "# %s unavailable at snapshot time\n" % interface,
        "sysctl.conf": render_sysctl_file(sysctl_values),
    }
    for name, content in files.items():
        path = os.path.join(snap_dir, name)
        with open(path, "w") as f:
            f.write(content)
        os.chmod(path, 0o600)

    meta = {
        "ts": ts,
        "hostname": socket.gethostname(),
        "interface": interface,
        "tool": "shomescale-net",
        # False when the listed ruleset contains iptables xtables-compat
        # expressions that `nft -f` cannot re-apply (restore refuses).
        "nft_replayable": bool(nft is not None and
                               not re.search(r"\bxt (target|match)\b", nft)),
        "optional_unavailable": [n for n, v in
                                 (("nft.ruleset", nft), ("wg-showconf.conf", wgconf))
                                 if v is None],
        "files": {name: _sha256(content) for name, content in files.items()},
    }
    with open(os.path.join(snap_dir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2, sort_keys=True)
        f.write("\n")

    latest = os.path.join(base, "latest")
    try:
        if os.path.islink(latest) or os.path.exists(latest):
            os.remove(latest)
        os.symlink(ts, latest)
    except OSError as e:  # FS without symlink support: keep a pointer file
        logger.warning("latest symlink unavailable (%s); writing pointer file", e)
        with open(latest, "w") as f:
            f.write(ts + "\n")
    return snap_dir


def resolve_snap(ref, base=DEFAULT_SNAP_BASE):
    if os.path.isdir(ref):
        return ref
    candidate = os.path.join(base, ref)
    if os.path.isdir(candidate):
        return candidate
    raise RouteError("snapshot not found: %s (base %s)" % (ref, base))


# ------------------------------------------------------------------- restore
def restore(ref, base=DEFAULT_SNAP_BASE, runner=None, safe_mode=False,
            sysctl_dest=SYSCTL_DEST_DEFAULT, interface=DEFAULT_INTERFACE):
    """Replay a snapshot idempotently; exact for routes/rules/nft (§7.3).

    Addresses are restored additively only (missing addresses are re-added,
    none are deleted) — deleting addresses that appeared after the snapshot
    is how operators get locked out of the machine they just SSH'd into.
    Returns a report dict; an idempotent second call reports zero actions.
    """
    runner = runner or default_runner
    snap_dir = resolve_snap(ref, base)
    report = {"snapshot": snap_dir, "routes": {"deleted": [], "added": []},
              "rules": {"deleted": [], "added": []},
              "addrs": {"added": []}, "nft_applied": False,
              "sysctl_applied": False, "skipped": []}

    with open(os.path.join(snap_dir, "routes.json")) as f:
        saved_routes = json.load(f)
    with open(os.path.join(snap_dir, "rules.json")) as f:
        saved_rules = json.load(f)
    with open(os.path.join(snap_dir, "addrs.json")) as f:
        saved_addrs = json.load(f)
    with open(os.path.join(snap_dir, "nft.ruleset")) as f:
        saved_nft = f.read()
    with open(os.path.join(snap_dir, "sysctl.conf")) as f:
        saved_sysctl = parse_sysctl_file(f.read())

    # Refuse up front (before ANY mutation): nft list ruleset output is NOT
    # always re-applicable — iptables-nft compat rules come back as
    # `xt target`/`xt match` expressions that `nft -f` rejects. Flushing
    # first would destroy a working ruleset we cannot rebuild (fail closed).
    if not saved_nft.startswith("# nft unavailable") and \
            re.search(r"\bxt (target|match)\b", saved_nft):
        raise RouteError(
            "snapshot %s contains iptables xtables-compat rules "
            "(`xt target`/`xt match`) that `nft -f` cannot re-apply; "
            "restore the iptables half with iptables-restore instead, "
            "or snapshot via iptables-save+nft for a replayable pair"
            % snap_dir)

    # ---- routes: exact replay ------------------------------------------
    current_routes = _capture_json(runner, ["ip", "-j", "route", "show"])
    saved_keys = {}
    for entry in saved_routes:
        saved_keys[route_key(entry)] = entry
    current_keys = {}
    for entry in current_routes:
        current_keys[route_key(entry)] = entry

    to_delete = [e for k, e in current_keys.items() if k not in saved_keys]
    to_add = [e for k, e in saved_keys.items() if k not in current_keys]

    if safe_mode:
        touched_default = any(
            (e.get("dst") or "default") in DEFAULT_DSTS
            for e in to_delete + to_add)
        if touched_default:
            raise SafeModeError(
                "--safe-mode: refusing restore that would change the "
                "default route (snapshot %s)" % snap_dir)
        rc, out = runner(["sysctl", "-n", "net.ipv4.ip_forward"])
        if rc == 0 and "net.ipv4.ip_forward" in saved_sysctl and \
                out.strip() != saved_sysctl["net.ipv4.ip_forward"]:
            raise SafeModeError(
                "--safe-mode: refusing restore that would change "
                "net.ipv4.ip_forward (%s -> %s)"
                % (out.strip(), saved_sysctl["net.ipv4.ip_forward"]))

    for entry in to_delete:
        argv = ["ip", "route", "del"]
        argv += [entry.get("dst") or "default"]
        if entry.get("dev"):
            argv += ["dev", str(entry["dev"])]
        rc, out = runner(argv)
        if rc != 0 and "No such process" not in out:
            raise RouteError("`%s` failed (rc=%d): %s" % (" ".join(argv), rc, out.strip()))
        report["routes"]["deleted"].append(entry.get("dst") or "default")
    for entry in to_add:
        argv = ["ip", "route", "replace"] + route_spec(entry)
        rc, out = runner(argv)
        if rc != 0:
            raise RouteError("`%s` failed (rc=%d): %s" % (" ".join(argv), rc, out.strip()))
        report["routes"]["added"].append(entry.get("dst") or "default")

    # ---- rules: exact replay by priority -------------------------------
    current_rules = _capture_json(runner, ["ip", "-j", "rule", "show"])
    saved_rule_keys = {rule_key(e) for e in saved_rules}
    current_rule_keys = {rule_key(e) for e in current_rules}
    for entry in current_rules:
        if rule_key(entry) in saved_rule_keys:
            continue
        prio = entry.get("priority", entry.get("pref"))
        argv = ["ip", "rule", "del", "prio", str(prio)]
        rc, out = runner(argv)
        if rc != 0:
            report["skipped"].append("rule del prio %s: %s" % (prio, out.strip()))
        else:
            report["rules"]["deleted"].append(prio)
    for entry in saved_rules:
        if rule_key(entry) in current_rule_keys:
            continue
        argv = ["ip", "rule", "add"] + rule_spec(entry)
        rc, out = runner(argv)
        if rc != 0:
            raise RouteError("`%s` failed (rc=%d): %s" % (" ".join(argv), rc, out.strip()))
        report["rules"]["added"].append(entry.get("priority"))

    # ---- addrs: additive only ------------------------------------------
    flat_current = set()
    for iface in current_addrs_flat(runner):
        flat_current.add((iface["ifname"], iface["family"], iface["local"],
                          str(iface["prefixlen"])))
    for iface in flatten_addrs(saved_addrs):
        ident = (iface["ifname"], iface["family"], iface["local"],
                 str(iface["prefixlen"]))
        if ident in flat_current:
            continue
        argv = ["ip", "addr", "add", "%s/%s" % (iface["local"], iface["prefixlen"]),
                "dev", iface["ifname"]]
        rc, out = runner(argv)
        if rc != 0:
            report["skipped"].append("addr add %s dev %s: %s"
                                     % (ident[2], ident[0], out.strip()))
        else:
            report["addrs"]["added"].append("%s/%s@%s" % (ident[2], ident[3], ident[0]))

    # ---- nft: exact replay (flush + apply) when different --------------
    if not saved_nft.startswith("# nft unavailable"):
        # (xt-compat refusal already done up front, before any mutation)
        rc, out = runner(["nft", "list", "ruleset"])
        # Counters tick on a live ruleset: compare with counters stripped,
        # otherwise every restore would flush+re-apply even when identical.
        if rc == 0 and _nft_canonical(out) != _nft_canonical(saved_nft):
            rc, out = runner(["nft", "flush", "ruleset"])
            if rc != 0:
                raise RouteError("nft flush failed (rc=%d): %s" % (rc, out.strip()))
            tmp = tempfile.NamedTemporaryFile("w", suffix=".nft", delete=False)
            try:
                tmp.write(saved_nft)
                tmp.close()
                rc, out = runner(["nft", "-f", tmp.name])
                if rc != 0:
                    raise RouteError(
                        "nft -f failed (rc=%d): %s — ruleset may be PARTIAL; "
                        "restore again or flush manually" % (rc, out.strip()))
            finally:
                os.unlink(tmp.name)
            report["nft_applied"] = True

    # ---- sysctl: replay saved values in canonical order ----------------
    dirty = False
    for key in SYSCTL_KEYS:
        if key not in saved_sysctl:
            continue
        rc, out = runner(["sysctl", "-n", key])
        current_value = out.strip() if rc == 0 else None
        if current_value != saved_sysctl[key]:
            dirty = True
            break
    if dirty:
        if sysctl_dest:
            try:
                os.makedirs(os.path.dirname(sysctl_dest), exist_ok=True)
                with open(sysctl_dest, "w") as f:
                    f.write(render_sysctl_file(saved_sysctl))
                os.chmod(sysctl_dest, 0o644)
            except OSError as e:
                report["skipped"].append("sysctl file write %s: %s" % (sysctl_dest, e))
        fd, tmp_path = tempfile.mkstemp(suffix=".conf")
        try:
            with os.fdopen(fd, "w") as f:
                f.write(render_sysctl_file(saved_sysctl))
            rc, out = runner(["sysctl", "-p", tmp_path])
            if rc != 0:
                raise RouteError("sysctl -p failed (rc=%d): %s" % (rc, out.strip()))
        finally:
            os.unlink(tmp_path)
        report["sysctl_applied"] = True

    return report


def flatten_addrs(payload):
    """Normalise `ip -j addr show` output to flat {ifname,family,local,prefixlen}."""
    out = []
    for iface in payload or []:
        name = iface.get("ifname")
        for info in iface.get("addr_info", []) or []:
            local = info.get("local") or info.get("address")
            if not name or not local or info.get("prefixlen") is None:
                continue
            out.append({"ifname": name, "family": info.get("family", "inet"),
                        "local": local, "prefixlen": info["prefixlen"]})
    return out


def current_addrs_flat(runner):
    return flatten_addrs(_capture_json(runner, ["ip", "-j", "addr", "show"]))


# ----------------------------------------------------------------------- CLI
def main(argv=None):
    parser = argparse.ArgumentParser(prog="shomescale-net",
                                     description="shomescale dataplane snapshot/apply/restore")
    parser.add_argument("--base", default=os.environ.get("SHOMESCALE_SNAP_BASE",
                                                         DEFAULT_SNAP_BASE),
                        help="snapshot base dir (default %(default)s)")
    parser.add_argument("--interface", default=DEFAULT_INTERFACE)
    parser.add_argument("--safe-mode", action="store_true",
                        help="refuse any change touching the default route or ip_forward")
    parser.add_argument("--sysctl-dest", default=SYSCTL_DEST_DEFAULT)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("snapshot", help="capture current dataplane state")
    p_restore = sub.add_parser("restore", help="replay a snapshot idempotently")
    p_restore.add_argument("ref", help="<ts>|latest|<path>")
    p_apply = sub.add_parser("apply", help="alias of restore (§7.2)")
    p_apply.add_argument("ref")
    p_revert = sub.add_parser("revert", help="alias of restore (armed-timer path)")
    p_revert.add_argument("ref")
    sub.add_parser("sysctl-file", help="print the canonical sysctl file from current values")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    runner = default_runner

    try:
        if args.command == "snapshot":
            path = snapshot(base=args.base, runner=runner,
                            interface=args.interface)
            print(path)
        elif args.command in ("restore", "apply", "revert"):
            report = restore(args.ref, base=args.base, runner=runner,
                             safe_mode=args.safe_mode,
                             sysctl_dest=args.sysctl_dest,
                             interface=args.interface)
            print(json.dumps(report, indent=2, sort_keys=True))
        elif args.command == "sysctl-file":
            values = {}
            for key in SYSCTL_KEYS:
                rc, out = runner(["sysctl", "-n", key])
                if rc == 0 and out.strip():
                    values[key] = out.strip()
            sys.stdout.write(render_sysctl_file(values))
    except SafeModeError as e:
        print("REFUSED: %s" % e, file=sys.stderr)
        return 2
    except RouteError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
