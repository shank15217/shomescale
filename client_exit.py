"""shomescale client: exit-node data plane on a dedicated ``wg-exit0`` (S3-C).

Implements the S3 design (§4.3, §6.2, §6.4, §6.5) on the CLIENT side:

* ``wg-exit0`` is a second WireGuard interface brought up by ``wg-quick``
  with ``Table = auto`` and a single peer holding ``AllowedIPs =
  0.0.0.0/0, ::/0``. On/off is exactly ``wg-quick up|down wg-exit0`` — the
  mesh ``wg0`` NEVER carries a default route and no fwmark machinery is
  hand-rolled (wg-quick owns it).
* Control-path bypass (T7) is an ``ip rule``, not just a route:
  ``ip rule add to <server_ip>/32 lookup main pref 100`` plus a specific
  ``/32`` via the physical gateway, plus ``pref 101`` for the DNS server IP
  when DNS is not materialised locally. wg-quick's tunnel rules sit ahead
  of ``main``, so a /32 in ``main`` alone does not win — the explicit low
  preference does.
* Preflight REFUSES to enable the exit unless the bypass rule and route
  exist AND a control-plane TCP connect succeeds. On any post-up
  verification failure the enable rolls back (wg-quick down + bypass
  removal): the client never half-enables an exit.
* rp_filter: the kernel uses the MAX of ``conf/all`` and ``conf/<iface>``,
  so both lines are load-bearing — ``conf/all = 2`` (loose) AND
  ``conf/wg-exit0 = 0``. Same-file ordering note (§6.5): ``ip_forward`` is
  written before anything else (setting it resets conf/* values).
* Kill switch (feature ``exit.kill_switch``, default ON) uses the
  wg-quick-documented fwmark predicate as an nft OUTPUT chain, exempting
  the LAN CIDRs, the control server /32 and the DNS server /32, and is
  flushed in ``PreDown``. Without it a dying exit node silently reverts
  the client to direct egress — the leak this chain forbids.
* The exit-SIDE contract rendered by the server (S3-B
  ``exit_self.dataplane``) is applied verbatim: ``apply_exit_dataplane``
  resolves the ``auto:default-route`` egress placeholder on-host, applies
  the sysctl block in the rendered order and loads the nft script as-is
  (single table ``inet shomescale_exit``, idempotent).

S3-D policy + safety layer (this module, same runners):

* **IPv6 is refuse-or-route, never half-tunnelled** (design §4.3.6, T13).
  With ``route_ipv6=True`` the peer advertises ``::/0`` as well (and a v6
  tunnel address must be supplied, else the enable REFUSES — a v6 default
  route without an address is a silent no-op). With ``route_ipv6=False``
  and the policy ``require_ipv6_route=True`` (features default), a client
  that HAS an IPv6 default route is REFUSED before anything changes; a
  v4-only client is allowed and gets an nft v6 OUTPUT guard so an RA
  appearing mid-session cannot leak.
* **DNS default is unchanged**: dnsmasq keeps serving ``.shomescale`` and
  the directory/upstream DNS stays reachable through the pref-101 bypass.
  ``dns_through_exit=True`` is an explicit opt-in (disclosed as "the exit
  node now sees your queries"): no DNS bypass is installed and the DNS IP
  loses its kill-switch exemption, so DNS can only go through the tunnel
  or be dropped — never leak direct.
* **Armed revert (design §7.2)** wraps every apply: before any dataplane
  change a transient ``systemd-run --unit=shomescale-exit-revert
  --on-active=180`` timer is armed whose payload reverts exactly what an
  enable installs (``wg-quick down`` + bypass removal, idempotent). Only
  after every post-up verification passes is the timer disarmed. A
  rollback that fails leaves the timer ARMED so the revert fires by
  itself; a host without ``systemd-run`` REFUSES to apply at all.
  The module doubles as the timer's executable payload
  (``python client_exit.py revert --conf ... --server-ip ...``).

All privileged IO flows through an injectable ``run`` runner
(``Sequence[str] -> CompletedProcess``, no shell), so the netns L2 tests
drive this exact module inside namespaces, and a ``tcp_probe`` runner so
the control-plane preflight connect happens in the right namespace.
"""

import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger("shomescale-exit-client")

# --------------------------------------------------------------------------
# Constants (single source for the whole exit client surface)
# --------------------------------------------------------------------------

EXIT_INTERFACE = "wg-exit0"
RULE_PREF_CONTROL = 100
RULE_PREF_DNS = 101

# Kill-switch nft home (client side). Same table name the S3-B server
# render uses — table add is idempotent, so exit-node and exit-client
# rulesets coexist on a node that does both jobs.
NFT_TABLE = "shomescale_exit"
NFT_CHAIN = "ks"

DEFAULT_CONF_DIR = "/etc/wireguard"
EXIT_CONF_NAME = "wg-exit0.conf"

# Armed-revert (§7.2): transient systemd unit guarding every apply.
REVERT_UNIT = "shomescale-exit-revert"
ARMED_REVERT_DEFAULT_S = 180

# Placeholder the S3-B render leaves in the dataplane contract.
EGRESS_AUTO = "auto:default-route"

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess"]

# TCP probe executed via the runner (so it lands in the runner's netns).
# rc 0 = connect succeeded, rc 1 = failed.
_PROBE_SRC = (
    "import socket,sys\n"
    "try:\n"
    "    s=socket.create_connection((sys.argv[1],int(sys.argv[2])),"
    "float(sys.argv[3]))\n"
    "    s.close()\n"
    "except OSError:\n"
    "    sys.exit(1)\n"
)


def default_runner(cmd: Sequence[str]) -> "subprocess.CompletedProcess":
    """Bounded one-shot runner (R11-Q1).

    Keeps the CompletedProcess contract (callers read .returncode/.stdout/
    .stderr): a timed-out tool is reaped by shared.run_tool and mapped to
    a synthetic rc=124 result instead of raising, so no apply loop can
    wedge on a stuck iproute2/wg command.
    """
    import shared
    try:
        return shared.run_tool(cmd, timeout=shared.TOOL_TIMEOUT_DEFAULT,
                               capture_output=True, text=True)
    except shared.ToolTimeout as e:
        return subprocess.CompletedProcess(list(cmd), 124, "", str(e))


def netns_runner(ns: str,
                 timeout: float = 20.0) -> Runner:
    """A runner that executes every command inside network namespace ``ns``.

    Every command is bounded (R11-Q1); a timed-out command comes back as
    rc=124 (child killed), mirroring default_runner's failure contract.
    """
    def run(cmd: Sequence[str]) -> "subprocess.CompletedProcess":
        import shared
        try:
            return shared.run_tool(["ip", "netns", "exec", ns]
                                   + [str(c) for c in cmd],
                                   timeout=timeout,
                                   capture_output=True, text=True)
        except shared.ToolTimeout as e:
            return subprocess.CompletedProcess(list(cmd), 124, "", str(e))
    return run


# --------------------------------------------------------------------------
# Small iproute2 helpers (JSON-based, runner-scoped)
# --------------------------------------------------------------------------

def _ip_json(run: Runner, *args: str) -> Any:
    proc = run(["ip", "-j"] + [str(a) for a in args])
    if proc.returncode != 0:
        return []
    try:
        return json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return []


def detect_default_gateway(run: Runner) -> Optional[Tuple[str, str]]:
    """``(gateway, dev)`` of the main-table default route, or None.

    Captured BEFORE wg-quick's ``Table=auto`` rules exist — the bypass
    route must point at the PHYSICAL gateway, never at the tunnel.
    """
    for ent in _ip_json(run, "route", "show", "default", "table", "main"):
        if ent.get("table") not in (None, "main", 254):
            continue
        gw, dev = ent.get("gateway"), ent.get("dev")
        if dev:
            return (gw or "", str(dev))
    return None


def detect_ipv6_egress(run: Runner) -> Optional[Tuple[str, str]]:
    """``(gateway, dev)`` of a MAIN-TABLE IPv6 default route outside the
    tunnel, or None when the client is effectively v4-only.

    This is the dual-stack leak test (T13): a v6 default route that does
    NOT use ``wg-exit0`` means routing only v4 into the exit leaves v6
    traffic escaping direct — a half-tunnel, never a partial feature.
    Detection runs BEFORE wg-quick's tables exist; ``wg-exit0`` defaults
    are ignored so a re-apply on an already-enabled client still sees the
    physical v6 path.
    """
    for ent in _ip_json(run, "-6", "route", "show", "default",
                        "table", "main"):
        dev = str(ent.get("dev") or "")
        if dev and dev != EXIT_INTERFACE:
            return (str(ent.get("gateway") or ""), dev)
    return None


def detect_lan_cidrs(run: Runner) -> List[str]:
    """Routed subnets of every global-scope IPv4 address (kill-switch
    exemptions: the client must keep talking to its own LAN)."""
    cidrs: List[str] = []
    for ent in _ip_json(run, "-4", "addr", "show", "scope", "global"):
        for addr in ent.get("addr_info", []):
            if addr.get("scope") != "global" or addr.get("family") != "inet":
                continue
            ip, plen = addr.get("local"), addr.get("prefixlen", 24)
            if not ip:
                continue
            try:
                net = ipaddress.ip_network("%s/%s" % (ip, plen),
                                           strict=False)
            except ValueError:
                continue
            if net.prefixlen <= 24 and str(net) not in cidrs:
                cidrs.append(str(net))
    return cidrs


def dns_is_local(run: Runner, dns_ip: str) -> bool:
    """True when the DNS server needs no bypass rule: loopback or any
    address the LOCAL table already owns (dnsmasq materialised locally)."""
    if dns_ip.startswith("127."):
        return True
    proc = run(["ip", "route", "get", dns_ip, "table", "local"])
    return proc.returncode == 0


# --------------------------------------------------------------------------
# Control-path bypass (T7) — pure plan + idempotent apply
# --------------------------------------------------------------------------

def plan_bypass(server_ip: str, gateway: str, phys_if: str,
                dns_ip: Optional[str] = None,
                dns_local: bool = False) -> Dict[str, Any]:
    """Pure desired-state for the bypass: rules (pref-ordered) + routes.

    The control /32 rule is unconditional; the DNS /32 pair only when DNS
    is remote (design §4.3.2: "pref 101 for the DNS IP if DNS is not
    materialised locally").
    """
    ipaddress.ip_address(server_ip)  # raises ValueError on garbage
    rules: List[Dict[str, Any]] = [{
        "to": "%s/32" % server_ip,
        "pref": RULE_PREF_CONTROL,
        "table": "main",
    }]
    routes: List[Dict[str, Any]] = [{
        "dst": "%s/32" % server_ip,
        "gateway": gateway,
        "dev": phys_if,
        "table": "main",
    }]
    if dns_ip and not dns_local:
        ipaddress.ip_address(dns_ip)
        rules.append({"to": "%s/32" % dns_ip, "pref": RULE_PREF_DNS,
                      "table": "main"})
        routes.append({"dst": "%s/32" % dns_ip, "gateway": gateway,
                       "dev": phys_if, "table": "main"})
    return {"rules": rules, "routes": routes}


def _same_dst(a, b) -> bool:
    """Compare destinations tolerating iproute2's habit of printing /32
    routes and rules WITHOUT the prefix length."""
    try:
        return (ipaddress.ip_network(str(a), strict=False)
                == ipaddress.ip_network(str(b), strict=False))
    except ValueError:
        return str(a) == str(b)


def _rule_present(run: Runner, to: str, pref: int) -> bool:
    for ent in _ip_json(run, "rule", "show"):
        prio = ent.get("priority", ent.get("pref"))
        if prio == pref and _same_dst(ent.get("dst", ""), to):
            return True
    return False


def _route_present(run: Runner, dst: str, dev: str) -> bool:
    for ent in _ip_json(run, "route", "show", dst, "table", "main"):
        if ent.get("dev") == dev or ent.get("match"):
            return True
    return False


def ensure_bypass(run: Runner, server_ip: str, gateway: str, phys_if: str,
                  dns_ip: Optional[str] = None) -> Dict[str, Any]:
    """Idempotently install the bypass plan; returns the plan applied."""
    local = dns_is_local(run, dns_ip) if dns_ip else False
    plan = plan_bypass(server_ip, gateway, phys_if, dns_ip=dns_ip,
                       dns_local=local)
    for r in plan["routes"]:
        cmd = ["ip", "route", "replace", r["dst"]]
        if r["gateway"]:
            cmd += ["via", r["gateway"]]
        cmd += ["dev", r["dev"]]
        run(cmd)
    for r in plan["rules"]:
        # 'ip rule' has NO replace verb; 'add pref N' atomically replaces
        # an existing rule at that priority (verified on iproute2-6.19).
        run(["ip", "rule", "add", "to", r["to"], "lookup", r["table"],
             "pref", str(r["pref"])])
    return plan


def remove_bypass(run: Runner, server_ip: str,
                  dns_ip: Optional[str] = None) -> None:
    """Remove exactly the rules/routes this module installs (idempotent)."""
    targets = ["%s/32" % server_ip]
    routes = [server_ip + "/32"]
    if dns_ip:
        targets.append("%s/32" % dns_ip)
        routes.append(dns_ip + "/32")
    for to in targets:
        for pref in (RULE_PREF_CONTROL, RULE_PREF_DNS):
            if _rule_present(run, to, pref):
                run(["ip", "rule", "del", "to", to, "lookup", "main",
                     "pref", str(pref)])
    for dst in routes:
        run(["ip", "route", "del", dst, "table", "main"])


def bypass_verified(run: Runner, plan: Dict[str, Any]) -> List[str]:
    """Reasons the plan is NOT fully installed ([] == verified)."""
    bad: List[str] = []
    for r in plan["rules"]:
        if not _rule_present(run, r["to"], r["pref"]):
            bad.append("missing ip rule pref %d to %s" % (r["pref"], r["to"]))
    for r in plan["routes"]:
        if not _route_present(run, r["dst"], r["dev"]):
            bad.append("missing route %s dev %s" % (r["dst"], r["dev"]))
    return bad


# --------------------------------------------------------------------------
# Preflight (design §4.3.2: refuse to enable unless bypass proven AND the
# control plane is reachable through it)
# --------------------------------------------------------------------------

def tcp_probe(run: Runner, host: str, port: int,
              timeout: float = 3.0) -> bool:
    """TCP connect executed THROUGH THE RUNNER (netns-accurate)."""
    proc = run([sys.executable, "-c", _PROBE_SRC, host, str(port),
                str(timeout)])
    return proc.returncode == 0


def preflight(run: Runner, plan: Dict[str, Any], server_ip: str,
              control_port: int) -> List[str]:
    """[] == proceed. Non-empty == refuse enable (one reason per entry)."""
    refusals = bypass_verified(run, plan)
    if not tcp_probe(run, server_ip, control_port):
        refusals.append("control-plane TCP connect to %s:%d failed with the "
                        "bypass installed — refusing to enable the exit"
                        % (server_ip, control_port))
    return refusals


# --------------------------------------------------------------------------
# sysctls (design §6.5: max(all, iface) — BOTH lines required)
# --------------------------------------------------------------------------

CLIENT_SYSCTLS = [
    # order matters: ip_forward FIRST (writing it resets conf/* defaults)
    ("net.ipv4.ip_forward", "1"),
    ("net.ipv4.conf.all.src_valid_mark", "1"),
    ("net.ipv4.conf.all.rp_filter", "2"),
    ("net.ipv4.conf.wg-exit0.rp_filter", "0"),
]


def apply_sysctls(run: Runner,
                  pairs: Optional[Sequence[Tuple[str, str]]] = None
                  ) -> List[str]:
    """``sysctl -w`` each pair in order; returns failures (keys not names
    of the whole list — a partial failure is reported, never swallowed)."""
    failures: List[str] = []
    for key, value in (pairs or CLIENT_SYSCTLS):
        proc = run(["sysctl", "-qw", "%s=%s" % (key, value)])
        if proc.returncode != 0:
            failures.append("%s=%s: %s" % (key, value,
                                           (proc.stderr or "").strip()))
    return failures


def read_rp_filter(run: Runner, iface: str = EXIT_INTERFACE
                   ) -> Dict[str, Optional[int]]:
    out: Dict[str, Optional[int]] = {}
    for key in ("net.ipv4.conf.all.rp_filter",
                "net.ipv4.conf.%s.rp_filter" % iface):
        proc = run(["sysctl", "-ne", key])
        try:
            out[key] = int((proc.stdout or "").strip())
        except ValueError:
            out[key] = None
    return out


# --------------------------------------------------------------------------
# wg-exit0.conf rendering (design §6.2, adapted kill switch)
# --------------------------------------------------------------------------

_SAFE_RE = re.compile(r"^[A-Za-z0-9+=/_.:%-]*$")
_EXEMPT_RE = re.compile(r"^[0-9A-Fa-f:.]+/\d+$")


def _exempt_cidr(value: str) -> Optional[str]:
    """Normalise an exemption to strict CIDR text (nft set member), or None
    when it is not an IPv4 host/netword.

    A /0 netword REFUSES (raises) instead of normalising: as a member of
    the kill switch's ``ip daddr != { ... }`` set, ``0.0.0.0/0`` matches
    every destination, which renders the drop rule unmatchable and
    silently DISARMS the kill switch. An operator passing
    ``--lan 0.0.0.0/0`` has a config error, and it must be loud —
    full-internet exemptions defeat the very leak this rule exists to
    prevent (S3-F1b).
    """
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    if net.version != 4:
        return None
    if net.prefixlen == 0:
        raise ValueError(
            "refusing kill-switch exemption %r: a /0 network matches every "
            "destination and turns the kill switch into a no-op — name the "
            "specific LAN CIDRs with --lan instead" % value)
    return str(net)


def render_exit_wg_conf(privkey: str, client_ip: str, peer_pubkey: str,
                        peer_endpoint: str, *, server_ip: str,
                        lan_cidrs: Sequence[str],
                        dns_ip: Optional[str] = None,
                        kill_switch: bool = True,
                        mtu: int = 1420,
                        listen_port: Optional[int] = None,
                        route_ipv6: bool = False,
                        client_ipv6: Optional[str] = None,
                        ipv6_guard: bool = False) -> str:
    """Render the wg-quick config for ``wg-exit0``.

    Hardening mirrors :func:`client_wireguard.generate_conf`: any Interface
    field that is not in the safe charset aborts generation; the peer
    endpoint must be a canonical ``IPv4:port``. The single peer owns
    ``0.0.0.0/0`` — and ``::/0`` only when ``route_ipv6`` (S3-D: v6 is
    refuse-or-route, the AllowedIPs line states the policy, it never
    silently half-tunnels). ``client_ipv6`` is required by the caller
    whenever ``route_ipv6`` is set — without a v6 address wg-quick would
    install NO v6 default and the promise would be a silent no-op.

    ``ipv6_guard`` (set when v6 must NOT egress direct while the exit is
    active) adds an nft rule dropping every IPv6 OUTPUT packet that does
    not leave via the tunnel — the design's "disable v6 on the uplink
    while the exit is active", realised in the fail-closed hook so an RA
    appearing mid-session cannot leak. Flushed with the chain in PreDown.
    """
    for label, value in (("PrivateKey", privkey), ("Address", client_ip),
                         ("PublicKey", peer_pubkey)):
        if not _SAFE_RE.match(str(value)) or not value:
            raise ValueError("refusing to render wg-exit0.conf: unsafe %s"
                             % label)
    import shared
    canon = shared.canonical_ipv4_endpoint(peer_endpoint)
    if canon is None:
        raise ValueError("refusing to render wg-exit0.conf: endpoint %r is "
                         "not a canonical IPv4:port" % peer_endpoint)
    addresses = ["%s/32" % client_ip]
    if route_ipv6:
        if not client_ipv6:
            raise ValueError("refusing to render route_ipv6 exit: no "
                             "client_ipv6 tunnel address (a ::/0 route "
                             "without a v6 address is a silent no-op)")
        try:
            v6 = ipaddress.ip_network(client_ipv6 if "/" in client_ipv6
                                      else "%s/128" % client_ipv6,
                                      strict=False)
        except ValueError:
            raise ValueError("refusing to render wg-exit0.conf: unsafe "
                             "client_ipv6 %r" % client_ipv6) from None
        if v6.version != 6:
            raise ValueError("refusing to render wg-exit0.conf: client_ipv6 "
                             "%r is not IPv6" % client_ipv6)
        addresses.append(str(v6))


    exempt: List[str] = []
    for cidr in lan_cidrs:
        norm = _exempt_cidr(str(cidr))
        if norm and norm not in exempt:
            exempt.append(norm)
    srv = _exempt_cidr("%s/32" % server_ip)
    if srv:
        exempt.append(srv)
    if dns_ip:
        dn = _exempt_cidr("%s/32" % dns_ip)
        if dn and dn not in exempt:
            exempt.append(dn)

    lines = [
        "[Interface]",
        "Address = %s" % ", ".join(addresses),
        "PrivateKey = %s" % privkey,
        "Table = auto",
        "MTU = %d" % int(mtu),
    ]
    if listen_port:
        lines.append("ListenPort = %d" % int(listen_port))

    if kill_switch:
        # Fail-closed kill switch (wg-quick-documented fwmark predicate,
        # nft form). `test -n "$m"` at the END means: no fwmark => non-zero
        # PostUp => wg-quick up FAILS => no exit, no leak.
        if not exempt or not all(_EXEMPT_RE.match(e) for e in exempt):
            raise ValueError("refusing to render kill switch: bad exempt "
                             "set %r" % (exempt,))
        post = (
            "sysctl -qw net.ipv4.conf.all.rp_filter=2; "
            "sysctl -qw net.ipv4.conf.all.src_valid_mark=1; "
            "sysctl -qw net.ipv4.conf.%s.rp_filter=0; "
            "nft add table inet %s; "
            "nft add chain inet %s %s "
            '"{ type filter hook output priority filter; policy accept; }"; '
            "nft flush chain inet %s %s; "
            'm="$(wg show %s fwmark)"; test -n "$m" && '
            "nft add rule inet %s %s oifname != \"%s\" meta mark != \"$m\" "
            "fib daddr type != local ip daddr != { %s } counter drop"
            % (EXIT_INTERFACE, NFT_TABLE,
               NFT_TABLE, NFT_CHAIN, NFT_TABLE, NFT_CHAIN, EXIT_INTERFACE,
               NFT_TABLE, NFT_CHAIN, EXIT_INTERFACE, ", ".join(exempt)))
        if ipv6_guard:
            # IPv6 has no exemptions: while the exit is active, v6 egress
            # is either the tunnel or nothing (design §4.3.6 alternative,
            # applied because we REFUSE instead of half-tunnelling). The
            # rule is family-qualified so the v4 rule above is untouched.
            post += (" && nft add rule inet %s %s meta nfproto ipv6 "
                     'oifname != "%s" fib daddr type != local counter drop'
                     % (NFT_TABLE, NFT_CHAIN, EXIT_INTERFACE))
        lines.append("PostUp = " + post)
        lines.append("PreDown = nft flush chain inet %s %s"
                     % (NFT_TABLE, NFT_CHAIN))

    allowed = "0.0.0.0/0, ::/0" if route_ipv6 else "0.0.0.0/0"
    lines += [
        "",
        "[Peer]",
        "PublicKey = %s" % peer_pubkey,
        "AllowedIPs = %s" % allowed,
        "Endpoint = %s" % canon,
        "PersistentKeepalive = 25",
        "",
    ]
    return "\n".join(lines)


_APPARMOR_PROFILES = "/sys/kernel/security/apparmor/profiles"
_ETC_WIREGUARD = "/etc/wireguard"


def apparmor_confines_wg_quick(path: str = _APPARMOR_PROFILES) -> bool:
    """True when AppArmor confines /usr/bin/wg-quick in ENFORCE mode.

    Ubuntu 24.04+/25.x ships ``/etc/apparmor.d/wg-quick`` which permits
    the confined wg-quick to read configs only under ``/etc/wireguard``
    (and subprofiles ``nft``/``ip``/``sysctl`` that block file reads and
    most sysctl writes made from PostUp/PreDown hooks). Any other conf
    location dies at open() with EACCES, so :func:`enable_exit` refuses
    up-front instead of leaking a half-state; our hooks are inline-``nft``
    (no file reads) and the module re-applies the sysctls unconfined
    after ``wg-quick up``, so /etc/wireguard placement is all that is
    required to coexist with the profile.
    """
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.startswith("wg-quick (enforce"):
                    return True
    except OSError:
        return False
    return False


def write_exit_conf(text: str, conf_dir: str = DEFAULT_CONF_DIR,
                    name: str = EXIT_CONF_NAME) -> str:
    """Write wg-exit0.conf 0600 inside ``conf_dir``; returns the path.

    R8-P1C: the temp is created 0600 AT OPEN TIME (``os.open`` with an
    explicit mode — a plain open() honoured the daemon's umask and was
    world-readable until the chmod), fsynced before publish, and swapped
    with os.replace so a crash can never truncate a key-bearing conf.
    The temp keeps the fixed ``.tmp`` name because disable sweeps it."""
    os.makedirs(conf_dir, exist_ok=True)
    path = os.path.join(conf_dir, name)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    return path


# --------------------------------------------------------------------------
# Target resolution (exit view + netmap -> the one peer to tunnel)
# --------------------------------------------------------------------------

def resolve_exit_target(peers: Sequence[Dict[str, Any]],
                        name_or_uuid: str,
                        own_name: Optional[str] = None
                        ) -> Tuple[Optional[Dict[str, Any]],
                                   Optional[str]]:
    """Resolve an exit selection against the netmap.

    Needs the WG public key (to build the tunnel) and a canonical
    IPv4:port endpoint reachable OUTSIDE the tunnel (the same endpoint
    wg0 uses — the physical address, never the mesh IP).
    """
    import shared
    for p in peers:
        if name_or_uuid not in (str(p.get("name")), str(p.get("uuid"))):
            continue
        if own_name and p.get("name") == own_name:
            return None, "cannot use this node as its own exit"
        pubkey = p.get("pubkey") or p.get("public_key")
        if not pubkey:
            return None, "exit target %r has no public key" % name_or_uuid
        endpoint = (p.get("endpoint") or p.get("local_endpoint") or "")
        if shared.canonical_ipv4_endpoint(endpoint) is None:
            return None, ("exit target %r has no canonical IPv4:port "
                          "endpoint (observed: %r)" % (name_or_uuid,
                                                       endpoint))
        return {"name": p.get("name"), "uuid": p.get("uuid"),
                "pubkey": str(pubkey),
                "endpoint": shared.canonical_ipv4_endpoint(endpoint)}, None
    return None, "unknown exit node %r (not in netmap)" % name_or_uuid


# --------------------------------------------------------------------------
# Armed revert (design §7.2): every apply runs under a countdown that
# restores the previous state WITHOUT a human if we never disarm
# --------------------------------------------------------------------------

def systemd_available(run: Runner) -> bool:
    """True when this host has systemd-run (the §7.2 timer mechanism)."""
    return run(["systemd-run", "--version"]).returncode == 0


def revert_argv(*, conf_path: str, server_ip: Optional[str] = None,
                dns_ip: Optional[str] = None,
                netns: Optional[str] = None,
                python: Optional[str] = None) -> List[str]:
    """The revert payload executed when the armed timer fires.

    Runs THIS module as a script (``revert`` subcommand) so the timer's
    command line is a plain, review-visible argv — no shell, no import
    path tricks. ``netns`` wraps it in ``ip netns exec`` for harnesses
    that keep the dataplane in a namespace the systemd service would not
    otherwise see.
    """
    argv = [python or sys.executable, os.path.abspath(__file__),
            "revert", "--conf", conf_path]
    if server_ip:
        argv += ["--server-ip", server_ip]
    if dns_ip:
        argv += ["--dns-ip", dns_ip]
    if netns:
        argv = ["ip", "netns", "exec", netns] + argv
    return argv


def arm_revert_timer(run: Runner, cmd: Sequence[str], *,
                     on_active_s: int = ARMED_REVERT_DEFAULT_S,
                     unit: str = REVERT_UNIT) -> Dict[str, Any]:
    """Arm a one-shot systemd timer: ``cmd`` fires in ``on_active_s``.

    Any stale unit is stopped first (systemd-run refuses to reuse an
    existing unit name). Returns the epoch at which the revert becomes
    due — persisted in the exit state so a later ``status`` can show an
    apply that was never disarmed.
    """
    run(["systemctl", "stop", "%s.timer" % unit])
    # --accuracy-usec: systemd coalesces timers to a 1min grid BY DEFAULT
    # (AccuracySec=1min) — a 180s no-lockout watchdog must actually fire
    # AT 180s, not up to a minute later (proven by the S3-D netns harness
    # where a 6s timer fired at +22s on default accuracy).
    proc = run(["systemd-run", "--quiet", "--unit", unit,
                "--on-active=%d" % int(on_active_s),
                "--timer-property=AccuracySec=1s", "--collect",
                "--", *[str(c) for c in cmd]])
    if proc.returncode != 0:
        return {"ok": False, "unit": unit,
                "error": (proc.stderr or proc.stdout or "").strip()}
    return {"ok": True, "unit": unit,
            "due_epoch": int(time.time()) + int(on_active_s)}


def disarm_revert_timer(run: Runner, unit: str = REVERT_UNIT) -> bool:
    """Cancel the countdown (apply verified good). Idempotent: a unit
    that already fired or never existed makes no difference."""
    a = run(["systemctl", "stop", "%s.timer" % unit])
    run(["systemctl", "stop", "%s.service" % unit])
    return a.returncode == 0


def revert_timer_active(run: Runner, unit: str = REVERT_UNIT) -> bool:
    proc = run(["systemctl", "is-active", "%s.timer" % unit])
    return (proc.stdout or "").strip() == "active"


# --------------------------------------------------------------------------
# enable / disable / status orchestration
# --------------------------------------------------------------------------

def enable_exit(*, privkey: str, client_ip: str, target: Dict[str, Any],
                server_ip: str, control_port: int,
                dns_ip: Optional[str] = None,
                lan_cidrs: Optional[Sequence[str]] = None,
                kill_switch: bool = True,
                conf_dir: str = DEFAULT_CONF_DIR,
                run: Runner = default_runner,
                mtu: int = 1420,
                probe_dst: str = "8.8.8.8",
                probe_dst6: str = "2001:4860:4860::8888",
                route_ipv6: bool = False,
                client_ipv6: Optional[str] = None,
                require_ipv6_route: bool = True,
                dns_through_exit: bool = False,
                armed_revert_s: Optional[int] = ARMED_REVERT_DEFAULT_S,
                revert_netns: Optional[str] = None,
                verify_egress: bool = True,
                egress_probe_port: int = 443) -> Dict[str, Any]:
    """Turn the exit on. Refuses (ok=False + reasons) or rolls back.

    Never leaves a half-enabled state: a failed post-up verification runs
    the full disable path before returning, and the whole apply runs
    under the armed revert timer (§7.2) unless explicitly disabled with
    ``armed_revert_s=0`` — a host without systemd-run is then refused
    outright, because an unguarded apply is exactly the lockout class the
    design forbids.

    S3-D policy knobs (defaults are the safe edge):
      * ``route_ipv6`` + ``client_ipv6``: route ``::/0`` into the exit.
        Without them, a dual-stack client is REFUSED when the feature
        policy ``require_ipv6_route`` (default true) is in force —
        half-tunnelled v6 is a leak, never a partial feature. A v4-only
        client is allowed and gets the nft v6 guard against RA surprise.
      * ``dns_through_exit``: opt out of the DNS bypass — the exit node
        then sees the client's DNS queries (disclosed in the result).

    S3-F2b live-tunnel verification (``verify_egress=True``, the default):
    after ``wg-quick up`` the tunnel must prove it CARRIES traffic — a
    real TCP egress probe to ``probe_dst:egress_probe_port`` through the
    default route (a failed probe reads the WireGuard handshake only to
    attribute the failure: no handshake = exit not serving; handshake but
    no carry = exit-side apply/forwarding missing). An exit node that
    never applied its server-rendered contract (S4 wires the serving-side
    apply) shows up here as a dead tunnel and rolls back, instead of a
    "success" behind a kill switch that would blackhole all egress.
    Harnesses without a serving peer may pass ``verify_egress=False``;
    the route/sysctl/kill-switch checks above still run either way.
    """
    rp_conf = os.path.realpath(conf_dir)
    if (apparmor_confines_wg_quick()
            and rp_conf != _ETC_WIREGUARD
            and not rp_conf.startswith(_ETC_WIREGUARD + os.sep)):
        return {"ok": False,
                "refusals": ["this host confines wg-quick with an AppArmor "
                             "profile (enforce mode): the wg-exit0 conf "
                             "must live under %s — the confined wg-quick "
                             "cannot read %s" % (_ETC_WIREGUARD, conf_dir)]}

    # ---- S3-D IPv6 refuse-or-route gate (T13), BEFORE any change -------
    v6_direct = detect_ipv6_egress(run)
    if route_ipv6 and not client_ipv6:
        return {"ok": False,
                "refusals": ["route_ipv6 requires client_ipv6 (a v6 tunnel "
                             "address): wg-quick installs no v6 default "
                             "route without one, so the promise would be a "
                             "silent no-op"]}
    if v6_direct and not route_ipv6 and require_ipv6_route:
        return {"ok": False,
                "refusals": ["dual-stack client: IPv6 default route via %s "
                             "would bypass the exit (half-tunnel = leak). "
                             "Set exit.route_ipv6=true (with a v6 tunnel "
                             "address) to route ::/0 through the exit; an "
                             "operator may instead clear features "
                             "exit.require_ipv6_route to accept direct v6 "
                             "explicitly"
                             % ("dev %s" % v6_direct[1])]}
    if not route_ipv6 and v6_direct and not require_ipv6_route:
        logger.warning("require_ipv6_route disabled: IPv6 keeps egressing "
                       "direct (dev %s) while the exit is active",
                       v6_direct[1])
    # Fail-closed v6 guard: policy in force and v6 not tunnelled => v6
    # egress is tunnel-or-nothing for the life of the exit (kills the
    # RA-appears-mid-session leak too). Needs the kill-switch chain home.
    ipv6_guard = bool(kill_switch and require_ipv6_route and not route_ipv6)

    # ---- armed revert (§7.2): arm BEFORE touching the dataplane --------
    armed_revert: Optional[int] = None
    revert_unit: Optional[str] = None
    guarded = bool(armed_revert_s and int(armed_revert_s) > 0)
    conf_path = os.path.join(conf_dir, EXIT_CONF_NAME)
    dns_local = dns_is_local(run, dns_ip) if dns_ip else False
    bypass_dns = None if (dns_through_exit or not dns_ip or dns_local) \
        else dns_ip
    if guarded:
        if not systemd_available(run):
            return {"ok": False,
                    "refusals": ["this host has no systemd-run: applying "
                                 "the exit without the armed revert timer "
                                 "(design §7.2) risks locking out the "
                                 "control plane — refusing. (Explicit "
                                 "unguarded apply: armed_revert_s=0.)"]}
        payload = revert_argv(conf_path=conf_path, server_ip=server_ip,
                              dns_ip=bypass_dns, netns=revert_netns)
        arm = arm_revert_timer(run, payload,
                               on_active_s=int(armed_revert_s or 0))
        if not arm["ok"]:
            return {"ok": False,
                    "refusals": ["cannot arm the revert timer: %s"
                                 % arm.get("error")]}
        armed_revert, revert_unit = int(arm["due_epoch"]), str(arm["unit"])

    gw = detect_default_gateway(run)
    if gw is None:
        if guarded:
            disarm_revert_timer(run)
        return {"ok": False, "refusals": ["no main-table default route — "
                                          "cannot compute a physical "
                                          "bypass gateway"]}
    gateway, phys = gw
    lan = list(lan_cidrs) if lan_cidrs is not None else detect_lan_cidrs(run)

    plan = ensure_bypass(run, server_ip, gateway, phys, dns_ip=bypass_dns)
    refusals = preflight(run, plan, server_ip, control_port)
    if refusals:
        remove_bypass(run, server_ip, dns_ip=bypass_dns)
        if guarded:
            disarm_revert_timer(run)
        return {"ok": False, "refusals": refusals}

    try:
        conf = render_exit_wg_conf(
            privkey, client_ip, target["pubkey"], target["endpoint"],
            server_ip=server_ip, lan_cidrs=lan,
            dns_ip=bypass_dns,
            kill_switch=kill_switch, mtu=mtu,
            route_ipv6=route_ipv6,
            client_ipv6=client_ipv6 if route_ipv6 else None,
            ipv6_guard=ipv6_guard)
    except ValueError as exc:
        # R8-P1C: the SAME bypass we installed must come down — the DNS
        # half (pref 101 rule + host route) included, or a forced
        # failure with --dns-ip leaks it under the default route.
        remove_bypass(run, server_ip, dns_ip=bypass_dns)
        if guarded:
            disarm_revert_timer(run)
        return {"ok": False, "refusals": [str(exc)]}

    path = write_exit_conf(conf, conf_dir=conf_dir)
    up = run(["wg-quick", "up", path])
    if up.returncode != 0:
        # Bypass (harmless) may exist and the conf is written; leave the
        # timer ARMED — its payload is exactly this cleanup. The revert
        # fires within the window with no human.
        return {"ok": False,
                "refusals": ["wg-quick up failed: %s"
                             % (up.stderr or up.stdout or "").strip()],
                "armed_revert": armed_revert,
                "cleanup": ("armed revert will clean up by epoch %d"
                            % armed_revert) if armed_revert else None}

    # enable owns the documented sysctls too (PostUp set them, but the
    # return value must REPORT them and they must hold even if a conf
    # later loses the PostUp line — idempotent re-apply).
    sysctl_failures = apply_sysctls(run)

    problems: List[str] = []
    if sysctl_failures:
        problems += sysctl_failures
    # 1. default egress now via wg-exit0 (Table=auto keeps it OUT of the
    # main table, so this must be a route LOOKUP, not `route show default`)
    got_egress = run(["ip", "route", "get", probe_dst])
    if ("dev %s" % EXIT_INTERFACE) not in (got_egress.stdout or ""):
        problems.append("internet route to %s does not resolve via %s "
                        "after wg-quick up (got: %r)"
                        % (probe_dst, EXIT_INTERFACE,
                           (got_egress.stdout or "").strip()))
    # 2. control path bypass NOT swallowed by the tunnel
    got = run(["ip", "route", "get", server_ip])
    if EXIT_INTERFACE in (got.stdout or ""):
        problems.append("control-plane route to %s resolves via %s — "
                        "bypass broken" % (server_ip, EXIT_INTERFACE))
    # 3. control plane still reachable with the tunnel up
    if not tcp_probe(run, server_ip, control_port):
        problems.append("control-plane TCP connect FAILED with %s up"
                        % EXIT_INTERFACE)
    # 4. kill switch actually installed when required
    if kill_switch:
        chain = run(["nft", "-t", "list", "chain", "inet", NFT_TABLE,
                     NFT_CHAIN])
        if "drop" not in (chain.stdout or ""):
            problems.append("kill-switch chain missing its drop rule")
    # 5. S3-D: the IPv6 promise kept in BOTH directions
    got6 = run(["ip", "-6", "route", "get", probe_dst6])
    out6 = got6.stdout or ""
    if route_ipv6:
        if ("dev %s" % EXIT_INTERFACE) not in out6:
            problems.append("route_ipv6 set but %s does not resolve via %s "
                            "(got: %r)" % (probe_dst6, EXIT_INTERFACE,
                                           out6.strip()))
    elif ipv6_guard and ("dev %s " % phys) in out6:
        problems.append("IPv6 to %s resolves direct via %s while the exit "
                        "is active (v6 guard ineffective?)"
                        % (probe_dst6, phys))
    # 5b. S3-F2b: the tunnel must CARRY traffic, not just own the route.
    # An exit node that never applied its server-rendered contract (S4)
    # still installs the client route, so checks 1-5 above pass against a
    # dead peer — the kill switch would then blackhole all egress behind
    # a reported "success". Proof of life: a real TCP connect through the
    # default route to the probe target (which itself drives a WireGuard
    # handshake — WG is lazy, so the handshake value is read only as
    # ATTRIBUTION after a failure, never as the primary gate).
    if verify_egress:
        if not tcp_probe(run, probe_dst, egress_probe_port):
            hs = run(["wg", "show", EXIT_INTERFACE, "latest", "handshake"])
            hs_out = (hs.stdout or "").strip()
            live = hs_out.isdigit() and int(hs_out) > 0
            problems.append(
                "real-egress TCP probe to %s:%d failed while the route "
                "resolves via %s (latest handshake %r: %s) — the tunnel "
                "carries no traffic; the kill switch would blackhole "
                "egress behind a 'successful' enable"
                % (probe_dst, egress_probe_port, EXIT_INTERFACE,
                   hs_out or "?",
                   "handshake OK — far end is not forwarding/NATing "
                   "(exit-side apply missing)" if live else
                   "no handshake — the exit node is not serving"))
    # 6. S3-D: the safety net must still be armed at verification time —
    # a vanished timer means we are applying unguarded (§7.2 forbids)
    if guarded and not revert_timer_active(run):
        problems.append("armed revert timer %s is not active — refusing "
                        "to keep an unguarded apply" % REVERT_UNIT)

    if problems:
        logger.error("exit enable verification failed: %s — rolling back",
                     problems)
        res = disable_exit(conf_path=path, server_ip=server_ip,
                           dns_ip=bypass_dns, run=run)
        rolled_back = bool(res["ok"])
        # A FAILED rollback leaves the timer ARMED on purpose: the armed
        # payload is idempotent and is then the only cleanup — exactly
        # the §7.2 contract. (A disarm that fails after a good rollback
        # is harmless: the fired payload finds everything already down.)
        disarmed = not guarded
        if rolled_back and guarded:
            disarmed = disarm_revert_timer(run)
        out = {"ok": False, "refusals": problems,
               "rolled_back": rolled_back,
               "armed_revert": None if disarmed else armed_revert}
        if guarded and not disarmed:
            out["armed_revert_note"] = (
                "armed revert still fires by epoch %d%s"
                % (int(armed_revert or 0),
                  "" if rolled_back else
                  " — the rollback also failed, so the countdown is the "
                  "only cleanup"))
        return out

    # verified good — ONLY now cancel the countdown
    if guarded and not disarm_revert_timer(run):
        disable_exit(conf_path=path, server_ip=server_ip,
                     dns_ip=bypass_dns, run=run)
        disarm_revert_timer(run)
        return {"ok": False,
                "refusals": ["could not disarm the revert timer — a "
                             "verified exit would still be torn down by "
                             "the countdown; rolled back"],
                "rolled_back": True}

    disclosures = []
    if dns_through_exit:
        disclosures.append("the exit node now sees your DNS queries "
                           "(exit.dns_through_exit=true)")
    if not route_ipv6:
        disclosures.append("IPv6 is not routed through the exit (%s)"
                           % ("dropped while active (v6 guard)"
                              if ipv6_guard else
                              "operator waived require_ipv6_route"))
    return {"ok": True, "refusals": [], "conf_path": path,
            "gateway": gateway, "phys_if": phys, "lan_cidrs": lan,
            "kill_switch": kill_switch,
            "route_ipv6": bool(route_ipv6),
            "dns_through_exit": bool(dns_through_exit),
            # R8-P1C: the DNS IP the bypass ACTUALLY protects (None when
            # DNS goes through the exit or is materialised locally). The
            # CLI persists this so disable removes exactly what enable
            # installed — re-detecting resolv.conf at disable time can
            # name a DIFFERENT server (or none) and strand the pref-101
            # rule + host route under the tunnel's default route.
            "bypass_dns": bypass_dns,
            "ipv6_guard": ipv6_guard,
            "armed_revert": armed_revert, "revert_unit": revert_unit,
            "disclosures": disclosures}


def disable_exit(*, conf_path: str = os.path.join(DEFAULT_CONF_DIR,
                                                  EXIT_CONF_NAME),
                 server_ip: Optional[str] = None,
                 dns_ip: Optional[str] = None,
                 run: Runner = default_runner) -> Dict[str, Any]:
    """Turn the exit off: wg-quick down (PreDown flushes the kill switch)
    then remove the bypass. Returns the measured down duration."""
    t0 = time.monotonic()
    proc = run(["wg-quick", "down", conf_path])
    elapsed = time.monotonic() - t0
    if proc.returncode != 0:
        logger.warning("wg-quick down %s exited %d: %s", conf_path,
                       proc.returncode, (proc.stderr or "").strip())
    if server_ip:
        remove_bypass(run, server_ip, dns_ip=dns_ip)
    return {"ok": proc.returncode == 0, "down_seconds": elapsed}


def exit_status(*, conf_path: str = os.path.join(DEFAULT_CONF_DIR,
                                                 EXIT_CONF_NAME),
                server_ip: Optional[str] = None,
                run: Runner = default_runner) -> Dict[str, Any]:
    """Local-only observation of the exit dataplane (no server round-trip)."""
    link = run(["ip", "link", "show", EXIT_INTERFACE])
    out = link.stdout or ""
    # A live WireGuard device prints "state UNKNOWN" (no carrier
    # management); administrative up-ness is the IFF_UP flag in the
    # <POINTOPOINT,NOARP,UP,LOWER_UP> token (verified on real kernel,
    # S3-C netns). Accept the flag list, keep "state UP" for fakes.
    flags = set()
    m = re.search(r"<([A-Z_|,]+)>", out)
    if m:
        flags = set(re.split(r"[,_|]", m.group(1)))
    up = (link.returncode == 0
          and ("UP" in flags or "state UP" in out))
    fw = run(["wg", "show", EXIT_INTERFACE, "fwmark"])
    fwmark = (fw.stdout or "").strip() if fw.returncode == 0 else ""
    chain = run(["nft", "-t", "list", "chain", "inet", NFT_TABLE, NFT_CHAIN])
    ks = chain.stdout or ""
    route_get = ""
    if server_ip:
        route_get = (run(["ip", "route", "get", server_ip]).stdout or "").strip()
    # R8-P1C: prefs 100/101 may ALSO hold the serving selection rules
    # (iif wg-exit0 / fwmark 0x1/0x1) — those are not bypass rules. A
    # bypass rule is identified by its explicit destination, so report
    # only dst-carrying rules here (status honesty on coexisting nodes).
    rules = [e for e in _ip_json(run, "rule", "show")
             if e.get("priority") in (RULE_PREF_CONTROL, RULE_PREF_DNS)
             and e.get("dst") not in (None, "all", "")]
    return {
        "interface_up": up,
        "fwmark": fwmark,
        "kill_switch_rule": "drop" in ks,
        "bypass_rules": [{"pref": e.get("priority"), "to": e.get("dst")}
                         for e in rules],
        "control_route_get": route_get,
        "control_via_exit": EXIT_INTERFACE in route_get,
        "rp_filter": read_rp_filter(run),
        "conf_exists": os.path.exists(conf_path),
        "revert_timer_active": revert_timer_active(run),
    }


# --------------------------------------------------------------------------
# Exit-SIDE apply of the server-rendered contract (S3-B exit_self.dataplane)
# --------------------------------------------------------------------------

def resolve_egress(run: Runner, dataplane: Dict[str, Any]) -> str:
    """Real egress device for the ``auto:default-route`` placeholder."""
    out = ((dataplane.get("nat") or {}).get("masquerade") or {}) \
        .get("out_interface") or EGRESS_AUTO
    if out != EGRESS_AUTO:
        return str(out)
    gw = detect_default_gateway(run)
    if gw is None:
        raise ValueError("cannot resolve egress '%s': no default route"
                         % EGRESS_AUTO)
    return gw[1]


def apply_exit_dataplane(dataplane: Dict[str, Any], *,
                         run: Runner = default_runner,
                         nft_path: Optional[str] = None) -> Dict[str, Any]:
    """Apply the server-rendered exit-node dataplane contract verbatim:
    egress placeholder resolved on-host, sysctls in rendered order (the
    ip_forward-resets-conf trap makes order load-bearing), nft script
    as-is (idempotent, single table inet shomescale_exit)."""
    egress = resolve_egress(run, dataplane)
    script = str(dataplane.get("nft_script") or "")
    if not script:
        raise ValueError("dataplane contract carries no nft_script")
    script = script.replace(EGRESS_AUTO, egress)
    path = nft_path or "/run/shomescale-exit-dataplane.nft"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(script)
    sysctl_pairs = [(str(k), str(v))
                    for k, v in (dataplane.get("sysctls") or {}).items()]
    failures = apply_sysctls(run, sysctl_pairs)
    nft = run(["nft", "-f", path])
    if nft.returncode != 0:
        failures.append("nft -f %s: %s" % (path, (nft.stderr or "").strip()))
    return {"ok": not failures, "egress": egress, "failures": failures}


# --------------------------------------------------------------------------
# SERVING side (S4): consume exit_self.dataplane — bring up wg-exit0, the
# per-client /32 host routes, the dedicated `exit` routing table, NAT and
# the antispoof contract on the node that the server says is serving.
# --------------------------------------------------------------------------
#
# Routing-table choice (S4 binding decision, documented per the card):
# the mesh wg0 already owns every peer's <client_ip>/32 in the MAIN table,
# and the exit contract wants the same /32 dev wg-exit0. The exit dataplane
# therefore installs its per-client /32 host routes in a DEDICATED routing
# table — name `exit`, numeric id 100 — and NEVER touches the main table
# (asserted verbatim in the netns rows: `ip -j route show table main` is
# byte-identical before and after a serve apply/disable). Selection into
# table 100 is per-session, matching the decision's semantics — "return
# traffic for sessions that ARRIVED on wg-exit0 resolves via wg-exit0;
# locally-generated mesh traffic keeps main-table wg0 authority":
#
#   * `ip rule iif wg-exit0 lookup 100 priority 100` (mandated) covers the
#     FORWARD direction: packets that arrived on wg-exit0 resolve their
#     client-side /32 from table 100; a miss falls through to main.
#   * Reply packets of an exit session, however, ARRIVE ON THE WAN UPLINK
#     (iif = egress dev), so an `iif wg-exit0` rule can never match them —
#     verified on this kernel before writing this comment. The return
#     selection is therefore completed with a session mark in a companion
#     nft table (`inet shomescale_exit_serve`, outside the golden contract
#     table, so the S3-B render is still applied VERBATIM): the first
#     packet of a session arriving on wg-exit0 stamps conntrack mark 0x1
#     (`ct mark set`), every later packet of that conn restores it onto
#     the skb (`meta mark set ct mark` — NOT the oft-quoted
#     `ct mark set ct mark`, which re-stamps only the conntrack entry and
#     leaves skb->mark zero on this kernel), and `ip rule
#     fwmark 0x1/0x1 lookup 100 priority 101` routes the
#     reply back out wg-exit0. Sessions that never touched wg-exit0 keep
#     main-table authority exactly as before.
#
# Teardown (serve-disable, and reconcile when the server stops showing a
# serving contract — revoke/withdraw) removes EVERYTHING the applier owns:
# wg-exit0, its conf and .sync files, the table-100 /32 routes, both ip
# rules, both nft tables, and restores the sysctls it changed — from the
# FIRST-captured backup, which a re-apply never overwrites with its own
# values (see the poisoning guard in enable_exit_serving). The main table
# is never in that set because it is never in the apply set. Zero orphans
# is an acceptance row.

SERVE_RT_TABLE = 100                  # numeric id mandated by the decision
SERVE_RT_TABLE_NAME = "exit"          # rt_tables alias for humans
SERVE_RULE_IIF_PREF = 100             # iif wg-exit0 lookup 100 (mandated)
SERVE_RULE_MARK_PREF = 101            # fwmark 0x1 lookup 100 (return path)
SERVE_CT_MARK = "0x1"
SERVE_CT_TABLE = "shomescale_exit_serve"
SERVE_DEFAULT_PORT = 51820            # well-known wg-exit0 listen port
RT_TABLES_PATH = "/etc/iproute2/rt_tables"


def _iface_up(run: Runner, iface: str = EXIT_INTERFACE) -> bool:
    return run(["ip", "link", "show", iface]).returncode == 0


def _table_routes(run: Runner, table: int) -> List[Dict[str, Any]]:
    return _ip_json(run, "route", "show", "table", str(table)) or []


def _ensure_table_route(run: Runner, dst: str, dev: str,
                        table: int = SERVE_RT_TABLE) -> None:
    run(["ip", "route", "replace", dst, "dev", dev, "table", str(table)])


def _rule_lines(run: Runner) -> List[str]:
    """`ip rule show` as text lines (robust across iproute2 JSON drift —
    we match pref + tokens, not key names)."""
    return (run(["ip", "rule", "show"]).stdout or "").splitlines()


def _serve_rule_present(run: Runner, pref: int, token: str) -> bool:
    return any(line.strip().startswith("%d:" % pref) and token in line
               for line in _rule_lines(run))


def _drop_rule_pref(run: Runner, pref: int,
                    tokens: Optional[Sequence[str]] = None) -> None:
    """Delete rules at `pref` (idempotent; keeps deleting until no rule
    matches — bounded).

    R8-P1C ownership rule: prefs 100/101 are SHARED between the serving
    selection rules and the exit-CLIENT control/DNS bypass (`to
    <server>/32 lookup main` pref 100 / DNS pref 101) — the kernel
    happily keeps several rules per pref (verified on a real kernel in a
    netns). Deleting EVERYTHING at a pref therefore wipes a coexisting
    bypass and can lock the control plane out, so callers pass the exact
    selector tokens of the rule they OWN (`iif wg-exit0`,
    `fwmark 0x1/0x1`): with tokens, only rules whose `ip rule show` line
    contains EVERY token are deleted, via iproute2's selector-matching
    delete (`ip rule del pref N <selector>`, verified netns)."""
    toks = [str(t) for t in (tokens or [])]
    for _ in range(8):
        if not any(l.strip().startswith("%d:" % pref)
                   and (not toks or all(t in l for t in toks))
                   for l in _rule_lines(run)):
            return
        run(["ip", "rule", "del", "pref", str(pref)] + toks)


def _replace_rule(run: Runner, pref: int,
                  tokens: Sequence[str]) -> None:
    """Idempotent, OWNERSHIP-SCOPED rule placement. `ip rule replace`
    DOES NOT EXIST in iproute2 (rc 255 'Command "replace" is unknown' —
    verified on iproute2-6.19), so a replace is del + re-add with the
    pref pinned. The kernel allows several rules per pref, which is why
    the del pass is load-bearing for idempotency — and why the del pass
    is scoped to THIS rule's match selector (the tokens before
    `lookup`): re-applying a serve rule must never touch a foreign rule
    sharing the pref (R8-P1C)."""
    toks = [str(t) for t in tokens]
    selector = toks[:toks.index("lookup")] if "lookup" in toks else toks
    _drop_rule_pref(run, pref, selector)
    run(["ip", "rule", "add", "priority", str(pref)] + toks)


def ensure_table_alias(path: str = RT_TABLES_PATH,
                       table_id: int = SERVE_RT_TABLE,
                       name: str = SERVE_RT_TABLE_NAME) -> bool:
    """Append '<id> <name>' to rt_tables when nothing maps that id yet —
    a naming ALIAS only (the applier always uses the numeric id, so the
    dataplane works even where the file is read-only). Returns True when
    the alias is (now) mapped to `name`. Never rewrites or removes
    existing mappings; the alias is intentionally left behind by
    teardown (it is not dataplane state — zero-orphan applies to routes,
    rules, NAT, nft and the interface)."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return False
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if parts and parts[0] == str(table_id):
            return len(parts) > 1 and parts[1] == name
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write("%d %s\n" % (table_id, name))
        return True
    except OSError:
        return False


def render_serve_wg_conf(privkey: str, exit_ip: str,
                         client_peers: Sequence[Dict[str, str]], *,
                         listen_port: int, mtu: int = 1420) -> str:
    """Render the SERVING-side wg-exit0 wg-quick conf.

    ``Table = off`` is load-bearing: wg-quick must NOT install the peer
    AllowedIPs /32 routes into the main table — they belong to the
    dedicated exit table, and the main table is never touched (S4
    decision). The per-client /32 routes are installed explicitly by
    :func:`enable_exit_serving`. Peers list ONLY their own /32 (never a
    default) — AllowedIPs here is the per-client antispoof floor inside
    WireGuard itself.
    """
    if not _SAFE_RE.match(str(privkey)):
        raise ValueError("refusing to render serve conf: unsafe PrivateKey")
    try:
        exit_addr = str(ipaddress.ip_address(exit_ip))
    except ValueError:
        raise ValueError("refusing to render serve conf: bad exit_ip %r"
                         % exit_ip) from None
    lines = [
        "[Interface]",
        "Address = %s/32" % exit_addr,
        "PrivateKey = %s" % privkey,
        "Table = off",
        "MTU = %d" % int(mtu),
        "ListenPort = %d" % int(listen_port),
    ]
    seen = set()
    for p in client_peers:
        pub = str(p.get("pubkey") or "")
        cip = str(p.get("client_ip") or "")
        if not _SAFE_RE.match(pub):
            raise ValueError("refusing to render serve conf: unsafe pubkey")
        try:
            cip = str(ipaddress.ip_address(cip))
        except ValueError:
            raise ValueError("refusing to render serve conf: bad "
                             "client_ip %r" % cip) from None
        if cip in seen:
            continue
        seen.add(cip)
        lines += ["", "[Peer]", "PublicKey = %s" % pub,
                  "AllowedIPs = %s/32" % cip]
    lines.append("")
    return "\n".join(lines)


def _serve_ct_script() -> str:
    """Companion conntrack-mark table (S4 return-path completion). Lives
    OUTSIDE the golden shomescale_exit table so the server-rendered
    contract is still applied verbatim."""
    return (
        "#!/sbin/nft -f\n"
        "# shomescale exit SERVE companion (S4): per-session stamp/restore\n"
        "# of connmark %s for sessions that arrive on %s. Rule 1 marks the\n"
        "# forward direction AND its conntrack entry; rule 2 restores the\n"
        "# connmark onto the skb of every later packet of a marked conn —\n"
        "# including the replies, which arrive on the WAN uplink and are\n"
        "# therefore unreachable for any `iif %s` rule. RESTORE MUST BE\n"
        "# `meta mark set ct mark`: on the real kernel `ct mark set ct mark`\n"
        "# re-stamps the CONNTRACK mark but leaves skb->mark untouched\n"
        "# (measured with counter probes: 0 packets carry skb mark 0x1 with\n"
        "# the ct-mark idiom, every reply with this one), and the fwmark\n"
        "# routing rule reads skb->mark — so the idiom silently no-ops the\n"
        "# return path.\n"
        "table inet %s {\n"
        "  chain prerouting {\n"
        "    type filter hook prerouting priority -100; policy accept;\n"
        "    iifname \"%s\" ct mark set %s\n"
        "    ct mark != 0 meta mark set ct mark\n"
        "  }\n"
        "}\n"
        % (SERVE_CT_MARK, EXIT_INTERFACE, EXIT_INTERFACE, SERVE_CT_TABLE,
           EXIT_INTERFACE, SERVE_CT_MARK)
    )


def _nft_table_present(run: Runner, table: str) -> bool:
    return run(["nft", "list", "table", "inet", table]).returncode == 0


def antispoof_drop_counter(run: Runner) -> Optional[int]:
    """Packets dropped by the contract's antispoof rule (None when the
    rule is not applied)."""
    out = run(["nft", "-a", "list", "chain", "inet", NFT_TABLE,
               "forward"]).stdout or ""
    m = re.search(r"counter packets (\d+)", out)
    return int(m.group(1)) if m else None


def serve_egress_rule_counter(run: Runner) -> Optional[int]:
    """Packets hit by the contract's masquerade rule (NAT attribution)."""
    out = run(["nft", "-a", "list", "chain", "inet", NFT_TABLE,
               "nat"]).stdout or ""
    m = re.search(r"masquerade.*?counter packets (\d+)", out)
    if m:
        return int(m.group(1))
    m = re.search(r"counter packets (\d+)", out)
    return int(m.group(1)) if m else None


def _syncconf_text(conf: str) -> str:
    """`wg syncconf` parses the ``wg showconf`` format — wg-quick-only
    keys (Address, Table, Pre/PostUp/Down, SaveConfig) are NOT valid
    there ('Line unrecognized: Address=...', verified on the real wg
    tool). MTU is rejected there too ('Line unrecognized: MTU=1420',
    also verified) — and harmlessly so: wg-quick applied the MTU when it
    created the link, syncconf only syncs keys/peers. Keep only
    kernel-level config."""
    quick_only = ("address", "table", "mtu", "preup", "predown", "postup",
                  "postdown", "saveconfig")
    out = []
    for line in conf.splitlines():
        key = line.split("=", 1)[0].strip().lower() if "=" in line else ""
        if key in quick_only:
            continue
        out.append(line)
    return "\n".join(out) + "\n"


def enable_exit_serving(*, privkey: str, exit_ip: str,
                        client_peers: Sequence[Dict[str, str]],
                        dataplane: Dict[str, Any],
                        listen_port: int = SERVE_DEFAULT_PORT,
                        conf_dir: str = DEFAULT_CONF_DIR,
                        prior_sysctl_backup: Optional[
                            Dict[str, Optional[str]]] = None,
                        run: Runner = default_runner,
                        nft_path: str = "/run/shomescale-exit-serve.nft",
                        ct_nft_path: str = "/run/shomescale-exit-serve-ct.nft",
                        rt_tables_path: str = RT_TABLES_PATH,
                        mtu: int = 1420) -> Dict[str, Any]:
    """Apply the server-rendered contract on THIS node as the SERVING exit.

    Idempotent: a re-apply on a contract change rewrites the conf, syncs
    wg peers live (``wg syncconf``), re-places every route/rule (replace,
    not add) and re-loads the golden nft script (whose table/chain
    definitions are themselves atomic replaces). Re-apply on a CHANGED
    listen port is refused (the port is wg-quick-up state; teardown then
    enable is the honest path).

    Failure at any verification step rolls back through the full
    teardown — a serving node never half-serves. `prior_sysctl_backup`
    is the PREVIOUS persisted serve-state backup: re-applying a contract
    keeps the first-captured value for any key whose current value is
    the contract's own (the applier never banks its own output), so
    teardown after ANY number of re-applies restores the pre-serve
    values. Returns
    {ok, refused?, failures, egress, listen_port, clients, sysctl_backup}.
    """
    if (apparmor_confines_wg_quick()
            and os.path.realpath(conf_dir) != _ETC_WIREGUARD
            and not os.path.realpath(conf_dir).startswith(
                _ETC_WIREGUARD + os.sep)):
        return {"ok": False, "refused": True,
                "failures": ["this host confines wg-quick with an AppArmor "
                             "profile (enforce mode): the serve conf must "
                             "live under %s" % _ETC_WIREGUARD]}
    peers = [{"pubkey": str(p["pubkey"]), "client_ip": str(p["client_ip"])}
             for p in client_peers]
    try:
        conf = render_serve_wg_conf(privkey, exit_ip, peers,
                                    listen_port=int(listen_port), mtu=mtu)
    except ValueError as exc:
        return {"ok": False, "refused": True, "failures": [str(exc)]}

    conf_path = os.path.join(conf_dir, EXIT_CONF_NAME)
    live_port = _serve_listen_port(run)
    if _iface_up(run) and live_port is not None \
            and live_port != int(listen_port):
        return {"ok": False, "refused": True,
                "failures": ["%s is already up on port %d but %d was "
                             "requested — run serve disable first (a live "
                             "listen-port change is a teardown, not a "
                             "re-apply)"
                             % (EXIT_INTERFACE, live_port, listen_port)]}

    # R10-M3 (audit t_1122cfc9): two WireGuard interfaces in one network
    # namespace cannot bind the same UDP listen port — with both defaults
    # (51820) a co-located mesh member + exit server dies inside
    # wg-quick-up. Refuse LOUDLY before touching anything, with the
    # documented split recipe (the mesh keeps the well-known port; the
    # exit moves off it).
    mesh_port = _mesh_listen_port(run)
    if mesh_port is not None and mesh_port == int(listen_port):
        return {"ok": False, "refused": True,
                "failures": [
                    "mesh interface %s already binds UDP %d — one host "
                    "cannot serve the exit on the same listen port; "
                    "re-run serve enable with a different port "
                    "(e.g. --listen-port %d, docs/EXIT-NODES.md "
                    "'Co-located mesh + exit')"
                    % (MESH_INTERFACE, mesh_port, int(listen_port) + 1)]}

    # Remember the sysctls the contract will change, so teardown restores
    # THIS node's prior values instead of guessing. RE-APPLY POISONING
    # GUARD (S4-D-2): after the first apply the CURRENT value of a GLOBAL
    # contract key IS the applier's own value — banking it would replace
    # the original backup and leave the change permanent past disable.
    # So when a persisted prior backup exists AND the current value
    # equals the contract's rendered value (the only writer of that value
    # is this applier), keep the FIRST-captured value; a current value
    # the applier did not set is trusted as the new baseline.
    contract_sysctls = dataplane.get("sysctls") or {}
    prior_backup = prior_sysctl_backup or {}
    sysctl_backup: Dict[str, Optional[str]] = {}
    for key, want in contract_sysctls.items():
        key = str(key)
        if ".conf.%s." % EXIT_INTERFACE in key:  # per-interface: dies
            continue                            # with wg-exit0; GLOBAL
                                                # conf.all.* keys do NOT
                                                # match this and are
                                                # backed up + restored
        probe = run(["sysctl", "-e", "-n", key])
        v = (probe.stdout or "").strip()
        current = v if v else None
        if key in prior_backup and current == str(want).strip():
            sysctl_backup[key] = prior_backup[key]
        else:
            sysctl_backup[key] = current

    ensure_table_alias(rt_tables_path)
    path = write_exit_conf(conf, conf_dir=conf_dir, name=EXIT_CONF_NAME)

    failures: List[str] = []
    if _iface_up(run):
        # re-apply rides a syncconf-format COPY of the conf (see
        # _syncconf_text); the wg-quick conf on disk stays the teardown
        # handle and keeps its Address/Table keys.
        sync_path = path + ".sync"
        # the syncconf copy carries the PRIVATE KEY too, so it gets the
        # same tmp+chmod 0600+rename discipline as write_exit_conf
        # (S4-D-3: a plain open() ran under the default umask); a crash
        # between here and the unlink leaves a .sync orphan that
        # disable_exit_serving sweeps.
        sync_tmp = sync_path + ".tmp"
        # R8-P1C: 0600 AT OPEN TIME — a plain open() honoured the
        # process umask (0 inside the daemon) and exposed the PRIVATE
        # KEY until the chmod landed; fsync before the atomic publish.
        _fd = os.open(sync_tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                      0o600)
        with os.fdopen(_fd, "w") as f:
            f.write(_syncconf_text(conf))
            f.flush()
            os.fsync(f.fileno())
        os.replace(sync_tmp, sync_path)
        sync = run(["wg", "syncconf", EXIT_INTERFACE, sync_path])
        try:
            os.unlink(sync_path)
        except OSError:
            pass
        if sync.returncode != 0:
            failures.append("wg syncconf failed: %s"
                            % ((sync.stderr or sync.stdout or "").strip()))
    else:
        up = run(["wg-quick", "up", path])
        if up.returncode != 0:
            return {"ok": False, "refused": False,
                    "failures": ["wg-quick up failed: %s"
                                 % (up.stderr or up.stdout or "").strip()],
                    "sysctl_backup": sysctl_backup}

    # dedicated table selection (see the section comment for WHY both)
    _replace_rule(run, SERVE_RULE_IIF_PREF,
                  ["iif", EXIT_INTERFACE, "lookup", str(SERVE_RT_TABLE)])
    _replace_rule(run, SERVE_RULE_MARK_PREF,
                  ["fwmark", "%s/%s" % (SERVE_CT_MARK, SERVE_CT_MARK),
                   "lookup", str(SERVE_RT_TABLE)])

    # per-client /32 host routes -> table exit (100); NEVER the main table
    for p in peers:
        _ensure_table_route(run, "%s/32" % p["client_ip"], EXIT_INTERFACE)

    # companion connmark table, then the GOLDEN contract VERBATIM
    with open(ct_nft_path, "w") as f:
        f.write(_serve_ct_script())
    ct = run(["nft", "-f", ct_nft_path])
    if ct.returncode != 0:
        failures.append("nft -f %s: %s"
                        % (ct_nft_path, (ct.stderr or "").strip()))
    try:
        applied = apply_exit_dataplane(dataplane, run=run, nft_path=nft_path)
    except (ValueError, OSError) as exc:
        # unresolvable egress placeholder / unwritable script home: same
        # fail-closed rollback path as any other verification failure
        applied = {"failures": ["apply_exit_dataplane: %s" % exc]}
    failures += applied.get("failures") or []

    # verification (fail-closed: anything wrong => full rollback)
    if not _iface_up(run):
        failures.append("%s not up after apply" % EXIT_INTERFACE)
    # the kernel prints host routes WITHOUT the /32 (dst
    # '100.64.71.10'), so compare the bare address, not the rendered cidr
    table_dsts = {str(r.get("dst") or "").split("/")[0]
                  for r in _table_routes(run, SERVE_RT_TABLE)}
    for p in peers:
        if p["client_ip"] not in table_dsts:
            failures.append("table %d missing route for %s"
                            % (SERVE_RT_TABLE, p["client_ip"]))
    if not _serve_rule_present(run, SERVE_RULE_IIF_PREF,
                               "iif %s" % EXIT_INTERFACE):
        failures.append("ip rule pref %d (iif %s lookup %d) missing"
                        % (SERVE_RULE_IIF_PREF, EXIT_INTERFACE,
                           SERVE_RT_TABLE))
    if not _serve_rule_present(run, SERVE_RULE_MARK_PREF, "fwmark"):
        failures.append("ip rule pref %d (fwmark return path) missing"
                        % SERVE_RULE_MARK_PREF)
    if not _nft_table_present(run, SERVE_CT_TABLE):
        failures.append("companion nft table inet %s missing"
                        % SERVE_CT_TABLE)
    if not _nft_table_present(run, NFT_TABLE):
        failures.append("contract nft table inet %s missing" % NFT_TABLE)

    if failures:
        logger.error("exit serve apply failed: %s — rolling back", failures)
        tear = disable_exit_serving(run=run, conf_path=conf_path,
                                    sysctl_backup=sysctl_backup)
        return {"ok": False, "refused": False, "failures": failures,
                "rolled_back": bool(tear.get("ok")),
                "sysctl_backup": None}

    return {"ok": True, "refused": False, "failures": [],
            "conf_path": path, "egress": applied.get("egress"),
            "listen_port": int(listen_port),
            "clients": [p["client_ip"] for p in peers],
            "route_table": SERVE_RT_TABLE, "sysctl_backup": sysctl_backup}


def _serve_listen_port(run: Runner) -> Optional[int]:
    out = run(["wg", "show", EXIT_INTERFACE]).stdout or ""
    m = re.search(r"listening port:\s*(\d+)", out)
    return int(m.group(1)) if m else None


#: The mesh interface name the client daemon programs (docs convention).
MESH_INTERFACE = "wg0"


def _mesh_listen_port(run: Runner, iface: str = MESH_INTERFACE) -> Optional[int]:
    """Live UDP listen port of the MESH interface, or None when wg0 is
    absent. The reported ``interface:`` name is verified before trusting
    the port line — ``wg show`` output for another interface (or a
    harness echo) must never be read as mesh state (R10-M3)."""
    out = run(["wg", "show", iface]).stdout or ""
    if not re.search(r"^interface:\s*%s$" % re.escape(iface), out, re.M):
        return None
    m = re.search(r"listening port:\s*(\d+)", out)
    return int(m.group(1)) if m else None


def disable_exit_serving(*, run: Runner = default_runner,
                         conf_path: str = os.path.join(
                             DEFAULT_CONF_DIR, EXIT_CONF_NAME),
                         sysctl_backup: Optional[Dict[str, Optional[str]]]
                         = None) -> Dict[str, Any]:
    """Remove EVERYTHING the serving applier owns — fail-closed, no
    reliance on any persisted state, safe to run repeatedly and after a
    crash. The main table is never touched (nothing to undo there — it
    was never changed). Per-interface sysctls die with wg-exit0; global
    sysctls are restored from `sysctl_backup` when supplied."""
    removed: Dict[str, Any] = {"interface": False, "routes": 0, "rules": 0,
                               "nft_tables": [], "sysctls": 0}
    problems: List[str] = []

    if os.path.exists(conf_path):
        run(["wg-quick", "down", conf_path])
    # the KEY-BEARING files are applier-owned too (S4-D-3): remove the
    # conf after wg-quick down and sweep any .sync orphan a killed
    # re-apply left (zero orphans includes private-key material).
    # R8-P1C: the .tmp of the atomic conf write is key-bearing too.
    for stale in (conf_path, conf_path + ".sync", conf_path + ".tmp"):
        try:
            os.unlink(stale)
        except FileNotFoundError:
            pass
        except OSError as exc:
            problems.append("could not remove %s: %s" % (stale, exc))
    if _iface_up(run):
        # conf gone or wg-quick failed: the kernel-level delete is the
        # fail-closed path (device-bound routes die with it)
        d = run(["ip", "link", "del", EXIT_INTERFACE])
        if d.returncode != 0 and _iface_up(run):
            problems.append("could not remove %s: %s"
                            % (EXIT_INTERFACE, (d.stderr or "").strip()))
        else:
            removed["interface"] = True

    # R8-P1C: delete ONLY the serve-owned rules (iif / fwmark selectors).
    # A coexisting exit-client bypass rule at the same pref must survive
    # serving teardown — blanket pref wipes caused control-plane lockout.
    for pref, own in ((SERVE_RULE_IIF_PREF, ("iif", EXIT_INTERFACE)),
                      (SERVE_RULE_MARK_PREF,
                       ("fwmark", "%s/%s" % (SERVE_CT_MARK,
                                             SERVE_CT_MARK)))):
        before = len(_rule_lines(run))
        _drop_rule_pref(run, pref, own)
        after = len(_rule_lines(run))
        removed["rules"] += max(0, before - after)

    for r in _table_routes(run, SERVE_RT_TABLE):
        if r.get("dev") == EXIT_INTERFACE and r.get("dst"):
            run(["ip", "route", "del", str(r["dst"]), "table",
                 str(SERVE_RT_TABLE)])
            removed["routes"] += 1
    left = [r for r in _table_routes(run, SERVE_RT_TABLE)
            if r.get("dev") == EXIT_INTERFACE]
    if left:
        problems.append("table %d still holds %d %s route(s)"
                        % (SERVE_RT_TABLE, len(left), EXIT_INTERFACE))

    for table in (NFT_TABLE, SERVE_CT_TABLE):
        if _nft_table_present(run, table):
            d = run(["nft", "delete", "table", "inet", table])
            if d.returncode == 0 or not _nft_table_present(run, table):
                removed["nft_tables"].append(table)
            else:
                problems.append("nft delete table inet %s failed: %s"
                                % (table, (d.stderr or "").strip()))

    for key, value in (sysctl_backup or {}).items():
        if value is None:
            continue
        if run(["sysctl", "-qw", "%s=%s" % (key, value)]).returncode == 0:
            removed["sysctls"] += 1
        else:
            problems.append("sysctl restore failed for %s" % key)

    return {"ok": not problems, "removed": removed, "problems": problems}


def serve_status(*, run: Runner = default_runner,
                 conf_path: str = os.path.join(DEFAULT_CONF_DIR,
                                               EXIT_CONF_NAME)
                 ) -> Dict[str, Any]:
    """Local serving state (no control-plane round-trip): what is ACTUALLY
    installed right now."""
    up = _iface_up(run)
    routes = _table_routes(run, SERVE_RT_TABLE)
    st = {
        "interface_up": up,
        "listen_port": _serve_listen_port(run) if up else None,
        "route_table": SERVE_RT_TABLE,
        "table_routes": [str(r.get("dst") or "").split("/")[0]
                         for r in routes
                         if r.get("dev") == EXIT_INTERFACE],
        "rule_iif": _serve_rule_present(run, SERVE_RULE_IIF_PREF,
                                        "iif %s" % EXIT_INTERFACE),
        "rule_fwmark": _serve_rule_present(run, SERVE_RULE_MARK_PREF,
                                           "fwmark"),
        "nft_contract_table": _nft_table_present(run, NFT_TABLE),
        "nft_companion_table": _nft_table_present(run, SERVE_CT_TABLE),
        "antispoof_drop_packets": (antispoof_drop_counter(run)
                                   if _nft_table_present(run, NFT_TABLE)
                                   else None),
        "conf_path": conf_path,
    }
    st["serving_locally"] = bool(up and st["rule_iif"]
                                 and st["nft_contract_table"])
    return st


def serving_active(run: Runner = default_runner) -> bool:
    """True when THIS node currently has the exit serving dataplane.
    Best-effort by design: a host missing the tooling is not serving."""
    try:
        return bool(serve_status(run=run)["serving_locally"])
    except OSError:
        return False


# --------------------------------------------------------------------------
# config.json state (design §4.3.7 state model)
# --------------------------------------------------------------------------

def update_exit_config(config: Dict[str, Any],
                       state: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Pure config.json edit: state=None CLEARS selection (present-falsy —
    S3-B contract: absent means 'don't touch', falsy means clear)."""
    out = dict(config)
    if state is None:
        out["exit_node"] = None
        out["exit"] = {"enabled": False}
    else:
        out["exit_node"] = state.get("peer_name") or state.get("peer_uuid")
        out["exit"] = state
    return out


def load_exit_state(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Restore the exit mode + config flags from config.json (§4.3.7).

    The returned dict is the persistence contract shared by the CLI
    status, the enable defaults (re-apply without repeating every flag)
    and the tests: enable/update must round-trip every field.
    """
    block = (config or {}).get("exit") or {}
    return {
        "enabled": bool(block.get("enabled")),
        "peer_uuid": block.get("peer_uuid"),
        "peer_name": block.get("peer_name"),
        "kill_switch": bool(block.get("kill_switch", True)),
        "route_ipv6": bool(block.get("route_ipv6", False)),
        "dns_through_exit": bool(block.get("dns_through_exit", False)),
        # R8-P1C: enable-time truth for the DNS bypass (None = the
        # bypass owns NO DNS rule). disable must clean exactly this.
        "dns_ip": block.get("dns_ip"),
        # "dns_ip" key ABSENT (not just None) means a pre-R8-P1C state:
        # disable falls back to re-detection for that legacy case only.
        "dns_ip_persisted": "dns_ip" in block,
        "armed_revert": block.get("armed_revert"),
    }


def update_serve_config(config: Dict[str, Any],
                        state: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Pure config.json edit for the SERVING state (S4). state=None
    CLEARS (same present-falsy contract as update_exit_config). Also
    carries the exit-node ADVERTISEMENT flag: serve-enable sets it (the
    daemon hello turns it into the server-side request the admin
    approves), serve-disable withdraws it."""
    out = dict(config)
    out["advertise_exit"] = bool(state)
    out["exit_serving"] = state
    return out


def load_serve_state(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Restore the serving state from config.json (round-trips every
    field the serve enable persists)."""
    block = (config or {}).get("exit_serving") or {}
    return {
        "enabled": bool(block.get("enabled")),
        "listen_port": block.get("listen_port"),
        "applied_at": block.get("applied_at"),
        "contract_sha256": block.get("contract_sha256"),
        "clients": list(block.get("clients") or []),
        "sysctl_backup": dict(block.get("sysctl_backup") or {}),
        # S4-D-1: the EXACT conf path the apply wrote. Teardown/status
        # must act on THIS path — a key-bearing conf left behind because
        # a flag pointed elsewhere is the fail-open this prevents.
        "conf_path": block.get("conf_path"),
    }


def resolve_serve_conf_path(*, persisted: Optional[str],
                            flag_conf_dir: Optional[str],
                            default_conf_dir: str = DEFAULT_CONF_DIR,
                            name: str = EXIT_CONF_NAME
                            ) -> "tuple[str, Optional[str]]":
    """Fail-closed serve conf-path resolution (S4-D-1 hardening).

    ``persisted`` is serve state's conf_path (what enable ACTUALLY
    wrote); ``flag_conf_dir`` is an explicit --conf-dir or None when the
    flag was not given. Rules:

    * flag not given  -> the persisted path (the one truth); fall back
      to the default dir when there is no persisted state;
    * flag given, no persisted state -> the flag path (fresh enable);
    * flag given, matches persisted (realpath-equivalent) -> that path;
    * flag given, MISMATCHES persisted -> refuse. Never guess: a
      disable/status at a mismatched path tears down kernel state but
      silently leaves the private-key-bearing conf on disk — exactly
      the fail-open class this closes. To move the conf the honest
      path is serve disable (unflagged), then enable --conf-dir <dir>.

    Returns (conf_path, error); error is None when resolution is safe.
    """
    if flag_conf_dir is None:
        return (persisted or os.path.join(default_conf_dir, name)), None
    flag_path = os.path.join(flag_conf_dir, name)
    if persisted and os.path.realpath(flag_path) != os.path.realpath(persisted):
        return flag_path, (
            "--conf-dir %s does not match the serving conf persisted at "
            "enable time (%s) — refusing to guess: acting on a mismatched "
            "path would leave the private-key-bearing conf the apply "
            "wrote. Re-run without --conf-dir (uses the persisted path) "
            "or with --conf-dir %s; to MOVE the conf, serve disable "
            "first, then enable with the new --conf-dir"
            % (flag_conf_dir, persisted, os.path.dirname(persisted)))
    return flag_path, None


# --------------------------------------------------------------------------
# timer payload entry point: `python client_exit.py revert --conf ... `
# (this exact argv is what the armed systemd timer executes; it must be
# idempotent and must never exit non-zero — a failing revert inside the
# safety net would defeat the whole point)
# --------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    p = argparse.ArgumentParser(
        prog="client_exit",
        description="shomescale exit client dataplane helper "
                    "(armed-revert payload)")
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("revert", help="wg-quick down + bypass removal "
                                      "(idempotent, always exit 0)")
    r.add_argument("--conf", default=os.path.join(DEFAULT_CONF_DIR,
                                                  EXIT_CONF_NAME))
    r.add_argument("--server-ip", default=None)
    r.add_argument("--dns-ip", default=None)
    args = p.parse_args(argv)
    try:
        res = disable_exit(conf_path=args.conf, server_ip=args.server_ip,
                           dns_ip=args.dns_ip)
        logger.info("armed revert ran: %s", res)
    except Exception as exc:  # noqa: BLE001 — timer payload, never raise
        logger.error("armed revert hit an error (continuing): %s", exc)
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    raise SystemExit(main())
