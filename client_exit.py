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

Out of scope for S3-C (S3-D owns them): DNS-through-exit policy, the IPv6
leak decision (``exit.route_ipv6`` / ``require_ipv6_route`` enforcement),
and the armed-revert timer wrapper (design §7.2). IPv6 is not enforced
yet; the peer still advertises ``::/0`` per the card contract.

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
    return subprocess.run([str(c) for c in cmd], capture_output=True,
                          text=True)


def netns_runner(ns: str) -> Runner:
    """A runner that executes every command inside network namespace ``ns``."""
    def run(cmd: Sequence[str]) -> "subprocess.CompletedProcess":
        return subprocess.run(["ip", "netns", "exec", ns]
                              + [str(c) for c in cmd],
                              capture_output=True, text=True)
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
    when it is not an IPv4 host/netword."""
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    if net.version != 4:
        return None
    return str(net)


def render_exit_wg_conf(privkey: str, client_ip: str, peer_pubkey: str,
                        peer_endpoint: str, *, server_ip: str,
                        lan_cidrs: Sequence[str],
                        dns_ip: Optional[str] = None,
                        kill_switch: bool = True,
                        mtu: int = 1420,
                        listen_port: Optional[int] = None) -> str:
    """Render the wg-quick config for ``wg-exit0``.

    Hardening mirrors :func:`client_wireguard.generate_conf`: any Interface
    field that is not in the safe charset aborts generation; the peer
    endpoint must be a canonical ``IPv4:port``. The single peer owns
    ``0.0.0.0/0, ::/0`` — the default-route decision lives here on the
    client, never on wg0.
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
        "Address = %s/32" % client_ip,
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
        lines.append("PostUp = " + post)
        lines.append("PreDown = nft flush chain inet %s %s"
                     % (NFT_TABLE, NFT_CHAIN))

    lines += [
        "",
        "[Peer]",
        "PublicKey = %s" % peer_pubkey,
        "AllowedIPs = 0.0.0.0/0, ::/0",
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
    """Write wg-exit0.conf 0600 inside ``conf_dir``; returns the path."""
    os.makedirs(conf_dir, exist_ok=True)
    path = os.path.join(conf_dir, name)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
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
                probe_dst: str = "8.8.8.8") -> Dict[str, Any]:
    """Turn the exit on. Refuses (ok=False + reasons) or rolls back.

    Never leaves a half-enabled state: a failed post-up verification runs
    the full disable path before returning.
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
    gw = detect_default_gateway(run)
    if gw is None:
        return {"ok": False, "refusals": ["no main-table default route — "
                                          "cannot compute a physical "
                                          "bypass gateway"]}
    gateway, phys = gw
    lan = list(lan_cidrs) if lan_cidrs is not None else detect_lan_cidrs(run)

    plan = ensure_bypass(run, server_ip, gateway, phys, dns_ip=dns_ip)
    refusals = preflight(run, plan, server_ip, control_port)
    if refusals:
        remove_bypass(run, server_ip, dns_ip=None if not dns_ip or
                      dns_is_local(run, dns_ip) else dns_ip)
        return {"ok": False, "refusals": refusals}

    try:
        conf = render_exit_wg_conf(
            privkey, client_ip, target["pubkey"], target["endpoint"],
            server_ip=server_ip, lan_cidrs=lan,
            dns_ip=None if not dns_ip or dns_is_local(run, dns_ip)
            else dns_ip,
            kill_switch=kill_switch, mtu=mtu)
    except ValueError as exc:
        remove_bypass(run, server_ip)
        return {"ok": False, "refusals": [str(exc)]}

    path = write_exit_conf(conf, conf_dir=conf_dir)
    up = run(["wg-quick", "up", path])
    if up.returncode != 0:
        return {"ok": False,
                "refusals": ["wg-quick up failed: %s"
                             % (up.stderr or up.stdout or "").strip()]}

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

    if problems:
        logger.error("exit enable verification failed: %s — rolling back",
                     problems)
        disable_exit(conf_path=path, server_ip=server_ip, dns_ip=dns_ip,
                     run=run)
        return {"ok": False, "refusals": problems, "rolled_back": True}

    return {"ok": True, "refusals": [], "conf_path": path,
            "gateway": gateway, "phys_if": phys, "lan_cidrs": lan,
            "kill_switch": kill_switch}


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
    rules = [e for e in _ip_json(run, "rule", "show")
             if e.get("priority") in (RULE_PREF_CONTROL, RULE_PREF_DNS)]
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
    block = (config or {}).get("exit") or {}
    return {
        "enabled": bool(block.get("enabled")),
        "peer_uuid": block.get("peer_uuid"),
        "peer_name": block.get("peer_name"),
        "kill_switch": bool(block.get("kill_switch", True)),
        "route_ipv6": bool(block.get("route_ipv6", False)),
    }
