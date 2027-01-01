"""shomescale client: route manager (design §4.1).

``wg-quick`` installs routes only at ``up`` time and ``wg syncconf`` never
touches the routing table, so any ``AllowedIPs`` change beyond what was
present at interface bring-up silently never becomes a route. This module
owns the steady state: a diff-based reconcile between the *desired* set
(built from the authenticated, ACL-filtered peer list) and the *current*
kernel routes on ``wg0``.

Rules baked in (design §4.1, §7.1):

- Diff-based and idempotent: ``ip route replace`` / ``ip route del`` only.
  Never ``wg-quick down/up`` to change a route.
- Never programs ``0.0.0.0/0`` (or ``::/0``) on ``wg0`` — the exit node uses
  a dedicated interface (S3). An attempted default-route change is refused,
  and under ``--safe-mode`` it raises.
- Never deletes routes it does not own: the interface's kernel-attached
  subnet route, the default route, and any prefix outside mesh space that
  the manager did not itself program are left untouched.
- Verify after apply; one retry; two consecutive verify failures mark the
  manager *degraded* and it falls back to ``/32``-only reachability —
  failing closed toward *less* reachability, never more.
- With the ``route_manager`` feature flag off, nothing in here runs: no
  commands are issued, so the dataplane stays byte-identical to pre-S1.
"""

import hashlib
import ipaddress
import json
import logging
import os
import subprocess
import threading
import time

import shared

logger = logging.getLogger("shomescale-routes")

WG_INTERFACE = "wg0"

# S2b (R1 D10): the PUBLISHED route-HA failover bound. RT-03 measures the
# real value against this number; both are derived from this product's own
# constants — the vendor's ~15 s is a reference to measure, never a number
# to copy. Must stay equal to shomescale_routes.FAILOVER_S (server side);
# a unit test pins the equality.
#   ROUTE_FAILOVER_S           worst case: router host dies silently =
#       HEARTBEAT_TIMEOUT + CHECK_INTERVAL + PEER_CHECK_INTERVAL + 15 s
#       reconcile/re-key allowance = 60+30+60+15 = 165 s
#   ROUTE_FAILOVER_WITHDRAW_S  router alive but wg0 dead: the router
#       withdraws its advertisements within one hello, the client re-picks
#       on its next peer check = 30+60+15 = 105 s
ROUTE_FAILOVER_S = (shared.HEARTBEAT_TIMEOUT + shared.CHECK_INTERVAL
                    + shared.PEER_CHECK_INTERVAL + 15)
ROUTE_FAILOVER_WITHDRAW_S = (shared.HEARTBEAT_INTERVAL
                             + shared.PEER_CHECK_INTERVAL + 15)

# Mesh space — the only prefix the manager will delete routes inside unless
# it programmed the route itself (so operator-added routes are never nuked).
# R10-M1: single source shared.MESH_SECURITY_CIDR (full RFC 6598 space).
MESH_SPACE = ipaddress.ip_network(shared.MESH_SECURITY_CIDR)

# Dst values that mean "default route" — never programmed on wg0 (§4.1).
DEFAULT_DSTS = frozenset({"default", "0.0.0.0/0", "::/0"})

# Route protocols that belong to the kernel / wg-quick bring-up machinery.
# wg-quick keeps owning interface bring-up (Table = auto); these routes are
# never in the manager's delete set.
PROTECTED_PROTOCOLS = frozenset({"kernel", "kernel_link", "kernel_address",
                                 "boot", "ra", "redirect"})


class RouteError(RuntimeError):
    """Route manager refused or failed to apply the desired state."""


class SafeModeError(RouteError):
    """--safe-mode refused a change touching the default route or ip_forward."""


def default_runner(argv):
    """Run argv, return (returncode, stdout_text). Injectable for tests.

    On failure stderr is appended so callers get the actual kernel/tool
    message instead of a bare rc (learned the hard way on a live restore).
    Bounded via the shared runner facade (R11-Q1): a wedged ``ip``/
    ``sysctl`` returns (124, msg) and is logged, never hangs the loop.
    """
    return shared.tool_runner(argv, timeout=shared.TOOL_TIMEOUT_DEFAULT,
                              stderr="on_error")


def normalize_cidr(text):
    """Return the compressed CIDR string, or None if not a valid prefix.

    Bare addresses are normalised to host routes (``100.64.0.5`` ->
    ``100.64.0.5/32``), matching how the kernel reports them.
    """
    try:
        return str(ipaddress.ip_network(str(text).strip(), strict=False))
    except (ValueError, TypeError):
        return None


def is_default_dst(dst):
    return str(dst).strip() in DEFAULT_DSTS


def parse_allowed_ips(text):
    """Parse a WireGuard ``AllowedIPs`` value into normalised CIDRs.

    Unparseable entries are skipped (a malformed entry must not silently
    widen routing); the caller decides policy on the results.
    """
    out = []
    for token in str(text or "").replace(",", " ").split():
        cidr = normalize_cidr(token)
        if cidr:
            out.append(cidr)
    return out


def build_desired(peers, features=None, me=None):
    """Build the desired route set: cidr -> peer name.

    ``peers`` is the already-authenticated, ACL-filtered peer list (this
    module never fetches peers itself, so it cannot bake in an unauthenticated
    ``get_peers`` behaviour). With ``subnet_routing`` off only ``/32`` host
    routes are desired — exactly today's reachable set. Server-approved
    ``approved_routes`` are added only when the flag is on (S2 wires them).
    """
    features = features or {}
    subnet_routing = bool(features.get("subnet_routing"))
    desired = {}
    for peer in peers or []:
        name = peer.get("name")
        if me is not None and name == me:
            continue
        allowed = peer.get("allowed_ips")
        cidrs = parse_allowed_ips(allowed) if allowed else []
        if not cidrs and peer.get("internal_ip"):
            cidrs = [normalize_cidr("%s/32" % peer["internal_ip"])]
            cidrs = [c for c in cidrs if c]
        for cidr in cidrs:
            if is_default_dst(cidr):
                # §4.1: an exit advertisement never becomes a wg0 route.
                logger.warning(
                    "peer %s advertises %s on wg0: refused (exit node is a "
                    "dedicated interface, §4.3)", name, cidr)
                continue
            network = ipaddress.ip_network(cidr)
            if network.prefixlen == network.max_prefixlen:
                desired[cidr] = name
            elif subnet_routing:
                desired[cidr] = name
        if subnet_routing:
            for cidr in parse_allowed_ips(peer.get("approved_routes", "")):
                if not is_default_dst(cidr):
                    desired[cidr] = name
    return desired


def parse_wg_conf_allowed(text):
    """Extract all AllowedIPs CIDRs from wg0.conf text (for diag, read-only)."""
    cidrs = []
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("allowedips"):
            _, _, value = stripped.partition("=")
            cidrs.extend(parse_allowed_ips(value))
    return cidrs


class RouteManager:
    """Owns steady-state routes on the WireGuard interface (design §4.1).

    Tick order per design: ``wg syncconf`` (caller) -> ``reconcile()`` ->
    ``verify()``. ``tick()`` wires those together and implements the
    degraded-mode fallback.
    """

    def __init__(self, interface=WG_INTERFACE, runner=None, safe_mode=False,
                 mesh_space=MESH_SPACE):
        self.interface = interface
        self.runner = runner or default_runner
        self.safe_mode = safe_mode
        self.mesh_space = mesh_space
        self.desired = {}          # cidr -> peer name
        self.degraded = False
        self.verify_failures = 0
        self._programmed = set()   # cidrs this manager actually installed
        self._full_desired = {}
        # --- S2b (R1 D10): HA hairpin guard -------------------------------
        # Prefixes THIS node advertises and is approved for. A prefix that
        # also arrives from a PEER would be the standby hairpin: the
        # standby installing its own advertised LAN via the tunnel sends
        # every LAN packet through the primary (vendor footgun, R1 §2.8).
        # The manager refuses to install it and records the suppression
        # (warning + diag line).
        self.own_prefixes = set()
        self.hairpin_suppressed = set()
        self.hairpin_events = 0
        # --- S2b: blackhole pins (longest-prefix, no fallback) ------------
        # Prefixes whose HA group is approved but currently serves nothing:
        # they must NOT ride a broader prefix that is still served, so the
        # manager pins them as `blackhole proto static` routes.
        self.blackholes = set()
        self._bh_managed = False   # blackhole service activates only when a
                                   # netmap actually carries the field
        self._bh_seen = set()      # static blackholes we know are ours

    # ------------------------------------------------------------------ I/O
    def _run(self, argv):
        rc, out = self.runner(list(argv))
        return rc, out

    def current_routes(self):
        """Kernel routes on the interface, as normalised dicts ({}-list if down)."""
        rc, out = self._run(["ip", "-j", "route", "show", "dev", self.interface])
        if rc != 0 or not out.strip():
            return []
        try:
            routes = json.loads(out)
        except json.JSONDecodeError:
            logger.warning("Unparseable `ip -j route` output; treating as empty")
            return []
        return [self._normalize_route(r) for r in routes]

    @staticmethod
    def _normalize_route(entry):
        dst = entry.get("dst") or "default"
        route = {
            "dst": str(dst),
            "dev": entry.get("dev"),
            "protocol": entry.get("protocol") or "boot",
            "scope": entry.get("scope") or "global",
            "src": entry.get("prefsrc") or entry.get("src"),
            "metric": entry.get("metric"),
            "table": entry.get("table"),
        }
        return route

    # ------------------------------------------------------------ classification
    def _owns(self, route):
        """Can the manager delete this kernel route?

        Protected: the default route, kernel/bring-up protocols, operator
        routes (proto boot — the manager only ever programs ``proto static``),
        and any prefix outside mesh space the manager did not itself add.
        """
        dst = route["dst"]
        if is_default_dst(dst):
            return False
        if route["protocol"] in PROTECTED_PROTOCOLS:
            return False
        cidr = normalize_cidr(dst)
        if cidr is None:
            return False
        # NOTE: no scope==link refusal — the real kernel installs manager
        # routes on a tunnel interface with scope link; the protected
        # protocols above are the actual guard for kernel-owned routes.
        network = ipaddress.ip_network(cidr)
        if (network.version == 4 and
                ipaddress.ip_address(network.network_address) in self.mesh_space):
            return True
        # ``proto static`` IS the manager's ownership signature: a new
        # manager instance (daemon restart) must still reap stale routes it
        # no longer wants (§7.4 revoke must work cluster-wide). Kernel/
        # bring-up protocols were rejected above, so on wg0 static == ours.
        return cidr in self._programmed or route["protocol"] == "static"

    def _current_map(self):
        return {normalize_cidr(r["dst"]): r for r in self.current_routes()
                if normalize_cidr(r["dst"]) and not is_default_dst(r["dst"])}

    # ----------------------------------------------------------------- diffing
    def diff(self, current=None):
        """{'missing': [cidr...], 'extra': [cidr...]} — desired vs kernel."""
        current_map = self._current_map() if current is None else current
        desired = set(self.desired)
        present = set(current_map)
        extra = sorted(cidr for cidr in (present - desired)
                       if self._owns(current_map[cidr]))
        return {"missing": sorted(desired - present), "extra": extra}

    # ---------------------------------------------------------------- applying
    def _replace(self, cidr):
        # proto static marks manager-owned routes; proto boot stays operator-
        # owned and is never deleted (see _owns).
        argv = ["ip", "route", "replace", cidr, "dev", self.interface,
                "proto", "static"]
        rc, out = self._run(argv)
        if rc != 0:
            raise RouteError("ip route replace %s dev %s failed (rc=%d): %s"
                             % (cidr, self.interface, rc, out.strip()))
        self._programmed.add(cidr)

    def _delete(self, cidr):
        argv = ["ip", "route", "del", cidr, "dev", self.interface]
        rc, out = self._run(argv)
        if rc != 0:
            # A route that vanished under us is not a failure.
            if "No such process" in out:
                self._programmed.discard(cidr)
                return
            raise RouteError("ip route del %s dev %s failed (rc=%d): %s"
                             % (cidr, self.interface, rc, out.strip()))
        self._programmed.discard(cidr)

    def set_desired(self, peers, features=None, me=None):
        """Compute the desired set from the ACL-filtered peer list.

        Under ``--safe-mode`` an exit/default-route advertisement raises
        immediately (clear error, change refused). Outside safe mode it is
        dropped with a warning — ``0.0.0.0/0`` is never programmed on wg0
        either way (§4.1).
        """
        features = features or {}
        attempted_default = False
        for peer in peers or []:
            for cidr in parse_allowed_ips(peer.get("allowed_ips", "")):
                if is_default_dst(cidr):
                    attempted_default = True
        if attempted_default and self.safe_mode:
            raise SafeModeError(
                "--safe-mode: refusing change that would add a default "
                "route (0.0.0.0/0) on %s; the exit node uses a dedicated "
                "interface (§4.3)" % self.interface)
        full = build_desired(peers, features, me=me)
        self._full_desired = full
        self._apply_hairpin_guard()
        self.desired = self._effective_desired()
        return self.desired

    def set_own_prefixes(self, cidrs):
        """S2b: prefixes this node advertises AND is approved for (from the
        router-role payload). Any of these arriving via a peer is a HA
        hairpin condition — suppressed, warned once per prefix, visible in
        ``hairpin_suppressed`` for diag."""
        wanted = set()
        for raw in cidrs or []:
            cidr = normalize_cidr(raw)
            if cidr and ipaddress.ip_network(cidr).prefixlen \
                    < ipaddress.ip_network(cidr).max_prefixlen:
                wanted.add(cidr)
        if wanted != self.own_prefixes:
            self.own_prefixes = wanted
            self._apply_hairpin_guard()
        return set(self.hairpin_suppressed)

    def _apply_hairpin_guard(self):
        hair = {c: p for c, p in self._full_desired.items()
                if c in self.own_prefixes}
        fresh = sorted(set(hair) - self.hairpin_suppressed)
        for cidr in fresh:
            self.hairpin_events += 1
            logger.warning(
                "HA HAIRPIN GUARD: %s is advertised+approved by THIS node "
                "and also served via peer %s — not installing it via %s. A "
                "standby subnet router that accepted its own route through "
                "the tunnel would hairpin the whole LAN through the primary "
                "(R1 §2.8/D10).", cidr, hair[cidr], self.interface)
        self.hairpin_suppressed = set(hair)
        if hair:
            self._full_desired = {c: p for c, p in self._full_desired.items()
                                  if c not in self.own_prefixes}

    def set_blackholes(self, cidrs):
        """S2b: pin these prefixes as blackhole routes (netmap
        ``route_ha.blackholes``). Longest-prefix with NO fallback: every
        router of this more-specific prefix is down, and traffic must NOT
        silently ride a broader served prefix (R1 D10 vendor rule).
        Activates blackhole management for this manager instance."""
        wanted = set()
        for raw in cidrs or []:
            cidr = normalize_cidr(raw)
            if cidr and not is_default_dst(cidr) \
                    and ipaddress.ip_network(cidr).prefixlen > 0:
                wanted.add(cidr)
        self._bh_managed = True
        self.blackholes = wanted
        return set(wanted)

    def current_blackholes(self):
        """Kernel blackhole routes this manager owns (``proto static`` —
        the same ownership signature as its unicast routes; see _owns())."""
        if not (self._bh_managed or self._bh_seen):
            return set()
        rc, out = self._run(["ip", "-j", "route", "show", "type",
                             "blackhole"])
        if rc != 0 or not out.strip():
            return set()
        try:
            entries = json.loads(out)
        except json.JSONDecodeError:
            return set()
        out_set = set()
        for entry in entries:
            cidr = normalize_cidr(entry.get("dst", ""))
            if cidr and (entry.get("protocol") or "") == "static":
                out_set.add(cidr)
        return out_set

    def _effective_desired(self, full=None):
        full = self._full_desired if full is None else full
        if self.degraded:
            # Fail closed toward less reachability: /32-only.
            return {c: p for c, p in full.items()
                    if ipaddress.ip_network(c).prefixlen
                    == ipaddress.ip_network(c).max_prefixlen}
        return dict(full)

    def reconcile(self):
        """One convergence pass: replace missing, delete extras. Returns diff."""
        current_map = self._current_map()
        d = self.diff(current_map)
        for cidr in d["missing"]:
            if is_default_dst(cidr):
                if self.safe_mode:
                    raise SafeModeError(
                        "--safe-mode: refusing to program %s on %s"
                        % (cidr, self.interface))
                logger.warning("refusing to program %s on %s (§4.1)",
                               cidr, self.interface)
                continue
            self._replace(cidr)
        for cidr in d["extra"]:
            self._delete(cidr)
        self._reconcile_blackholes()
        return d

    # ------------------------------------------------------- blackholes
    def _reconcile_blackholes(self):
        """S2b: converge the kernel's static blackhole set with the netmap
        pins. Inactive until a netmap actually carries ``route_ha`` (the
        pre-S2b command sequence stays byte-identical). Ownership follows
        the same doctrine as unicast routes: ``proto static`` == ours
        (operator blackholes keep their own protocol and are never
        touched); once seen they are ours to reap when un-wanted."""
        if not (self._bh_managed or self._bh_seen):
            return
        cur = self.current_blackholes()
        self._bh_seen |= cur
        for cidr in sorted(self.blackholes - cur):
            # iproute2 demands the TYPE keyword BEFORE the destination
            # ('ip route replace blackhole <cidr> proto static'); the
            # '<cidr> blackhole' order fails rc=255 '"to" is duplicate'
            # (verified on the runner 2026-12-22).
            rc, out = self._run(["ip", "route", "replace", "blackhole",
                                 cidr, "proto", "static"])
            if rc != 0:
                raise RouteError("ip route replace %s blackhole failed "
                                 "(rc=%d): %s" % (cidr, rc, str(out).strip()))
        for cidr in sorted((self._bh_seen & cur) - self.blackholes):
            rc, out = self._run(["ip", "route", "del", "blackhole", cidr])
            if rc != 0 and "No such process" not in str(out):
                raise RouteError("ip route del blackhole %s failed (rc=%d): "
                                 "%s" % (cidr, rc, str(out).strip()))
            self._bh_seen.discard(cidr)

    def verify(self):
        """True iff kernel routes on the interface match the desired set."""
        current_map = self._current_map()
        present = set(current_map)
        desired = set(self.desired)
        if desired - present:
            return False
        for cidr, route in current_map.items():
            if cidr not in desired and self._owns(route):
                return False
        if self._bh_managed or self._bh_seen:
            if set(self.current_blackholes()) != set(self.blackholes):
                return False
        return True

    def tick(self, peers, features=None, me=None):
        """One full cycle: set_desired -> reconcile -> verify (with retry).

        Two consecutive verify failures mark the manager degraded and the
        desired set falls back to /32-only. A degraded manager recovers
        automatically once the *full* desired set verifies.
        """
        if peers is not None:
            self.set_desired(peers, features, me=me)
        self.reconcile()
        if self.verify():
            self._on_verify_ok()
            return True
        # One retry per design §4.1.
        self.reconcile()
        if self.verify():
            self._on_verify_ok()
            return True
        self.verify_failures += 1
        logger.warning("Route verify failed (consecutive failures: %d)",
                       self.verify_failures)
        if self.verify_failures >= 2 and not self.degraded:
            self.degraded = True
            self.desired = self._effective_desired()
            logger.error(
                "route manager DEGRADED: falling back to /32-only "
                "reachability (fail closed); will recover when routes verify")
            self.reconcile()
        return False

    def _on_verify_ok(self):
        self.verify_failures = 0
        if self.degraded:
            # Recovery probe: try the full desired set once. If it verifies,
            # leave degraded mode; if not, fall back to /32-only within the
            # SAME tick — degraded never lingers on a transient kernel fault,
            # and over-reachability lasts less than one tick.
            self.desired = dict(self._full_desired)
            self.reconcile()
            if self.verify():
                self.degraded = False
                logger.info("route manager recovered from degraded mode")
            else:
                self.desired = self._effective_desired()
                self.reconcile()


# ---------------------------------------------------------------------- diag
def route_diff(wg_conf_text, interface=WG_INTERFACE, runner=None):
    """Read-only desired-vs-kernel route diff from wg0.conf text (for diag).

    Never mutates anything: parses the generated config's AllowedIPs as the
    desired set and diffs it against ``ip -j route show dev <iface>``.
    """
    mgr = RouteManager(interface=interface, runner=runner)
    mgr.desired = {c: "*" for c in parse_wg_conf_allowed(wg_conf_text)
                   if not is_default_dst(c)}
    return mgr.diff()


# =====================================================================
# S2b L2 test fabric + HA rigs (QA-N RT-03/04/05 merge-bar harnesses).
#
# These classes drive REAL netns dataplanes against the real product code
# paths (store election -> get_peers -> generate_conf -> wg-quick/syncconf
# -> RouteManager). They exist here — not under tests/ — because the QA
# acceptance matrix (tests/acceptance/test_route_matrix.py) imports them
# from the product module by name, and because every command they run is a
# command the product itself runs. They only ever touch disposable `qah-*`
# namespaces built by the QA netns testbed; never the host network.
#
# Topology extension (session-scoped `netns_testbed` fixture provides
# qah-client/qah-mid/qah-srv): each router gets its own namespace on a
# dedicated underlay /24 routed through the forwarding mid node:
#
#   qah-client 10.240.0.1/24 -- qah-mid(10.240.0.2, qahm-i: per-router
#   10.240.(10+i).1/24) -- qah-rtr-<name> (10.240.(10+i).2/24, wg0, lo
#   host aliases for LAN probes)
# =====================================================================

# R11-Q7 (S108): was "/tmp/s2b-fabric" — a predictable directory under the
# world-writable /tmp that a root-run netns rig writes wg configs into
# (symlink-race class). /run is root-owned 0755, cleared on reboot;
# SHOMESCALE_S2B_FABRIC_DIR overrides for sandboxed/repeated runs.
FABRIC_DIR = os.environ.get("SHOMESCALE_S2B_FABRIC_DIR",
                            "/run/shomescale-s2b-fabric")
# AppArmor profile for /usr/bin/wg on this runner allows fopen only
# under /etc/wireguard/** (verified 2026-12-22) — private-key files
# for the rig live there, keyed by namespace name.
RIG_KEY_DIR = "/etc/wireguard/s2b-rig"
_RTR_NS = "qah-rtr-"
_UNDERLAY_BASE = 10          # router i -> 10.240.(10+i).0/24


class RigError(RuntimeError):
    """The netns rig could not reach a state the test asserts on."""


def _veth_names(name):
    """IFNAMSIZ-safe (<=15 chars) veth pair names for router `name`.

    's2bm-'/'s2br-' + a long router name (e.g. 'router-wide' = 16 chars)
    exceeds the kernel's 15-char interface-name limit, so long names fall
    back to a deterministic 6-hex digest the teardown can re-derive."""
    m_if, r_if = "s2bm-%s" % name, "s2br-%s" % name
    if len(m_if) <= 15 and len(r_if) <= 15:
        return m_if, r_if
    digest = hashlib.sha1(("qahveth:" + name).encode(),
                          usedforsecurity=False).hexdigest()[:6]
    return "s2bmv-%s" % digest, "s2brv-%s" % digest


_IP_SUBCMDS = ("netns", "link", "addr", "route", "-j", "rule")


def _sh(argv, ns=None, timeout=30):
    """Run argv (optionally inside a netns); (rc, out+err) — never raises.

    Without a namespace, bare ip-subcommand argv (["netns", "add", ...]) is
    normalised to ["ip", ...] — host-side iproute2 calls, same contract as
    tests/test_netns_s2.py run().
    """
    argv = [str(a) for a in argv]
    if argv and argv[0] in _IP_SUBCMDS:
        argv = ["ip"] + argv
    cmd = ["ip", "netns", "exec", ns] + argv if ns else argv
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout)
        out = proc.stdout
        if proc.returncode != 0 and proc.stderr:
            out = (out + "\n" if out else "") + proc.stderr
        return proc.returncode, out
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as e:
        return 127, str(e)


class _Fabric:
    """Shared per-rig netns plumbing (idempotent; owns only qah-rtr-*)."""

    def __init__(self, client_ns="qah-client", mid_ns="qah-mid",
                 client_gw="10.240.0.2"):
        self.client_ns = client_ns
        self.mid_ns = mid_ns
        self.client_gw = client_gw

    # ---------------------------------------------------------- underlay
    def ensure_client(self):
        rc, out = _sh(["netns", "list"])
        if rc == 127:
            raise RigError("no iproute2 netns support on this runner")
        names = [ln.split()[0] for ln in out.splitlines() if ln.strip()]
        if self.client_ns not in names:
            raise RigError("namespace %s missing — run inside the QA netns "
                           "testbed (qah-client/qah-mid/qah-srv)"
                           % self.client_ns)

    def create_router(self, name, subnet_idx, lan_prefix=None):
        """(Re)create the router namespace qah-rtr-<name> with a fresh
        underlay veth through the mid node and optional LAN address inside
        lan_prefix. Returns (ns, underlay_ip)."""
        ns = _RTR_NS + name
        _sh(["netns", "del", ns])           # idempotent recreate
        self._detach_mid(name)
        rc, out = _sh(["netns", "add", ns])
        if rc != 0:
            raise RigError("ip netns add %s: %s" % (ns, out))
        _sh(["link", "set", "lo", "up"], ns=ns)
        m_if, r_if = _veth_names(name)
        rc, out = _sh(["link", "add", m_if, "type", "veth", "peer",
                       "name", r_if])
        if rc != 0:
            raise RigError("veth add: %s" % out)
        _sh(["link", "set", m_if, "netns", self.mid_ns])
        _sh(["link", "set", r_if, "netns", ns])
        subnet = "10.240.%d" % (_UNDERLAY_BASE + subnet_idx)
        rc, out = _sh(["addr", "add", "%s.1/24" % subnet, "dev", m_if],
                      ns=self.mid_ns)
        if rc != 0:
            raise RigError("mid addr: %s" % out)
        _sh(["link", "set", m_if, "up"], ns=self.mid_ns)
        rc, out = _sh(["addr", "add", "%s.2/24" % subnet, "dev", r_if],
                      ns=ns)
        if rc != 0:
            raise RigError("router addr: %s" % out)
        _sh(["link", "set", r_if, "up"], ns=ns)
        # the router needs a return path into the client underlay /24 too —
        # without it the wg handshake never completes (probe 2026-12-22:
        # client shows 'latest handshake = off')
        rc, out = _sh(["route", "add", "default", "via", "%s.1" % subnet],
                      ns=ns)
        if rc != 0:
            raise RigError("router default via %s.1: %s" % (subnet, out))
        _sh(["sysctl", "-qw", "net.ipv4.conf.%s.rp_filter=0" % m_if],
            ns=self.mid_ns)
        shared.run_tool(["ip", "netns", "exec", ns, "sysctl", "-qw",
                         "net.ipv4.ip_forward=1",
                         "net.ipv4.conf.all.rp_filter=0",
                         "net.ipv4.conf.default.rp_filter=0"],
                        timeout=shared.TOOL_TIMEOUT_DEFAULT, check=False)
        # client needs a return path into the router's underlay /24
        _sh(["route", "replace", "%s.0/24" % subnet, "via", self.client_gw],
            ns=self.client_ns)
        if lan_prefix:
            lan_ip = _lan_host_on_router(lan_prefix)
            rc, out = _sh(["addr", "add", "%s/%s" % (lan_ip,
                       lan_prefix.split("/")[1]), "dev", r_if], ns=ns)
            if rc != 0:
                raise RigError("lan addr: %s" % out)
        return ns, "%s.2" % subnet

    def _detach_mid(self, name):
        m_if, _r_if = _veth_names(name)
        _sh(["link", "del", m_if], ns=self.mid_ns)

    def teardown(self, names):
        for name in names:
            ns = _RTR_NS + name
            _sh(["netns", "del", ns])
            self._detach_mid(name)
            try:                    # rig key file lives under /etc/wireguard
                os.unlink(os.path.join(RIG_KEY_DIR, "%s.key" % ns))
            except OSError:
                pass

    # ---------------------------------------------------------- keys/conf
    def my_keys(self, store, name):
        """The REAL product keys: register() generates a genuine keypair in
        the store keystore; get_peer_keys is the peer-visible retrieval
        path. The rig therefore runs on exactly the key material a real
        node would."""
        with store.lock:
            uid = store.name_index.get(name)
        if uid is None:
            raise RigError("store has no peer %s" % name)
        keys = store.get_peer_keys(uid)
        if not keys or not keys.get("privkey"):
            raise RigError("store holds no private key for %s" % name)
        return keys["privkey"], keys["pubkey"]

    def set_endpoint(self, store, name, endpoint):
        """Re-point a peer's endpoint through the REAL hello path."""
        ok, resp = store.hello(name, endpoint)
        if not ok:
            raise RigError("hello(%s) failed: %r" % (name, resp))

    def ensure_wg(self, ns, conf_text):
        """Product-shaped apply with an AppArmor-safe program path.

        This runner's AppArmor profile for /usr/bin/wg denies fopen on
        every path except /etc/wireguard/** (EACCES even as root), and
        this wg build has NO '-' stdin support (both verified on the
        runner 2026-12-22: syncconf/`private-key <base64>` fall through
        to fopen of the literal argument). So we program with `wg set`
        using inline peer arguments and a private-key FILE under
        /etc/wireguard — kernel-equivalent to syncconf for the product's
        conf shape (generate_conf emits no PSK). The conf text is still
        written to FABRIC_DIR for diag/wg-quick parity. Steady-state
        applies are idempotent deltas (skip re-set when the key already
        matches; replace allowed-ips; drop peers absent from conf) —
        exactly the daemon's syncconf semantics."""
        os.makedirs(os.path.join(FABRIC_DIR, ns), exist_ok=True)
        path = os.path.join(FABRIC_DIR, ns, "wg0.conf")
        with open(path, "w") as f:
            f.write(conf_text)
        os.chmod(path, 0o600)
        iface, peers = _parse_wg_conf(conf_text)
        if not iface["private_key"]:
            raise RigError("ensure_wg %s: conf has no PrivateKey" % ns)
        rc, _ = _sh(["link", "show", "wg0"], ns=ns)
        fresh = rc != 0
        if fresh:
            _sh(["link", "del", "wg0"], ns=ns)   # stale leftover guard
            rc, out = _sh(["link", "add", "wg0", "type", "wireguard"], ns=ns)
            if rc != 0:
                raise RigError("ip link add wg0 type wireguard %s: %s"
                               % (ns, out))
            for addr in iface["addresses"]:
                rc, out = _sh(["addr", "add", addr, "dev", "wg0"], ns=ns)
                if rc != 0:
                    raise RigError("addr add %s dev wg0 %s: %s"
                                   % (addr, ns, out))
            rc, out = _sh(["link", "set", "wg0", "up"], ns=ns)
            if rc != 0:
                raise RigError("link set wg0 up %s: %s" % (ns, out))
        rc, cur = _sh(["wg", "show", "wg0", "private-key"], ns=ns)
        if rc != 0 or cur.strip() != iface["private_key"]:
            os.makedirs(RIG_KEY_DIR, exist_ok=True)
            key_path = os.path.join(RIG_KEY_DIR, "%s.key" % ns)
            with open(key_path, "w") as f:
                f.write(iface["private_key"] + "\n")
            os.chmod(key_path, 0o600)
            rc, out = _sh(["wg", "set", "wg0", "private-key", key_path],
                          ns=ns)
            if rc != 0:
                raise RigError("wg set private-key %s: %s" % (ns, out))
        if fresh and iface["listen_port"]:
            rc, out = _sh(["wg", "set", "wg0", "listen-port",
                           iface["listen_port"]], ns=ns)
            if rc != 0:
                raise RigError("wg set listen-port %s: %s" % (ns, out))
        want = []
        for peer in peers:
            pub = peer.get("public_key")
            if not pub:
                continue                          # unparseable [Peer]
            argv = ["wg", "set", "wg0", "peer", pub]
            if peer.get("endpoint"):
                argv += ["endpoint", peer["endpoint"]]
            if peer.get("allowed_ips"):
                argv += ["allowed-ips", ",".join(peer["allowed_ips"])]
            if peer.get("persistent_keepalive"):
                argv += ["persistent-keepalive",
                         peer["persistent_keepalive"]]
            rc, out = _sh(argv, ns=ns)
            if rc != 0:
                raise RigError("wg set peer %s: %s" % (ns, out))
            want.append(pub)
        rc, out = _sh(["wg", "show", "wg0", "peers"], ns=ns)
        if rc != 0:
            raise RigError("wg show wg0 peers %s: %s" % (ns, out))
        for token in out.split():
            stale = token.split("\t")[0].strip()
            if stale and stale not in want:
                rc, out = _sh(["wg", "set", "wg0", "peer", stale,
                               "remove"], ns=ns)
                if rc != 0:
                    raise RigError("wg set peer remove %s: %s" % (ns, out))
        return path

    def wg_counters(self, ns):
        """{pubkey: rx_bytes} from `wg show` (0 dict when wg0 is gone)."""
        rc, out = _sh(["wg", "show", "wg0", "transfer"], ns=ns)
        counters = {}
        if rc != 0:
            return counters
        for line in out.splitlines():
            parts = line.split()
            # Two real-world formats (both verified on the runner
            # 2026-12-22): this build's numeric rows
            #   '<pubkey>\t<rx_bytes>\t<tx_bytes>'
            # and upstream's textual rows
            #   '<pubkey>\treceived <N> bytes, sent <M> bytes'.
            if len(parts) >= 3 and parts[1].isdigit():
                counters[parts[0]] = int(parts[1])
            elif len(parts) >= 4 and parts[1] == "received":
                try:
                    counters[parts[0]] = int(parts[2])
                except ValueError:
                    pass
        return counters

    def wg0_down(self, ns):
        _sh(["link", "set", "wg0", "down"], ns=ns)

    def wg0_present_up(self, ns):
        """Mirror of the product's S2b presence gate (is_up): the device
        must exist AND carry UP+LOWER_UP flags — `wg show` alone is not
        up-evidence (it succeeds on an admin-down wg0; operstate reads
        UNKNOWN on running P2P devices; both verified on the runner)."""
        rc, _ = _sh(["wg", "show", "wg0"], ns=ns)
        if rc != 0:
            return False
        rc, out = _sh(["ip", "-o", "link", "show", "wg0"], ns=ns)
        if rc != 0:
            return False
        start, end = out.find("<"), out.rfind(">")
        if start < 0 or end <= start:
            return False
        flags = {tok.strip() for tok in out[start + 1:end].split(",")}
        return "UP" in flags and "LOWER_UP" in flags

    @staticmethod
    def ns_runner(ns):
        def runner(argv):
            return _sh(list(argv), ns=ns)
        return runner


def _parse_wg_conf(conf_text):
    """Parse wg-quick-style conf text (the exact shape the product's
    client_wireguard.generate_conf emits) into
    (iface, peers): iface = {addresses: [str], private_key,
    listen_port}; peers = [{public_key?, allowed_ips?, endpoint?,
    persistent_keepalive?}]."""
    iface: "dict" = {"addresses": [], "private_key": None,
                  "listen_port": None}  # R11-Q5 mixed-value literal
    peers = []
    section = None
    for line in str(conf_text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.lower().startswith("[interface]"):
            section = iface
            continue
        if stripped.lower().startswith("[peer]"):
            section = {}
            peers.append(section)
            continue
        if section is None or "=" not in stripped:
            continue
        key, _, value = stripped.partition("=")
        key = key.strip().lower().replace(" ", "")
        value = value.strip()
        if section is iface:
            if key == "address":
                iface["addresses"].extend(
                    v.strip() for v in value.replace(",", " ").split())
            elif key == "privatekey":
                iface["private_key"] = value
            elif key == "listenport":
                iface["listen_port"] = value
        else:
            if key == "publickey":
                section["public_key"] = value
            elif key == "allowedips":
                section["allowed_ips"] = [
                    v.strip() for v in value.replace(",", " ").split()]
            elif key == "endpoint":
                section["endpoint"] = value
            elif key == "persistentkeepalive":
                section["persistent_keepalive"] = value
    return iface, peers


def _lan_host_on_router(lan_prefix):
    """An address inside lan_prefix used as the LAN host on the router's
    own underlay interface (a responder proving the packet reached it)."""
    net = ipaddress.ip_network(lan_prefix)
    return str(list(net.hosts())[9] if net.num_addresses > 16
               else net.network_address + 1)


class _Loop:
    """Production-cadence simulation thread with a snappy stop event."""

    def __init__(self, interval, fn, name):
        self.interval = interval
        self.fn = fn
        self.name = name
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name=name,
                                       daemon=True)

    def _run(self):
        while not self.stop.wait(self.interval):
            try:
                self.fn()
            except Exception:
                logger.exception("rig loop %s iteration failed", self.name)

    def start(self):
        self.thread.start()

    def join(self):
        self.stop.set()
        self.thread.join(timeout=5)


def _peer_conf(store, name, priv, peers=None, listen_port=51820):
    """Product conf text for `name` from the store's ACL-filtered view."""
    from client_wireguard import generate_conf
    with store.lock:
        uid = store.name_index[name]
        internal_ip = store.peers[uid]["internal_ip"]
    if peers is None:
        peers = store.get_peers(source_name=name) or []
    config = {"name": name, "internal_ip": internal_ip, "privkey": priv,
              "listen_port": listen_port}
    return generate_conf(config, peers, include_interface=True), internal_ip


def _register_rig_client(store, client_ns):
    ok, resp = store.register(client_ns, "x" * 44, "10.240.0.1:51820",
                              local_endpoint="10.240.0.1:51820")
    if not ok and "taken" not in str(resp.get("msg", "")):
        raise RigError("rig client register failed: %r" % (resp,))


class FailoverRig:
    """RT-03 rig: a REAL WireGuard HA pair advertising `prefix`, a client
    in the QA testbed namespace, and production-cadence simulation loops
    (server timeout sweeper every CHECK_INTERVAL, router hello+advertise
    with the S2b wg0-presence self-check every HEARTBEAT_INTERVAL, client
    hello + get_peers + wg syncconf + RouteManager reconcile every
    PEER_CHECK_INTERVAL). kill_primary() takes the primary's wg0 down —
    the router daemon stays alive (exactly the AC3 scenario: the control
    plane is up, only the data path died, and the router's own presence
    check withdraws the prefix, promoting the next-oldest member).
    wait_standby_serves() MEASURES the failover; standby_carried() proves
    the traffic actually rode the standby's tunnel (WG transfer counters).
    LAN responder: the target is a lo alias on EVERY router (either can
    answer for the LAN); the transfer counters decide who carried it."""

    def __init__(self, store, client_ns="qah-client", prefix=None,
                 routers=(), netns=None):
        self.store = store
        self.client_ns = client_ns
        self.prefix = prefix
        self.routers = list(routers)
        self.netns = netns
        self.fabric = _Fabric(client_ns=client_ns)
        self._loops = []
        self._ns = {}
        self._underlay = {}
        self._killed = None
        self._kill_counters = {}
        self.lan_host = _lan_host_on_router(prefix) if prefix else None
        self.client_mesh = None
        self.route_mgr = None

    # ------------------------------------------------------------ setup
    def bring_up(self):
        store = self.store
        self.fabric.ensure_client()
        # The client must exist in the netmap BEFORE any router conf is
        # built: ensure_wg programs exactly the store's ACL-filtered peer
        # view, and a router whose conf predates the client registration
        # has zero peers — the handshake never completes (probe 2026-12-22:
        # bring-up ping deadline with 'latest handshake = off').
        _register_rig_client(store, self.client_ns)
        for i, name in enumerate(self.routers):
            ns, uip = self.fabric.create_router(name, i,
                                                lan_prefix=self.prefix)
            self._ns[name] = ns
            self._underlay[name] = uip
            if self.lan_host:
                rc, out = _sh(["addr", "add", "%s/32" % self.lan_host,
                               "dev", "lo"], ns=ns)
                if rc != 0:
                    raise RigError("lan alias on %s: %s" % (name, out))
            priv, _pub = self.fabric.my_keys(store, name)
            self.fabric.set_endpoint(store, name, "%s:51820" % uip)
            conf, _ = _peer_conf(store, name, priv)
            self.fabric.ensure_wg(ns, conf)
        _sh(["wg-quick", "down", os.path.join(FABRIC_DIR, self.client_ns,
                                              "wg0.conf")],
            ns=self.client_ns)
        _sh(["link", "del", "wg0"], ns=self.client_ns)
        self.route_mgr = RouteManager(
            runner=self.fabric.ns_runner(self.client_ns))
        self._client_apply()
        self._client_routes_apply()
        self._loops = [
            _Loop(shared.CHECK_INTERVAL, store.timeout_check,
                  "s2b-sweeper"),
            _Loop(shared.HEARTBEAT_INTERVAL, self._router_beats,
                  "s2b-routers"),
            _Loop(shared.PEER_CHECK_INTERVAL, self._client_beat,
                  "s2b-client"),
        ]
        for loop in self._loops:
            loop.start()
        primary = self.primary()
        if primary is None:
            raise RigError("no HA primary elected at bring-up")
        if not self._ping(timeout=90):
            raise RigError("client could not reach %s via primary %s at "
                           "bring-up" % (self.lan_host, primary))
        return self

    # ------------------------------------------------------------ beats
    def _router_beats(self):
        for name in list(self.routers):
            self._router_beat(name)

    def _router_beat(self, name):
        store = self.store
        ns = self._ns[name]
        store.hello(name, "%s:51820" % self._underlay[name])
        # S2b presence self-check (mirrors the daemon's hello gate): wg0
        # down => this node cannot SERVE the prefix => withdraw it, which
        # flips eligibility and re-elects on the next netmap.
        up = self.fabric.wg0_present_up(ns)
        store.advertise(name, [self.prefix] if up else [])
        # The daemon re-applies wg0 from the netmap whenever the map
        # changes; mirror that so router-side peers track client
        # registration and failover transitions. A withdrawn (killed)
        # router must NOT resurrect its interface — skip while wg0 is
        # down; ensure_wg never re-ups a present-but-down device anyway.
        if up:
            priv, _pub = self.fabric.my_keys(store, name)
            conf, _ = _peer_conf(store, name, priv)
            self.fabric.ensure_wg(ns, conf)

    def _client_beat(self):
        self.store.hello(self.client_ns, "10.240.0.1:51820")
        self._client_apply()
        self._client_routes_apply()

    def _client_apply(self):
        priv_c, _ = self.fabric.my_keys(self.store, self.client_ns)
        conf, mesh = _peer_conf(self.store, self.client_ns, priv_c)
        self.client_mesh = mesh
        self.fabric.ensure_wg(self.client_ns, conf)

    def _client_routes_apply(self):
        if self.route_mgr is None:  # R11-Q5: not wired on this rig shape
            return
        peers = self.store.get_peers(source_name=self.client_ns) or []
        self.route_mgr.tick(peers, {"subnet_routing": True},
                            me=self.client_ns)

    # ------------------------------------------------------------ probes
    def _ping_once(self):
        rc, _ = _sh(["ping", "-c", "1", "-W", "1", self.lan_host],
                    ns=self.client_ns)
        return rc == 0

    def _ping(self, timeout):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._ping_once():
                return True
            time.sleep(0.5)
        return False

    def primary(self):
        view = self.store.routes_ha_view(self.client_ns)
        for entry in view.get("prefixes", []):
            if entry["cidr"] == str(ipaddress.ip_network(self.prefix)):
                return entry["primary"]
        return None

    def kill_primary(self):
        """AC3: kill the primary router's WG interface (its daemon and
        control plane stay alive — presence withdraw is the trigger)."""
        name = self.primary()
        if name is None:
            raise RigError("kill_primary: no elected primary")
        self._kill_counters = {}
        for rname in self.routers:
            if rname != name:
                self._kill_counters[rname] = (
                    self.fabric.wg_counters(self._ns[rname]))
        self.fabric.wg0_down(self._ns[name])
        self._killed = name
        return name

    def wait_standby_serves(self, timeout=600):
        if not self._ping(timeout):
            raise RigError("traffic never resumed via the standby within "
                           "%.0fs" % timeout)
        if not self.standby_carried():
            raise RigError("ping resumed but no standby WG tunnel carried "
                           "new traffic — the measurement would be a lie")
        return time.monotonic()

    def standby_carried(self):
        for rname in self.routers:
            if rname == self._killed:
                continue
            now = self.fabric.wg_counters(self._ns[rname])
            before = self._kill_counters.get(rname, {})
            if now and sum(now.values()) > sum(before.values()):
                return True
        return False

    # ------------------------------------------------------------ teardown
    def stop(self):
        for loop in self._loops:
            loop.join()
        self._loops = []


class RoutingTable:
    """RT-04 rig: build the CLIENT side of the netmap for real (wg0 +
    RouteManager + blackhole pins) from the store, then answer what is
    installed and whether a probe rides it."""

    def __init__(self, store, client_ns="qah-client", netns=None):
        self.store = store
        self.client_ns = client_ns
        self.netns = netns
        self.fabric = _Fabric(client_ns=client_ns)
        self.mgr = None
        self.client_mesh = None
        self._served_routers = {}   # name -> underlay ip
        self._idx = 0

    def sync(self):
        store = self.store
        self.fabric.ensure_client()
        _register_rig_client(store, self.client_ns)
        # Every ONLINE serving router gets a real namespace; offline
        # routers intentionally get none (they cannot answer).
        peers = store.get_peers(source_name=self.client_ns) or []
        for peer in peers:
            if not peer.get("approved_routes"):
                continue
            name = peer["name"]
            if name in self._served_routers:
                continue
            ns, uip = self.fabric.create_router(name, self._idx)
            self._idx += 1
            priv, _ = self.fabric.my_keys(store, name)
            self.fabric.set_endpoint(store, name, "%s:51820" % uip)
            conf, _ = _peer_conf(store, name, priv)
            self.fabric.ensure_wg(ns, conf)
            self._served_routers[name] = uip
        # rebuild client wg0 from scratch: a previous rig's mesh must not
        # leak across tests
        priv_c, _ = self.fabric.my_keys(store, self.client_ns)
        _sh(["wg-quick", "down", os.path.join(FABRIC_DIR, self.client_ns,
                                              "wg0.conf")],
            ns=self.client_ns)
        _sh(["link", "del", "wg0"], ns=self.client_ns)
        peers = store.get_peers(source_name=self.client_ns) or []
        conf, mesh = _peer_conf(store, self.client_ns, priv_c, peers=peers)
        self.client_mesh = mesh
        self.fabric.ensure_wg(self.client_ns, conf)
        self.mgr = RouteManager(runner=self.fabric.ns_runner(
            self.client_ns))
        ha = store.routes_ha_view(self.client_ns)
        self.mgr.set_blackholes(ha.get("blackholes") or [])
        self.mgr.tick(peers, {"subnet_routing": True}, me=self.client_ns)
        return self

    def installed_destinations(self):
        rc, out = _sh(["-j", "route", "show", "dev", "wg0"],
                      ns=self.client_ns)
        if rc != 0:
            return set()
        try:
            entries = json.loads(out)
        except json.JSONDecodeError:
            return set()
        return {str(e.get("dst")) for e in entries if e.get("dst")}

    def probe(self, ip):
        """LAN-responder-at-`ip` reachability probe from the client. The
        responder is placed on every currently-serving router whose served
        prefix CONTAINS ip — so if a broader prefix illegally carried the
        traffic, the probe SUCCEEDS and the test catches the fallback (no
        vacuous black-hole fixtures)."""
        target = ipaddress.ip_address(ip)
        peers = self.store.get_peers(source_name=self.client_ns) or []
        placed = False
        for peer in peers:
            for cidr in parse_allowed_ips(peer.get("approved_routes", "")):
                if target in ipaddress.ip_network(cidr):
                    ns = _RTR_NS + peer["name"]
                    _sh(["addr", "add", "%s/32" % ip, "dev", "lo"], ns=ns)
                    placed = True
        if not placed:
            logger.info("rig probe %s: no serving router covers it", ip)
        # First packet pays the WireGuard handshake (keepalive-style cost);
        # a single ping would make every cold probe a false negative. A
        # BLACKHOLED destination fails every try, so retrying cannot mask
        # the fallback violation RT-04 asserts on.
        deadline = time.monotonic() + 10
        while True:
            rc, _ = _sh(["ping", "-c", "1", "-W", "2", ip], ns=self.client_ns)
            if rc == 0 or time.monotonic() > deadline:
                return rc == 0
            time.sleep(0.5)


class RouterSide:
    """RT-05 rig: the ROUTER role for `node` with route acceptance on.
    Runs the product's own guards in the product's order — the RAW netmap
    is inspected for the HA hairpin condition (own advertised+approved
    prefix served via a peer => startup-style warning + diag line),
    filter_local_overlaps prunes locally-overlapping prefixes, and
    RouteManager.set_own_prefixes is the second line of defence. All
    assertions run against the REAL kernel table in the node's
    namespace."""

    def __init__(self, store, node, accept_routes=False, netns=None,
                 client_ns="qah-client", index=0):
        self.store = store
        self.node = node
        self.accept_routes = accept_routes
        self.netns = netns
        self.fabric = _Fabric(client_ns=client_ns)
        self.index = index
        self.hairpins = []
        self.warnings = []
        self.diag_lines = []
        self.ns = _RTR_NS + node
        self.mgr = None
        self.client_mesh = None

    def sync(self):
        from client_router import enumerate_interfaces, filter_local_overlaps
        store = self.store
        self.fabric.ensure_client()
        routes_self, _rules = store.routes_self_and_rules(self.node)
        own = sorted({r["cidr"] for r in routes_self or []
                      if r.get("approved")})
        lan = own[0] if own else None
        _ns, uip = self.fabric.create_router(self.node, self.index,
                                             lan_prefix=lan)
        priv, _pub = self.fabric.my_keys(store, self.node)
        self.fabric.set_endpoint(store, self.node, "%s:51820" % uip)
        raw = store.get_peers(source_name=self.node) or []
        # HA hairpin condition from the RAW netmap (pre-filter): one of my
        # advertised+approved prefixes arrives via another peer. Exactly
        # what the daemon warns about at startup and reports in diag.
        self.hairpins = sorted({
            cidr for cidr in own
            for peer in raw if peer["name"] != self.node
            for cidr2 in parse_allowed_ips(peer.get("approved_routes", ""))
            if cidr2 == cidr})
        self.warnings = []
        if self.accept_routes and self.hairpins:
            for cidr in self.hairpins:
                text = ("HA hairpin risk: %s is advertised+approved by %s "
                        "and served via a peer — route acceptance on a "
                        "STANDBY router sends its own LAN through the "
                        "primary (R1 §2.8/D10); suppressing"
                        % (cidr, self.node))
                self.warnings.append(text)
                logger.warning("%s", text)
            self.diag_lines = [
                "route-ha-hairpin: %s SUPPRESSED (own advertised prefix "
                "served via tunnel — standby)" % ",".join(self.hairpins)]
        else:
            self.diag_lines = ["route-ha-hairpin: clear"]
        peers = raw
        ifaces = enumerate_interfaces(
            runner=self.fabric.ns_runner(self.ns))
        peers, _skipped = filter_local_overlaps(peers, ifaces)
        conf, mesh = _peer_conf(store, self.node, priv, peers=peers)
        self.client_mesh = mesh
        _sh(["link", "del", "wg0"], ns=self.ns)
        self.fabric.ensure_wg(self.ns, conf)
        self.mgr = RouteManager(runner=self.fabric.ns_runner(self.ns))
        self.mgr.set_own_prefixes(own if self.accept_routes else [])
        self.mgr.tick(peers, {"subnet_routing": True}, me=self.node)
        return self

    def tunnel_destinations(self):
        rc, out = _sh(["-j", "route", "show", "dev", "wg0"], ns=self.ns)
        if rc != 0:
            return set()
        try:
            entries = json.loads(out)
        except json.JSONDecodeError:
            return set()
        return {str(e.get("dst")) for e in entries if e.get("dst")}

    def hairpin_counter(self):
        """Events recorded for the CURRENT condition (constant across
        traffic pumps — the guard fires on detection, not per-packet)."""
        return len(self.hairpins)

    def pump_probe(self, ip):
        """Traffic at the standby for a prefix it advertises: with the
        guard correct this goes DIRECT on its LAN (or fails), never
        through wg0."""
        rc, _ = _sh(["ping", "-c", "1", "-W", "1", ip], ns=self.ns)
        return rc == 0
