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

import ipaddress
import json
import logging
import subprocess

logger = logging.getLogger("shomescale-routes")

WG_INTERFACE = "wg0"

# Mesh space — the only prefix the manager will delete routes inside unless
# it programmed the route itself (so operator-added routes are never nuked).
MESH_SPACE = ipaddress.ip_network("100.64.0.0/10")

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
    """
    try:
        proc = subprocess.run(argv, capture_output=True, text=True)
        out = proc.stdout
        if proc.returncode != 0 and proc.stderr:
            out = (out + "\n" if out else "") + proc.stderr
        return proc.returncode, out
    except (FileNotFoundError, OSError) as e:
        return 127, str(e)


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
        self.desired = self._effective_desired(full)
        return self.desired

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
        return d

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
