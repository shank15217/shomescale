#!/usr/bin/env python3
"""shomescale P3 resolver adapters: probe -> apply -> verify -> rollback.

The host's DNS belongs to whoever manages it. This module detects that
manager and speaks ITS protocol instead of sweeping files and processes:

  adapter order (first probe win):
    1. systemd-resolved  -> resolvectl per-link dns/domain on the tunnel
    2. NetworkManager    -> nmcli per-profile ipv4.dns / dns-search
    3. openresolv        -> resolvconf interface registration (the vendor
       trap "refuses to act without a registered interface" is handled by
       registering the real tunnel interface with a metric)
    4. plain resolv.conf -> LAST RESORT: regular-file takeover with a
       managed marker, a pristine baseline backup, and the preserve rule

  * NOTHING is applied when no adapter probes True — we warn and keep our
    hands off rather than half-managing resolution.
  * PRESERVE rule (QA-L DNS-15, R3 §4.3): rollback restores the baseline
    byte-identically only while the live file is still ours (marker) or
    byte-unchanged since the baseline. If a third party (a DHCP client,
    an admin) rewrote it underneath us, the CURRENT bytes are the state
    we must leave behind byte-identically — a stale backup never clobbers
    fresh DHCP state.
  * SELF-REFERENCE rule (QA-L DNS-15b, "Amazon-Linux loop class"): a
    baseline is never allowed to contain our own managed output. Orphan
    managed state found with no baseline is stripped back to a usable
    non-managed baseline first.
  * Process signalling is pidfile-scoped and cmdline-verified and lives
    in client_dns (``_stop_own_dnsmasq``). This module never kills
    anything; a foreign dnsmasq (Pi-hole) is none of our business.

The daemon applies DNS only once the tunnel is UP and an accepted server
payload has proven connectivity (client_daemon gate); resync() re-applies
after a network change (DHCP renew rewrites the file under the plain
adapter and re-baselines from the NEW upstream, never the old one).

Documented single configuration surface (see docs/DNS-RESOLVERS.md):
  dnsmasq config  /etc/dnsmasq.d/shomescale.conf   (owned by client_dns)
  pidfile         /var/run/shomescale-dnsmasq.pid  (owned by client_dns)
  adapter state   /var/lib/shomescale/dns-adapter.json (this module)
"""

import ipaddress
import json
import logging
import os
import shutil
import socket
import struct
import subprocess
from dataclasses import dataclass, field

logger = logging.getLogger("shomescale-resolvers")

# The one documented adapter-state path (besides client_dns's conf/pidfile).
ADAPTER_STATE = "/var/lib/shomescale/dns-adapter.json"

# R10-M7 (audit t_1122cfc9 §M7): the last-resort upstream used to be ONE
# operator-home gateway IP (an RFC1918 literal) — a black hole on every
# other network. Resolution order (documented in docs/DNS-RESOLVERS.md):
#   1. SHOMESCALE_DNS_FALLBACK_UPSTREAM="a.b.c.d[,e.f.g.h]" — required and
#      validated config for island networks where no public resolver is
#      reachable; invalid literals are dropped with a warning.
#   2. the default-route GATEWAY read from the kernel route table (the
#      common home-router-runs-DNS case, without baking in its address).
#   3. documented public anchors as the final last resort.
FALLBACK_ENV_VAR = "SHOMESCALE_DNS_FALLBACK_UPSTREAM"
PUBLIC_FALLBACK_UPSTREAM = ("1.1.1.1", "8.8.8.8")


def default_gateway_ip(route_file="/proc/net/route"):
    """Default-route gateway IPv4 from the kernel route table (Linux).

    Returns None when there is no default route with a gateway (island
    LAN, non-Linux, unit-test world). Prefers the lowest-metric default
    route. Reads procfs directly — no subprocess, and crucially no probe
    packet to a foreign host (contrast client_wireguard.get_local_ip).
    """
    try:
        with open(route_file) as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    best = None  # (metric, gateway)
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 8 or fields[1] != "00000000":
            continue
        gw_hex = fields[2]
        if gw_hex == "00000000":
            continue
        try:
            gw = socket.inet_ntoa(struct.pack("<I", int(gw_hex, 16)))
            metric = int(fields[6])
        except (ValueError, OSError, struct.error):
            continue
        if best is None or metric < best[0]:
            best = (metric, gw)
    return best[1] if best else None


def _validated_ns(values):
    ok = []
    for v in values:
        try:
            ipaddress.ip_address(v)
        except ValueError:
            logger.warning("%s: ignoring invalid nameserver literal %r",
                           FALLBACK_ENV_VAR, v)
            continue
        ok.append(v)
    return ok


def fallback_upstream(route_file="/proc/net/route", env=None):
    """Last-resort upstream nameservers — never a baked-in operator LAN."""
    env = os.environ if env is None else env
    raw = (env.get(FALLBACK_ENV_VAR) or "").strip()
    if raw:
        vals = _validated_ns([v.strip() for v in raw.split(",") if v.strip()])
        if vals:
            return vals
    gw = default_gateway_ip(route_file)
    if gw:
        return [gw]
    return list(PUBLIC_FALLBACK_UPSTREAM)


@dataclass
class AdapterPaths:
    """All filesystem anchors an adapter may touch.

    ``root`` prefixes the *manager* probes (/run/..., /etc/openresolv.conf)
    so tests can build fake worlds; ``resolv_conf`` etc. are absolute paths
    the file adapter operates on directly.
    """
    root: str = ""
    resolv_conf: str = "/etc/resolv.conf"
    resolv_backup: str = "/etc/resolv.conf.shomescale.bak"
    resolv_meta: str = "/etc/resolv.conf.shomescale.bak.meta"
    dnsmasq_conf: str = "/etc/dnsmasq.d/shomescale.conf"
    state_file: str = ADAPTER_STATE


@dataclass
class ResolverSpec:
    """What the tunnel-side resolver needs installed."""
    listen_address: str = "127.0.0.1"
    zone: str = "shomescale"
    search_domains: list = field(default_factory=list)
    link: str = "wg0"
    server_ip: str = ""
    server_dns_port: int = 53


def run_tool(argv, stdin_text=None, timeout=20):
    """Run a manager CLI (argv list, never a shell). Returns
    (rc, stdout, stderr); never raises for a missing binary."""
    try:
        p = subprocess.run(argv, input=stdin_text, capture_output=True,
                           text=True, timeout=timeout)
        return p.returncode, p.stdout or "", p.stderr or ""
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def _p(paths, rel):
    return os.path.join(paths.root, rel.lstrip("/")) if paths.root else rel


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def _atomic_write(path, content):
    """temp-file + os.replace; over a symlink replaces the LINK, never
    writing through into a manager-owned target."""
    tmp = path + ".shomescale.tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Adapter state persistence (crash-recovery anchor)
# ---------------------------------------------------------------------------

def load_state(paths):
    try:
        with open(paths.state_file) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_state(paths, state):
    try:
        os.makedirs(os.path.dirname(paths.state_file), exist_ok=True)
        tmp = paths.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f, sort_keys=True)
        os.replace(tmp, paths.state_file)
        os.chmod(paths.state_file, 0o600)
    except OSError as e:
        logger.warning("Could not persist resolver state: %s", e)


def clear_state(paths):
    try:
        os.remove(paths.state_file)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Adapter interface
# ---------------------------------------------------------------------------

class ResolverAdapter:
    """probe -> apply -> verify -> rollback.

    Subclasses must never signal processes and never run a name-based
    process sweep. apply/rollback are idempotent; verify is a MECHANICAL
    post-check that the manager now reports our configuration (network
    health is gated separately by the daemon before apply is ever called).
    """
    name = "abstract"

    def probe(self, paths):
        raise NotImplementedError

    def apply(self, paths, spec):
        """Return (ok: bool, detail: str)."""
        raise NotImplementedError

    def verify(self, paths, spec):
        raise NotImplementedError

    def rollback(self, paths):
        """Return (ok: bool, detail: str). Preserve rule applies."""
        raise NotImplementedError

    def resync(self, paths, spec):
        """Re-assert after a network change. Default: verify, re-apply on
        failure. File adapter overrides to re-baseline DHCP state."""
        if self.verify(paths, spec):
            return True
        ok, detail = self.apply(paths, spec)
        if not ok:
            logger.warning("resolver resync failed to re-apply: %s", detail)
        return ok


class SystemdResolvedAdapter(ResolverAdapter):
    """Per-link DNS through resolvectl; /etc/resolv.conf stays the stub
    symlink and is NEVER touched."""
    name = "systemd-resolved"

    def probe(self, paths):
        if os.path.isdir(_p(paths, "/run/systemd/resolve")):
            return True
        if shutil.which("resolvectl") and \
                os.path.exists(_p(paths, "/run/dbus/system_bus_socket")):
            return True
        return False

    def apply(self, paths, spec):
        domains = [f"~{spec.zone}"] + [f"~{d}" for d in spec.search_domains
                                       if d != spec.zone]
        rc, out, err = run_tool(["resolvectl", "dns", spec.link,
                                 spec.listen_address])
        if rc != 0:
            return False, f"resolvectl dns failed rc={rc}: {err.strip()[:200]}"
        rc, out, err = run_tool(["resolvectl", "domain", spec.link] + domains)
        if rc != 0:
            return False, f"resolvectl domain failed rc={rc}: {err.strip()[:200]}"
        save_state(paths, {"adapter": self.name, "link": spec.link})
        logger.info("resolved: link %s -> dns %s domains %s",
                    spec.link, spec.listen_address, " ".join(domains))
        return True, "resolvectl dns+domain set on link %s" % spec.link

    def verify(self, paths, spec):
        rc, out, err = run_tool(["resolvectl", "dns", spec.link])
        # `resolvectl dns <link>` prints "<link>: <addr ...>" when set
        return rc == 0 and spec.listen_address in (out or "")

    def rollback(self, paths):
        state = load_state(paths) or {}
        link = state.get("link", "wg0")
        rc, out, err = run_tool(["resolvectl", "revert", link])
        if rc != 0:
            return False, f"resolvectl revert failed rc={rc}: {err.strip()[:200]}"
        logger.info("resolved: reverted per-link DNS on %s", link)
        return True, "reverted"


class NetworkManagerAdapter(ResolverAdapter):
    """Per-connection DNS through nmcli. The tunnel connection profile is
    the only thing we touch; DHCP on other profiles is untouched and our
    settings survive DHCP renews (they live in the profile)."""
    name = "networkmanager"

    def probe(self, paths):
        if not shutil.which("nmcli"):
            return False
        return (os.path.isdir(_p(paths, "/run/NetworkManager")) or
                os.path.exists(_p(paths, "/run/NetworkManager/private")))

    def _profile_for_link(self, link):
        """NAME of the active connection whose DEVICE is `link`."""
        rc, out, err = run_tool(["nmcli", "-t", "-f", "NAME,DEVICE",
                                 "connection", "show", "--active"])
        if rc != 0:
            return None
        for line in (out or "").splitlines():
            name, _, device = line.partition(":")
            if device.strip() == link and name:
                return name
        return None

    def _prop(self, profile, key):
        rc, out, err = run_tool(["nmcli", "-g", "connection.id",
                                 "connection", "show", "-f", key,
                                 profile])
        return (out or "").strip() if rc == 0 else ""

    def apply(self, paths, spec):
        profile = self._profile_for_link(spec.link)
        if not profile:
            return False, (f"no active NetworkManager profile on interface "
                           f"{spec.link}; refusing to half-manage DNS")
        old = {
            "ipv4.dns": self._prop(profile, "ipv4.dns"),
            "ipv4.dns-search": self._prop(profile, "ipv4.dns-search"),
            "ipv4.never-default": self._prop(profile, "ipv4.never-default"),
        }
        rc, out, err = run_tool(
            ["nmcli", "connection", "modify", profile,
             "ipv4.dns", spec.listen_address,
             "ipv4.dns-search", " ".join([spec.zone] + spec.search_domains),
             "ipv4.never-default", "yes"])
        if rc != 0:
            return False, f"nmcli modify failed rc={rc}: {err.strip()[:200]}"
        rc, out, err = run_tool(["nmcli", "connection", "up", profile])
        if rc != 0:
            # leave no half-state: restore the saved props
            argv = ["nmcli", "connection", "modify", profile]
            for k, v in old.items():
                argv += [k, v]
            run_tool(argv)
            return False, f"nmcli connection up failed rc={rc}: " \
                          f"{err.strip()[:200]}"
        save_state(paths, {"adapter": self.name, "link": spec.link,
                           "profile": profile, "nm_old_props": old})
        logger.info("NetworkManager: profile %s -> dns %s", profile,
                    spec.listen_address)
        return True, "profile %s updated" % profile

    def verify(self, paths, spec):
        state = load_state(paths) or {}
        profile = state.get("profile") or \
            self._profile_for_link(spec.link)
        if not profile:
            return False
        return spec.listen_address in self._prop(profile, "ipv4.dns")

    def rollback(self, paths):
        state = load_state(paths) or {}
        profile = state.get("profile") or \
            self._profile_for_link(state.get("link", "wg0"))
        if not profile:
            return True, "nothing to revert (no profile recorded)"
        old = state.get("nm_old_props", {})
        argv = ["nmcli", "connection", "modify", profile]
        for k in ("ipv4.dns", "ipv4.dns-search", "ipv4.never-default"):
            argv += [k, old.get(k, "")]
        rc, out, err = run_tool(argv)
        if rc != 0:
            return False, f"nmcli revert failed rc={rc}: {err.strip()[:200]}"
        run_tool(["nmcli", "connection", "up", profile])
        logger.info("NetworkManager: reverted profile %s", profile)
        return True, "reverted"


class OpenresolvAdapter(ResolverAdapter):
    """openresolv interface registration. The vendor trap — openresolv
    refuses to act without a registered interface — is why we register
    under the real tunnel interface name with a metric, instead of
    editing /etc/resolv.conf behind resolvconf's back."""
    name = "openresolv"

    def probe(self, paths):
        if not shutil.which("resolvconf"):
            return False
        if os.path.exists(_p(paths, "/etc/openresolv.conf")):
            return True
        rc_path = paths.resolv_conf
        try:
            target = os.readlink(rc_path)
        except OSError:
            return False
        return "resolvconf" in target

    def _handle(self, spec):
        return f"{spec.link}.dnsmasq"

    def apply(self, paths, spec):
        fragment = (
            "name %s\n"
            "nameserver %s\n"
            "search %s\n" % (spec.link, spec.listen_address,
                             " ".join([spec.zone] + spec.search_domains)))
        rc, out, err = run_tool(["resolvconf", "-a", "-m", "6",
                                 self._handle(spec)], stdin_text=fragment)
        if rc != 0:
            return False, f"resolvconf -a failed rc={rc}: {err.strip()[:200]}"
        save_state(paths, {"adapter": self.name, "link": spec.link,
                           "handle": self._handle(spec)})
        logger.info("openresolv: registered interface %s", self._handle(spec))
        return True, "registered %s" % self._handle(spec)

    def verify(self, paths, spec):
        content = _read(paths.resolv_conf) or ""
        return f"nameserver {spec.listen_address}" in content

    def rollback(self, paths):
        state = load_state(paths) or {}
        handle = state.get("handle", "wg0.dnsmasq")
        rc, out, err = run_tool(["resolvconf", "-d", handle])
        if rc != 0:
            return False, f"resolvconf -d failed rc={rc}: {err.strip()[:200]}"
        run_tool(["resolvconf", "-u"])
        logger.info("openresolv: de-registered %s and updated stub", handle)
        return True, "de-registered"


class ResolvConfAdapter(ResolverAdapter):
    """LAST RESORT: /etc/resolv.conf is a plain regular file nobody owns.

    Takeover protocol:
      baseline (backup) exists:
        live file is ours (marker) or byte-unchanged since baseline
          -> (re)write managed content.
        otherwise (third-party rewrite)
          -> DO NOT clobber: dnsmasq stays configured, file left alone
             (hardening contract), baseline kept for later reclaim.
      no baseline:
        live file carries our marker (orphaned managed state)
          -> rebuild a NON-managed baseline by stripping our lines
             (self-reference rule), then apply managed content.
        otherwise
          -> snapshot it as baseline, apply managed content.
    """
    name = "resolv.conf"

    #: addresses we ourselves may have written as nameservers; a baseline
    #: must never contain them (self-reference rule)
    own_addresses = ("127.0.0.1", "::1", "127.0.0.53")

    def __init__(self, managed_marker, upstream_ns=None,
                 listen_address="127.0.0.1"):
        self.managed_marker = managed_marker
        self.upstream_ns = upstream_ns or []
        if listen_address not in self.own_addresses:
            self.own_addresses = self.own_addresses + (listen_address,)

    def probe(self, paths):
        rc = paths.resolv_conf
        if os.path.islink(rc):
            # A link into a manager's world belongs to that manager
            # (their adapter probes first); a link to an ordinary file is
            # ours to replace-and-restore at the LINK level.
            target = os.readlink(rc)
            if "resolvconf" in target or "systemd/resolve" in target or \
                    "NetworkManager" in target:
                return False
            return True
        if os.path.isfile(rc):
            return True
        # missing file on a writable /etc: we can create it cleanly
        if not os.path.exists(rc):
            etc = os.path.dirname(rc)
            return os.path.isdir(etc) and os.access(etc, os.W_OK)
        return False

    def _live(self, paths):
        return _read(paths.resolv_conf)

    def _is_ours(self, paths):
        content = self._live(paths)
        return content is not None and self.managed_marker in content

    def _matches_baseline(self, paths):
        live, base = self._live(paths), _read(paths.resolv_backup)
        return live is not None and live == base

    def _strip_managed(self, text):
        """Remove our managed lines so a baseline never contains them."""
        out = []
        for line in text.splitlines():
            s = line.strip()
            if self.managed_marker and s and self.managed_marker in s:
                continue
            parts = s.split()
            if len(parts) == 2 and parts[0] == "nameserver" and \
                    parts[1] in self.own_addresses:
                continue
            out.append(line)
        return "\n".join(out).strip()

    def _write_baseline(self, paths, content):
        assert self.managed_marker not in content, \
            "self-reference guard: baseline must never be managed output"
        meta = {"is_symlink": os.path.islink(paths.resolv_conf)}
        if meta["is_symlink"]:
            meta["link_target"] = os.readlink(paths.resolv_conf)
        _atomic_write(paths.resolv_backup, content)
        with open(paths.resolv_meta, "w") as f:
            json.dump(meta, f)

    def _managed_content(self, spec):
        content = f"{self.managed_marker}\nnameserver {spec.listen_address}\n"
        for ns in self.upstream_ns:
            content += f"nameserver {ns}\n"
        search = list(spec.search_domains)
        if spec.zone not in search:
            search.append(spec.zone)
        content += "search %s\n" % " ".join(search)
        return content

    def apply(self, paths, spec):
        live = self._live(paths)
        has_baseline = os.path.exists(paths.resolv_backup)
        if has_baseline:
            if not (self._is_ours(paths) or self._matches_baseline(paths)):
                logger.warning(
                    "%s was modified by someone else while a shomescale "
                    "baseline exists; leaving it alone (dnsmasq is still "
                    "configured, system resolution NOT pointed at us)",
                    paths.resolv_conf)
                save_state(paths, {"adapter": self.name})
                return True, "preserved foreign edit; resolver file untouched"
        else:
            if live is None:
                self._write_baseline(paths, "")
            elif self.managed_marker in live:
                stripped = self._strip_managed(live)
                if not stripped:
                    stripped = "\n".join(
                        f"nameserver {ns}" for ns in fallback_upstream())
                self._write_baseline(paths, stripped + "\n")
                logger.info("rebuilt a non-managed baseline from orphaned "
                            "managed state (self-reference rule)")
            else:
                self._write_baseline(paths, live)
        _atomic_write(paths.resolv_conf, self._managed_content(spec))
        save_state(paths, {"adapter": self.name})
        logger.info("resolv.conf: managed nameserver %s applied",
                    spec.listen_address)
        return True, "managed resolv.conf written"

    def verify(self, paths, spec):
        content = self._live(paths) or ""
        if self.managed_marker not in content:
            # Either a preserved foreign edit (legit) — then it must not
            # be OUR old managed content — or a vanished write.
            return True  # preserve path; apply already warned loudly
        return f"nameserver {spec.listen_address}" in content

    def resync(self, paths, spec):
        """DHCP renew handling: if the file was rewritten by someone else
        mid-session, re-baseline from the NEW content (so rollback later
        restores the DHCP state, not a stale one), refresh our upstream
        view from it, and re-assert ours on top."""
        if os.path.exists(paths.resolv_backup) and \
                not self._is_ours(paths) and not self._matches_baseline(paths):
            live = self._live(paths)
            if live is not None and self.managed_marker not in live:
                logger.info("resolv.conf rewritten (DHCP renew?) — "
                            "re-baselining and re-applying")
                _atomic_write(paths.resolv_backup, live)
                fresh = [ln.split()[1] for ln in live.splitlines()
                         if len(ln.split()) == 2
                         and ln.split()[0] == "nameserver"
                         and ln.split()[1] not in self.own_addresses]
                if fresh:
                    self.upstream_ns = fresh
        return self.apply(paths, spec)

    def rollback(self, paths):
        """Preserve rule: restore baseline byte-identically only while the
        live file is ours or unchanged; a third-party rewrite stands as the
        state we leave behind, byte-identical."""
        had = os.path.exists(paths.resolv_backup)
        if had:
            if self._is_ours(paths) or self._matches_baseline(paths):
                meta = {}
                if os.path.exists(paths.resolv_meta):
                    try:
                        with open(paths.resolv_meta) as f:
                            meta = json.load(f)
                    except (OSError, ValueError):
                        meta = {}
                if meta.get("is_symlink") and meta.get("link_target"):
                    if os.path.lexists(paths.resolv_conf):
                        os.remove(paths.resolv_conf)
                    os.symlink(meta["link_target"], paths.resolv_conf)
                else:
                    base = _read(paths.resolv_backup) or ""
                    _atomic_write(paths.resolv_conf, base)
                logger.info("restored %s from baseline (byte-identical)",
                            paths.resolv_conf)
            else:
                logger.warning(
                    "%s was rewritten while we managed it; PRESERVING the "
                    "current state byte-identically instead of restoring a "
                    "stale baseline", paths.resolv_conf)
            for sidecar in (paths.resolv_backup, paths.resolv_meta):
                try:
                    os.remove(sidecar)
                except OSError:
                    pass
        elif self._is_ours(paths):
            # orphan managed state, no baseline: strip our lines in place
            live = self._live(paths) or ""
            stripped = self._strip_managed(live)
            _atomic_write(paths.resolv_conf,
                          stripped + "\n" if stripped else "")
            logger.warning("orphaned managed %s stripped of our lines; no "
                           "baseline existed to restore", paths.resolv_conf)
        return True, "rolled back"


ADAPTER_ORDER = (SystemdResolvedAdapter(), NetworkManagerAdapter(),
                 OpenresolvAdapter())
PLAIN_FACTORY = ResolvConfAdapter  # needs the managed marker; see client_dns


def detect_adapter(paths, plain_factory=None):
    """First manager that probes True wins; plain resolv.conf is the last
    resort. Returns None when NOTHING is supported (caller must refuse)."""
    for adapter in ADAPTER_ORDER:
        try:
            if adapter.probe(paths):
                return adapter
        except Exception as e:  # a broken manager must not crash the client
            logger.warning("probe for %s errored: %s", adapter.name, e)
    factory = plain_factory or PLAIN_FACTORY
    try:
        plain = factory("")
        if plain.probe(paths):
            return plain
    except Exception as e:
        logger.warning("probe for resolv.conf errored: %s", e)
    return None


def adapter_by_name(name, plain_factory=None):
    for a in ADAPTER_ORDER:
        if a.name == name:
            return a
    if name == "resolv.conf":
        return (plain_factory or PLAIN_FACTORY)("")
    return None
