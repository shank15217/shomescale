#!/usr/bin/env python3
"""shomescale client DNS setup - dnsmasq forwarding + resolver adapters.

Configures a local dnsmasq that:
- Forwards *.shomescale queries to the directory server DNS (port 53)
- Forwards all other queries to upstream gateway

Ownership-safe lifecycle (P3, t_58bbde0e):
- We only ever stop the dnsmasq WE started (verified via PID file +
  /proc/<pid>/cmdline) — never a name-based process sweep that would
  take down an unrelated Pi-hole (G5).
- How the SYSTEM resolver is pointed at us is decided by the adapter
  layer in client_resolvers: systemd-resolved (per-link resolvectl),
  NetworkManager (per-profile nmcli), openresolv (resolvconf interface
  registration), plain /etc/resolv.conf (last resort, managed marker +
  baseline backup + preserve rule). No supported adapter detected means
  we REFUSE to touch DNS rather than half-manage it.
- setup_dns() is a no-op when the device declined DNS management
  (accept_dns=false in config.json), and it APPLIES NOTHING (not even
  its dnsmasq config) in that case.
- The daemon calls setup_dns only after the tunnel is up and an
  accepted server payload proved connectivity (client_daemon gate);
  resync_dns() re-asserts after network changes (DHCP renew).
"""

import json
import logging
import os
import shutil
import signal
import subprocess

import time

import shared
import client_resolvers
import client_stub
from shomescale_dns_policy import (DnsPolicy, PolicyError,
                                   render_resolver_config)

logger = logging.getLogger("shomescale-dns")

DNSMASQ_CONF = "/etc/dnsmasq.d/shomescale.conf"
DNSMASQ_PID = "/var/run/shomescale-dnsmasq.pid"
RESOLV_CONF = "/etc/resolv.conf"
RESOLV_CONF_BACKUP = "/etc/resolv.conf.shomescale.bak"
RESOLV_META = RESOLV_CONF_BACKUP + ".meta"
MANAGED_MARKER = "# Managed by shomescale client"
PEER_HOSTS = "/var/lib/shomescale/peer-hosts"
# The address our dnsmasq answers on. P4 adds the reserved Quad100
# address alongside it (client_stub places it /32 on loopback; the stub
# binds BOTH while the system resolvers keep pointing at loopback — the
# reserved address is the stable `dig @<reserved>` target, docs/
# QUAD100-STUB.md).
LISTEN_ADDRESS = "127.0.0.1"
STUB_ADDRESS = shared.STUB_ADDRESS
# Device-local address lifecycle (P4). Module attributes so the P3 fake
# worlds retarget them; the recorders prove refusal paths place NOTHING.
STUB_PLACER = client_stub.place
STUB_REMOVER = client_stub.remove
# Adapter lifecycle state (see client_resolvers / docs/DNS-RESOLVERS.md).
ADAPTER_STATE = client_resolvers.ADAPTER_STATE
# Prefix for manager-world probes (/run/systemd/resolve etc.). "" in
# production; tests build fake worlds under a tmp root.
ADAPTER_ROOT = ""

# --- P2 policy surface -----------------------------------------------------
# The RENDERED policy file (dnsmasq flavour) is a new, separate artefact:
# P3's adapter installation will point the resolver at it and own process
# lifecycle. P2 writes bytes only — apply/rollback NEVER restarts or
# signals any resolver (two sequential policy updates must not flap).
RENDERED_POLICY_CONF = "/var/lib/shomescale/dns-resolver.conf"
DNS_POLICY_CACHE = "/var/lib/shomescale/dns_policy.json"
ORIG_BACKUP_SUFFIX = ".shomescale-orig"


def get_upstream_ns():
    """Operator upstreams captured from the host (public path baseline)."""
    return list(_upstream_ns)


def materialise_dns_policy(policy_doc, cache_path=None):
    """Persist the netmap's policy document client-side.

    The daemon calls this for every accepted payload (epoch-guarded by
    the caller); everything DNS needs afterwards — rendering, `dns
    status`, `dns query` — reads the cache, so a directory-server
    outage never strands a connected device.
    """
    path = cache_path or DNS_POLICY_CACHE
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(policy_doc, f, sort_keys=True)
        os.replace(tmp, path)
        os.chmod(path, 0o644)
        return True
    except OSError as e:
        logger.warning("Could not materialise dns policy: %s", e)
        return False


def load_dns_policy(cache_path=None):
    """Cached policy document, or None."""
    path = cache_path or DNS_POLICY_CACHE
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def apply_dns_policy(policy_doc, upstream_ns=None, accept_dns=True,
                     hosts_file=None, zone_server=None, zone_dns_port=53,
                     rendered_path=None, cache_path=None):
    """Render ``policy_doc`` to the resolver config file. File-level only.

    * ``accept_dns=False`` -> NOTHING is applied; any previously applied
      state is ROLLED BACK byte-identically (per-device opt-out).
    * idempotent: identical bytes are not rewritten (no mtime churn, no
      reload trigger for whatever P3 wires in).
    * a foreign file at the render target is first preserved at
      ``<path>.shomescale-orig`` so rollback restores EXACTLY the
      pre-shomescale state.

    Returns a status dict {applied, changed, epoch, path, reason?}.
    """
    rendered = rendered_path or RENDERED_POLICY_CONF
    if not accept_dns:
        rb = rollback_dns_policy(rendered_path=rendered,
                                 cache_path=cache_path)
        return {"applied": False, "changed": rb["changed"],
                "epoch": (policy_doc or {}).get("epoch"),
                "path": rendered,
                "reason": "accept_dns=false: nothing applied; "
                          "pre-shomescale state restored"}
    try:
        policy = DnsPolicy.from_dict(policy_doc)
    except (PolicyError, TypeError) as e:
        return {"applied": False, "changed": False,
                "path": rendered, "reason": f"policy invalid: {e}"}

    if upstream_ns is None:
        upstream_ns = get_upstream_ns()
    text = render_resolver_config(policy, upstream_ns=upstream_ns,
                                  hosts_file=hosts_file,
                                  zone_server=zone_server,
                                  zone_dns_port=zone_dns_port)
    data = text.encode()
    try:
        os.makedirs(os.path.dirname(rendered), exist_ok=True)
        # Preserve a foreign incumbent exactly once.
        if os.path.exists(rendered) and \
                not os.path.exists(rendered + ORIG_BACKUP_SUFFIX):
            shutil.copy2(rendered, rendered + ORIG_BACKUP_SUFFIX)
        if os.path.exists(rendered):
            with open(rendered, "rb") as f:
                if f.read() == data:
                    materialise_dns_policy(policy.to_dict(),
                                           cache_path=cache_path)
                    return {"applied": True, "changed": False,
                            "epoch": policy.epoch, "path": rendered}
        _atomic_write(rendered, text)
        os.chmod(rendered, 0o644)
    except OSError as e:
        return {"applied": False, "changed": False,
                "path": rendered, "reason": f"write failed: {e}"}
    materialise_dns_policy(policy.to_dict(), cache_path=cache_path)
    logger.info("dns policy rendered to %s (epoch %s)", rendered,
                policy.epoch)
    return {"applied": True, "changed": True, "epoch": policy.epoch,
            "path": rendered}


def rollback_dns_policy(rendered_path=None, cache_path=None):
    """Restore the exact pre-shomescale state for managed files.

    * incumbent existed -> restore its preserved bytes, byte-identical;
    * we created the file -> remove it;
    * never touches a file we do not own and have no backup for.
    """
    rendered = rendered_path or RENDERED_POLICY_CONF
    cache = cache_path or DNS_POLICY_CACHE
    changed = False
    orig = rendered + ORIG_BACKUP_SUFFIX
    try:
        if os.path.exists(orig):
            with open(orig, "rb") as f:
                data = f.read()
            with open(rendered, "wb") as f:
                f.write(data)
            os.remove(orig)
            changed = True
        elif os.path.exists(rendered):
            os.remove(rendered)
            changed = True
        if os.path.exists(cache):
            os.remove(cache)
            changed = True
    except OSError as e:
        logger.warning("dns policy rollback incomplete: %s", e)
        return {"changed": changed, "error": str(e), "path": rendered}
    return {"changed": changed, "path": rendered}

# ---------------------------------------------------------------------------
# DNS materialisation from the local peer cache (design §4.6.5)
# ---------------------------------------------------------------------------

def peer_hosts_lines(peers, domain=None):
    """Render dnsmasq addn-hosts lines from a peer list.

    Each online peer gets ``ip fqdn short`` lines (both ``name.shomescale``
    and ``uuid8.shomescale``), so *.shomescale resolution NEVER depends on
    the control plane while the client holds a peer cache.
    """
    domain = domain or shared.DNS_DOMAIN
    lines = ["# shomescale materialised records - generated from the last",
             "# good peer set; valid during a control-plane outage."]
    for p in peers:
        ip = p.get("internal_ip")
        name = (p.get("name") or "").lower()
        uid = (p.get("uuid") or "")[:8]
        if not ip or not name:
            continue
        names = [f"{name}.{domain}"]
        if uid:
            names.append(f"{uid}.{domain}")
        lines.append(f"{ip} " + " ".join(names))
    return lines


def materialize_peer_dns(peers, hosts_path=None):
    """Write the peer hosts file from the last good peer set.

    Returns True on success. Failures are logged, never raised: DNS
    materialisation must not break the mesh loop.
    """
    path = hosts_path or PEER_HOSTS
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.write("\n".join(peer_hosts_lines(peers)) + "\n")
        os.replace(tmp, path)
        os.chmod(path, 0o644)
        return True
    except OSError as e:
        logger.warning("Could not materialise peer DNS records: %s", e)
        return False

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

# Default places to look for the client config when accept_dns is not
# passed explicitly (QA-L DNS-11 contract: config.json decides).
CONFIG_CANDIDATES = ("/etc/shomescale/config.json",
                     os.path.join(os.path.dirname(os.path.realpath(__file__)),
                                  "config.json"))

TUNNEL_LINK = "wg0"


def _config_accept_dns(config_path=None):
    """accept_dns from config.json (default True), never raises."""
    paths = [config_path] if config_path else list(CONFIG_CANDIDATES)
    for p in paths:
        if not p:
            continue
        try:
            with open(p) as f:
                cfg = json.load(f)
            return bool(cfg.get("accept_dns", True))
        except (OSError, ValueError):
            continue
    return True


def _adapter_paths():
    """Build AdapterPaths from the CURRENT module globals so tests (and
    packaging with a different root) can retarget every path."""
    return client_resolvers.AdapterPaths(
        root=ADAPTER_ROOT,
        resolv_conf=RESOLV_CONF,
        resolv_backup=RESOLV_CONF_BACKUP,
        resolv_meta=RESOLV_META,
        dnsmasq_conf=DNSMASQ_CONF,
        state_file=ADAPTER_STATE)


def _plain_factory():
    """Factory for the last-resort file adapter, bound to our marker and
    the currently captured upstreams."""
    def factory(marker):
        return client_resolvers.ResolvConfAdapter(
            marker or MANAGED_MARKER,
            upstream_ns=list(_upstream_ns),
            listen_address=LISTEN_ADDRESS)
    return factory


def _detect_adapter(paths):
    """Selection point (patchable in tests)."""
    return client_resolvers.detect_adapter(paths,
                                           plain_factory=_plain_factory())


def _resolver_spec(server_ip, server_dns_port):
    search = list(_search_domains)
    if shared.DNS_DOMAIN not in search:
        search.append(shared.DNS_DOMAIN)
    return client_resolvers.ResolverSpec(
        listen_address=LISTEN_ADDRESS,
        zone=shared.DNS_DOMAIN,
        search_domains=search,
        link=TUNNEL_LINK,
        server_ip=server_ip,
        server_dns_port=server_dns_port)


def setup_dns(server_ip, server_dns_port=53, accept_dns=None):
    """Point the host's resolver at our dnsmasq via the detected adapter.

    Returns a status dict {applied, adapter?, reason?}. NEVER raises for
    a refusal: every "no" is a loud warning and zero mutations (QA-L
    DNS-11/DNS-14: a declined device or an unproven session must leave
    host resolver state byte-identical, dnsmasq unstarted, and no
    shomescale dnsmasq conf written).
    """
    global _upstream_ns
    if accept_dns is None:
        accept_dns = _config_accept_dns()
    if not accept_dns:
        rb = clean_dns()
        return {"applied": False, "changed": rb.get("changed", False),
                "reason": "accept_dns=false: nothing applied; "
                          "pre-shomescale state restored"}

    paths = _adapter_paths()

    if not ensure_dnsmasq():
        logger.warning("dnsmasq not installed; refusing to touch DNS "
                       "(install dnsmasq or let packaging do it)")
        return {"applied": False,
                "reason": "dnsmasq not installed (refusing)"}

    # Determine upstream nameservers from the ORIGINAL resolv.conf:
    # our baseline backup if one exists, otherwise the live file (minus
    # our own addresses, which would make dnsmasq query itself).
    if os.path.exists(RESOLV_CONF_BACKUP):
        _read_resolv_conf(RESOLV_CONF_BACKUP)
    else:
        _read_resolv_conf()
        _upstream_ns = [ns for ns in _upstream_ns
                        if ns not in ("127.0.0.1", "::1", "127.0.0.53",
                                      LISTEN_ADDRESS)]
    if not _upstream_ns:
        _upstream_ns = list(client_resolvers.FALLBACK_UPSTREAM)

    adapter = _detect_adapter(paths)
    if adapter is None:
        logger.warning(
            "No supported resolver adapter detected (no systemd-resolved, "
            "no NetworkManager, no openresolv, no plain writable "
            "resolv.conf); REFUSING to manage DNS rather than half-manage "
            "it. The mesh itself is unaffected; *.shomescale resolution "
            "via the system resolver is not available.")
        return {"applied": False,
                "reason": "no supported resolver adapter detected"}

    # P4: place the reserved device-local address BEFORE starting our
    # dnsmasq. Every refusal path above leaves the host untouched —
    # placement happens here and nowhere earlier. A placement failure
    # degrades to loopback-only service (loudly), it never aborts DNS.
    stub = STUB_PLACER()
    listen_addresses = [LISTEN_ADDRESS]
    if stub.get("ok"):
        listen_addresses.append(STUB_ADDRESS)
    else:
        logger.warning("stub address %s not placed (%s): serving loopback "
                       "only", STUB_ADDRESS, stub.get("reason"))

    # Write our dnsmasq config and (re)start OUR instance only.
    _write_dnsmasq_conf(server_ip, server_dns_port,
                        listen_addresses=listen_addresses)
    _stop_own_dnsmasq()
    _start_dnsmasq()

    spec = _resolver_spec(server_ip, server_dns_port)
    ok, detail = adapter.apply(paths, spec)
    if not ok:
        logger.warning("resolver adapter %s failed to apply: %s — rolling "
                       "back, host DNS left exactly as found", adapter.name,
                       detail)
        adapter.rollback(paths)
        _stop_own_dnsmasq()
        if os.path.exists(DNSMASQ_CONF):
            os.remove(DNSMASQ_CONF)
        STUB_REMOVER()
        client_resolvers.clear_state(paths)
        return {"applied": False, "adapter": adapter.name,
                "reason": f"apply failed: {detail}"}
    if not adapter.verify(paths, spec):
        logger.warning("resolver adapter %s verify failed after apply — "
                       "rolling back", adapter.name)
        adapter.rollback(paths)
        _stop_own_dnsmasq()
        if os.path.exists(DNSMASQ_CONF):
            os.remove(DNSMASQ_CONF)
        STUB_REMOVER()
        client_resolvers.clear_state(paths)
        return {"applied": False, "adapter": adapter.name,
                "reason": "verify failed after apply"}

    logger.info("DNS setup complete via %s adapter. *.shomescale -> %s "
                "(port %d). Stub listens on %s", adapter.name, server_ip,
                server_dns_port, ", ".join(listen_addresses))
    return {"applied": True, "adapter": adapter.name,
            "listen_addresses": listen_addresses}


def clean_dns():
    """Stop our dnsmasq, undo the adapter installation, preserve foreign
    resolver state. Safe to call when nothing was ever applied."""
    paths = _adapter_paths()
    state = client_resolvers.load_state(paths) or {}
    adapter = client_resolvers.adapter_by_name(
        state.get("adapter"), plain_factory=_plain_factory())
    if adapter is None:
        adapter = _plain_factory()("")

    _stop_own_dnsmasq()
    ok, detail = adapter.rollback(paths)
    if not ok:
        logger.warning("resolver adapter %s rollback incomplete: %s",
                       adapter.name, detail)

    if os.path.exists(DNSMASQ_CONF):
        os.remove(DNSMASQ_CONF)
        logger.info("Removed dnsmasq config %s", DNSMASQ_CONF)

    # P4: drop the reserved stub address, but only if WE recorded placing
    # it (client_stub ownership rule).
    STUB_REMOVER()

    changed = bool(state) or os.path.exists(RESOLV_CONF_BACKUP)
    client_resolvers.clear_state(paths)
    logger.info("DNS cleanup complete (adapter %s, preserved-rule aware)",
                adapter.name)
    return {"changed": changed, "adapter": adapter.name}


def _adapter_state_snapshot():
    """Persisted adapter lifecycle state (or None) — the same crash-safe
    source clean_dns() uses; read-only, for the settings UI."""
    return client_resolvers.load_state(_adapter_paths())


def resync_dns(server_ip=None, server_dns_port=53):
    """Re-assert resolver state after a network change (DHCP renew).

    The plain file adapter re-baselines from the CURRENT (freshly DHCP'd)
    content before re-applying, so a later rollback restores the NEW
    upstream state, never a stale one. Manager adapters only re-apply if
    their mechanical verify failed. No-op when nothing is applied.
    """
    paths = _adapter_paths()
    state = client_resolvers.load_state(paths)
    if not state:
        return {"resynced": False, "reason": "no adapter state: nothing "
                                             "was applied"}
    adapter = client_resolvers.adapter_by_name(
        state.get("adapter"), plain_factory=_plain_factory())
    if adapter is None:
        return {"resynced": False, "reason": "unknown adapter in state"}
    spec = _resolver_spec(server_ip or state.get("server_ip") or "",
                          server_dns_port)
    ok = adapter.resync(paths, spec)
    return {"resynced": bool(ok), "adapter": adapter.name}


# ---------------------------------------------------------------------------
# Internal state
# ---------------------------------------------------------------------------

_upstream_ns: list = []
_search_domains: list = []


def _read_resolv_conf(path=None):
    """Parse a resolv.conf file to extract upstream nameservers."""
    global _upstream_ns, _search_domains
    path = path or RESOLV_CONF
    _upstream_ns = []
    _search_domains = []
    try:
        with open(path) as f:
            original = f.read()
        for line in original.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                _upstream_ns.append(parts[1])
            if parts and parts[0] == "search":
                _search_domains.extend(parts[1:])
    except OSError:
        pass


def _atomic_write(path, content):
    """Write content to path via temp-file + os.replace.

    os.replace over a symlink replaces the LINK itself, so we never
    write through a symlink into a manager-owned target.
    """
    tmp = path + ".shomescale.tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.replace(tmp, path)


def _write_dnsmasq_conf(server_ip, server_dns_port, hosts_file=None,
                        listen_addresses=None):
    """Write dnsmasq config.

    Resolution order for *.shomescale (design §4.6.5):
      1. locally materialised peer records (addn-hosts) — works during a
         control-plane outage;
      2. directory-server DNS — fallback only.

    P4: one ``listen-address`` line per bind target (loopback plus the
    reserved stub address while placed). Mesh names are answered locally
    from addn-hosts, so they resolve even with every upstream dead.
    """
    os.makedirs(os.path.dirname(DNSMASQ_CONF), exist_ok=True)
    upstream_lines = "\n".join(f"server={ns}" for ns in _upstream_ns)
    hosts_file = hosts_file if hosts_file is not None else PEER_HOSTS
    listen_lines = "\n".join(
        "listen-address=%s" % a
        for a in (listen_addresses or [LISTEN_ADDRESS]))
    content = f"""
# shomescale DNS forwarding config
# Generated by shomescale client - DO NOT EDIT
{listen_lines}
no-resolv
# Forward all queries to the gateway/upstream nameservers
{upstream_lines}
# Primary: materialised peer records (control-plane independent)
addn-hosts={hosts_file}
# Fallback: directory server DNS
server=/{shared.DNS_DOMAIN}/{server_ip}#{server_dns_port}
expand-hosts
"""
    with open(DNSMASQ_CONF, "w") as f:
        f.write(content)
    logger.info("Wrote dnsmasq config to %s", DNSMASQ_CONF)


# ---------------------------------------------------------------------------
# dnsmasq management (ownership-safe)
# ---------------------------------------------------------------------------

def _pid_is_ours(pid):
    """True only if `pid` is a live dnsmasq started with OUR config file.

    Reading /proc/<pid>/cmdline avoids both killing an unrelated process
    (PID reuse) and killing a dnsmasq that belongs to the distro/NetworkManager.
    """
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmdline = f.read().replace(b"\x00", b" ").decode(errors="replace")
    except OSError:
        return False
    return "dnsmasq" in cmdline and DNSMASQ_CONF in cmdline


def _stop_own_dnsmasq(timeout=5):
    """SIGTERM only our own dnsmasq instance (PID file + cmdline verified)."""
    pid = None
    try:
        with open(DNSMASQ_PID) as f:
            pid = int(f.read().strip())
    except (OSError, ValueError):
        pid = None

    if pid is not None and _pid_is_ours(pid):
        try:
            os.kill(pid, signal.SIGTERM)
            deadline = time.time() + timeout
            while time.time() < deadline:
                try:
                    os.kill(pid, 0)
                except OSError:
                    break
                time.sleep(0.1)
            else:
                os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        logger.info("Stopped shomescale dnsmasq (pid %d)", pid)
    elif pid is not None:
        logger.info("PID file %s is stale or not our dnsmasq; not killing pid %d",
                    DNSMASQ_PID, pid)

    try:
        os.remove(DNSMASQ_PID)
    except OSError:
        pass


def _start_dnsmasq():
    """Start dnsmasq with our explicit config and PID file."""
    # dnsmasq daemonizes and the launcher exits promptly; the budget is
    # for a wedged fork (locked /dev/shm, stalled resolv.conf), not for
    # normal startup (R11-Q1).
    shared.run_tool([
        "dnsmasq",
        "-C", DNSMASQ_CONF,
        "-x", DNSMASQ_PID,
    ], timeout=shared.TOOL_TIMEOUT_QUICK, check=True)
    logger.info("dnsmasq started with config %s", DNSMASQ_CONF)


# ---------------------------------------------------------------------------
# dnsmasq availability check
# ---------------------------------------------------------------------------

def ensure_dnsmasq():
    """True if dnsmasq is present. We do NOT install packages from the
    runtime path — package management belongs to P9 packaging; a client
    that cannot find dnsmasq must REFUSE to touch DNS (setup_dns does),
    never install software or exit the daemon behind the operator's back.
    """
    try:
        shared.run_tool(
            ["dnsmasq", "--version"],
            timeout=shared.TOOL_TIMEOUT_QUICK,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (subprocess.CalledProcessError, FileNotFoundError,
            shared.ToolTimeout):
        return False
