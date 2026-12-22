#!/usr/bin/env python3
"""shomescale client DNS setup - dnsmasq forwarding for *.shomescale

Configures a local dnsmasq that:
- Forwards *.shomescale queries to the directory server DNS (port 53)
- Forwards all other queries to upstream gateway

Ownership-safe lifecycle:
- We only ever stop the dnsmasq WE started (verified via PID file +
  /proc/<pid>/cmdline), never a global `pkill dnsmasq`.
- /etc/resolv.conf is only modified when we hold a backup of its
  original contents (or take one right now), and modifications are
  always marked so a third-party edit is detected and respected.
- If resolv.conf is a symlink (systemd-resolved etc.) we replace the
  link itself (never write through it) and restore the exact link on
  cleanup, using a metadata sidecar file.
"""

import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import time

import shared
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

def setup_dns(server_ip, server_dns_port=53):
    """Configure dnsmasq to forward *.shomescale to the directory server DNS."""
    global _upstream_ns
    ensure_dnsmasq()

    # Determine upstream nameservers from the ORIGINAL resolv.conf:
    # our backup if one exists, otherwise the live file (minus our own
    # localhost entry, which would make dnsmasq query itself).
    if os.path.exists(RESOLV_CONF_BACKUP):
        _read_resolv_conf(RESOLV_CONF_BACKUP)
    else:
        _read_resolv_conf()
        _upstream_ns = [ns for ns in _upstream_ns if ns not in ("127.0.0.1", "::1", "localhost")]
    if not _upstream_ns:
        _upstream_ns = ["192.168.35.1"]

    # --- resolv.conf ownership decision ---
    # We may only rewrite resolv.conf if:
    #   (a) we back it up right now (first run), or
    #   (b) our backup exists AND the current file is ours (marker) or
    #       untouched since the backup.
    # If someone else edited resolv.conf while our backup existed, we
    # refuse to clobber their changes.
    may_write_resolv = False
    if not os.path.exists(RESOLV_CONF_BACKUP):
        _write_backup()
        may_write_resolv = True
        logger.info("Backed up %s to %s", RESOLV_CONF, RESOLV_CONF_BACKUP)
    elif _resolv_is_ours() or _resolv_matches_backup():
        may_write_resolv = True
    else:
        logger.warning(
            "%s was modified by someone else while a shomescale backup exists; "
            "leaving it alone (dnsmasq is still configured, but system resolution "
            "is not pointed at 127.0.0.1)", RESOLV_CONF,
        )

    # Write dnsmasq config
    _write_dnsmasq_conf(server_ip, server_dns_port)

    # Update /etc/resolv.conf to point to localhost first
    if may_write_resolv:
        _write_resolv_conf()

    # Restart OUR dnsmasq instance (never a foreign one)
    _stop_own_dnsmasq()
    _start_dnsmasq()
    logger.info("DNS setup complete. *.shomescale -> %s (port %d)", server_ip, server_dns_port)


def clean_dns():
    """Stop our dnsmasq, remove our config, restore the original resolv.conf."""
    _stop_own_dnsmasq()

    if os.path.exists(RESOLV_CONF_BACKUP):
        _restore_backup()
        logger.info("Restored %s from backup", RESOLV_CONF)
    elif _resolv_is_ours():
        logger.warning(
            "%s carries the shomescale marker but no backup exists; not touching it",
            RESOLV_CONF,
        )

    if os.path.exists(DNSMASQ_CONF):
        os.remove(DNSMASQ_CONF)
        logger.info("Removed dnsmasq config %s", DNSMASQ_CONF)

    logger.info("DNS cleanup complete")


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
    except FileNotFoundError:
        pass


def _resolv_is_ours():
    """True if resolv.conf currently carries our managed marker."""
    try:
        with open(RESOLV_CONF) as f:
            return MANAGED_MARKER in f.read()
    except OSError:
        return False


def _resolv_matches_backup():
    """True if resolv.conf content is unchanged since our backup."""
    try:
        with open(RESOLV_CONF) as f:
            current = f.read()
        with open(RESOLV_CONF_BACKUP) as f:
            backup = f.read()
        return current == backup
    except OSError:
        return False


def _write_backup():
    """Snapshot resolv.conf (following symlinks) plus link metadata.

    The metadata lets _restore_backup recreate a symlink exactly instead
    of having written through it.
    """
    meta = {"is_symlink": os.path.islink(RESOLV_CONF)}
    if meta["is_symlink"]:
        meta["link_target"] = os.readlink(RESOLV_CONF)
    try:
        with open(RESOLV_CONF) as f:
            content = f.read()
        with open(RESOLV_CONF_BACKUP, "w") as f:
            f.write(content)
        with open(RESOLV_META, "w") as f:
            json.dump(meta, f)
    except OSError as e:
        logger.error("Failed to back up %s: %s", RESOLV_CONF, e)
        raise


def _atomic_write(path, content):
    """Write content to path via temp-file + os.replace.

    os.replace over a symlink replaces the LINK itself, so we never
    write through a symlink into a manager-owned target.
    """
    tmp = path + ".shomescale.tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.replace(tmp, path)


def _restore_backup():
    """Restore resolv.conf (regular file content or exact symlink) and drop sidecars."""
    meta = {}
    if os.path.exists(RESOLV_META):
        try:
            with open(RESOLV_META) as f:
                meta = json.load(f)
        except (OSError, ValueError):
            meta = {}

    if meta.get("is_symlink") and meta.get("link_target"):
        # We only ever replaced the link, never its target, so recreating
        # the link restores the original state exactly.
        if os.path.lexists(RESOLV_CONF):
            os.remove(RESOLV_CONF)
        os.symlink(meta["link_target"], RESOLV_CONF)
    else:
        with open(RESOLV_CONF_BACKUP) as f:
            original = f.read()
        _atomic_write(RESOLV_CONF, original)

    for sidecar in (RESOLV_CONF_BACKUP, RESOLV_META):
        try:
            os.remove(sidecar)
        except OSError:
            pass


def _write_dnsmasq_conf(server_ip, server_dns_port, hosts_file=None):
    """Write dnsmasq config.

    Resolution order for *.shomescale (design §4.6.5):
      1. locally materialised peer records (addn-hosts) — works during a
         control-plane outage;
      2. directory-server DNS — fallback only.
    """
    os.makedirs(os.path.dirname(DNSMASQ_CONF), exist_ok=True)
    upstream_lines = "\n".join(f"server={ns}" for ns in _upstream_ns)
    hosts_file = hosts_file if hosts_file is not None else PEER_HOSTS
    content = f"""
# shomescale DNS forwarding config
# Generated by shomescale client - DO NOT EDIT
listen-address=127.0.0.1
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


def _write_resolv_conf():
    """Update /etc/resolv.conf: point to localhost first, then upstream."""
    content = f"{MANAGED_MARKER}\nnameserver 127.0.0.1\n"
    for ns in _upstream_ns:
        content += f"nameserver {ns}\n"
    if _search_domains and "shomescale" not in _search_domains:
        _search_domains.append("shomescale")
    content += f"search {' '.join(_search_domains)}\n"
    _atomic_write(RESOLV_CONF, content)
    logger.info("Updated %s to use dnsmasq (127.0.0.1)", RESOLV_CONF)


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
    subprocess.check_call([
        "dnsmasq",
        "-C", DNSMASQ_CONF,
        "-x", DNSMASQ_PID,
    ])
    logger.info("dnsmasq started with config %s", DNSMASQ_CONF)


# ---------------------------------------------------------------------------
# dnsmasq install check
# ---------------------------------------------------------------------------

def ensure_dnsmasq():
    """Install dnsmasq if not already present."""
    try:
        subprocess.check_call(
            ["dnsmasq", "--version"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

    logger.info("dnsmasq not found. Installing...")
    info = {}
    if os.path.exists("/etc/os-release"):
        with open("/etc/os-release") as f:
            for line in f:
                k, _, v = line.partition("=")
                if v:
                    info[k] = v.strip('"')
    distro_id = info.get("ID", "").lower()
    id_like = info.get("ID_LIKE", "").lower()

    if distro_id in ("ubuntu", "debian") or "debian" in id_like:
        subprocess.check_call(["apt-get", "update"], stdout=subprocess.DEVNULL)
        subprocess.check_call(["apt-get", "install", "-y", "dnsmasq"])
    elif distro_id in ("rhel", "rocky", "centos", "almalinux", "redhat") or "rhel" in id_like:
        subprocess.check_call(["dnf", "install", "-y", "dnsmasq"])
    else:
        logger.error("Unsupported distro. Install dnsmasq manually.")
        sys.exit(1)
