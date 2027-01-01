"""shomescale client: WireGuard management module.

Handles WireGuard installation, key generation, config generation,
and interface management (up/down/restart/sync).

Local mesh: when two nodes share a LAN subnet, they connect directly
via local_endpoint instead of the directory server's observed (NAT'd)
endpoint — this feeds the LAN_DIRECT rung of the five-state connection
ladder in client_path.py (LAN_DIRECT > OBSERVED_DIRECT > PEER_RELAY >
RELAY_TLS > BLOCKED). Bring-up starts at the control-plane endpoint
(RELAY_TLS) and promotes up the ladder on handshake/transfer evidence.
"""

import fcntl
import ipaddress
import logging
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile

import client_nat
import shared

WG_INTERFACE = "wg0"
WG_CONF_MODE = 0o600

logger = logging.getLogger("shomescale-wg")

# R10-M8 (audit t_1122cfc9 §M8): the RHEL-8-family WireGuard bootstrap
# pulls THIRD-PARTY repo release packages (EPEL + elrepo). A blind
# `dnf install <url>` is a supply-chain assumption, so this path now:
#   * pins the EL8 major-version URLs (EL9+ needs no third-party repo),
#   * downloads into a temp dir and requires `rpm --checksig` to report
#     "digests signatures OK" against the vendor GPG key BEFORE install
#     (trust-on-first-use on the key material — strictly stronger than
#     the previous unverified install; operators wanting web-of-trust
#     verification should provision the repos out of band).
# This stays a BOOTSTRAP convenience, NOT a supported production channel:
# fleet installs should pre-provision wireguard-tools/kmod via their own
# repo management (docs/PACKAGING.md).
ELREPO_RELEASE_RPM = ("https://www.elrepo.org/"
                      "elrepo-release-8.el8.elrepo.noarch.rpm")
ELREPO_GPG_KEY = "https://www.elrepo.org/RPM-GPG-KEY-elrepo.org"


def _install_verified_rpm(rpm_url, key_url, label):
    """Fetch a third-party release RPM, verify its RPM signature against
    ``key_url``, and only then install the verified local copy.

    Fail-closed: any fetch, key-import or signature failure aborts with
    exit(1) BEFORE anything is installed, and the operator gets the exact
    manual path instead of a half-configured repo.
    """
    with tempfile.TemporaryDirectory(prefix="shomescale-bootstrap-") as tmp:
        rpm_path = os.path.join(tmp, "release.rpm")
        key_path = os.path.join(tmp, "RPM-GPG-KEY")
        # R11-Q1: every bootstrap child is bounded like the rest of the
        # module (fetch budget = the install budget; rpm ops on the CERT
        # budget). A hung curl can no longer hold the bring-up path open.
        _tool(["curl", "-fsSL", "-o", rpm_path, rpm_url],
              timeout=shared.TOOL_TIMEOUT_INSTALL)
        _tool(["curl", "-fsSL", "-o", key_path, key_url],
              timeout=shared.TOOL_TIMEOUT_INSTALL)
        _tool(["rpm", "--import", key_path],
              timeout=shared.TOOL_TIMEOUT_CERT)
        check = shared.run_tool(["rpm", "--checksig", rpm_path],
                                timeout=shared.TOOL_TIMEOUT_CERT,
                                capture_output=True, text=True)
        report = ((check.stdout or "") + (check.stderr or "")).strip()
        if check.returncode != 0 or "digests signatures OK" not in report:
            logger.error(
                "%s RPM failed signature verification — refusing to "
                "install an unverified third-party package. "
                "rpm --checksig said: %s. Provision the repos manually "
                "if this host must take this path.", label, report)
            sys.exit(1)
        _tool(["dnf", "install", "-y", rpm_path],
              timeout=shared.TOOL_TIMEOUT_INSTALL)


def _tool(argv, timeout=shared.TOOL_TIMEOUT_QUICK, **kwargs):
    """check_call/check_output shape on the shared bounded runner (R11-Q1).

    Returns CompletedProcess; raises subprocess.CalledProcessError on a
    non-zero rc (existing handlers unchanged) and shared.ToolTimeout once
    the explicit budget expires — the child is killed, the loop is never
    wedged. Every ``wg``/``wg-quick``/``ip`` call in this module goes
    through here because a wedged ``wg`` also stops daemon heartbeats.
    """
    return shared.run_tool(argv, timeout=timeout, check=True, **kwargs)


def ensure():
    """Install WireGuard if not already present."""
    if is_installed():
        return
    logger.info("WireGuard not found. Attempting to install...")
    distro = get_distro_info()
    distro_id = distro.get("ID", "").lower()
    id_like = distro.get("ID_LIKE", "").lower()
    version_id = distro.get("VERSION_ID", "")

    if distro_id in ("ubuntu", "debian") or "debian" in id_like:
        _tool(["apt-get", "update"], timeout=shared.TOOL_TIMEOUT_INSTALL,
              stdout=subprocess.DEVNULL)
        _tool(["apt-get", "install", "-y", "wireguard"],
              timeout=shared.TOOL_TIMEOUT_INSTALL)
    elif distro_id in ("rhel", "rocky", "centos", "almalinux", "redhat") or "rhel" in id_like:
        try:
            major = int(version_id.split(".")[0]) if version_id else 0
            if major >= 9:
                _tool(["dnf", "install", "-y", "wireguard-tools"],
                      timeout=shared.TOOL_TIMEOUT_INSTALL)
            else:
                _install_verified_rpm(
                    "https://dl.fedoraproject.org/pub/epel/epel-release-latest-8.noarch.rpm",
                    "https://dl.fedoraproject.org/pub/epel/RPM-GPG-KEY-EPEL-8",
                    "EPEL 8 release")
                _install_verified_rpm(
                    ELREPO_RELEASE_RPM, ELREPO_GPG_KEY,
                    "elrepo 8 release")
                _tool(["dnf", "install", "-y", "kmod-wireguard", "wireguard-tools"],
                      timeout=shared.TOOL_TIMEOUT_INSTALL)
        except (subprocess.CalledProcessError, shared.ToolTimeout,
                FileNotFoundError) as e:
            logger.error("Failed to install WireGuard: %s", e)
            sys.exit(1)
    else:
        logger.error("Unsupported distribution. Install WireGuard manually.")
        sys.exit(1)

    if not is_installed():
        logger.error("WireGuard installation failed.")
        sys.exit(1)


def is_installed():
    try:
        _tool(
            ["wg", "--version"],
            timeout=shared.TOOL_TIMEOUT_QUICK,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (subprocess.CalledProcessError, FileNotFoundError,
            shared.ToolTimeout):
        return False


def get_distro_info():
    info = {}
    if os.path.exists("/etc/os-release"):
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    key, val = line.strip().split("=", 1)
                    info[key] = val.strip('"')
    return info


def generate_keys():
    """Generate a WireGuard keypair. Returns (privkey, pubkey)."""
    privkey = _tool(["wg", "genkey"],
                    timeout=shared.TOOL_TIMEOUT_QUICK,
                    capture_output=True).stdout.decode().strip()
    pubkey = _tool(
        ["wg", "pubkey"], input=privkey.encode(),
        timeout=shared.TOOL_TIMEOUT_QUICK,
        capture_output=True,
    ).stdout.decode().strip()
    return privkey, pubkey


# R8-P1C: interfaces that carry TUNNELLED addresses. The UDP-connect
# probe asks the ROUTE table which SOURCE it would use — with an exit /
# VPN default route (wg-exit0 ::/0) that answer is the TUNNEL address
# (100.64.x): LAN peers can never reach it, yet it used to be persisted
# and advertised as local_endpoint (and folded into local_subnet).
# Resolution therefore accepts the probe only when it lands on a
# PHYSICAL interface, otherwise derives the address from physical
# interfaces only.
_TUNNEL_PREFIXES = ("wg", "tun", "tap")
# virtual LAN segments (docker networks, container veth peers, Kubernetes
# cni, libvirt) that must not masquerade as the node's LAN endpoint.
# br0/br1 (user-managed bridges, e.g. on a Proxmox host) are REAL LAN
# segments and deliberately NOT excluded — only docker's br-<hex>.
_VIRTUAL_PREFIXES = _TUNNEL_PREFIXES + ("docker", "veth", "br-", "virbr",
                                        "kube", "flannel", "cni", "dummy",
                                        "tap")
# R10-M1: single source shared.MESH_SECURITY_CIDR (full RFC 6598 space).
_CGNAT = ipaddress.ip_network(shared.MESH_SECURITY_CIDR)   # mesh range
_SIOCGIFADDR = 0x8915


def _iface_addresses():
    """{iface: ipv4} for every non-lo interface via SIOCGIFADDR ioctl.

    Returns None when enumeration is impossible (no /sys/class/net, no
    AF_INET socket) so the caller can fall back to the pre-fix bare
    probe instead of degrading to nothing."""
    try:
        names = sorted(os.listdir("/sys/class/net"))
    except OSError:
        return None
    addrs = {}
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except Exception:
        return None
    try:
        for name in names:
            if name == "lo":
                continue
            try:
                raw = fcntl.ioctl(
                    s.fileno(), _SIOCGIFADDR,
                    struct.pack("256s", name[:15].encode()))[20:24]
                addrs[name] = socket.inet_ntoa(raw)
            except Exception:  # noqa: S112 reason="skip interfaces that are down / have no IPv4"
                continue   # down / no IPv4 / fake fileno
    finally:
        try:
            s.close()
        except Exception:  # noqa: S110 reason="best-effort socket close during interface enumeration"
            pass
    return addrs


def _pick_lan(addrs):
    """Deterministic LAN pick: RFC1918 first, then lowest address.
    Mesh/CGNAT-range addresses (100.64/10) are never LAN endpoints."""
    ranked = []
    for ip in addrs:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.version == 4 and a in _CGNAT:
            continue
        ranked.append((0 if a.is_private else 1, a.packed))
    if not ranked:
        return None
    return socket.inet_ntoa(min(ranked)[1])


def get_local_ip():
    """Detect the local LAN IP address (not the WireGuard one).

    Creates a UDP socket to an external address (no traffic sent) to
    determine which interface the OS would use; the answer is then
    CROSS-CHECKED against the interface table (R8-P1C) so a tunnel
    address under an exit/VPN default route can never be advertised.
    Returns None on failure.
    """
    try:
        probe_ip = None
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2)
            s.connect(("8.8.8.8", 80))
            probe_ip = s.getsockname()[0]
            s.close()
        except Exception:
            probe_ip = None
        addrs = _iface_addresses()
        if addrs is None:
            return probe_ip          # enumeration impossible: old behaviour
        phys = {n: ip for n, ip in addrs.items()
                if not n.startswith(_VIRTUAL_PREFIXES)}
        if probe_ip and probe_ip in phys.values():
            return probe_ip          # probe agrees with a physical iface
        if probe_ip and probe_ip not in addrs.values():
            # not attributable to ANY local interface (containers, mocks):
            # trust it rather than regress working setups
            return probe_ip
        # The probe answered with a TUNNEL interface address (exit/VPN
        # active) or failed: derive from physical interfaces only.
        return _pick_lan(phys.values())
    except Exception:
        return None


def same_subnet(ip_a, ip_b, subnet_cidr):
    """Check if two IPs belong to the same subnet.

    Args:
        ip_a: first IP address string (e.g. "192.168.35.5")
        ip_b: second IP address string (e.g. "192.168.35.10")
        subnet_cidr: network in CIDR notation (e.g. "192.168.35.0/24")

    Returns True if both IPs are in the given subnet.
    """
    try:
        network = ipaddress.ip_network(subnet_cidr, strict=False)
        return (ipaddress.ip_address(ip_a) in network and
                ipaddress.ip_address(ip_b) in network)
    except (ValueError, TypeError):
        return False


def beacon_conf(beacon_endpoint):
    """The observer-beacon [Peer] block (design §4.4.2, S4).

    A deliberately unhandshakable peer: kernel WireGuard emits a handshake
    initiation from *its own socket* every ``PersistentKeepalive`` seconds,
    and the relay's passive listener on :3478 records the source tuple —
    which, coming out of the tunnel socket, is the tunnel's real public
    mapping. No reply is ever sent, so no handshake completes and no
    tunnel state accumulates.

    Fail-closed like every other emitted field: the endpoint goes through
    client_nat.canonical_beacon_endpoint (canonical IPv4:port or strict
    hostname:port); anything else is REFUSED with a warning — the block is
    omitted rather than interpolating unsanitised text into wg0.conf.
    Returns None when refused.
    """
    endpoint = client_nat.canonical_beacon_endpoint(beacon_endpoint)
    if endpoint is None:
        logger.warning("Refusing beacon block: non-canonical endpoint %r",
                       beacon_endpoint)
        return None
    return "\n".join([
        "[Peer]",
        "# shomescale observer beacon — private half of this key is held by",
        "# nobody; the listener never replies; no handshake can complete.",
        "PublicKey = %s" % client_nat.BEACON_PUBKEY,
        "AllowedIPs = %s" % client_nat.BEACON_ALLOWED_IPS,
        "Endpoint = %s" % endpoint,
        "PersistentKeepalive = %d" % client_nat.BEACON_KEEPALIVE,
        "",
    ])


def _emit_safe(value):
    """True only if the value can never forge an extra wg-quick line.

    Defense in depth (P0-B): wg-quick executes PreUp/PreDown as root, so a
    stored field carrying CR/LF/NUL must never reach the config text, no
    matter how it got into the store.
    """
    text = str(value)
    return not any(ch in text for ch in ("\n", "\r", "\x00"))


def generate_conf(config, peers, include_interface=True, subnet=None, nat=None):
    """Generate WireGuard config text.

    When subnet is provided and config has a local_ip, peers on the
    same subnet will use their local_endpoint (LAN-direct) instead of
    the directory server's observed endpoint (NAT'd/public).

    ``nat`` (S4b, only ever passed when the nat_traversal feature is on):
    ``{"beacon_endpoint": "host:port", "aims": {peer_name: endpoint}}``.
    ``aims`` carries the connection ladder's current per-peer endpoint:
    when the ladder has an aim for a peer, the aim IS the endpoint — the
    state machine's health evidence is only coherent when wg0 carries
    exactly what it aims at. The LAN_DIRECT rung lives *inside* the ladder
    (bring-up starts at RELAY_TLS, R1 D2; LAN peers reach their local
    endpoint by promotion), so no config-side LAN shortcut overrides an
    aim. With ``nat=None`` (feature off) the old local-mesh rule applies:
    same-subnet peers use local_endpoint, and the output matches pre-S4
    for well-formed peers.

    Hardening: Interface fields containing CR/LF/NUL abort generation;
    a [Peer] whose emitted fields are newline-bearing or whose Endpoint is
    not canonical IPv4:port is SKIPPED (fail-closed) with a warning, so a
    poisoned directory entry can never inject wg-quick directives.
    """
    lines = []
    if include_interface:
        iface = [
            "[Interface]",
            f"Address = {config['internal_ip']}/{shared.INTERNAL_NETMASK}",
            f"PrivateKey = {config['privkey']}",
            f"ListenPort = {config['listen_port']}",
            "",
        ]
        for entry in iface:
            if not _emit_safe(entry):
                raise ValueError(
                    "refusing to generate wg0.conf: local Interface "
                    "field contains newline/NUL")
        lines.extend(iface)

    my_local_ip = config.get("local_ip")
    aims = (nat or {}).get("aims") or {}

    for peer in peers:
        if peer["name"] == config["name"]:
            continue
        lines.append("[Peer]")

        # Local mesh: pick best endpoint. R10 note: with the default path
        # engine on, every tracked peer carries an aim below, so this pin
        # only decides the FIRST conf (before the engine's first sync) —
        # and local-first bring-up makes that choice the same one the
        # engine would make. The v1.0.0 blackhole bug was this pin with NO
        # engine to demote off it; the engine (or its demote) always
        # overrides via ``aims`` from then on.
        endpoint = peer["endpoint"]  # default: public/NAT'd
        if subnet and my_local_ip and peer.get("local_endpoint"):
            peer_local_ip = peer["local_endpoint"].rsplit(":", 1)[0]
            if same_subnet(my_local_ip, peer_local_ip, subnet):
                endpoint = peer["local_endpoint"]
                logger.debug("Local mesh: %s -> %s (same subnet %s)",
                             config["name"], peer["name"], subnet)

        # Path state machine aim (S4b): the aim outranks everything — it is
        # what the ladder is pointed at, and its rung owns the priority
        # (LAN_DIRECT > OBSERVED_DIRECT > PEER_RELAY > RELAY_TLS).
        if peer["name"] in aims:
            endpoint = aims[peer["name"]]

        # Endpoint is additionally re-canonicalised: anything but a strict
        # IPv4:port (hostname, embedded directive, IPv6) never gets emitted.
        canon_endpoint = shared.canonical_ipv4_endpoint(endpoint)
        fields = [
            ("PublicKey", peer["pubkey"], _emit_safe(peer["pubkey"])),
            ("AllowedIPs", peer["allowed_ips"],
             _emit_safe(peer["allowed_ips"])),
            ("Endpoint", canon_endpoint, canon_endpoint is not None),
        ]
        rejected = [name for name, _v, ok in fields if not ok]
        if rejected:
            logger.warning("Skipping peer %r in wg0.conf: unsafe field(s): %s",
                           peer.get("name"), ", ".join(rejected))
            lines.pop()  # drop the [Peer] header we just appended
            continue
        for name, value, _ok in fields:
            lines.append(f"{name} = {value}")
        lines.append("PersistentKeepalive = 25")
        lines.append("")

    if nat and nat.get("beacon_endpoint"):
        block = beacon_conf(nat["beacon_endpoint"])
        if block is not None:
            lines.append(block.rstrip("\n"))
            lines.append("")

    return "\n".join(lines)


def update(conf_full, conf_sync, wg_conf_file="wg0.conf"):
    """Apply WireGuard config. Uses wg syncconf if interface exists, otherwise wg-quick up.

    The sync temp file is created with mkstemp inside the directory of
    wg_conf_file (unique name, 0600 from creation, absolute path) and is
    removed in a finally block, so concurrent invocations cannot collide
    and no key material leaks on a failure path.
    """
    abs_conf = os.path.abspath(wg_conf_file)
    conf_dir = os.path.dirname(abs_conf) or "."
    fd, tmp_sync = tempfile.mkstemp(
        prefix="shomescale-wg-sync-", suffix=".conf", dir=conf_dir
    )

    try:
        with os.fdopen(fd, "w") as f:
            f.write(conf_sync)
        os.chmod(tmp_sync, WG_CONF_MODE)

        try:
            _tool(
                ["wg", "show", WG_INTERFACE],
                timeout=shared.TOOL_TIMEOUT_QUICK,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            # wg syncconf is the daemon's hot path: a wedged netlink must
            # fail this update() in bounded time, not stop heartbeats.
            _tool(["wg", "syncconf", WG_INTERFACE, tmp_sync],
                  timeout=shared.TOOL_TIMEOUT_WG_APPLY)
            logger.info("WireGuard config synced.")
        except (subprocess.CalledProcessError, shared.ToolTimeout):
            # A hung `wg show`/`syncconf` lands here too: the fallback
            # bring-up below is itself bounded, so the worst case stays
            # bounded and visible instead of an eternal wedge.
            _write_conf(abs_conf, conf_full)
            _tool(["wg-quick", "up", abs_conf],
                  timeout=shared.TOOL_TIMEOUT_WG_APPLY)
            logger.info("WireGuard interface %s brought up.", WG_INTERFACE)
    finally:
        try:
            os.remove(tmp_sync)
        except OSError:
            pass

    _write_conf(abs_conf, conf_full)


def _write_conf(path, content):
    """Write a private-key-bearing config file with owner-only perms.

    R8-P1C: mkstemp creates 0600 IMMEDIATELY (an open(path, "w") under a
    permissive umask — the daemon ran umask(0) — is world-readable for
    the window between create and chmod), fsync flushes before publish,
    and os.replace makes the swap atomic — a crash can never leave a
    half-written wg0.conf. The temp lives beside the target (same
    filesystem, so replace is atomic) and is swept on any failure."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".shomescale-wgconf-", dir=directory)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, WG_CONF_MODE)  # mkstemp is already 0600; be explicit
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def verify_listening_port(config, wg_interface=WG_INTERFACE):
    """Check if WireGuard is listening on the configured port."""
    try:
        output = _tool(["wg", "show", wg_interface],
                       timeout=shared.TOOL_TIMEOUT_QUICK,
                       capture_output=True).stdout.decode()
        match = re.search(r"listening port: (\d+)", output)
        if match:
            actual = int(match.group(1))
            if actual == config["listen_port"]:
                logger.info("Verified: listening on port %d", actual)
                return True
            else:
                logger.warning(
                    "Listening on %d instead of %d. Restarting interface.",
                    actual, config["listen_port"],
                )
                return False
        logger.warning("Could not find listening port in wg show output.")
        return False
    except (subprocess.CalledProcessError, shared.ToolTimeout) as e:
        logger.error("Error checking listening port: %s", e)
        return False


def restart(wg_conf_file="wg0.conf"):
    """Bring interface down and back up."""
    abs_conf = os.path.abspath(wg_conf_file)
    try:
        _tool(["wg-quick", "down", abs_conf],
              timeout=shared.TOOL_TIMEOUT_WG_APPLY)
        _tool(["wg-quick", "up", abs_conf],
              timeout=shared.TOOL_TIMEOUT_WG_APPLY)
        logger.info("WireGuard interface restarted.")
        return True
    except (subprocess.CalledProcessError, shared.ToolTimeout) as e:
        logger.error("Failed to restart WireGuard: %s", e)
        return False


def wg_down(wg_conf_file="wg0.conf"):
    """Bring WireGuard interface down."""
    abs_conf = os.path.abspath(wg_conf_file)
    try:
        _tool(["wg-quick", "down", abs_conf],
              timeout=shared.TOOL_TIMEOUT_WG_APPLY)
        logger.info("WireGuard %s brought down.", WG_INTERFACE)
        return True
    except (subprocess.CalledProcessError, shared.ToolTimeout) as e:
        logger.error("Failed to bring down WireGuard: %s", e)
        return False


def is_configured(wg_interface=WG_INTERFACE):
    """True iff the WG interface EXISTS (config loaded in the kernel),
    regardless of operational state. This is what `wg show` actually
    proves; teardown call sites need existence, not state (a configured
    but admin-down device must still be brought down cleanly)."""
    try:
        _tool(
            ["wg", "show", wg_interface],
            timeout=shared.TOOL_TIMEOUT_QUICK,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (subprocess.CalledProcessError, shared.ToolTimeout):
        # A timed-out `wg show` proves exactly as little as a failing one
        # (docstring above: existence is what wg show must PROVE), so the
        # bounded answer is the same: not proven, False.
        return False


def is_up(wg_interface=WG_INTERFACE):
    """True iff the WG interface exists AND is operationally UP.

    `wg show` alone succeeds on an admin-DOWN interface (netlink
    getdevice is state-independent — verified on the runner 2026-12-22),
    so existence would keep a dead-data-path router electable and defeat
    the S2b presence-withdraw gate (the fast failover trigger,
    ROUTE_FAILOVER_WITHDRAW_S in client_routes.py). Point-to-point
    devices report operstate UNKNOWN even when running, so the honest
    evidence is the IFF flags set: UP + LOWER_UP."""
    try:
        out = _tool(
            ["ip", "-o", "link", "show", wg_interface],
            timeout=shared.TOOL_TIMEOUT_QUICK,
            stderr=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
        ).stdout.decode()
    except (subprocess.CalledProcessError, OSError,
            shared.ToolTimeout):
        return False
    start, end = out.find("<"), out.rfind(">")
    if start < 0 or end <= start:
        return False
    flags = {tok.strip() for tok in out[start + 1:end].split(",")}
    return "UP" in flags and "LOWER_UP" in flags
