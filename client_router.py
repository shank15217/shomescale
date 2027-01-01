"""shomescale client: router-node role (design §4.2.2 self-check + §4.2.4).

Responsibilities:
  * enumerate this node's candidate prefixes for advertisement (self-check:
    currently on a local interface, not default/mesh/loopback/link-local);
  * apply approved routes to the dataplane: ip_forward sysctl, the
    server-rendered nftables ruleset (the enforcement point), masquerade
    only for ``mode=nat`` prefixes;
  * REFUSE to enable a prefix that is no longer present on a local interface
    (interface went down after approval) and refuse to *install* a foreign
    prefix that overlaps one of our own LANs (the two-homes-both-on-192.168.
    1.0/24 collision, checked at apply time too, not only at approval);
  * retract cleanly: revocation => the prefix disappears from the rendered
    ruleset on the next apply; last prefix gone => table deleted.

Everything runs through an injectable ``runner`` (same fake-kernel harness
as S1), so the whole module is unit-testable without a kernel.
"""

import ipaddress
import logging
import os
import subprocess
import tempfile

from shomescale_nft import delete_table_cmds, render_ruleset
from shomescale_prefix import validate_prefix

logger = logging.getLogger("shomescale-router")

NFT_DEST_DEFAULT = "/etc/nftables.d/shomescale.nft"
SYSCTL_DEST_DEFAULT = "/etc/sysctl.d/90-shomescale.conf"
# rp_filter posture (design §6.5): max(all, iface) decides, so all=2 loose
# plus wg0=0 — never strict on the tunnel, never off everywhere.
ROUTER_SYSCTLS = [
    ("net.ipv4.ip_forward", "1"),          # MUST be first (§6.5 reset quirk)
    ("net.ipv4.conf.all.src_valid_mark", "1"),
    ("net.ipv4.conf.all.rp_filter", "2"),
]


def _default_runner(argv):
    try:
        proc = subprocess.run([str(a) for a in argv], capture_output=True,
                              text=True)
        out = proc.stdout
        if proc.returncode != 0 and proc.stderr:
            out = (out + "\n" if out else "") + proc.stderr
        return proc.returncode, out
    except (FileNotFoundError, OSError) as e:
        return 127, str(e)


def enumerate_interfaces(runner=None):
    """[{ifname, network}] for every GLOBAL unicast IPv4 address."""
    runner = runner or _default_runner
    import json
    rc, out = runner(["ip", "-j", "addr", "show"])
    if rc != 0:
        return []
    try:
        payload = json.loads(out)
    except ValueError:
        return []
    ifaces = []
    for entry in payload:
        ifname = entry.get("ifname", "")
        for ai in entry.get("addr_info", []):
            if ai.get("family") != "inet":
                continue
            if ai.get("scope") not in (None, "global"):
                continue
            local, prefixlen = ai.get("local"), ai.get("prefixlen")
            if not local or prefixlen is None:
                continue
            try:
                net = ipaddress.ip_network("%s/%s" % (local, prefixlen),
                                           strict=False)
            except ValueError:
                continue
            ifaces.append({"ifname": ifname, "network": net})
    return ifaces


def candidate_routes(ifaces):
    """Prefixes this node may advertise (design §4.2.2 step 1 self-check)."""
    out = []
    for entry in ifaces:
        ok, cidr, code = validate_prefix(str(entry["network"]))
        if ok:
            out.append({"cidr": cidr, "ifname": entry["ifname"]})
    return out


def local_overlap(cidr, ifaces):
    """ifname if the prefix overlaps (in either direction) a local network."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    for entry in ifaces:
        if net.overlaps(entry["network"]) and not entry["ifname"].startswith(
                ("wg", "lo")):
            return entry["ifname"]
    return None


def lan_interface(cidr, ifaces):
    """Interface whose network CONTAINS the prefix (prefix ⊆ interface net)."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    for entry in ifaces:
        if entry["ifname"].startswith(("wg", "lo")):
            continue
        try:
            ifacenet = entry["network"]
            if (net.subnet_of(ifacenet)
                    if hasattr(net, "subnet_of") else
                    net.network_address in ifacenet
                    and net.broadcast_address in ifacenet):
                return entry["ifname"]
        except (TypeError, AttributeError):
            continue
    return None


def filter_local_overlaps(peers, ifaces, log=logger):
    """Prune AllowedIPs that would route traffic to us INTO the tunnel (T3).

    Returns (pruned_peers, skipped): a copy of the peer list whose
    ``allowed_ips``/``approved_routes`` drop any prefix overlapping one of
    this node's own LANs — two homes both on 192.168.1.0/24 must never
    install a wg0 route that shadows the local subnet. Host /32s are never
    pruned (mesh reachability must not regress).
    """
    out = []
    skipped = []
    for peer in peers or []:
        allowed = peer.get("allowed_ips", "")
        keep, drop = [], []
        for token in str(allowed).replace(",", " ").split():
            try:
                net = ipaddress.ip_network(token.strip(), strict=False)
            except ValueError:
                keep.append(token.strip())
                continue
            host = net.prefixlen == net.max_prefixlen
            if not host and local_overlap(str(net), ifaces):
                drop.append(str(net))
            else:
                keep.append(str(net))
        if drop:
            for cidr in drop:
                log.warning("refusing route %s via peer %s: overlaps a local "
                            "interface (prefix-collision guard, §4.2.4/5)",
                            cidr, peer.get("name"))
            skipped.extend({"cidr": c, "via": peer.get("name")} for c in drop)
            peer = dict(peer)
            peer["allowed_ips"] = ", ".join(keep)
            approved = str(peer.get("approved_routes", ""))
            peer["approved_routes"] = ", ".join(
                t for t in (x.strip() for x in approved.replace(",", " ")
                            .split())
                if t and t not in drop)
        out.append(peer)
    return out, skipped


class RouterApplier:
    """Enable/disable THIS node's approved prefixes as a router (§4.2.4)."""

    def __init__(self, runner=None, wg_if="wg0",
                 mesh_prefix="100.64.0.0/24", clamp=True,
                 nft_dest=NFT_DEST_DEFAULT, sysctl_dest=SYSCTL_DEST_DEFAULT,
                 safe_mode=False):
        self.runner = runner or _default_runner
        self.wg_if = wg_if
        self.mesh_prefix = mesh_prefix
        self.clamp = clamp
        self.nft_dest = nft_dest
        self.sysctl_dest = sysctl_dest
        self.safe_mode = safe_mode
        self.last_applied = None   # last rendered ruleset text ("" = none)
        self._torn_down = False    # teardown already attempted with no state

    # ------------------------------------------------------------- apply
    def apply(self, routes_self, router_rules):
        """Idempotent reconcile of the router dataplane. Returns a report.

        ``routes_self``  — this node's route records from the server
        ``router_rules`` — {cidr: {mode, sources}} server-rendered from the
        same ACL (T4: enforcement == advertisement).
        """
        ifaces = enumerate_interfaces(self.runner)
        enabled, refused = [], []
        for rec in routes_self or []:
            cidr = rec.get("cidr")
            if not (rec.get("approved") and rec.get("present")):
                continue          # revoked or interface gone: nothing to do
            rules = (router_rules or {}).get(cidr)
            if rules is None:
                refused.append({"cidr": cidr, "reason": "no_server_rules"})
                continue
            lan = lan_interface(cidr, ifaces)
            if lan is None:
                refused.append({"cidr": cidr, "reason": "prefix_not_local"})
                continue          # apply-time self-check (§4.2.2/§4.2.4/5)
            enabled.append({"cidr": cidr, "mode": rules.get("mode") or "nat",
                            "sources": list(rules.get("sources") or []),
                            "lan_if": lan})

        if not enabled:
            # Tear down only when this node HAS routing state to tear down
            # (applied earlier in this process, or the server still shows
            # route records — e.g. revoked while we were down). A node that
            # merely has the feature on and no routes never touches nft.
            if not self.last_applied and not (routes_self
                                              and not self._torn_down):
                return {"enabled": [], "refused": refused, "nft": "",
                        "sysctl_applied": False}
            text = ""
        else:
            text = render_ruleset(enabled, mesh_prefix=self.mesh_prefix,
                                  wg_if=self.wg_if, clamp=self.clamp)

        report = {"enabled": [e["cidr"] for e in enabled], "refused": refused,
                  "nft": text, "sysctl_applied": False}

        if self.safe_mode and (enabled or self.last_applied):
            refused.append({"cidr": "*",
                            "reason": "safe_mode_refuses_forwarding_change"})
            report["refused"] = refused
            return report

        if enabled:
            if not self._apply_sysctl(enabled):
                report["sysctl_applied"] = False
                # forwarding must be on BEFORE rules exist, else the first
                # ticks silently black-hole — refuse instead.
                report["refused"] = refused + [
                    {"cidr": "*", "reason": "sysctl_failed"}]
                return report
            report["sysctl_applied"] = True
        if not self._apply_nft(text):
            report["refused"] = refused + [{"cidr": "*",
                                            "reason": "nft_apply_failed"}]
            return report
        self.last_applied = text
        if not text:
            self._torn_down = True
        return report

    # ------------------------------------------------------------ helpers
    @staticmethod
    def _render_sysctl(ordered_pairs):
        """ip_forward FIRST (§6.5 reset quirk), then the rest in given order.

        Deliberately local to the router role: shomescale-net's renderer
        filters to the snapshot key list and would silently drop the
        per-LAN ``conf/<lan>.rp_filter`` lines.
        """
        lines = [
            "# /etc/sysctl.d/90-shomescale.conf - generated by shomescale "
            "(router role).",
            "# DO NOT EDIT BY HAND. Order matters: writing net.ipv4.ip_forward",
            "# resets other conf/* values to defaults (design §6.5).",
        ]
        for key, value in ordered_pairs:
            lines.append("%s = %s" % (key, value))
        return "\n".join(lines) + "\n"

    def _apply_sysctl(self, enabled):
        values = [(k, v) for k, v in ROUTER_SYSCTLS]
        values.append(("net.ipv4.conf.%s.rp_filter" % self.wg_if, "0"))
        for p in enabled:
            values.append(("net.ipv4.conf.%s.rp_filter" % p["lan_if"], "2"))
        # de-dup preserving order
        seen, ordered = set(), []
        for k, v in values:
            if k not in seen:
                seen.add(k)
                ordered.append((k, v))
        text = self._render_sysctl(ordered)
        try:
            if self.sysctl_dest:
                directory = os.path.dirname(self.sysctl_dest)
                if directory:
                    os.makedirs(directory, exist_ok=True)
                with open(self.sysctl_dest, "w") as f:
                    f.write(text)
                os.chmod(self.sysctl_dest, 0o644)
            if self.sysctl_dest:
                tmp = self.sysctl_dest + ".apply"
                with open(tmp, "w") as f:
                    f.write(text)
            else:
                # R11-Q7 (S108): no world-writable /tmp literal — this
                # file is fed to `sysctl -p` as root, so it gets an
                # unpredictable name created 0600 by mkstemp instead.
                fd, tmp = tempfile.mkstemp(prefix="shomescale-router-",
                                           suffix=".sysctl")
                with os.fdopen(fd, "w") as f:
                    f.write(text)
            rc, out = self.runner(["sysctl", "-p", tmp])
            if rc != 0:
                logger.error("sysctl -p failed (rc=%d): %s", rc, out.strip())
                return False
            rc, out = self.runner(["sysctl", "-n", "net.ipv4.ip_forward"])
            if rc != 0 or out.strip() != "1":
                logger.error("ip_forward did not stick (got %r)", out.strip())
                return False
            return True
        except OSError as e:
            logger.error("sysctl apply: %s", e)
            return False

    def _apply_nft(self, text):
        rc, _ = self.runner(delete_table_cmds())   # best-effort
        if not text:
            return True
        try:
            directory = os.path.dirname(self.nft_dest)
            if directory:
                os.makedirs(directory, exist_ok=True)
            with open(self.nft_dest, "w") as f:
                f.write(text)
            os.chmod(self.nft_dest, 0o600)
        except OSError as e:
            logger.error("nft file write: %s", e)
            return False
        rc, out = self.runner(["nft", "-f", self.nft_dest])
        if rc != 0:
            logger.error("nft -f failed (rc=%d): %s", rc, out.strip())
            return False
        logger.info("router nftables applied (%d ruleset bytes)", len(text))
        return True
