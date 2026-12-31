"""shomescale server: exit-node approval + server-side dataplane rendering (S3-B).

Design (S3 chain, t_5a7db662 ruling; mirrors the S2 route-advertisement
model exactly — an advertisement is a REQUEST, only an authenticated admin
action makes it effective):

* A node that wants to serve as an exit sets ``advertise_exit`` in its
  register/hello payload. The server stores the request on the peer record
  bound to the peer's UUID; telemetry, never a config change (no epoch
  bump — like route advertisements, the audited config change is the admin
  APPROVAL).
* ``approve_exit`` (admin, routes:admin scope, epoch-stamped) flips the
  request effective. Approval is bound to the node UUID/identity on the
  peer record — it never survives revoke, and a re-appearing request starts
  unapproved.
* TWO independent gates must both pass for a node to actually serve exit
  (deny-by-default on both planes):
    - ACL plane (S3-A): the policy names the node in the exit-OFFERING set
      (``autoApprovers.exitNode`` selectors / ``nodeAttrs`` ``exit-node``) —
      ``engine.may_offer_exit(name)``;
    - CONTROL-PLANE plane (this module): the admin approval below.
  And the CLIENT side additionally needs a usage grant (S3-A
  ``engine.can_use_exit_node(client)``) before any exit is even listed to
  it. A backend whose policy engine predates v3 (legacy AclEngine) simply
  has no exit capability: fail closed.
* The DIRECTORY SERVER is never an exit node by default. Approval refuses
  a node identified as the directory server (its registered name matches
  the server's own node name, or it carries the explicit
  ``is_directory_server`` marker) unless the operator sets
  ``allow_directory_server_exit`` on the store (server flag
  ``--allow-directory-server-exit``). There is no config path that turns
  the default on implicitly.
* An exit CLIENT may select an exit (hello ``exit_node`` field); the server
  REJECTS unapproved/unauthorized selections (``exit_not_approved`` /
  ``exit_not_authorized`` / ``exit_not_available``) and silently expires a
  stored selection whose grant or approval has since been revoked.
* Server-side DATAPLANE CONFIG GENERATION for a serving exit node is the
  pure :func:`render_exit_dataplane`: forwarding sysctls, masquerade/NAT
  for exit clients, antispoof (ONLY tailnet sources enter the exit), MSS
  clamp in BOTH directions, and the ``wg-exit0`` dedicated-interface peer
  expectations. It is rendered deterministically from store state so a
  golden test pins the exact contract S3-C will apply. This card does NOT
  program the datapath on any host (S3-C owns the client-side apply).

Error contract (§5.3 shape, shared with routes): machine-readable ``code``
— ``unknown_peer`` (404), ``not_requested`` (404), ``advertiser_offline``
(412), ``directory_server_exit`` (403), ``exit_offering_not_authorized``
(403), ``exit_not_approved`` (403), ``exit_not_authorized`` (403),
``exit_not_available`` (404).
"""

import logging
import time
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from shomescale_policy import MESH_CIDR  # single source: 100.64.0.0/10

logger = logging.getLogger("shomescale-exit")

# Dedicated exit interface (S3 design §: exit traffic lives on its OWN
# WireGuard interface so wg0 mesh policy never sees 0.0.0.0/0).
EXIT_INTERFACE = "wg-exit0"

# (The antispoof baseline MESH_CIDR is the policy module's tailnet range.)

# Default egress device hint in the rendered config; the node resolves the
# real default-route interface at apply time (S3-C).
EGRESS_AUTO = "auto:default-route"


def error(code: str, msg: str, http_status: int = 400) -> Dict[str, Any]:
    """Error response in the §5.3 contract shape (keeps status/msg for v1)."""
    return {"status": "error", "code": code, "msg": msg,
            "http_status": http_status}


# ---------------------------------------------------------------------------
# Dataplane rendering (pure, deterministic — golden-testable)
# ---------------------------------------------------------------------------

def render_exit_dataplane(exit_ip: str,
                          client_ips: List[str],
                          egress_dev: Optional[str] = None) -> Dict[str, Any]:
    """Render the exit node's server-authored dataplane config.

    ``exit_ip``   — the exit node's own tailnet address (informational).
    ``client_ips``— tailnet addresses of exit-authorized clients (the
                    antispoof source list is the mesh CIDR; this list
                    pins the per-client wg-exit0 peer entries).
    ``egress_dev``— WAN-facing interface name, or None for the
                    ``auto:default-route`` placeholder resolved on-host.

    Contract blocks (keys are the S3-C apply contract):
      interface   — wg-exit0 identity + peer expectations
      sysctls     — forwarding (and hardening) to apply
      antispoof   — ONLY tailnet sources may enter the exit
      nat         — masquerade for exit-client traffic leaving via egress
      mss_clamp   — TCP MSS clamping in BOTH directions
      nft_script  — the exact nft(8) ruleset implementing the above
    """
    egress = egress_dev or EGRESS_AUTO
    peers = [{
        # Policy, not forwarding: each exit-client peer entry lists ONLY
        # the client's /32 (never 0.0.0.0/0 on wg-exit0 — the 0.0.0.0/0
        # default route is the CLIENT's decision, S3-C kill-switch scope).
        "endpoint_internal_ip": ip,
        "allowed_ips": ["%s/32" % ip] if ":" not in ip else [ip + "/128"],
    } for ip in sorted(set(client_ips))]
    nft = _render_nft_script(egress)
    return {
        "interface": {
            "name": EXIT_INTERFACE,
            "role": "exit-dedicated",
            "note": "dedicated WireGuard interface for exit clients; wg0 "
                    "mesh AllowedIPs never gain 0.0.0.0/0",
            "peers": peers,
        },
        "sysctls": {
            "net.ipv4.ip_forward": "1",
            "net.ipv4.conf.all.send_redirects": "0",
            "net.ipv4.conf.%s.rp_filter" % EXIT_INTERFACE: "1",
        },
        "antispoof": {
            "allowed_sources": [MESH_CIDR],
            "on_ingress": EXIT_INTERFACE,
            "else_action": "drop",
            "note": "only tailnet sources are accepted into the exit "
                    "forward path; everything else is dropped before "
                    "NAT is ever consulted",
        },
        "nat": {
            "masquerade": {
                "out_interface": egress,
                "source": MESH_CIDR,
                "iif": EXIT_INTERFACE,
            },
        },
        "mss_clamp": {
            "clamp_to_pmtu": True,
            "interfaces": [EXIT_INTERFACE, egress],
            "directions": ["egress", "ingress"],
            "note": "TCP MSS clamped in both directions (wg-exit0 toward "
                    "clients AND the WAN egress toward the internet)",
        },
        "nft_script": nft,
    }


def _render_nft_script(egress: str) -> str:
    """nft(8) ruleset for the exit datapath (single table, idempotent)."""
    return (
        "#!/usr/sbin/nft -f\n"
        "# shomescale exit-node dataplane (server-rendered; applied by the\n"
        "# exit node itself in S3-C — the directory server never touches\n"
        "# any host here).\n"
        "table inet shomescale_exit {\n"
        "  set exit_clients {\n"
        "    type ipv4_addr\n"
        "  }\n"
        "  chain forward {\n"
        "    type filter hook forward priority filter; policy drop;\n"
        "    # S3-F1b SCOPE — judge ONLY traffic that arrives on the exit\n"
        "    # interface. In nftables every base chain on the forward hook\n"
        "    # runs for a packet (an accept here is NOT final: the other\n"
        "    # tables keep their full authority), and a `return` inside a\n"
        "    # base chain applies THIS chain's policy — drop — so scoping\n"
        "    # MUST be an explicit accept. Everything that did not arrive\n"
        "    # on wg-exit0 (mesh wg0<->wg0, LAN transit, S2 subnet\n"
        "    # forwarding) leaves this chain at once and its verdict\n"
        "    # stays exactly where the host put it; anything that DID\n"
        "    # arrive on wg-exit0 falls through and stays fail-closed\n"
        "    # under the policy drop below.\n"
        "    iifname != \"" + EXIT_INTERFACE + "\" accept\n"
        "    # established/related return path (exit-scoped)\n"
        "    ct state established,related accept\n"
        "    # antispoof: ONLY tailnet sources enter the exit\n"
        "    iifname \"" + EXIT_INTERFACE + "\" ip saddr != " + MESH_CIDR + \
            " counter drop\n"
        "    iifname \"" + EXIT_INTERFACE + "\" ip saddr " + MESH_CIDR + \
            " accept\n"
        "  }\n"
        "  chain mss {\n"
        "    type filter hook forward priority mangle; policy accept;\n"
        "    # MSS clamp BOTH directions\n"
        "    iifname \"" + EXIT_INTERFACE + "\" tcp flags "
        "syn / syn,ack tcp option maxseg size set rt mtu\n"
        "    oifname \"" + EXIT_INTERFACE + "\" tcp flags syn / syn,ack "
        "tcp option maxseg size set rt mtu\n"
        "    oifname \"" + egress + "\" tcp flags syn / syn,ack "
        "tcp option maxseg size set rt mtu\n"
        "    iifname \"" + egress + "\" tcp flags syn / syn,ack "
        "tcp option maxseg size set rt mtu\n"
        "  }\n"
        "  chain nat {\n"
        "    type nat hook postrouting priority srcnat; policy accept;\n"
        "    # masquerade exit clients toward the WAN\n"
        "    oifname \"" + egress + "\" ip saddr " + MESH_CIDR + \
            " masquerade\n"
        "  }\n"
        "}\n"
    )


# ---------------------------------------------------------------------------
# Store mixin
# ---------------------------------------------------------------------------

class ExitStoreMixin:
    """Exit-node request/approval/selection behaviour for PeersStore.

    Requires (all provided by PeersStore + RoutesStoreMixin): self.lock,
    self.peers, self.name_index, self._save_unlocked(), self._bump_unlocked,
    self._require_writer (S6b writer gate), self._lookup_locked.

    State lives ON THE PEER RECORD (peers.json) keyed by UUID — approval is
    bound to node identity exactly like route approvals.
    """

    if TYPE_CHECKING:  # host-provided surface (PeersStore + RoutesStoreMixin)
        # Declaration for mypy only; at runtime these always come from the
        # host class — same contract the untyped RoutesStoreMixin relies on.
        lock: Any
        peers: Dict[str, Dict[str, Any]]
        name_index: Dict[str, str]
        policy_epoch: int

        def _save_unlocked(self) -> None: ...
        def _bump_unlocked(self) -> int: ...
        def _lookup_locked(
            self, name_or_uuid: str
        ) -> Tuple[Optional[str], Optional[str], Dict[str, Any]]: ...

    # -- capability helpers (fail closed on legacy engines) --------------

    def _policy_may_offer_exit(self, name: Optional[str]) -> bool:
        eng = getattr(self, "acls", None)
        fn = getattr(eng, "may_offer_exit", None)
        return bool(fn and fn(name))

    def _policy_can_use_exit(self, name: Optional[str]) -> bool:
        eng = getattr(self, "acls", None)
        fn = getattr(eng, "can_use_exit_node", None)
        return bool(fn and fn(name))

    def _is_directory_server_locked(self, name: Optional[str],
                                    info: Dict[str, Any]) -> bool:
        if info.get("is_directory_server"):
            return True
        dns = getattr(self, "directory_server_name", None)
        return bool(dns) and name == dns

    # -- advertisement (telemetry; approval is the config change) ---------

    def advertise_exit(self, name_or_uuid: str, requested: bool,
                       now: Optional[float] = None
                       ) -> Tuple[bool, Dict[str, Any]]:
        """Reconcile a node's exit-node REQUEST (mirror of route advertise).

        Never self-approves, never bumps the policy epoch — the audited
        config change is the admin approval. The ``approved`` flag survives
        transient interface loss; serving requires approved AND present AND
        online AND policy-offered. S6b: writer-gated like every mutation.
        """
        now = now or time.time()
        gate = getattr(self, "_require_writer", None)
        if gate is not None:
            ref = gate("advertise_exit")
            if ref:
                return ref
        with self.lock:
            uid = self.peers.get(name_or_uuid, {}).get("uuid") \
                or self.name_index.get(name_or_uuid)
            if uid is None:
                return False, error("unknown_peer", "Unknown name or uuid",
                                    404)
            info = self.peers[uid]
            if info.get("revoked"):
                # R8-P0B defensive: a revoked peer cannot (re)file an exit
                # request. The hello path already denies revoked peers;
                # this closes the direct-call surface too.
                return False, error("peer_revoked",
                                    "revoked peers cannot request exit "
                                    "duty", 403)
            rec = info.setdefault("exit_advertisement", {
                "requested": False, "present": False, "approved": False,
                "approved_by": None, "approval_epoch": None,
                "advertised_at": None, "first_seen": None})
            requested = bool(requested)
            changed = (rec["requested"] != requested
                       or rec["present"] != requested)
            rec["requested"] = requested
            rec["present"] = requested
            if requested:
                rec["advertised_at"] = now
                if rec.get("first_seen") is None:
                    rec["first_seen"] = now
            if changed:
                self._save_unlocked()
        return True, {"status": "ok", "requested": requested,
                      "approved": bool(rec.get("approved"))}

    # -- approval lifecycle (admin; same shape as routes) ------------------

    def approve_exit(self, target: str,
                     now: Optional[float] = None) -> Tuple[bool, Dict]:
        """Admin action: approve a node as exit server.

        Refusals (all with §5.3 codes): unknown peer; the DIRECTORY SERVER
        (never an exit by default — requires the explicit operator flag);
        no live request; advertiser offline; and the S3-A ACL OFFERING gate
        (the policy must name the node — an admin cannot smuggle a node the
        operator's policy does not list into the serving set; deny-by-
        default means BOTH planes must opt in).
        """
        now = now or time.time()
        gate = getattr(self, "_require_writer", None)
        if gate is not None:
            ref = gate("approve_exit")
            if ref:
                return ref
        with self.lock:
            uid, name, info = self._lookup_locked(target)
            if uid is None:
                return False, error("unknown_peer",
                                    "Unknown exit-node owner", 404)
            if info.get("revoked"):
                # R8-P0B defensive: never (re)approve exit duty for a
                # revoked node, whatever its record claims.
                return False, error("peer_revoked",
                                    "%s is revoked; exit approval is not "
                                    "available to revoked peers" % name, 403)
            if self._is_directory_server_locked(name, info) and \
                    not getattr(self, "allow_directory_server_exit", False):
                return False, error(
                    "directory_server_exit",
                    "%s is the directory server; it must never serve as an "
                    "exit node unless the operator explicitly enables "
                    "--allow-directory-server-exit" % name, 403)
            rec = info.get("exit_advertisement")
            if rec is None or not rec.get("requested") or \
                    not rec.get("present"):
                return False, error(
                    "not_requested",
                    "%s is not currently requesting exit-node duty" % name,
                    404)
            if not info.get("online"):
                return False, error(
                    "advertiser_offline",
                    "requester %s is offline; approval requires a live "
                    "requester" % name, 412)
            if not self._policy_may_offer_exit(name):
                return False, error(
                    "exit_offering_not_authorized",
                    "%s is not in the policy exit-offering set "
                    "(autoApprovers.exitNode / nodeAttrs exit-node) — "
                    "admin approval alone cannot create offering authority"
                    % name, 403)
            was_approved = bool(rec.get("approved"))
            rec["approved"] = True
            rec["approved_by"] = "admin"
            rec["approval_epoch"] = self._bump_unlocked()
            self._save_unlocked()
        logger.info("exit node approved for %s (epoch %d)", name,
                    self.policy_epoch)
        return True, {"status": "ok", "uuid": uid, "name": name,
                      "changed": not was_approved,
                      "epoch": rec["approval_epoch"]}

    def revoke_exit(self, target: str) -> Tuple[bool, Dict]:
        """Admin action: remove the APPROVAL (request record stays, as an
        unapproved request — approval never survives across revocation)."""
        gate = getattr(self, "_require_writer", None)
        if gate is not None:
            ref = gate("revoke_exit")
            if ref:
                return ref
        with self.lock:
            uid, name, info = self._lookup_locked(target)
            if uid is None:
                return False, error("unknown_peer",
                                    "Unknown exit-node owner", 404)
            rec = info.get("exit_advertisement")
            if rec is None:
                return False, error("not_requested",
                                    "%s has no exit request on file" % name,
                                    404)
            rec["approved"] = False
            rec["approved_by"] = None
            rec["approval_epoch"] = None
            rec["revoked_at"] = time.time()
            epoch = self._bump_unlocked()
            self._save_unlocked()
        logger.info("exit node revoked for %s (epoch %d)", name, epoch)
        return True, {"status": "ok", "uuid": uid, "name": name,
                      "epoch": epoch}

    def list_exits(self) -> List[Dict[str, Any]]:
        """Admin/dashboard view: every node's exit state."""
        with self.lock:
            rows = []
            for uid, info in self.peers.items():
                rec = info.get("exit_advertisement")
                if rec is None:
                    continue
                name = info.get("name", uid)
                rows.append({
                    "uuid": uid, "name": name,
                    "requested": bool(rec.get("requested")),
                    "present": bool(rec.get("present")),
                    "approved": bool(rec.get("approved")),
                    "approved_by": rec.get("approved_by"),
                    "approval_epoch": rec.get("approval_epoch"),
                    "online": bool(info.get("online")),
                    "directory_server": self._is_directory_server_locked(
                        name, info),
                    "serving": self._serves_exit_locked(uid),
                })
        rows.sort(key=lambda r: r["name"])
        return rows

    # -- serving set + selection ------------------------------------------

    def _serves_exit_locked(self, uid: str) -> bool:
        info = self.peers.get(uid) or {}
        if info.get("revoked"):
            # R8-P0B defensive gate: a revoked node never serves exit,
            # even if a stale approved record survives a hand-edited
            # peers.json or a pre-R8-P0B revocation.
            return False
        rec = info.get("exit_advertisement") or {}
        if not (rec.get("approved") and rec.get("present")
                and info.get("online")):
            return False
        return self._policy_may_offer_exit(info.get("name"))

    def _serving_exit_nodes_locked(self) -> List[Dict[str, Any]]:
        out = []
        for uid, info in self.peers.items():
            if self._serves_exit_locked(uid):
                out.append({"name": info.get("name", uid), "uuid": uid,
                            "internal_ip": info.get("internal_ip")})
        out.sort(key=lambda r: r["name"])
        return out

    def set_exit_selection(self, uid: str, node: Optional[str]
                           ) -> Tuple[bool, Dict[str, Any]]:
        """A client selects/clears its exit node (hello ``exit_node``).

        Identity is the AUTHENTICATED uuid (caller-resolved). Rejects:
        selection without a usage grant (S3-A), selection of a node that
        exists but is NOT admin-approved (the card's 'reject unapproved
        exit selection'), and unknown/offline/not-serving targets.
        """
        gate = getattr(self, "_require_writer", None)
        if gate is not None:
            ref = gate("set_exit_selection")
            if ref:
                return ref
        with self.lock:
            info = self.peers.get(uid)
            if info is None:
                return False, error("unknown_peer", "Unknown peer", 404)
            viewer = info.get("name")
            # structural rule first: a node can never exit through itself,
            # whatever its grants say
            if node not in (None, "") and \
                    self._lookup_locked(str(node))[0] == uid:
                return False, error(
                    "exit_not_available", "a node cannot exit through "
                    "itself", 404)
            if node in (None, ""):
                info["exit_selected"] = None
                self._save_unlocked()
                return True, {"status": "ok", "selected": None}
            if not self._policy_can_use_exit(viewer):
                return False, error(
                    "exit_not_authorized",
                    "policy grants %s no exit-node usage "
                    "(autogroup:internet)" % viewer, 403)
            target_uid, tname, tinfo = self._lookup_locked(str(node))
            if tinfo is not None and tinfo.get("revoked"):
                # R8-P0B defensive: never select a revoked node as exit.
                return False, error(
                    "exit_not_available",
                    "exit node %s is revoked" % tname, 404)
            if tinfo is not None and target_uid and not \
                    self._serves_exit_locked(target_uid):
                approved = bool((tinfo.get("exit_advertisement")
                                 or {}).get("approved"))
                if not approved:
                    return False, error(
                        "exit_not_approved",
                        "%s is not an admin-approved exit node" % tname, 403)
                return False, error(
                    "exit_not_available",
                    "%s is approved but not currently serving "
                    "(offline or withdrawn)" % tname, 404)
            if tinfo is None:
                return False, error(
                    "exit_not_available",
                    "unknown exit node %r" % node, 404)
            info["exit_selected"] = tname
            self._save_unlocked()
        return True, {"status": "ok", "selected": tname}

    # -- get_peers attach ---------------------------------------------------

    def exit_view_for(self, viewer_name_or_uuid: str) -> Dict[str, Any]:
        """Viewer-scoped exit payload for the netmap (empty when nothing to
        show, mirroring routes_ha_view).

        * ``exit_self``      — this viewer's own exit state; when the node
                               actually serves, carries the server-rendered
                               dataplane config (wg-exit0 + NAT + antispoof
                               + MSS) that S3-C applies.
        * ``exit_available`` — offered exits, ONLY for viewers with a
                               S3-A usage grant.
        * ``exit_selected``  — the current selection, expired silently if
                               its grant/approval disappeared since set time.
        """
        with self.lock:
            uid = self.peers.get(viewer_name_or_uuid, {}).get("uuid") \
                or self.name_index.get(viewer_name_or_uuid)
            if uid is None:
                return {}
            info = self.peers[uid]
            name = info.get("name", uid)
            view: Dict[str, Any] = {}
            rec = info.get("exit_advertisement")
            if rec is not None:
                serving = self._serves_exit_locked(uid)
                self_entry = {
                    "requested": bool(rec.get("requested")),
                    "present": bool(rec.get("present")),
                    "approved": bool(rec.get("approved")),
                    "approved_by": rec.get("approved_by"),
                    "approval_epoch": rec.get("approval_epoch"),
                    "serving": serving,
                }
                if serving:
                    clients = [str(i["internal_ip"])
                               for n, i in self.peers.items()
                               if i.get("internal_ip")
                               and n != uid
                               and self._policy_can_use_exit(i.get("name"))]
                    self_entry["dataplane"] = render_exit_dataplane(
                        info.get("internal_ip", ""), clients)
                view["exit_self"] = self_entry
            if self._policy_can_use_exit(name):
                available = [e for e in self._serving_exit_nodes_locked()
                             if e["uuid"] != uid]
                view["exit_available"] = available
                sel = info.get("exit_selected")
                if sel is not None and sel not in \
                        [e["name"] for e in available]:
                    # grant or approval expired since selection: the stored
                    # preference is silently expired (never silently kept)
                    info["exit_selected"] = None
                    self._save_unlocked()
                    sel = None
                view["exit_selected"] = info.get("exit_selected")
            elif info.get("exit_selected"):
                info["exit_selected"] = None
                self._save_unlocked()
            return view
