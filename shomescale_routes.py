"""shomescale server: route advertisements, approvals and epochs (design §4.2).

A route advertisement is a REQUEST, not a fact (T3). A router advertises the
prefixes it sees on its own interfaces; the server stores them unapproved and
only an authenticated admin action flips ``approved``. Only approved,
currently-present prefixes — and only for viewers that pass the transitive
ACL closure (T4) — are ever served in another peer's ``AllowedIPs``.

Records live inside the peer entry (peers.json) so they persist with the
peer; the config epoch lives in a sidecar file and is bumped on every
mutation (peers, approvals, revocations) so later stages (S6 HA, T10) can
guard against stale payloads.

Error contract (design §5.3): failures carry a machine-readable ``code`` —
``route_conflict`` (409, naming BOTH nodes), ``not_advertised``,
``advertiser_offline``, ``invalid_mode``, ``invalid_prefix``,
``unauthenticated`` (401), ``admin_not_configured`` (403-fail-closed).
"""

import hmac
import logging
import os
import time

from shomescale_prefix import normalize, overlaps, validate_prefix

logger = logging.getLogger("shomescale-routes")

MODES = ("nat", "route")
CONFLICT_CODE = "route_conflict"
UNAPPROVED_RETENTION = 24 * 3600  # drop stale unapproved requests after a day


def error(code, msg, http_status=400):
    """Error response in the §5.3 contract shape (keeps status/msg for v1)."""
    return {"status": "error", "code": code, "msg": msg, "http_status": http_status}


class RoutesStoreMixin:
    """Route-advertisement behaviour for PeersStore.

    Requires: self.lock, self.peers, self.acls, self._save_unlocked(),
    self.name_index. Mixed in below so all route state mutations happen
    under the store lock like every other mutation.
    """

    # ---------------------------------------------------------------- epochs
    def _epoch_file(self):
        return self.peers_file + ".epoch"

    def _load_epoch(self):
        self.epoch = 0
        try:
            with open(self._epoch_file()) as f:
                self.epoch = int(f.read().strip() or 0)
        except (OSError, ValueError):
            pass

    def _bump_epoch_locked(self):
        self.epoch += 1
        try:
            tmp = self._epoch_file() + ".tmp"
            with open(tmp, "w") as f:
                f.write(str(self.epoch))
            os.replace(tmp, self._epoch_file())
        except OSError as e:  # epoch file is best-effort; loss is logged loudly
            logger.error("could not persist config epoch: %s", e)
        return self.epoch

    # --------------------------------------------------------- advertisement
    def advertise(self, name_or_uuid, cidrs, now=None):
        """Reconcile a router's advertised prefixes (called from register/hello).

        Only syntactically valid IPv4 prefixes are stored (each rejected entry
        is returned so the router can log WHY). Approved records survive
        transient interface loss: the ``present`` flag tracks the current
        advertisement; serving requires approved AND present.
        Returns (ok, {"accepted": [...], "rejected": [{cidr, reason}]}).
        """
        now = now or time.time()
        with self.lock:
            uid = self.peers.get(name_or_uuid, {}).get("uuid") \
                or self.name_index.get(name_or_uuid)
            if uid is None:
                return False, error("unknown_peer", "Unknown name or uuid", 404)
            info = self.peers[uid]
            routes = info.setdefault("advertised_routes", [])
            by_cidr = {r["cidr"]: r for r in routes}
            accepted, rejected = [], []
            seen = set()
            for raw in cidrs or []:
                cidr = normalize(raw)
                if cidr is None or cidr in seen:
                    if cidr is None:
                        rejected.append({"cidr": str(raw),
                                         "reason": "invalid_cidr"})
                    continue
                ok, normalized, code = validate_prefix(cidr)
                if not ok:
                    rejected.append({"cidr": normalized or cidr,
                                     "reason": code})
                    continue
                seen.add(normalized)
                record = by_cidr.get(normalized)
                if record is None:
                    record = {"cidr": normalized, "approved": False,
                              "mode": None, "advertised_at": now,
                              "present": True, "approved_by": None,
                              "approval_epoch": None}
                    routes.append(record)
                    by_cidr[normalized] = record
                record["present"] = True
                record["advertised_at"] = now
                accepted.append(normalized)
            for record in routes:
                if record["cidr"] not in seen and record["present"]:
                    record["present"] = False
                    record["absent_since"] = now
            if routes or accepted or rejected:
                self._save_unlocked()
        return True, {"status": "ok", "accepted": accepted,
                      "rejected": rejected}

    # ------------------------------------------------------------- approval
    def approve_route(self, target, cidr, mode="nat", now=None):
        """Admin action (§4.2.2 step 4). Validated, conflict-checked, epoch-stamped."""
        now = now or time.time()
        with self.lock:
            uid, name, info = self._lookup_locked(target)
            if uid is None:
                return False, error("unknown_peer", "Unknown route owner", 404)
            if mode not in MODES:
                return False, error("invalid_mode",
                                    "mode must be one of %s" % (MODES,), 400)
            ok, normalized, code = validate_prefix(cidr or "")
            if not ok:
                return False, error("invalid_prefix",
                                    "prefix refused: %s" % code, 400)
            record = next((r for r in info.get("advertised_routes", [])
                           if r["cidr"] == normalized), None)
            if record is None or not record.get("present"):
                return False, error(
                    "not_advertised",
                    "%s is not currently advertising %s" % (name, normalized),
                    404)
            if not info.get("online"):
                return False, error(
                    "advertiser_offline",
                    "advertiser %s is offline; approval requires a live "
                    "advertiser" % name, 412)

            # T3 conflict: never first-approver-wins — a SECOND overlapping
            # approval is refused, naming both nodes.
            for other_uid, other in self.peers.items():
                if other_uid == uid:
                    continue
                for r in other.get("advertised_routes", []):
                    if r.get("approved") and r.get("present") \
                            and overlaps(normalized, r["cidr"]):
                        return False, error(
                            CONFLICT_CODE,
                            "%s on %s overlaps approved %s on %s — refusing "
                            "double approval" % (normalized, name, r["cidr"],
                                                 other.get("name", other_uid)),
                            409)
            # Prefix-collision guard server-side: a router's LAN as seen from
            # its local_endpoint must not be swallowed by another node's route.
            for other_uid, other in self.peers.items():
                if other_uid == uid or not other.get("online"):
                    continue
                local = (other.get("local_endpoint") or "").rsplit(":", 1)[0]
                if local and self._ip_in(local, normalized):
                    return False, error(
                        CONFLICT_CODE,
                        "%s on %s contains the LAN address of %s "
                        "(%s) — second router loses"
                        % (normalized, name, other.get("name", other_uid),
                           local), 409)

            was_approved = bool(record.get("approved"))
            record["approved"] = True
            record["mode"] = mode
            record["approved_by"] = "admin"
            record["approval_epoch"] = self._bump_epoch_locked()
            self._save_unlocked()
        logger.info("route %s approved for %s mode=%s (epoch %d)",
                    normalized, name, mode, self.epoch)
        return True, {"status": "ok", "cidr": normalized, "uuid": uid,
                      "mode": mode, "changed": not was_approved,
                      "epoch": self.epoch}

    def revoke_route(self, target, cidr):
        """Admin action: remove the APPROVAL (the request record stays, as an
        unapproved request).

        Clearing the flags means a re-appearing prefix is again a fresh
        unapproved request — approval never survives across revocation —
        while keeping the record lets a router that was offline during the
        revocation still learn "you have route state that must be torn
        down" on its next get_peers (rollback matrix §7.4).
        """
        with self.lock:
            uid, name, info = self._lookup_locked(target)
            if uid is None:
                return False, error("unknown_peer", "Unknown route owner", 404)
            normalized = normalize(cidr or "")
            record = next((r for r in info.get("advertised_routes", [])
                           if r["cidr"] == normalized), None)
            if record is None:
                return False, error("not_advertised",
                                    "no route record %s for %s"
                                    % (cidr, name), 404)
            record["approved"] = False
            record["mode"] = None
            record["approved_by"] = None
            record["approval_epoch"] = None
            record["revoked_at"] = time.time()
            epoch = self._bump_epoch_locked()
            self._save_unlocked()
        logger.info("route %s revoked for %s (epoch %d)", normalized, name,
                    epoch)
        return True, {"status": "ok", "cidr": normalized, "uuid": uid,
                      "epoch": epoch}

    def list_routes(self):
        """Admin/dashboard view: every node's advertisements + flags."""
        with self.lock:
            rows = []
            for uid, info in self.peers.items():
                for r in info.get("advertised_routes", []):
                    rows.append({
                        "uuid": uid, "name": info.get("name", uid),
                        "cidr": r["cidr"], "approved": bool(r.get("approved")),
                        "present": bool(r.get("present")),
                        "mode": r.get("mode"),
                        "approved_by": r.get("approved_by"),
                        "approval_epoch": r.get("approval_epoch"),
                        "advertised_at": r.get("advertised_at"),
                    })
        rows.sort(key=lambda r: (r["name"], r["cidr"]))
        return rows

    # ------------------------------------------------------------ lookups
    def _lookup_locked(self, name_or_uuid):
        uid = self.peers.get(name_or_uuid, {}).get("uuid") \
            or self.name_index.get(name_or_uuid)
        if uid is None:
            return None, None, None
        return uid, self.peers[uid].get("name", uid), self.peers[uid]

    @staticmethod
    def _ip_in(ip, cidr):
        import ipaddress
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(
                cidr, strict=False)
        except ValueError:
            return False

    # ------------------------------------------------------- route serving
    def _routes_for_candidate(self, viewer_name, owner_name, owner_info,
                              all_peers):
        """Approved prefixes of owner_info that viewer may use (T4 closure)."""
        served = []
        for r in owner_info.get("advertised_routes", []):
            if not (r.get("approved") and r.get("present")):
                continue  # T3: unapproved never reaches AllowedIPs
            members = [info.get("name", uid)
                       for uid, info in all_peers.items()
                       if info.get("name") != owner_name
                       and self._ip_in(info.get("internal_ip", ""), r["cidr"])]
            if self.acls.route_allowed(viewer_name, owner_name, members):
                served.append(r["cidr"])
        return served

    def routes_self_and_rules(self, viewer_name_or_uuid):
        """Router-role payload for the viewer: own route state + server-rendered
        per-prefix source sets (design §4.2.4: the router ENFORCES what the
        control plane advertises, so the sources come from the same ACL).

        Returns (routes_self, router_rules) — router_rules keyed by cidr with
        {"mode": str, "sources": [mesh ip, ...]}.
        """
        with self.lock:
            uid, my_name, info = self._lookup_locked(viewer_name_or_uuid)
            if info is None:
                return [], {}
            routes_self, router_rules = [], {}
            for r in info.get("advertised_routes", []):
                entry = {"cidr": r["cidr"],
                         "approved": bool(r.get("approved")),
                         "present": bool(r.get("present")),
                         "mode": r.get("mode"),
                         "approval_epoch": r.get("approval_epoch")}
                routes_self.append(entry)
                if not (r["approved"] and r["present"]):
                    continue
                sources = []
                for other_uid, other in self.peers.items():
                    if other_uid == uid or not other.get("online"):
                        continue
                    members = [i.get("name", u)
                               for u, i in self.peers.items()
                               if i.get("name") not in (None, my_name)
                               and self._ip_in(i.get("internal_ip", ""),
                                               r["cidr"])]
                    if self.acls.route_allowed(other.get("name"), my_name,
                                               members):
                        sources.append(other["internal_ip"])
                router_rules[r["cidr"]] = {"mode": r.get("mode") or "nat",
                                           "sources": sorted(sources)}
            return routes_self, router_rules

    # ------------------------------------------------------------- cleanup
    def prune_route_requests(self, now=None):
        """Drop long-gone unapproved requests (bounded garbage in peers.json)."""
        now = now or time.time()
        changed = False
        with self.lock:
            for info in self.peers.values():
                routes = info.get("advertised_routes")
                if not routes:
                    continue
                kept = [r for r in routes
                        if r.get("approved") or r.get("present")
                        or now - r.get("advertised_at", 0) < UNAPPROVED_RETENTION]
                if len(kept) != len(routes):
                    info["advertised_routes"] = kept
                    changed = True
            if changed:
                self._save_unlocked()
        return changed

    # ------------------------------------------------------- admin auth (§5.3)
    def check_admin_token(self, presented):
        """Constant-time admin token check; FAILS CLOSED when unset.

        S0 lands a full admin_token auth layer on the coordination plane;
        until then this is the single gate every admin action must pass.
        An unconfigured admin token refuses ALL admin actions rather than
        defaulting open.
        """
        expected = getattr(self, "admin_token", None)
        if not expected:
            return False, error("admin_not_configured",
                                "no admin token configured; admin actions "
                                "are disabled (fail closed)", 403)
        if not presented or not hmac.compare_digest(str(presented),
                                                    str(expected)):
            return False, error("unauthenticated",
                                "valid admin_token required", 401)
        return True, None
