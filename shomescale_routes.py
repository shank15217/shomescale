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

import ipaddress
import json
import logging
import os
import time

import shared
from shomescale_prefix import normalize, overlaps, validate_prefix

logger = logging.getLogger("shomescale-routes")

MODES = ("nat", "route")
CONFLICT_CODE = "route_conflict"
UNAPPROVED_RETENTION = 24 * 3600  # drop stale unapproved requests after a day

# --------------------------------------------------------------- S2b: HA groups
# (R1 delta D10, t_a40a8466.) Identical prefixes from k nodes are NOT a
# conflict — they are one HA group, exactly the reference pattern ("run two
# or more subnet routers that advertise the same routes"). Overlapping-but-
# NON-identical prefixes stay a hard 409 naming both nodes (old T3 kept);
# the security question is "is this NODE allowed to advertise this prefix",
# which per-node approval already answers — not "is the prefix unique".

SELECTION_MODES = ("active-passive",)  # regional/locality policy: future, NOT implemented
SELECTION_DEFAULT = "active-passive"

# Active-passive election (tailnet-wide): among eligible routers (approved
# AND present AND online) the OLDEST advertiser is primary. On failure the
# next-eligible one in oldest-first order takes over. When the original
# primary returns it must NOT immediately take back (flapping): it waits
# HA_FAILOVER_SETTLE_S from the moment the server first sees it eligible
# again, then the oldest-first rule reasserts (one documented take-back,
# after which stickiness restarts from the new promotion).
HA_FAILOVER_SETTLE_S = 300

# Documented failover bound (the published number — RT-03 measures against
# it; components are this product's real constants, not the vendor ~15 s):
#   worst case, full router host death (no bye, no withdraw):
#     HEARTBEAT_TIMEOUT (server marks router offline)
#   + CHECK_INTERVAL    (offline sweeper cadence)
#   + PEER_CHECK_INTERVAL (client's next get_peers)
#   + allowance         (route reconcile + WG re-key + first-packet loss)
#   = 60 + 30 + 60 + 15 = 165 s
FAILOVER_ROUTER_LOST_S = (shared.HEARTBEAT_TIMEOUT + shared.CHECK_INTERVAL
                          + shared.PEER_CHECK_INTERVAL + 15)
#   better case, wg0-only death: the router self-check withdraws its
#   advertisements (present=False) within one hello interval, then the
#   client re-picks on its next peer check:
#   = HEARTBEAT_INTERVAL + PEER_CHECK_INTERVAL + allowance = 105 s
FAILOVER_WG_DOWN_S = (shared.HEARTBEAT_INTERVAL + shared.PEER_CHECK_INTERVAL
                      + 15)
# The published headline number is the worst case above.
FAILOVER_S = FAILOVER_ROUTER_LOST_S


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
        # policy_epoch (S6b rename): certifies POLICY/config state; the
        # separate netmap_seq in PeersStore covers netmap-only changes.
        self.policy_epoch = 0
        try:
            with open(self._epoch_file()) as f:
                self.policy_epoch = int(f.read().strip() or 0)
        except (OSError, ValueError):
            pass

    def _bump_policy_epoch_locked(self):
        self.policy_epoch += 1
        try:
            tmp = self._epoch_file() + ".tmp"
            with open(tmp, "w") as f:
                f.write(str(self.policy_epoch))
            os.replace(tmp, self._epoch_file())
        except OSError as e:  # epoch file is best-effort; loss is logged loudly
            logger.error("could not persist policy epoch: %s", e)
        return self.policy_epoch

    # --------------------------------------------------------- advertisement
    def advertise(self, name_or_uuid, cidrs, now=None):
        """Reconcile a router's advertised prefixes (called from register/hello).

        Only syntactically valid IPv4 prefixes are stored (each rejected entry
        is returned so the router can log WHY). Approved records survive
        transient interface loss: the ``present`` flag tracks the current
        advertisement; serving requires approved AND present.
        Returns (ok, {"accepted": [...], "rejected": [{cidr, reason}]}).

        S6b: an advertisement mutates the shared store -> writer gate.
        """
        now = now or time.time()
        gate = getattr(self, "_require_writer", None)
        if gate is not None:
            ref = gate("advertise")
            if ref:
                return ref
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
                              "approval_epoch": None,
                              # S2b: frozen first-seen time — the HA
                              # election's oldest-first order must NOT move
                              # every heartbeat (`advertised_at` is refreshed
                              # by every hello).
                              "advertised_first": now}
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
        gate = getattr(self, "_require_writer", None)
        if gate is not None:
            ref = gate("approve_route")
            if ref:
                return ref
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

            # T3 conflict (kept for the case that is actually a hijack):
            # a SECOND approval whose prefix OVERLAPS but is NOT IDENTICAL
            # to an approved one is refused, naming both nodes. IDENTICAL
            # prefixes are the HA subnet-router pattern (S2b, R1 D10): they
            # are allowed and form one HA group selected by the tailnet-wide
            # policy — the per-node approval gate remains the security
            # control. HA members must share one serving mode: a failover
            # that silently flipped nat<->route changes LAN-side behaviour.
            #
            # S2b serving-state gate: only a record that is APPROVED,
            # PRESENT and whose node is ONLINE can actually carry traffic,
            # so only that state can genuinely "fight" over a space. A
            # nested pair that never serves at the same time (the /24 group
            # is fully down while the /16 is served — the no-fallback rule
            # of R1 D10 needs exactly this coexistence) stays approvable;
            # the netmap still pins longest-prefix with no fallback.
            for other_uid, other in self.peers.items():
                if other_uid == uid or not other.get("online"):
                    continue
                for r in other.get("advertised_routes", []):
                    if not (r.get("approved") and r.get("present")):
                        continue
                    if r["cidr"] == normalized:
                        if r.get("mode") != mode:
                            return False, error(
                                CONFLICT_CODE,
                                "%s on %s joins the HA group of %s on %s but "
                                "mode=%s != mode=%s — HA members must share "
                                "one mode" % (normalized, name, r["cidr"],
                                              other.get("name", other_uid),
                                              mode, r.get("mode")), 409)
                        continue  # HA group member: identical is legitimate
                    if overlaps(normalized, r["cidr"]):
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
                # S2b HA exemption: a node that advertises this very prefix
                # itself has consented to its LAN living inside it (the two
                # routers of one group sit on the same LAN).
                if any(rr.get("present") and rr["cidr"] == normalized
                       for rr in other.get("advertised_routes", [])):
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
            record["approval_epoch"] = self._bump_unlocked()
            self._save_unlocked()
        logger.info("route %s approved for %s mode=%s (epoch %d)",
                    normalized, name, mode, self.policy_epoch)
        return True, {"status": "ok", "cidr": normalized, "uuid": uid,
                      "mode": mode, "changed": not was_approved,
                      "epoch": self.policy_epoch}

    def revoke_route(self, target, cidr):
        """Admin action: remove the APPROVAL (the request record stays, as an
        unapproved request). S6b: writer-gated like every mutation.

        Clearing the flags means a re-appearing prefix is again a fresh
        unapproved request - approval never survives across revocation -
        while keeping the record lets a router that was offline during the
        revocation still learn it has route state that must be torn down
        on its next get_peers (rollback matrix SS7.4).
        """
        gate = getattr(self, "_require_writer", None)
        if gate is not None:
            ref = gate("revoke_route")
            if ref:
                return ref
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
            # S2b: revoking one HA member shrinks the group; the next serve
            # re-elects. If the group dissolved entirely, drop its election
            # state (rollback matrix §7.4: clients drop the prefix on the
            # next netmap update).
            self.prune_ha_state_locked()
            epoch = self._bump_policy_epoch_locked()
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

    # ------------------------------------------------- S2b: route selection
    def _route_policy_file(self):
        return self.peers_file + ".route-selection"

    def _ha_state_file(self):
        return self.peers_file + ".route-ha"

    def _ensure_route_state_locked(self):
        """Lazy-load the stored selection policy + HA election state
        (explicit sidecars — the selection is STORED, never inferred)."""
        if not hasattr(self, "_route_selection"):
            self._route_selection = {"mode": SELECTION_DEFAULT}
            try:
                with open(self._route_policy_file()) as f:
                    doc = json.load(f)
                if doc.get("mode") in SELECTION_MODES:
                    self._route_selection = doc
            except (OSError, ValueError):
                pass
        if not hasattr(self, "_ha_state"):
            self._ha_state = {}
            try:
                with open(self._ha_state_file()) as f:
                    doc = json.load(f)
                if isinstance(doc, dict):
                    self._ha_state = doc
            except (OSError, ValueError):
                pass

    def get_route_selection(self):
        """Admin view of the tailnet-wide route-selection policy."""
        with self.lock:
            self._ensure_route_state_locked()
            return dict(self._route_selection,
                        modes=list(SELECTION_MODES),
                        settle_s=HA_FAILOVER_SETTLE_S,
                        failover_s=FAILOVER_S)

    def set_route_selection(self, mode):
        if mode not in SELECTION_MODES:
            return False, error(
                "invalid_policy",
                "route selection mode must be one of %s (regional/locality "
                "is designed-for, not implemented)" % (SELECTION_MODES,), 400)
        with self.lock:
            self._ensure_route_state_locked()
            self._route_selection = {"mode": mode}
            try:
                tmp = self._route_policy_file() + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(self._route_selection, f)
                os.replace(tmp, self._route_policy_file())
            except OSError as e:
                logger.error("could not persist route selection policy: %s", e)
            epoch = self._bump_policy_epoch_locked()
        logger.info("route selection policy set to %s (epoch %d)", mode, epoch)
        return True, {"status": "ok", "mode": mode, "epoch": epoch}

    # ------------------------------------------------------------- election
    def _name_of(self, uid):
        return self.peers.get(uid, {}).get("name", uid or "-") or "-"

    def _ha_members_locked(self, cidr):
        """All (uid, record) holding an APPROVED record for cidr."""
        out = []
        for uid, info in self.peers.items():
            for r in info.get("advertised_routes", []):
                if r.get("approved") and r["cidr"] == cidr:
                    out.append((uid, r))
        return out

    @staticmethod
    def _first_seen(record):
        return record.get("advertised_first") or record.get("advertised_at") or 0

    def _eligible_order_locked(self, cidr):
        """Serving-eligible members of one HA group, oldest-first:
        approved AND currently advertised (present) AND peer online."""
        members = [(uid, r) for uid, r in self._ha_members_locked(cidr)
                   if r.get("present")
                   and self.peers.get(uid, {}).get("online")]
        # oldest-first with a stable name tiebreak (sub-second ties and
        # legacy records without advertised_first must still be deterministic)
        members.sort(key=lambda ur: (self._first_seen(ur[1]),
                                     self.peers[ur[0]].get("name", ur[0]),
                                     ur[0]))
        return [uid for uid, _r in members]

    def _elect_primary_locked(self, cidr, now=None):
        """One sticky active-passive election pass. Returns
        (primary_uid|None, eligible_uids); sets self._ha_election_changed
        when the primary changed (caller persists + bumps the epoch).

        Rules (documented choice for AC2, R1 D10):
          * eligible = approved AND present AND online;
          * oldest advertiser (frozen advertised_first) is primary;
          * primary fails -> next-oldest eligible is promoted;
          * primary returns -> the promoted router KEEPS serving until
            HA_FAILOVER_SETTLE_S after the server first sees the older one
            eligible again (no flapping); then oldest-first reasserts once
            and stickiness restarts from that promotion.
        """
        self._ensure_route_state_locked()
        now = now if now is not None else time.time()
        eligible = self._eligible_order_locked(cidr)
        if not eligible:
            # No serving-eligible router (offline/withdrawn/revoked): serve
            # nothing — and never fall back to a broader prefix (pinned by
            # the blackhole pass in routes_ha_view_locked).
            return None, []
        st = self._ha_state.get(cidr)
        if st is None:
            self._ha_state[cidr] = {"primary": eligible[0],
                                    "promoted_at": now, "reclaim_at": None}
            self._ha_election_changed = True
            logger.info("route HA %s: primary=%s (initial election, %d "
                        "eligible, policy=%s)", cidr,
                        self._name_of(eligible[0]), len(eligible),
                        self._route_selection.get("mode"))
            return eligible[0], eligible
        cur = st.get("primary")
        if cur not in eligible:
            st["primary"] = eligible[0]
            st["promoted_at"] = now
            st["reclaim_at"] = None
            self._ha_election_changed = True
            logger.warning("route HA %s: FAILOVER %s -> %s (next-oldest "
                           "first, published bound %ds)", cidr,
                           self._name_of(cur), self._name_of(eligible[0]),
                           FAILOVER_S)
            return eligible[0], eligible
        oldest = eligible[0]
        if cur != oldest:
            # A strictly older router is eligible while the promoted one
            # serves: arm/hold/discharge the settle window.
            if st.get("reclaim_at") is None:
                st["reclaim_at"] = now + HA_FAILOVER_SETTLE_S
                logger.info("route HA %s: %s back and eligible; %s keeps "
                            "primary — take-back only after the settle "
                            "window (%ds, no flapping)", cidr,
                            self._name_of(oldest), self._name_of(cur),
                            HA_FAILOVER_SETTLE_S)
            elif now >= st["reclaim_at"]:
                st["primary"] = oldest
                st["promoted_at"] = now
                st["reclaim_at"] = None
                self._ha_election_changed = True
                logger.warning("route HA %s: TAKE-BACK %s -> %s (settle "
                               "window elapsed, oldest-first reasserts)",
                               cidr, self._name_of(cur),
                               self._name_of(oldest))
                return oldest, eligible
        return cur, eligible

    def elect_primary(self, cidr, now=None):
        """Public single election (tests/admin); persists + bumps epoch when
        the primary changed. Returns (primary_uid|None, eligible, epoch)."""
        normalized = normalize(cidr) or cidr
        with self.lock:
            self._ha_election_changed = False
            primary, eligible = self._elect_primary_locked(normalized,
                                                           now=now)
            changed = self._ha_election_changed
            self._ha_election_changed = False
            if changed:
                self._save_ha_state_locked()
                epoch = self._bump_policy_epoch_locked()
            else:
                epoch = self.epoch
        return primary, eligible, epoch

    def _save_ha_state_locked(self):
        try:
            tmp = self._ha_state_file() + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self._ha_state, f, sort_keys=True)
            os.replace(tmp, self._ha_state_file())
        except OSError as e:
            logger.error("could not persist route HA state: %s", e)

    def prune_ha_state_locked(self):
        """Drop election state for prefixes with no approved members left."""
        if not hasattr(self, "_ha_state"):
            return
        live = set()
        for info in self.peers.values():
            for r in info.get("advertised_routes", []):
                if r.get("approved"):
                    live.add(r["cidr"])
        for cidr in list(self._ha_state):
            if cidr not in live:
                logger.info("route HA %s: group dissolved, election state "
                            "dropped", cidr)
                del self._ha_state[cidr]

    # ----------------------------------------------------- netmap HA view
    def routes_ha_view_locked(self, viewer_name):
        """One viewer-scoped netmap computation. Returns
        {"policy","failover_s","settle_s","prefixes","blackholes","served"}
        where served = {owner_uid: [cidr]} (prefix -> the ELECTED primary
        only; non-primary group members serve nothing). Persists election
        state and bumps the epoch when a primary changed. CALLER MUST HOLD
        self.lock (used from _get_peers_impl; store lock is non-reentrant)."""
        self._ensure_route_state_locked()
        now = time.time()
        self._ha_election_changed = False
        groups = {}
        for info in self.peers.values():
            for r in info.get("advertised_routes", []):
                if r.get("approved"):
                    groups.setdefault(r["cidr"], None)
        served = {}
        served_set = set()
        prefixes = []
        down = []
        for cidr in sorted(groups):
            primary, eligible = self._elect_primary_locked(cidr, now=now)
            if primary is None:
                down.append(cidr)
                continue
            owner_name = self._name_of(primary)
            members = [info.get("name", uid)
                       for uid, info in self.peers.items()
                       if info.get("name") != owner_name
                       and self._ip_in(info.get("internal_ip", ""), cidr)]
            # Per-viewer ACL gates whether this viewer sees the group at
            # all (evaluated against the primary's approval — the election
            # itself is tailnet-wide by design).
            if not self.acls.route_allowed(viewer_name, owner_name, members):
                continue
            served.setdefault(primary, []).append(cidr)
            served_set.add(cidr)
            prefixes.append({
                "cidr": cidr,
                "primary": owner_name,
                "routers": [self._name_of(u) for u in eligible],
                "standbys": [self._name_of(u) for u in eligible
                             if u != primary],
            })
        # Longest-prefix with NO fallback (vendor rule, R1 D10): every
        # router of a more-specific prefix is down => traffic must NOT ride
        # a broader prefix that is still served. Pin it blackhole.
        blackholes = []
        for cidr in down:
            net = ipaddress.ip_network(cidr)
            covered = any(net.subnet_of(ipaddress.ip_network(s))
                          for s in served_set)
            if not covered:
                continue
            allowed = any(self.acls.route_allowed(viewer_name,
                                                  self._name_of(uid), [])
                          for uid, _r in self._ha_members_locked(cidr))
            if allowed:
                blackholes.append(cidr)
        if self._ha_election_changed:
            self._ha_election_changed = False
            self._save_ha_state_locked()
            self._bump_policy_epoch_locked()
        return {"policy": self._route_selection.get("mode", SELECTION_DEFAULT),
                "failover_s": FAILOVER_S,
                "settle_s": HA_FAILOVER_SETTLE_S,
                "prefixes": prefixes,
                "blackholes": blackholes,
                "served": served}

    def routes_ha_view(self, viewer_name_or_uuid):
        """Public wrapper (server get_peers attach): the client-visible HA
        view for this viewer; {} when there is nothing to show."""
        with self.lock:
            uid, my_name, info = self._lookup_locked(viewer_name_or_uuid)
            if info is None:
                return {}
            view = self.routes_ha_view_locked(my_name)
        view = {k: v for k, v in view.items() if k != "served"}
        if not view["prefixes"] and not view["blackholes"]:
            return {}
        return view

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
                              all_peers, assigned=None):
        """Approved prefixes of owner_info that viewer may use (T4 closure).

        ``assigned`` (S2b): when an HA view is in play, a shared prefix is
        listed ONLY under its elected primary — non-primary group members
        serve nothing (two AllowedIPs entries for one prefix would be an
        undefined first-match race in the kernel). ``None`` keeps the legacy
        per-owner behaviour (single-router groups produce identical output
        either way)."""
        served = []
        for r in owner_info.get("advertised_routes", []):
            if not (r.get("approved") and r.get("present")):
                continue  # T3: unapproved never reaches AllowedIPs
            if assigned is not None and r["cidr"] not in assigned:
                continue  # S2b: not this node's turn — HA primary serves it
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

