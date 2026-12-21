"""shomescale ACL engine.

Rules are loaded from an acls.json file and applied when get_peers()
is called. Supports groups, glob patterns, and ordered allow/deny rules.

acls.json format:
{
  "groups": {
    "all": ["*"],
    "cluster": ["pi-cluster*-wg"]
  },
  "rules": [
    {"from": "all", "to": "all", "action": "allow"}
  ]
}

Rules are evaluated in order. First match wins.
If no rule matches, the default is DENY.
"""

import json
import logging
import os
import fnmatch

logger = logging.getLogger("shomescale-acls")


class AclEngine:
    """Access control list engine for mesh peer filtering."""

    def __init__(self, acls_file=None):
        self.acls_file = acls_file
        self.groups = {}
        self.rules = []
        self._load()

    def _allow_all(self):
        self.groups = {}
        self.rules = [{"from": "*", "to": "*", "action": "allow"}]
        self.isolation_pairs = []  # Symmetric group-pair isolations

    def _deny_all(self):
        # Fail-closed: no rule ever matches -> is_allowed() and
        # filter_peers() deny everything.
        self.groups = {}
        self.rules = []
        self.isolation_pairs = []

    def _load(self):
        """Load ACLs from the configured file.

        Semantics (integration decisions):
        - No ACL file configured (``AclEngine(None)``) -> allow-all. An
          operator who never adopted ACLs must not go dark on upgrade.
        - ACL file configured but MISSING or CORRUPT/invalid -> FAIL CLOSED
          (deny-all). An operator who explicitly pointed the server at an
          ACL file expects policy enforcement; a vanished or broken file
          must never silently downgrade the mesh to allow-all.
        """
        if not self.acls_file:
            self._allow_all()
            return

        if not os.path.exists(self.acls_file):
            logger.error(
                "Configured ACL file %s is missing; failing closed (deny-all)",
                self.acls_file,
            )
            self._deny_all()
            return

        try:
            with open(self.acls_file, "r") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("acls.json top level must be an object")
            groups = data.get("groups", {})
            rules = data.get("rules",
                             [{"from": "*", "to": "*", "action": "allow"}])
            isolation = data.get("isolate", [])
            if not isinstance(groups, dict) or not isinstance(rules, list) \
                    or not isinstance(isolation, list) \
                    or not all(isinstance(r, dict) for r in rules) \
                    or not all(isinstance(i, dict) for i in isolation):
                raise ValueError("acls.json has invalid structure")
            self.groups = groups
            self.rules = rules
            # Parse symmetric isolation pairs (new format)
            self.isolation_pairs = isolation
            if not self.isolation_pairs:
                # Backward compat: convert deny rules to symmetric isolation pairs
                seen = set()
                for rule in self.rules:
                    if rule.get("action") == "deny":
                        a, b = rule.get("from", "*"), rule.get("to", "*")
                        pair = tuple(sorted([a, b]))
                        if pair not in seen:
                            seen.add(pair)
                            self.isolation_pairs.append({
                                "group_a": a,
                                "group_b": b,
                            })
                # Remove deny rules from the rules list (they're handled by isolation)
                self.rules = [r for r in self.rules if r.get("action") != "deny"]
                if not self.rules:
                    self.rules = [{"from": "*", "to": "*", "action": "allow"}]
        except Exception:
            # F1: a corrupt policy file must never fall back to allow-all.
            logger.exception(
                "Failed to load ACLs from %s; failing closed (deny-all)",
                self.acls_file,
            )
            self._deny_all()

    def reload(self):
        """Reload ACLs from disk."""
        self._load()

    def _match(self, pattern, name):
        """Check if a pattern matches a peer name.
        Supports '*', '?', and glob patterns like 'pi-cluster*-wg'.
        """
        if pattern == "*":
            return True
        if name is None:
            return False
        return fnmatch.fnmatch(name, pattern)

    def _peers_in_set(self, spec, source_name):
        """Check if source_name matches any pattern in a group or list."""
        # Check group names first (before pattern matching)
        if isinstance(spec, str) and spec in self.groups:
            return any(self._match(p, source_name) for p in self.groups[spec])
        if isinstance(spec, list):
            return any(self._match(p, source_name) for p in spec)
        if isinstance(spec, str):
            return self._match(spec, source_name)
        return False

    def _first_match_action(self, source_name, dest_name):
        """Evaluate ordered rules for one directed pair.

        Returns the action ("allow"/"deny") of the FIRST matching rule,
        or None when no rule matches. Symmetric isolation always wins and
        is reported as "deny". This is the single source of truth for ACL
        semantics so every code path agrees on the default.
        """
        # Check symmetric isolation first
        if self._is_isolated(source_name, dest_name):
            return "deny"

        # First matching rule wins
        for rule in self.rules:
            from_spec = rule.get("from", "*")
            to_spec = rule.get("to", "*")
            if self._peers_in_set(from_spec, source_name) and self._peers_in_set(
                to_spec, dest_name
            ):
                return rule.get("action", "allow")
        return None

    def filter_peers(self, source_name, candidates):
        """Filter peer list based on ACL rules.

        Deny-by-default: an unidentified source (None/empty) sees nothing —
        anonymous peer-list requests must never return peers.

        Visibility is BIDIRECTIONAL (integration decision P2-6): WireGuard
        tunnels are symmetric, so a candidate is shown only when
        communication is allowed in BOTH directions. A one-way rule grants
        nothing — showing a peer the tunnel could not actually carry
        traffic to creates half-open tunnel expectations the dashboard
        renders as allowed. Rule evaluation itself uses the single
        `_first_match_action` evaluator shared with is_allowed.
        """
        if not source_name:
            return []

        allowed = []
        for peer in candidates:
            dest_name = peer.get("name", "")
            if self._first_match_action(source_name, dest_name) == "allow" and \
                    self._first_match_action(dest_name, source_name) == "allow":
                allowed.append(peer)
        return allowed

    def _is_isolated(self, source_name, dest_name):
        """Check if two peers are in a symmetric isolation pair."""
        for iso in self.isolation_pairs:
            a = iso.get("group_a", "*")
            b = iso.get("group_b", "*")
            src_in_a = self._matches_group(a, source_name)
            src_in_b = self._matches_group(b, source_name)
            dst_in_a = self._matches_group(a, dest_name)
            dst_in_b = self._matches_group(b, dest_name)
            # Symmetric: if one is in group_a and the other is in group_b
            if (src_in_a and dst_in_b) or (src_in_b and dst_in_a):
                return True
        return False

    def _matches_group(self, group_name, peer_name):
        """Check if a peer name belongs to a named group."""
        if peer_name is None:
            return False
        if group_name == "*":
            return True
        if group_name in self.groups:
            patterns = self.groups[group_name]
        else:
            patterns = [group_name]
        return any(self._match(p, peer_name) for p in patterns)

    def _first_action(self, source_name, dest_name):
        """First-match rule action for src->dst, or None when no rule matches.

        Unlike :meth:`is_allowed` (legacy default-allow), the dataplane
        compiler must be *deny-by-default* (design F3): a missing rule is a
        refusal, never an accident waiting to happen.
        """
        if self._is_isolated(source_name, dest_name):
            return None
        for rule in self.rules:
            from_spec = rule.get("from", "*")
            to_spec = rule.get("to", "*")
            if (self._peers_in_set(from_spec, source_name)
                    and self._peers_in_set(to_spec, dest_name)):
                return rule.get("action", "allow")
        return None

    def route_allowed(self, viewer_name, router_name, member_names=None):
        """May ``viewer_name`` use ``router_name``'s shared prefix? (design §4.2.3)

        Transitive closure (T4), fail closed on every leg:
          1. viewer may reach the router itself;
          2. viewer may reach EVERY mesh member that lives inside the prefix
             (a LAN that doubles as mesh space must not become a bypass);
          3. isolation between the viewer and the prefix's group kills it.
        Deny-by-default: no matching allow rule => False (F3). A falsy viewer
        (no identity) is always refused.
        """
        if not viewer_name:
            return False
        if self._first_action(viewer_name, router_name) != "allow":
            return False
        for member in member_names or []:
            if member == router_name:
                continue
            if self._first_action(viewer_name, member) != "allow":
                return False
        return True

    def is_allowed(self, source_name, dest_name):
        """Check if two peers can communicate (symmetric).

        WireGuard tunnels are bidirectional - if A can reach B, B can reach A.
        Isolation pairs are checked symmetrically.
        If no rule matches, the default is DENY (matches the module
        docstring) via the shared first-match evaluator.

        NOTE: is_allowed tests ONE direction (src -> dst). Peer-list
        visibility additionally requires the reverse direction — see
        filter_peers and the P2-6 integration decision.
        """
        return self._first_match_action(source_name, dest_name) == "allow"

    def get_rules_summary(self):
        """Return a human-readable summary of ACL rules."""
        summary = []
        for i, rule in enumerate(self.rules):
            frm = rule.get("from", "*")
            to = rule.get("to", "*")
            act = rule.get("action", "deny").upper()
            summary.append(f"  Rule {i+1}: ({frm} -> {to}) {act}")
        return "\n".join(summary)

    def get_rules_data(self, peers_info=None):
        """Return structured rule data for the dashboard table and topology graph.

        Returns a dict with:
          - groups: {name: [members]} with resolved peer names
          - isolations: list of {group_a, group_b, members_a, members_b}
          - legacy_rules: the old-style rules list (compatibility)
        """
        groups = {k: list(v) for k, v in self.groups.items()}

        # Resolve group membership with actual peer names
        resolved_groups = {}
        for grp_name, patterns in groups.items():
            resolved = set()
            for pattern in patterns:
                if peers_info:
                    # Expand against actual peer list
                    for p in peers_info:
                        if fnmatch.fnmatch(p, pattern):
                            resolved.add(p)
                else:
                    # Fall back to raw patterns (wildcards stay as-is)
                    if "*" not in pattern and "?" not in pattern:
                        resolved.add(pattern)
                    else:
                        resolved.add(pattern)  # keep wildcard as display
            resolved_groups[grp_name] = sorted(resolved)

        isolations = []
        seen_pairs = set()
        for iso in self.isolation_pairs:
            a, b = iso.get("group_a", "*"), iso.get("group_b", "*")
            pair_key = tuple(sorted([a, b]))
            if pair_key in seen_pairs:
                continue
            seen_pairs.add(pair_key)
            isolations.append({
                "group_a": a,
                "members_a": resolved_groups.get(a, [a]),
                "group_b": b,
                "members_b": resolved_groups.get(b, [b]),
            })

        return {
            "groups": resolved_groups,
            "isolations": isolations,
        }
