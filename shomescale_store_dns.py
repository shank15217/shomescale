"""DNS policy state for the store (P2, card t_e5c44446).

The store owns ONE versioned dns.policy document plus an append-only
audit trail (G8: every accepted change emits exactly one record with an
old/new diff). Device-level DNS preference (``accept_dns``) lives in the
peer entry and is updated via a PARTIAL-update verb: fields absent from
the request are left untouched.

Persistence follows the S2 precedent: sidecar files next to peers.json
(``peers.json.dns_policy.json`` / ``peers.json.dns_audit.jsonl``). The
Postgres HA backend does not carry policy state yet — surfaces guard
with hasattr, same as S2 routes.
"""

import json
import logging
import os
import time

import shared
from shomescale_dns_policy import (DnsPolicy, PolicyError, diff_policies)

logger = logging.getLogger("shomescale-store-dns")

DNS_POLICY_FILE_SUFFIX = ".dns_policy.json"
DNS_AUDIT_FILE_SUFFIX = ".dns_audit.jsonl"
DNS_AUDIT_MAX_RECORDS = 200  # jsonl is trimmed from the head when over

# Device DNS preferences: allow-list, partial semantics. A request may
# carry ANY SUBSET of these keys; anything else is refused wholesale.
DEVICE_PREF_FIELDS = {"accept_dns": bool}


class DnsPolicyStoreMixin:
    """dns.policy document + audit + per-device accept_dns.

    Mixed into PeersStore; requires self.lock and (for prefs) the
    peers dict / _resolve_uid_unlocked / _is_revoked_unlocked /
    _save_unlocked surface.
    """

    def _dns_init(self, peers_file):
        self.dns_policy_file = peers_file + DNS_POLICY_FILE_SUFFIX
        self.dns_audit_file = peers_file + DNS_AUDIT_FILE_SUFFIX
        self._dns_policy = DnsPolicy.default()
        path = self.dns_policy_file
        if os.path.exists(path):
            try:
                with open(path) as f:
                    self._dns_policy = DnsPolicy.from_dict(json.load(f))
            except (OSError, ValueError, PolicyError) as e:
                logger.error("dns_policy sidecar unreadable (%s); "
                             "falling back to the default policy — "
                             "operator must re-apply", e)
                self._dns_policy = DnsPolicy.default()

    # -- policy ------------------------------------------------------------

    def get_dns_policy(self):
        """Current policy document (plain dict, copy)."""
        with self.lock:
            return self._dns_policy.to_dict()

    def set_dns_policy(self, doc, actor="local-cli"):
        """Validate + apply a new policy document.

        Server-assigned epoch: the incoming document must NOT carry one.
        Monotonic (+1 per REAL change) and IDEMPOTENT: re-applying an
        identical policy is a no-op — same epoch, no audit record, no
        file touch (hence no resolver restart trigger downstream).

        Returns (ok, response).
        """
        if not isinstance(doc, dict):
            return False, {"status": "error", "msg": "policy must be an object"}
        if "epoch" in doc:
            return False, {"status": "error",
                           "msg": "epoch is server-assigned; omit it"}
        try:
            incoming = DnsPolicy.from_dict(dict(doc, epoch=0))
        except PolicyError as e:
            return False, {"status": "error", "msg": f"policy invalid: {e}"}

        with self.lock:
            old = self._dns_policy
            old_doc = old.to_dict()
            candidate = incoming.to_dict()
            candidate["epoch"] = old.epoch + 1

            def _canon(d):
                return json.dumps(d, sort_keys=True)

            if _canon({**candidate, "epoch": 0}) == \
                    _canon({**old_doc, "epoch": 0}):
                # Idempotent re-apply: nothing changed, nothing emitted.
                return True, {"status": "ok", "changed": False,
                              "epoch": old.epoch}

            # Persist policy first; the audit record is only appended
            # once the new state is durable (G8: one record per change,
            # never a record for a change that did not happen).
            new_policy = DnsPolicy.from_dict(candidate)
            try:
                shared.write_private_json(self.dns_policy_file, candidate)
            except OSError as e:
                return False, {"status": "error",
                               "msg": f"could not persist policy: {e}"}
            self._dns_policy = new_policy
            record = {
                "ts": time.time(),
                "actor": str(actor),
                "dns_epoch": new_policy.epoch,
                "old": old_doc,
                "new": candidate,
                "diff": diff_policies(old_doc, candidate),
            }
            try:
                self._dns_append_audit(record)
            except OSError as e:
                # Roll the state back rather than ship an unaudited change.
                self._dns_policy = old
                try:
                    shared.write_private_json(self.dns_policy_file, old_doc)
                except OSError:
                    logger.error("dns policy ROLLBACK also failed; manual "
                                 "repair needed for %s", self.dns_policy_file)
                return False, {"status": "error",
                               "msg": f"audit append failed: {e}"}
            logger.info("dns.policy set: epoch %d by %s (changed fields: %s)",
                        new_policy.epoch, actor,
                        sorted(record["diff"]) or "-")
            return True, {"status": "ok", "changed": True,
                          "epoch": new_policy.epoch,
                          "changed_fields": sorted(record["diff"])}

    def _dns_append_audit(self, record):
        with open(self.dns_audit_file, "a") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")
        os.chmod(self.dns_audit_file, 0o600)
        # Trim from the head when the trail grows past the cap.
        try:
            with open(self.dns_audit_file) as f:
                lines = f.read().splitlines()
            if len(lines) > DNS_AUDIT_MAX_RECORDS:
                keep = lines[-DNS_AUDIT_MAX_RECORDS:]
                tmp = self.dns_audit_file + ".tmp"
                with open(tmp, "w") as f:
                    f.write("\n".join(keep) + "\n")
                os.replace(tmp, self.dns_audit_file)
                os.chmod(self.dns_audit_file, 0o600)
        except OSError:
            pass

    def dns_audit(self, limit=50):
        """Most-recent audit records, newest last."""
        if not os.path.exists(self.dns_audit_file):
            return []
        try:
            with open(self.dns_audit_file) as f:
                lines = f.read().splitlines()
        except OSError:
            return []
        out = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue  # torn line (power loss mid-append): skip
        return out

    # -- device preferences --------------------------------------------------

    def get_device_prefs(self, name_or_uuid):
        with self.lock:
            uid = self._resolve_uid_unlocked(name_or_uuid)
            if uid is None:
                return None
            info = self.peers[uid]
            return {"accept_dns": bool(info.get("accept_dns", True))}

    def set_device_prefs(self, name_or_uuid, prefs):
        """PARTIAL update of device DNS preferences (allow-list only).

        Fields absent from ``prefs`` are left untouched. Unknown fields
        or wrong types reject the WHOLE request (never partial damage).
        Revoked/unknown peers: refused.
        """
        if not isinstance(prefs, dict) or not prefs:
            return False, {"status": "error",
                           "msg": "prefs must be a non-empty object"}
        unknown = set(prefs) - set(DEVICE_PREF_FIELDS)
        if unknown:
            return False, {"status": "error",
                           "msg": f"unknown pref field(s): {sorted(unknown)}"}
        for field, typ in DEVICE_PREF_FIELDS.items():
            if field in prefs and not isinstance(prefs[field], typ):
                return False, {"status": "error",
                               "msg": f"{field} must be {typ.__name__}"}
        with self.lock:
            uid = self._resolve_uid_unlocked(name_or_uuid)
            if uid is None:
                return False, {"status": "error", "msg": "Unknown peer"}
            if self._is_revoked_unlocked(uid):
                return False, {"status": "error", "msg": "Peer revoked",
                               "revoked": True}
            info = self.peers[uid]
            for field, value in prefs.items():
                info[field] = value
            info["prefs_updated_at"] = time.time()
            self._save_unlocked()
            return True, {"status": "ok",
                          "prefs": {"accept_dns": bool(
                              info.get("accept_dns", True))}}
