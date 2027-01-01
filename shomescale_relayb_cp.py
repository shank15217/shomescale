"""R6.2c — control-plane authority for the option-B relay (R6.2a core).

``RelayBControlPlane`` is the allocation table + bind-challenge broker
that sits between the coordination server (``server.py``, authenticated
peer channel) and the option-B relay (``shomescale_relayb.RelayBServer``).
It closes the R6.2b residual where the client fetcher was shipped but
the server had no counterpart, so RELAY_UDP never materialised outside
tests.

Authority model (ADR §2.5 / D11 / G13, server side):

* **Directory provisioning.** Two nodes that both advertise
  ``relay_b`` capability in their ``hello`` heartbeat get ONE vni per
  peer pair, allocated lazily when the pair first appears in a
  ``get_peers`` view (both sides must be capable; a node that never
  opts in never grows an allocation). The grant is pushed to the relay
  through ``authority.grant`` the moment it is recorded.
* **Challenge possession.** The relay issues per-bind challenges; a
  node may only read ITS OWN challenge, through the authenticated
  channel, and :meth:`challenge` re-checks the AUTHENTICATED pubkey
  against the allocation before anything is returned — the client's
  claimed ``my_pub`` is never an authority (train invariant:
  authenticated identity beats any client-claimed identity).
* **Instant revocation.** :meth:`drop_node` / :meth:`drop_uuid` ungrant
  every pair involving a node (admin revoke, node-key rotation,
  logout); a subsequent relay BIND hits the ``grant_lookup`` callback
  and is refused with ERR_REVOKED.
* **Live recheck.** :meth:`grant_lookup` is wired into
  ``RelayBServer(grant_lookup=...)`` as the bind-time authority check:
  the relay's own state file is an optimization, the directory table
  here is the authority.

No key material flows through this module: it handles only 32-byte
PUBLIC keys (hex) and opaque 16-byte challenge tokens relayed from the
relay to the granted node. Challenges are never persisted — the
allocation file records grants only (G1b: no key material on the relay
path).
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import TYPE_CHECKING, Dict, Optional, Tuple

if TYPE_CHECKING:                      # runtime import stays lazy in-body
    import shomescale_relayb


def norm_pub_hex(value) -> Optional[str]:
    """Validate a 32-byte public key given as hex; return lowercase hex.

    Accepts str-of-64-hex (the relayb_challenge wire form). Anything
    else — wrong length, non-hex, non-str — returns None (fail closed;
    the caller answers with a generic bad_request, never a detailed
    reflection of the attacker's input).
    """
    if not isinstance(value, str) or len(value) != 64:
        return None
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return None
    if len(raw) != 32:
        return None
    return raw.hex()


class RelayBControlPlane:
    """Pair allocations + bind-challenge broker for one coordination
    server / one option-B relay.

    ``authority`` is the relay-side sink with ``grant(vni, a, b)``,
    ``ungrant(vni)`` and ``challenge_for(vni, pub)`` — a colocated
    ``RelayBServer`` satisfies it directly; a remote relay is adapted
    behind the same three methods. ``None`` keeps the table (so tests
    and dry-runs can reason about allocations) but pushes nothing and
    answers no challenges: fail-closed.
    """

    def __init__(self, authority=None, state_path: Optional[str] = None,
                 vni_start: int = 1):
        self.authority = authority
        self.state_path = state_path
        self._next_vni = int(vni_start)
        # pair (sorted hex pubkeys) -> vni, and the inverse.
        self._pairs: Dict[Tuple[str, str], int] = {}
        self._vnis: Dict[int, Tuple[str, str]] = {}
        # pub_hex -> {"uuid": str|None, "seen": wall-ts}
        self._capable: Dict[str, Dict[str, object]] = {}
        self._lock = threading.RLock()
        if state_path:
            self._load()

    # -- capability tracking --------------------------------------------------

    def mark_capable(self, pub_hex: str, uuid: Optional[str] = None) -> None:
        """hello heartbeat: this node runs a relay-B shim under ``pub_hex``.

        Marks are sticky until an explicit drop (logout / revoke / key
        rotation re-marks under the new key): a node toggling its local
        config off without logging out simply stops appearing with the
        ``relay_b`` hello field, and stale capability costs only lazy
        allocations that expire with steady-state lifetimes.
        """
        pub_hex = norm_pub_hex(pub_hex) or pub_hex
        with self._lock:
            self._capable[pub_hex] = {"uuid": uuid, "seen": time.time()}

    def unmark_capable(self, pub_hex: str) -> None:
        with self._lock:
            self._capable.pop(norm_pub_hex(pub_hex) or pub_hex, None)

    def is_capable(self, pub_hex: str) -> bool:
        pub_hex = norm_pub_hex(pub_hex) or pub_hex
        with self._lock:
            return pub_hex in self._capable

    # -- allocations ------------------------------------------------------------

    @staticmethod
    def _pair_key(a_hex: str, b_hex: str) -> Tuple[str, str]:
        return (a_hex, b_hex) if a_hex <= b_hex else (b_hex, a_hex)

    def ensure_allocation(self, pub_a_hex: str,
                          pub_b_hex: str) -> Optional[int]:
        """Return the pair's vni, allocating (and pushing the grant to
        the relay) on first sight. None when the pair is not eligible
        (same node, missing capability, relay refused)."""
        a = norm_pub_hex(pub_a_hex)
        b = norm_pub_hex(pub_b_hex)
        if a is None or b is None or a == b:
            return None
        key = self._pair_key(a, b)
        with self._lock:
            if not (self.is_capable(a) and self.is_capable(b)):
                return None
            vni = self._pairs.get(key)
            if vni is not None:
                return vni
            while self._next_vni in self._vnis:
                self._next_vni += 1
            vni = self._next_vni
            if vni > 0xFFFFFF:
                return None
            if self.authority is not None:
                try:
                    self.authority.grant(vni, bytes.fromhex(key[0]),
                                         bytes.fromhex(key[1]))
                except Exception:
                    # Grant refused (vni collision on a reloaded relay
                    # state file, transport error on a remote relay):
                    # record NOTHING — a directory view that promises a
                    # vni the relay does not honour would strand binds.
                    return None
            self._next_vni = vni + 1
            self._pairs[key] = vni
            self._vnis[vni] = key
            self._save()
            return vni

    def vni_for_pair(self, pub_a_hex: str,
                     pub_b_hex: str) -> Optional[int]:
        a = norm_pub_hex(pub_a_hex)
        b = norm_pub_hex(pub_b_hex)
        if a is None or b is None:
            return None
        with self._lock:
            return self._pairs.get(self._pair_key(a, b))

    def pair_for_vni(self, vni: int) -> Optional[Tuple[str, str]]:
        with self._lock:
            return self._vnis.get(vni)

    def directory_view(self, my_pub_hex: str) -> Dict[str, int]:
        """{peer_pub_hex: vni} — the allocated pairs involving this node
        (what the get_peers projection injects as ``relay_b_vni``)."""
        me = norm_pub_hex(my_pub_hex)
        if me is None:
            return {}
        with self._lock:
            return {key[0] if key[1] == me else key[1]: vni
                    for key, vni in self._pairs.items() if me in key}

    # -- relay-facing callbacks --------------------------------------------------

    def grant_lookup(self, vni: int, a: bytes, b: bytes) -> bool:
        """``RelayBServer(grant_lookup=...)``: live authority check at
        BIND/ANSWER time — True only while the directory table still
        grants exactly this (vni, pair)."""
        try:
            a_hex = bytes(a).hex()
            b_hex = bytes(b).hex()
        except (TypeError, ValueError):
            return False
        pair = self.pair_for_vni(vni)
        return pair is not None and pair == self._pair_key(a_hex, b_hex)

    def challenge(self, authed_pub_hex: str, vni: int, my_pub_hex: str,
                  peer_pub_hex: str) -> Optional[bytes]:
        """Serve the outstanding bind challenge to its OWNER only.

        Three checks, all fail-closed to ``None``:
        * the request's ``my_pub`` must EQUAL the authenticated node
          key of the caller (the caller's identity was proven by the
          peer envelope before this method ran);
        * ``vni`` must be a directory allocation for exactly
          {my_pub, peer_pub};
        * the relay must actually hold a pending challenge for this
          (vni, my_pub) — fetched through the authority, never from
          any client-visible copy.
        """
        authed = norm_pub_hex(authed_pub_hex)
        mine = norm_pub_hex(my_pub_hex)
        peer = norm_pub_hex(peer_pub_hex)
        if authed is None or mine is None or peer is None:
            return None
        if mine != authed:
            return None
        pair = self.pair_for_vni(vni)
        if pair is None or self._pair_key(mine, peer) != pair:
            return None
        if self.authority is None:
            return None
        try:
            return self.authority.challenge_for(vni, bytes.fromhex(mine))
        except Exception:
            return None

    # -- revocation ---------------------------------------------------------------

    def drop_node(self, pub_hex: str) -> int:
        """Ungrant every pair involving this pubkey and forget its
        capability mark. Returns the number of allocations dropped."""
        pub_hex = norm_pub_hex(pub_hex) or pub_hex
        dropped = 0
        with self._lock:
            for key in [k for k in self._pairs if pub_hex in k]:
                vni = self._pairs.pop(key)
                self._vnis.pop(vni, None)
                if self.authority is not None:
                    try:
                        self.authority.ungrant(vni)
                    except Exception:  # noqa: S110 reason="best-effort dataplane ungrant during pair teardown; state file is the authority"
                        pass
                dropped += 1
            self._capable.pop(pub_hex, None)
            if dropped:
                self._save()
        return dropped

    def drop_uuid(self, uuid: str) -> int:
        """Same, addressed by the authenticated uuid (admin revoke path
        knows the uuid; the capability mark recorded the pubkey)."""
        uuid = str(uuid)
        pubs = [p for p, rec in list(self._capable.items())
                if rec.get("uuid") == uuid]
        return sum(self.drop_node(p) for p in pubs)

    def prune(self, active_pub_hexes) -> int:
        """R10-IMPL-RELAY GC backstop: drop everything (allocations +
        capability marks) for node keys NOT in ``active_pub_hexes``.

        The event-driven drops (revoke / rotate / logout dispatch) cover
        the instant paths; this reconciles the lazy ones — leases that
        EXPIRED silently, peers removed out-of-band, capability marks of
        nodes that never came back. A wrongly-dropped allocation is
        fail-safe (the pair lazily re-allocates on the next pair of
        capable hellos); a wrongly-KEPT allocation is a grant for a node
        that left the tailnet. So prune is safe to run on a coarse timer
        and the caller MUST pass the authoritative live set (never an
        empty set on a store error — the server reaper skips the pass).

        Members of live allocations are handled even when their
        capability mark is already gone (stale pair with unmarked nodes).
        Returns the number of dropped allocations.
        """
        active = {norm_pub_hex(p) for p in active_pub_hexes}
        active.discard(None)
        with self._lock:
            stale = set()
            for _key, (a, b) in list(self._vnis.items()):
                if a not in active:
                    stale.add(a)
                if b not in active:
                    stale.add(b)
            for pub in list(self._capable):
                if pub not in active:
                    stale.add(pub)
            dropped = 0
            for pub in stale:
                dropped += self.drop_node(pub)
            return dropped

    # -- diagnostics -----------------------------------------------------------

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {"allocations": len(self._pairs),
                    "capable_nodes": len(self._capable)}

    # -- persistence (grants only; challenges are never written) --------------

    def _save(self) -> None:
        if not self.state_path:
            return
        data = {"version": 1,
                "pairs": [{"a": k[0], "b": k[1], "vni": v}
                          for k, v in self._pairs.items()]}
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp, self.state_path)   # atomic (G7)

    def _load(self) -> None:
        path = self.state_path
        if path is None:
            return
        try:
            with open(path) as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return
        with self._lock:
            for rec in data.get("pairs", []):
                try:
                    a = norm_pub_hex(rec["a"])
                    b = norm_pub_hex(rec["b"])
                    vni = int(rec["vni"])
                except (KeyError, ValueError, TypeError):
                    continue
                if a is None or b is None or a == b:
                    continue
                key = self._pair_key(a, b)
                self._pairs[key] = vni
                self._vnis[vni] = key
                self._next_vni = max(self._next_vni, vni + 1)
            # Re-push the recovered grants: the relay may have restarted
            # with no state file, and the directory is the authority.
            if self.authority is not None:
                for key, vni in self._pairs.items():
                    try:
                        self.authority.grant(vni, bytes.fromhex(key[0]),
                                             bytes.fromhex(key[1]))
                    except Exception:  # noqa: S110 reason="best-effort grant replay on reload; failures surface via dataplane probes"
                        pass


def colocated(state_path: Optional[str] = None, host: str = "127.0.0.1",
              port: int = 0,
              cp_state_path: Optional[str] = None
              ) -> Tuple["shomescale_relayb.RelayBServer",
                         RelayBControlPlane]:
    """Build a wired pair for in-process deployments and tests: the
    relay's ``grant_lookup`` consults the control plane, the control
    plane's ``authority`` is the relay itself. The caller starts the
    relay (``relay.start()``) when it wants the socket live.

    ``cp_state_path`` (R10-IMPL-RELAY) persists the DIRECTORY-side
    allocation table too. Without it a server restart loses every
    allocation and capability mark while the relay's own state file
    still holds grants on the OLD vnis — lazy re-allocation then collides
    with the stale relay grants and the tier stays dead until the relay
    state is cleared. The co-located startup passes both paths so the
    directory table survives and re-pushes its grants (``_load``) to a
    relay that restarted empty.
    """
    import shomescale_relayb as relayb
    holder: dict = {}

    def _lookup(vni: int, a: bytes, b: bytes) -> bool:
        cp = holder.get("cp")
        return cp.grant_lookup(vni, a, b) if cp is not None else False

    relay = relayb.RelayBServer(host=host, port=port, state_path=state_path,
                                grant_lookup=_lookup)
    cp = RelayBControlPlane(authority=relay, state_path=cp_state_path)
    holder["cp"] = cp
    return relay, cp
