"""TLS relay (dev shorthand 'Option C') — control-plane authority for the
framed relay core in ``shomescale_relay``.

``RelayCControlPlane`` is the pair-allocation + capability table that sits
between the coordination server (``server.py``, authenticated peer
channel) and the TLS relay (``shomescale_relay.RelayServer``). It mirrors
the option-B authority (``shomescale_relayb_cp.RelayBControlPlane``,
R6.2c) one-for-one, mapped onto the framed relay's own auth primitives:

* **Directory provisioning.** Two nodes that both advertise ``relay_tls``
  capability in their ``hello`` heartbeat get ONE pair allocation,
  allocated lazily when the pair first appears in a ``get_peers`` view
  (both sides capable; a node that never opts in never grows an
  allocation). The allocation is pushed to the relay the moment it is
  recorded: ``register_key`` both halves + ``allocate`` + both challenge
  echoes — the allocation lands ACTIVE, because here the possession
  proof already happened (see below).
* **Possession proof maps to the TLS connection.** Option B needs a
  per-bind challenge/answer because its underlay is UDP — a spoofable
  source address. Option C's underlay is a TLS/TCP connection: the
  handshake itself is not spoofable, and ``ClientInfo`` authenticates
  the node identity at connect time through the revocable
  :meth:`admit` callback. The relay therefore never sees a bind it
  could not already attribute to an admitted node; the pair binding
  (allocation between exactly the two registered keys) stays the
  authority, enforced by ``RelayServer._delivery_allowed``.
* **Instant revocation.** :meth:`drop_node` / :meth:`drop_uuid` call
  ``unregister_key`` — which drops allocations AND closes live
  connections (R8-P1D semantics) — and forget the capability mark.
* **Live recheck.** :meth:`admit` is wired into
  ``RelayServer(verify_client=...)``: the directory capability table is
  the authority at every connect (revocations between hellos bite on
  the next reconnect, revocation dispatch bites immediately).

No key material flows through this module: it handles only 32-byte
PUBLIC keys (hex internally, the directory's base64 string at the relay
boundary — the framed wire identifies nodes by their WireGuard
public-key STRING) and the relay's opaque 16-byte challenge tokens,
which never leave the process.

Identity string note: relay wire ids are the DIRECTORY base64 pubkey
strings used verbatim (``hex_to_id``/``id_to_hex`` are the only
translation points). Both ends of one mesh use the same directory, so
the strings agree; a foreign key string can never impersonate a mesh
node because admission only ever admits keys the directory itself
issued.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import threading
import time
from typing import TYPE_CHECKING, Dict, Optional, Tuple

from shomescale_relayb_cp import norm_pub_hex

if TYPE_CHECKING:                      # runtime import stays lazy in-body
    import shomescale_relay


def id_to_hex(value) -> Optional[str]:
    """Directory base64 pubkey string -> canonical hex (None on garbage)."""
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw.hex() if len(raw) == 32 else None


def hex_to_id(pub_hex: str) -> str:
    """Canonical hex -> the base64 identity string the relay wire uses."""
    return base64.b64encode(bytes.fromhex(pub_hex)).decode()


class RelayCControlPlane:
    """Pair allocations + capability marks for one coordination server /
    one TLS relay.

    ``authority`` is the relay-side sink with ``register_key(id)``,
    ``unregister_key(id)``, ``allocate(a_id, b_id)``,
    ``challenge_for(alloc)``, ``echo(alloc, id, challenge)`` — a
    colocated ``RelayServer`` satisfies it directly. ``None`` keeps the
    table (tests/dry-runs can reason about allocations) but pushes
    nothing: fail-closed, no pair is ever advertised as relayable.
    """

    def __init__(self, authority=None, state_path: Optional[str] = None):
        self.authority = authority
        self.state_path = state_path
        # pair (sorted hex pubkeys) -> allocation id (relay-side string)
        self._pairs: Dict[Tuple[str, str], str] = {}
        # pub_hex -> {"uuid": str|None, "seen": wall-ts}
        self._capable: Dict[str, Dict[str, object]] = {}
        self._lock = threading.RLock()
        if state_path:
            self._load()

    # -- capability tracking --------------------------------------------------

    def mark_capable(self, pub_hex: str, uuid: Optional[str] = None) -> None:
        """hello heartbeat: this node runs a TLS-relay shim under
        ``pub_hex``. Sticky until an explicit drop (same semantics as the
        option-B marks: stale capability costs only lazy allocations a
        departing node's revoke/prune removes)."""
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

    def _push(self, a_hex: str, b_hex: str) -> Optional[str]:
        """Register both halves, allocate, complete both echoes. Returns
        the allocation id, or None when the relay refused (a key missing
        from the registration table, self-pair, ...).

        Completing both echoes in-process is deliberate: the challenge's
        possession half is already satisfied by the TLS connection's
        admission (module docstring); what the echo state enforces at
        delivery time is the PAIR binding, which is this table's
        authority — and an allocation left pending forever would deadlock
        the rung with no wire frame to complete it."""
        if self.authority is None:
            return None
        ia, ib = hex_to_id(a_hex), hex_to_id(b_hex)
        try:
            self.authority.register_key(ia)
            self.authority.register_key(ib)
            alloc = self.authority.allocate(ia, ib)
            if not alloc:
                return None
            chal = self.authority.challenge_for(alloc)
            if chal is None:
                return None
            if not self.authority.echo(alloc, ia, chal) \
                    or not self.authority.echo(alloc, ib, chal):
                return None
            return str(alloc)
        except Exception:
            return None

    def ensure_allocation(self, pub_a_hex: str,
                          pub_b_hex: str) -> Optional[str]:
        """Return the pair's allocation id, allocating on first sight.
        None when the pair is not eligible (same node, missing
        capability, relay refused)."""
        a = norm_pub_hex(pub_a_hex)
        b = norm_pub_hex(pub_b_hex)
        if a is None or b is None or a == b:
            return None
        key = self._pair_key(a, b)
        with self._lock:
            if not (self.is_capable(a) and self.is_capable(b)):
                return None
            alloc = self._pairs.get(key)
            if alloc is not None:
                return alloc
            alloc = self._push(key[0], key[1])
            if alloc is None:
                # Record NOTHING: a netmap that promises a pair the relay
                # does not honour would advertise a dead rung (same
                # refusal discipline as the option-B grant push).
                return None
            self._pairs[key] = alloc
            self._save()
            return alloc

    def allocation_for_pair(self, pub_a_hex: str,
                            pub_b_hex: str) -> Optional[str]:
        a = norm_pub_hex(pub_a_hex)
        b = norm_pub_hex(pub_b_hex)
        if a is None or b is None:
            return None
        with self._lock:
            return self._pairs.get(self._pair_key(a, b))

    def directory_view(self, my_pub_hex: str) -> Dict[str, str]:
        """{peer_pub_hex: alloc_id} — the allocated pairs involving this
        node (what the get_peers projection marks as ``relay_tls_alloc``)."""
        me = norm_pub_hex(my_pub_hex)
        if me is None:
            return {}
        with self._lock:
            return {key[0] if key[1] == me else key[1]: alloc
                    for key, alloc in self._pairs.items() if me in key}

    # -- relay-facing callbacks --------------------------------------------------

    def admit(self, peer_id, source_ip) -> bool:
        """``RelayServer(verify_client=...)``: live authority check at
        connect time. True only for a well-formed directory key the table
        still marks capable. Revocation (drop_node) unmarks, so a
        reconnect after revoke is refused; the revoke itself already
        closed the live connection via ``unregister_key``."""
        pub_hex = id_to_hex(peer_id)
        if pub_hex is None:
            return False
        return self.is_capable(pub_hex)

    # -- revocation ---------------------------------------------------------------

    def drop_node(self, pub_hex: str) -> int:
        """Drop every allocation involving this pubkey (tearing down the
        relay side: unregister closes live conns) and forget the
        capability mark. Returns the number of allocations dropped."""
        pub_hex = norm_pub_hex(pub_hex) or pub_hex
        dropped = 0
        with self._lock:
            for key in [k for k in self._pairs if pub_hex in k]:
                self._pairs.pop(key)
                if self.authority is not None:
                    try:
                        # unregister_key is the relay's full revoke:
                        # allocation table + live conns + peer state.
                        self.authority.unregister_key(hex_to_id(key[0]))
                        self.authority.unregister_key(hex_to_id(key[1]))
                    except Exception:  # noqa: S110 reason="best-effort dataplane revoke during pair teardown; the directory table is the authority"
                        pass
                dropped += 1
            # Even with no pair left, the identity itself must vanish from
            # the relay's registration table (a key registered by a
            # now-removed pair lingers otherwise).
            if self.authority is not None:
                try:
                    self.authority.unregister_key(hex_to_id(pub_hex))
                except Exception:  # noqa: S110 reason="best-effort dataplane revoke; the directory table is the authority"
                    pass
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
        """GC backstop (mirrors option-B prune): drop everything for node
        keys NOT in ``active_pub_hexes``. Event-driven drops (revoke /
        rotate / logout dispatch) cover the instant paths; this reconciles
        leases that expired silently and out-of-band removals. Callers
        MUST pass the authoritative live set — never an empty set on a
        store error (the server reaper skips the pass). A None argument is
        treated as exactly that case: skip, drop nothing."""
        if active_pub_hexes is None:
            return 0
        active = {norm_pub_hex(p) for p in active_pub_hexes}
        active.discard(None)
        with self._lock:
            stale = set()
            for key in list(self._pairs):
                if key[0] not in active:
                    stale.add(key[0])
                if key[1] not in active:
                    stale.add(key[1])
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
            return {"relay_tls_allocations": len(self._pairs),
                    "capable_nodes": len(self._capable)}

    # -- persistence (allocations only; challenges are never written) ------------

    def _save(self) -> None:
        if not self.state_path:
            return
        data = {"version": 1,
                "pairs": [{"a": k[0], "b": k[1]}
                          for k in self._pairs]}
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp, self.state_path)   # atomic (G7)

    def _load(self) -> None:
        """Reload the PAIR table and re-push fresh allocations. The
        relay-side allocation ids are process-local (``allocate`` mints
        ``a-N`` counters), so ids from a previous lifetime are never
        reused — the reload re-runs the full push and keeps whatever the
        relay honours now. Pairs the relay refuses are dropped from the
        table and lazily re-allocated by the next get_peers decoration."""
        path = self.state_path
        if path is None:
            return
        try:
            with open(path) as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            return
        pairs = []
        with self._lock:
            for rec in data.get("pairs", []):
                try:
                    a = norm_pub_hex(rec["a"])
                    b = norm_pub_hex(rec["b"])
                except (KeyError, ValueError, TypeError):
                    continue
                if a is None or b is None or a == b:
                    continue
                pairs.append(self._pair_key(a, b))
            self._capable = {p: {"uuid": None, "seen": time.time()}
                             for key in pairs for p in key}
        # Re-push OUTSIDE the lock-free path of _push's callers: allocate
        # fresh ids, then record. (Same re-push discipline as option B's
        # _load, adapted to the relay minting its own ids.)
        for key in pairs:
            alloc = self._push(key[0], key[1])
            with self._lock:
                if alloc is not None:
                    self._pairs[key] = alloc
        with self._lock:
            if self._pairs:
                self._save()


def colocated(host: str = "127.0.0.1", port: int = 0,
              tls_cert: Optional[str] = None,
              tls_key: Optional[str] = None,
              server_key: Optional[str] = None,
              cp_state_path: Optional[str] = None,
              ) -> Tuple["shomescale_relay.RelayServer",
                         RelayCControlPlane]:
    """Build a wired pair for in-process deployments and tests: the
    relay's ``verify_client`` consults the control plane, the control
    plane's ``authority`` is the relay itself. The caller starts the
    relay (``relay.start()``) when it wants the socket live.

    The framed relay keeps NO persistent state of its own (allocations
    live here, connections are ephemeral), so the only state file is
    ``cp_state_path`` — the DIRECTORY-side pair table (mirrors the
    option-B ``cp_state_path``): on reload it re-pushes fresh
    allocations to a relay that restarted empty, so the tier comes back
    without waiting for every pair to re-negotiate a hello.
    """
    import shomescale_relay as relay
    holder: dict = {}

    def _admit(peer_id, source_ip) -> bool:
        cp = holder.get("cp")
        return cp.admit(peer_id, source_ip) if cp is not None else False

    server = relay.RelayServer(host=host, port=port, tls_cert=tls_cert,
                               tls_key=tls_key, server_key=server_key,
                               verify_client=_admit)
    cp = RelayCControlPlane(authority=server, state_path=cp_state_path)
    holder["cp"] = cp
    return server, cp
