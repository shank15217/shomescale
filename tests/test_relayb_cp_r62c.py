"""R6.2c tests: the server-side relayb_challenge RPC + control plane.

Two layers, mirroring the card's residuals:

1. ``RelayBControlPlane`` unit tests — pair allocation (lazy, capability
   gated, idempotent), the relay's ``grant_lookup`` live recheck, the
   identity-bound ``challenge`` broker and instant revocation, wired to
   a REAL ``RelayBServer`` as authority.

2. Wire tests over ``ServerHarness`` (real ``handle_client`` + real
   wg-keyproof envelopes): capability via hello, ``relay_b_vni``
   projection in get_peers, the ``relayb_challenge`` fetch driving a
   REAL ``ShimB`` bind handshake end-to-end (the possession proof now
   exists on the server, so the RELAY_UDP rung materialises over the
   authenticated channel), every fail-closed error path, and revocation
   via admin revoke.

The wire tests never read the relay's memory to fake success: the
ShimB's challenge_fetcher goes through the authenticated RPC only — the
same call client_relayb.control_channel_challenge makes in production.
"""

import base64
import os
import sys
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import shomescale_auth as auth
import shomescale_relayb as relayb
import shomescale_relayb_cp as cpmod
import server as server_mod
from test_auth import ServerHarness, fake_generate_keypair


def _hex_of_b64(b64pub):
    return base64.b64decode(b64pub).hex()


# ---------------------------------------------------------------------------
# 1 — control plane unit level (real RelayBServer as authority)
# ---------------------------------------------------------------------------

PUB_A = os.urandom(32)
PUB_B = os.urandom(32)
PUB_C = os.urandom(32)


class TestControlPlaneUnits:
    def _cp(self, relay):
        return cpmod.RelayBControlPlane(authority=relay)

    def test_allocation_is_capability_gated_idempotent_and_pushed(self):
        relay = relayb.RelayBServer(port=0)          # socket not needed
        cp = self._cp(relay)
        # not capable yet -> no allocation
        assert cp.ensure_allocation(PUB_A.hex(), PUB_B.hex()) is None
        cp.mark_capable(PUB_A.hex())
        assert cp.ensure_allocation(PUB_A.hex(), PUB_B.hex()) is None
        cp.mark_capable(PUB_B.hex())
        vni = cp.ensure_allocation(PUB_A.hex(), PUB_B.hex())
        assert vni is not None
        assert cp.ensure_allocation(PUB_B.hex(), PUB_A.hex()) == vni  # pair
        alloc = relay.allocation(vni)
        assert alloc is not None and alloc.covers(PUB_A, PUB_B)
        # self-pair and garbage pubs never allocate
        assert cp.ensure_allocation(PUB_A.hex(), PUB_A.hex()) is None
        assert cp.ensure_allocation("nothex", PUB_B.hex()) is None

    def test_grant_lookup_is_the_live_authority(self):
        relay = relayb.RelayBServer(port=0)
        cp = self._cp(relay)
        cp.mark_capable(PUB_A.hex())
        cp.mark_capable(PUB_B.hex())
        vni = cp.ensure_allocation(PUB_A.hex(), PUB_B.hex())
        assert cp.grant_lookup(vni, PUB_A, PUB_B)
        assert cp.grant_lookup(vni, PUB_B, PUB_A)         # pair is unordered
        assert not cp.grant_lookup(vni, PUB_A, PUB_C)     # wrong pair
        assert not cp.grant_lookup(vni + 99, PUB_A, PUB_B)
        cp.drop_node(PUB_A.hex())
        assert not cp.grant_lookup(vni, PUB_A, PUB_B)
        assert relay.allocation(vni) is None              # ungrant reached relay

    def test_challenge_requires_identity_and_pending_bind(self):
        relay = relayb.RelayBServer(port=0)
        cp = self._cp(relay)
        for p in (PUB_A, PUB_B):
            cp.mark_capable(p.hex())
        vni = cp.ensure_allocation(PUB_A.hex(), PUB_B.hex())
        # No BIND has happened: the allocation is real but no challenge
        # is outstanding -> None (RPC answers relayb_no_challenge).
        assert cp.challenge(PUB_A.hex(), vni, PUB_A.hex(), PUB_B.hex()) is None
        # Drive a real bind up to the pending state: raw BIND -> relay
        # issues and stores a challenge in its binding.
        import socket as _s
        probe = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        relay.start()
        try:
            probe.sendto(relayb._pack_ctrl(
                relayb.BIND, relayb._B_BIND.pack(vni.to_bytes(3, "big"),
                                                 PUB_A, PUB_B)),
                (relay.host, relay.port))
            buf, _ = probe.recvfrom(256)
            ctype, body = relayb.parse_control_frame(buf)
            assert ctype == relayb.CHALLENGE
            _v, _m, wire_chal, _life = relayb._B_CHALLENGE.unpack(body)
        finally:
            relay.stop()
            probe.close()
        # The owner gets it through the control plane...
        assert cp.challenge(PUB_A.hex(), vni, PUB_A.hex(), PUB_B.hex()) \
            == wire_chal
        # ...the PEER never can (identity is checked before the table),
        # and no one can fetch across a foreign pair/vni.
        assert cp.challenge(PUB_B.hex(), vni, PUB_A.hex(), PUB_B.hex()) is None
        assert cp.challenge(PUB_A.hex(), vni, PUB_A.hex(), PUB_C.hex()) is None
        assert cp.challenge(PUB_A.hex(), vni + 7, PUB_A.hex(), PUB_B.hex()) \
            is None

    def test_persistence_reloads_and_repushes_grants(self, tmp_path):
        state = str(tmp_path / "cp.json")
        relay = relayb.RelayBServer(port=0, state_path=state + ".relay")
        cp = cpmod.RelayBControlPlane(authority=relay, state_path=state)
        cp.mark_capable(PUB_A.hex())
        cp.mark_capable(PUB_B.hex())
        vni = cp.ensure_allocation(PUB_A.hex(), PUB_B.hex())
        # fresh authority (relay restart with no memory), cp reloads:
        fresh = relayb.RelayBServer(port=0)
        cp2 = cpmod.RelayBControlPlane(authority=fresh, state_path=state)
        assert cp2.pair_for_vni(vni) == cp.pair_for_vni(vni)
        assert cp2.grant_lookup(vni, PUB_A, PUB_B)
        assert fresh.allocation(vni) is not None   # re-pushed on load
        # challenges were never written to the state file
        with open(state) as fh:
            assert "challenge" not in fh.read()

    def test_colocated_helper_wires_grant_lookup_both_ways(self):
        relay, cp = cpmod.colocated()
        cp.mark_capable(PUB_A.hex())
        cp.mark_capable(PUB_B.hex())
        vni = cp.ensure_allocation(PUB_A.hex(), PUB_B.hex())
        assert relay.allocation(vni) is not None
        assert relay.grant_lookup is not None
        assert relay.grant_lookup(vni, PUB_A, PUB_B)
        assert not relay.grant_lookup(vni, PUB_A, PUB_C)


# ---------------------------------------------------------------------------
# 2 — wire level: ServerHarness + real relay + real ShimB
# ---------------------------------------------------------------------------

class TestRelaybChallengeWire:
    def setup_method(self):
        self._patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        self._patcher.start()
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.relay, self.cp = cpmod.colocated()
        self.relay.start()
        server_mod.set_relayb_control_plane(self.cp)
        self.admin_id, self.secret = self.srv.admins.create(
            "revoke-op", [auth.SCOPE_KEYS_REVOKE])

    def teardown_method(self):
        server_mod.set_relayb_control_plane(None)
        try:
            self.relay.stop()
        except Exception:
            pass
        self.srv.stop()
        self._patcher.stop()

    # -- helpers ---------------------------------------------------------
    def _node(self, name):
        resp = self.srv.register(name)
        assert resp["status"] == "ok"
        uid, priv = resp["uuid"], resp["privkey"]
        hello = {"action": "hello", "port": 51820, "relay_b": True}
        assert self.srv.peer(dict(hello), uid, priv)["status"] == "ok"
        pub_b64 = self.srv.store.keys.get_keypair(uid)[1]
        return uid, priv, pub_b64

    def _fetch_over_rpc(self, uid, priv):
        """The production fetcher path: control_channel_challenge-shaped
        request over the authenticated peer envelope, nothing else."""
        def fetch(vni, my, peer):
            resp = self.srv.peer({
                "action": "relayb_challenge", "vni": vni,
                "my_pub": my.hex(), "peer_pub": peer.hex()}, uid, priv)
            if resp.get("status") != "ok":
                return None
            return bytes.fromhex(resp["challenge"])
        return fetch

    # -- capability + projection ------------------------------------------
    def test_get_peers_projects_vni_only_between_capable_nodes(self):
        ua, pa, ga = self._node("cap-a")
        # c never runs a shim (no relay_b hello)
        resp = self.srv.register("plain-c")
        uc, pc = resp["uuid"], resp["privkey"]
        self.srv.peer({"action": "hello", "port": 51820}, uc, pc)
        peers = self.srv.peer({"action": "get_peers"}, ua, pa)["peers"]
        by_name = {p["name"]: p for p in peers}
        assert "relay_b_vni" not in by_name["plain-c"]

        ub, pb, gb = self._node("cap-b")
        peers = self.srv.peer({"action": "get_peers"}, ua, pa)["peers"]
        by_name = {p["name"]: p for p in peers}
        vni = by_name["cap-b"].get("relay_b_vni")
        assert vni is not None
        # the grant reached the relay, and the pair is exactly A<->B
        assert self.relay.allocation(vni).covers(
            base64.b64decode(ga), base64.b64decode(gb))
        # B's own view carries the same vni for A
        peers_b = self.srv.peer({"action": "get_peers"}, ub, pb)["peers"]
        assert {p["name"]: p for p in peers_b}["cap-a"]["relay_b_vni"] == vni
        # plain-c's view: it is not capable, so no field for anyone
        peers_c = self.srv.peer({"action": "get_peers"}, uc, pc)["peers"]
        assert all("relay_b_vni" not in p for p in peers_c)

    def test_bind_handshake_completes_over_the_authenticated_rpc(self):
        ua, pa, ga = self._node("wire-a")
        ub, pb, gb = self._node("wire-b")
        vni = {p["name"]: p for p in
               self.srv.peer({"action": "get_peers"}, ua, pa)["peers"]
               }["wire-b"]["relay_b_vni"]
        raw_a, raw_b = base64.b64decode(ga), base64.b64decode(gb)
        shim = relayb.ShimB((self.relay.host, self.relay.port), raw_a,
                            self._fetch_over_rpc(ua, pa),
                            local_wg_port=40199)
        try:
            shim.add_peer(raw_b, vni)
            assert shim.bind_peer(raw_b, timeout=5.0), \
                "bind must succeed now that the server serves the RPC"
            view = self.relay.binding_view(vni, raw_a)
            assert view and view["state"] == "active"
            assert shim.stats().get("challenges", 0) >= 1
        finally:
            shim.close()

    # -- fail-closed matrix -------------------------------------------------
    def test_unknown_vni_or_wrong_pair_is_no_grant(self):
        ua, pa, ga = self._node("neg-a")
        ub, pb, gb = self._node("neg-b")
        peers = {p["name"]: p for p in
                 self.srv.peer({"action": "get_peers"}, ua, pa)["peers"]}
        vni = peers["neg-b"]["relay_b_vni"]
        r = self.srv.peer({"action": "relayb_challenge", "vni": vni + 500,
                           "my_pub": _hex_of_b64(ga),
                           "peer_pub": _hex_of_b64(gb)}, ua, pa)
        assert r["status"] == "error" and r["code"] == "relayb_no_grant"
        pub_c = base64.b64encode(os.urandom(32)).decode()
        r = self.srv.peer({"action": "relayb_challenge", "vni": vni,
                           "my_pub": _hex_of_b64(ga),
                           "peer_pub": _hex_of_b64(pub_c)}, ua, pa)
        assert r["code"] == "relayb_no_grant"

    def test_claimed_identity_never_beats_the_authenticated_key(self):
        ua, pa, ga = self._node("id-a")
        ub, pb, gb = self._node("id-b")
        vni = {p["name"]: p for p in
               self.srv.peer({"action": "get_peers"}, ua, pa)["peers"]
               }["id-b"]["relay_b_vni"]
        # A authenticated, but CLAIMS to be B (perfectly valid hex):
        r = self.srv.peer({"action": "relayb_challenge", "vni": vni,
                           "my_pub": _hex_of_b64(gb),
                           "peer_pub": _hex_of_b64(ga)}, ua, pa)
        assert r["status"] == "error"
        assert r["code"] == "relayb_identity_mismatch"
        # malformed params are generic bad_request, reflected nothing
        r = self.srv.peer({"action": "relayb_challenge", "vni": "1",
                           "my_pub": _hex_of_b64(ga),
                           "peer_pub": _hex_of_b64(gb)}, ua, pa)
        assert r["code"] == "bad_request"
        r = self.srv.peer({"action": "relayb_challenge", "vni": vni,
                           "my_pub": "zz" * 32,
                           "peer_pub": _hex_of_b64(gb)}, ua, pa)
        assert r["code"] == "bad_request"

    def test_unauthenticated_fetch_is_refused_by_the_envelope_gate(self):
        r = self.srv.raw({"action": "relayb_challenge", "vni": 1,
                          "my_pub": "aa" * 32, "peer_pub": "bb" * 32})
        assert r["status"] == "error"
        assert r.get("code") in ("auth_required", "auth_failed", "bad_request")

    def test_no_control_plane_means_relayb_disabled_and_no_vnis(self):
        server_mod.set_relayb_control_plane(None)
        try:
            resp = self.srv.register("off-a")
            ua, pa = resp["uuid"], resp["privkey"]
            self.srv.peer({"action": "hello", "port": 51820,
                           "relay_b": True}, ua, pa)
            r = self.srv.peer({"action": "relayb_challenge", "vni": 1,
                               "my_pub": "aa" * 32,
                               "peer_pub": "bb" * 32}, ua, pa)
            assert r["status"] == "error" and r["code"] == "relayb_disabled"
        finally:
            server_mod.set_relayb_control_plane(self.cp)

    def test_no_pending_bind_yields_no_challenge(self):
        ua, pa, ga = self._node("pc-a")
        ub, pb, gb = self._node("pc-b")
        vni = {p["name"]: p for p in
               self.srv.peer({"action": "get_peers"}, ua, pa)["peers"]
               }["pc-b"]["relay_b_vni"]
        r = self.srv.peer({"action": "relayb_challenge", "vni": vni,
                           "my_pub": _hex_of_b64(ga),
                           "peer_pub": _hex_of_b64(gb)}, ua, pa)
        assert r["status"] == "error" and r["code"] == "relayb_no_challenge"

    # -- revocation ------------------------------------------------------------
    def test_admin_revoke_drops_allocations_both_sides(self):
        ua, pa, ga = self._node("rv-a")
        ub, pb, gb = self._node("rv-b")
        vni = {p["name"]: p for p in
               self.srv.peer({"action": "get_peers"}, ua, pa)["peers"]
               }["rv-b"]["relay_b_vni"]
        assert self.relay.allocation(vni) is not None
        r = self.srv.admin({"action": "revoke", "peer": "rv-a"},
                           self.admin_id, self.secret)
        assert r.get("status") in ("ok", "success", True) or "uuid" in r
        assert self.relay.allocation(vni) is None
        assert self.cp.pair_for_vni(vni) is None
        # B's next netmap: A is gone entirely (revoked peers vanish), so
        # no stale vni can linger; the relay's next BIND would ERR_REVOKED.
        peers_b = self.srv.peer({"action": "get_peers"}, ub, pb)["peers"]
        assert all(p["name"] != "rv-a" for p in peers_b)
