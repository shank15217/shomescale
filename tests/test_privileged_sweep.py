"""P0-3 privileged-action sweep: every action has exactly one gate.

The single highest-value merge assertion from the security conflict
review: iterate ALL privileged actions
(hello, get_peers, get_keys, rotate_keys, reload_acls, get_status,
revoke, unrevoke) and assert each is denied for anonymous callers,
peer-identity callers (against admin actions), and wrong-scope admin
credentials. Also pins the action->gate enumeration so a future action
added without a gate fails this test, and pins the P0-2 unified revoked
response shape end-to-end.

All requests ride the REAL TCP socket through server.handle_client under
the final shomescale-auth-v1 protocol (wg-keyproof for peers,
admin-hmac for admins). No env-token path exists anymore.
"""

import json
import os
import sys
import unittest
import unittest.mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shared
import shomescale_auth as auth
import server as server_mod
from tests.test_auth import ServerHarness, fake_generate_keypair

PEER_ONLY = ("hello", "get_peers", "get_keys", "report_path", "logout",
             "set_device_prefs",
             # S5a AC5 (t_8cf58e0d): control-plane relay map distribution;
             # both ride the wg-keyproof peer gate (auth.PEER_ACTIONS).
             "get_relay_map", "report_home_region")
# R2.2: `rotate` is peer-gated but needs a signed payload beyond a bare
# uuid, so it rides the DENIAL sweeps (all of them) and the gate
# enumeration, while the bare-payload positive control keeps PEER_ONLY.
# R2.6 lock relay actions are peer-gated like `rotate` (they carry a
# payload beyond a bare uuid, and the relayless harness store answers
# not_supported), so they ride the denial sweeps + gate enumeration but
# NOT the bare-payload positive control.
# R2.8: get_ca/get_policy/ca_issue are likewise peer-gated with extra
# payload needs (CA/auth context), so they join the denial sweeps +
# enumeration only.
# R5.1: sshcert/get_krl are likewise peer-gated with extra payload/context
# needs (CA + policy + signed sshcert message), so they join the denial
# sweeps + enumeration only.
# R6.2c: relayb_challenge is peer-gated (wg-keyproof envelope) and needs a
# payload beyond a bare uuid (int vni + 64-hex pubs), and the relayless
# harness answers relayb_disabled, so it rides the denial sweeps + gate
# enumeration but NOT the bare-payload positive control.
PEER_GATED = PEER_ONLY + ("rotate", "lock_aum_publish", "lock_aum_since",
                          "nodekey_sig_publish", "get_ca", "get_policy",
                          "ca_issue", "sshcert", "get_krl",
                          "relayb_challenge")
ADMIN_ONLY = ("rotate_keys", "reload_acls", "get_status", "revoke", "unrevoke",
              "approve_route", "revoke_route", "list_routes",
              # S3-B exit-node approvals (routes:admin gate, like routes)
              "approve_exit", "revoke_exit", "list_exits",
              # S2b (R1 D10): route-selection policy pair, same routes:admin
              # gate as the other route-admin actions (auth.py ADMIN_ACTIONS).
              "get_route_policy", "set_route_policy",
              # R2.4 enrollment plane (all gated by enroll:manage)
              "keys_create", "keys_list", "keys_revoke",
              "approve", "unapprove", "pending_list", "set_approval",
              # R2.5 lifecycle admin actions (both gated keys:rotate)
              "extend_key", "set_expiry",
              # R5.1 SSH cert revocation (gated keys:revoke)
              "ssh_revoke",
              # P2/P3 DNS policy plane (admin-gated)
              "get_dns_policy", "set_dns_policy", "get_dns_audit",
              # P5 (/api/v1 credential plane): nine ADMIN_ACTIONS gated on
              # api:admin in shomescale_auth.ADMIN_ACTIONS. Declared here so
              # the enumeration pin stays exact and every denial sweep
              # below covers them too.
              "api_token_create", "api_token_list", "api_token_revoke",
              "oauth_client_create", "oauth_client_list",
              "oauth_client_revoke",
              "webhook_add", "webhook_list", "webhook_remove")
ALL_PRIVILEGED = PEER_GATED + ADMIN_ONLY


def _extra(action, uuid):
    """Minimal extra fields each action needs to reach its real logic."""
    if action == "hello":
        return {"port": 51820}
    if action in ("get_keys", "rotate"):
        return {"uuid": uuid}
    if action in ("revoke", "unrevoke", "extend_key", "set_expiry"):
        return {"peer": "someone"}
    if action == "set_device_prefs":
        return {"prefs": {"accept_dns": True}}
    if action == "get_dns_audit":
        return {"limit": 5}
    if action == "report_home_region":
        # S5a: 900 exists and is selectable in the default relay map the
        # base installs (see setUp).
        return {"region_id": 900}
    return {}


class SweepTestBase(unittest.TestCase):
    def setUp(self):
        patcher = unittest.mock.patch(
            "shomescale_rotation.generate_keypair", fake_generate_keypair)
        patcher.start()
        self.addCleanup(patcher.stop)
        env_patcher = unittest.mock.patch.dict(os.environ, {}, clear=False)
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        os.environ.pop(auth.ENROLL_TOKEN_ENV, None)
        self.srv = ServerHarness()
        self.addCleanup(self.srv.stop)
        # S5a AC5: the relay-map peer actions need a map on the control
        # plane for their positive controls (negative sweeps never reach
        # dispatch anyway).
        import shomescale_relaymap as relaymap
        server_mod.set_relay_map(relaymap.default_relay_map())
        self.addCleanup(server_mod.set_relay_map, None)
        # Full-scope admin: positive control only.
        self.ops_id, self.ops_secret = self.srv.admins.create(
            "ops", list(auth.ALL_SCOPES))
        # status:read only: the wrong-scope attacker.
        self.viewer_id, self.viewer_secret = self.srv.admins.create(
            "viewer", [auth.SCOPE_STATUS_READ])
        reg = self.srv.register("alice")
        self.alice_uid, self.alice_priv = reg["uuid"], reg["privkey"]


class TestActionEnumeration(SweepTestBase):
    def test_every_privileged_action_has_exactly_one_gate(self):
        """PEER_ACTIONS ∪ ADMIN_ACTIONS covers exactly the gated actions.

        register is the ONLY unauthenticated action (bootstrap trust
        anchor, optional enroll token). Any new action must be added to
        one of the two gates or this fails. (9 actions since R2.2 added
        the peer-gated `rotate`.)
        """
        gated = set(auth.PEER_ACTIONS) | set(auth.ADMIN_ACTIONS)
        self.assertEqual(gated, set(ALL_PRIVILEGED))
        self.assertFalse(set(auth.PEER_ACTIONS) & set(auth.ADMIN_ACTIONS),
                         "an action must not be gated twice with rival schemes")

    def test_revoke_unrevoke_require_dedicated_keys_revoke_scope(self):
        self.assertEqual(auth.ADMIN_ACTIONS["revoke"], auth.SCOPE_KEYS_REVOKE)
        self.assertEqual(auth.ADMIN_ACTIONS["unrevoke"], auth.SCOPE_KEYS_REVOKE)
        self.assertEqual(auth.ADMIN_ACTIONS["rotate_keys"], auth.SCOPE_KEYS_ROTATE)
        self.assertEqual(auth.ADMIN_ACTIONS["reload_acls"], auth.SCOPE_ACLS_RELOAD)
        self.assertEqual(auth.ADMIN_ACTIONS["get_status"], auth.SCOPE_STATUS_READ)
        # R2.5 lifecycle actions ride the keys:rotate scope.
        self.assertEqual(auth.ADMIN_ACTIONS["extend_key"], auth.SCOPE_KEYS_ROTATE)
        self.assertEqual(auth.ADMIN_ACTIONS["set_expiry"], auth.SCOPE_KEYS_ROTATE)


class TestAnonymousSweep(SweepTestBase):
    def test_all_privileged_actions_denied_anonymously(self):
        for action in ALL_PRIVILEGED:
            resp = self.srv.raw({"action": action,
                                 **_extra(action, self.alice_uid)})
            self.assertEqual(resp.get("status"), "error",
                             f"{action} allowed anonymously: {resp}")
            # No data must leak on the denial path.
            self.assertNotIn("keys", resp)
            self.assertNotIn("peers", resp)
            self.assertNotIn("data", resp)
            self.assertIn(resp.get("code"),
                          ("auth_required", "no_admins", "unknown_peer"),
                          f"{action}: unexpected denial code {resp}")


class TestPeerIdentitySweep(SweepTestBase):
    def test_peer_credential_denied_every_admin_action(self):
        """A valid wg-keyproof peer may NOT use it on any admin action."""
        for action in ADMIN_ONLY:
            resp = self.srv.peer({"action": action, **_extra(action, self.alice_uid)},
                                 self.alice_uid, self.alice_priv)
            self.assertEqual(resp.get("status"), "error",
                             f"peer credential allowed {action}: {resp}")

    def test_peer_actions_positive_control(self):
        """Peer gate accepts real keyproof (so denials above are not vacuous)."""
        for action in PEER_ONLY:
            resp = self.srv.peer({"action": action, **_extra(action, self.alice_uid)},
                                 self.alice_uid, self.alice_priv)
            self.assertEqual(resp.get("status"), "ok",
                             f"peer denied own {action}: {resp}")


class TestWrongScopeAdminSweep(SweepTestBase):
    def test_wrong_scope_admin_denied_every_admin_action_it_lacks(self):
        for action in ADMIN_ONLY:
            if auth.ADMIN_ACTIONS[action] == auth.SCOPE_STATUS_READ:
                continue  # viewer's own scope; positive-tested below
            resp = self.srv.admin({"action": action,
                                   **_extra(action, self.alice_uid)},
                                  self.viewer_id, self.viewer_secret)
            self.assertEqual(resp.get("status"), "error",
                             f"wrong-scope admin allowed {action}: {resp}")
            self.assertEqual(resp.get("code"), "forbidden_scope",
                             f"{action}: expected forbidden_scope, got {resp}")

    def test_admin_credential_denied_every_peer_action(self):
        """An admin-hmac credential (any scope) must not satisfy peer gates."""
        for action in PEER_GATED:
            for ident in ((self.viewer_id, self.viewer_secret),
                          (self.ops_id, self.ops_secret)):
                resp = self.srv.admin({"action": action,
                                       **_extra(action, self.alice_uid)},
                                      *ident)
                self.assertEqual(resp.get("status"), "error",
                                 f"admin credential allowed {action}: {resp}")

    def test_correct_scope_positive_controls(self):
        resp = self.srv.admin({"action": "get_status"},
                              self.viewer_id, self.viewer_secret)
        self.assertEqual(resp.get("status"), "ok")
        for action, extra in (("get_status", {}), ("rotate_keys", {}),
                              ("reload_acls", {}),
                              ("revoke", {"peer": "ghost"}),
                              ("unrevoke", {"peer": "ghost"}),
                              ("get_dns_policy", {}),
                              ("get_dns_audit", {"limit": 5})):
            resp = self.srv.admin({"action": action, **extra},
                                  self.ops_id, self.ops_secret)
            # revoke/unrevoke of an unknown peer legitimately error as
            # "Unknown name or uuid" — the point is the GATE opened.
            self.assertNotEqual(resp.get("code"), "forbidden_scope",
                                f"full-scope ops denied {action}: {resp}")


class TestNoEnvTokenPath(SweepTestBase):
    def test_admin_token_env_var_grants_nothing(self):
        """The removed D-branch SHOMESCALE_ADMIN_TOKEN path stays dead."""
        os.environ["SHOMESCALE_ADMIN_TOKEN"] = "attacker-guesses-nothing"
        self.addCleanup(os.environ.pop, "SHOMESCALE_ADMIN_TOKEN", None)
        for action in ADMIN_ONLY:
            resp = self.srv.raw({"action": action,
                                 "admin_token": "attacker-guesses-nothing",
                                 **_extra(action, self.alice_uid)})
            self.assertEqual(resp.get("status"), "error",
                             f"env/admin_token field granted {action}: {resp}")

    def test_source_contains_no_admin_token_gate(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for fname in ("server.py", "shomescale_auth.py", "shared.py"):
            with open(os.path.join(root, fname)) as f:
                src = f.read()
            # Only comments/docstrings may mention the removed env name.
            for lineno, line in enumerate(src.splitlines(), 1):
                stripped = line.strip()
                if "SHOMESCALE_ADMIN_TOKEN" in stripped and not (
                        stripped.startswith("#")
                        or stripped.startswith('"""')
                        or "REMOVED" in stripped or "removed" in stripped):
                    self.fail(f"{fname}:{lineno} references env admin token: "
                              f"{stripped}")


class TestRevokedShapeSweep(SweepTestBase):
    """P0-2: every wire response a revoked peer can provoke carries the
    unified shape {status:error, code:revoked, revoked:true}."""

    def test_revoked_peer_gets_unified_signal_on_every_peer_action(self):
        victim = self.srv.register("victim")
        vauth = (victim["uuid"], victim["privkey"])
        ok, resp = self.srv.store.revoke_peer("victim")
        self.assertTrue(ok, resp)
        for action in PEER_ONLY:
            resp = self.srv.peer({"action": action,
                                  **_extra(action, victim["uuid"])}, *vauth)
            self.assertEqual(resp.get("status"), "error", (action, resp))
            self.assertEqual(resp.get("code"), "revoked", (action, resp))
            self.assertIs(resp.get("revoked"), True, (action, resp))
            self.assertNotIn("peers", resp)
            self.assertNotIn("keys", resp)

    def test_entries_flag_only_revocation_also_denied_at_auth_gate(self):
        """Half-revoked state (peers.json flag, keystore not flagged)
        must still be denied: the auth gate consults BOTH authorities."""
        victim = self.srv.register("victim")
        with self.srv.store.lock:
            self.srv.store.peers[victim["uuid"]]["revoked"] = True
        resp = self.srv.peer({"action": "get_peers"},
                             victim["uuid"], victim["privkey"])
        self.assertEqual(resp.get("status"), "error", resp)
        self.assertEqual(resp.get("code"), "revoked", resp)
        self.assertIs(resp.get("revoked"), True, resp)

    def test_dispatch_never_serializes_none_peer_list(self):
        """store.get_peers -> None (revoked) must raise AuthError, not leak
        {"status":"ok","peers":null} onto the wire."""
        victim = self.srv.register("victim")
        self.srv.store.revoke_peer("victim")
        ident = {"uuid": victim["uuid"], "grace": False}
        with self.assertRaises(auth.AuthError) as cm:
            server_mod._dispatch_peer("get_peers", {}, ident,
                                      ("127.0.0.1", 1234), self.srv.store)
        self.assertEqual(cm.exception.code, "revoked")


class TestDaemonHeartbeatAuthenticated(SweepTestBase):
    def test_heartbeat_is_keyproof_authenticated(self):
        """The daemon's hello MUST carry peer_auth, else the revoked
        heartbeat check is dead code (server rejects anonymous hello with
        auth_required, which never triggers teardown)."""
        import client_daemon
        client_daemon._stop_requested = False
        config = {"name": "alice", "uuid": self.alice_uid,
                  "internal_ip": "100.64.0.9", "privkey": self.alice_priv,
                  "pubkey": "y", "listen_port": 51820}
        cfg_file = os.path.join(self.srv.tmp.name, "config.json")
        with open(cfg_file, "w") as f:
            json.dump(config, f)

        seen = {}

        def fake_send_request(host, port, req, timeout=10, peer_auth=None,
                              **kw):
            if req["action"] == "hello":
                if "hello" not in seen:
                    seen["hello"] = peer_auth
                    client_daemon._stop_requested = True
                return {"status": "ok"}
            # get_peers: deny without touching WG code paths (loop must
            # survive one iteration on the ok-heartbeat branch).
            return {"status": "error", "msg": "test skip"}

        try:
            with unittest.mock.patch.object(client_daemon, "ensure_wg"), \
                 unittest.mock.patch.object(client_daemon, "setup_dns"), \
                 unittest.mock.patch.object(client_daemon, "get_local_ip",
                                            return_value=None), \
                 unittest.mock.patch.object(client_daemon, "fetch_my_keys",
                                            return_value=None), \
                 unittest.mock.patch.object(client_daemon, "send_request",
                                            fake_send_request), \
                 unittest.mock.patch.object(shared, "HEARTBEAT_INTERVAL", 0):
                client_daemon.run(dict(config), cfg_file, "127.0.0.1",
                                  self.srv.port)
        finally:
            client_daemon._stop_requested = False

        self.assertIn("hello", seen)
        self.assertIsNotNone(seen["hello"],
                             "heartbeat sent without peer_auth: revoked "
                             "heartbeat signal can never fire")
        self.assertEqual(seen["hello"]["uuid"], self.alice_uid)
        self.assertEqual(seen["hello"]["privkey"], self.alice_priv)

    def test_real_wire_heartbeat_marks_online_and_revoke_flips_to_teardown(self):
        """Full-loop smoke: authenticated heartbeat marks peer online; after
        admin revoke the same request returns the unified revoked signal."""
        config = {"name": "wired", "internal_ip": "100.64.0.5",
                  "pubkey": "y", "listen_port": 51820}
        reg = self.srv.register("wired")
        config["uuid"], config["privkey"] = reg["uuid"], reg["privkey"]

        resp = self.srv.peer({"action": "hello", "port": 51820},
                             reg["uuid"], reg["privkey"])
        self.assertEqual(resp.get("status"), "ok", resp)
        self.assertTrue(self.srv.store.get_status()["online"] >= 1)

        r = self.srv.admin({"action": "revoke", "peer": "wired"},
                           self.ops_id, self.ops_secret)
        self.assertEqual(r.get("status"), "ok", r)
        resp = self.srv.peer({"action": "hello", "port": 51820},
                             reg["uuid"], reg["privkey"])
        self.assertIs(resp.get("revoked"), True, resp)
        self.assertEqual(resp.get("code"), "revoked", resp)
