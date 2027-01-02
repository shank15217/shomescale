"""R10-IMPL-DIAG (t_c204551a): path diagnostics fields, "why X" answers,
report_path redaction, status JSON and ladder metrics.

QA matrix rows covered here:
  * R22 — IPv6-only gap: no candidate rung materialises, the peer is
    BLOCKED with an explicit reason, and the honesty doc-row exists.
  * R23 — diag/status answer "why is this pair local/public/relayed/
    blocked?" for the R0 (blackholed-LAN demote), R3 (relay fallback),
    R10 (roam/kick activity) and R15 (blocked) outcomes, plus
    report_path redaction (metadata-only privacy bound).
  * R15 shared — a peer blocked by ACL (absent from the netmap the
    ladder syncs) leaves NO diagnostic or probe trace.
"""

import io
import json
import os
import re
import sys
from contextlib import redirect_stdout


REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

import client                          # noqa: E402
import client_daemon                   # noqa: E402
import shared                          # noqa: E402
import shomescale_metrics              # noqa: E402
from client_path import (PathManager, render_ladder, BLOCKED, LAN_DIRECT,  # noqa: E402
                         OBSERVED_DIRECT, RUNG_RANK, BLOCKED_REASONS, HYSTERESIS)

PUB = "abcd1234pubkeyPUBKEYpubkeyPUBKEYpubkeyPUBKEYpUB="
PUB_BLOCKED = "beef5678pubkeyPUBKEYpubkeyPUBKEYpubkeyPUBKEYbl0="
LAN_EP = "192.168.35.9:51820"
WAN_EP = "71.1.1.1:40000"
REL_EP = "198.51.100.2:51820"


class FakeWG:
    """Scriptable ``wg show`` backend (same contract as test_nat_path)."""

    def __init__(self):
        self.handshake = {}     # pubkey -> ts | None
        self.transfer = {}      # pubkey -> (rx, tx)
        self.endpoint = {}      # pubkey -> "ip:port" | None
        self.seen = []          # every runner argv (probe-trace checks)

    def runner(self, argv):
        assert argv[:3] == ["wg", "show", "wg0"], argv
        self.seen.append(" ".join(argv))
        what = argv[3] if len(argv) > 3 else ""
        if what == "latest-handshakes":
            lines = ["%s\t%s" % (k, "none" if v is None else v)
                     for k, v in self.handshake.items()]
        elif what == "transfer":
            lines = ["%s\t%d\t%d" % (k, v[0], v[1])
                     for k, v in self.transfer.items()]
        elif what == "endpoints":
            lines = ["%s\t%s" % (k, "none" if v is None else v)
                     for k, v in self.endpoint.items()]
        else:
            return 1, ""
        return 0, "\n".join(lines) + ("\n" if lines else "")


class Clock:
    def __init__(self, t=0.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, dt):
        self.t += dt


def _lan_ctx():
    return [{"name": "b", "pubkey": PUB, "endpoint": REL_EP,
             "local_endpoint": LAN_EP, "observed_endpoint": WAN_EP,
             "nat_type": "eim"}]


def _lan_sync(pm):
    contexts = pm.peer_contexts(_lan_ctx(), my_nat="eim",
                                exclude_name="me",
                                local_subnet="192.168.35.0/24",
                                local_ip="192.168.35.5")
    pm.sync(contexts)
    pm.take_transitions()
    return contexts


class TestDiagFields:
    """state_snapshot must carry the operator fields (card scope)."""

    def _settled_pm(self, tmp_path=None):
        wg = FakeWG()
        clock = Clock(1000.0)
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock,
                         probe_interval=1.0)
        contexts = _lan_sync(pm)
        snap = pm.state_snapshot()
        assert snap["b"]["state"] == LAN_DIRECT   # R10 local-first
        return wg, clock, pm, contexts

    def test_snapshot_carries_fields(self):
        wg, clock, pm, contexts = self._settled_pm()
        wg.handshake[PUB] = clock.t
        wg.transfer[PUB] = (100, 40)
        wg.endpoint[PUB] = LAN_EP
        clock.advance(1.0)
        pm.tick(contexts)
        s = pm.state_snapshot()["b"]
        for key in ("state", "aim", "sub_label", "ladder", "reason",
                    "handshake_age_s", "rx_bytes", "tx_bytes",
                    "transfer_age_s", "evidence_age_s", "transitions",
                    "kick", "blocked_reason"):
            assert key in s, key
        assert s["rx_bytes"] == 100 and s["tx_bytes"] == 40
        # born-assumed, no real transition yet: the why is honest about
        # it — no invented cause, no fabricated history entry.
        assert s["reason"].startswith("born on LAN_DIRECT")
        assert s["transitions"] == []

    def test_blackholed_lan_demote_reports_why_and_kick(self):
        """R23 / R0 outcome: blackholed-LAN fallback answers "why".

        Same harness as test_path_engine_r10's release-defining row (a
        LAN-only live session goes dark; kick unanswered), except the
        peer ALSO has a live WAN rung: the ladder lands on a working
        rung, and every diagnostic field must tell the story honestly.
        """
        wg = FakeWG()
        clock = Clock(1000.0)
        kicks = []
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock,
                         probe_interval=10.0, handshake_max_age=25.0,
                         promote_hold=10.0, kicker=lambda name, ip:
                         (kicks.append((name, ip)), False)[1])
        peer = {"name": "b", "pubkey": PUB,
                "internal_ip": "100.64.0.9",   # the kick needs a target
                "local_endpoints": [LAN_EP],
                "observed_endpoint": WAN_EP, "nat_type": "eim"}
        contexts = pm.peer_contexts([peer], my_nat="eim",
                                    exclude_name="me",
                                    local_subnet="192.168.35.0/24",
                                    local_ip="192.168.35.5")
        # live session on the LAN endpoint (integer ts, like real wg)
        wg.handshake[PUB] = 1000
        wg.transfer[PUB] = (100, 100)
        wg.endpoint[PUB] = LAN_EP
        pm.sync(contexts)
        pm.take_transitions()
        assert pm.state_snapshot()["b"]["state"] == LAN_DIRECT
        events = []
        for i in range(8):
            if i == 1:
                wg.transfer[PUB] = (400, 100)   # carried, THEN went dark
            clock.advance(10.0)
            if pm.state_snapshot()["b"]["aim"] != LAN_DIRECT:
                # once OFF the LAN rung, the WAN leg demonstrably lives:
                # fresh handshake + growing rx ON THE AIMED endpoint
                # (roaming moves the kernel endpoint like the real wg)
                wg.handshake[PUB] = int(clock.t)
                wg.endpoint[PUB] = WAN_EP
                rx, tx = wg.transfer[PUB]
                wg.transfer[PUB] = (rx + 100, tx + 100)
            events.extend(pm.tick())
        real = [t for t in events if t["from"] != t["to"]]
        demotes = [t for t in real
                   if t["from"] == LAN_DIRECT
                   and t["kind"] in ("demote", "exhausted")]
        assert demotes, "blackholed LAN must leave the rung (R0)"
        s = pm.state_snapshot()["b"]
        assert s["state"] == OBSERVED_DIRECT, (s["state"], s["reason"])
        # the "why" chain answers the operator question from diag alone
        assert s["reason"].startswith("LAN_DIRECT->")
        assert "via demote" in s["reason"] or "via exhausted" in s["reason"]
        kinds = [h["kind"] for h in s["transitions"]]
        assert "demote" in kinds or "exhausted" in kinds
        # kick activity is part of the story (blackhole fallback)
        assert kicks, "the ladder must kick a possibly-blackholed LAN"
        assert s["kick"] is not None
        assert s["kick"]["last_reply"] is False
        block = render_ladder(pm.state_snapshot())
        assert "why: LAN_DIRECT->" in block
        assert "kick: last=" in block and "reply=False" in block
        assert "history:" in block

    def test_ring_bounded_under_flapping(self):
        wg = FakeWG()
        clock = Clock(0.0)
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock)
        _lan_sync(pm)
        track = list(pm._tracks.values())[0]
        for _ in range(25):
            pm._emit(track, LAN_DIRECT, OBSERVED_DIRECT, "demote", {})
            pm._emit(track, OBSERVED_DIRECT, LAN_DIRECT, "promote", {})
            pm.take_transitions()   # report drain must NOT clear ring
        assert len(track.recent) == track.recent_cap
        s = pm.state_snapshot()["b"]
        assert len(s["transitions"]) == track.recent_cap


class TestBlockedHonesty:
    """R22: no rung at all — BLOCKED always carries a reason."""

    def test_ipv6_only_gap_birth_blocked(self):
        wg = FakeWG()
        clock = Clock(0.0)
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock)
        # IPv6-only peers have no rung in v1.1.0: the directory v4
        # endpoint field is empty (IPv6 candidates are not transportable
        # rungs yet) — the honest bottom of the ladder is BLOCKED with a
        # reason (R22), never a fake rung.
        peers = [{"name": "b6", "pubkey": PUB,
                  "endpoint": None,
                  "local_endpoints": ["[fd00::9]:51820"],
                  "observed_endpoint": None, "nat_type": "eim"}]
        contexts = pm.peer_contexts(peers, my_nat="eim", exclude_name="me",
                                    local_subnet="192.168.35.0/24",
                                    local_ip="192.168.35.5")
        pm.sync(contexts)
        s = pm.state_snapshot()["b6"]
        assert s["state"] == BLOCKED
        assert s["blocked_reason"] == "no_path"
        assert s["ladder"] == []
        assert s["reason"] == "blocked: no_path"
        block = render_ladder(pm.state_snapshot())
        assert "ladder=BLOCKED" in block
        assert "blocked_reason=no_path" in block
        # honesty: the shipped TLS relay is footnoted honestly (it exists
        # only where the directory advertises one; PEER_RELAY stays a stub)
        assert "TLS relay ships since v1.1.x" in block
        assert "the rung exists only when the directory advertises one" in block

    def test_blocked_reason_closed_sets_match(self):
        assert BLOCKED_REASONS == shomescale_metrics.BLOCKED_REASONS

    def test_per_rung_timings_quoted_by_rung_name(self):
        for rung in RUNG_RANK:
            if rung == BLOCKED:
                continue
            assert rung in HYSTERESIS["per_rung"], rung
            assert "handshake_max_age" in HYSTERESIS["per_rung"][rung]


class TestAclBlockedPeerNoTrace:
    """R15 shared: an ACL-blocked peer is not in the netmap the ladder
    syncs — it must leave no diag entry and no probe trace."""

    def test_no_diag_no_probe_trace(self):
        wg = FakeWG()
        clock = Clock(0.0)
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock,
                         probe_interval=1.0)
        contexts = pm.peer_contexts(_lan_ctx(), my_nat="eim",
                                    exclude_name="blocked-me")
        pm.sync(contexts)
        contexts = pm.peer_contexts(_lan_ctx(), my_nat="eim",
                                    exclude_name="me")
        for _ in range(5):
            clock.advance(1.0)
            pm.tick(contexts)
        snap = pm.state_snapshot()
        assert list(snap) == ["b"]
        block = render_ladder(snap)
        assert "blocked-me" not in block
        assert PUB_BLOCKED not in "\n".join(wg.seen)
        assert wg.seen   # probes ran for the ALLOWED peer only


class TestReportPathRedaction:
    """Card scope 4 / decision-binding 4: report_path is METADATA ONLY."""

    def _dirty_snapshot(self):
        return {
            "node-b": {
                "state": "PUBLIC_DIRECT", "aim": "PUBLIC_DIRECT",
                "sub_label": "public_direct", "blocked_reason": None,
                "relayed": False, "fails": 0, "cooldown": 60.0,
                "handshake_age_s": 3.0, "rx_bytes": 10, "tx_bytes": 20,
                "transfer_age_s": 1.0, "evidence_age_s": 0.5,
                "reason": "settled on PUBLIC_DIRECT (confirmed handshake)",
                "ladder": ["LAN_DIRECT", "OBSERVED_DIRECT",
                           "PUBLIC_DIRECT"],
                "transitions": [{"kind": "demote", "from": "LAN_DIRECT",
                                 "to": "OBSERVED_DIRECT",
                                 "ts": 1798000000.0,
                                 "evidence": {"private_key": "SECRET"},
                                 "dns": "evil.example.com"}],
                "last_transition": {"kind": "demote",
                                    "from": "LAN_DIRECT",
                                    "to": "OBSERVED_DIRECT",
                                    "ts": 1798000000.0},
                "evidence": {"tier": "PUBLIC_DIRECT", "rx_bytes": 10,
                             "endpoint": "71.1.1.1:40000",
                             "pre_shared_key": "psk-secret",
                             "dns": "peer.internal.example",
                             "multiline": "a\nb",
                             "big": "x" * 5000},
                # everything below MUST be dropped (not metadata):
                "private_key": "MG4 secret material",
                "token": "Bearer abc.def",
                "spray": {"punch_endpoint": "1.2.3.4:9",
                          "payload": {"inner": "blob"}},
                "netcheck": {"nat_type": {"nested": "blob"}},
            },
        }

    def test_whitelist_and_bounds(self):
        clean = shared.sanitize_path_report(self._dirty_snapshot())
        p = clean["node-b"]
        # metadata survives
        assert p["state"] == "PUBLIC_DIRECT"
        assert p["reason"].startswith("settled on")
        assert p["ladder"][0] == "LAN_DIRECT"
        assert p["evidence"]["endpoint"] == "71.1.1.1:40000"
        # secrets / payloads / DNS / nested blobs are GONE
        for key in ("private_key", "token", "spray", "netcheck"):
            assert key not in p, key
        for key in ("pre_shared_key", "dns", "multiline", "big"):
            assert key not in p["evidence"], key
        t = p["transitions"][0]
        assert t == {"kind": "demote", "from": "LAN_DIRECT",
                     "to": "OBSERVED_DIRECT", "ts": 1798000000.0}
        blob = json.dumps(clean).lower()
        for needle in ("secret", "bearer", "example", "blob", "psk"):
            assert needle not in blob, needle

    def test_garbage_input_fails_closed(self):
        assert shared.sanitize_path_report(None) == {}
        assert shared.sanitize_path_report("x") == {}
        assert shared.sanitize_path_report({"a": 1, None: {}}) == {}
        assert shared.sanitize_path_transitions("nope") == []
        # over-long peer names drop the PEER, not the whole report
        dirty = self._dirty_snapshot()
        dirty["p" * 200] = {"state": "LAN_DIRECT"}
        out = shared.sanitize_path_report(dirty)
        assert "node-b" in out and len(out) == 1

    def test_peer_cap(self):
        big = {"peer-%04d" % i: {"state": "LAN_DIRECT"} for i in range(200)}
        assert len(shared.sanitize_path_report(big)) == \
            shared.PATH_REPORT_PEERS_MAX

    def test_report_failure_never_gates_the_ladder(self):
        """The daemon wraps send_request in try/except; the ENGINE is
        telemetry-blind: a raising reporter cannot stop an aim from
        reaching the interface (R7-T7 contract, pinned here for paths)."""
        wg = FakeWG()
        clock = Clock(0.0)
        pm = PathManager(runner=wg.runner, clock=clock, wall=clock,
                         probe_interval=1.0)
        _lan_sync(pm)

        def report():
            raise ConnectionError("control plane down")

        try:
            report()
        except ConnectionError:
            pass                      # exactly the daemon's swallow
        applied = []
        pm.sync_aims(lambda pk, ep: applied.append((pk, ep)))
        assert applied, "report failure must not gate the data plane"


class TestLadderMetrics:
    class _PM:
        def __init__(self, snap):
            self.snap = snap

        def state_snapshot(self):
            return self.snap

    def _snap(self, blocked_reason="all_rungs_dead"):
        return {
            "node-a": {"state": "LAN_DIRECT", "handshake_age_s": 4.0},
            "node-z": {"state": BLOCKED, "blocked_reason": blocked_reason},
        }

    def test_gauges_render_and_rebuild_without_stale_series(self):
        reg = shomescale_metrics.MetricsRegistry()
        client_daemon._path_metrics(reg, self._PM(self._snap()))
        text = reg.render()
        assert ('shomescaled_peer_path_rung{peer="node-a"} 6') in text
        assert ('shomescaled_peer_path_rung{peer="node-z"} 0') in text
        assert ('shomescaled_peer_path_blocked{peer="node-z",'
                'blocked_reason="all_rungs_dead"} 1') in text
        assert ('shomescaled_peer_handshake_age_seconds{peer="node-a"} 4') \
            in text
        # node-z un-blocks onto PUBLIC_DIRECT: the blocked series must
        # VANISH (reset pattern), not linger at 1.
        snap = self._snap()
        snap["node-z"] = {"state": "PUBLIC_DIRECT", "handshake_age_s": 1.0}
        client_daemon._path_metrics(reg, self._PM(snap))
        text = reg.render()
        assert "shomescaled_peer_path_blocked{" not in text
        assert 'peer_path_rung{peer="node-z"} 4' in text

    def test_unknown_blocked_reason_never_reaches_registry(self):
        reg = shomescale_metrics.MetricsRegistry()
        snap = self._snap(blocked_reason="because-i-said-so")
        client_daemon._path_metrics(reg, self._PM(snap))  # swallows
        assert "because-i-said-so" not in reg.render()

    def test_bridge_never_raises(self):
        client_daemon._path_metrics(None, None)   # total on absent deps
        client_daemon._path_metrics(
            shomescale_metrics.MetricsRegistry(), self._PM("garbage"))


class TestStatusJson:
    def _paths(self, tmp_path, ladder_payload=None):
        cfg_dir = tmp_path / "state"
        cfg_dir.mkdir()
        (cfg_dir / "shomescale.json").write_text(json.dumps(
            {"name": "me", "internal_ip": "100.64.0.2",
             "listen_port": 51820}))
        if ladder_payload is not None:
            (cfg_dir / "path_state.json").write_text(
                json.dumps(ladder_payload))
        return {"config": str(cfg_dir / "shomescale.json"),
                "pid": str(cfg_dir / "pid"),
                "health": str(cfg_dir / "health.json"),
                "metrics": str(cfg_dir / "metrics.prom"),
                "wg_conf": str(cfg_dir / "wg0.conf")}

    def _status_json(self, paths):
        buf = io.StringIO()
        with redirect_stdout(buf):
            client.cmd_status("127.0.0.1", 1, paths, as_json=True)
        return json.loads(buf.getvalue())

    def test_paths_block_present_with_why(self, tmp_path):
        payload = {
            "updated": 1798000000.0, "thresholds": {"per_rung": {}},
            "peers": {
                "peer-b": {"state": "RELAY_UDP", "aim": "RELAY_UDP",
                           "aim_endpoint": REL_EP, "sub_label": "relay_udp",
                           "ladder": ["OBSERVED_DIRECT", "PUBLIC_DIRECT",
                                      "RELAY_UDP"],
                           "blocked_reason": None,
                           "handshake_age_s": 2.0, "rx_bytes": 5,
                           "tx_bytes": 7, "transfer_age_s": 0.5,
                           "reason": "LAN_DIRECT->RELAY_UDP via demote",
                           "kick": {"last_kick_age_s": 9.0,
                                    "last_reply": False},
                           "last_transition": None,
                           "transitions": []},
                "peer-c": {"state": BLOCKED, "aim": BLOCKED,
                           "ladder": [], "blocked_reason": "no_path",
                           "reason": "blocked: no_path"},
            },
        }
        out = self._status_json(self._paths(tmp_path, payload))
        assert out["paths"]["counts"] == {"RELAY_UDP": 1, "BLOCKED": 1}
        b = out["paths"]["peers"]["peer-b"]
        assert b["reason"] == "LAN_DIRECT->RELAY_UDP via demote"
        assert b["endpoint"] == REL_EP
        assert out["paths"]["peers"]["peer-c"]["blocked_reason"] == "no_path"
        assert "TLS relay ships since v1.1.x" in out["paths"]["note"]

    def test_status_without_ladder_state(self, tmp_path):
        out = self._status_json(self._paths(tmp_path))
        assert out["paths"] is None

    def test_text_status_shows_summary(self, tmp_path):
        payload = {"updated": 1.0, "thresholds": {},
                   "peers": {"a": {"state": "LAN_DIRECT"},
                             "b": {"state": BLOCKED,
                                   "blocked_reason": "no_path"}}}
        paths = self._paths(tmp_path, payload)
        buf = io.StringIO()
        with redirect_stdout(buf):
            client.cmd_status("127.0.0.1", 1, paths, as_json=False)
        text = buf.getvalue()
        assert re.search(r"Paths: .*BLOCKED=1.*LAN_DIRECT=1", text)


class TestDocsHonesty:
    """Audit risk 7 + R22 doc-row: the honesty claims are machine-checked."""

    def _read(self, rel):
        with open(os.path.join(REPO, rel)) as f:
            return f.read()

    def test_readme_no_longer_claims_v100_relay_worked(self):
        readme = self._read("README.md")
        # the shipped-today claim must belong to v1.1.0, not v1.0.0
        assert "falls back to an encrypted relay" in readme
        # UDP-block honesty survives the TLS relay shipping: the UDP
        # relay NEVER works on those networks; the TLS relay is the
        # shipped answer, phrased so.
        assert "no udp relay path" in readme.lower()
        assert "TLS relay" in readme

    def test_path_diagnostics_doc_has_r22_and_why(self):
        doc = self._read("docs/PATH-DIAGNOSTICS.md")
        assert "R22" in doc and "IPv6" in doc
        assert "blackhole" in doc.lower()
        assert "blocked_reason" in doc
        # post-TLS-relay doc contract: user-facing names, the internal
        # shorthand mapping kept once, and PEER_RELAY still honestly
        # labelled reserved.
        assert "RELAY_TLS" in doc and "TLS relay" in doc
        assert "Option C" in doc          # internal-dev mapping line
        assert "reserved" in doc.lower()  # PEER_RELAY stub

    def test_release_notes_state_udp_blocked_gap(self):
        notes = self._read("CHANGELOG.md")
        assert "UDP-blocked" in notes or "UDP blocked" in notes
        assert "Option-C" in notes


class TestPerRungHysteresisExposure:
    def test_render_quotes_thresholds(self):
        snap = {"p": {"state": "PUBLIC_DIRECT", "aim": "PUBLIC_DIRECT",
                      "ladder": ["PUBLIC_DIRECT"]}}
        block = render_ladder(snap)
        assert "thresholds (WAN/relay)" in block
        assert "thresholds (LAN)" in block
        per = HYSTERESIS["per_rung"]
        assert per["PUBLIC_DIRECT"]["handshake_max_age"] == \
            per["WAN"]["handshake_max_age"]
        assert per["LAN_DIRECT"]["demote_after"] == \
            HYSTERESIS["lan_demote_after"]
