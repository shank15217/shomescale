"""R6.2 residual (t_c93ed488) — client ControlChannel challenge RE-ARM.

The server's BIND path is idempotent-armed: every BIND hands out a FRESH
challenge, and a client whose CHALLENGE/ANSWER/ACK got lost must recover
by re-arming (re-BIND / re-fetch / re-ANSWER) instead of timing out on a
stale challenge or — worse — reading a re-posted CHALLENGE's wake of the
shared event as a successful ACK.

Rows:
  (a) lost CHALLENGE/ACK -> timeout -> challenge re-armed -> bind
      succeeds on the retry (fresh fetch, fresh ANSWER);
  (b) server re-posts the CHALLENGE while the client waits for the ACK
      -> client re-arms, re-answers with the freshly fetched challenge
      -> server accepts (and the wake is NOT a false-positive ACK);
  (c) permanently dead/refusing peer -> bounded retries, fail fast;
  (d) terminal ERR (NO_GRANT/REVOKED) -> no retry storm;
  (e) BAD_ANSWER loop -> bounded, terminates False.

A scripted fake relay speaks the control protocol directly (the real
RelayBServer cannot lose frames on demand), and the fetcher reads the
relay's CURRENTLY HELD challenge — exactly the production possession
proof (fetch over the authenticated channel, never echo the wire copy),
so a stale re-answer is detectable.
"""

import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_relayb as rb

MY = b"\xaa" * 32
PEER = b"\xbb" * 32
VNI = 0x010203


class FakeRelay:
    """Scripted option-B control endpoint (loopback UDP).

    Behaviour knobs:
      drop_first_challenge : ignore the first BIND entirely
      lose_first_answer    : first ANSWER is treated as lost, then the
                             HELD challenge is re-posted (ACK re-POST)
      answer_mode          : "match" (ACK on correct answer),
                             "bad_answer" (always ERR_BAD_ANSWER),
                             "no_grant" (always ERR_NO_GRANT)
      silent               : never reply to anything (dead peer)
    """

    def __init__(self, drop_first_challenge=0, lose_first_answer=False,
                 answer_mode="match", silent=False):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.addr = self.sock.getsockname()
        self.drop_first_challenge = drop_first_challenge
        self.lose_first_answer = lose_first_answer
        self.answer_mode = answer_mode
        self.silent = silent
        self.held = None                 # challenge the 'control plane' holds
        self.binds = []                  # BIND frames seen
        self.answers = []                # ANSWER challenge bytes, in order
        self.active = False              # a correct ANSWER was accepted
        self._lock = threading.Lock()
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    # -- control-plane fetch side (the shim's challenge_fetcher) ------------
    def fetch(self, vni, my, peer):
        with self._lock:
            return self.held

    def _send(self, ctype, body, addr):
        self.sock.sendto(rb._pack_ctrl(ctype, body), addr)

    def _loop(self):
        while self._running:
            try:
                buf, addr = self.sock.recvfrom(256)
            except OSError:
                return
            try:
                ctype, body = rb.parse_control_frame(buf)
            except rb.HeaderError:
                continue
            if ctype == rb.BIND:
                with self._lock:
                    self.binds.append(buf)
                    n = len(self.binds)
                if self.silent:
                    continue                       # dead peer: no verdict
                if n <= self.drop_first_challenge:
                    continue                       # datagram 'lost'
                self.held = os.urandom(16)         # BIND re-arms the server
                self._send(rb.CHALLENGE,
                           rb._B_CHALLENGE.pack(VNI.to_bytes(3, "big"), MY,
                                                self.held, 30), addr)
            elif ctype == rb.ANSWER:
                _v, _m, chal = rb._B_ANSWER.unpack(body)
                with self._lock:
                    self.answers.append(chal)
                    if self.lose_first_answer and len(self.answers) == 1:
                        # 'lost': no verdict, then re-post the held CHALLENGE
                        self._send(rb.CHALLENGE, rb._B_CHALLENGE.pack(
                            VNI.to_bytes(3, "big"), MY, self.held, 30), addr)
                        continue
                    if self.answer_mode == "no_grant":
                        self._send(rb.ERR, rb._B_ERR.pack(
                            VNI.to_bytes(3, "big"), MY, rb.ERR_NO_GRANT),
                            addr)
                        continue
                    if self.answer_mode == "bad_answer":
                        self._send(rb.ERR, rb._B_ERR.pack(
                            VNI.to_bytes(3, "big"), MY, rb.ERR_BAD_ANSWER),
                            addr)
                        continue
                    if self.held is not None and chal == self.held:
                        self.active = True
                        self._send(rb.ACK, rb._B_ACK.pack(
                            VNI.to_bytes(3, "big"), MY, 300), addr)
                    else:
                        self._send(rb.ERR, rb._B_ERR.pack(
                            VNI.to_bytes(3, "big"), MY, rb.ERR_BAD_ANSWER),
                            addr)

    def close(self):
        self._running = False
        try:
            self.sock.close()
        except OSError:
            pass


def _shim(relay):
    sh = rb.ShimB(relay.addr, MY, relay.fetch, local_wg_port=12345,
                  bind_host="127.0.0.1")
    sh.add_peer(PEER, VNI)
    return sh


class TestReArmOnTimeout:
    """(a) lost CHALLENGE -> timeout -> re-armed BIND -> success."""

    def test_lost_challenge_rebinds_and_binds(self):
        relay = FakeRelay(drop_first_challenge=1)
        sh = _shim(relay)
        try:
            assert sh.bind_peer(PEER, timeout=0.5) is True
            assert len(relay.binds) == 2          # original + one re-arm
            assert relay.active is True
            assert sh.peer_state(PEER) == "bound"
            assert sh.stats().get("bind_rearms") == 1
            # the ANSWER echoed the challenge held AFTER the re-arm, never
            # a stale copy: exactly one ANSWER, matching the held value.
            assert relay.answers == [relay.held]
        finally:
            sh.close()
            relay.close()

    def test_lost_answer_rebinds_and_binds(self):
        # ANSWER 'lost' with no re-post (server never saw it): the ACK-wait
        # times out -> caller re-arms with a fresh BIND -> fresh challenge
        # -> fresh fetch -> ACK.
        class NoAckOnce(FakeRelay):
            def _loop(self):
                while self._running:
                    try:
                        buf, addr = self.sock.recvfrom(256)
                    except OSError:
                        return
                    try:
                        ctype, body = rb.parse_control_frame(buf)
                    except rb.HeaderError:
                        continue
                    if ctype == rb.BIND:
                        with self._lock:
                            self.binds.append(buf)
                        self.held = os.urandom(16)
                        self._send(rb.CHALLENGE, rb._B_CHALLENGE.pack(
                            VNI.to_bytes(3, "big"), MY, self.held, 30), addr)
                    elif ctype == rb.ANSWER:
                        _v, _m, chal = rb._B_ANSWER.unpack(body)
                        with self._lock:
                            self.answers.append(chal)
                            if len(self.answers) == 1:
                                continue         # ANSWER lost, no verdict
                            if self.held == chal:
                                self.active = True
                                self._send(rb.ACK, rb._B_ACK.pack(
                                    VNI.to_bytes(3, "big"), MY, 300), addr)
        relay = NoAckOnce()
        sh = _shim(relay)
        try:
            assert sh.bind_peer(PEER, timeout=0.5) is True
            assert len(relay.binds) == 2
            assert relay.active is True
            assert sh.stats().get("bind_rearms") == 1
        finally:
            sh.close()
            relay.close()


class TestReArmOnAckRePost:
    """(b) CHALLENGE re-posted while waiting for ACK -> re-arm -> accepted."""

    def test_repost_re_answers_and_binds(self):
        relay = FakeRelay(lose_first_answer=True)
        sh = _shim(relay)
        try:
            assert sh.bind_peer(PEER, timeout=1.0) is True
            # two ANSWERs: the 'lost' one and the re-armed one...
            assert len(relay.answers) == 2
            # ...and the SECOND one is the freshly held challenge, proving
            # the client re-FETCHED instead of echoing the first copy.
            assert relay.answers[1] == relay.held
            assert relay.active is True
            assert sh.peer_state(PEER) == "bound"
            assert sh.stats().get("challenge_reposts") == 1
            # no false-positive: success required the real ACK (active=True)
        finally:
            sh.close()
            relay.close()

    def test_repost_is_not_a_false_ack(self):
        # Server re-posts but NEVER accepts (answer_mode bad_answer after
        # the re-post): the wake must not be read as success.
        relay = FakeRelay(lose_first_answer=True, answer_mode="bad_answer")
        # lose_first_answer only fires on answers[0]; later ANSWERs hit
        # bad_answer. With re-post -> re-answer -> ERR_BAD_ANSWER, the
        # bounded in-phase loop must end False, state not bound.
        sh = _shim(relay)
        try:
            assert sh.bind_peer(PEER, timeout=0.4, max_rearms=1) is False
            assert relay.active is False
            assert sh.peer_state(PEER) != "bound"
        finally:
            sh.close()
            relay.close()


class TestBoundedRetries:
    """(c)+(d) dead/refused peers fail fast and bounded."""

    def test_dead_peer_terminates_with_budget(self):
        relay = FakeRelay(silent=True)
        sh = _shim(relay)
        try:
            t0 = time.monotonic()
            # deadline well past the 3-wait ladder: this row pins the
            # REARM COUNT bound (exactly 3 BINDs); the wall-clock bound
            # is pinned separately in TestBindDeadline (t_c21d5611).
            assert sh.bind_peer(PEER, timeout=0.3, max_rearms=2,
                                deadline=10.0) is False
            dt = time.monotonic() - t0
            # exactly 1 initial + 2 re-arms -> exactly 3 BINDs (frame
            # proof of the bound; wall time is only a runaway guard).
            assert len(relay.binds) == 3
            assert dt < 10.0
            assert sh.stats().get("bind_rearms") == 2
            assert sh.stats().get("bind_rearm_exhausted") == 1
        finally:
            sh.close()
            relay.close()

    def test_zero_budget_is_single_shot(self):
        relay = FakeRelay(silent=True)
        sh = _shim(relay)
        try:
            assert sh.bind_peer(PEER, timeout=0.3, max_rearms=0,
                                deadline=10.0) is False
            assert len(relay.binds) == 1          # single shot, no re-arm
            assert sh.stats().get("bind_rearms") in (None, 0)
            assert sh.stats().get("bind_rearm_exhausted") == 1
        finally:
            sh.close()
            relay.close()

    def test_terminal_err_no_retry_storm(self):
        relay = FakeRelay(answer_mode="no_grant")   # BIND ok, ANSWER->ERR?
        # NO_GRANT must come on the BIND phase to be terminal pre-answer;
        # emulate it on the ANSWER phase too: both must end False at once.
        sh = _shim(relay)
        try:
            t0 = time.monotonic()
            assert sh.bind_peer(PEER, timeout=0.5, max_rearms=5) is False
            # no-retry-storm is proven by FRAMES, not wall time (a loaded
            # Pi can stall a thread past any wall bound): terminal ERR must
            # cost exactly one BIND and one ANSWER.
            assert len(relay.binds) == 1
            assert len(relay.answers) == 1
            assert time.monotonic() - t0 < 5.0    # one handshake, no loop
            assert relay.active is False
            assert sh.peer_state(PEER) == "refused"
            assert sh.stats().get("bind_rearms") in (None, 0)
        finally:
            sh.close()
            relay.close()

    def test_bad_answer_loop_terminates(self):
        relay = FakeRelay(answer_mode="bad_answer")
        sh = _shim(relay)
        try:
            t0 = time.monotonic()
            assert sh.bind_peer(PEER, timeout=0.3, max_rearms=1) is False
            assert time.monotonic() - t0 < 4.0
            # in-phase capped at max_rearms per pass, outer capped too:
            # answer count must be small and finite.
            assert len(relay.answers) <= (1 + 1) * (1 + 1)
            assert sh.peer_state(PEER) == "refused"
        finally:
            sh.close()
            relay.close()


class TestBindDeadline:
    """(g) Absolute wall-clock bound on bind_peer (fix t_c21d5611).

    The re-arm ladder made a hopeless bind cost (1 + max_rearms) x
    timeout. The netns L2-B row-3 blackhole (UDP to the relay dropped
    both ways: BIND leaves, no CHALLENGE can ever return) turned
    timeout=6.0 into 3 x 6 s = 18 s, past the harness's 15 s shim-report
    window -> 'shim in s62_a never reported'. bind_peer now caps every
    wait to the time left against an absolute deadline; the re-arm
    ladder itself is unchanged for anything that completes in budget.
    """

    def test_blackhole_cut_off_at_deadline(self):
        relay = FakeRelay(silent=True)
        sh = _shim(relay)
        try:
            t0 = time.monotonic()
            assert sh.bind_peer(PEER, timeout=0.5, max_rearms=2,
                                deadline=0.8) is False
            dt = time.monotonic() - t0
            assert dt < 1.0                       # 0.8 s budget + slack
            assert len(relay.binds) < 3           # full ladder NOT run
            assert sh.stats().get("bind_rearm_exhausted") == 1
            assert sh.peer_state(PEER) != "bound"
        finally:
            sh.close()
            relay.close()

    def test_default_deadline_is_timeout_x_factor(self):
        # The regression's exact shape at unit scale: default deadline
        # (no explicit arg) must cut the silent-relay ladder at
        # DEADLINE_FACTOR x timeout, not run 3 full waits.
        relay = FakeRelay(silent=True)
        sh = _shim(relay)
        try:
            t0 = time.monotonic()
            assert sh.bind_peer(PEER, timeout=0.4) is False
            dt = time.monotonic() - t0
            assert dt < 0.4 * rb.DEADLINE_FACTOR + 0.6
            # The wall bound IS the pin (regression cost 3 x timeout =
            # 1.2 s vs this 2 x timeout = 0.8 s cap). A BIND may still
            # go out with a sliver of budget — the wait, not the send,
            # is what gets cut.
            assert 1 <= len(relay.binds) <= 3
        finally:
            sh.close()
            relay.close()

    def test_recovery_within_deadline_keeps_rearm_semantics(self):
        # One lost CHALLENGE, generous deadline: the full re-BIND re-arm
        # still fires and binds — the cap must not cost recovery.
        relay = FakeRelay(drop_first_challenge=1)
        sh = _shim(relay)
        try:
            assert sh.bind_peer(PEER, timeout=0.5, deadline=10.0) is True
            assert len(relay.binds) == 2          # original + one re-arm
            assert sh.stats().get("bind_rearms") == 1
            assert sh.peer_state(PEER) == "bound"
        finally:
            sh.close()
            relay.close()

    def test_partial_wait_gets_remaining_budget(self):
        # deadline between the 1st and 3rd wait: exactly one re-arm gets
        # in (2 BINDs) and the exhaustion counter still fires. Proves the
        # wait is capped to the REMAINING budget, not skipped wholesale.
        relay = FakeRelay(silent=True)
        sh = _shim(relay)
        try:
            t0 = time.monotonic()
            assert sh.bind_peer(PEER, timeout=0.3, max_rearms=2,
                                deadline=0.45) is False
            dt = time.monotonic() - t0
            assert dt < 0.75
            assert len(relay.binds) == 2          # 1 initial + 1 re-arm
            assert sh.stats().get("bind_rearms") == 1
            assert sh.stats().get("bind_rearm_exhausted") == 1
        finally:
            sh.close()
            relay.close()


class TestIntegrationWithRealServer:
    """The re-arm must not break the happy path against the real relay."""

    def test_happy_path_unchanged(self):
        srv = rb.RelayBServer(host="127.0.0.1")
        srv.start()
        a = rb.ShimB((srv.host, srv.port), MY,
                     lambda vni, my, peer: srv.challenge_for(vni, my),
                     local_wg_port=12345, bind_host="127.0.0.1")
        try:
            a.add_peer(PEER, VNI)
            srv.grant(VNI, MY, PEER)
            assert a.bind_peer(PEER, timeout=2.0) is True
            assert a.peer_state(PEER) == "bound"
            assert a.stats().get("bind_rearms") in (None, 0)
        finally:
            a.close()
            srv.stop()


# ---------------------------------------------------------------------------
# (f) Reset-window interleaving (t_b046cd71, review t_cb8769d1 F-A).
#
# _handshake_once resets (st.err, st.repost, st.event) before every wait,
# while _on_ctrl SETS the event plus its verdict flag on each
# CHALLENGE/ERR. A datagram landing between those stores is decided by
# the statement order: clearing the EVENT first leaves it SET while the
# flags are then overwritten, so the wait wakes with NO verdict and the
# ACK path reports True WITHOUT an ACK (the dbbfb42 false positive,
# shrunk from the full ack-wait to a two-store window but not gone).
# Clearing the FLAGS first (the _PeerState.refresh order) makes the
# worst case over-conservative: the wake is consumed but the flags
# survive, and the next wake re-arms.
#
# The interleave is injected deterministically: _TripwireEvent runs the
# probe immediately after clear() returns — the exact instruction window
# a real recv-thread datagram can hit — and the probe feeds frames
# through the REAL _on_ctrl, so the flag/event protocol is exercised
# verbatim. Rows are RED on the old (event-first) order.


class _TripwireEvent(threading.Event):
    """threading.Event whose clear() calls probe(self) right after the
    underlying clear completes."""

    def __init__(self, probe=None):
        super().__init__()
        self.probe = probe

    def clear(self):
        super().clear()
        if self.probe is not None:
            self.probe(self)


def _race_shim():
    """ShimB + peer state on a tripwire event. No sockets are touched by
    the handshake under test: _send_ctrl is stubbed and _fetch_and_answer
    only records the call — these rows pin WHICH verdict the wait sees,
    not the wire."""
    sh = rb.ShimB(("127.0.0.1", 1), MY,
                  lambda vni, my, peer: b"\x00" * 16, local_wg_port=1)
    inj = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    inj.bind(("127.0.0.1", 0))
    st = rb._PeerState(VNI, inj, inj.getsockname()[1])
    st.event = _TripwireEvent()
    with sh._lock:
        sh._peers[PEER] = st
    calls = []

    sh._send_ctrl = lambda *a, **k: None        # type: ignore[assignment]

    def _fake_fetch(st_, peer_, vni_, vni_b_):
        calls.append("fetch")
        return True

    sh._fetch_and_answer = _fake_fetch          # type: ignore[assignment]
    return sh, st, calls


def _err_frame(code):
    return rb._pack_ctrl(rb.ERR, rb._B_ERR.pack(
        VNI.to_bytes(3, "big"), MY, code))


def _challenge_frame(chal=b"\x11" * 16):
    return rb._pack_ctrl(rb.CHALLENGE, rb._B_CHALLENGE.pack(
        VNI.to_bytes(3, "big"), MY, chal, 30))


class TestResetWindowRace:
    def test_real_ack_still_acks_through_the_tripwire(self):
        # Positive control: the fixture DOES report True when the wake is
        # an ACK (event set, no flags), so 'is not True' in the rows
        # below means 'no false positive', not 'harness never succeeds'.
        sh, st, calls = _race_shim()
        fired = []

        def probe(ev):
            if st.wait_phase is None and "c" not in fired:
                fired.append("c")
                sh._on_ctrl(_challenge_frame())
            elif st.wait_phase == "ack" and "a" not in fired:
                fired.append("a")
                ev.set()                        # ACK: the event ONLY
        st.event.probe = probe
        try:
            assert sh._handshake_once(st, PEER, VNI, timeout=2.0,
                                      rebind=True, max_rearms=2) is True
            assert calls.count("fetch") == 1
        finally:
            sh.close()

    def test_terminal_err_in_entry_reset_window_is_not_swallowed(self):
        # ERR_NO_GRANT landing in the ENTRY reset window must be seen by
        # the challenge wait: terminal refusal -> False and NOT one
        # ANSWER sent. Old order: flags wiped after ev.clear(), the wake
        # returns err=None, the refusal is swallowed and we answer a bind
        # the server already refused.
        sh, st, calls = _race_shim()
        fired = []

        def probe(ev):
            if st.wait_phase is None and "e" not in fired:
                fired.append("e")
                sh._on_ctrl(_err_frame(rb.ERR_NO_GRANT))
        st.event.probe = probe
        try:
            res = sh._handshake_once(st, PEER, VNI, timeout=0.3,
                                     rebind=True, max_rearms=2)
            assert res is False
            assert "fetch" not in calls
        finally:
            sh.close()

    def test_terminal_err_in_ack_reset_window_is_not_an_ack(self):
        # The F-A false positive itself: terminal ERR between the reset
        # statements must end the handshake as a refusal — under the old
        # order the ACK wait woke with no verdict and returned True.
        sh, st, calls = _race_shim()
        fired = []

        def probe(ev):
            if st.wait_phase is None and "c" not in fired:
                fired.append("c")
                sh._on_ctrl(_challenge_frame())
            elif st.wait_phase == "ack" and "e" not in fired:
                fired.append("e")
                sh._on_ctrl(_err_frame(rb.ERR_NO_GRANT))
        st.event.probe = probe
        try:
            res = sh._handshake_once(st, PEER, VNI, timeout=0.3,
                                     rebind=True, max_rearms=2)
            assert res is False
            assert res is not True
        finally:
            sh.close()

    def test_reposted_challenge_in_ack_reset_window_rearms_not_acks(self):
        # Re-posted CHALLENGE landing in the ACK-reset window: the wake
        # must be read as a re-post (fresh fetch, bounded), never as an
        # ACK. Old order returned True with the repost flag erased.
        sh, st, calls = _race_shim()
        fired = []

        def probe(ev):
            if st.wait_phase is None and "c" not in fired:
                fired.append("c")
                sh._on_ctrl(_challenge_frame())
            elif st.wait_phase == "ack" and "r" not in fired:
                fired.append("r")
                sh._on_ctrl(_challenge_frame(b"\x22" * 16))
        st.event.probe = probe
        try:
            res = sh._handshake_once(st, PEER, VNI, timeout=0.3,
                                     rebind=True, max_rearms=2)
            assert res is None                  # re-armed, then timed out
            assert res is not True
            assert calls.count("fetch") == 2    # the re-arm re-fetched
            assert sh._counters["challenge_reposts"] == 1
        finally:
            sh.close()
