"""R6.2g unit-lane starvation proof (t_1d1e5ad0).

A control-plane thread spins grant()/ungrant() with ZERO sleep while a
receive path serves BIND/ANSWER handshakes plus a data stream. The
assertion set is the starvation detector: every BIND datagram must reach
the server and be answered within STARVE_TIMEOUT, every data frame must
be forwarded with zero silent drops, and no server counter may show a
drop.

Why this is red pre-r62g (ed9c164): one shared RLock guarded the bucket
table, the bind/persistence state, AND synchronous state-file saves
inside grant/ungrant (mkstemp + json + os.replace held INSIDE the lock).
A zero-sleep churn loop parks that lock at ~100% duty, starving the recv
loop — which takes the same lock for every frame in _source_allowed —
long enough that the kernel RX buffer overflows and BIND/ANSWER
datagrams are silently lost (~50% of runs on an Orange Pi,
load-independent; original instrumented repro: server saw 9 BINDs, the
client's 10th never landed). Post-r62g (t_cf2ad5a2): the bucket table
has its own _bucket_lock, and saves run on a debounced single-writer
saver thread, so churn only ever holds the state lock for microseconds
of dict bookkeeping.

Churn runs on VNI_CHURN while handshakes run on VNI_KEEP (never
revoked): an unanswered BIND is therefore starvation, never a grant
window. Loopback UDP only — no netns, no external deps.
"""

import os
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_relayb as rb

PUB_A = b"\x11" * 32
PUB_B = b"\x22" * 32
PUB_C = b"\x33" * 32
PUB_D = b"\x44" * 32
VNI_KEEP = 0x0A0B0C          # never revoked: BINDs must ALWAYS be answered
VNI_CHURN = 0x0D0E0F         # zero-sleep grant/ungrant churn target
_KEEP_B = VNI_KEEP.to_bytes(3, "big")
_CHURN_B = VNI_CHURN.to_bytes(3, "big")

# Starvation detector budget. Healthy loopback round-trip is sub-ms even
# under churn; a silent RX drop NEVER lands, so a timeout here means the
# pre-fix overflow symptom regardless of host load.
STARVE_TIMEOUT = 2.0
ROUNDS = 60
ROUND_GAP = 0.015            # ~1s of sustained exposure window
DATA_INTERVAL = 0.001        # 500pps data-path load (fills the RX queue
                             # during a starved window; r62f repro cadence)


def _bind_then_answer(sock, srv_addr, vni_b, pub, peer, timeout):
    """One handshake round with the starvation budget as the timeout.

    Returns ("ok", reply_ctype, round_trip_s) or ("timeout", phase).
    """
    t0 = time.monotonic()
    sock.sendto(rb._pack_ctrl(rb.BIND, rb._B_BIND.pack(vni_b, pub, peer)),
                srv_addr)
    sock.settimeout(timeout)
    try:
        buf, _ = sock.recvfrom(4096)
    except socket.timeout:
        return ("timeout", "bind", time.monotonic() - t0)
    ctype, body = rb.parse_control_frame(buf)
    if ctype != rb.CHALLENGE:
        return ("ok", ctype, time.monotonic() - t0)
    chal = rb._B_CHALLENGE.unpack(body)[2]
    sock.sendto(rb._pack_ctrl(rb.ANSWER, rb._B_ANSWER.pack(vni_b, pub, chal)),
                srv_addr)
    try:
        buf, _ = sock.recvfrom(4096)
    except socket.timeout:
        return ("timeout", "answer", time.monotonic() - t0)
    return ("ok", rb.parse_control_frame(buf)[0], time.monotonic() - t0)


class _TimedLock:
    """Drop-in context-manager lock wrapper measuring wait/hold time.

    Reentrant (the shared pre-fix lock is an RLock with nested grant ->
    _maybe_save acquires). Only ever released by the holding thread, same
    as the wrapped locks.
    """

    def __init__(self, inner):
        self.inner = inner
        self.ops = 0
        self.sum_wait = 0.0
        self.max_wait = 0.0
        self.holds = []
        self._owner = None
        self._depth = 0
        self._t0 = 0.0

    def __enter__(self):
        ident = threading.get_ident()
        if self._owner == ident:
            self._depth += 1
            return self
        t0 = time.perf_counter()
        self.inner.acquire()
        t1 = time.perf_counter()
        w = t1 - t0
        self.ops += 1
        self.sum_wait += w
        if w > self.max_wait:
            self.max_wait = w
        self._owner = ident
        self._depth = 1
        self._t0 = t1
        return self

    def __exit__(self, *exc):
        ident = threading.get_ident()
        if self._owner == ident and self._depth > 1:
            self._depth -= 1
            return False
        t1 = time.perf_counter()
        self.holds.append(t1 - self._t0)
        self._owner = None
        self._depth = 0
        self.inner.release()
        return False

    def p99_hold(self):
        if not self.holds:
            return 0.0
        h = sorted(self.holds)
        return h[min(len(h) - 1, int(len(h) * 0.99))]


def _install_duty_probes(srv):
    probes = {}
    for attr in ("_lock", "_state_lock", "_bucket_lock"):
        inner = getattr(srv, attr, None)
        if inner is not None:
            probe = _TimedLock(inner)
            setattr(srv, attr, probe)
            probes[attr] = probe
    return probes


class TestZeroSleepChurnStarvation:
    def test_zero_sleep_grant_churn_no_starvation(self, tmp_path):
        state = tmp_path / "relayb.json"
        srv = rb.RelayBServer(port=0, state_path=str(state),
                              rate_pps=1e6, rate_burst=1e6)
        srv.grant(VNI_KEEP, PUB_A, PUB_B)
        srv.grant(VNI_CHURN, PUB_C, PUB_D)
        probes = _install_duty_probes(srv)
        srv.start()
        srv_addr = (srv.host, srv.port)
        stop = threading.Event()
        churn_errs = []
        churn_ops = [0]

        def churn():
            try:
                while not stop.is_set():
                    # ZERO sleep: no pacing, maximum lock duty. The
                    # pre-fix shape holds the shared lock across a full
                    # state-file save on every one of these iterations.
                    srv.ungrant(VNI_CHURN)
                    srv.grant(VNI_CHURN, PUB_C, PUB_D)
                    churn_ops[0] += 2
            except Exception as exc:  # pragma: no cover - failure signal
                churn_errs.append(exc)

        # Bind B first so EVERY A->B data frame must forward (no
        # unknown_dest at startup): zero silent drops is then exact.
        sock_b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock_b.bind(("127.0.0.1", 0))
        phase, ctype, _rt = _bind_then_answer(sock_b, srv_addr, _KEEP_B,
                                              PUB_B, PUB_A, STARVE_TIMEOUT)
        assert phase == "ok", "baseline B handshake timed out"
        assert ctype == rb.ACK
        sock_b.settimeout(0.3)

        data_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        data_sock.bind(("127.0.0.1", 0))
        frame = rb.encode_data_frame(VNI_KEEP, PUB_A, PUB_B, b"d" * 32)
        sent = [0]

        def datapath():
            while not stop.is_set():
                data_sock.sendto(frame, srv_addr)
                sent[0] += 1
                time.sleep(DATA_INTERVAL)

        b_recv = [0]

        def b_drain():
            sock_b.settimeout(0.3)
            try:
                while True:
                    sock_b.recvfrom(4096)
                    b_recv[0] += 1
            except socket.timeout:
                pass  # stop was set; final silence confirms the count

        def b_receiver():
            while not stop.is_set():
                try:
                    sock_b.recvfrom(4096)
                    b_recv[0] += 1
                except socket.timeout:
                    pass

        th_churn = threading.Thread(target=churn, daemon=True)
        th_data = threading.Thread(target=datapath, daemon=True)
        th_recv = threading.Thread(target=b_receiver, daemon=True)
        window_t0 = time.monotonic()
        th_churn.start()
        th_data.start()
        th_recv.start()

        timeouts = []
        non_ack = []
        binds_sent = 1  # B's handshake above
        max_rt = 0.0
        try:
            sock_a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock_a.bind(("127.0.0.1", 0))
            for _ in range(ROUNDS):
                binds_sent += 1
                phase, ctype, rt = _bind_then_answer(sock_a, srv_addr,
                                                     _KEEP_B, PUB_A, PUB_B,
                                                     STARVE_TIMEOUT)
                if phase == "timeout":
                    timeouts.append(ctype)  # phase detail in the message
                    break
                if ctype != rb.ACK:
                    non_ack.append(ctype)
                if rt > max_rt:
                    max_rt = rt
                time.sleep(ROUND_GAP)
            sock_a.close()
        finally:
            stop.set()
            th_churn.join(timeout=2.0)
            th_data.join(timeout=2.0)
            time.sleep(0.05)   # let in-flight forwards land
            b_drain()          # final silence-check drain
            th_recv.join(timeout=1.0)
            data_sock.close()
            sock_b.close()
            srv.stop()

        st = srv.stats()
        window = time.monotonic() - window_t0
        # Lock-duty telemetry (t_cf2ad5a2 design metric): the recv-visible
        # lock must never be held across file I/O, so a hold is only ever
        # dict bookkeeping. Printed for the trend; asserted below.
        duty = {}
        for name, p in probes.items():
            duty[name] = dict(ops=p.ops, p99_hold_ms=round(p.p99_hold() * 1e3, 3),
                              max_hold_ms=round(max(p.holds or [0]) * 1e3, 3),
                              max_wait_ms=round(p.max_wait * 1e3, 3))
        print("\n[r62g duty] window=%.2fs churn_ops=%d duty=%s max_rt_ms=%.1f"
              % (window, churn_ops[0], duty, max_rt * 1e3))

        assert not churn_errs, churn_errs
        # Non-vacuity: the spin must actually have been hot.
        assert churn_ops[0] > 100 * window, "churn spin ran cold"
        # Starvation detector: a lost BIND/ACK datagram never arrives, so
        # it times out at STARVE_TIMEOUT. Zero tolerated.
        assert not timeouts, (
            "%d/%d handshake rounds starved (lost %s); binds_sent=%d "
            "server_binds_seen=%s" % (len(timeouts), ROUNDS, timeouts,
                                      binds_sent, st.get("binds")))
        assert not non_ack, "non-ACK replies: %s" % (non_ack,)
        assert st.get("binds", 0) == binds_sent, (
            "silent RX drop: client sent %d BINDs, server saw %s"
            % (binds_sent, st.get("binds")))
        # Zero silent drops end-to-end on the data path.
        assert st.get("fwd", 0) == sent[0], (st, sent[0])
        assert b_recv[0] == sent[0], "B got %d of %d forwarded frames" % (
            b_recv[0], sent[0])
        for drop in ("queue_drops", "rate_limited", "unknown_dest",
                     "spoofed_vni", "spoofed_header", "ungranted_tuple",
                     "bind_no_grant", "bind_bad_answer", "answer_no_grant",
                     "recv_errors", "save_errors"):
            assert st.get(drop, 0) == 0, (drop, st)
        # Hard duty threshold: the p99 hold of any recv-visible lock must
        # stay inside pure dict bookkeeping (<1ms). Pre-r62g EVERY churn
        # acquisition held across the full mkstemp+json+rename save, so
        # the p99 of the shared lock sat at save cost; max_hold alone is
        # scheduler-perturbed and does not separate.
        for name, p in probes.items():
            assert p.p99_hold() < 0.001, (
                "lock %s p99 hold %.3fms — recv-visible lock holds of "
                "this size mean synchronous file I/O is back inside the "
                "lock the receive path takes per frame: %s"
                % (name, p.p99_hold() * 1e3, duty))
