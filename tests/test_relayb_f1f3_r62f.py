"""R6.2 fix-lane tests (t_db13004e) — review t_15f05ea1 F-1 + F-3.

F-1 (bucket-table DoS): the per-source token-bucket table must be bounded
memory under a rotating/spoofed-source flood — idle-TTL eviction plus a
hard cap with a global-aggregate fallback limiter — and eviction must
apply to pre-grant entries (control-magic packets that never parse).

F-3 (unsynchronized persistence): ANSWER handling persists state; the
snapshot must not race grant/ungrant binding mutations (no swallowed
RuntimeError -> lost ACK), must use a unique mkstemp temp file, and the
state file must land 0600.
"""

import json
import os
import socket
import stat
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import shomescale_relayb as rb

PUB_A = b"\x11" * 32
PUB_B = b"\x22" * 32
VNI = 0x0A0B0C
_VNI_B = VNI.to_bytes(3, "big")
CTRL_PING = b"\x53\x43"  # CTRL magic only: bucket created BEFORE parsing


def _rotating_ip(i: int) -> str:
    return "10.%d.%d.%d" % ((i >> 16) & 0xFF, (i >> 8) & 0xFF, i & 0xFF)


# ---------------------------------------------------------------------------
# F-1: bounded bucket table
# ---------------------------------------------------------------------------

class TestBucketTableBounds:
    def test_rotating_source_flood_bounded_and_global_engages(self):
        # 2-byte CTRL-magic packets from rotating synthetic sources: the
        # control path created a bucket per IP before even parsing.
        cap = 128
        srv = rb.RelayBServer(port=0, rate_pps=50.0, rate_burst=5.0,
                              max_source_buckets=cap,
                              global_rate_pps=50.0, global_burst=20.0)
        try:
            for i in range(4000):
                srv._dispatch(CTRL_PING, (_rotating_ip(i), 40000 + i))
            st = srv.stats()
            assert st["source_buckets"] <= cap, st
            assert st.get("bucket_global", 0) > 0, st  # fallback path used
            assert st.get("rate_limited", 0) > 0, st   # global limiter bit
            # Majority of over-cap traffic was dropped by the aggregate.
            assert st.get("rate_limited", 0) > st["bucket_global"] * 0.5
        finally:
            srv.stop()

    def test_idle_buckets_evicted_pre_grant_entries_too(self):
        srv = rb.RelayBServer(port=0, bucket_idle_ttl=0.05,
                              bucket_sweep_interval=0.0)
        try:
            for i in range(50):
                srv._dispatch(CTRL_PING, ("192.0.2.%d" % i, 5000))
            assert srv.stats()["source_buckets"] == 50
            time.sleep(0.12)
            srv._dispatch(CTRL_PING, ("198.51.100.1", 5000))  # sweep trip
            st = srv.stats()
            assert st["source_buckets"] == 1  # only the trigger's bucket
            assert st.get("bucket_evictions", 0) == 50
        finally:
            srv.stop()

    def test_cap_full_still_serves_bucketed_honest_source(self):
        # Table pinned at capacity by spoofed sources must not starve an
        # honest source that already owns a bucket.
        srv = rb.RelayBServer(port=0, rate_pps=50.0, rate_burst=5.0,
                              max_source_buckets=8)
        srv.grant(VNI, PUB_A, PUB_B)
        try:
            honest = ("203.0.113.7", 9999)
            frame = rb.encode_data_frame(VNI, PUB_A, PUB_B, b"x" * 32)
            # honest source touches first, gets its own bucket
            srv._dispatch(frame, honest)
            for i in range(200):
                srv._dispatch(CTRL_PING, (_rotating_ip(i), 40000))
            st = srv.stats()
            assert st["source_buckets"] <= 8
            before = st.get("rate_limited", 0)
            for _ in range(3):
                srv._dispatch(frame, honest)
            # honest burst (5) is not exhausted at 3 extra packets
            assert srv.stats().get("rate_limited", 0) == before
        finally:
            srv.stop()


# ---------------------------------------------------------------------------
# F-3: persistence synchronization + hygiene
# ---------------------------------------------------------------------------

def _bind_then_answer(sock, srv_addr, pub, peer):
    """One handshake round.

    Returns ("bind_err", ctype) when BIND itself was refused (grant churn
    window — no ANSWER was sent), else ("answered", ctype) with the frame
    type that answered our ANSWER (must be ACK or ERR).
    """
    sock.sendto(rb._pack_ctrl(rb.BIND, rb._B_BIND.pack(_VNI_B, pub, peer)),
                srv_addr)
    buf, _ = sock.recvfrom(4096)
    ctype, body = rb.parse_control_frame(buf)
    if ctype != rb.CHALLENGE:
        return ("bind_err", ctype)
    chal = rb._B_CHALLENGE.unpack(body)[2]
    sock.sendto(rb._pack_ctrl(rb.ANSWER, rb._B_ANSWER.pack(_VNI_B, pub, chal)),
                srv_addr)
    buf, _ = sock.recvfrom(4096)
    return ("answered", rb.parse_control_frame(buf)[0])


class TestPersistenceConcurrency:
    def test_answer_storm_with_grant_churn_all_answered(self, tmp_path):
        # Review F-3 pin: answer storm + concurrent grant/ungrant churn +
        # data-path binding inserts. Before the fix, _save_state iterated
        # _bindings unlocked -> RuntimeError counted as recv_errors and the
        # ACK right after was lost -> bind retry storm.
        state = tmp_path / "relayb.json"
        srv = rb.RelayBServer(port=0, state_path=str(state),
                              rate_pps=1e6, rate_burst=1e6)
        srv.grant(VNI, PUB_A, PUB_B)
        srv.start()
        stop = threading.Event()
        churn_errs = []

        def churn():
            try:
                while not stop.is_set():
                    srv.ungrant(VNI)
                    srv.grant(VNI, PUB_A, PUB_B)
                    # Integration R6.2 (t_c6dbc565): real control-plane
                    # cadence. A zero-sleep spin makes the churn writer hold
                    # the persistence lock ~100% duty (mkstemp+json+rename
                    # under the same lock the recv path takes per-frame in
                    # _source_allowed), starving the receive loop long enough
                    # that the kernel RX buffer overflows and BIND/ANSWER
                    # datagrams are silently lost -> 10s client timeouts
                    # (~50% of runs on a Pi, load-independent; instrumented
                    # repro: server saw 9 BINDs, client's 10th never landed).
                    # The pinned F-3 defect (unlocked save iteration ->
                    # recv_errors / lost ACK) is still exercised every churn.
                    time.sleep(0.001)
            except Exception as exc:  # pragma: no cover - failure signal
                churn_errs.append(exc)

        th_churn = threading.Thread(target=churn, daemon=True)
        th_churn.start()

        data_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        data_sock.bind(("127.0.0.1", 0))
        frame = rb.encode_data_frame(VNI, PUB_A, PUB_B, b"d" * 32)

        def datapath():
            while not stop.is_set():
                data_sock.sendto(frame, (srv.host, srv.port))
                time.sleep(0.002)

        th_data = threading.Thread(target=datapath, daemon=True)
        th_data.start()

        answers = answered = 0
        try:
            cs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            cs.bind(("127.0.0.1", 0))
            cs.settimeout(10.0)  # host may be loaded by sibling lanes
            for _ in range(25):
                phase, ctype = _bind_then_answer(cs, (srv.host, srv.port),
                                                 PUB_A, PUB_B)
                if phase == "bind_err":
                    assert ctype == rb.ERR  # refused at BIND: nothing to answer
                    continue
                answers += 1
                if ctype in (rb.ACK, rb.ERR):
                    answered += 1
            cs.close()
        finally:
            stop.set()
            th_churn.join(timeout=2.0)
            th_data.join(timeout=2.0)
            data_sock.close()
            srv.stop()

        assert not churn_errs, churn_errs
        assert answers > 0
        assert answered == answers, "%d/%d ANSWERs answered" % (answered, answers)
        st = srv.stats()
        assert st.get("recv_errors", 0) == 0, st
        # t_cf2ad5a2: persistence moved to a debounced single-writer saver
        # thread. The F-3 contract the storm test pins is (a) snapshot under
        # the mutators' lock and (b) one save in flight; restoring the
        # pre-F-3 pattern (unsynchronized synchronous saves racing a shared
        # ".tmp") fails here / above — verified 10/10 red at t_cf2ad5a2.
        assert st.get("save_errors", 0) == 0, st

    def test_state_file_mode_and_no_tmp_leftover(self, tmp_path):
        p = tmp_path / "relayb.json"
        srv = rb.RelayBServer(port=0, state_path=str(p))
        srv.grant(VNI, PUB_A, PUB_B)
        srv.stop()
        mode = stat.S_IMODE(os.stat(p).st_mode)
        assert mode == 0o600, oct(mode)
        leftovers = [f for f in os.listdir(tmp_path)
                     if f.startswith("relayb.json.tmp")]
        assert not leftovers
        # Round-trip still works (atomic replace kept content valid).
        srv2 = rb.RelayBServer(port=0, state_path=str(p))
        assert srv2.allocation(VNI) is not None
        srv2.stop()


# ---------------------------------------------------------------------------
# F-3 canary (t_b046cd71, review t_cb8769d1 F-B): pin "snapshot runs
# UNDER _state_lock" directly.
#
# The storm test above catches the FULL pre-F-3 revert, but review proved
# the PARTIAL revert class — removing ONLY `with self._state_lock:` from
# _save_state_locked — stays 10/10 GREEN on CPython: the GIL makes the
# unlocked dict comprehension incidentally atomic and the _state_seq
# guard is dead under the GIL. This row asks the serializer itself, mid
# dump, whether the snapshot thread holds the lock, so the partial
# revert is red too — no timing, no storm, one save.
#
# The card suggested acquire(blocking=False) as the probe; that cannot
# be used literally because _state_lock is an RLock and a same-thread
# non-blocking re-acquire SUCCEEDS while the lock is correctly held (the
# probe would be red on correct code). ``_is_owned()`` is the exact
# "held by this thread" check on both Lock and RLock.
# ---------------------------------------------------------------------------


class TestSnapshotUnderLockCanary:
    def test_snapshot_serializes_while_holding_state_lock(self, tmp_path):
        p = tmp_path / "relayb.json"
        srv = rb.RelayBServer(port=0, state_path=str(p))
        srv.grant(VNI, PUB_A, PUB_B)
        # No start(): no recv/saver threads — the save below runs inline
        # in THIS thread, so the probe's lock view is exactly the
        # snapshot's own view.
        real_dumps = json.dumps
        seen = []

        def spy(obj, *a, **kw):
            if isinstance(obj, dict) and obj.get("version") == 1:
                # This call IS the state snapshot executing inside
                # _save_state_locked: record whether _state_lock is held
                # by this thread right now.
                seen.append(srv._state_lock._is_owned())
            return real_dumps(obj, *a, **kw)

        rb.json.dumps = spy
        try:
            srv._save_state(wait=True)
        finally:
            rb.json.dumps = real_dumps
        assert seen == [True], (
            "state snapshot serialized WITHOUT _state_lock held — this "
            "is the partial-revert class the storm test cannot see "
            "(GIL-masked); restore `with self._state_lock:` in "
            "_save_state_locked")
        assert srv._counters.get("save_errors", 0) == 0
        data = json.loads(p.read_text())
        assert data["allocations"][0]["vni"] == VNI
        srv.stop()
