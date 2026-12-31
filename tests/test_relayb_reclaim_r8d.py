"""R8-P1D — relayb out-queue / writer-thread reclaim.

Review finding: ``_queues`` entries lived until process exit; writer threads
parked on ``cv.wait(0.5)`` forever; ungrant removed bindings only, so queued
ciphertext could be delivered after a later re-grant.

Fix contract tested: ungrant and a generation-change grant remove the vni's
out-queues, discard queued frames, and JOIN/retire the writer threads; no
frame enqueued under a revoked generation is delivered after the revoke,
even across a re-grant.
"""
import os
import threading
import time

import shomescale_relayb as rb

VNI = 0x00AB
PUB_A = os.urandom(32)
PUB_B = os.urandom(32)
TUP_B = ("127.0.0.1", 19002)


class StubSock:
    """Writer sink: records sendto(); can hold the first send in flight so
    a backlog exists while the control plane revokes."""

    def __init__(self):
        self.sent = []
        self.lock = threading.Lock()
        self.entered = threading.Event()
        self.gate = threading.Event()
        self.hold = False

    def sendto(self, data, addr):
        if self.hold:
            self.entered.set()
            assert self.gate.wait(timeout=10), "stub sendto released"
            self.hold = False
        with self.lock:
            self.sent.append((data, addr))

    def close(self):
        pass


def _bind_b(server, tup=TUP_B):
    with server._state_lock:
        b = rb.Binding(VNI, PUB_B, PUB_A)
        b.state = "active"
        b.tuple = tup
        b.expires = time.monotonic() + 600
        server._bindings[(VNI, PUB_B)] = b


def _on_data(server, tag):
    server._on_data(rb.encode_data_frame(VNI, PUB_A, PUB_B, tag),
                    ("127.0.0.1", 19001))


def _wait_backlog(server, n, timeout=5.0):
    deadline = time.monotonic() + timeout
    key = (VNI, PUB_B)
    while time.monotonic() < deadline:
        dq = server._queues.get(key)
        if dq is not None and len(dq.q) >= n:
            return dq
        time.sleep(0.02)
    raise AssertionError("backlog of %d frames never formed" % n)


def _relayb_started():
    server = rb.RelayBServer()
    server.start()
    real = server._sock
    stub = StubSock()
    server._sock = stub          # writers now deliver into the stub
    return server, stub, real


class TestUngrantReclaim:

    def test_ungrant_drops_backlog_retires_writer(self):
        server, stub, real = _relayb_started()
        try:
            server.grant(VNI, PUB_A, PUB_B)
            _bind_b(server)
            stub.hold = True
            _on_data(server, b"f1-inflight")
            assert stub.entered.wait(5), "writer never entered sendto"
            for i in range(2, 6):
                _on_data(server, b"f%d-stale" % i)
            dq = _wait_backlog(server, 4)
            old_th = server._writers[(VNI, PUB_B)]
            assert old_th.is_alive()
            assert server.stats()["queues"] >= 1

            # ungrant JOINS the writer, which is parked in sendto — it must
            # complete once the stub is released (join happens off-lock).
            releaser = threading.Timer(0.2, stub.gate.set)
            releaser.start()
            assert server.ungrant(VNI) is True
            releaser.join()

            assert old_th.is_alive() is False, "writer not retired by ungrant"
            assert (VNI, PUB_B) not in server._queues
            assert (VNI, PUB_B) not in server._writers
            assert server.stats()["queues"] == 0
            assert server.stats()["writers"] == 0
            with stub.lock:
                payloads = [d for d, _ in stub.sent]
            assert payloads == [rb.encode_data_frame(VNI, PUB_A, PUB_B,
                                                     b"f1-inflight")], \
                "frames beyond the one in flight leaked past ungrant"
            for i in range(2, 6):
                assert rb.encode_data_frame(VNI, PUB_A, PUB_B,
                                            b"f%d-stale" % i) not in payloads
            # the closed queue object itself was drained, not left holding
            # revoked ciphertext in memory:
            assert len(dq.q) == 0 and dq.closed is True
        finally:
            server.stop()
            real.close()

    def test_no_stale_delivery_after_regrant(self):
        server, stub, real = _relayb_started()
        try:
            server.grant(VNI, PUB_A, PUB_B)
            _bind_b(server)
            stub.hold = True
            _on_data(server, b"gen1-f1")
            assert stub.entered.wait(5)
            _on_data(server, b"gen1-stale")
            _wait_backlog(server, 1)
            releaser = threading.Timer(0.2, stub.gate.set)
            releaser.start()
            server.ungrant(VNI)
            releaser.join()
            # RE-GRANT the same pair (fresh generation): the revoked backlog
            # must not flush into the new session.
            stub.gate.clear()
            server.grant(VNI, PUB_A, PUB_B, generation=2)
            _bind_b(server)
            _on_data(server, b"gen2-fresh")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with stub.lock:
                    if any(b"gen2-fresh" in d for d, _ in stub.sent):
                        break
                time.sleep(0.02)
            with stub.lock:
                payloads = [d for d, _ in stub.sent]
            assert any(b"gen2-fresh" in d for d in payloads), \
                "re-granted pair stopped working"
            assert not any(b"gen1-stale" in d for d in payloads), \
                "revoked-generation ciphertext delivered after re-grant"
        finally:
            server.stop()
            real.close()


class TestGenerationRotationReclaim:

    def test_generation_change_reclaims_queues(self):
        server, stub, real = _relayb_started()
        try:
            server.grant(VNI, PUB_A, PUB_B, generation=1)
            _bind_b(server)
            stub.hold = True
            _on_data(server, b"g1-f1")
            assert stub.entered.wait(5)
            _on_data(server, b"g1-stale")
            _wait_backlog(server, 1)
            old_th = server._writers[(VNI, PUB_B)]
            releaser = threading.Timer(0.2, stub.gate.set)
            releaser.start()
            server.grant(VNI, PUB_A, PUB_B, generation=2)
            releaser.join()
            assert old_th.is_alive() is False, \
                "generation rotation left the old writer alive"
            assert server.stats()["queues"] == 0
            assert server.stats()["writers"] == 0
            with stub.lock:
                payloads = [d for d, _ in stub.sent]
            assert not any(b"g1-stale" in d for d in payloads), \
                "old-generation frame delivered after generation rotation"
            # bindings were cleared too: new traffic needs a fresh bind —
            # re-bind and verify the NEW generation forwards.
            _bind_b(server)
            _on_data(server, b"g2-fresh")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with stub.lock:
                    if any(b"g2-fresh" in d for d, _ in stub.sent):
                        break
                time.sleep(0.02)
            with stub.lock:
                assert any(b"g2-fresh" in d for d, _ in stub.sent)
        finally:
            server.stop()
            real.close()


class TestStopReclaims:

    def test_stop_joins_writers(self):
        server, stub, real = _relayb_started()
        try:
            server.grant(VNI, PUB_A, PUB_B)
            _bind_b(server)
            _on_data(server, b"ok")
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline \
                    and (VNI, PUB_B) not in server._writers:
                time.sleep(0.02)
            th = server._writers.get((VNI, PUB_B))
            assert th is not None
        finally:
            server.stop()
            real.close()
        if th is not None:
            assert not th.is_alive(), "writer outlived stop()"
        assert server.stats()["writers"] == 0
