"""R6.2 polish (t_2b299d3a): relayb writer per-destination wakeup.

Regression pins for the ~500 ms tail disclosed in the s5b endurance
report (R62-RELAY-QA-REPORT-1.md section 6): the writer waited on one
shared ``threading.Condition`` and the producer issued a single
``notify()``.  With more than one destination queue, a wakeup could be
consumed by another destination's writer (whose own queue is empty, so
it loops back to wait), leaving the packet that *earned* the wakeup
parked until the 0.5 s poll timeout — measured at 1-in-600k in the
endurance main phase, but ~1-in-2 per packet whenever all writers are
idle (which is exactly the sequential-send pattern these pins use).

Fix under test: each ``_DestQueue`` owns its Condition and the producer
notifies *that* queue's Condition, so a wakeup can never be stolen.
"""

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from test_relayb_r62a import _Pair  # shared two-node relay fixture

# Parked-to-poll timeout in the old code; a stolen wakeup lands just past
# this.  Anything under half of it cannot be a poll-timeout park.
POLL_TIMEOUT = 0.5
LATENCY_BUDGET = 0.3


def test_each_destination_queue_has_its_own_condition():
    """Structural pin: no shared server Condition may come back."""
    pair = _Pair()
    try:
        # One packet each way spawns both destination writers.
        pair.exchange(b"\x04\x00\x00\x00warm-a", src="a")
        pair.exchange(b"\x04\x00\x00\x00warm-b", src="b")
        queues = pair.server._queues
        assert len(queues) == 2, queues.keys()
        cvs = [dq.cv for dq in queues.values()]
        assert cvs[0] is not cvs[1], "destination queues share one Condition"
        assert not hasattr(pair.server, "_qcv"), \
            "shared writer Condition must not exist"
    finally:
        pair.teardown()


def test_sequential_packets_never_park_to_the_poll_timeout():
    """Behavioural pin: with both writers idle, each enqueue must wake
    the RIGHT writer.  Old code ~50% of packets waited the full 0.5 s
    poll (a stolen wakeup); 24 sequential packets make that ~2^-24."""
    pair = _Pair()
    try:
        pair.exchange(b"\x04\x00\x00\x00warm-a", src="a")
        pair.exchange(b"\x04\x00\x00\x00warm-b", src="b")
        time.sleep(POLL_TIMEOUT + 0.15)  # both writers back in wait()

        worst = 0.0
        for i in range(24):
            t0 = time.monotonic()
            pair.exchange(b"\x04\x00\x00\x00" + bytes([i]), src="a")
            worst = max(worst, time.monotonic() - t0)
            time.sleep(0.02)  # let the writer drain and return to wait
        assert worst < LATENCY_BUDGET, (
            "worst A->B delivery %.3fs: a wakeup was stolen and the "
            "packet parked to the %.1fs poll timeout" % (worst, POLL_TIMEOUT))
    finally:
        pair.teardown()
