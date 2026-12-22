"""F6 chaos suite: SIGKILL-mid-write, bit flips, injectable clock.

Matrix constraint: the 100-iteration loops stay < 60 s (asserted below).
"""

import json
import os
import random
import time

import pytest

from tests.acceptance.fixtures import f_faults

pytestmark = [pytest.mark.chaos, pytest.mark.acceptance(id="F6-SELFTEST")]

SEED = 90210  # bounded, reproducible chaos


def test_torn_writes_never_pass_validation(tmp_path):
    """100 SIGKILL-mid-write rounds: every captured file is either
    byte-complete-and-valid, or DETECTED invalid — never silently corrupt."""
    rng = random.Random(SEED)
    t_start = time.monotonic()
    payload_obj = {"peers": {str(i): {"name": "n%d" % i, "ip": "10.80.0.%d" % (i % 250)}
                             for i in range(30)}}
    data = f_faults.envelope(payload_obj)
    torn = intact_or_complete = missed_detection = 0
    for i in range(100):
        path = str(tmp_path / ("state_%d.json" % i))
        kill_at = rng.randint(4, max(5, len(data) - 1))
        res = f_faults.torn_write(path, data, kill_at)
        with open(path, "rb") as f:
            captured = f.read()
        valid = f_faults.validate_state(captured)
        complete = (res["written_at_kill"] == res["full_len"])
        if complete and valid:
            intact_or_complete += 1
        elif valid:
            missed_detection += 1  # truncated bytes yet crc OK -> impossible
        else:
            torn += 1
    elapsed = time.monotonic() - t_start
    assert missed_detection == 0, "partial write passed validation (silent corruption!)"
    assert torn > 50, "chaos must actually have torn most writes, got %d/100" % torn
    assert elapsed < 60, "chaos loop budget blown: %.1fs" % elapsed
    print("\nF6 torn-write: torn+detected=%d complete=%d elapsed=%.2fs" %
          (torn, intact_or_complete, elapsed))


def test_bit_flips_always_detected(tmp_path):
    payload_obj = {"chain": ["a", "b", "c"], "epoch": 7}
    data = f_faults.envelope(payload_obj)
    assert f_faults.validate_state(data)
    nbits = min(len(data) * 8, 100)
    undetected = [i for i in range(nbits)
                  if f_faults.validate_state(f_faults.flip_bit(data, i))]
    assert not undetected, "crc missed bit flips at %s" % undetected[:5]


def test_fake_clock_control():
    c = f_faults.FakeClock(t0=1000.0)
    assert c.now() == 1000.0
    assert c.advance(61) == 1061.0
    # expiry logic driven purely off the fake clock
    expiry = c.now() + 30
    assert c.now() < expiry
    c.advance(31)
    assert c.now() >= expiry


def test_state_roundtrip_json_readable(tmp_path):
    obj = {"peers": {"u1": {"name": "pi-cluster01-wg"}}}
    data = f_faults.envelope(obj)
    assert json.loads(data)["payload"] == obj
    assert f_faults.validate_state(data)
