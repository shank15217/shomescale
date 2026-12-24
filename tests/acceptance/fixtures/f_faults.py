"""F6: fault injector.

* torn_write(): child process appends a payload chunk-by-chunk to a file
  (non-atomic writer, like a crash mid-save); parent SIGKILLs the child once
  the file crosses `kill_at` bytes. Returns observed truncation facts.
* FakeClock(): injectable time_fn — never monkeypatches the runner clock.
* flip_bit(): 1-bit state corruption for cache/chain verifiers.
* State envelope with CRC32 + validate_state(): partial/corrupt files must
  be DETECTED, never silently accepted.
* nft partition lives in f_netns (F1), not here.

All loops here are bounded so `pytest -m chaos` stays < 60 s.
"""

import binascii
import json
import multiprocessing
import os
import signal
import time


class FakeClock:
    def __init__(self, t0=1_000_000.0):
        self.t = float(t0)

    def now(self):
        return self.t

    def advance(self, seconds):
        self.t += float(seconds)
        return self.t


def _child_writer(path, payload, chunk):
    try:
        with open(path, "wb") as f:
            for off in range(0, len(payload), chunk):
                f.write(payload[off:off + chunk])
                f.flush()
                os.fsync(f.fileno())
                time.sleep(0.001)  # pace the writer so mid-write kills land
    except Exception:
        os._exit(9)

def _child_writer_run(path, payload, chunk):
    _child_writer(path, payload, chunk)
    os._exit(0)


def torn_write(path, payload, kill_at, chunk=256, deadline=10.0):
    """Write `payload` via a child, SIGKILL once file size >= kill_at.

    Returns dict(written_at_kill, full_len, killed). If the child somehow
    finished before we could kill it, killed=False and written==full.
    """
    if os.path.exists(path):
        os.unlink(path)
    p = multiprocessing.Process(target=_child_writer_run,
                                args=(path, payload, chunk), daemon=True)
    t0 = time.monotonic()
    p.start()
    killed = False
    written = 0
    while p.is_alive():
        try:
            written = os.path.getsize(path)
        except OSError:
            written = 0
        if written >= kill_at:
            os.kill(p.pid, signal.SIGKILL)
            killed = True
            break
        if time.monotonic() - t0 > deadline:
            p.terminate()
            raise TimeoutError("child writer exceeded %.0fs deadline" % deadline)
        time.sleep(0.0005)
    p.join(timeout=2)
    try:
        written = os.path.getsize(path)
    except OSError:
        written = 0
    return {"written_at_kill": written, "full_len": len(payload), "killed": killed}


def flip_bit(data, index):
    """Return a copy of `data` with bit `index` (0..8*len-1) flipped."""
    b = bytearray(data)
    i, off = divmod(index, 8)
    b[i] ^= 1 << off
    return bytes(b)


def envelope(payload_obj):
    """Canonical state-file envelope: {"payload": obj, "crc32": crc-of-json}."""
    body = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode()
    return json.dumps({"payload": payload_obj,
                       "crc32": binascii.crc32(body)}).encode()


def validate_state(data):
    """True iff envelope is parseable AND its crc32 covers its payload.

    Every torn write or single-bit corruption MUST return False.
    """
    try:
        doc = json.loads(data.decode())
        body = json.dumps(doc["payload"], sort_keys=True,
                          separators=(",", ":")).encode()
        return binascii.crc32(body) == doc["crc32"]
    except Exception:
        return False
