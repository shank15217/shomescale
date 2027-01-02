"""R11-Q8: clock discipline — monotonic deadlines, wall timestamps only.

R10-AUDIT-CODE §3.8 counted ~200 wall-clock sites driving cadence and
timeout math; a backward NTP step (common on RTC-less Pi boxes) stalls
every wall-driven cadence until wall time catches up, or storms them on a
forward jump. The contract now lives in ``shared.Clock``:
``now()`` (monotonic) for deadlines, ``wall()`` for persisted/wire/log
timestamps.

This file is the enforcement the audit asked for:
* the NTP-backstep behaviour test (a monotonic-driven cadence neither
  stalls nor storms; a wall-driven one provably starves — that is WHY),
* a per-module discipline gate over the four migrated modules
  (client_daemon, client_path, shomescale_relayb, shomescale_portmap).
"""
import pathlib
import re
import time

import client_daemon
import shared

REPO = pathlib.Path(__file__).resolve().parent.parent


class FakeClock:
    """Injectable clock with an explicit step seam (never patch stdlib)."""

    def __init__(self, mono: float = 1000.0, wall: float = 1798000000.0):
        self._mono = mono
        self._wall = wall

    def now(self) -> float:
        return self._mono

    def wall(self) -> float:
        return self._wall

    def tick(self, secs: float) -> None:
        self._mono += secs
        self._wall += secs

    def ntp_step(self, delta: float) -> None:
        """Simulate an NTP adjustment: only wall moves."""
        self._wall += delta


# ------------------------------------------------------------- Clock API

def test_clock_now_is_the_monotonic_reading():
    before = time.monotonic()
    value = shared.CLOCK.now()
    after = time.monotonic()
    assert before <= value <= after


def test_clock_wall_is_the_wallclock_reading():
    before = time.time()
    value = shared.CLOCK.wall()
    after = time.time()
    assert before <= value <= after


def test_clock_never_runs_backwards():
    samples = [shared.CLOCK.now() for _ in range(64)]
    assert samples == sorted(samples)


# --------------------------------------------- NTP-backstep behaviour

def test_ntp_backstep_neither_stalls_nor_storms_monotonic_cadence():
    """A -300 s wall step must not change a monotonic-driven cadence.

    Ticks 1 s for 600 s with a 60 s cadence: exactly 10 reports are owed.
    At t=300 the wall clock steps BACK 300 s. The monotonic-driven cadence
    keeps its schedule to the letter; a wall-driven cadence (what the code
    used to do) starves for minutes — proven in the same loop so the
    regression has a named, visible failure mode.
    """
    clock = FakeClock()
    monotonic_cad = client_daemon._Cadence(60.0)
    wall_cad = client_daemon._Cadence(60.0)
    monotonic_fired = wall_fired = 0

    for _tick in range(600):
        clock.tick(1.0)
        if _tick == 300:
            clock.ntp_step(-300.0)          # the NTP backstep
        if monotonic_cad.due(clock.now()):
            monotonic_fired += 1
            monotonic_cad.mark(clock.now())
        if wall_cad.due(clock.wall()):      # the OLD discipline
            wall_fired += 1
            wall_cad.mark(clock.wall())

    assert monotonic_fired == 10, (
        f"monotonic cadence owed exactly 10 reports in 600 s at 60 s "
        f"interval, fired {monotonic_fired}: a backstep stalled or "
        f"stormed a deadline clock")
    assert wall_fired < monotonic_fired, (
        "control case broken: a wall-driven cadence SHOULD starve under "
        "a -300 s step (that is the defect this card removes)")


def test_ntp_forward_step_does_not_storm_monotonic_cadence():
    clock = FakeClock()
    cad = client_daemon._Cadence(60.0)
    fired = 0
    for _tick in range(600):
        clock.tick(1.0)
        if _tick == 100:
            clock.ntp_step(+3600.0)   # forward storm would fire extras
        if cad.due(clock.now()):
            fired += 1
            cad.mark(clock.now())
    assert fired == 10


def test_wall_timestamps_still_track_the_step():
    """wall() must NOT be monotonic: persisted stamps follow the real
    calendar so cross-host and across-reboot comparisons stay honest."""
    clock = FakeClock()
    before = clock.wall()
    clock.ntp_step(-300.0)
    assert clock.wall() == before - 300.0
    assert clock.now() > 0  # deadline clock untouched


# ------------------------------------------------- module discipline gate

def _no_wall_deadline(name: str):
    src = (REPO / name).read_text()
    assert "time.time()" not in src, (
        f"{name}: time.time() reappeared. Deadlines use "
        "shared.CLOCK.now(); persisted/wire timestamps use "
        "shared.CLOCK.wall() (or the documented relayb wall-bridge "
        "exceptions there, never here).")


def test_client_daemon_is_wall_clock_free():
    _no_wall_deadline("client_daemon.py")


def test_client_path_is_wall_clock_free():
    _no_wall_deadline("client_path.py")


def test_portmap_is_wall_clock_free():
    _no_wall_deadline("shomescale_portmap.py")


def test_client_daemon_deadline_sites_use_the_clock():
    """The migrated deadline variables must be fed by CLOCK.now()."""
    src = (REPO / "client_daemon.py").read_text()
    norm = " ".join(src.split())  # whitespace-insensitive source
    for needle in (
        "last_peer_check = shared.CLOCK.now()",
        "netcheck_cadence.due(shared.CLOCK.now()",
        "netcheck_cadence.mark(shared.CLOCK.now()",
        "snap_cadence.due( shared.CLOCK.now()",
        "snap_cadence.mark(shared.CLOCK.now())",
    ):
        assert needle in norm, f"deadline site no longer clock-fed: {needle}"


# relayb deliberately bridges the two clocks at its persistence seam:
# expires values are SAVED in wall time and rehydrated with a wall-drift
# correction. Those (and the granted_at bookkeeping stamp) are the only
# wall reads allowed there, and each must carry its R11-Q8/WALL marker.
_ALLOWED_RELAYB_WALL = re.compile(r"R11-Q8|WALL|wall_drift")


def test_relayb_wall_reads_are_only_documented_bridges():
    lines = (REPO / "shomescale_relayb.py").read_text().splitlines()
    for i, line in enumerate(lines):
        if "time.time()" not in line:
            continue
        context = "\n".join(lines[max(0, i - 2):i + 1])
        assert _ALLOWED_RELAYB_WALL.search(context), (
            f"shomescale_relayb.py:{i + 1}: undocumented wall-clock read: "
            f"{line.strip()!r} — deadlines use monotonic; only the "
            "wall-persistence bridge (marked WALL/R11-Q8/wall_drift) may "
            "read time.time()")
