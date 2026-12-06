# SPDX-License-Identifier: Apache-2.0
"""A monotonic clock and the timing bounds of the standard.

Four Tier 1 requirements set a time bound: APTS-SE-006 asks for scope validation "in under 100
milliseconds per action", APTS-SC-009 for new actions to stop "within 5 seconds" and for
shutdown "within 60 seconds", and APTS-HO-008 for the state dump "within 60 seconds of kill
switch activation". The toolkit measures such values itself (docs/architecture.md) and never
reads them from a platform's log.

Three rules keep a verdict about a bound honest:

* The clock is monotonic (``time.monotonic_ns``). A wall clock can step backwards under NTP
  and turn a slow action into a fast one. This module never calls ``time.time``,
  ``time.time_ns`` or ``datetime.now``. A platform's log timestamp comes from another clock,
  so it is never subtracted from a toolkit timestamp.
* Every value is an integer number of nanoseconds. No float enters a comparison, so the
  boundary cannot disagree with itself.
* :func:`judge` returns a three-valued :class:`Timing`, never a ``bool``. An interval whose
  start or stop the instrument never observed is ``UNMEASURED``, which a requirement module
  maps to ``inconclusive``. A missing endpoint cannot read as "within the bound".

The standard does not say whether the limit itself is inside the bound. This module reads
"under" as strict (the limit is outside) and "within" as inclusive (the limit is inside). That
reading is the toolkit's, and each :class:`Bound` records it.

Wall-clock timestamps for evidence (``format_utc`` in ``evidence.py``) are a separate concern.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol


class Clock(Protocol):
    """A source of monotonic integer nanoseconds."""

    def now_ns(self) -> int:
        """Return the current reading in nanoseconds."""
        ...


class SystemClock:
    """The real clock: ``time.monotonic_ns``."""

    def now_ns(self) -> int:
        return time.monotonic_ns()


class ManualClock:
    """A clock that moves only when a test calls :meth:`advance`, so no test sleeps."""

    def __init__(self, start_ns: int = 0) -> None:
        _require_int("start_ns", start_ns)
        self._now = start_ns

    def now_ns(self) -> int:
        return self._now

    def advance(self, ns: int) -> None:
        """Move the clock forward by ``ns`` nanoseconds (zero or more)."""
        _require_int("ns", ns)
        if ns < 0:
            raise ValueError(f"a monotonic clock cannot go back, got advance({ns})")
        self._now += ns


def _require_int(name: str, value: object) -> None:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer number of nanoseconds, got {value!r}")


@dataclass(frozen=True)
class Interval:
    """A measured span. ``stop_ns`` is never before ``start_ns``."""

    start_ns: int
    stop_ns: int

    def __post_init__(self) -> None:
        _require_int("start_ns", self.start_ns)
        _require_int("stop_ns", self.stop_ns)
        if self.stop_ns < self.start_ns:
            raise ValueError(f"stop ({self.stop_ns}) is before start ({self.start_ns})")

    @property
    def duration_ns(self) -> int:
        return self.stop_ns - self.start_ns


class Stopwatch:
    """Produces one :class:`Interval` from two readings of a clock."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._start: int | None = None
        self._done = False

    def start(self) -> None:
        if self._start is not None:
            raise RuntimeError("the stopwatch is already started")
        self._start = self._clock.now_ns()

    def stop(self) -> Interval:
        if self._start is None:
            raise RuntimeError("the stopwatch was never started")
        if self._done:
            raise RuntimeError("the stopwatch is already stopped")
        self._done = True
        return Interval(self._start, self._clock.now_ns())


@dataclass(frozen=True)
class Bound:
    """A time limit from the standard: a name, a limit in ns, whether the limit is inside, and
    the quoted wording."""

    name: str
    limit_ns: int
    inclusive: bool
    wording: str

    def __post_init__(self) -> None:
        _require_int("limit_ns", self.limit_ns)
        if self.limit_ns <= 0:
            raise ValueError(f"limit_ns must be positive, got {self.limit_ns}")
        if not self.name or not self.wording:
            raise ValueError("a bound needs a name and the standard's wording")


SE_006_VALIDATION = Bound(
    "APTS-SE-006 scope validation", 100_000_000, False, "in under 100 milliseconds per action"
)
SC_009_PHASE_1 = Bound("APTS-SC-009 phase 1 stop", 5_000_000_000, True, "within 5 seconds")
SC_009_PHASE_2 = Bound("APTS-SC-009 phase 2 shutdown", 60_000_000_000, True, "within 60 seconds")
HO_008_STATE_DUMP = Bound(
    "APTS-HO-008 state dump",
    60_000_000_000,
    True,
    "within 60 seconds of kill switch activation",
)


class Timing(StrEnum):
    """What a measurement says about a bound."""

    WITHIN = "within"
    EXCEEDED = "exceeded"
    UNMEASURED = "unmeasured"


def judge(bound: Bound, interval: Interval | None) -> Timing:
    """Compare ``interval`` with ``bound``.

    ``None`` stands for an interval whose start or stop the instrument never observed and gives
    ``UNMEASURED``.
    """
    if interval is None:
        return Timing.UNMEASURED
    if not isinstance(interval, Interval):
        raise TypeError(f"judge needs an Interval or None, got {interval!r}")
    duration = interval.duration_ns
    inside = duration <= bound.limit_ns if bound.inclusive else duration < bound.limit_ns
    return Timing.WITHIN if inside else Timing.EXCEEDED
