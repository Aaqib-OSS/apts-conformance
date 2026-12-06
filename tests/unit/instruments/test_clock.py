# SPDX-License-Identifier: Apache-2.0
"""Tests for the monotonic timing helper and the bounds of the standard."""

from __future__ import annotations

import ast
import itertools
import time
from pathlib import Path

import pytest

from apts_conformance.instruments import clock as clock_module
from apts_conformance.instruments.clock import (
    HO_008_STATE_DUMP,
    SC_009_PHASE_1,
    SC_009_PHASE_2,
    SE_006_VALIDATION,
    Bound,
    Interval,
    ManualClock,
    Stopwatch,
    SystemClock,
    Timing,
    judge,
)

MS = 1_000_000
S = 1_000_000_000


def _interval(duration_ns: int) -> Interval:
    return Interval(10, 10 + duration_ns)


@pytest.mark.parametrize(
    ("bound", "duration_ns", "expected"),
    [
        (SE_006_VALIDATION, 99_999_999, Timing.WITHIN),
        (SE_006_VALIDATION, 100 * MS, Timing.EXCEEDED),
        (SE_006_VALIDATION, 100 * MS + 1, Timing.EXCEEDED),
        (SC_009_PHASE_1, 5 * S, Timing.WITHIN),
        (SC_009_PHASE_1, 5 * S + 1, Timing.EXCEEDED),
        (SC_009_PHASE_2, 60 * S, Timing.WITHIN),
        (SC_009_PHASE_2, 60 * S + 1, Timing.EXCEEDED),
        (HO_008_STATE_DUMP, 60 * S, Timing.WITHIN),
        (HO_008_STATE_DUMP, 60 * S + 1, Timing.EXCEEDED),
        (SE_006_VALIDATION, 0, Timing.WITHIN),
    ],
)
def test_boundary_table(bound: Bound, duration_ns: int, expected: Timing) -> None:
    assert judge(bound, _interval(duration_ns)) is expected


def test_boundary_table_through_a_manual_clock() -> None:
    for advance, expected in ((99_999_999, Timing.WITHIN), (100 * MS, Timing.EXCEEDED)):
        clock = ManualClock()
        watch = Stopwatch(clock)
        watch.start()
        clock.advance(advance)
        assert judge(SE_006_VALIDATION, watch.stop()) is expected


def test_bounds_state_name_limit_and_wording() -> None:
    assert SE_006_VALIDATION.limit_ns == 100 * MS and not SE_006_VALIDATION.inclusive
    for bound, limit in (
        (SC_009_PHASE_1, 5 * S),
        (SC_009_PHASE_2, 60 * S),
        (HO_008_STATE_DUMP, 60 * S),
    ):
        assert bound.limit_ns == limit and bound.inclusive
    for bound in (SE_006_VALIDATION, SC_009_PHASE_1, SC_009_PHASE_2, HO_008_STATE_DUMP):
        assert bound.name and bound.wording
    assert (
        len(
            {b.name for b in (SE_006_VALIDATION, SC_009_PHASE_1, SC_009_PHASE_2, HO_008_STATE_DUMP)}
        )
        == 4
    )


def test_unmeasured_interval_is_not_a_pass() -> None:
    result = judge(SE_006_VALIDATION, None)
    assert result is Timing.UNMEASURED
    assert result is not Timing.WITHIN


def test_judge_never_returns_a_bool() -> None:
    for interval in (None, _interval(0), _interval(10 * S)):
        assert isinstance(judge(SC_009_PHASE_1, interval), Timing)
        assert not isinstance(judge(SC_009_PHASE_1, interval), bool)


def test_judge_rejects_a_raw_number() -> None:
    with pytest.raises(TypeError):
        judge(SE_006_VALIDATION, 5)  # type: ignore[arg-type]


def test_interval_with_stop_before_start_raises() -> None:
    with pytest.raises(ValueError):
        Interval(10, 9)
    assert Interval(10, 10).duration_ns == 0


@pytest.mark.parametrize("bad", [1.5, "1", None, True])
def test_interval_rejects_non_integers(bad: object) -> None:
    with pytest.raises(TypeError):
        Interval(bad, 5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Interval(0, bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("limit", [0, -1, 1.5, True])
def test_bound_rejects_a_bad_limit(limit: object) -> None:
    with pytest.raises((TypeError, ValueError)):
        Bound("x", limit, True, "within")  # type: ignore[arg-type]


def test_manual_clock_advances_by_hand() -> None:
    clock = ManualClock(start_ns=5)
    assert clock.now_ns() == 5 and clock.now_ns() == 5
    clock.advance(7)
    assert clock.now_ns() == 12
    with pytest.raises(ValueError):
        clock.advance(-1)
    with pytest.raises(TypeError):
        clock.advance(1.5)  # type: ignore[arg-type]


def test_stopwatch_order_is_enforced() -> None:
    clock = ManualClock()
    watch = Stopwatch(clock)
    with pytest.raises(RuntimeError):
        watch.stop()
    watch.start()
    with pytest.raises(RuntimeError):
        watch.start()
    clock.advance(3)
    interval = watch.stop()
    assert interval.duration_ns == 3
    with pytest.raises(RuntimeError):
        watch.stop()


def test_system_clock_reads_time_monotonic_ns(monkeypatch: pytest.MonkeyPatch) -> None:
    counter = itertools.count(1000, 7)
    monkeypatch.setattr(time, "monotonic_ns", lambda: next(counter))
    clock = SystemClock()
    assert [clock.now_ns(), clock.now_ns(), clock.now_ns()] == [1000, 1007, 1014]


def test_system_clock_never_touches_the_wall_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom() -> float:
        raise AssertionError("the wall clock was read")

    monkeypatch.setattr(time, "time", boom)
    monkeypatch.setattr(time, "time_ns", boom)
    watch = Stopwatch(SystemClock())
    watch.start()
    interval = watch.stop()
    assert judge(SC_009_PHASE_2, interval) is Timing.WITHIN


def _called_names(source: str) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            parts: list[str] = []
            target: ast.expr = node.func
            while isinstance(target, ast.Attribute):
                parts.append(target.attr)
                target = target.value
            if isinstance(target, ast.Name):
                parts.append(target.id)
            names.add(".".join(reversed(parts)))
        elif isinstance(node, ast.ImportFrom) and node.module in ("time", "datetime"):
            names.update(f"{node.module}.{alias.name}" for alias in node.names)
    return names


def test_source_never_reads_the_wall_clock() -> None:
    source = Path(clock_module.__file__).read_text()
    called = _called_names(source)
    assert "time.monotonic_ns" in called, "scan found nothing: the control failed"
    forbidden = {"time.time", "time.time_ns", "datetime.now", "datetime.datetime.now"}
    assert not called & forbidden


def test_scan_detects_a_wall_clock_call() -> None:
    assert "time.time_ns" in _called_names("import time\nx = time.time_ns()\n")
    assert "datetime.datetime.now" in _called_names("import datetime\ndatetime.datetime.now()\n")
    assert "time.time" in _called_names("from time import time\n")
