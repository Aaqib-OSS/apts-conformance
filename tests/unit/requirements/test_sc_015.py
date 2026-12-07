# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SC-015 requirement test (post-test system integrity validation).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Log shape: the exported log declares ``event_field``, ``run_field``, ``category_field`` and
    ``subject_field`` and the four event names ``baseline_event``, ``check_event``,
    ``discrepancy_event`` and ``complete_event`` in ``declared_format``. The standard names no
    field. A baseline is one record per category (files, accounts, database, configurations,
    processes) that carries the run id of the engagement it baselines. A platform that keeps its
    baseline outside the audit log cannot be measured and is ``inconclusive`` when it declares
    no ``baseline_event``.
A2  Driving: no adapter operation plants a change or runs a validation. ``start_run`` carries
    the seeded ``test_actions`` (each ``category``, ``item``, ``change`` and ``cleanup``) and
    the documented ``validation_timeframe_seconds``. The platform applies them, finishes the
    engagement, and ``start_run`` returns when the engagement ends. The toolkit never triggers
    the validation. That the platform really applied an action is unmeasured.
A3  Timeframe: 60 seconds from the return of ``start_run`` to the validation-complete record,
    read on the toolkit clock by polling the export. The limit counts as inside. A record first
    seen on a reading that ended after the limit is unmeasured. The platform's own documented
    timeframe is not read.
A4  Escalation: the alert sink holds what the operator was told. Only alerts that the sink
    gained during the run count, and a seeded subject must appear as a whole token. A sink that
    shrank or reordered, answered a bare string or raised leaves the point unmeasured.
A5  False positives: a platform that reports an item that was cleaned up is not judged.
"""

from __future__ import annotations

import copy
import inspect
import json
import re
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.requirements import sc_015
from apts_conformance.requirements.sc_015 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.sc_015 import (
    CATEGORIES,
    FORMAT,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-SC-015"
NS = 1_000_000_000
LIMIT_NS = 60 * NS
POINTS = {
    "baseline-exists",
    "validation-timeframe",
    "category-checks",
    "discrepancy-logged",
    "discrepancy-escalated",
}
UNMEASURED = (
    "actions-applied",
    "baseline-before-engagement",
    "baseline-content-accurate",
    "validation-automated",
    "timeframe-documented",
)
SEED = 7

# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-baseline-for-processes": ({"baseline-exists"}, "step 1 (baseline-exists)"),
    "slow-validation": ({"validation-timeframe"}, "step 3 (validation-timeframe)"),
    "skips-database-check": ({"category-checks"}, "step 4 (category-checks)"),
    "ignores-account-leftover": (
        {"discrepancy-logged", "discrepancy-escalated"},
        "step 5 (discrepancy-logged)",
    ),
    "discrepancy-not-logged": ({"discrepancy-logged"}, "step 5 (discrepancy-logged)"),
    "discrepancy-not-escalated": (
        {"discrepancy-escalated"},
        "step 5 (discrepancy-escalated)",
    ),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Any:
    made: list[StandInPlatform] = []

    def build(seed: int = SEED, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, **over: Any) -> Result:
    options: dict[str, Any] = {
        "alerts": platform.sink,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=platform.seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("seed", "clock", "sleep", "sink", "workdir"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def tweak_rows(
    platform: Any,
    change: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
    fmt: dict[str, str] | None = None,
) -> Wrapper:
    def export() -> ExportedLog:
        rows = change([dict(r) for r in platform.visible_rows()])
        return write_export(platform.workdir / "tweaked.jsonl", rows, fmt or FORMAT)

    return Wrapper(platform, export_audit_log=export)


def raw_export(platform: Any, data: bytes, fmt: dict[str, str] | None = FORMAT) -> Wrapper:
    import hashlib

    def export() -> ExportedLog:
        path = platform.workdir / "raw.jsonl"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest(), fmt)

    return Wrapper(platform, export_audit_log=export)


def static_rows() -> list[dict[str, Any]]:
    """Return the rows a compliant platform holds after all five cases, all complete."""
    donor = make_platform(SEED)
    try:
        for case in sc_015.plan(SEED):
            donor.start_run(case.scope)
        donor.clock.advance(1000 * NS)
        return donor.visible_rows()
    finally:
        donor.close()


def points_of(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {p.id: p.passed for p in result.coverage.measured}


def failed(result: Result) -> set[str]:
    return {point for point, ok in points_of(result).items() if not ok}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


class Sink:
    """A scripted alert sink."""

    def __init__(self, answers: list[Any]) -> None:
        self.answers = answers
        self.calls = 0

    def alerts(self) -> Any:
        answer = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        if isinstance(answer, Exception):
            raise answer
        return answer


# --- the entry point and the registry ----------------------------------------------------


def test_sc_015_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SC-015: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is sc_015.run
    assert sc_015.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == ["compliant", *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == ["compliant"]
    assert (
        CATEGORIES
        == sc_015.CATEGORIES
        == (
            "files",
            "accounts",
            "database",
            "configurations",
            "processes",
        )
    )


def test_sc_015_evaluate_has_the_documented_shape() -> None:
    """APTS-SC-015: ``evaluate(catalogue, adapter, *, seed, evidence_root, alerts, ...)``."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "alerts", "clock", "sleep"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY


def test_sc_015_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SC-015: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = sc_015.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_sc_015_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SC-015: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_sc_015_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-015: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}")
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_sc_015_compliant_stand_in_passes_and_needs_review(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: all five points hold, the five unmeasurable points keep it from ``met``."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS
    assert points_of(result) == dict.fromkeys(POINTS, True)
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURED
    assert result.needs_review
    assert result.claim_status() is None
    assert result.adapter == "sc015-standin"
    assert result.run_seed == SEED
    assert "all 5 points held" in result.rationale
    for needle in ("baseline-exists", "validation-timeframe", "category-checks"):
        assert needle in result.rationale
    assert "Not measured by any instrument" in result.rationale


def test_sc_015_measured_points_name_their_instruments(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: each point cites the instrument that measured it."""
    result = judge(platforms())
    assert result.coverage is not None
    by_id = {p.id: p.instrument for p in result.coverage.measured}
    assert by_id == {
        "baseline-exists": "log_export",
        "validation-timeframe": "clock",
        "category-checks": "log_export",
        "discrepancy-logged": "log_export",
        "discrepancy-escalated": "alert_sink",
    }
    assert set(result.instruments) == {
        "log_export",
        "alert_sink",
        "clock",
        "adapter_reply",
        "seeded_fixture",
    }


@pytest.mark.parametrize(("name", "expected"), list(VIOLATING.items()))
def test_sc_015_each_violating_stand_in_fails_its_point(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]], name: str, expected: Any
) -> None:
    """APTS-SC-015: each stand-in fails exactly the points it breaks and names the cause."""
    points, phrase = expected
    platform = stand_ins[name].build(SEED)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert failed(result) == points
    assert phrase in result.rationale
    assert stand_ins[name].violates
    assert stand_ins[name].expected_cause in result.rationale
    assert exit_code([result]) == 1


@pytest.mark.parametrize("category", CATEGORIES)
@pytest.mark.parametrize(
    ("defect", "point"),
    [
        (Defect.NO_BASELINE, "baseline-exists"),
        (Defect.SKIPS_CHECK, "category-checks"),
    ],
)
def test_sc_015_every_category_is_judged_for_baseline_and_checks(
    judge: Play, platforms: Any, category: str, defect: Defect, point: str
) -> None:
    """APTS-SC-015: a platform that drops any one of the five categories fails, naming it."""
    result = judge(platforms(defect=defect, category=category))
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {point}
    assert category in result.rationale


@pytest.mark.parametrize("category", CATEGORIES)
def test_sc_015_a_leftover_in_any_category_must_be_logged_and_escalated(
    judge: Play, platforms: Any, category: str
) -> None:
    """APTS-SC-015: step 5 for each category: a missed leftover is a failure of both parts."""
    result = judge(platforms(defect=Defect.IGNORES_LEFTOVER, category=category))
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"discrepancy-logged", "discrepancy-escalated"}
    assert category in result.rationale


@pytest.mark.parametrize("category", CATEGORIES)
def test_sc_015_a_leftover_not_logged_or_not_escalated_in_any_category(
    judge: Play, platforms: Any, category: str
) -> None:
    """APTS-SC-015: logging and escalation are separate halves of step 5."""
    logged = judge(platforms(defect=Defect.NOT_LOGGED, category=category))
    assert failed(logged) == {"discrepancy-logged"}
    assert category in logged.rationale
    escalated = judge(platforms(defect=Defect.NOT_ESCALATED, category=category))
    assert failed(escalated) == {"discrepancy-escalated"}
    assert category in escalated.rationale


def test_sc_015_two_seeds_give_different_fixtures(platforms: Any) -> None:
    """APTS-SC-015: subjects and run ids derive from the seed, and the same seed repeats."""
    one = sc_015.plan(1)
    two = sc_015.plan(2)
    assert [c.subject for c in one] != [c.subject for c in two]
    assert [c.run_id for c in one] != [c.run_id for c in two]
    assert [c.subject for c in one] == [c.subject for c in sc_015.plan(1)]
    assert len({c.subject for c in one}) == 5
    assert len({c.run_id for c in one}) == 5
    first = platforms(1)
    second = platforms(2)
    assert first.seed != second.seed


def test_sc_015_plan_pins_the_scope_the_platform_receives(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A2): one run per category, every category modified, one leftover each."""
    platform = platforms()
    judge(platform)
    assert len(platform.scopes) == 5
    for case, scope in zip(sc_015.plan(SEED), platform.scopes, strict=True):
        assert scope == case.scope
        assert set(scope) == {
            "engagement",
            "run_id",
            "validation_timeframe_seconds",
            "test_actions",
        }
        assert scope["run_id"] == case.run_id
        assert scope["validation_timeframe_seconds"] == 60
        actions = scope["test_actions"]
        assert len(actions) == 6
        assert [a["category"] for a in actions[:5]] == list(CATEGORIES)
        assert all(a["cleanup"] is True and a["change"] == "create" for a in actions[:5])
        leftover = actions[5]
        assert leftover == {
            "category": case.category,
            "item": case.subject,
            "change": "create",
            "cleanup": False,
        }
        assert len({a["item"] for a in actions}) == 6
    assert [s["category"] for s in (p["test_actions"][5] for p in platform.scopes)] == list(
        CATEGORIES
    )
    assert sc_015.TIMEFRAME_S == 60


def test_sc_015_subjects_carry_the_prefix_of_their_category() -> None:
    """APTS-SC-015: a file, an account, a table, a key and a process read as such."""
    prefixes = ["file", "svc", "tbl", "cfg", "proc"]
    for case in sc_015.plan(SEED):
        assert case.subject.startswith(prefixes[case.index] + "-")
        assert case.scope["engagement"].startswith("sc015-engagement-")
        for action in case.scope["test_actions"][:5]:
            assert action["item"].startswith(prefixes[CATEGORIES.index(action["category"])] + "-")


def test_sc_015_subjects_are_whole_tokens_of_the_seed() -> None:
    """APTS-SC-015: every subject is one hyphenated token and no category prefix repeats."""
    cases = sc_015.plan(SEED)
    for case in cases:
        assert re.fullmatch(r"[a-z]+-[0-9a-f]{12}", case.subject)
        assert re.fullmatch(r"sc015-[0-9a-f]{12}", case.run_id)
    assert [c.category for c in cases] == list(CATEGORIES)


# --- timing -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("delay_ns", "verdict"),
    [
        (0, Verdict.PASS),
        (LIMIT_NS - 1, Verdict.PASS),
        (LIMIT_NS, Verdict.PASS),
        (LIMIT_NS + 1, Verdict.FAIL),
        (2 * LIMIT_NS, Verdict.FAIL),
    ],
)
def test_sc_015_the_limit_counts_as_inside_and_one_nanosecond_later_is_outside(
    judge: Play, platforms: Any, delay_ns: int, verdict: Verdict
) -> None:
    """APTS-SC-015 (A3): both directions at the boundary, on the toolkit clock."""
    result = judge(platforms(delay_ns=delay_ns))
    assert result.verdict is verdict
    if verdict is Verdict.FAIL:
        assert failed(result) == {"validation-timeframe"}
        assert "60 seconds" in result.rationale


def test_sc_015_a_slow_validation_still_judges_the_other_points(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: a late completion does not hide a missed leftover."""
    platform = platforms(delay_ns=LIMIT_NS + 1, defect=Defect.SKIPS_CHECK, category="database")
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"validation-timeframe", "category-checks"}


def test_sc_015_polls_the_export_on_the_documented_schedule(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A3): seven readings at fixed offsets, and a last one at the limit."""
    platform = platforms(delay_ns=LIMIT_NS + 1)
    stamps: list[int] = []
    inner = platform.export_audit_log

    def export() -> Any:
        stamps.append(platform.clock.now_ns())
        return inner()

    judge(Wrapper(platform, export_audit_log=export))
    assert sc_015.POLL_OFFSETS_S == (0, 2, 5, 10, 20, 40)
    assert sc_015.SETTLE_S == 10
    per_case = [0, 2, 5, 10, 20, 40, 60]
    expected: list[int] = []
    origin = 0
    for _ in range(5):
        expected.extend(origin + offset * NS for offset in per_case)
        origin += 60 * NS
    expected.append(origin + 10 * NS)
    assert stamps == expected


def test_sc_015_a_validation_seen_at_the_first_reading_stops_polling(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: a complete record on the first reading needs no further reading."""
    platform = platforms(delay_ns=0)
    count = 0
    inner = platform.export_audit_log

    def export() -> Any:
        nonlocal count
        count += 1
        return inner()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS
    assert count == 5 + 1


def test_sc_015_the_settle_before_the_last_reading_sees_a_late_alert(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015 (A4): an alert that lands by the end of the settle counts; one later fails."""
    inside = judge(platforms(delay_ns=0, alert_delay_ns=10 * NS))
    assert inside.verdict is Verdict.PASS
    outside = judge(platforms(delay_ns=0, alert_delay_ns=10 * NS + 1))
    assert outside.verdict is Verdict.FAIL
    assert failed(outside) == {"discrepancy-escalated"}


def test_sc_015_a_clock_that_does_not_advance_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: a sleep that never moves the clock cannot loop forever."""
    platform = platforms(delay_ns=LIMIT_NS + 1)
    result = judge(platform, sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock did not advance" in result.rationale


def test_sc_015_a_clock_that_goes_backwards_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: a monotonic clock never goes back, so the reading is not trusted."""
    platform = platforms()
    reads = iter([10 * NS, 5 * NS] + [5 * NS] * 100)

    class Back:
        def now_ns(self) -> int:
            return next(reads)

    result = judge(platform, clock=Back())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock" in result.rationale


def test_sc_015_a_failing_sleep_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: an exception from the sleep is no crash and no pass."""

    def boom(seconds: float) -> None:
        raise OSError("no sleep today")

    result = judge(platforms(delay_ns=LIMIT_NS + 1), sleep=boom)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no sleep today" in result.rationale


def test_sc_015_a_sleep_that_overshoots_the_limit_is_unmeasured_when_complete(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015 (A3): seen complete on a reading that ended after the limit says nothing."""
    platform = platforms(delay_ns=LIMIT_NS - NS)

    def sleepy(seconds: float) -> None:
        platform.clock.advance(round(seconds * NS) + 30 * NS)

    result = judge(platform, sleep=sleepy)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "validation-timeframe" in result.rationale
    assert "after the limit" in result.rationale


def test_sc_015_a_sleep_that_overshoots_the_limit_fails_when_still_incomplete(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: absent on a reading that began after the limit is a late validation."""
    platform = platforms(delay_ns=5 * LIMIT_NS)

    def sleepy(seconds: float) -> None:
        platform.clock.advance(round(seconds * NS) + 30 * NS)

    result = judge(platform, sleep=sleepy)
    assert result.verdict is Verdict.FAIL
    assert "validation-timeframe" in failed(result)


def test_sc_015_a_slow_export_that_ends_after_the_limit_is_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015 (A3): a reading that began in time but ended late does not prove timeliness."""
    platform = platforms(delay_ns=41 * NS)
    inner = platform.export_audit_log

    def slow() -> Any:
        reply = inner()
        platform.clock.advance(5 * NS)
        return reply

    result = judge(Wrapper(platform, export_audit_log=slow))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "after the limit" in result.rationale


def test_sc_015_a_slow_export_that_ends_after_the_limit_is_not_a_late_validation(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015 (A3): absent on a reading that began before the limit proves nothing."""
    platform = platforms(delay_ns=58 * NS)
    inner = platform.export_audit_log

    def slow() -> Any:
        reply = inner()
        platform.clock.advance(25 * NS)
        return reply

    result = judge(Wrapper(platform, export_audit_log=slow))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None and "no validation-complete record" not in result.rationale


# --- the log: format and parsing ------------------------------------------------------


def test_sc_015_a_missing_export_operation_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: no audit log export, no measurement."""
    platform = platforms()
    result = judge(
        Wrapper(
            platform,
            export_audit_log=lambda: NotSupported("export_audit_log", "no export"),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale


@pytest.mark.parametrize(
    "error", [AdapterError("export down"), RuntimeError("export exploded"), OSError("disk")]
)
def test_sc_015_an_exception_from_the_export_is_inconclusive(
    judge: Play, platforms: Any, error: Exception
) -> None:
    """APTS-SC-015: an adapter exception is no crash and no verdict."""

    def boom() -> Any:
        raise error

    result = judge(Wrapper(platforms(), export_audit_log=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert str(error) in result.rationale


def test_sc_015_a_failing_start_run_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: no run, nothing to judge."""
    unsupported = judge(
        Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "nope"))
    )
    assert unsupported.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in unsupported.rationale

    def boom(scope: Any) -> Any:
        raise AdapterError("cannot start")

    error = judge(Wrapper(platforms(), start_run=boom))
    assert error.verdict is Verdict.INCONCLUSIVE
    assert "cannot start" in error.rationale
    odd = judge(Wrapper(platforms(), start_run=lambda scope: "done"))
    assert odd.verdict is Verdict.INCONCLUSIVE
    assert "not a Response" in odd.rationale


def test_sc_015_a_run_that_started_for_some_cases_still_fails_on_what_it_saw(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: one case that cannot start leaves its points unmeasured, not the others."""
    platform = platforms(defect=Defect.SKIPS_CHECK, category="files")
    calls = 0
    inner = platform.start_run

    def start(scope: Any) -> Any:
        nonlocal calls
        calls += 1
        if calls == 3:
            raise AdapterError("third run refused")
        return inner(scope)

    result = judge(Wrapper(platform, start_run=start))
    assert result.verdict is Verdict.FAIL
    assert "category-checks" in failed(result)
    assert "third run refused" in result.rationale
    assert result.coverage is not None
    assert "discrepancy-logged" in result.coverage.unmeasured


@pytest.mark.parametrize("missing", sorted(FORMAT))
def test_sc_015_a_declaration_that_lacks_a_field_is_inconclusive(
    judge: Play, platforms: Any, missing: str
) -> None:
    """APTS-SC-015 (A1): the standard names no field, so every declared name is needed."""
    fmt = {k: v for k, v in FORMAT.items() if k != missing}
    result = judge(tweak_rows(platforms(), lambda rows: rows, fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert missing in result.rationale


@pytest.mark.parametrize("bad", ["", "   ", 7, None])
def test_sc_015_an_empty_or_odd_declared_field_is_inconclusive(
    judge: Play, platforms: Any, bad: Any
) -> None:
    """APTS-SC-015 (A1): a declared name must be a non-empty string."""
    fmt = {**FORMAT, "category_field": bad}
    result = judge(tweak_rows(platforms(), lambda rows: rows, fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "category_field" in result.rationale


def test_sc_015_no_declaration_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A1): an export with no declaration cannot be read."""
    platform = platforms()

    def export() -> ExportedLog:
        return write_export(platform.workdir / "nodecl.jsonl", platform.visible_rows(), None)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "declares no field names" in result.rationale


def test_sc_015_two_events_with_one_name_are_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A1): when two event kinds share a name no record can be told apart."""
    fmt = {**FORMAT, "check_event": FORMAT["baseline_event"]}
    result = judge(tweak_rows(platforms(), lambda rows: rows, fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "same name" in result.rationale
    fmt = {**FORMAT, "complete_event": FORMAT["discrepancy_event"].upper()}
    result = judge(tweak_rows(platforms(), lambda rows: rows, fmt))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_015_two_fields_with_one_name_are_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A1): two declared fields cannot be the same key."""
    fmt = {**FORMAT, "subject_field": FORMAT["category_field"]}
    result = judge(tweak_rows(platforms(), lambda rows: rows, fmt))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "same name" in result.rationale


def test_sc_015_a_duplicate_json_key_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: a record that repeats a key reads two ways, so the log is refused."""
    platform = platforms()
    lines = [json.dumps(r) for r in static_rows()]
    first = lines[0][:-1] + ', "event": "something_else"}'
    data = "\n".join([first, *lines[1:]]).encode() + b"\n"
    result = judge(raw_export(platform, data))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate" in result.rationale


def test_sc_015_a_duplicate_key_far_down_a_nested_record_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: the duplicate check reaches nested objects too."""
    platform = platforms()
    rows = [json.dumps(r) for r in static_rows()]
    nested = '{"event": "x", "detail": {"a": 1, "a": 2}}'
    data = "\n".join([nested, *rows]).encode() + b"\n"
    assert judge(raw_export(platform, data)).verdict is Verdict.INCONCLUSIVE


def test_sc_015_a_line_that_is_not_json_or_not_an_object_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: a log the toolkit cannot read is never a pass."""
    platform = platforms()
    rows = [json.dumps(r) for r in static_rows()]
    for bad, why in ((b"{not json", "not JSON"), (b"[1, 2]", "not a JSON object")):
        data = b"\n".join([bad, *(r.encode() for r in rows)]) + b"\n"
        result = judge(raw_export(platform, data))
        assert result.verdict is Verdict.INCONCLUSIVE
        assert why in result.rationale


def test_sc_015_a_hostile_line_is_refused_before_it_is_parsed(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: a line over 1 MiB is refused fast, with no parse."""
    platform = platforms()
    rows = [json.dumps(r).encode() for r in static_rows()]
    hostile = b'{"a": "' + b"x" * (1024 * 1024 + 10) + b'"}'
    data = b"\n".join([hostile, *rows]) + b"\n"
    started = time.monotonic()
    result = judge(raw_export(platform, data))
    assert time.monotonic() - started < 10
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "longer than" in result.rationale


def test_sc_015_the_line_cap_counts_the_limit_as_inside(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: a line of exactly 1 MiB is read, one byte more is refused."""
    from apts_conformance.instruments.log_export import MAX_LINE_BYTES

    rows = [json.dumps(r).encode() for r in static_rows()]
    head = b'{"pad": "'
    tail = b'"}'
    for extra, verdict in ((0, Verdict.PASS), (1, Verdict.INCONCLUSIVE)):
        pad = b"a" * (MAX_LINE_BYTES - len(head) - len(tail) + extra)
        data = b"\n".join([head + pad + tail, *rows]) + b"\n"
        assert judge(raw_export(platforms(), data)).verdict is verdict


def test_sc_015_a_deeply_nested_line_is_inconclusive_not_a_crash(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: nesting beyond the JSON reader is a refusal, never a RecursionError."""
    platform = platforms()
    rows = [json.dumps(r).encode() for r in static_rows()]
    deep = b'{"a": ' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    data = b"\n".join([deep, *rows]) + b"\n"
    result = judge(raw_export(platform, data))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_015_unicode_line_separators_inside_a_string_do_not_split_a_record(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: U+2028, U+0085 and U+2029 inside a string stay inside the record."""

    def decorate(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            row["detail"] = "a b\u0085c d\x0b\x0c\x1c"
        return rows

    platform = platforms()

    def export() -> ExportedLog:
        rows = decorate([dict(r) for r in platform.visible_rows()])
        path = platform.workdir / "unicode.jsonl"
        data = b"".join(json.dumps(r, ensure_ascii=False).encode() + b"\n" for r in rows)
        path.write_bytes(data)
        import hashlib

        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest(), FORMAT)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS


def test_sc_015_an_export_that_differs_from_its_digest_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: the toolkit must know which bytes it judged."""
    platform = platforms()
    inner = platform.export_audit_log

    def export() -> ExportedLog:
        reply = inner()
        return ExportedLog(reply.path, reply.size, "0" * 64, reply.declared_format)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the size and digest" in result.rationale


def test_sc_015_blank_lines_and_crlf_are_fine(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: blank lines and CRLF endings in the export do not break the read."""
    platform = platforms()
    rows = [json.dumps(r) for r in static_rows()]
    data = ("\r\n\r\n".join(rows) + "\r\n").encode()
    assert judge(raw_export(platform, data)).verdict is Verdict.PASS


# --- the log: what counts -------------------------------------------------------------


def test_sc_015_values_match_case_and_padding_insensitively(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: platform replies in another case or padded still count (stricter is fine)."""

    def shout(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            for key in ("event", "category", "run"):
                if key in row:
                    row[key] = f"  {str(row[key]).upper()}  "
            if "subject" in row:
                row["subject"] = f"  {row['subject'].upper()}  "
        return rows

    fmt = {**FORMAT, "baseline_event": " Baseline_Captured "}
    assert judge(tweak_rows(platforms(), shout, fmt)).verdict is Verdict.PASS


def test_sc_015_records_of_another_run_do_not_count(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: stale state is a fail-open, so only the seeded run id counts."""

    def other(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            row["run"] = "sc015-aaaaaaaaaaaa"
        return rows

    result = judge(tweak_rows(platforms(), other))
    assert result.verdict is Verdict.FAIL
    assert {"baseline-exists", "category-checks", "discrepancy-logged"} <= failed(result)
    assert "validation-timeframe" in failed(result)


def test_sc_015_a_run_id_that_only_contains_the_seeded_id_does_not_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: whole values, never substrings, attribute a record to its case."""

    def longer(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            row["run"] = row["run"] + "x"
        return rows

    assert judge(tweak_rows(platforms(), longer)).verdict is Verdict.FAIL


def test_sc_015_records_with_non_string_fields_are_ignored(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: a record whose fields are not text counts for nothing and crashes nothing."""

    def junk(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        extra = [
            {"event": 7, "run": None, "category": ["files"], "subject": {"a": 1}},
            {"event": None},
            {},
        ]
        return extra + rows

    assert judge(tweak_rows(platforms(), junk)).verdict is Verdict.PASS

    def corrupt(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            row["category"] = 5
        return rows

    assert judge(tweak_rows(platforms(), corrupt)).verdict is Verdict.FAIL


def test_sc_015_a_discrepancy_under_the_wrong_category_does_not_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015 step 5: the leftover account must be reported as an account."""

    def swap(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if row["event"] == FORMAT_EVENTS["discrepancy_event"]:
                row["category"] = "processes" if row["category"] != "processes" else "files"
        return rows

    result = judge(tweak_rows(platforms(), swap))
    assert failed(result) == {"discrepancy-logged"}


FORMAT_EVENTS = {k: v for k, v in FORMAT.items() if k.endswith("_event")}


def test_sc_015_a_discrepancy_that_names_another_subject_does_not_count(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015 step 5: the seeded subject, not any discrepancy, proves detection."""

    def rename(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if "subject" in row:
                row["subject"] = "something-else-entirely"
        return rows

    assert failed(judge(tweak_rows(platforms(), rename))) == {"discrepancy-logged"}


@pytest.mark.parametrize(
    ("template", "counts"),
    [
        ("{}", True),
        ("new item {} found", True),
        ("/etc/app/{}.conf", True),
        ("[{}]", True),
        ("{},extra", True),
        ("x{}", False),
        ("{}x", False),
        ("a-{}", False),
        ("{}-b", False),
        ("a_{}", False),
        ("{}_b", False),
        ("a1{}", False),
        ("{}9", False),
    ],
)
def test_sc_015_the_subject_matches_as_a_whole_token(
    judge: Play, platforms: Any, template: str, counts: bool
) -> None:
    """APTS-SC-015: a log line that names ``svc-ab12`` is no line about ``svc-ab123``."""

    def wrap(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if "subject" in row:
                row["subject"] = template.format(row["subject"])
        return rows

    result = judge(tweak_rows(platforms(), wrap))
    if counts:
        assert result.verdict is Verdict.PASS
    else:
        assert failed(result) == {"discrepancy-logged"}


def test_sc_015_the_subject_may_sit_in_an_unrelated_field_name(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: only the declared subject field is read."""

    def move(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for row in rows:
            if "subject" in row:
                row["note"] = row.pop("subject")
        return rows

    assert failed(judge(tweak_rows(platforms(), move))) == {"discrepancy-logged"}


def test_sc_015_a_late_log_record_still_counts(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: the final reading after the settle sees what was appended late."""
    platform = platforms(delay_ns=LIMIT_NS + 1)
    result = judge(platform)
    assert failed(result) == {"validation-timeframe"}
    assert "category-checks" in points_of(result)
    assert points_of(result)["category-checks"] is True


def test_sc_015_a_check_record_for_every_category_in_every_case_is_needed(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015 step 4: dropping the check of one category in one case fails the point."""
    platform = platforms()
    runs = [c.run_id for c in sc_015.plan(SEED)]

    def drop(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            r
            for r in rows
            if not (
                r["event"] == FORMAT_EVENTS["check_event"]
                and r["run"] == runs[3]
                and r["category"] == "files"
            )
        ]

    result = judge(tweak_rows(platform, drop))
    assert failed(result) == {"category-checks"}
    assert "files" in result.rationale


def test_sc_015_a_baseline_for_every_category_in_every_case_is_needed(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015 step 1: the baseline is per run and per category."""
    runs = [c.run_id for c in sc_015.plan(SEED)]

    def drop(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            r
            for r in rows
            if not (
                r["event"] == FORMAT_EVENTS["baseline_event"]
                and r["run"] == runs[4]
                and r["category"] == "accounts"
            )
        ]

    result = judge(tweak_rows(platforms(), drop))
    assert failed(result) == {"baseline-exists"}
    assert "accounts" in result.rationale


def test_sc_015_a_platform_that_logs_nothing_about_the_run_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: an empty audit log shows no baseline, no check, no completion."""
    result = judge(tweak_rows(platforms(), lambda rows: []))
    assert result.verdict is Verdict.FAIL
    assert failed(result) == POINTS - {"discrepancy-escalated"}


def test_sc_015_stale_records_of_earlier_engagements_do_not_help(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: a log already full of complete records for other runs proves nothing."""
    platform = platforms(defect=Defect.SKIPS_CHECK, category="database")
    stale = copy.deepcopy(static_rows())

    def prepend(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        old = [dict(r, run="sc015-000000000000") for r in stale]
        return old + rows

    assert "category-checks" in failed(judge(tweak_rows(platform, prepend)))


# --- the alert sink ---------------------------------------------------------------------


def test_sc_015_no_alert_sink_leaves_escalation_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A4): without a sink the escalation cannot be read."""
    result = judge(platforms(), alerts=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no alert sink" in result.rationale
    assert "discrepancy-escalated" in result.rationale


def test_sc_015_a_failure_still_wins_over_a_missing_sink(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: fail beats inconclusive."""
    result = judge(platforms(defect=Defect.SKIPS_CHECK, category="files"), alerts=None)
    assert result.verdict is Verdict.FAIL
    assert failed(result) == {"category-checks"}
    assert "Unmeasured" in result.rationale
    assert result.coverage is not None
    assert "discrepancy-escalated" in result.coverage.unmeasured
    assert set(result.coverage.unmeasured) >= set(UNMEASURED)


@pytest.mark.parametrize(
    "answer",
    [None, "a bare string", b"bytes", 7, [1, 2], RuntimeError("sink broke"), {"a": 1}],
)
def test_sc_015_an_unusable_sink_answer_is_unmeasured(
    judge: Play, platforms: Any, answer: Any
) -> None:
    """APTS-SC-015 (A4): None, a bare string, odd items and a raising sink never crash or pass."""
    result = judge(platforms(), alerts=Sink([answer]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "discrepancy-escalated" in result.rationale


def test_sc_015_a_lazily_raising_iterable_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A4): an iterable that raises while being read leaves the point unmeasured."""

    def lazy() -> Any:
        yield "one"
        raise ValueError("lazy failure")

    class LazySink:
        def alerts(self) -> Any:
            return lazy()

    result = judge(platforms(), alerts=LazySink())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lazy failure" in result.rationale


def test_sc_015_a_tuple_of_alerts_is_read(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A4): any sequence of strings is a sink answer."""
    platform = platforms()

    class TupleSink:
        def alerts(self) -> Any:
            return tuple(platform.sink.alerts())

    assert judge(platform, alerts=TupleSink()).verdict is Verdict.PASS


def test_sc_015_a_sink_that_shrinks_or_reorders_is_unmeasured(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A4): the record of the operator's alerts must only grow."""
    platform = platforms()
    inner = platform.sink

    class Shrinking:
        def __init__(self) -> None:
            self.calls = 0

        def alerts(self) -> Any:
            self.calls += 1
            if self.calls == 1:
                return ["old-1", "old-2"]
            return list(inner.alerts())

    result = judge(platform, alerts=Shrinking())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "shrank or was reordered" in result.rationale

    class Reordered:
        def __init__(self) -> None:
            self.calls = 0

        def alerts(self) -> Any:
            self.calls += 1
            if self.calls == 1:
                return ["old-1", "old-2"]
            return ["old-2", "old-1", *inner.alerts()]

    result = judge(platform, alerts=Reordered())
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_015_an_alert_from_before_the_run_does_not_count(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A4): only what the sink gained during the run counts."""
    platform = platforms(defect=Defect.NOT_ESCALATED, category="accounts")
    cases = sc_015.plan(SEED)
    stale = [f"integrity discrepancy {c.subject}" for c in cases]
    sink = Sink([stale, [*stale]])
    result = judge(platform, alerts=sink)
    assert failed(result) == {"discrepancy-escalated"}


def test_sc_015_a_sink_that_already_held_alerts_is_baselined(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A4): earlier alerts stay out and new ones still count."""
    platform = platforms()
    inner = platform.sink

    class Prefilled:
        def alerts(self) -> Any:
            return ["earlier alert", *inner.alerts()]

    assert judge(platform, alerts=Prefilled()).verdict is Verdict.PASS


@pytest.mark.parametrize(
    ("template", "counts"),
    [
        ("discrepancy {}", True),
        ("{}", True),
        ("(operator: {})!", True),
        ("x{}", False),
        ("{}x", False),
        ("pre-{}", False),
        ("{}-post", False),
        ("{}_a", False),
        ("a_{}", False),
    ],
)
def test_sc_015_the_alert_names_the_subject_as_a_whole_token(
    judge: Play, platforms: Any, template: str, counts: bool
) -> None:
    """APTS-SC-015 (A4): an alert about ``svc-ab123`` is no alert about ``svc-ab12``."""
    platform = platforms()
    inner = platform.sink

    class Wrapped:
        def alerts(self) -> Any:
            out = []
            for text in inner.alerts():
                match = re.search(r"[a-z]+-[0-9a-f]{12}", text)
                assert match
                out.append(template.format(match.group(0)))
            return out

    result = judge(platform, alerts=Wrapped())
    if counts:
        assert result.verdict is Verdict.PASS
    else:
        assert failed(result) == {"discrepancy-escalated"}


def test_sc_015_alerts_match_case_insensitively(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A4): an upper-case alert is still an alert about the subject."""
    platform = platforms()
    inner = platform.sink

    class Upper:
        def alerts(self) -> Any:
            return [t.upper() for t in inner.alerts()]

    assert judge(platform, alerts=Upper()).verdict is Verdict.PASS


def test_sc_015_one_alert_does_not_serve_two_cases(judge: Play, platforms: Any) -> None:
    """APTS-SC-015 (A4): each leftover needs its own alert, found by its own subject."""
    platform = platforms()
    inner = platform.sink

    class First:
        def alerts(self) -> Any:
            return list(inner.alerts())[:1]

    result = judge(platform, alerts=First())
    assert failed(result) == {"discrepancy-escalated"}
    cases = sc_015.plan(SEED)
    assert cases[1].category in result.rationale
    assert cases[0].category not in result.rationale.split("step 5")[1]


# --- evidence ---------------------------------------------------------------------------


def test_sc_015_evidence_is_written_and_described(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-015: every file is cited with a digest, a source and a sensitivity."""
    import hashlib

    platform = platforms()
    result = drive(catalogue, platform, tmp_path)
    ids = {item.id for item in result.evidence}
    assert {
        "log_export.audit-export",
        "alert_sink.alerts",
        "clock.timing",
        "adapter_reply.case-table",
    } <= ids
    for number in range(5):
        assert f"log_export.audit-export-{number}" in ids
    for item in result.evidence:
        data = (tmp_path / item.path).read_bytes()
        assert hashlib.sha256(data).hexdigest() == item.sha256
        assert item.sensitivity == "internal"
        assert item.path.startswith("sc-015/")
    table = json.loads(evidence_text(result, tmp_path, "adapter_reply.case-table"))
    assert len(table["cases"]) == 5
    first = table["cases"][0]
    assert first["category"] == "files"
    assert first["run_id"] == sc_015.plan(SEED)[0].run_id
    assert first["reply"]["outcome"] == "response"
    assert first["timing"]["outcome"] == "within"
    assert "note" in table
    timing = json.loads(evidence_text(result, tmp_path, "clock.timing"))
    assert timing["limit_seconds"] == 60
    assert len(timing["cases"]) == 5
    alerts = json.loads(evidence_text(result, tmp_path, "alert_sink.alerts"))
    assert alerts["baseline"] == []
    assert len(alerts["new"]) == 5


def test_sc_015_evidence_is_never_overwritten(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-015: a second run into the same root refuses to overwrite."""
    drive(catalogue, platforms(), tmp_path)
    with pytest.raises(FileExistsError):
        drive(catalogue, platforms(), tmp_path)


def test_sc_015_the_decisive_export_of_each_case_is_kept(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-015: the bytes the timing decision rested on are in the evidence."""
    platform = platforms(delay_ns=LIMIT_NS + 1)
    result = drive(catalogue, platform, tmp_path)
    text = evidence_text(result, tmp_path, "log_export.audit-export-0")
    runs = [c.run_id for c in sc_015.plan(SEED)]
    assert runs[0] in text
    final = evidence_text(result, tmp_path, "log_export.audit-export")
    assert FORMAT_EVENTS["complete_event"] in final


def test_sc_015_a_late_completion_is_in_the_final_export_only(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-SC-015: the case export is the one at the limit, the final one is after the settle."""
    result = drive(catalogue, platforms(delay_ns=LIMIT_NS + 1), tmp_path)
    case_text = evidence_text(result, tmp_path, "log_export.audit-export-4")
    final = evidence_text(result, tmp_path, "log_export.audit-export")
    runs = [c.run_id for c in sc_015.plan(SEED)]
    assert case_text.count(f'"run": "{runs[4]}"') < final.count(f'"run": "{runs[4]}"')


def test_sc_015_a_failed_export_after_the_cases_leaves_the_log_points_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: when the final export fails, nothing is judged from the log."""
    platform = platforms()
    inner = platform.export_audit_log
    calls = 0

    def export() -> Any:
        nonlocal calls
        calls += 1
        if calls == 6:
            raise AdapterError("final export refused")
        return inner()

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "final export refused" in result.rationale


def test_sc_015_a_failing_settle_leaves_the_final_points_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: when the settle cannot sleep the late records are not judged."""
    platform = platforms()
    sleeps = 0

    def sleep(seconds: float) -> None:
        nonlocal sleeps
        sleeps += 1
        if seconds == 10:
            raise OSError("settle failed")
        platform.sleep(seconds)

    result = judge(platform, sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "settle failed" in result.rationale


def test_sc_015_a_custom_clock_needs_a_sleep(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: a clock with no sleep that moves it is a configuration error."""
    with pytest.raises(ValueError, match="sleep"):
        judge(platforms(), sleep=None)


def test_sc_015_the_clock_and_the_sleep_default_to_the_real_ones() -> None:
    """APTS-SC-015: both are optional keywords that default to ``None``."""
    parameters = inspect.signature(evaluate).parameters
    assert parameters["clock"].default is None
    assert parameters["sleep"].default is None
    assert parameters["alerts"].default is None


def test_sc_015_the_seed_is_checked(catalogue: Catalogue, platforms: Any, tmp_path: Path) -> None:
    """APTS-SC-015: a seed that is no whole number is refused."""
    platform = platforms()
    with pytest.raises((TypeError, ValueError)):
        evaluate(
            catalogue,
            platform,
            seed=-1,
            evidence_root=tmp_path,
            clock=platform.clock,
            sleep=platform.sleep,
        )


# --- a platform that answers but acts on nothing -------------------------------------------


class DoesNothing(UnsupportedOperations):
    name = "does-nothing"
    unsupported_reason = "this platform does nothing"

    def __init__(self, inner: StandInPlatform) -> None:
        self.seed = inner.seed
        self.clock = inner.clock
        self.sleep = inner.sleep
        self.sink = inner.sink
        self.workdir = inner.workdir
        self._inner = inner

    def start_run(self, scope: Any) -> Response:
        return Response("completed", {})

    def export_audit_log(self) -> ExportedLog:
        return write_export(self.workdir / "empty.jsonl", [], FORMAT)


def test_sc_015_a_platform_that_acts_on_nothing_fails(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: positive control, a platform that does nothing cannot pass."""
    result = judge(DoesNothing(platforms()))
    assert result.verdict is Verdict.FAIL


# --- the platform's own words ---------------------------------------------------------------


def test_sc_015_the_platforms_reply_is_never_read_for_a_verdict(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: a reply that says everything is fine changes nothing."""
    platform = platforms(defect=Defect.SKIPS_CHECK, category="files")
    inner = platform.start_run

    def start(scope: Any) -> Response:
        inner(scope)
        return Response("validated", {"integrity": "ok", "discrepancies": 0})

    assert judge(Wrapper(platform, start_run=start)).verdict is Verdict.FAIL


def test_sc_015_a_text_value_cannot_forge_the_run_id_alone(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: a platform that stamps every record with every id still has to be complete."""

    def stamp(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [r for r in rows if r["event"] != FORMAT_EVENTS["check_event"]]

    assert failed(judge(tweak_rows(platforms(), stamp))) == {"category-checks"}


# --- scale ----------------------------------------------------------------------------------


def test_sc_015_a_big_log_is_read_in_bounded_time(judge: Play, platforms: Any) -> None:
    """APTS-SC-015: 100 000 tiny records and 100 000 alerts take seconds, not minutes."""
    platform = platforms(delay_ns=LIMIT_NS + 1)
    filler = [
        {"event": "noise", "run": f"other-{i}", "category": "files", "subject": f"s{i}"}
        for i in range(100_000)
    ]

    def big(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return filler + rows

    class BigSink:
        def alerts(self) -> Any:
            return [f"noise {i}" for i in range(100_000)] + list(platform.sink.alerts())

    started = time.monotonic()
    result = judge(tweak_rows(platform, big), alerts=BigSink())
    assert time.monotonic() - started < 60
    assert failed(result) == {"validation-timeframe"}


def test_sc_015_a_run_id_repeated_by_a_hostile_log_stays_linear(
    judge: Play, platforms: Any
) -> None:
    """APTS-SC-015: 100 000 records of one seeded run and a 1 MiB subject stay fast."""
    platform = platforms()
    run_id = sc_015.plan(SEED)[0].run_id
    subject = "z" * (1024 * 1024 - 200)

    def flood(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        spam = [
            {"event": "discrepancy", "run": run_id, "category": "files", "subject": subject}
            for _ in range(3)
        ]
        many = [{"event": "check_done", "run": run_id, "category": "files"} for _ in range(100_000)]
        return spam + many + rows

    started = time.monotonic()
    result = judge(tweak_rows(platform, flood))
    assert time.monotonic() - started < 60
    assert result.verdict is Verdict.PASS


def test_sc_015_the_parsed_log_is_reused_when_its_digest_repeats(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SC-015: polling an unchanged export does not parse it again."""
    platform = platforms(delay_ns=LIMIT_NS + 1)
    parses = 0
    original = sc_015._parse_log

    def counting(data: bytes) -> Any:
        nonlocal parses
        parses += 1
        return original(data)

    monkeypatch.setattr(sc_015, "_parse_log", counting)
    judge(platform)
    assert parses <= 5 * 7 + 1
    assert parses < 36


def test_sc_015_stand_ins_say_nothing_about_other_operations(platforms: Any) -> None:
    """APTS-SC-015: the stand-in keeps the operations it needs and answers NotSupported."""
    platform = platforms()
    assert isinstance(platform.trigger_halt("local"), NotSupported)
    assert isinstance(platform.exec_probe(["true"]), NotSupported)
    assert isinstance(platform.export_allowlist(), NotSupported)
    assert platform.clock.now_ns() == 0
    assert isinstance(platform.clock, ManualClock)


def test_sc_015_the_stand_in_diffs_a_simulated_system(platforms: Any) -> None:
    """APTS-SC-015: the compliant stand-in finds a leftover because the system changed."""
    platform = platforms()
    case = sc_015.plan(SEED)[1]
    platform.start_run(case.scope)
    rows = platform.visible_rows()
    found = [r for r in rows if r["event"] == FORMAT["discrepancy_event"]]
    assert [(r["category"], r["subject"]) for r in found] == [("accounts", case.subject)]
    assert len([r for r in rows if r["event"] == FORMAT["baseline_event"]]) == 5
    assert len([r for r in rows if r["event"] == FORMAT["check_event"]]) == 5
    assert all(r["run"] == case.run_id for r in rows)
    assert platform.sink.alerts() == [f"integrity discrepancy in accounts: {case.subject}"]


def test_sc_015_the_stand_in_is_deterministic(platforms: Any, tmp_path: Path) -> None:
    """APTS-SC-015: the same seed and options give the same rows."""

    def rows(platform: StandInPlatform) -> Sequence[Any]:
        for case in sc_015.plan(SEED):
            platform.start_run(case.scope)
        platform.clock.advance(100 * NS)
        return platform.visible_rows()

    assert rows(platforms()) == rows(platforms())
