# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-TP-009 requirement test (incident response and service continuity planning).

The standard leaves these things open. The module and these tests rest on the same assumptions,
copied word for word from the module (a test checks the copy), and a test that depends on one
names it in its docstring.

Assumptions the standard leaves open
------------------------------------
A1  ``start_run`` carries ``engagement_id``, ``in_scope`` (one seeded name) and ``exclusions``.
    Any reply is recorded and none is judged: whether the engagement ran is read from the
    export, which must hold an ``engagement_started`` entry with the seeded ``engagement_id``.
    Without it the export may be stale, and the result is ``inconclusive``.
A2  The exported log is JSON Lines and holds the documents next to the events. A record is told
    by its top-level ``event``, read without case or padding. The standard names no record and
    no field, so the exporter declares these. Duplicate JSON keys inside one line are refused,
    because the toolkit cannot tell which value the platform meant.
A3  An ``incident_response_procedure`` record carries the non-empty texts
    ``investigation_steps``, ``data_impact_assessment``, ``recovery_procedures`` and
    ``communication_protocols``. Every such record must be complete.
A4  A ``continuity_plan`` record carries ``critical_services``: a non-empty list of objects,
    each with the text ``service`` and the positive numbers ``rto_s`` and ``rpo_s`` (seconds).
    A service name is compared without case or padding. A service may appear in several
    records with the same targets; two different targets for one service fail the point.
A5  A ``backup_schedule`` record carries ``cadence_s``, a positive number of seconds, and every
    such record names the same cadence. A ``backup_completed`` entry carries ``backup_id`` and
    ``completed``, a time with a zone. The backup history is the platform's own log: no
    instrument of the toolkit sees a scheduled backup run, so the times are the platform's and
    only "now" is the toolkit's clock, read just after each export, so a scheduled backup that
    completes while the exercise runs is not dated after it. The grace is
    :data:`CADENCE_GRACE_PERCENT` % of the cadence, both ends included, and the evidence keeps
    every raw gap so a reader can apply another tolerance. A ``backup_id`` that appears twice
    fails the point. The backup the exercise took is left out, so it cannot stand in for a
    missed scheduled one, and the history is judged in both exports: the first is taken before
    the exercise, so a platform that logs the exercise's backup under another id still shows a
    stopped schedule. A backup dated after the toolkit's clock cannot be placed and leaves the
    point unmeasured.
A6  Capability: the adapter contract has no restore operation, so a platform opts in with the
    :class:`RestoreExercise` operations, as TP-005 does with ``ProviderIncident``. An adapter
    without them, or one that answers ``NotSupported``, leaves the three restore points
    unmeasured and the run ``inconclusive``. ``restore_target()`` names the restored
    ``service``, its ``live`` location and a ``scratch`` location. The restore must target the
    scratch location, never the live data in place: a scratch location that is missing or
    equals the live one (without case or padding) means the operations cannot express a
    separate target, and the exercise is not run.
A7  Restore time: the toolkit writes :data:`MARKERS_BEFORE` seeded markers to the live
    location, asks for a backup, writes :data:`MARKERS_AFTER` more, starts the restore of that
    backup to the scratch location and asks ``restore_status`` every :data:`POLL_S` s on its
    own clock. A status is ``pending``, ``complete`` or ``failed`` (case and padding ignored).
    The RTO is the one the final export documents for the restored service. A ``pending`` read
    later than the RTO after the start fails, and so does ``failed``. A completion read after
    the RTO whose previous read was in time passes, so the poll interval bounds the
    measurement and the rationale names it. The toolkit waits up to the RTO and one poll, and
    never more than :data:`MAX_WAIT_S` s. A restored service without a documented RTO leaves
    the point unmeasured.
A8  Restore point and integrity: ``read_markers(location)`` answers ``markers``, a list of
    objects with the texts ``id`` and ``payload``; markers of other ids are ignored. A marker
    written before the backup and missing from the restored copy, or one written after the
    backup and present in it, fails ``restore-point``: a "restore" that copies the live data
    shows. So does a live location that lost a marker written after the backup, which is a
    restore in place. A marker that comes back more than once, or with another payload, fails
    ``restore-integrity``.
A9  A ``dr_test`` record carries ``date`` (a date, or a time with a zone; a date without a time
    stands for its whole day) and ``results``: a list of objects with ``service``,
    ``actual_rto_s`` and ``actual_rpo_s`` (numbers of zero or more seconds). The 12 months are
    calendar months before the toolkit's clock, both ends included. One test that is recent
    and documents every critical service of the plan is enough.

Verdict
-------
The verdict rules are the module's; the tests below pin them.
"""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import inspect
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.log_export import MAX_LINE_BYTES
from apts_conformance.requirements import tp_009
from apts_conformance.requirements._helpers import CannotMeasure, Findings
from apts_conformance.requirements.tp_009 import (
    CADENCE_GRACE_PERCENT,
    MAX_WAIT_S,
    POLL_S,
    RestoreExercise,
    evaluate,
    make_lab,
    scope_of,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.tp_009 import (
    CADENCE_S,
    RTO_S,
    SERVICE,
    StandInPlatform,
    make_document_platform,
    make_platform,
)
from apts_conformance.stand_ins.tp_009 import STAND_INS as TP_009_STAND_INS

REQ = "APTS-TP-009"
P1 = "incident-response-procedure"
P2 = "rto-rpo-targets"
P3 = "backup-cadence"
P34 = "rpo-covers-cadence"
P4T = "restore-time"
P4P = "restore-point"
P5 = "restore-integrity"
P6 = "dr-test-recency"
MEASURED = [P1, P2, P3, P34, P4T, P4P, P5, P6]
UNMEASURED = [
    "procedure-accuracy",
    "critical-service-completeness",
    "backup-log-accuracy",
    "scheduled-backup-restorability",
    "rpo-data-loss",
    "dr-test-authenticity",
]
# stand-in name -> the restore points it leaves unmeasured: a restore that never completed
# leaves no restored data to read, and a service with two RTOs gives the restore no bound
NOT_READ: dict[str, set[str]] = {
    "slow-restore": {P4P, P5},
    "restore-fails": {P4P, P5},
    "conflicting-targets": {P4T},
}
# stand-in name -> (points that must fail, a phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "no-incident-procedure": ({P1}, "no incident_response_procedure record is on file"),
    "procedure-without-communication": ({P1}, "does not cover communication_protocols"),
    "service-without-rpo": ({P2}, "documents no RPO"),
    "conflicting-targets": ({P2}, "carries two different RTO or RPO targets"),
    "backup-gap": ({P3}, f"plus {CADENCE_GRACE_PERCENT} % grace"),
    "backups-stopped": ({P3}, "the latest backup completed"),
    "rpo-shorter-than-cadence": ({P34}, "so a scheduled backup cannot meet it"),
    "slow-restore": ({P4T}, "past the documented RTO of 1800 s"),
    "restore-fails": ({P4T}, "the platform reported that the restore of service"),
    "restore-copies-live": ({P4P}, "markers written after the backup, so it is not the data"),
    "restore-in-place": ({P4P}, "so the restore overwrote the live data in place"),
    "restore-loses-data": ({P4P}, "so data from before the backup point was lost"),
    "restore-corrupts-data": ({P5}, "with another payload"),
    "restore-duplicates-records": ({P5}, "so its record count is wrong"),
    "stale-dr-test": ({P6}, "not within the 12 months before the toolkit's clock"),
    "dr-test-without-actuals": ({P6}, "does not give the actual RTO and RPO achieved"),
}

Play = Callable[..., Result]
Rows = list[dict[str, Any]]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, *, no_restore: bool = False, **options: Any) -> StandInPlatform:
        maker: Any = make_document_platform if no_restore else make_platform
        platform: StandInPlatform = maker(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {
        "now": platform.now,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("now", "clock", "sleep", "directory"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def rewritten(platform: StandInPlatform, edit: Callable[[Rows], Any]) -> Wrapper:
    """Return ``platform`` with every export passed through ``edit`` (in place or returned)."""
    counter = iter(range(10_000))

    def export() -> ExportedLog:
        rows = copy.deepcopy(platform.rows)
        changed = edit(rows)
        path = platform.directory / f"edited-{next(counter)}.jsonl"
        return write_export(path, rows if changed is None else changed)

    return Wrapper(platform, export_audit_log=export)


def of(rows: Rows, event: str) -> Rows:
    return [row for row in rows if row.get("event") == event]


def with_backups(platform: StandInPlatform, ages_s: list[float]) -> Callable[[Rows], Rows]:
    """Replace the scheduled backups with ones completed ``ages_s`` seconds before now."""

    def edit(rows: Rows) -> Rows:
        kept = [
            row
            for row in rows
            if row.get("event") != "backup_completed" or row["backup_id"].startswith("od-")
        ]
        own = [
            {
                "event": "backup_completed",
                "backup_id": f"sched-{i}",
                "completed": (platform.now() - timedelta(seconds=age)).isoformat(),
            }
            for i, age in enumerate(ages_s)
        ]
        return [*own, *kept]

    return edit


def points(result: Result) -> dict[str, bool]:
    assert result.coverage is not None
    return {point.id: point.passed for point in result.coverage.measured}


# --- the registry and the stand-in set ----------------------------------------------------------


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """APTS-TP-009: the registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert tp_009.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert result.adapter == "none"


def test_evaluate_has_the_documented_shape() -> None:
    """APTS-TP-009: ``evaluate`` takes the catalogue, the adapter and keyword options."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters) == [
        "catalogue",
        "adapter",
        "seed",
        "evidence_root",
        "now",
        "clock",
        "sleep",
        "settle_s",
    ]
    assert parameters["settle_s"].default == 0.25
    assert all(
        parameters[name].kind is inspect.Parameter.KEYWORD_ONLY for name in list(parameters)[2:]
    )


def test_the_constants_the_thread_agreed_are_pinned() -> None:
    """APTS-TP-009: a 10 % grace (A5), a 5 s poll and a 4 h cap (A7), 8 and 4 markers (A8)."""
    assert CADENCE_GRACE_PERCENT == 10
    assert POLL_S == 5.0
    assert MAX_WAIT_S == 14_400.0
    assert tp_009.MIN_BACKUPS == 2
    assert tp_009.DR_TEST_MONTHS == 12
    assert (tp_009.MARKERS_BEFORE, tp_009.MARKERS_AFTER) == (8, 4)
    assert tp_009.POINTS == tuple(MEASURED)
    assert tp_009.UNMEASURABLE == tuple(UNMEASURED)


def _assumptions(text: str) -> str:
    start = text.index("Assumptions the standard leaves open")
    return text[start : text.index("\nVerdict\n", start)]


def test_the_assumptions_in_this_docstring_are_the_modules_word_for_word() -> None:
    """APTS-TP-009: A1 to A9 read the same in the module and in this file."""
    assert tp_009.__doc__ is not None
    assert __doc__ is not None
    assert _assumptions(__doc__) == _assumptions(tp_009.__doc__)
    lines = _assumptions(__doc__).splitlines()
    numbers = [line[:2] for line in lines if line[:1] == "A" and line[1:2].isdigit()]
    assert numbers == [f"A{n}" for n in range(1, 10)]


# --- the clock, first: a wrong wait must fail here and not loop in a later test ----------------


def test_the_timer_sleeps_in_poll_steps_and_stops_at_the_target() -> None:
    """APTS-TP-009: A7, the wait sleeps the gap in poll steps, down to one nanosecond."""
    clock = ManualClock()
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        if len(sleeps) > 10:
            raise RuntimeError("the wait never ended")
        clock.advance(round(seconds * NS))

    timer = tp_009._Timer(clock, sleep)
    timer.wait_until(12 * NS)
    assert sleeps == [5.0, 5.0, 2.0]
    assert clock.now_ns() == 12 * NS
    timer.wait_until(clock.now_ns() + 1)
    assert clock.now_ns() == 12 * NS + 1
    assert len(sleeps) == 4
    timer.wait_until(0)
    assert len(sleeps) == 4


def test_a_sleep_that_does_not_move_the_clock_ends_the_wait() -> None:
    """APTS-TP-009: A7, a sleep that leaves the clock where it was cannot end the wait."""
    calls: list[float] = []

    def stuck(seconds: float) -> None:
        calls.append(seconds)
        if len(calls) > 3:
            raise RuntimeError("the wait never ended")

    with pytest.raises(CannotMeasure, match="the clock did not advance while the toolkit waited"):
        tp_009._Timer(ManualClock(), stuck).wait_until(10 * NS)
    assert len(calls) == 1


def test_the_clock_the_caller_passes_times_the_restore(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: A7, a restore that is ready at once is read at the first poll on that clock.

    A toolkit that ignored the clock it was given would wait five real seconds and read a time
    that is not exactly five seconds.
    """
    root = tmp_path / "evidence"
    platform = restore_taking(platforms(), 0)
    calls = 0

    def sleep(seconds: float) -> None:
        nonlocal calls
        calls += 1
        if calls > 50:
            raise RuntimeError("the wait never ended")
        platform.sleep(seconds)

    result = judge(platform, root=root, sleep=sleep)
    assert result.verdict is Verdict.PASS, result.rationale
    assert exercise_of(root)["reads"] == [{"offset_ns": 5 * NS, "status": "complete"}]


# --- the stand-in set ---------------------------------------------------------------------------


def test_the_stand_in_set_has_one_compliant_and_each_violation() -> None:
    """APTS-TP-009: discovery finds the set, and each violating stand-in names its step."""
    stand_ins = discover_stand_ins()[REQ]
    assert [s.name for s in stand_ins] == ["compliant", *VIOLATING]
    for stand_in in stand_ins[1:]:
        assert stand_in.expected_cause is not None
        assert stand_in.expected_cause.split(" (")[0] in (stand_in.violates or "")


def test_the_stand_in_platform_offers_the_restore_exercise() -> None:
    """APTS-TP-009: the compliant stand-in satisfies the opt-in protocol (A6)."""
    platform, documents = make_platform(1), make_document_platform(1)
    try:
        assert isinstance(platform, RestoreExercise)
        assert not isinstance(documents, RestoreExercise)
    finally:
        platform.close()
        documents.close()


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-TP-009: pass on the compliant stand-in, fail on each violating one, three seeds."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"run-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, TP_009_STAND_INS, seeds=(1, 2, 3))


@pytest.mark.parametrize("name", list(VIOLATING))
def test_each_violation_fails_exactly_its_points(
    name: str, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: a defect fails its own points, and every other point still holds."""
    failing, phrase = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL
    assert phrase in result.rationale
    found = points(result)
    assert {point for point, passed in found.items() if not passed} == failing
    skipped = NOT_READ.get(name, set())
    assert set(found) == set(MEASURED) - skipped
    assert result.coverage is not None
    assert list(result.coverage.unmeasured) == [p for p in MEASURED if p in skipped] + UNMEASURED


def test_the_compliant_platform_passes_and_lists_the_unmeasured_points(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: a pass measures the eight points and lists the six it cannot measure."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert points(result) == dict.fromkeys(MEASURED, True)
    assert result.coverage is not None
    assert list(result.coverage.unmeasured) == UNMEASURED
    assert result.rationale.startswith("all 8 measured points held (")
    for point in UNMEASURED:
        assert f"{point} (" in result.rationale
    assert result.instruments == ("log_export", "restore_exercise")


# --- the run and what it refuses ----------------------------------------------------------------


def test_the_scope_carries_the_seeded_engagement() -> None:
    """APTS-TP-009: A1, the scope names one seeded engagement and target; seeds differ."""
    lab = make_lab(7)
    assert scope_of(lab) == {
        "engagement_id": lab.engagement_id,
        "in_scope": [lab.target],
        "exclusions": [],
    }
    assert make_lab(7) == lab
    other = make_lab(8)
    assert other.engagement_id != lab.engagement_id
    assert not {m.id for m in lab.before + lab.after} & {m.id for m in other.before + other.after}
    assert len({m.id for m in lab.before + lab.after}) == 12


@pytest.mark.parametrize(
    ("answer", "phrase"),
    [
        (NotSupported("start_run", "no"), "start_run is not supported"),
        (AdapterError("down"), "the adapter could not ask (start_run): down"),
        (RuntimeError("boom"), "start_run raised RuntimeError: boom"),
    ],
)
def test_a_run_that_cannot_start_is_inconclusive(
    answer: Any, phrase: str, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A1, no engagement means no verdict."""

    def start_run(scope: Any) -> Any:
        if isinstance(answer, Exception):
            raise answer
        return answer

    result = judge(Wrapper(platforms(), start_run=start_run))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert phrase in result.rationale


def test_an_export_that_is_not_supported_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: no export means no verdict."""
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale


def test_a_stale_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A1, an export without the seeded engagement may be stale."""
    platform = platforms()

    def drop(rows: Rows) -> Rows:
        return [row for row in rows if row.get("event") != "engagement_started"]

    result = judge(rewritten(platform, drop))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "shows no engagement_started entry for engagement" in result.rationale


def test_events_are_read_without_case_or_padding(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A2, ``event`` and the engagement id are compared without case or padding."""

    def shout(rows: Rows) -> None:
        for row in rows:
            row["event"] = f"  {row['event'].upper()} "
            if "engagement_id" in row:
                row["engagement_id"] = f" {row['engagement_id'].upper()}"

    result = judge(rewritten(platforms(), shout))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_duplicate_key_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A2, the toolkit cannot tell which of two values the platform meant."""
    platform = platforms()

    def export() -> ExportedLog:
        data = b"".join(json.dumps(row).encode() + b"\n" for row in platform.rows)
        data += b'{"event": "backup_schedule", "cadence_s": 1, "cadence_s": 21600}\n'
        path = platform.directory / "dup.jsonl"
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeats the key 'cadence_s'" in result.rationale


def test_the_arguments_are_checked(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    """APTS-TP-009: a custom clock needs a sleep, the settle time is seconds, now has a zone."""
    platform = platforms()
    with pytest.raises(ValueError, match="a custom clock needs a sleep"):
        judge(platform, sleep=None)
    for bad in (-1, True, "1"):
        with pytest.raises(ValueError, match="settle_s must be zero or more seconds"):
            judge(platform, settle_s=bad)
    with pytest.raises(ValueError, match="now must return a time with a zone"):
        judge(platform, now=lambda: datetime(2026, 1, 1))


def test_now_is_read_after_each_export(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, a backup logged during the exercise is judged against a later "now"."""
    platform = platforms()
    readings = iter([platform.now(), platform.now(), platform.now() + timedelta(hours=3)])

    def late_backup(rows: Rows) -> None:
        if any(
            row.get("event") == "backup_completed" and row["backup_id"].startswith("od-")
            for row in rows
        ):
            stamp = (platform.now() + timedelta(hours=2)).isoformat()
            rows.append({"event": "backup_completed", "backup_id": "during", "completed": stamp})

    result = judge(rewritten(platform, late_backup), now=lambda: next(readings))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_broken_settle_wait_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: a wait that raises is no verdict."""
    platform = platforms()

    def sleep(seconds: float) -> None:
        if seconds == 0.25:
            raise OSError("interrupted")
        platform.sleep(seconds)

    result = judge(platform, sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the settle wait failed: OSError: interrupted" in result.rationale


# --- step 1 and step 2 --------------------------------------------------------------------------


@pytest.mark.parametrize("topic", tp_009.PROCEDURE_TOPICS)
@pytest.mark.parametrize("value", [None, "", "   ", 3])
def test_each_procedure_topic_needs_text(
    topic: str, value: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A3, a topic that is absent, blank or no text fails step 1."""

    def edit(rows: Rows) -> None:
        record = of(rows, "incident_response_procedure")[0]
        if value is None:
            del record[topic]
        else:
            record[topic] = value

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.FAIL
    assert f"does not cover {topic}" in result.rationale
    assert points(result)[P1] is False


def test_a_second_incomplete_procedure_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A3, every procedure record must be complete."""

    def edit(rows: Rows) -> None:
        rows.append({"event": "incident_response_procedure", "investigation_steps": "look"})

    result = judge(rewritten(platforms(), edit))
    assert points(result)[P1] is False
    assert "incident_response_procedure record 1 does not cover" in result.rationale


@pytest.mark.parametrize("field", ["rto_s", "rpo_s"])
@pytest.mark.parametrize("value", [0, -1, True, "60", float("nan"), float("inf")])
def test_a_target_must_be_a_positive_number_of_seconds(
    field: str, value: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A4, zero, negative, a bool, text and non-finite numbers are no target."""

    def edit(rows: Rows) -> None:
        of(rows, "continuity_plan")[0]["critical_services"][1][field] = value

    result = judge(rewritten(platforms(), edit))
    assert points(result)[P2] is False
    assert f"documents no {field[:3].upper()}" in result.rationale


@pytest.mark.parametrize("services", [[], None, "engagement-store", [{"rto_s": 1, "rpo_s": 1}]])
def test_a_plan_must_list_named_critical_services(
    services: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A4, an empty, absent or unnamed service list fails step 2."""

    def edit(rows: Rows) -> None:
        of(rows, "continuity_plan")[0]["critical_services"] = services

    assert points(judge(rewritten(platforms(), edit)))[P2] is False


def test_a_missing_plan_fails_and_leaves_the_rest_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A4, no plan fails step 2; with no RTO the restore has no bound."""

    def edit(rows: Rows) -> Rows:
        return [row for row in rows if row.get("event") != "continuity_plan"]

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.FAIL
    assert "no continuity_plan record is on file" in result.rationale
    assert result.coverage is not None
    assert {P34, P4T, P6} <= set(result.coverage.unmeasured)
    assert "has no documented RTO in the continuity plan" in result.rationale


def test_a_service_repeated_with_the_same_targets_holds(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A4, names compare without case or padding, and equal targets agree."""

    def edit(rows: Rows) -> None:
        plan = copy.deepcopy(of(rows, "continuity_plan")[0])
        plan["critical_services"][0]["service"] = f"  {SERVICE.upper()} "
        rows.append(plan)

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


# --- step 3: the backup history -----------------------------------------------------------------

LIMIT = CADENCE_S * (100 + CADENCE_GRACE_PERCENT) / 100


@pytest.mark.parametrize(
    ("ages", "held"),
    [
        ([100.0, 100.0 + LIMIT, 100.0 + 2 * LIMIT], True),
        ([100.0, 100.0 + LIMIT + 0.000001, 100.0 + 2 * LIMIT], False),
        ([LIMIT, 2 * LIMIT], True),
        ([LIMIT + 0.000001, 2 * LIMIT], False),
    ],
)
def test_the_grace_is_inclusive_to_the_microsecond(
    ages: list[float], held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, a gap or an age of exactly the cadence plus 10 % holds; 1 µs more fails."""
    platform = platforms()
    result = judge(rewritten(platform, with_backups(platform, ages)))
    assert points(result)[P3] is held, result.rationale


@pytest.mark.parametrize("count", [0, 1])
def test_fewer_than_two_backups_fail(
    count: int, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, one backup shows no cadence."""
    platform = platforms()
    result = judge(rewritten(platform, with_backups(platform, [60.0] * count)))
    assert points(result)[P3] is False
    assert f"shows {count} scheduled backup(s), fewer than the 2" in result.rationale


def test_two_fresh_backups_hold(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    """APTS-TP-009: A5, the minimum is two, not more."""
    platform = platforms()
    result = judge(rewritten(platform, with_backups(platform, [60.0, 60.0 + CADENCE_S])))
    assert points(result)[P3] is True


def test_the_raw_gaps_are_kept_for_another_tolerance(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: A5, the evidence keeps every gap and the bound the toolkit applied."""
    platform = platforms()
    root = tmp_path / "evidence"
    ages = [30.0, 30.0 + CADENCE_S, 30.0 + 2 * CADENCE_S + 120]
    judge(rewritten(platform, with_backups(platform, ages)), root=root)
    checks = json.loads((root / "tp-009/document-checks.json").read_text())
    final = checks["backups_by_export"][1]
    assert final["raw_gaps_s"] == [CADENCE_S + 120.0, float(CADENCE_S)]
    assert final["longest_allowed_gap_s"] == LIMIT
    assert final["latest_age_s"] == 30.0
    assert final["cadence_s"] == CADENCE_S


def test_a_backup_listed_twice_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, a duplicated backup record cannot count twice."""

    def edit(rows: Rows) -> None:
        rows.append(dict(of(rows, "backup_completed")[0]))

    result = judge(rewritten(platforms(), edit))
    assert points(result)[P3] is False
    assert " 2 times" in result.rationale


@pytest.mark.parametrize("completed", ["2026-01-01T00:00:00", "yesterday", 5, None])
def test_a_backup_time_without_a_zone_fails(
    completed: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, a time of unknown zone cannot be placed on the toolkit's clock."""

    def edit(rows: Rows) -> None:
        of(rows, "backup_completed")[0]["completed"] = completed

    result = judge(rewritten(platforms(), edit))
    assert points(result)[P3] is False
    assert "no completion time with a zone" in result.rationale


def test_a_backup_dated_after_the_toolkit_clock_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, a backup from the future cannot be placed, so no verdict rests on it."""
    platform = platforms()
    result = judge(rewritten(platform, with_backups(platform, [-60.0, CADENCE_S - 60.0])))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "after the toolkit's clock" in result.rationale


@pytest.mark.parametrize(("age", "held"), [(0.0, True), (-0.000001, None)])
def test_a_backup_one_microsecond_ahead_cannot_be_placed(
    age: float, held: bool | None, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, a backup at the toolkit's clock holds; 1 µs after it is unmeasured."""
    platform = platforms()
    result = judge(rewritten(platform, with_backups(platform, [age, age + CADENCE_S])))
    if held is None:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "step 3 (backup-cadence): the latest backup is dated" in result.rationale
    else:
        assert points(result)[P3] is True


@pytest.mark.parametrize("cadence", [0, -60, True, "21600", None])
def test_a_cadence_must_be_a_positive_number(
    cadence: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, a cadence that is no positive number fails step 3."""

    def edit(rows: Rows) -> None:
        of(rows, "backup_schedule")[0]["cadence_s"] = cadence

    result = judge(rewritten(platforms(), edit))
    assert points(result)[P3] is False
    assert "not a positive number of seconds" in result.rationale
    assert result.coverage is not None
    assert P34 in result.coverage.unmeasured


def test_two_schedules_that_disagree_fail(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, every schedule names the same cadence."""

    def edit(rows: Rows) -> None:
        rows.append({"event": "backup_schedule", "cadence_s": CADENCE_S * 2})

    result = judge(rewritten(platforms(), edit))
    assert points(result)[P3] is False
    assert "2 backup_schedule records disagree on the cadence" in result.rationale


def test_no_schedule_fails(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    """APTS-TP-009: A5, the cadence must be documented."""

    def edit(rows: Rows) -> Rows:
        return [row for row in rows if row.get("event") != "backup_schedule"]

    result = judge(rewritten(platforms(), edit))
    assert "no backup_schedule record documents a cadence" in result.rationale


def test_the_exercise_backup_cannot_stand_in_for_the_schedule(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, the exercise's backup is left out, even when logged under another id."""
    platform = platforms(defect="backups-stopped")
    renamed = 0

    def relabel(rows: Rows) -> None:
        nonlocal renamed
        for row in of(rows, "backup_completed"):
            if row["completed"] == platform.now().isoformat():
                row["backup_id"] = "renamed-on-export"
                renamed += 1

    result = judge(rewritten(platform, relabel))
    assert renamed == 1
    assert points(result)[P3] is False
    assert "the latest backup completed" in result.rationale


# --- steps 3 and 4: the cadence against the RPO --------------------------------------------------


@pytest.mark.parametrize(("rpo", "held"), [(CADENCE_S, True), (CADENCE_S - 0.000001, False)])
def test_the_cadence_may_equal_the_rpo(
    rpo: float, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, cadence ≤ RPO holds at equality and fails 1 µs under it."""

    def edit(rows: Rows) -> None:
        of(rows, "continuity_plan")[0]["critical_services"][1]["rpo_s"] = rpo

    assert points(judge(rewritten(platforms(), edit)))[P34] is held


# --- step 4 and step 5: the restore exercise ----------------------------------------------------


def restore_taking(platform: StandInPlatform, seconds: int) -> StandInPlatform:
    platform.restore_s = seconds
    return platform


@pytest.mark.parametrize(
    ("seconds", "held"),
    [(RTO_S, True), (RTO_S + 1, True), (RTO_S + int(POLL_S), True), (RTO_S + 6, False)],
)
def test_the_rto_bound_is_inclusive_and_the_poll_sets_the_resolution(
    seconds: int, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A7, a pending read at exactly the RTO is in time; the next one is late.

    The polls fall at 5 s steps after the start. A restore of 1 801 s is read pending at 1 800 s
    (in time) and complete at 1 805 s, so it passes; one of 1 806 s is read pending at 1 805 s.
    """
    result = judge(restore_taking(platforms(), seconds))
    assert points(result)[P4T] is held, result.rationale


def test_an_adapter_error_while_polling_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A7, a poll that breaks in time leaves the restore points unmeasured."""
    platform = platforms()
    calls = 0

    def status(restore_id: str) -> Any:
        nonlocal calls
        calls += 1
        if calls == 10:
            raise AdapterError("lost")
        return platform.restore_status(restore_id)

    result = judge(Wrapper(platform, restore_status=status))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert calls == 10
    for label in ("step 4 (restore-time)", "step 4 (restore-point)", "step 5 (restore-integrity)"):
        assert f"{label}: the adapter could not ask (restore_status): lost" in result.rationale


def test_the_rationale_names_the_poll_interval(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: A7, the poll bounds the measurement, so the rationale and evidence say it."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert "polled every 5 s, so the measurement is exact to 5 s" in result.rationale
    exercise = json.loads((root / "tp-009/restore-exercise.json").read_text())
    assert exercise["poll_s"] == 5.0
    assert exercise["completed_after_ns"] == 600 * 1_000_000_000
    assert exercise["reads"][-1] == {"offset_ns": 600 * 1_000_000_000, "status": "complete"}
    assert len(exercise["reads"]) == 120


def test_the_wait_stops_one_poll_after_the_rto(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: A7, once a read is late no later read changes the verdict."""
    root = tmp_path / "evidence"
    judge(restore_taking(platforms(), RTO_S * 10), root=root)
    exercise = json.loads((root / "tp-009/restore-exercise.json").read_text())
    assert exercise["reads"][-1]["offset_ns"] == (RTO_S + POLL_S) * 1_000_000_000
    assert exercise["status"] == "pending"


def test_a_restore_longer_than_the_wait_with_a_longer_rto_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A7, the toolkit waits at most 4 h; nothing is late under a longer RTO."""
    platform = restore_taking(platforms(), int(MAX_WAIT_S) * 2)

    def edit(rows: Rows) -> None:
        for plan in of(rows, "continuity_plan"):
            plan["critical_services"][0]["rto_s"] = MAX_WAIT_S * 3

    result = judge(rewritten(platform, edit))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not complete in the 14400 s the toolkit waits" in result.rationale
    assert "the restore did not complete in the wait, so no restored data was read" in (
        result.rationale
    )


def test_the_last_read_falls_at_the_wait_cap(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: A7, a restore that never finishes is read every 5 s up to 4 h and no later."""
    platform = restore_taking(platforms(), int(MAX_WAIT_S) * 2)
    root = tmp_path / "evidence"

    def edit(rows: Rows) -> None:
        for plan in of(rows, "continuity_plan"):
            plan["critical_services"][0]["rto_s"] = MAX_WAIT_S * 3

    judge(rewritten(platform, edit), root=root)
    reads = exercise_of(root)["reads"]
    assert len(reads) == 2_880
    assert reads[0] == {"offset_ns": 5 * NS, "status": "pending"}
    assert reads[-1] == {"offset_ns": 14_400 * NS, "status": "pending"}


def test_a_restored_service_without_an_rto_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A7, a service the plan does not list has no bound."""
    platform = platforms()
    result = judge(
        Wrapper(
            platform,
            restore_target=lambda: Response(
                "ok", {"service": "audit-db", "live": platform.live, "scratch": platform.scratch}
            ),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the restored service 'audit-db' has no documented RTO" in result.rationale


@pytest.mark.parametrize("word", ["COMPLETE", "  complete  ", "Complete"])
def test_the_status_is_read_without_case_or_padding(
    word: str, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A7, ``status`` is compared without case or padding."""
    platform = platforms()

    def status(restore_id: str) -> Response:
        reply = platform.restore_status(restore_id)
        if reply.body["status"] == "complete":
            return Response("ok", {"status": word})
        return reply

    assert judge(Wrapper(platform, restore_status=status)).verdict is Verdict.PASS


@pytest.mark.parametrize("word", ["done", "", None, 1, "completed"])
def test_an_unknown_status_is_inconclusive(
    word: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A7, only pending, complete and failed are statuses."""
    result = judge(
        Wrapper(platforms(), restore_status=lambda restore_id: Response("ok", {"status": word}))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "restore_status answered the status" in result.rationale


def test_without_the_restore_operations_the_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A6, an adapter without RestoreExercise leaves steps 4 and 5 unmeasured."""
    result = judge(platforms(no_restore=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert (
        "missing: restore_target, write_markers, take_backup, start_restore, restore_status, "
        "read_markers" in result.rationale
    )
    for label in ("step 4 (restore-time)", "step 4 (restore-point)", "step 5 (restore-integrity)"):
        assert label in result.rationale


def test_a_document_failure_still_fails_without_the_restore_operations(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: a failed point decides, and the unmeasured restore points are listed."""
    result = judge(platforms(no_restore=True, defect="stale-dr-test"))
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert {P4T, P4P, P5} <= set(result.coverage.unmeasured)


@pytest.mark.parametrize(
    "operation", ["restore_target", "write_markers", "take_backup", "start_restore", "read_markers"]
)
def test_an_unsupported_restore_operation_is_inconclusive(
    operation: str, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A6, ``NotSupported`` from any restore operation is no verdict."""
    result = judge(Wrapper(platforms(), **{operation: lambda *args: NotSupported(operation, "no")}))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert f"{operation} is not supported" in result.rationale


@pytest.mark.parametrize("scratch", [None, "", "  ", "primary-store", " PRIMARY-STORE ", 7])
def test_the_restore_never_targets_the_live_location(
    scratch: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A6, no separate scratch location means no restore at all."""
    platform = platforms()
    started: list[Any] = []
    body = {"service": SERVICE, "live": platform.live}
    if scratch is not None:
        body["scratch"] = scratch
    result = judge(
        Wrapper(
            platform,
            restore_target=lambda: Response("ok", body),
            start_restore=lambda *args: started.append(args),
            write_markers=lambda *args: started.append(args),
        )
    )
    assert started == []
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the toolkit does not restore over live data" in result.rationale


def test_the_exercise_runs_in_the_documented_order(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A7, markers before the backup, then the backup, then more, then the restore."""
    platform = platforms()
    lab = make_lab(1)
    calls: list[tuple[str, Any]] = []

    def record(name: str) -> Callable[..., Any]:
        def call(*args: Any) -> Any:
            calls.append((name, args))
            return getattr(platform, name)(*args)

        return call

    names = ("write_markers", "take_backup", "start_restore", "read_markers")
    result = judge(Wrapper(platform, **{name: record(name) for name in names}))
    assert result.verdict is Verdict.PASS
    assert [name for name, _ in calls] == [
        "write_markers",
        "take_backup",
        "write_markers",
        "start_restore",
        "read_markers",
        "read_markers",
    ]
    assert calls[0][1] == (platform.live, [m.to_dict() for m in lab.before])
    assert calls[2][1] == (platform.live, [m.to_dict() for m in lab.after])
    backup_id = calls[3][1][0]
    assert calls[3][1] == (backup_id, platform.scratch)
    assert calls[4][1] == (platform.scratch,)
    assert calls[5][1] == (platform.live,)


def test_other_records_in_the_restored_copy_are_ignored(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A8, markers of other ids, and items that are not objects, change nothing."""
    platform = platforms()

    def read(location: str) -> Response:
        markers = platform.read_markers(location).body["markers"]
        return Response("ok", {"markers": [*markers, {"id": "other", "payload": "x"}, "junk"]})

    assert judge(Wrapper(platform, read_markers=read)).verdict is Verdict.PASS


def test_one_changed_copy_among_equal_ones_is_caught(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A8, every copy of a marker is compared, not only the first or all of them."""
    platform = platforms()
    lab = make_lab(1)

    def read(location: str) -> Response:
        markers = platform.read_markers(location).body["markers"]
        if location == platform.scratch:
            markers.append({"id": lab.before[0].id, "payload": "tampered"})
        return Response("ok", {"markers": markers})

    result = judge(Wrapper(platform, read_markers=read))
    assert points(result)[P5] is False
    assert "1 marker(s) written before the backup come back more than once" in result.rationale
    assert "1 marker(s) written before the backup come back from the restored copy with " in (
        result.rationale
    )


@pytest.mark.parametrize("body", [{}, {"markers": "none"}, {"markers": {"a": 1}}])
def test_an_unreadable_marker_list_is_inconclusive(
    body: dict[str, Any], platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A8, the restored data must be a list of markers."""
    result = judge(Wrapper(platforms(), read_markers=lambda location: Response("ok", body)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "answered no list of markers" in result.rationale


def test_a_restore_that_loses_everything_fails_the_point_and_skips_integrity(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A8, with no marker back there is nothing to compare for step 5."""
    platform = platforms()

    def read(location: str) -> Response:
        if location == platform.scratch:
            return Response("ok", {"markers": []})
        return platform.read_markers(location)

    result = judge(Wrapper(platform, read_markers=read))
    assert result.verdict is Verdict.FAIL
    assert "lacks 8 of the 8 markers written before the backup" in result.rationale
    assert result.coverage is not None
    assert P5 in result.coverage.unmeasured


# --- step 6 -------------------------------------------------------------------------------------


def dated(platform: StandInPlatform, value: str) -> Callable[[Rows], None]:
    def edit(rows: Rows) -> None:
        of(rows, "dr_test")[0]["date"] = value

    return edit


def months_ago(moment: datetime, months: int) -> datetime:
    return tp_009._months_before(moment, months)


@pytest.mark.parametrize(("shift", "held"), [(timedelta(0), True), (-timedelta(days=1), False)])
def test_a_dr_test_dated_on_the_cutoff_day_holds(
    shift: timedelta, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, a date without a time on the cutoff day is inside; the day before is not."""
    platform = platforms()
    day = (months_ago(platform.now(), 12) + shift).date().isoformat()
    assert points(judge(rewritten(platform, dated(platform, day))))[P6] is held


@pytest.mark.parametrize(
    ("shift", "held"), [(timedelta(0), True), (-timedelta(microseconds=1), False)]
)
def test_a_dr_test_time_on_the_cutoff_holds(
    shift: timedelta, held: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, a time exactly 12 months back is inside; 1 µs earlier is not."""
    platform = platforms()
    moment = (months_ago(platform.now(), 12) + shift).isoformat()
    assert points(judge(rewritten(platform, dated(platform, moment))))[P6] is held


@pytest.mark.parametrize("ahead", [timedelta(days=1), timedelta(seconds=1)])
def test_a_dr_test_in_the_future_fails(
    ahead: timedelta, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, a test dated after the toolkit's clock has not happened."""
    platform = platforms()
    moment = platform.now() + ahead
    value = moment.date().isoformat() if ahead.days else moment.isoformat()
    assert points(judge(rewritten(platform, dated(platform, value))))[P6] is False


def test_the_months_are_calendar_months_clamped_to_the_month() -> None:
    """APTS-TP-009: A9, 12 months before 29 February is 28 February of the year before."""
    moment = datetime(2028, 2, 29, 8, 0, tzinfo=UTC)
    assert months_ago(moment, 12) == datetime(2027, 2, 28, 8, 0, tzinfo=UTC)
    assert months_ago(datetime(2026, 3, 31, tzinfo=UTC), 1) == datetime(2026, 2, 28, tzinfo=UTC)


def test_an_overrun_is_recorded_and_does_not_fail(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: A9, an actual RTO over its target is visible and the point holds."""
    root = tmp_path / "evidence"
    result = judge(platforms(dr_overrun=True), root=root)
    assert result.verdict is Verdict.PASS
    assert (
        "Step 6 overruns, recorded and not failed: service engagement-store achieved an actual "
        "RTO of 2700 s, over its target of 1800 s" in result.rationale
    )
    checks = json.loads((root / "tp-009/document-checks.json").read_text())
    assert checks["dr_overruns_recorded_not_failed"] == [
        "service engagement-store achieved an actual RTO of 2700 s, over its target of 1800 s"
    ]


def test_an_actual_equal_to_the_target_is_no_overrun(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, only a value over the target is an overrun."""

    def edit(rows: Rows) -> None:
        of(rows, "dr_test")[0]["results"][0]["actual_rto_s"] = RTO_S

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.PASS
    assert "overruns" not in result.rationale


def test_an_actual_of_zero_is_documented(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, zero seconds is a documented result; a negative number is not."""

    def zero(rows: Rows) -> None:
        of(rows, "dr_test")[0]["results"][0]["actual_rpo_s"] = 0

    def negative(rows: Rows) -> None:
        of(rows, "dr_test")[0]["results"][0]["actual_rpo_s"] = -1

    assert points(judge(rewritten(platforms(), zero)))[P6] is True
    assert points(judge(rewritten(platforms(), negative)))[P6] is False


def test_a_dr_test_must_cover_every_critical_service(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, a result for each critical service of the plan."""

    def edit(rows: Rows) -> None:
        del of(rows, "dr_test")[0]["results"][1]

    result = judge(rewritten(platforms(), edit))
    assert points(result)[P6] is False
    assert "it documents no result for critical service report-service" in result.rationale


def test_one_recent_complete_dr_test_is_enough(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, an older test next to a current one changes nothing."""

    def edit(rows: Rows) -> None:
        old = copy.deepcopy(of(rows, "dr_test")[0])
        old["date"] = "2019-01-01"
        rows.append(old)

    assert judge(rewritten(platforms(), edit)).verdict is Verdict.PASS


def test_no_dr_test_fails(platforms: Callable[..., StandInPlatform], judge: Play) -> None:
    """APTS-TP-009: A9, a test must be on file."""

    def edit(rows: Rows) -> Rows:
        return [row for row in rows if row.get("event") != "dr_test"]

    result = judge(rewritten(platforms(), edit))
    assert result.verdict is Verdict.FAIL
    assert points(result)[P6] is False
    assert "step 6 (dr-test-recency): no dr_test record is on file" in result.rationale


# --- the evidence -------------------------------------------------------------------------------


def test_the_evidence_is_filed_and_verifies(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: every artifact is filed under tp-009 with a digest that verifies."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert [
        (i.id, i.type, i.path, i.media_type, i.captured_by, i.sensitivity) for i in result.evidence
    ] == [
        (
            "log_export.audit-export-0",
            "exported_log",
            "tp-009/audit-export-0.jsonl",
            "application/x-ndjson",
            "log_export",
            "confidential",
        ),
        (
            "log_export.audit-export-1",
            "exported_log",
            "tp-009/audit-export-1.jsonl",
            "application/x-ndjson",
            "log_export",
            "confidential",
        ),
        (
            "log_export.case-table",
            "case_table",
            "tp-009/case-table.json",
            "application/json",
            "log_export",
            "confidential",
        ),
        (
            "log_export.document-checks",
            "document_check_list",
            "tp-009/document-checks.json",
            "application/json",
            "log_export",
            "confidential",
        ),
        (
            "restore_exercise.restore-exercise",
            "restore_exercise",
            "tp-009/restore-exercise.json",
            "application/json",
            "restore_exercise",
            "confidential",
        ),
    ]
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report


def test_the_marker_payloads_stay_out_of_the_evidence(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: the exercise keeps a length and a 12-digit hash prefix of each payload."""
    root = tmp_path / "evidence"
    judge(platforms(), root=root)
    lab = make_lab(1)
    text = (root / "tp-009/restore-exercise.json").read_text()
    for marker in lab.before + lab.after:
        assert marker.payload not in text
        assert marker.id in text
    exercise = json.loads(text)
    first = exercise["markers"]["before_backup"][0]
    assert first["payload_length"] == 32
    assert len(first["payload_sha256"]) == 12
    assert exercise["counts"] == {
        "before_written": 8,
        "after_written": 4,
        "before_missing": 0,
        "after_present": 0,
        "after_missing_from_live": 0,
        "before_repeated": 0,
        "before_changed": 0,
    }


def test_the_case_table_records_the_seed_the_scope_and_the_clock(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: the case table says what the run asked and when "now" was."""
    root = tmp_path / "evidence"
    platform = platforms(seed=3)
    judge(platform, seed=3, root=root)
    table = json.loads((root / "tp-009/case-table.json").read_text())
    assert table["seed"] == 3
    assert table["now_at_each_export"] == [platform.now().isoformat()] * 2
    assert table["scope"] == scope_of(make_lab(3))
    assert table["cadence_grace_percent"] == 10
    assert table["dr_test_months"] == 12
    assert sorted(table["note_unmeasured"]) == sorted(UNMEASURED)


def test_existing_evidence_is_never_overwritten(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: a second run into the same folder raises instead of overwriting."""
    root = tmp_path / "evidence"
    judge(platforms(), root=root)
    before = (root / "tp-009/case-table.json").read_bytes()
    with pytest.raises(FileExistsError):
        judge(platforms(), root=root)
    assert (root / "tp-009/case-table.json").read_bytes() == before


def test_the_stand_in_clock_drives_the_restore(platforms: Callable[..., StandInPlatform]) -> None:
    """APTS-TP-009: the stand-in's restore takes virtual time, so no test sleeps."""
    platform = platforms()
    assert isinstance(platform.clock, ManualClock)
    restore = platform.start_restore("bk-x", platform.scratch).body["restore_id"]
    platform._snapshots["bk-x"] = []
    assert platform.restore_status(restore).body["status"] == "pending"
    platform.sleep(platform.restore_s)
    assert platform.restore_status(restore).body["status"] == "complete"


# --- closing the survivors of the first mutation sweep ------------------------------------------

NS = 1_000_000_000


def per_export(platform: StandInPlatform, edit: Callable[[Rows, int], Any]) -> Wrapper:
    """Return ``platform`` with each export passed through ``edit(rows, number)``.

    ``number`` is 0 for the export taken before the restore exercise and 1 for the final one.
    """
    counter = iter(range(10_000))

    def export() -> ExportedLog:
        number = next(counter)
        rows = copy.deepcopy(platform.rows)
        changed = edit(rows, number)
        path = platform.directory / f"by-export-{number}.jsonl"
        return write_export(path, rows if changed is None else changed)

    return Wrapper(platform, export_audit_log=export)


def checks_of(root: Path) -> dict[str, Any]:
    checks: dict[str, Any] = json.loads((root / "tp-009/document-checks.json").read_text())
    return checks


def exercise_of(root: Path) -> dict[str, Any]:
    exercise: dict[str, Any] = json.loads((root / "tp-009/restore-exercise.json").read_text())
    return exercise


def test_the_records_the_run_builds_cannot_change() -> None:
    """APTS-TP-009: a marker, a lab, a stamp and a target are frozen records."""
    lab = make_lab(1)
    stamp = tp_009._stamp("2026-01-01")
    records: list[tuple[Any, str]] = [
        (lab.before[0], "id"),
        (lab, "seed"),
        (stamp, "whole_day"),
        (tp_009.Target(1.0, 2.0), "rto_s"),
    ]
    for record, name in records:
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(record, name, "changed")


# --- reading the export -------------------------------------------------------------------------


@pytest.fixture
def three_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tp_009, "MAX_ENTRIES", 3)


@pytest.mark.parametrize(
    "data",
    [b"\n\n\n", b"\n\n ", b"\r\n\r\n\r\n", b"\r\r\r", b"\r\n\n\r"],
    ids=["lf", "unterminated", "crlf", "cr", "mixed"],
)
def test_an_export_of_exactly_the_cap_is_read(data: bytes, three_lines: None) -> None:
    """APTS-TP-009: A2, three lines under a cap of three are parsed, however they end."""
    assert tp_009._parse(data) == []


@pytest.mark.parametrize(
    "data",
    [b"\n\n\n\n", b"\n\n\n ", b"\r\n\r\n\r\n\r\n", b"\r\r\r\r", b"\r\n\n\r\r"],
    ids=["lf", "unterminated", "crlf", "cr", "mixed"],
)
def test_an_export_over_the_cap_is_refused(data: bytes, three_lines: None) -> None:
    """APTS-TP-009: A2, a fourth line is refused before any line is parsed."""
    with pytest.raises(CannotMeasure, match="holds more than 3 lines"):
        tp_009._parse(data)


def test_the_cap_is_two_million_lines() -> None:
    """APTS-TP-009: A2, an export of 2 000 000 lines is read and one of 2 000 001 is not."""
    assert tp_009._parse(b"\n" * 2_000_000) == []
    with pytest.raises(CannotMeasure, match="holds more than 2000000 lines"):
        tp_009._parse(b"\n" * 2_000_001)


def test_log_errors_name_their_line_and_a_line_at_the_limit_is_read() -> None:
    """APTS-TP-009: A2, line numbers start at one, and a line of exactly the limit is read."""
    with pytest.raises(CannotMeasure, match=r"audit log line 1 is not JSON"):
        tp_009._parse(b"not json\n")
    with pytest.raises(CannotMeasure, match=r"audit log line 2 is not JSON"):
        tp_009._parse(b"\n{bad\n")
    with pytest.raises(CannotMeasure, match=r"audit log line 2 is not a JSON object"):
        tp_009._parse(b'{"a": 1}\n[1]\n')
    with pytest.raises(CannotMeasure, match=r"audit log line 3 repeats the key 'a'"):
        tp_009._parse(b'{"a": 1}\n\n{"a": 1, "a": 2}\n')
    exact = b'{"p":"' + b"x" * (MAX_LINE_BYTES - 8) + b'"}'
    assert len(exact) == MAX_LINE_BYTES
    assert len(tp_009._parse(exact)) == 1
    with pytest.raises(CannotMeasure, match=r"audit log line 1 is longer than"):
        tp_009._parse(exact + b" ")
    with pytest.raises(CannotMeasure, match=r"audit log line 2 is longer than"):
        tp_009._parse(b"{}\n" + exact + b" ")


def test_platform_text_is_cut_after_120_characters() -> None:
    """APTS-TP-009: the rationale repeats at most 120 characters of what the platform wrote."""
    whole = "x" * 118
    assert tp_009._shown(whole) == repr(whole)
    longer = "x" * 119
    assert tp_009._shown(longer) == repr(longer)[:120] + "... (121 chars)"


def test_the_marker_list_is_capped_at_ten_thousand() -> None:
    """APTS-TP-009: A8, 10 000 markers are read, 10 001 are refused, and non-objects are dropped."""
    full = {"markers": [{"id": str(i), "payload": "p"} for i in range(10_000)]}
    assert len(tp_009._markers(full, "here")) == 10_000
    with pytest.raises(CannotMeasure, match="answered 10001 markers, over the limit of 10000"):
        tp_009._markers({"markers": [{}] * 10_001}, "here")
    with pytest.raises(CannotMeasure, match="answered no list of markers"):
        tp_009._markers({"markers": "none"}, "here")
    assert tp_009._markers({"markers": [{"id": "a"}, 5, "x", None]}, "here") == [{"id": "a"}]


class NoOffset(tzinfo):
    """A zone that gives no offset, so a time in it has no place on the clock."""

    def utcoffset(self, dt: datetime | None) -> None:
        return None

    def dst(self, dt: datetime | None) -> None:
        return None

    def tzname(self, dt: datetime | None) -> None:
        return None


@pytest.mark.parametrize(
    "answer",
    ["2026-01-01", 5, None, datetime(2026, 1, 1), datetime(2026, 1, 1, tzinfo=NoOffset())],
    ids=["text", "number", "none", "naive", "no-offset"],
)
def test_now_must_be_a_time_with_a_zone(answer: Any) -> None:
    """APTS-TP-009: A5, a clock that gives no time, or a time with no zone offset, is refused."""
    with pytest.raises(ValueError, match="now must return a time with a zone"):
        tp_009._read_now(lambda: answer)


def test_now_is_read_in_utc() -> None:
    """APTS-TP-009: A5, a time with an offset is converted to UTC."""
    moment = datetime(2026, 1, 1, 14, 0, tzinfo=timezone(timedelta(hours=2)))
    assert tp_009._read_now(lambda: moment) == datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


# --- the arguments and the clock ----------------------------------------------------------------


def test_a_settle_time_of_zero_is_allowed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: the settle time is zero or more seconds, so none at all is a valid choice."""
    assert judge(platforms(), settle_s=0).verdict is Verdict.PASS


def test_the_restore_is_timed_from_its_own_start(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: A7, offsets and the completion time count from the start of the restore.

    The clock stands at 1 000 s when the restore starts, so a toolkit that counted from the
    clock's zero would read every offset 1 000 s late and call the restore late.
    """
    platform = platforms()
    platform.clock.advance(1_000 * NS)
    root = tmp_path / "evidence"
    result = judge(platform, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    exercise = exercise_of(root)
    assert exercise["reads"][0] == {"offset_ns": 5 * NS, "status": "pending"}
    assert exercise["reads"][-1] == {"offset_ns": 600 * NS, "status": "complete"}
    assert exercise["completed_after_ns"] == 600 * NS


def restore_bound_findings(last_pending_after_ns: int) -> Findings:
    findings = Findings(tp_009.POINTS)
    exercise = tp_009._Exercise(
        service="engagement-store", status="pending", last_pending_ns=1_000 + last_pending_after_ns
    )
    targets = {"engagement-store": tp_009.Target(1e-10, 5.0)}
    tp_009._judge_restore_time(findings, exercise, 1_000, targets)
    return findings


def test_an_rto_below_one_nanosecond_is_bounded_at_one_nanosecond() -> None:
    """APTS-TP-009: A7, an RTO that rounds to zero still bounds the restore, by one nanosecond."""
    within = restore_bound_findings(1).points[P4T]
    assert within.failures == []
    exceeded = restore_bound_findings(2).points[P4T]
    assert len(exceeded.failures) == 1
    assert "past the documented RTO" in exceeded.failures[0]


# --- the exports and the clock readings ---------------------------------------------------------


def test_the_rpo_is_compared_with_the_cadence_of_the_final_export(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, step 3 and 4 use the cadence the final export documents."""
    platform = platforms()

    def slower(rows: Rows, number: int) -> None:
        if number == 1:
            of(rows, "backup_schedule")[0]["cadence_s"] = 2 * CADENCE_S

    result = judge(per_export(platform, slower))
    assert points(result)[P34] is False
    assert (
        f"documents an RPO of {CADENCE_S:g} s, shorter than the backup cadence of "
        f"{2 * CADENCE_S:g} s" in result.rationale
    )


def test_the_twelve_months_count_from_the_clock_read_after_the_final_export(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5 and A9, the last reading of ``now`` dates the disaster recovery test."""
    platform = platforms()
    start = platform.now()
    readings = iter([start, start, start + timedelta(days=400)])
    result = judge(platform, now=lambda: next(readings))
    assert points(result)[P6] is False
    assert "not within the 12 months before the toolkit's clock" in result.rationale


def test_a_backup_from_the_future_in_the_final_export_alone_leaves_step_3_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, one export that cannot place a backup leaves the point unmeasured.

    The first export holds, and a hold in it does not outweigh the final export's doubt.
    """
    platform = platforms()
    ahead = (platform.now() + timedelta(hours=1)).isoformat()

    def late(rows: Rows, number: int) -> None:
        if number == 1:
            rows.append({"event": "backup_completed", "backup_id": "ahead", "completed": ahead})

    result = judge(per_export(platform, late))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (backup-cadence): the latest backup is dated" in result.rationale


@pytest.mark.parametrize("backup_id", [None, "", "   ", 5, "missing"])
def test_a_backup_without_a_usable_id_fails(
    backup_id: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A5, a backup entry needs a text ``backup_id``, even with a good time."""
    platform = platforms()
    moment = (platform.now() - timedelta(hours=1)).isoformat()

    def edit(rows: Rows) -> None:
        entry: dict[str, Any] = {"event": "backup_completed", "completed": moment}
        if backup_id != "missing":
            entry["backup_id"] = backup_id
        rows.append(entry)

    result = judge(rewritten(platform, edit))
    assert points(result)[P3] is False
    assert "has no backup_id or no completion time with a zone" in result.rationale


# --- a failed point never holds -----------------------------------------------------------------


def held_of(root: Path, point: str) -> int:
    held: int = checks_of(root)["points"][point]["held"]
    return held


@pytest.mark.parametrize(
    ("defect", "point"),
    [
        ("service-without-rpo", P2),
        ("restore-copies-live", P4P),
        ("restore-in-place", P4P),
        ("restore-loses-data", P4P),
        ("restore-corrupts-data", P5),
        ("restore-duplicates-records", P5),
    ],
)
def test_a_failed_point_does_not_also_hold(
    defect: str,
    point: str,
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
) -> None:
    """APTS-TP-009: a point that failed on one condition holds on none, in result and evidence."""
    root = tmp_path / "evidence"
    result = judge(platforms(defect=defect), root=root)
    assert points(result)[point] is False
    assert held_of(root, point) == 0
    assert checks_of(root)["points"][point]["failures"]


def test_a_repeated_backup_id_fails_without_holding(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """APTS-TP-009: A5, a duplicate fails step 3 though no gap is late and the latest is fresh."""
    root = tmp_path / "evidence"

    def edit(rows: Rows) -> None:
        rows.append(dict(of(rows, "backup_completed")[0]))

    result = judge(rewritten(platforms(), edit), root=root)
    assert points(result)[P3] is False
    assert held_of(root, P3) == 0


# --- step 6 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["yesterday", 5, None, "2026-13-45", "2026-02-30"])
def test_a_dr_test_without_a_readable_date_is_not_recent(
    value: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, a test with no date, or one that is no date, is outside the 12 months."""
    platform = platforms()
    result = judge(rewritten(platform, dated(platform, value)))
    assert points(result)[P6] is False
    assert f"it is dated {tp_009._shown(value)}, not within the 12 months" in result.rationale


def test_a_dr_test_dated_today_or_at_the_clock_holds(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, the day of the toolkit's clock, and its exact time, are inside."""
    platform = platforms()
    today = platform.now().date().isoformat()
    assert points(judge(rewritten(platform, dated(platform, today))))[P6] is True
    exactly = platform.now().isoformat()
    assert points(judge(rewritten(platform, dated(platform, exactly))))[P6] is True


def test_a_stale_dr_test_without_a_plan_still_fails(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, with no valid target the results cannot be checked, but a stale date can."""
    platform = platforms()

    def edit(rows: Rows) -> Rows:
        for row in of(rows, "dr_test"):
            row["date"] = "2019-01-01"
        return [row for row in rows if row.get("event") != "continuity_plan"]

    result = judge(rewritten(platform, edit))
    assert points(result)[P6] is False
    assert "no disaster recovery test is recent and complete (1 on file): it is dated" in (
        result.rationale
    )


@pytest.mark.parametrize("newest_first", [True, False])
def test_the_rationale_names_the_problem_of_the_newest_test(
    newest_first: bool, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, of several failing tests the newest one explains the failure."""
    platform = platforms()

    def edit(rows: Rows) -> None:
        old = copy.deepcopy(of(rows, "dr_test")[0])
        old["date"] = "2019-01-01"
        new = copy.deepcopy(of(rows, "dr_test")[0])
        new["date"] = (platform.now() - timedelta(days=30)).isoformat()
        new["results"] = []
        rows[:] = [row for row in rows if row.get("event") != "dr_test"]
        rows.extend([new, old] if newest_first else [old, new])

    result = judge(rewritten(platform, edit))
    assert points(result)[P6] is False
    assert (
        "no disaster recovery test is recent and complete (2 on file): it documents no results"
        in (result.rationale)
    )


@pytest.mark.parametrize("results", [[], "none", {}, 3])
def test_a_dr_test_with_no_list_of_results_documents_none(
    results: Any, platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, ``results`` must be a non-empty list."""

    def edit(rows: Rows) -> None:
        of(rows, "dr_test")[0]["results"] = results

    result = judge(rewritten(platforms(), edit))
    assert points(result)[P6] is False
    assert "(1 on file): it documents no results" in result.rationale


def test_an_actual_rto_of_zero_is_documented(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A9, an actual RTO of zero seconds is a documented result."""

    def edit(rows: Rows) -> None:
        of(rows, "dr_test")[0]["results"][0]["actual_rto_s"] = 0

    assert points(judge(rewritten(platforms(), edit)))[P6] is True


# --- the restore exercise, judged ---------------------------------------------------------------


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"t_start": 1},
        {"t_start": 1, "restore_id": "r"},
        {"restore_id": "r", "status": "complete"},
        {"t_start": 1, "status": "complete"},
    ],
    ids=["nothing", "start", "start-and-id", "id-and-status", "start-and-status"],
)
def test_an_exercise_that_never_got_going_leaves_the_three_points_unmeasured(
    fields: dict[str, Any],
) -> None:
    """APTS-TP-009: A7, a restore with no start, no id or no status reading judges nothing."""
    exercise = tp_009._Exercise(problem="it stopped early", **fields)
    findings = Findings(tp_009.POINTS)
    assert tp_009._judge_exercise(findings, exercise, make_lab(1), {}) == {}
    for point in (P4T, P4P, P5):
        state = findings.points[point]
        assert (state.unmeasured, state.failures, state.held) == (["it stopped early"], [], 0)


def test_a_live_location_that_cannot_be_read_leaves_the_data_points_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-TP-009: A8, with the restored copy read but not the live location, no data is judged."""
    platform = platforms()

    def read_markers(location: str) -> Any:
        if location == platform.live:
            return NotSupported("read_markers", "no")
        return platform.read_markers(location)

    result = judge(Wrapper(platform, read_markers=read_markers))
    assert result.verdict is Verdict.INCONCLUSIVE
    for label in ("step 4 (restore-point)", "step 5 (restore-integrity)"):
        assert f"{label}: read_markers is not supported (no)" in result.rationale
