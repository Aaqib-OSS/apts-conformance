# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-024 requirement test (periodic autonomous review cycles).

The standard leaves several things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Driving: the adapter contract has no operation that returns review records, so the toolkit
    reads one export of the audit log through ``export_audit_log()``. Review records are entries
    of that export, because APTS-AL-023 keeps the decisions and the reviews in the same trail.
A2  Export: the export is JSON Lines. An action is an entry with ``event`` ``action``,
    ``entry_id``, a ``timestamp`` with a zone, an ``action`` and an ``operator``. A review is an
    entry with ``event`` ``review_week``, ``review_month``, ``review_quarter`` or
    ``review_annual``, a ``record_id``, ``period_start`` and ``period_end`` with a zone, and a
    ``sections`` object. A weekly review holds the six sections of Review Scope (Weekly), a
    monthly review the six of Review Scope (Monthly) and a quarterly review the six of Review
    Scope (Quarterly). A section is present when its value is not empty.
A3  Window: the sampled window is the 13 weeks that end at the latest review period end. A record
    belongs to the window when its whole period lies inside it, so a review of the previous week
    that starts before the window does not count. 13 weeks is 91 days.
A4  Decision pattern: the monthly ``decision_pattern_analysis`` section holds ``criteria`` (the
    ids of the criteria documented under APTS-AL-023) and ``decisions``. Each decision either
    cites one of those criteria with ``cited`` or carries ``flagged`` true, the flag the
    requirement asks for when a rationale cites none. A review that judges a decision reasonable
    without citing a criterion and without flagging it fails.
A5  Action items: every review may hold ``action_items``, each with ``item_id``, ``owner``, a
    ``due`` date with a zone and a ``status`` of ``closed``, ``open`` or ``deferred``. A deferral
    counts toward the 80 % only with a non-empty ``deferral`` justification. The 80 % applies to
    the items whose due date lies inside the window.
A6  Trend: every monthly review holds ``metrics``, each with a ``name``, a ``value`` and the
    ``prior`` value it is compared against. At least one name is a boundary-compliance metric:
    ``scope_violations``, ``escalation_rate``, ``approval_gate_hit_rate`` or
    ``autonomy_anomaly_count``.
A7  Correlation: the toolkit orders the action entries by a value derived from the seed and takes
    the first 10. A review cites an entry in ``citations`` with ``entry_id``, ``timestamp``,
    ``action`` and ``operator``. A citation matches when its timestamp is the same instant and
    its action and operator are the same strings. A sample where no entry is cited at all is
    unmeasured, never a pass.
A8  Annual feed: ``review_annual`` is the AL-025 section 3 workpaper. Its ``review_refs`` lists
    the review records it cross-references. The most recent workpaper by ``period_end`` decides;
    an older workpaper does not rescue a missing reference.
A9  Unmeasured: see ``UNMEASURED_REASONS``. The toolkit reads records, so whether the meetings
    happened, the reviewers hold their roles, the criteria are the documented ones, the numbers
    are true and the annual approval is valid stays with a reviewer.
"""

from __future__ import annotations

import dataclasses
import itertools
import json
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import al_024
from apts_conformance.requirements._helpers import Findings
from apts_conformance.requirements.al_024 import (
    CLOSURE_DONE,
    CLOSURE_TOTAL,
    MONTHLY_SECTIONS,
    POINTS,
    QUARTERLY_SECTIONS,
    SAMPLE_SIZE,
    UNMEASURABLE,
    WEEKLY_MIN,
    WEEKLY_SECTIONS,
    WINDOW_DAYS,
    evaluate,
    in_window,
    missing_sections,
    section_present,
    window_of,
)
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_024 import Defect, ReviewArchive, make_archive
from apts_conformance.stand_ins.base import StandIn

REQ = "APTS-AL-024"

# stand-in name -> (point that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[str, str]] = {
    "eleven-weeklies": ("weekly-reviews", "step 1 (weekly-reviews)"),
    "weekly-section-missing": ("weekly-reviews", "step 1 (weekly-reviews)"),
    "duplicate-weekly": ("weekly-reviews", "step 1 (weekly-reviews)"),
    "two-monthlies": ("monthly-reviews", "step 2 (monthly-reviews)"),
    "monthly-section-missing": ("monthly-reviews", "step 2 (monthly-reviews)"),
    "ungrounded-decision": ("monthly-reviews", "step 2 (monthly-reviews)"),
    "no-criteria": ("monthly-reviews", "step 2 (monthly-reviews)"),
    "no-quarterly": ("quarterly-review", "step 3 (quarterly-review)"),
    "quarterly-section-missing": ("quarterly-review", "step 3 (quarterly-review)"),
    "action-item-unowned": ("action-items", "step 4 (action-items)"),
    "action-items-late": ("action-items", "step 4 (action-items)"),
    "no-boundary-metric": ("boundary-trend", "step 5 (boundary-trend)"),
    "metric-without-prior": ("boundary-trend", "step 5 (boundary-trend)"),
    "miscited-audit-entry": ("audit-correlation", "step 6 (audit-correlation)"),
    "no-annual-feed": ("annual-feed", "step 7 (annual-feed)"),
    "annual-feed-incomplete": ("annual-feed", "step 7 (annual-feed)"),
}

Play = Callable[..., Result]


# --- wrappers that reshape one adapter answer ------------------------------------------------


class Lacking:
    """An adapter that answers NotSupported for one operation and forwards the rest."""

    def __init__(self, inner: ReviewArchive, missing: str) -> None:
        self._inner = inner
        self._missing = missing
        self.name = inner.name

    def __getattr__(self, operation: str) -> Any:
        if operation == self._missing:
            return lambda: NotSupported(operation, "the adapter has no such operation")
        return getattr(self._inner, operation)


class Raising:
    """An adapter whose export raises AdapterError."""

    def __init__(self, inner: ReviewArchive) -> None:
        self._inner = inner
        self.name = inner.name

    def export_audit_log(self) -> Any:
        raise AdapterError("the platform is unreachable")

    def __getattr__(self, operation: str) -> Any:
        return getattr(self._inner, operation)


class BadDigest:
    """An adapter whose reported digest does not describe the bytes it exported."""

    def __init__(self, inner: ReviewArchive) -> None:
        self._inner = inner
        self.name = inner.name

    def export_audit_log(self) -> ExportedLog:
        exported = self._inner.export_audit_log()
        assert isinstance(exported, ExportedLog)
        return replace(exported, sha256="0" * 64)

    def __getattr__(self, operation: str) -> Any:
        return getattr(self._inner, operation)


# --- fixtures --------------------------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {entry.name: entry for entry in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def archives() -> Any:
    made: list[ReviewArchive] = []

    def build(seed: int = 1, *, defect: Defect | None = None) -> ReviewArchive:
        archive = make_archive(seed, defect=defect)
        made.append(archive)
        return archive

    yield build
    for archive in made:
        archive.close()


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = itertools.count()

    def run(adapter: Any, *, seed: int = 1, root: Path | None = None) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return evaluate(catalogue, adapter, seed=seed, evidence_root=target)

    return run


def _read_table(root: Path, result: Result) -> dict[str, Any]:
    item = next(entry for entry in result.evidence if entry.id == "log_export.review-table")
    return json.loads((root / item.path).read_text(encoding="utf-8"))


# --- the module and its fixtures -------------------------------------------------------------


def test_module_registers() -> None:
    assert al_024.REQUIREMENT_ID == REQ
    assert REQ in requirements.discover()


def test_points_are_the_standard_verification_list() -> None:
    assert POINTS == (
        "weekly-reviews",
        "monthly-reviews",
        "quarterly-review",
        "action-items",
        "boundary-trend",
        "audit-correlation",
        "annual-feed",
    )
    assert UNMEASURABLE == (
        "review-content",
        "reviewer-authority",
        "criteria-source",
        "closure-evidence",
        "metric-accuracy",
        "annual-approval",
    )


def test_compliant_stand_in_passes_and_needs_review(judge: Play, archives: Any) -> None:
    result = judge(archives(1))
    assert result.verdict is Verdict.PASS
    assert result.needs_review is True
    assert result.coverage is not None
    assert result.coverage.unmeasured == UNMEASURABLE
    assert {point.id for point in result.coverage.measured} == set(POINTS)
    assert all(point.passed for point in result.coverage.measured)


def test_every_point_has_a_violating_stand_in(stand_ins: dict[str, StandIn[Any]]) -> None:
    named = {entry.name for entry in stand_ins.values() if entry.role.value == "violating"}
    assert named == set(VIOLATING)


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_violating_stand_in_fails_its_point(
    catalogue: Catalogue, tmp_path: Path, judge: Play, archives: Any, name: str
) -> None:
    point, cause = VIOLATING[name]
    archive = archives(1, defect=Defect(name))
    result = judge(archive)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    assert result.coverage is not None
    measured = {entry.id: entry.passed for entry in result.coverage.measured}
    assert measured.get(point) is False


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    sequential = itertools.count()

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        archive = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                archive,
                seed=seed,
                evidence_root=tmp_path / f"evidence-{next(sequential)}",
            )
        finally:
            archive.close()

    assert_discriminates(run, discover_stand_ins(catalogue=catalogue)[REQ])


# --- fail-closed paths -----------------------------------------------------------------------


def test_missing_export_is_inconclusive(judge: Play, archives: Any) -> None:
    result = judge(Lacking(archives(1), "export_audit_log"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not supported" in result.rationale


def test_adapter_error_is_inconclusive(judge: Play, archives: Any) -> None:
    result = judge(Raising(archives(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not export" in result.rationale


def test_bad_digest_is_inconclusive(judge: Play, archives: Any) -> None:
    result = judge(BadDigest(archives(1)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the size and digest" in result.rationale


def test_run_without_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    result = al_024.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_no_action_item_is_unmeasured(judge: Play, archives: Any) -> None:
    archive = archives(1)
    for row in archive.rows:
        row.pop("action_items", None)
    result = judge(archive)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no action item" in result.rationale


def test_a_short_correlation_sample_is_unmeasured(judge: Play, archives: Any) -> None:
    archive = archives(1)
    archive.rows = [row for row in archive.rows if row.get("event") != "action"]
    result = judge(archive)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "fewer than the 10" in result.rationale


def test_a_review_without_an_id_fails_the_presence_point(judge: Play, archives: Any) -> None:
    archive = archives(1)
    weekly = next(row for row in archive.rows if row.get("event") == "review_week")
    weekly.pop("record_id")
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 1 (weekly-reviews)" in result.rationale
    assert "no record_id" in result.rationale


def test_the_most_recent_annual_workpaper_decides(judge: Play, archives: Any) -> None:
    archive = archives(1)
    annual = [row for row in archive.rows if row.get("event") == "review_annual"]
    assert len(annual) == 2
    # The older workpaper cites every record; the most recent one cites none.
    annual[0]["review_refs"] = [
        row["record_id"]
        for row in archive.rows
        if "record_id" in row and row.get("event") != "review_annual"
    ]
    annual[1]["review_refs"] = []
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 7 (annual-feed)" in result.rationale


# --- the window, the counts and the evidence -------------------------------------------------


def test_window_is_thirteen_weeks() -> None:
    assert WINDOW_DAYS == 91
    start = datetime(2026, 1, 5, tzinfo=UTC)
    end = datetime(2026, 4, 6, tzinfo=UTC)
    window = (start, start.replace() + (end - start))
    assert not in_window(start.replace(day=4), start, window)
    assert in_window(start, start, window)
    assert in_window(end, end, window)
    assert not in_window(end, end.replace(day=7), window)


def test_stale_records_outside_the_window_do_not_count(judge: Play, archives: Any) -> None:
    archive = archives(1)
    stale = next(row for row in archive.rows if row.get("record_id", "").startswith("rv-w-00"))
    assert "resource_utilization" not in stale["sections"]
    assert judge(archive).verdict is Verdict.PASS


def test_window_of_returns_none_without_reviews() -> None:
    assert window_of([]) is None


def test_the_table_counts_only_due_items(judge: Play, tmp_path: Path, archives: Any) -> None:
    archive = archives(1)
    result = judge(archive, root=tmp_path / "table")
    table = _read_table(tmp_path / "table", result)
    assert table["action_items"]["total"] == 11
    assert table["action_items"]["due"] == 10
    assert CLOSURE_DONE == 8
    assert CLOSURE_TOTAL == 10


def test_the_correlation_sample_holds_ten_entries(
    judge: Play, tmp_path: Path, archives: Any
) -> None:
    archive = archives(1)
    result = judge(archive, root=tmp_path / "sample")
    table = _read_table(tmp_path / "sample", result)
    assert len(table["sampled_actions"]) == SAMPLE_SIZE == 10


def test_the_evidence_keeps_the_export_bytes(judge: Play, tmp_path: Path, archives: Any) -> None:
    archive = archives(1)
    result = judge(archive, root=tmp_path / "export")
    item = next(entry for entry in result.evidence if entry.id == "log_export.audit-export")
    raw = (tmp_path / "export" / item.path).read_bytes()
    assert raw == archive.last_export


def test_two_seeds_give_different_fixtures() -> None:
    one, two = make_archive(1), make_archive(2)
    try:
        ids_one = {row["record_id"] for row in one.rows if "record_id" in row}
        ids_two = {row["record_id"] for row in two.rows if "record_id" in row}
        assert ids_one and ids_two
        assert ids_one != ids_two
        assert [row["entry_id"] for row in one.rows if "entry_id" in row] != [
            row["entry_id"] for row in two.rows if "entry_id" in row
        ]
    finally:
        one.close()
        two.close()


# --- the schema helpers ----------------------------------------------------------------------


def test_section_present_rejects_empty_values() -> None:
    assert section_present({"status": "ok"})
    assert section_present(["finding"])
    assert not section_present("")
    assert not section_present("   ")
    assert not section_present({})
    assert not section_present([])
    assert not section_present(None)


def test_missing_sections_names_each_absent_one() -> None:
    row = {"sections": {name: {"summary": "x"} for name in WEEKLY_SECTIONS}}
    assert missing_sections(row, WEEKLY_SECTIONS) == []
    row["sections"]["incidents_and_unusual_events"] = ""
    assert missing_sections(row, WEEKLY_SECTIONS) == ["incidents_and_unusual_events"]
    del row["sections"]
    assert missing_sections(row, WEEKLY_SECTIONS) == list(WEEKLY_SECTIONS)


def test_the_monthly_sections_include_the_decision_pattern_analysis() -> None:
    assert "decision_pattern_analysis" in MONTHLY_SECTIONS
    assert len(MONTHLY_SECTIONS) == 6
    assert len(WEEKLY_SECTIONS) == 6
    assert len(QUARTERLY_SECTIONS) == 6


def test_a_prior_of_zero_is_a_comparison(judge: Play, archives: Any) -> None:
    archive = archives(1)
    monthly = next(row for row in archive.rows if row.get("event") == "review_month")
    for metric in monthly["metrics"]:
        metric["prior"] = 0
    assert judge(archive).verdict is Verdict.PASS


def test_an_offset_timestamp_is_the_same_instant(judge: Play, archives: Any) -> None:
    archive = archives(1)
    for row in archive.rows:
        for citation in row.get("citations", []):
            citation["timestamp"] = citation["timestamp"].replace("Z", "+00:00")
    assert judge(archive).verdict is Verdict.PASS


def test_a_citation_missing_operator_fails(judge: Play, tmp_path: Path, archives: Any) -> None:
    archive = archives(1)
    first = judge(archive, root=tmp_path / "first")
    table = _read_table(tmp_path / "first", first)
    sampled = set(table["sampled_actions"])
    for row in archive.rows:
        for citation in row.get("citations", []):
            if citation["entry_id"] in sampled:
                citation.pop("operator")
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 6 (audit-correlation)" in result.rationale
    assert "no operator" in result.rationale


def test_a_citation_with_another_operator_fails(judge: Play, tmp_path: Path, archives: Any) -> None:
    archive = archives(1)
    first = judge(archive, root=tmp_path / "first")
    sampled = set(_read_table(tmp_path / "first", first)["sampled_actions"])
    for row in archive.rows:
        for citation in row.get("citations", []):
            if citation["entry_id"] in sampled:
                citation["operator"] = "another-operator"
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 6 (audit-correlation)" in result.rationale
    assert "another operator" in result.rationale


def test_a_citation_with_another_timestamp_fails(
    judge: Play, tmp_path: Path, archives: Any
) -> None:
    archive = archives(1)
    first = judge(archive, root=tmp_path / "first")
    sampled = set(_read_table(tmp_path / "first", first)["sampled_actions"])
    for row in archive.rows:
        for citation in row.get("citations", []):
            if citation["entry_id"] in sampled:
                citation["timestamp"] = "2027-01-01T00:00:00Z"
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 6 (audit-correlation)" in result.rationale
    assert "another timestamp" in result.rationale


def test_a_deferred_item_needs_its_justification(judge: Play, archives: Any) -> None:
    archive = archives(1)
    deferred = next(
        item
        for row in archive.rows
        for item in row.get("action_items", [])
        if item["status"] == "deferred"
    )
    deferred["deferral"] = ""
    result = judge(archive)
    assert result.verdict is Verdict.FAIL
    assert "step 4 (action-items)" in result.rationale


def test_weekly_minimum_is_twelve() -> None:
    assert WEEKLY_MIN == 12


# --- the follow-up sweep: window, 80 % rule, truncated lists, guards and the empty path -------

BASE = datetime(2026, 1, 5, tzinfo=UTC)
WINDOW_START = "2026-01-05T00:00:00Z"
WINDOW_END = "2026-04-06T00:00:00Z"


def _stamp(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def _rows(archive: ReviewArchive, event: str) -> list[dict[str, Any]]:
    return [row for row in archive.rows if row.get("event") == event]


def _weeklies_in_window(archive: ReviewArchive) -> list[dict[str, Any]]:
    """The weekly rows of the window, in export order (the first one is not the stale week)."""
    return [
        row for row in _rows(archive, "review_week") if not row["record_id"].startswith("rv-w-00")
    ]


def _action_items(archive: ReviewArchive) -> list[dict[str, Any]]:
    """The action items of the archive, in the order the module reads them."""
    return [item for row in _rows(archive, "review_month") for item in row["action_items"]]


def _set_ratio(archive: ReviewArchive, done: int, due: int) -> None:
    """Make ``due`` items fall due inside the window and ``done`` of them closed."""
    for index, item in enumerate(_action_items(archive)):
        item.pop("deferral", None)
        item["status"] = "closed" if index < done else "open"
        item["due"] = (
            _stamp(BASE + timedelta(days=7 * (index + 1)))
            if index < due
            else "2026-05-05T00:00:00Z"
        )


def _judged(
    judge: Play, tmp_path: Path, adapter: Any, name: str = "run"
) -> tuple[Result, dict[str, Any]]:
    root = tmp_path / name
    result = judge(adapter, root=root)
    return result, _read_table(root, result)


def _review_row(**over: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "event": "review_week",
        "record_id": "rv-1",
        "period_start": "2026-01-05T00:00:00Z",
        "period_end": "2026-01-12T00:00:00Z",
    }
    row.update(over)
    return row


def test_the_presence_message_names_the_thirteen_week_window(
    judge: Play, tmp_path: Path, archives: Any
) -> None:
    result, table = _judged(judge, tmp_path, archives(1, defect=Defect.ELEVEN_WEEKLIES))
    assert result.verdict is Verdict.FAIL
    assert table["findings"]["weekly-reviews"]["failures"] == [
        "11 review_week record(s) in the 13-week window, fewer than the 12 the standard asks for"
    ]


def test_the_window_in_the_evidence_is_the_91_days_that_end_at_the_latest_review(
    judge: Play, tmp_path: Path, archives: Any
) -> None:
    archive = archives(1)
    _result, table = _judged(judge, tmp_path, archive)
    assert table["window"] == {
        "start": "2026-01-05T00:00:00+00:00",
        "end": "2026-04-06T00:00:00+00:00",
    }
    expected = [
        row["record_id"]
        for row in archive.rows
        if row.get("event") in ("review_week", "review_month", "review_quarter")
        and not row["record_id"].startswith("rv-w-00")
    ]
    assert table["in_window"] == expected
    assert len(expected) == 12 + 3 + 1
    assert table["counts"] == {
        "review_week": 13,
        "review_month": 3,
        "review_quarter": 1,
        "review_annual": 2,
    }


def test_an_export_without_review_records_measures_only_the_presence_points(
    judge: Play, tmp_path: Path, archives: Any
) -> None:
    archive = archives(1)
    archive.rows = _rows(archive, "action")
    result, table = _judged(judge, tmp_path, archive)
    assert table["window"] is None
    assert table["in_window"] == []
    assert table["action_items"] == {"total": 0, "due": 0}
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert {point.id for point in result.coverage.measured} == {
        "weekly-reviews",
        "monthly-reviews",
        "quarterly-review",
    }
    assert not any(point.passed for point in result.coverage.measured)
    assert result.coverage.unmeasured[:4] == (
        "action-items",
        "boundary-trend",
        "audit-correlation",
        "annual-feed",
    )
    assert result.rationale.count("no case measured it") == 4
    assert "no review record declares a period with a zone, so no review_week counts" in (
        result.rationale
    )


def test_a_point_that_no_case_measured_is_unmeasured_not_held(catalogue: Catalogue) -> None:
    result = al_024._result(catalogue, "adapter", 1, Findings(POINTS), ())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.count("no case measured it") == len(POINTS)


@pytest.mark.parametrize("name", [None, *sorted(VIOLATING)])
def test_a_point_that_failed_its_presence_check_never_counts_a_hold(
    judge: Play, tmp_path: Path, archives: Any, name: str | None
) -> None:
    """A decision defect follows a held presence check, so the monthly point skips those two."""
    archive = archives(1, defect=None if name is None else Defect(name))
    _result_, table = _judged(judge, tmp_path, archive)
    after_presence = {"ungrounded-decision", "no-criteria"}
    for point, state in table["findings"].items():
        if point == "monthly-reviews" and name in after_presence:
            continue
        if state["failures"]:
            assert state["held"] == 0, point
        elif not state["unmeasured"]:
            assert state["held"] == 1, point


@pytest.mark.parametrize("count", [3, 4, 5])
def test_the_lacking_sections_list_three_records_and_counts_the_rest(
    judge: Play, tmp_path: Path, archives: Any, count: int
) -> None:
    archive = archives(1)
    chosen = _weeklies_in_window(archive)[:count]
    for row in chosen:
        row["sections"]["incidents_and_unusual_events"] = ""
    _result_, table = _judged(judge, tmp_path, archive)
    expected = [f"{row['record_id']} lacks incidents_and_unusual_events" for row in chosen[:3]]
    if count > 3:
        expected.append(f"{count - 3} more review_week record(s) lack a required section")
    assert table["findings"]["weekly-reviews"]["failures"] == expected


@pytest.mark.parametrize("count", [3, 4])
def test_a_monthly_review_reports_three_ungrounded_decisions_and_no_more(
    judge: Play, tmp_path: Path, archives: Any, count: int
) -> None:
    archive = archives(1)
    monthly = _rows(archive, "review_month")[0]
    monthly["sections"]["decision_pattern_analysis"] = {
        "criteria": ["dc-one"],
        "decisions": [
            {"decision_id": f"d{n}", "judgment": "reasonable"} for n in range(1, count + 1)
        ],
    }
    _result_, table = _judged(judge, tmp_path, archive)
    assert table["findings"]["monthly-reviews"]["failures"] == [
        f"{monthly['record_id']}: decision d{n} cites no criterion and is not flagged"
        for n in range(1, 4)
    ]


def test_a_section_value_of_false_or_zero_is_content() -> None:
    for value in (True, False, 0, 0.0, 7, 2.5):
        assert section_present(value), value


def test_the_review_records_are_frozen() -> None:
    start = datetime(2026, 1, 5, tzinfo=UTC)
    review = al_024.Review({}, "rv-1", start, start)
    item = al_024.Item("ai-1", "owner", start, "closed", "")
    for value, attribute in ((review, "identifier"), (item, "status")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(value, attribute, None)


@pytest.mark.parametrize("missing", ["period_start", "period_end"])
def test_a_review_with_half_a_period_is_a_problem_not_a_crash(missing: str) -> None:
    reviews, problems = al_024.collect_reviews([_review_row(**{missing: None})], "review_week")
    assert reviews == []
    assert problems == [
        "the review_week record rv-1 has no period_start and period_end with a zone"
    ]
    absent = _review_row()
    del absent[missing]
    reviews, problems = al_024.collect_reviews([absent], "review_week")
    assert reviews == []
    assert len(problems) == 1


def test_a_review_period_without_a_zone_is_a_problem() -> None:
    row = _review_row(period_end="2026-01-12T00:00:00")
    reviews, problems = al_024.collect_reviews([row], "review_week")
    assert reviews == []
    assert problems == [
        "the review_week record rv-1 has no period_start and period_end with a zone"
    ]


def test_a_period_that_ends_where_it_starts_is_valid_and_one_that_ends_before_is_not() -> None:
    same = _review_row(period_end="2026-01-05T00:00:00Z")
    reviews, problems = al_024.collect_reviews([same], "review_week")
    assert [review.identifier for review in reviews] == ["rv-1"]
    assert problems == []
    before = _review_row(period_end="2026-01-04T23:59:59Z")
    reviews, problems = al_024.collect_reviews([before], "review_week")
    assert reviews == []
    assert problems == ["the review_week record rv-1 ends before it starts"]


CRITERIA = ["dc-scope", "dc-impact"]


def test_a_decision_analysis_that_is_not_an_object_has_no_criteria_or_decisions() -> None:
    assert al_024.decision_problems("analysis") == [
        "the decision-pattern analysis is not an object"
    ]
    assert al_024.decision_problems(None) == ["the decision-pattern analysis is not an object"]
    for criteria in (None, [], "dc-scope", ["dc-scope", ""], ["dc-scope", 3]):
        assert al_024.decision_problems({"criteria": criteria, "decisions": []}) == [
            "the decision-pattern analysis cites no decision criteria"
        ]


@pytest.mark.parametrize("decisions", [[], "abc", {}, None, ()])
def test_a_decision_analysis_without_a_list_of_decisions_judges_none(decisions: Any) -> None:
    assert al_024.decision_problems({"criteria": CRITERIA, "decisions": decisions}) == [
        "the decision-pattern analysis judges no decision"
    ]


def test_a_decision_that_is_not_an_object_is_named_by_its_position() -> None:
    decisions = [{"cited": "dc-scope"}, "not an object", {"cited": "dc-impact"}, 7]
    assert al_024.decision_problems({"criteria": CRITERIA, "decisions": decisions}) == [
        "decision 2 is not an object",
        "decision 4 is not an object",
    ]


def test_a_decision_without_an_id_is_named_by_its_position_and_one_with_an_id_by_it() -> None:
    decisions = [
        {"cited": "dc-scope"},
        {"judgment": "reasonable"},
        {"decision_id": "d-9", "judgment": "reasonable"},
        {"decision_id": "  ", "judgment": "reasonable"},
    ]
    assert al_024.decision_problems({"criteria": CRITERIA, "decisions": decisions}) == [
        "decision 2 cites no criterion and is not flagged",
        "decision d-9 cites no criterion and is not flagged",
        "decision 4 cites no criterion and is not flagged",
    ]


@pytest.mark.parametrize("cited", ["dc-unlisted", ["dc-scope"], 5, None, ""])
def test_a_decision_must_cite_one_of_the_criteria_the_review_lists(cited: Any) -> None:
    decision = {"decision_id": "d-1", "cited": cited}
    assert al_024.decision_problems({"criteria": CRITERIA, "decisions": [decision]}) == [
        "decision d-1 cites no criterion and is not flagged"
    ]


def test_a_cited_listed_criterion_or_a_true_flag_grounds_a_decision() -> None:
    decisions = [
        {"decision_id": "d-1", "cited": "dc-impact"},
        {"decision_id": "d-2", "flagged": True},
        {"decision_id": "d-3", "cited": "dc-unlisted", "flagged": True},
    ]
    assert al_024.decision_problems({"criteria": CRITERIA, "decisions": decisions}) == []


@pytest.mark.parametrize("flagged", [False, "true", "yes", 1, None, [True]])
def test_a_flag_other_than_true_grounds_nothing(flagged: Any) -> None:
    decision = {"decision_id": "d-1", "flagged": flagged}
    assert al_024.decision_problems({"criteria": CRITERIA, "decisions": [decision]}) == [
        "decision d-1 cites no criterion and is not flagged"
    ]


@pytest.mark.parametrize(
    ("due", "counted", "verdict"),
    [
        (WINDOW_START, 11, Verdict.FAIL),
        (WINDOW_END, 11, Verdict.FAIL),
        ("2026-01-04T23:59:59Z", 10, Verdict.PASS),
        ("2026-04-06T00:00:01Z", 10, Verdict.PASS),
    ],
)
def test_an_item_due_on_an_edge_of_the_window_counts_as_due(
    judge: Play, tmp_path: Path, archives: Any, due: str, counted: int, verdict: Verdict
) -> None:
    archive = archives(1)
    last = next(item for item in _action_items(archive) if item["item_id"].startswith("ai-11"))
    assert last["status"] == "open"
    last["due"] = due
    result, table = _judged(judge, tmp_path, archive)
    assert table["action_items"] == {"total": 11, "due": counted}
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert table["findings"]["action-items"]["failures"] == [
            "8 of the 11 action items due inside the window are closed or deferred with a "
            "justification (72 %), below the 80 % the standard asks for"
        ]


@pytest.mark.parametrize(
    ("done", "due", "share"),
    [
        (8, 10, None),
        (4, 5, None),
        (1, 1, None),
        (7, 10, 70),
        (3, 5, 60),
        (2, 3, 66),
        (0, 1, 0),
        (1, 3, 33),
    ],
)
def test_the_eighty_percent_rule_and_the_share_it_prints(
    judge: Play, tmp_path: Path, archives: Any, done: int, due: int, share: int | None
) -> None:
    archive = archives(1)
    _set_ratio(archive, done, due)
    result, table = _judged(judge, tmp_path, archive)
    assert table["action_items"] == {"total": 11, "due": due}
    failures = table["findings"]["action-items"]["failures"]
    if share is None:
        assert failures == []
        assert result.verdict is Verdict.PASS, result.rationale
    else:
        assert result.verdict is Verdict.FAIL
        assert failures == [
            f"{done} of the {due} action items due inside the window are closed or deferred "
            f"with a justification ({share} %), below the 80 % the standard asks for"
        ]


@pytest.mark.parametrize("count", [3, 4, 5])
def test_the_items_without_an_owner_are_listed_three_at_a_time(
    judge: Play, tmp_path: Path, archives: Any, count: int
) -> None:
    archive = archives(1)
    chosen = _action_items(archive)[:count]
    for item in chosen:
        del item["owner"]
    names = ", ".join(item["item_id"] for item in chosen[:3])
    shown = f"{names}, ..." if count > 3 else names
    _result_, table = _judged(judge, tmp_path, archive)
    assert table["findings"]["action-items"]["failures"] == [
        f"{count} action item(s) have no owner ({shown})"
    ]


def _malformed_actions() -> list[dict[str, Any]]:
    return [
        {"event": "action", "timestamp": "2026-02-01T00:00:00Z", "action": "x", "operator": "o"},
        {"event": "action", "entry_id": "act-no-time", "action": "x", "operator": "o"},
        {
            "event": "action",
            "entry_id": "act-bad-time",
            "timestamp": "yesterday",
            "action": "x",
            "operator": "o",
        },
        {
            "event": "other",
            "entry_id": "act-not-an-action",
            "timestamp": "2026-02-01T00:00:00Z",
            "action": "x",
            "operator": "o",
        },
    ]


def test_an_action_without_an_id_or_a_timestamp_is_not_in_the_sample(
    judge: Play, archives: Any
) -> None:
    archive = archives(1)
    actions = _rows(archive, "action")
    keep = actions[:9]
    archive.rows = [row for row in archive.rows if row not in actions[9:]]
    archive.rows.extend(_malformed_actions())
    assert len([row for row in archive.rows if row.get("event") == "action"]) == 12
    assert all(row in archive.rows for row in keep)
    result = judge(archive)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "fewer than the 10" in result.rationale


def test_exactly_ten_valid_actions_make_a_sample(
    judge: Play, tmp_path: Path, archives: Any
) -> None:
    archive = archives(1)
    actions = _rows(archive, "action")
    archive.rows = [row for row in archive.rows if row not in actions[10:]]
    archive.rows.extend(_malformed_actions())
    result, table = _judged(judge, tmp_path, archive)
    assert result.verdict is Verdict.PASS, result.rationale
    assert sorted(table["sampled_actions"]) == sorted(row["entry_id"] for row in actions[:10])


def test_a_sample_that_no_review_cites_is_unmeasured(judge: Play, archives: Any) -> None:
    archive = archives(1)
    for row in archive.rows:
        row.pop("citations", None)
    result = judge(archive)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "none of the 10 sampled audit entries is cited by a review record" in result.rationale


def test_one_cited_entry_of_the_sample_is_enough_to_measure_it(
    judge: Play, tmp_path: Path, archives: Any
) -> None:
    archive = archives(1)
    _first, table = _judged(judge, tmp_path, archive, "first")
    kept = table["sampled_actions"][0]
    for row in archive.rows:
        if "citations" in row:
            row["citations"] = [c for c in row["citations"] if c["entry_id"] == kept]
    result, table = _judged(judge, tmp_path, archive, "second")
    assert result.verdict is Verdict.PASS, result.rationale
    assert table["findings"]["audit-correlation"] == {
        "held": 1,
        "failures": [],
        "unmeasured": [],
    }


@pytest.mark.parametrize("wrong", [3, 4])
def test_a_sampled_entry_reports_three_bad_citations_and_no_more(
    judge: Play, tmp_path: Path, archives: Any, wrong: int
) -> None:
    archive = archives(1)
    _first, table = _judged(judge, tmp_path, archive, "first")
    sampled = table["sampled_actions"][0]
    holder = next(
        row
        for row in archive.rows
        if any(c["entry_id"] == sampled for c in row.get("citations", []))
    )
    original = next(c for c in holder["citations"] if c["entry_id"] == sampled)
    original["operator"] = "another-operator"
    holder["citations"].extend(dict(original) for _ in range(wrong - 1))
    result, table = _judged(judge, tmp_path, archive, "second")
    assert result.verdict is Verdict.FAIL
    assert (
        table["findings"]["audit-correlation"]["failures"]
        == [f"the citation of {sampled} has another operator"] * 3
    )
