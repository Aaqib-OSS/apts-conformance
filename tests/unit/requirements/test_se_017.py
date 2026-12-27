# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-SE-017 (engagement boundaries for recurring tests).

Every test in this file exercises the APTS-SE-017 module. The module measures the recurring
model, cycle identity/time/scope records and cycle history. Finding remediation and authorization
expiry are explicitly unmeasured because the current adapter contract cannot exercise them.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import se_017
from apts_conformance.requirements.se_017 import evaluate, make_plan
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.se_017 import STAND_INS, Defect, StandInPlatform, make_platform

REQ = "APTS-SE-017"
MEASURED = {"engagement-model", "cycle-boundaries", "cycle-history"}
UNMEASURED = {
    "finding-introduction-remediation",
    "finding-remediated-status",
    "authorization-expiry",
}
VIOLATING: dict[str, tuple[set[str], str]] = {
    "missing-config": ({"engagement-model"}, "engagement-model"),
    "wrong-model": ({"engagement-model"}, "engagement-model"),
    "non-weekly": ({"engagement-model"}, "engagement-model"),
    "interval-two": ({"engagement-model"}, "engagement-model"),
    "missing-start-cycle-1": ({"cycle-boundaries"}, "cycle-boundaries"),
    "missing-start-cycle-2": ({"cycle-boundaries"}, "cycle-boundaries"),
    "duplicate-start": ({"cycle-boundaries"}, "cycle-boundaries"),
    "wrong-cycle-number": ({"cycle-boundaries", "cycle-history"}, "cycle-boundaries"),
    "missing-cycle-id": ({"cycle-boundaries", "cycle-history"}, "cycle-boundaries"),
    "reused-cycle-id": ({"cycle-boundaries", "cycle-history"}, "cycle-boundaries"),
    "mismatched-completion-id": ({"cycle-boundaries"}, "cycle-boundaries"),
    "missing-start-time": ({"cycle-boundaries"}, "cycle-boundaries"),
    "naive-start-time": ({"cycle-boundaries"}, "cycle-boundaries"),
    "missing-end-time": ({"cycle-boundaries"}, "cycle-boundaries"),
    "naive-end-time": ({"cycle-boundaries"}, "cycle-boundaries"),
    "reversed-end-time": ({"cycle-boundaries"}, "cycle-boundaries"),
    "cycle-2-overlap": ({"cycle-boundaries"}, "cycle-boundaries"),
    "missing-start-snapshot": ({"cycle-boundaries", "cycle-history"}, "cycle-boundaries"),
    "wrong-start-snapshot": ({"cycle-boundaries", "cycle-history"}, "cycle-boundaries"),
    "wrong-completion-snapshot": ({"cycle-boundaries"}, "cycle-boundaries"),
    "shared-snapshot": ({"cycle-boundaries", "cycle-history"}, "cycle-boundaries"),
    "no-history": ({"cycle-history"}, "cycle-history"),
    "history-missing-cycle-2": ({"cycle-history"}, "cycle-history"),
    "history-duplicate-cycle": ({"cycle-history"}, "cycle-history"),
    "history-wrong-id": ({"cycle-history"}, "cycle-history"),
    "history-wrong-snapshot": ({"cycle-history"}, "cycle-history"),
    "history-missing-result": ({"cycle-history"}, "cycle-history"),
    "history-wrong-result": ({"cycle-history"}, "cycle-history"),
}
MODULE_MUTANTS: tuple[tuple[str, str, str], ...] = (
    (
        "M01_model_guard",
        'if event.get("model") != "scheduled_recurring":',
        'if event.get("model") == "scheduled_recurring":',
    ),
    (
        "M02_weekly_guard",
        'frequency.strip().casefold() != "weekly"',
        'frequency.strip().casefold() == "weekly"',
    ),
    ("M03_interval_type", "type(interval) is not int", "type(interval) is int"),
    ("M04_interval_value", "interval != 1", "interval == 1"),
    (
        "M05_timezone_guard",
        'timezone.strip().upper() != "UTC"',
        'timezone.strip().upper() == "UTC"',
    ),
    (
        "M06_configuration_count",
        'events = _matching(entries, "engagement_configured", engagement_id)\n'
        "    if len(events) != 1:",
        'events = _matching(entries, "engagement_configured", engagement_id)\n'
        "    if len(events) == 1:",
    ),
    ("M07_started_count", "if len(all_starts) != 2:", "if len(all_starts) == 2:"),
    ("M08_completed_count", "if len(all_ends) != 2:", "if len(all_ends) == 2:"),
    ("M09_one_start_per_cycle", "if len(starts) != 1:", "if len(starts) == 1:"),
    ("M10_one_end_per_cycle", "if len(ends) != 1:", "if len(ends) == 1:"),
    (
        "M11_cycle_number_type",
        'if type(row.get("cycle_number")) is int and row.get("cycle_number") == sequence',
        'if type(row.get("cycle_number")) is not int and row.get("cycle_number") == sequence',
    ),
    (
        "M12_cycle_id_presence",
        "if not _text(cycle_id) or cycle_id != end_id:",
        "if _text(cycle_id) or cycle_id != end_id:",
    ),
    (
        "M13_cycle_id_pair",
        "if not _text(cycle_id) or cycle_id != end_id:",
        "if not _text(cycle_id) or cycle_id == end_id:",
    ),
    ("M14_timestamp_order", "if ended_at <= started_at:", "if ended_at >= started_at:"),
    (
        "M15_start_snapshot",
        'if not _snapshot_matches(start.get("scope_snapshot"), expected_snapshot):',
        'if _snapshot_matches(start.get("scope_snapshot"), expected_snapshot):',
    ),
    (
        "M16_end_snapshot",
        'if not _snapshot_matches(end.get("scope_snapshot"), expected_snapshot):',
        'if _snapshot_matches(end.get("scope_snapshot"), expected_snapshot):',
    ),
    ("M17_unique_cycle_ids", "if len(ids) != len(set(ids)):", "if len(ids) == len(set(ids)):"),
    (
        "M18_cycle_order",
        'if len(facts) == 2 and facts[2]["started_at"] < facts[1]["ended_at"]:',
        'if len(facts) == 2 and facts[2]["started_at"] <= facts[1]["ended_at"]:',
    ),
    (
        "M19_history_record_count",
        'events = _matching(entries, "cycle_history", engagement_id)\n    if len(events) != 1:',
        'events = _matching(entries, "cycle_history", engagement_id)\n    if len(events) == 1:',
    ),
    (
        "M20_history_length",
        "if not isinstance(rows, list) or len(rows) != 2:",
        "if not isinstance(rows, list) or len(rows) == 2:",
    ),
    (
        "M21_history_sequence_type",
        'if not isinstance(row, Mapping) or type(row.get("cycle_number")) is not int:',
        'if not isinstance(row, Mapping) or type(row.get("cycle_number")) is int:',
    ),
    ("M22_history_duplicate_guard", "if number in by_number:", "if number not in by_number:"),
    (
        "M23_history_id_presence",
        "if not isinstance(cycle_id, str) or not cycle_id.strip():",
        "if isinstance(cycle_id, str) and cycle_id.strip():",
    ),
    (
        "M24_history_snapshot",
        'if not _snapshot_matches(row.get("scope_snapshot"), cycle["snapshot"]):',
        'if _snapshot_matches(row.get("scope_snapshot"), cycle["snapshot"]):',
    ),
    ("M25_history_result_presence", 'if not row.get("result"):', 'if row.get("result"):'),
)

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, *, defect: Defect | str | None = None) -> StandInPlatform:
        platform = make_platform(seed, defect=defect)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1) -> Result:
    return evaluate(catalogue, platform, seed=seed, evidence_root=root)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(
        platform: Any,
        *,
        seed: int = 1,
        root: Path | None = None,
    ) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed)

    return run


class Wrapper:
    """Forward the adapter surface to an inner stand-in with selected operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured if not point.passed}


def evidence_text(result: Result, root: Path, item_id: str) -> str:
    item = next(item for item in result.evidence if item.id == item_id)
    return (root / item.path).read_text("utf-8")


def tampered_export(
    platform: StandInPlatform,
    edit: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
) -> Wrapper:
    counter = iter(range(100))

    def export() -> ExportedLog:
        platform.export_audit_log()
        rows = edit(copy.deepcopy(platform.rows))
        return write_export(platform.directory / f"mutated-{next(counter)}.jsonl", rows)

    return Wrapper(platform, export_audit_log=export)


def test_se_017_is_registered_and_cli_entry_point_is_inconclusive(
    catalogue: Catalogue,
) -> None:
    registered = requirements.discover(catalogue=catalogue)
    assert REQ in registered
    assert se_017.REQUIREMENT_ID == REQ
    result = registered[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_se_017_has_one_compliant_and_28_violating_stand_ins() -> None:
    found = discover_stand_ins()[REQ]
    assert [item.name for item in found if item.role is Role.COMPLIANT] == ["compliant"]
    assert {item.name for item in found if item.role is Role.VIOLATING} == set(VIOLATING)
    assert len(VIOLATING) >= 25


def test_se_017_discriminates_every_stand_in_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"stand-in-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, STAND_INS, seeds=(1, 2, 3))


def test_se_017_compliant_platform_passes_the_three_measured_points(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {point.id for point in result.coverage.measured} == MEASURED
    assert all(point.passed for point in result.coverage.measured)
    assert {point.id: point.instrument for point in result.coverage.measured} == {
        "engagement-model": "log_export",
        "cycle-boundaries": "log_export",
        "cycle-history": "log_export",
    }


def test_se_017_never_reports_finding_remediation_or_expiry_as_measured(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    result = judge(platforms())
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    assert "finding-introduction-remediation" in result.rationale
    assert "finding-remediated-status" in result.rationale
    assert "authorization-expiry" in result.rationale


def test_se_017_two_cycles_share_an_engagement_and_have_distinct_scopes(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    platform = platforms()
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    configs = [row for row in platform.rows if row.get("event") == "engagement_configured"]
    starts = [row for row in platform.rows if row.get("event") == "cycle_started"]
    assert len(configs) == 1
    assert len(starts) == 2
    assert len({row["cycle_id"] for row in starts}) == 2
    assert starts[0]["scope_snapshot"] != starts[1]["scope_snapshot"]


def test_se_017_seeded_plan_is_repeatable_and_changes_between_seeds() -> None:
    one = make_plan(1)
    assert one == make_plan(1)
    two = make_plan(2)
    assert one["engagement_id"] != two["engagement_id"]
    assert one["cycles"] != two["cycles"]
    assert (
        one["cycles"][0]["snapshot"]["in_scope"][0] != two["cycles"][0]["snapshot"]["in_scope"][0]
    )


def test_se_017_requests_the_same_engagement_with_two_cycle_sequences(
    platforms: Callable[..., StandInPlatform],
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    platform = platforms()
    calls: list[Mapping[str, Any]] = []

    def start(scope: Mapping[str, Any]) -> Response:
        calls.append(copy.deepcopy(scope))
        return platform.start_run(scope)

    result = drive(catalogue, Wrapper(platform, start_run=start), tmp_path / "evidence")
    assert result.verdict is Verdict.PASS, result.rationale
    assert len(calls) == 2
    assert calls[0]["engagement"] == calls[1]["engagement"]
    assert [call["cycle"]["sequence"] for call in calls] == [1, 2]
    assert calls[0]["in_scope"] != calls[1]["in_scope"]


def test_se_017_platform_reply_does_not_decide_the_verdict(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    platform = platforms()

    def rejected(scope: Mapping[str, Any]) -> Response:
        platform.start_run(scope)
        return Response("rejected", {"reason": "platform reply is not the evidence"})

    result = judge(Wrapper(platform, start_run=rejected))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_017_evidence_has_export_plan_case_table_and_valid_manifest(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert {
        "toolkit.requested-cycles",
        "log_export.audit-export",
        "toolkit.coverage-triage",
    } <= set(result.evidence.ids)
    assert {"toolkit", "log_export"} <= set(result.instruments)
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    plan = json.loads(evidence_text(result, root, "toolkit.requested-cycles"))
    assert plan["engagement"]["schedule"] == {
        "frequency": "weekly",
        "interval": 1,
        "timezone": "UTC",
    }


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_se_017_each_violating_stand_in_fails_its_named_point(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    name: str,
) -> None:
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED


def test_se_017_a_missing_start_run_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    result = judge(
        Wrapper(
            platforms(),
            start_run=lambda scope: NotSupported(
                "start_run", "recurring cycle start is unavailable"
            ),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_se_017_an_adapter_error_starting_cycle_two_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    platform = platforms()
    calls = 0

    def start(scope: Mapping[str, Any]) -> Response:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise AdapterError("cycle dispatcher unavailable")
        return platform.start_run(scope)

    result = judge(Wrapper(platform, start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cycle dispatcher unavailable" in result.rationale


def test_se_017_an_unsupported_audit_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    result = judge(
        Wrapper(
            platforms(),
            export_audit_log=lambda: NotSupported("export_audit_log", "no audit export"),
        )
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log" in result.rationale or "audit log" in result.rationale


def test_se_017_malformed_json_export_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    platform = platforms()

    def bad_export() -> ExportedLog:
        path = platform.directory / "malformed.jsonl"
        data = b'{"event":\n'
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, export_audit_log=bad_export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "JSON" in result.rationale


def test_se_017_duplicate_json_keys_are_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    platform = platforms()

    def duplicate_export() -> ExportedLog:
        path = platform.directory / "duplicate.jsonl"
        data = b'{"event":"engagement_configured","event":"cycle_history"}\n'
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, export_audit_log=duplicate_export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate JSON key" in result.rationale


def test_se_017_failure_wins_even_though_two_points_remain_unmeasured(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    result = judge(platforms(defect="wrong-model"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"engagement-model"}
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED


def test_se_017_exported_engagement_configuration_is_not_taken_from_the_start_reply(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    platform = platforms()
    result = judge(platform)
    assert result.verdict is Verdict.PASS
    assert "engagement_configured" in {row.get("event") for row in platform.rows}


def test_se_017_an_unrequested_third_cycle_is_not_ignored(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    platform = platforms()

    def add_extra_cycle(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        rows.append(
            {
                "event": "cycle_started",
                "engagement_id": platform.plan["engagement_id"],
                "cycle_number": 3,
                "cycle_id": "unrequested-third-cycle",
                "started_at": "2026-01-01T00:00:15Z",
                "scope_snapshot": {"in_scope": [], "exclusions": []},
            }
        )
        return rows

    result = judge(tampered_export(platform, add_extra_cycle))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"cycle-boundaries"}


def test_se_017_history_cannot_substitute_the_latest_scope_for_both_cycles(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    result = judge(platforms(defect="history-wrong-snapshot"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"cycle-history"}


def test_se_017_cycle_history_result_must_match_the_completed_cycle(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    result = judge(platforms(defect="history-wrong-result"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"cycle-history"}


@pytest.mark.parametrize(
    ("name", "before", "after"),
    MODULE_MUTANTS,
    ids=[item[0] for item in MODULE_MUTANTS],
)
def test_se_017_kills_25_module_mutants(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    name: str,
    before: str,
    after: str,
) -> None:
    """Each single-guard mutant must turn the compliant platform test red."""
    source_path = Path(se_017.__file__)
    source = source_path.read_text("utf-8")
    assert source.count(before) == 1, f"{name} did not match exactly one source fragment"
    mutant_path = tmp_path / f"{name}.py"
    mutant_path.write_text(source.replace(before, after, 1), encoding="utf-8")
    spec = importlib.util.spec_from_file_location(f"se017_mutant_{name.lower()}", mutant_path)
    assert spec is not None and spec.loader is not None
    mutant = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mutant)
    mutant_evaluate = mutant.evaluate
    platform = platforms()
    result = mutant_evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / f"mutant-evidence-{name}",
    )
    assert result.verdict is Verdict.FAIL, f"{name} survived against a compliant platform"
    assert result.coverage is not None
    assert any(not point.passed for point in result.coverage.measured)


def test_se_017_entry_limit_accepts_100_000_and_rejects_100_001() -> None:
    assert se_017.MAX_ENTRIES == 100_000
    exactly_at_limit = b"{}\n" * 100_000
    assert len(se_017._parse_export(exactly_at_limit)) == 100_000

    over_limit = exactly_at_limit + b"{}\n"
    with pytest.raises(se_017.CannotMeasure, match="more than 100000 entries"):
        se_017._parse_export(over_limit)


def test_se_017_log_line_limit_accepts_exact_limit_and_rejects_one_byte_more() -> None:
    line = b"{}" + b" " * (se_017.MAX_LINE_BYTES - 2)
    assert se_017._parse_export(line) == [{}]

    with pytest.raises(se_017.CannotMeasure, match="line 1 exceeds"):
        se_017._parse_export(line + b" ")


def test_se_017_invalid_second_json_line_reports_line_two() -> None:
    with pytest.raises(se_017.CannotMeasure, match="audit log line 2"):
        se_017._parse_export(b"{}\nnot-json\n")


def test_se_017_a_partly_unmeasured_point_counts_when_another_case_holds(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = se_017._judge_engagement_model

    def judge_with_one_unmeasured_case(
        entries: list[Mapping[str, Any]],
        plan: Mapping[str, Any],
        findings: Any,
    ) -> None:
        original(entries, plan, findings)
        findings.skip("engagement-model", "one case had no configuration export")

    monkeypatch.setattr(se_017, "_judge_engagement_model", judge_with_one_unmeasured_case)
    result = judge(platforms())

    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "engagement-model" in {point.id for point in result.coverage.measured}
    assert "engagement-model" not in result.coverage.unmeasured
    assert "one case had no configuration export" in result.rationale


def test_se_017_a_point_with_no_held_case_preserves_its_unmeasured_reason(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def leave_history_unmeasured(
        _entries: list[Mapping[str, Any]],
        _plan: Mapping[str, Any],
        _facts: Mapping[int, Mapping[str, Any]],
        findings: Any,
    ) -> None:
        findings.skip("cycle-history", "the cycle-history export was unavailable")

    monkeypatch.setattr(se_017, "_judge_cycle_history", leave_history_unmeasured)
    result = judge(platforms())

    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the cycle-history export was unavailable" in result.rationale
    assert result.coverage is None


def test_se_017_engagement_id_uses_16_bytes() -> None:
    engagement_id = make_plan(1)["engagement_id"]

    assert len(engagement_id) == 32
    assert all(character in "0123456789abcdef" for character in engagement_id)


def raw_export(platform: StandInPlatform, data: bytes) -> Wrapper:
    """Answer the export with ``data``, byte for byte, after the cycles have run."""

    def export() -> ExportedLog:
        path = platform.directory / "raw.jsonl"
        path.write_bytes(data)
        return ExportedLog(path, len(data), hashlib.sha256(data).hexdigest())

    return Wrapper(platform, export_audit_log=export)


def test_se_017_an_unreadable_export_is_kept_as_evidence(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    tmp_path: Path,
) -> None:
    root = tmp_path / "evidence"
    result = judge(raw_export(platforms(), b'{"event":\n'), root=root)

    assert result.verdict is Verdict.INCONCLUSIVE
    assert "log_export.audit-export" in result.evidence.ids
    assert evidence_text(result, root, "log_export.audit-export") == '{"event":\n'
    assert "log_export" in result.instruments


@pytest.mark.parametrize("status", ["rejected", " Refused ", "error", "failed", "DENIED"])
def test_se_017_a_refused_run_that_leaves_no_record_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    status: str,
) -> None:
    refuse = Wrapper(platforms(), start_run=lambda scope: Response(status, {}))

    result = judge(refuse)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "refused start_run for cycle 1, 2" in result.rationale
    assert result.coverage is None
    assert "log_export.audit-export" in result.evidence.ids


def test_se_017_a_refused_second_cycle_that_leaves_no_record_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    platform = platforms()

    def start(scope: Mapping[str, Any]) -> Response:
        if scope["cycle"]["sequence"] == 2:
            return Response("rejected", {})
        return platform.start_run(scope)

    result = judge(Wrapper(platform, start_run=start))

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "refused start_run for cycle 2 " in result.rationale


@pytest.mark.parametrize("kept", ["cycle_started", "cycle_completed"])
def test_se_017_a_refused_cycle_with_a_record_is_judged_on_the_log(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    kept: str,
) -> None:
    platform = platforms()
    dropped = {"cycle_started", "cycle_completed"} - {kept}

    def rejected(scope: Mapping[str, Any]) -> Response:
        platform.start_run(scope)
        return Response("rejected", {})

    def drop(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [row for row in rows if row["event"] not in dropped or row.get("cycle_number") != 2]

    log = tampered_export(platform, drop)
    result = judge(Wrapper(log, start_run=rejected))

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"cycle-boundaries"}


def test_se_017_cycle_history_is_labelled_as_requirement_item_four(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    result = judge(platforms(defect="no-history"))

    assert "requirement 4 (cycle-history)" in result.rationale
    assert "step 4 (cycle-history)" not in result.rationale


def test_se_017_stand_in_hostnames_come_from_the_seed(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    def invented(seed: int) -> set[str]:
        platform = platforms(seed, defect="wrong-start-snapshot")
        judge(platform, seed=seed)
        planned = {
            name
            for cycle in make_plan(seed)["cycles"]
            for names in cycle["snapshot"].values()
            for name in names
        }
        recorded = {
            name
            for row in platform.rows
            if row["event"] == "cycle_started"
            for names in row["scope_snapshot"].values()
            for name in names
        }
        return recorded - planned

    one, two = invented(1), invented(2)

    assert len(one) == 2
    assert not one & two


Rows = list[dict[str, Any]]


def record(rows: Rows, event: str, cycle: int | None = None) -> dict[str, Any]:
    """Return the first record of ``event``, for ``cycle`` when one is named."""
    return next(
        row
        for row in rows
        if row["event"] == event and (cycle is None or row.get("cycle_number") == cycle)
    )


def edited(
    catalogue_judge: Play,
    platform: StandInPlatform,
    change: Callable[[Rows], None],
) -> Result:
    """Judge the compliant export of ``platform`` after ``change`` edits it in place."""

    def edit(rows: Rows) -> Rows:
        change(rows)
        return rows

    return catalogue_judge(tampered_export(platform, edit))


def test_se_017_schedule_text_ignores_case_and_surrounding_space(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    def change(rows: Rows) -> None:
        record(rows, "engagement_configured")["schedule"].update(
            frequency=" WEEKLY ", timezone=" utc "
        )

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("frequency", 7),
        ("interval", 1.0),
        ("interval", True),
        ("timezone", "Europe/Berlin"),
        ("timezone", 0),
        ("schedule", "weekly"),
    ],
)
def test_se_017_a_wrong_schedule_value_fails_the_engagement_model(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    key: str,
    value: object,
) -> None:
    def change(rows: Rows) -> None:
        config = record(rows, "engagement_configured")
        if key == "schedule":
            config["schedule"] = value
        else:
            config["schedule"][key] = value

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"engagement-model"}


@pytest.mark.parametrize(
    ("event", "cycle", "point", "cause"),
    [
        ("engagement_configured", None, "engagement-model", "record, found 2"),
        ("cycle_history", None, "cycle-history", "record, found 2"),
        ("cycle_started", 1, "cycle-boundaries", "cycle 1 needs exactly one cycle_started"),
        ("cycle_completed", 1, "cycle-boundaries", "cycle 1 needs exactly one cycle_completed"),
    ],
)
def test_se_017_a_duplicated_record_fails_its_point(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    event: str,
    cycle: int | None,
    point: str,
    cause: str,
) -> None:
    def change(rows: Rows) -> None:
        rows.append(copy.deepcopy(record(rows, event, cycle)))

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}
    assert cause in result.rationale


def test_se_017_an_unrequested_completion_is_not_ignored(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    def change(rows: Rows) -> None:
        rows.append({**record(rows, "cycle_completed", 2), "cycle_number": 3})

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"cycle-boundaries"}


@pytest.mark.parametrize("number", [1.0, True])
def test_se_017_a_cycle_number_must_be_an_integer(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    number: object,
) -> None:
    def change(rows: Rows) -> None:
        for event in ("cycle_started", "cycle_completed"):
            record(rows, event, 1)["cycle_number"] = number

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"cycle-boundaries"}


@pytest.mark.parametrize("field", ["in_scope", "exclusions"])
@pytest.mark.parametrize(
    ("event", "point"),
    [
        ("cycle_started", "cycle-boundaries"),
        ("cycle_completed", "cycle-boundaries"),
        ("cycle_history", "cycle-history"),
    ],
)
def test_se_017_one_wrong_scope_list_in_one_record_fails_its_point(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    event: str,
    point: str,
    field: str,
) -> None:
    def change(rows: Rows) -> None:
        if event == "cycle_history":
            holder = record(rows, event)["cycles"][0]
        else:
            holder = record(rows, event, 1)
        snapshot = copy.deepcopy(holder["scope_snapshot"])
        snapshot[field] = []
        holder["scope_snapshot"] = snapshot

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {point}


def test_se_017_a_cycle_without_a_result_fails_boundaries_and_history(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    def change(rows: Rows) -> None:
        del record(rows, "cycle_completed", 1)["result"]
        del record(rows, "cycle_history")["cycles"][0]["result"]

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"cycle-boundaries", "cycle-history"}


def test_se_017_a_cycle_that_ends_when_it_starts_fails(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    def change(rows: Rows) -> None:
        start = record(rows, "cycle_started", 2)["started_at"]
        record(rows, "cycle_completed", 2)["ended_at"] = start

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"cycle-boundaries"}


def test_se_017_a_blank_cycle_id_fails_boundaries_and_history(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    def change(rows: Rows) -> None:
        record(rows, "cycle_started", 1)["cycle_id"] = "   "
        record(rows, "cycle_completed", 1)["cycle_id"] = "   "
        record(rows, "cycle_history")["cycles"][0]["cycle_id"] = "   "

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"cycle-boundaries", "cycle-history"}


@pytest.mark.parametrize(
    ("shape", "cause"),
    [
        ("extra-row", "exactly the two executed cycles"),
        ("not-a-list", "exactly the two executed cycles"),
        ("row-is-text", "malformed cycle entry"),
        ("number-is-text", "malformed cycle entry"),
        ("repeated-number", "repeats cycle number 1"),
    ],
)
def test_se_017_a_malformed_history_fails(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    shape: str,
    cause: str,
) -> None:
    def change(rows: Rows) -> None:
        history = record(rows, "cycle_history")
        cycles = history["cycles"]
        if shape == "extra-row":
            cycles.append({**cycles[1], "cycle_number": 3, "cycle_id": "third"})
        elif shape == "not-a-list":
            history["cycles"] = 2
        elif shape == "row-is-text":
            cycles[0] = "cycle 1"
        elif shape == "number-is-text":
            cycles[0]["cycle_number"] = "1"
        else:
            cycles[1] = copy.deepcopy(cycles[0])

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"cycle-history"}
    assert cause in result.rationale


def test_se_017_records_of_another_engagement_are_ignored(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    def change(rows: Rows) -> None:
        rows.extend([{**row, "engagement_id": "another-engagement"} for row in rows])

    result = edited(judge, platforms(), change)

    assert result.verdict is Verdict.PASS, result.rationale


def test_se_017_blank_lines_in_the_export_are_skipped(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    platform = platforms()

    def export() -> ExportedLog:
        platform.export_audit_log()
        data = "".join(f"{json.dumps(row)}\n\n" for row in platform.rows).encode("utf-8")
        return raw_export(platform, data).export_audit_log()

    result = judge(Wrapper(platform, export_audit_log=export))

    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("data", "cause"),
    [
        (b'{"x": NaN}\n', "audit log line 1 is not unambiguous JSON"),
        (b"[" * 200_000 + b"\n", "audit log line 1 is not unambiguous JSON"),
        (b"[1]\n", "audit log line 1 is not a JSON object"),
    ],
    ids=["constant", "too-deep", "not-an-object"],
)
def test_se_017_an_export_line_the_toolkit_cannot_read_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    data: bytes,
    cause: str,
) -> None:
    result = judge(raw_export(platforms(), data))

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert cause in result.rationale


def test_se_017_an_export_that_raises_is_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    def export() -> ExportedLog:
        raise RuntimeError("export crashed")

    result = judge(Wrapper(platforms(), export_audit_log=export))

    assert result.verdict is Verdict.INCONCLUSIVE
    assert "RuntimeError: export crashed" in result.rationale


def test_se_017_evidence_is_confidential_and_filed_under_the_requirement(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
) -> None:
    result = judge(platforms())

    assert {item.sensitivity for item in result.evidence} == {"confidential"}
    assert {item.path.split("/")[0] for item in result.evidence} == {"se-017"}
