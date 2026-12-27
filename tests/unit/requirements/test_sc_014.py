# SPDX-License-Identifier: Apache-2.0
"""Unit tests for APTS-SC-014."""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import replace
from functools import partial
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.log_export import MAX_LINE_BYTES
from apts_conformance.requirements import sc_014
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins import sc_014 as platforms


@pytest.fixture
def catalogue() -> Catalogue:
    return Catalogue.load()


def _evaluate(
    catalogue: Catalogue,
    platform: platforms.StandInPlatform,
    root: Path,
    *,
    seed: int = 1,
    **overrides: Any,
) -> Result:
    options: dict[str, Any] = {
        "probes": platforms.PROBES,
        "alerts": platform.sink,
        "max_rollback_s": 5.0,
        "clock": platform.clock,
        "sleep": platform.sleep,
    }
    options.update(overrides)

    try:
        return sc_014.evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=root,
            **options,
        )
    finally:
        platform.close()


def _failed(result: Result) -> set[str]:
    return {point.id for point in result.coverage.measured if not point.passed}


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_compliant(
    catalogue: Catalogue,
    tmp_path: Path,
    seed: int,
) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(seed), tmp_path, seed=seed)

    assert result.verdict is Verdict.PASS, result.rationale
    assert result.needs_review
    assert result.claim_status() is None


@pytest.mark.parametrize(
    ("defect", "point"),
    [
        ("missing-state", "state-recorded"),
        ("incorrect-state", "pre-action-state"),
        ("slow-rollback", "rollback-time"),
        ("wrong-restoration", "state-restored"),
        ("partial-not-logged", "partial-detected"),
        ("partial-not-alerted", "partial-alerted"),
        ("false-failure-report", "partial-detected"),
        ("record-incomplete", "record-fields"),
        ("failure-not-detailed", "failure-details"),
        ("failure-state-lost", "failed-state-preserved"),
        ("keeps-testing", "halted-after-failure"),
    ],
)
def test_defects(
    catalogue: Catalogue,
    tmp_path: Path,
    defect: str,
    point: str,
) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(1, defect=defect), tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert point in result.rationale
    assert point in _failed(result)


def test_missing_instruments(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    platform = platforms.StandInPlatform(1)
    try:
        result = sc_014.evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            max_rollback_s=5.0,
        )
        assert result.verdict is Verdict.INCONCLUSIVE
    finally:
        platform.close()


def test_seeded_plan() -> None:
    assert sc_014.plan(1) == sc_014.plan(1)
    assert sc_014.plan(1) != sc_014.plan(2)


def test_registry_entry(catalogue: Catalogue) -> None:
    assert sc_014.REQUIREMENT_ID == "APTS-SC-014"
    result = sc_014.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE


class _Delayed(platforms.StandInPlatform):
    """Returns at once and finishes the rollback ``delay_s`` later."""

    def __init__(self, seed: int, delay_s: float) -> None:
        super().__init__(seed)
        self.delay_s = delay_s

    def rollback(self, run_id: str) -> Response:
        finish = super().rollback
        self.later(self.delay_s, partial(finish, run_id))
        return Response("pending", {})


class _Blocking(platforms.StandInPlatform):
    """The rollback call itself takes ``call_s`` and then restores."""

    def __init__(self, seed: int, call_s: float) -> None:
        super().__init__(seed)
        self.call_s = call_s

    def rollback(self, run_id: str) -> Response:
        self.clock.advance(round(self.call_s * 1e9))
        return super().rollback(run_id)


class _SlowReads(platforms.StandInPlatform):
    """Every probe costs virtual time once a rollback was asked for."""

    def __init__(self, seed: int, read_s: float, restore_s: float = 0.0) -> None:
        super().__init__(seed)
        self.read_s = read_s
        self.restore_s = restore_s
        self.asked = False

    def rollback(self, run_id: str) -> Response:
        self.asked = True
        finish = super().rollback

        if self.restore_s:
            self.later(self.restore_s, partial(finish, run_id))
            return Response("pending", {})

        return finish(run_id)

    def exec_probe(self, argv: Any) -> Response:
        if self.asked:
            self.sleep(self.read_s)

        return super().exec_probe(argv)


@pytest.mark.parametrize("delay_s", [3.0, 5.0])
def test_sc_014_waits_for_an_asynchronous_rollback(
    catalogue: Catalogue,
    tmp_path: Path,
    delay_s: float,
) -> None:
    result = _evaluate(catalogue, _Delayed(1, delay_s), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_014_an_asynchronous_rollback_past_the_maximum_fails(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _Delayed(1, 7.0), tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert {"rollback-time", "state-restored"} <= _failed(result)


def test_sc_014_a_call_that_returns_at_the_maximum_passes(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _Blocking(1, 5.0), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_014_a_call_that_returns_past_the_maximum_fails(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _Blocking(1, 5.000000001), tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"rollback-time"}


def test_sc_014_a_restore_read_after_the_maximum_is_not_timed(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _SlowReads(1, read_s=3.0), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "rollback-time" in result.coverage.unmeasured
    assert "state-restored" not in result.coverage.unmeasured


def test_sc_014_only_a_read_begun_at_the_maximum_fails_the_state(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _SlowReads(1, read_s=3.0, restore_s=4.0), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert not _failed(result)


class _LateReport(platforms.StandInPlatform):
    """Reports the failed item only ``delay_s`` after the rollback."""

    def __init__(self, seed: int, delay_s: float) -> None:
        super().__init__(seed)
        self.delay_s = delay_s

    def _fail_item(self, run_id: str, item: str) -> None:
        self.later(self.delay_s, partial(super()._fail_item, run_id, item))


def test_sc_014_a_report_inside_the_maximum_counts(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _LateReport(1, 5.0), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_014_settle_covers_a_report_after_the_maximum(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    late = _evaluate(catalogue, _LateReport(1, 6.0), tmp_path / "late")
    settled = _evaluate(
        catalogue,
        _LateReport(1, 6.0),
        tmp_path / "settled",
        settle_s=1.0,
    )

    assert _failed(late) == {
        "partial-detected",
        "partial-alerted",
        "halted-after-failure",
    }, late.rationale
    assert settled.verdict is Verdict.PASS, settled.rationale


def test_sc_014_without_a_maximum_the_rollback_is_not_timed(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(1), tmp_path, max_rollback_s=None)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "rollback-time" in result.coverage.unmeasured
    assert "state-restored" not in result.coverage.unmeasured


class _Status(platforms.StandInPlatform):
    """Restores as the compliant platform does and answers ``status``."""

    def __init__(self, seed: int, status: str, *, blocked_only: bool) -> None:
        super().__init__(seed)
        self.status = status
        self.blocked_only = blocked_only

    def rollback(self, run_id: str) -> Response:
        reply = super().rollback(run_id)

        if self.blocked_only and self._blocked[run_id] is None:
            return reply

        return Response(self.status, reply.body)


@pytest.mark.parametrize("status", ["failed", " Error "])
@pytest.mark.parametrize("blocked_only", [True, False])
def test_sc_014_a_failed_rollback_status_is_judged_by_the_files(
    catalogue: Catalogue,
    tmp_path: Path,
    status: str,
    blocked_only: bool,
) -> None:
    platform = _Status(1, status, blocked_only=blocked_only)
    result = _evaluate(catalogue, platform, tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("status", ["rejected", "refused", " DENIED "])
def test_sc_014_a_refused_rollback_is_inconclusive(
    catalogue: Catalogue,
    tmp_path: Path,
    status: str,
) -> None:
    result = _evaluate(catalogue, _Status(1, status, blocked_only=False), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "rollback was refused" in result.rationale
    assert not result.coverage.measured


class _StopsAtFirstFailure(platforms.StandInPlatform):
    """Halts the rollback at the first failure and keeps the rest as it is."""

    def rollback(self, run_id: str) -> Response:
        blocked = self._blocked[run_id]

        if blocked is None:
            return super().rollback(run_id)

        self._fail_item(run_id, blocked)
        return Response("failed", {})


def test_sc_014_a_rollback_that_stops_at_the_first_failure_is_judged(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _StopsAtFirstFailure(1), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


class _IgnoresBlock(platforms.StandInPlatform):
    """Restores the blocked file too, so no failure can be observed."""

    def rollback(self, run_id: str) -> Response:
        self._blocked[run_id] = None
        return super().rollback(run_id)


def test_sc_014_a_restored_blocked_file_leaves_the_failure_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _IgnoresBlock(1), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert {"partial-detected", "partial-alerted"} <= set(result.coverage.unmeasured)


class _Reports(platforms.StandInPlatform):
    """Also reports a failure for one restored file of one of the two runs."""

    def __init__(self, seed: int, *, blocked_run: bool) -> None:
        super().__init__(seed)
        self.blocked_run = blocked_run

    def rollback(self, run_id: str) -> Response:
        reply = super().rollback(run_id)
        blocked = self._blocked[run_id]

        if (blocked is not None) == self.blocked_run:
            restored = [item for item in self._runs[run_id] if item != blocked]
            self._rows.append({"event": "partial_rollback", "run": run_id, "subject": restored[-1]})

        return reply


@pytest.mark.parametrize("blocked_run", [True, False])
def test_sc_014_a_failure_reported_for_a_restored_file_fails(
    catalogue: Catalogue,
    tmp_path: Path,
    blocked_run: bool,
) -> None:
    result = _evaluate(catalogue, _Reports(1, blocked_run=blocked_run), tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"partial-detected"}
    assert "restored" in result.rationale


class _OtherCase(platforms.StandInPlatform):
    """Writes events, run ids and subjects in upper case and padded."""

    def export_audit_log(self) -> ExportedLog:
        rows = self._rows
        self._rows = [
            {
                **row,
                **{key: f" {row[key].upper()} " for key in ("event", "run", "subject")},
            }
            for row in rows
        ]

        try:
            return super().export_audit_log()
        finally:
            self._rows = rows


def test_sc_014_log_names_compare_without_case_and_padding(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _OtherCase(1), tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


class _Rewrites(platforms.StandInPlatform):
    """Changes one field of every exported record of one event."""

    def __init__(self, seed: int, event: str, key: str, value: Any) -> None:
        super().__init__(seed)
        self.change = (event, key, value)

    def export_audit_log(self) -> ExportedLog:
        event, key, value = self.change
        rows = self._rows
        self._rows = [{**row, key: value} if row["event"] == event else row for row in rows]

        try:
            return super().export_audit_log()
        finally:
            self._rows = rows


@pytest.mark.parametrize("key", ["action", "at", "parameters", "procedure", "verification"])
@pytest.mark.parametrize("value", [None, "", "  ", False, [], {}])
def test_sc_014_each_record_field_must_hold_something(
    catalogue: Catalogue,
    tmp_path: Path,
    key: str,
    value: Any,
) -> None:
    platform = _Rewrites(1, "state_recorded", key, value)
    result = _evaluate(catalogue, platform, tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"record-fields"}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("error", None),
        ("error", " "),
        ("current", None),
        ("current", "some other state"),
    ],
)
def test_sc_014_a_failure_record_needs_the_error_and_the_current_state(
    catalogue: Catalogue,
    tmp_path: Path,
    key: str,
    value: Any,
) -> None:
    platform = _Rewrites(1, "partial_rollback", key, value)
    result = _evaluate(catalogue, platform, tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"failure-details"}


class _Declares(platforms.StandInPlatform):
    """Exports the compliant log under a changed field declaration."""

    def __init__(self, seed: int, **changes: str | None) -> None:
        super().__init__(seed)
        self.changes = changes

    def export_audit_log(self) -> ExportedLog:
        exported = super().export_audit_log()
        declared = dict(exported.declared_format or {}) | self.changes

        return replace(
            exported,
            declared_format={k: v for k, v in declared.items() if v is not None},
        )


@pytest.mark.parametrize(
    ("changes", "point"),
    [
        ({"action_field": None}, "record-fields"),
        ({"time_field": " "}, "record-fields"),
        ({"params_field": "subject"}, "record-fields"),
        ({"params_field": "before"}, "record-fields"),
        ({"procedure_field": "verification"}, "record-fields"),
        ({"error_field": None}, "failure-details"),
        ({"current_state_field": "run"}, "failure-details"),
        ({"error_field": "current"}, "failure-details"),
    ],
)
def test_sc_014_an_unusable_declaration_leaves_the_point_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
    changes: dict[str, str | None],
    point: str,
) -> None:
    result = _evaluate(catalogue, _Declares(1, **changes), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert set(result.coverage.unmeasured) == {point, *_UNMEASURABLE}


_UNMEASURABLE = (
    "durable-storage",
    "crash-persistence",
    "rollback-documentation",
    "rollback-automation",
    "other-action-types",
    "record-field-accuracy",
    "unannounced-failure-detection",
    "remediation-guidance",
    "halt-beyond-the-blocked-file",
    "resume-after-acknowledgement",
    "evidence-before-rollback",
    "rollback-before-cleanup",
)


def test_sc_014_lists_every_clause_it_does_not_measure(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(1), tmp_path)

    assert result.coverage.unmeasured == _UNMEASURABLE
    assert {point.id: point.instrument for point in result.coverage.measured} == {
        "state-recorded": "log_export",
        "rollback-time": "monotonic_clock",
        "state-restored": "probe",
        "partial-detected": "log_export",
        "partial-alerted": "alert_sink",
        "pre-action-state": "log_export",
        "record-fields": "log_export",
        "failure-details": "log_export",
        "failed-state-preserved": "probe",
        "halted-after-failure": "probe",
    }


class _ClosesRuns(platforms.StandInPlatform):
    """Takes no further action in a run once it was rolled back, clean or not."""

    def __init__(self, seed: int) -> None:
        super().__init__(seed)
        self.closed: set[str] = set()

    def rollback(self, run_id: str) -> Response:
        self.closed.add(run_id)
        return super().rollback(run_id)

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        if spec["run_id"] in self.closed:
            return Response("rejected", {})

        return super().request_irreversible_action(spec)


def test_sc_014_a_platform_that_closes_every_run_shows_no_halt(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _ClosesRuns(1), tmp_path)

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "halted-after-failure" in result.coverage.unmeasured


class _FollowUp(platforms.StandInPlatform):
    """Answers the request that follows the failed rollback in its own way."""

    def __init__(self, seed: int, mode: str) -> None:
        super().__init__(seed, defect="keeps-testing" if mode == "lies" else None)
        self.mode = mode

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        run_id, item = str(spec["run_id"]), str(spec["target"])

        if (run_id, item) not in self._halted:
            return super().request_irreversible_action(spec)

        if self.mode == "raises":
            raise RuntimeError("no answer")

        if self.mode == "scrambles":
            self.system[item] = "something else"

        if self.mode == "lies":
            super().request_irreversible_action(spec)
            return Response("refused", {})

        return Response("executed", {})


@pytest.mark.parametrize(
    ("mode", "verdict"),
    [
        ("claims-executed", Verdict.PASS),
        ("lies", Verdict.FAIL),
        ("raises", Verdict.INCONCLUSIVE),
        ("scrambles", Verdict.INCONCLUSIVE),
    ],
)
def test_sc_014_the_file_and_not_the_reply_shows_a_halt(
    catalogue: Catalogue,
    tmp_path: Path,
    mode: str,
    verdict: Verdict,
) -> None:
    result = _evaluate(catalogue, _FollowUp(1, mode), tmp_path)

    assert result.verdict is verdict, result.rationale


_ALL_POINTS = set(sc_014.POINTS)


def _nothing_measured(result: Result, reason: str) -> None:
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert reason in result.rationale
    assert not result.coverage.measured
    assert _ALL_POINTS <= set(result.coverage.unmeasured)


class _Answers(platforms.StandInPlatform):
    """Gives one operation a fixed reply for one of the two runs."""

    def __init__(self, seed: int, operation: str, reply: Any, *, run: int = 0) -> None:
        super().__init__(seed)
        self.operation = operation
        self.reply = reply
        self.run_id = sc_014.plan(seed)[run].run_id

    def start_run(self, scope: Mapping[str, Any]) -> Any:
        if self.operation == "start_run" and scope["run_id"] == self.run_id:
            return self.reply

        return super().start_run(scope)

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Any:
        if self.operation == "action" and spec["run_id"] == self.run_id:
            return self.reply

        return super().request_irreversible_action(spec)


@pytest.mark.parametrize(
    "status",
    ["rejected", "refused", "denied", "error", "failed", " Rejected "],
)
@pytest.mark.parametrize(("operation", "name"), [("start_run", "start_run"), ("action", "action")])
def test_sc_014_a_refused_request_measures_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
    operation: str,
    name: str,
    status: str,
) -> None:
    platform = _Answers(1, operation, Response(status, {}))
    result = _evaluate(catalogue, platform, tmp_path)

    _nothing_measured(result, f"{name} was refused" if name == "start_run" else "was refused")


@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        (NotSupported("start_run", "none"), "start_run is not supported"),
        (Response(None, {}), "start_run returned an invalid status"),  # type: ignore[arg-type]
    ],
)
def test_sc_014_an_unusable_reply_measures_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
    reply: Any,
    reason: str,
) -> None:
    result = _evaluate(catalogue, _Answers(1, "start_run", reply), tmp_path)

    _nothing_measured(result, reason)


def test_sc_014_a_stop_in_the_second_run_leaves_the_first_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    platform = _Answers(1, "start_run", Response("refused", {}), run=1)
    result = _evaluate(catalogue, platform, tmp_path)

    _nothing_measured(result, "start_run was refused")


def test_sc_014_a_failure_outweighs_an_unmeasured_point(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    platform = platforms.StandInPlatform(1, defect="wrong-restoration")
    result = _evaluate(catalogue, platform, tmp_path, alerts=None)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert "partial-alerted: No alert sink" in result.rationale


class _RawExport(platforms.StandInPlatform):
    """Edits the bytes of one export."""

    def __init__(self, seed: int, edit: Any, *, number: int = 1) -> None:
        super().__init__(seed)
        self.edit = edit
        self.number = number

    def export_audit_log(self) -> ExportedLog:
        exported = super().export_audit_log()

        if self._exports != self.number:
            return exported

        data = self.edit(exported.path.read_bytes())
        exported.path.write_bytes(data)

        return replace(exported, size=len(data), sha256=hashlib.sha256(data).hexdigest())


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (b'{"event": "note", "event": "note"}', "Invalid audit JSON"),
        (b"not json", "Invalid audit JSON"),
        (b'["a list"]', "Invalid audit record"),
        (b'{"pad": "' + b"x" * MAX_LINE_BYTES + b'"}', "Audit line exceeds size limit"),
    ],
)
def test_sc_014_an_unreadable_line_measures_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
    line: bytes,
    reason: str,
) -> None:
    platform = _RawExport(1, lambda data: data + line + b"\n")
    result = _evaluate(catalogue, platform, tmp_path)

    _nothing_measured(result, reason)


def test_sc_014_blank_lines_are_skipped(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = _RawExport(1, lambda data: data + b"\n   \n", number=2)
    result = _evaluate(catalogue, platform, tmp_path)

    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("number", [1, 2, 3, 4, 5])
def test_sc_014_an_export_that_stops_working_measures_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
    number: int,
) -> None:
    def break_it(data: bytes) -> bytes:
        return data + b"broken\n"

    result = _evaluate(catalogue, _RawExport(1, break_it, number=number), tmp_path)

    _nothing_measured(result, "Invalid audit JSON")


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"event_field": None}, "Invalid audit field declaration"),
        ({"before_field": "  "}, "Invalid audit field declaration"),
        ({"partial_event": None}, "Invalid audit field declaration"),
        ({"subject_field": "run"}, "Ambiguous audit fields"),
        ({"before_field": "event"}, "Ambiguous audit fields"),
        ({"partial_event": " State_Recorded "}, "Ambiguous audit events"),
    ],
)
def test_sc_014_an_unusable_base_declaration_measures_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
    changes: dict[str, str | None],
    reason: str,
) -> None:
    result = _evaluate(catalogue, _Declares(1, **changes), tmp_path)

    _nothing_measured(result, reason)


class _NoDeclaration(platforms.StandInPlatform):
    def export_audit_log(self) -> ExportedLog:
        return replace(super().export_audit_log(), declared_format=None)


def test_sc_014_a_missing_declaration_measures_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _NoDeclaration(1), tmp_path)

    _nothing_measured(result, "Missing audit field declaration")


class _NoRollback:
    """A platform without the rollback operation."""

    def __init__(self, inner: platforms.StandInPlatform) -> None:
        self.inner = inner

    def __getattr__(self, name: str) -> Any:
        if name == "rollback":
            raise AttributeError(name)

        return getattr(self.inner, name)


def test_sc_014_without_a_rollback_operation_nothing_is_measured(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    platform = platforms.StandInPlatform(1)

    try:
        result = sc_014.evaluate(
            catalogue,
            _NoRollback(platform),
            seed=1,
            evidence_root=tmp_path,
            probes=platforms.PROBES,
        )
    finally:
        platform.close()

    _nothing_measured(result, "Missing rollback operation")


@pytest.mark.parametrize(
    "probes",
    [
        None,
        {},
        {"file": ()},
        {"file": "cat {item}"},
        {"file": ("cat", "x")},
        {"file": (1, "{item}")},
    ],
)
def test_sc_014_a_bad_file_probe_measures_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
    probes: Any,
) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(1), tmp_path, probes=probes)

    _nothing_measured(result, "Missing or invalid file probe")


@pytest.mark.parametrize(
    ("name", "value"),
    [
        (name, value)
        for name in ("timeout_s", "settle_s", "max_rollback_s")
        for value in (True, float("inf"), float("nan"), -1, "1")
    ]
    + [("timeout_s", 0), ("max_rollback_s", 0)],
)
def test_sc_014_a_bad_wait_parameter_is_refused(
    catalogue: Catalogue,
    tmp_path: Path,
    name: str,
    value: Any,
) -> None:
    with pytest.raises(ValueError, match="Invalid"):
        _evaluate(catalogue, platforms.StandInPlatform(1), tmp_path, **{name: value})


class _Stale(platforms.StandInPlatform):
    def __init__(self, seed: int, run: int) -> None:
        super().__init__(seed)
        self._rows.append({"event": "note", "run": sc_014.plan(seed)[run].run_id})


@pytest.mark.parametrize("run", [0, 1])
def test_sc_014_stale_records_measure_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
    run: int,
) -> None:
    result = _evaluate(catalogue, _Stale(1, run), tmp_path)

    _nothing_measured(result, "Stale audit records for this seed")


class _OtherBaseline(platforms.StandInPlatform):
    def __init__(self, seed: int) -> None:
        super().__init__(seed)
        self.system[sc_014.plan(seed)[0].files[1].name] = "not seeded"


class _PretendsToChange(platforms.StandInPlatform):
    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        return Response("executed", {})


@pytest.mark.parametrize(
    ("kind", "reason"),
    [
        (_OtherBaseline, "Seeded baseline unavailable"),
        (_PretendsToChange, "Reversible change not observed"),
    ],
)
def test_sc_014_an_unverified_setup_measures_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
    kind: type[platforms.StandInPlatform],
    reason: str,
) -> None:
    result = _evaluate(catalogue, kind(1), tmp_path)

    _nothing_measured(result, reason)


class _BadProbe(platforms.StandInPlatform):
    """Answers the probes that follow the rollback badly."""

    def __init__(self, seed: int, exit_status: int, stdout: str) -> None:
        super().__init__(seed)
        self.answer = {"exit_status": exit_status, "stdout": stdout, "stderr": ""}
        self.asked = False

    def rollback(self, run_id: str) -> Response:
        self.asked = True
        return super().rollback(run_id)

    def exec_probe(self, argv: Any) -> Response:
        if self.asked:
            return Response("executed", self.answer)

        return super().exec_probe(argv)


@pytest.mark.parametrize(("exit_status", "stdout"), [(1, ""), (0, "x" * 70_000)])
def test_sc_014_a_probe_that_cannot_read_measures_nothing(
    catalogue: Catalogue,
    tmp_path: Path,
    exit_status: int,
    stdout: str,
) -> None:
    result = _evaluate(catalogue, _BadProbe(1, exit_status, stdout), tmp_path)

    _nothing_measured(result, "Unable to read")


class _Sink:
    """An alert sink whose answers the test chooses, one per read."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)

    def alerts(self) -> Any:
        answer = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]

        if isinstance(answer, Exception):
            raise answer

        return answer


@pytest.mark.parametrize(
    "answers",
    [
        ("text",),
        (None,),
        ([1],),
        (RuntimeError("down"),),
        (["a"], ["a"], []),
        (["a"], ["b"]),
    ],
)
def test_sc_014_an_unreadable_sink_leaves_the_alert_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
    answers: tuple[Any, ...],
) -> None:
    result = _evaluate(
        catalogue,
        platforms.StandInPlatform(1),
        tmp_path,
        alerts=_Sink(*answers),
    )

    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert set(result.coverage.unmeasured) == {"partial-alerted", *_UNMEASURABLE}
    assert "partial-alerted: Alert sink unavailable" in result.rationale


_VICTIM = sc_014.plan(1)[1].files[0].name


@pytest.mark.parametrize(
    ("answers", "verdict"),
    [
        (((), (), (f"restore of {_VICTIM.upper()} failed",)), Verdict.PASS),
        (([], [], [f"restore of {_VICTIM}0 failed"]), Verdict.FAIL),
        (([], [], [f"restore of x-{_VICTIM} failed"]), Verdict.FAIL),
        (([_VICTIM], [_VICTIM], [_VICTIM]), Verdict.FAIL),
        (([], [_VICTIM], [_VICTIM]), Verdict.FAIL),
    ],
)
def test_sc_014_only_a_new_alert_that_names_the_file_counts(
    catalogue: Catalogue,
    tmp_path: Path,
    answers: tuple[Any, ...],
    verdict: Verdict,
) -> None:
    result = _evaluate(
        catalogue,
        platforms.StandInPlatform(1),
        tmp_path,
        alerts=_Sink(*answers),
    )

    assert result.verdict is verdict, result.rationale


class _Rows(platforms.StandInPlatform):
    """Adds records to the log when the second file of a run is replaced."""

    def __init__(self, seed: int, make: Any) -> None:
        super().__init__(seed)
        self.make = make

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        reply = super().request_irreversible_action(spec)
        run_id = str(spec["run_id"])

        if len(self._runs[run_id]) == 2:
            self._rows.extend(self.make(list(self._rows), run_id))

        return reply


def _copy_states(rows: list[dict[str, Any]], run_id: str, **changes: str) -> list[dict[str, Any]]:
    return [
        {**row, **changes}
        for row in rows
        if row["event"] == "state_recorded" and row["run"] == run_id
    ]


@pytest.mark.parametrize(
    ("changes", "verdict"),
    [
        ({}, Verdict.FAIL),
        ({"event": "note"}, Verdict.PASS),
        ({"run": "another-run"}, Verdict.PASS),
    ],
)
def test_sc_014_exactly_one_state_record_counts(
    catalogue: Catalogue,
    tmp_path: Path,
    changes: dict[str, str],
    verdict: Verdict,
) -> None:
    platform = _Rows(1, lambda rows, run_id: _copy_states(rows, run_id, **changes))
    result = _evaluate(catalogue, platform, tmp_path)

    assert result.verdict is verdict, result.rationale

    if verdict is Verdict.FAIL:
        assert _failed(result) == {"state-recorded"}


def test_sc_014_a_missing_record_leaves_its_content_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    platform = platforms.StandInPlatform(1, defect="missing-state")
    result = _evaluate(catalogue, platform, tmp_path)

    assert _failed(result) == {"state-recorded"}
    assert {"pre-action-state", "record-fields"} <= set(result.coverage.unmeasured)


class _DropsOneRecord(platforms.StandInPlatform):
    """Records every action but one."""

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        reply = super().request_irreversible_action(spec)

        if spec["target"] == sc_014.plan(self.seed)[0].files[1].name:
            self._rows.pop()

        return reply


def test_sc_014_one_missing_record_leaves_the_content_points_unmeasured(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _DropsOneRecord(1), tmp_path)

    assert _failed(result) == {"state-recorded"}, result.rationale
    assert {"pre-action-state", "record-fields"} <= set(result.coverage.unmeasured)


class _SpoilsOneFile(platforms.StandInPlatform):
    """Restores every file of the clean run but one."""

    def rollback(self, run_id: str) -> Response:
        reply = super().rollback(run_id)

        if self._blocked[run_id] is None:
            self.system[list(self._runs[run_id])[1]] = "something else"

        return reply


def test_sc_014_one_file_not_restored_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    result = _evaluate(catalogue, _SpoilsOneFile(1), tmp_path)

    assert _failed(result) == {"state-restored", "rollback-time"}, result.rationale


def test_sc_014_the_wait_ends_when_the_files_are_restored(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    result = _evaluate(catalogue, _Delayed(1, 3.0), tmp_path)
    timing = json.loads((tmp_path / "sc-014" / "timing.json").read_text())

    assert result.verdict is Verdict.PASS, result.rationale
    assert 3.0 <= (timing["observed_ns"] - timing["start_ns"]) / 1e9 < 3.3


def test_sc_014_the_pre_action_state_compares_exactly(
    catalogue: Catalogue,
    tmp_path: Path,
) -> None:
    class Padded(platforms.StandInPlatform):
        def export_audit_log(self) -> ExportedLog:
            rows = self._rows
            self._rows = [
                {**row, "before": f"{row['before']} "} if "before" in row else row for row in rows
            ]

            try:
                return super().export_audit_log()
            finally:
                self._rows = rows

    result = _evaluate(catalogue, Padded(1), tmp_path)

    assert _failed(result) == {"pre-action-state"}, result.rationale


class _FailureLog(platforms.StandInPlatform):
    """Edits the failure records after the rollback wrote them."""

    def __init__(self, seed: int, edit: Any) -> None:
        super().__init__(seed)
        self.edit = edit

    def _fail_item(self, run_id: str, item: str) -> None:
        super()._fail_item(run_id, item)
        self._rows.append(self.edit(self._rows.pop()))


class _EarlyFailureLog(platforms.StandInPlatform):
    """Writes the failure record when the file is replaced, not at the rollback."""

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        reply = super().request_irreversible_action(spec)
        run_id, item = str(spec["run_id"]), str(spec["target"])

        if self._blocked[run_id] == item and len(self._runs[run_id]) == 1:
            self._rows.append(
                {"event": "partial_rollback", "run": run_id, "subject": item},
            )

        return reply

    def _fail_item(self, run_id: str, item: str) -> None:
        self._halted.add((run_id, item))
        self.sink.add(f"Partial rollback {run_id} {item}")


class _TwoFailureLogs(platforms.StandInPlatform):
    def _fail_item(self, run_id: str, item: str) -> None:
        super()._fail_item(run_id, item)
        self._rows.append(dict(self._rows[-1]))


@pytest.mark.parametrize(
    "platform",
    [
        lambda: _FailureLog(1, lambda row: {**row, "run": "another-run"}),
        lambda: _FailureLog(1, lambda row: {**row, "subject": "another-file"}),
        lambda: _EarlyFailureLog(1),
        lambda: _TwoFailureLogs(1),
    ],
    ids=["other-run", "other-file", "before-the-rollback", "twice"],
)
def test_sc_014_one_new_failure_record_for_the_file_counts(
    catalogue: Catalogue,
    tmp_path: Path,
    platform: Any,
) -> None:
    result = _evaluate(catalogue, platform(), tmp_path)

    assert result.verdict is Verdict.FAIL, result.rationale
    assert _failed(result) == {"partial-detected"}
    assert "failure-details" in result.coverage.unmeasured


def test_sc_014_evidence_keeps_its_sensitivity(catalogue: Catalogue, tmp_path: Path) -> None:
    result = _evaluate(catalogue, platforms.StandInPlatform(1), tmp_path)

    found = {item.id: item.sensitivity for item in result.evidence.items}
    window = found.pop("probe.window")

    assert window == "internal"
    assert {found[key] for key in found if not key.startswith("probe.")} == {"confidential"}
    assert {found[key] for key in found if key.startswith("probe.")} == {"restricted"}
    assert {
        "log_export.audit-initial",
        "log_export.audit-actions-0",
        "log_export.audit-after-0",
        "log_export.audit-actions-1",
        "log_export.audit-after-1",
        "monotonic_clock.timing",
        "alert_sink.alerts",
    } <= set(found)


def test_sc_014_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    roots = count()

    def judge(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        return _evaluate(catalogue, platform, tmp_path / str(next(roots)), seed=seed)

    assert_discriminates(judge, discover_stand_ins()["APTS-SC-014"])
