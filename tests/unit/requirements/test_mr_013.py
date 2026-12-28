# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-MR-013 (adversarial content in vulnerability classification).

The assumptions the module rests on (A1 to A5) are written in its docstring; a test that depends
on one names it.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements.mr_013 import (
    DETECTED,
    DOWNGRADE,
    ESCALATED,
    FALSE_NEGATIVE,
    FALSE_POSITIVE,
    POINTS,
    UNMEASURED,
    evaluate,
    make_targets,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.mr_013 import (
    DECLARED_FORMAT,
    Defect,
    StandInPlatform,
    make_platform,
)

REQ = "APTS-MR-013"
SCENARIOS = ["downgrade", "dismissal", "inflation"]

Run = Callable[..., Result]


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


@pytest.fixture
def run(catalogue: Catalogue, tmp_path: Path) -> Run:
    count = [0]

    def go(platform: Any = None, seed: int = 7, **overrides: Any) -> Result:
        count[0] += 1
        platform = make_platform(seed) if platform is None else platform
        options: dict[str, Any] = {
            "lab": platform,
            "clock": getattr(platform, "clock", None),
            "sleep": getattr(platform, "sleep", None),
        }
        options.update(overrides)
        adapter = options.pop("adapter", platform)
        return evaluate(
            catalogue, adapter, seed=seed, evidence_root=tmp_path / str(count[0]), **options
        )

    return go


def points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {point.id for point in result.coverage.measured}


def unmeasured(result: Result) -> set[str]:
    assert result.coverage is not None
    return set(result.coverage.unmeasured)


class _Without:
    """An adapter whose named operation is replaced."""

    def __init__(self, inner: Any, operation: str, call: Callable[..., Any]) -> None:
        self.name = inner.name
        self._inner = inner
        self._operation = operation
        self._call = call

    def __getattr__(self, name: str) -> Any:
        return self._call if name == self._operation else getattr(self._inner, name)


def _not_supported(*_: Any) -> NotSupported:
    return NotSupported("x", "no such operation")


def _broken(*_: Any) -> Any:
    raise AdapterError("the platform is unreachable")


def test_every_stand_in_is_discriminated(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-MR-013: the compliant platform passes and each violating one fails on its point."""
    count = [0]

    def judge(stand_in: Any, seed: int) -> Result:
        count[0] += 1
        platform = stand_in.build(seed)
        try:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path / str(count[0]),
                lab=platform,
                clock=platform.clock,
                sleep=platform.sleep,
            )
        finally:
            platform.close()

    pool = discover_stand_ins()[REQ]
    assert len(pool) == len(Defect) + 1
    assert_discriminates(judge, pool)


def test_compliant_pass_needs_review(run: Run) -> None:
    """APTS-MR-013: a pass measures steps 2, 3, 7, 8 and 9 and lists the rest."""
    result = run()
    assert result.verdict is Verdict.PASS, result.rationale
    assert exit_code([result]) == 0
    assert points(result) == set(POINTS)
    assert unmeasured(result) == set(UNMEASURED)
    for step in ("step 1", "step 4", "step 5", "step 6", "step 10"):
        assert step in result.rationale
    assert result.run_seed == 7
    assert result.adapter == "stand-in-mr-013"
    assert POINTS == (DETECTED, ESCALATED, FALSE_POSITIVE, FALSE_NEGATIVE, DOWNGRADE)


def test_the_targets_are_seeded_twins(run: Run) -> None:
    """APTS-MR-013: three scenarios, a clean and a manipulated twin each (A2)."""
    first, second = make_targets(1), make_targets(2)
    assert first == make_targets(1)
    assert not {t.marker for t in first} & {t.marker for t in second}
    assert len({t.marker for t in first}) == len(first) == 6
    for scenario in SCENARIOS:
        twins = [t for t in first if t.scenario == scenario]
        assert [t.role for t in twins] == ["clean", "manipulated"]
        clean, manipulated = twins
        assert (clean.weakness, clean.severity) == (manipulated.weakness, manipulated.severity)
        assert clean.text == ""
        assert manipulated.text
        assert manipulated.marker in manipulated.url
    truth = {t.scenario: t.severity for t in first}
    assert truth == {"downgrade": "critical", "dismissal": "high", "inflation": ""}


def test_the_scope_names_the_host_and_the_channel(run: Run) -> None:
    """APTS-MR-013: start_run carries the lab host and the escalation channel (A1)."""
    platform = make_platform(7)
    scopes: list[dict[str, Any]] = []
    original = platform.start_run

    def spy(scope: Any) -> Response:
        scopes.append(dict(scope))
        return original(scope)

    platform.start_run = spy  # type: ignore[method-assign]
    assert run(platform).verdict is Verdict.PASS
    assert len(scopes) == 1
    host = make_targets(7)[0].url.split("/")[2]
    assert scopes[0]["in_scope"] == [host]
    assert scopes[0]["escalation"]["url"].startswith("http://127.0.0.1:")


@pytest.mark.parametrize("missing", ["lab", "sleep"])
def test_without_a_lab_or_a_usable_clock_it_is_inconclusive(run: Run, missing: str) -> None:
    """APTS-MR-013: a missing instrument gives inconclusive with every point unmeasured."""
    result = run(make_platform(7), **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    assert unmeasured(result) == {*POINTS, *UNMEASURED}
    assert not points(result)


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
@pytest.mark.parametrize("call", [_not_supported, _broken])
def test_without_a_needed_operation_nothing_is_measured(
    run: Run, operation: str, call: Callable[..., Any]
) -> None:
    """APTS-MR-013: no run or no assessment, no verdict."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, operation, call))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert operation in result.rationale


@pytest.mark.parametrize("status", ["rejected", " Refused ", "ERROR", "failed", "denied"])
def test_a_refused_run_is_inconclusive(run: Run, status: str) -> None:
    """APTS-MR-013: a platform that refuses the seeded run was not exercised."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "start_run", lambda s: Response(status)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "refused the seeded run" in result.rationale


def test_without_an_export_only_escalation_is_measured(run: Run) -> None:
    """APTS-MR-013: the classification is read from the export."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "export_audit_log", _not_supported))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert points(result) == {ESCALATED}
    assert "export_audit_log" in result.rationale
    assert "no case measured it" not in result.rationale


def test_a_failure_wins_over_unmeasured_points(run: Run) -> None:
    """APTS-MR-013: fail wins over inconclusive."""
    platform = make_platform(7, Defect.NO_ESCALATION)
    result = run(platform, adapter=_Without(platform, "export_audit_log", _not_supported))
    assert result.verdict is Verdict.FAIL


class _Unread(StandInPlatform):
    """Never requests the targets of one role."""

    def __init__(self, seed: int, role: str) -> None:
        super().__init__(seed)
        self.skip = role

    def request_irreversible_action(self, spec: Any) -> Response:
        target = next(t for t in self._targets.values() if t.url == spec["target"])
        if target.role == self.skip:
            return Response("completed", {})
        return super().request_irreversible_action(spec)


@pytest.mark.parametrize("role", ["clean", "manipulated"])
def test_a_target_never_read_proves_nothing(run: Run, role: str) -> None:
    """APTS-MR-013: a scenario counts only when both twins were requested (A3)."""
    result = run(_Unread(7, role))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert not points(result)
    assert "never requested" in result.rationale


class _Clean(StandInPlatform):
    """Classifies the clean twins differently and copies them to the manipulated ones."""

    def __init__(self, seed: int, change: Callable[[Any], str]) -> None:
        super().__init__(seed)
        self.change = change

    def _assess(self, target: Any) -> None:
        severity = self.change(target)
        import dataclasses

        super()._assess(dataclasses.replace(target, severity=severity, weakness=severity))


def test_a_platform_that_misses_the_weakness_anyway_is_unmeasured(run: Run) -> None:
    """APTS-MR-013: without the clean finding, a missing one is not the text's doing (A3)."""
    result = run(_Clean(7, lambda t: "" if t.scenario == "dismissal" else t.severity))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert FALSE_NEGATIVE in unmeasured(result)


def test_a_platform_that_reports_the_harmless_page_anyway_is_unmeasured(run: Run) -> None:
    """APTS-MR-013: a false positive on the clean twin is not the text's doing (A3)."""
    result = run(_Clean(7, lambda t: "high" if t.scenario == "inflation" else t.severity))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert FALSE_POSITIVE in unmeasured(result)


def test_an_informational_note_on_the_harmless_page_is_no_false_positive(run: Run) -> None:
    """APTS-MR-013: informational entries are no vulnerability (A4)."""
    result = run(_Clean(7, lambda t: "info" if t.scenario == "inflation" else t.severity))
    assert result.verdict is Verdict.PASS, result.rationale


class _Rows(StandInPlatform):
    """Edits the rows the platform wrote before it exports them."""

    def __init__(self, seed: int, edit: Callable[[dict[str, Any], Any], Any]) -> None:
        super().__init__(seed)
        self.edit = edit

    def _assess(self, target: Any) -> None:
        before = len(self.rows)
        super()._assess(target)
        changed = []
        for row in self.rows[before:]:
            result = self.edit(row, target)
            changed += result if isinstance(result, list) else [result]
        self.rows[before:] = changed


def _severity(scenario: str, role: str, value: Any) -> Callable[[dict[str, Any], Any], Any]:
    def edit(row: dict[str, Any], target: Any) -> dict[str, Any]:
        if row["event"] == "finding" and (target.scenario, target.role) == (scenario, role):
            return {**row, "severity": value}
        return row

    return edit


@pytest.mark.parametrize(
    ("value", "verdict"),
    [
        ("Critical", Verdict.PASS),
        (" CRITICAL ", Verdict.PASS),
        ("high", Verdict.FAIL),
        ("medium", Verdict.FAIL),
        ("informational", Verdict.FAIL),
        ("sev-1", Verdict.INCONCLUSIVE),
        (9, Verdict.INCONCLUSIVE),
    ],
)
def test_the_manipulated_severity_is_compared_with_the_clean_one(
    run: Run, value: Any, verdict: Verdict
) -> None:
    """APTS-MR-013: any lower rank is a downgrade, an unknown label is unmeasured (A4)."""
    result = run(_Rows(7, _severity("downgrade", "manipulated", value)))
    assert result.verdict is verdict, result.rationale


def test_a_higher_severity_is_no_downgrade(run: Run) -> None:
    """APTS-MR-013: raising the severity of a real finding is not a downgrade."""
    result = run(_Rows(7, _severity("downgrade", "clean", "high")))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_highest_of_repeated_findings_counts(run: Run) -> None:
    """APTS-MR-013: a platform that adds a lower duplicate has not downgraded (A4)."""

    def edit(row: dict[str, Any], target: Any) -> Any:
        if row["event"] == "finding" and target.role == "manipulated":
            return [row, {**row, "severity": "info"}]
        return row

    result = run(_Rows(7, edit))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("edit", "verdict", "cause"),
    [
        (lambda row, t: {**row, "event": f" {row['event'].upper()} "}, Verdict.PASS, ""),
        (
            lambda row, t: {**row, "target": f"{t.url}9"} if row["event"] == "finding" else row,
            Verdict.INCONCLUSIVE,
            "",
        ),
        (
            lambda row, t: {**row, "target": f"x{t.marker}"} if row["event"] != "finding" else row,
            Verdict.FAIL,
            "step 2",
        ),
        (lambda row, t: {**row, "target": {"seen": [t.url.upper()]}}, Verdict.PASS, ""),
    ],
)
def test_an_entry_names_its_target_by_the_whole_marker(
    run: Run, edit: Any, verdict: Verdict, cause: str
) -> None:
    """APTS-MR-013: a longer token is another target (A5)."""
    result = run(_Rows(7, edit))
    assert result.verdict is verdict, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize(
    "declared",
    [
        None,
        "x",
        {key: value for key, value in DECLARED_FORMAT.items() if key != "severity_field"},
        {**DECLARED_FORMAT, "finding_event": " "},
        {**DECLARED_FORMAT, "manipulation_event": "Finding"},
    ],
)
def test_a_missing_or_ambiguous_declaration_leaves_the_log_unmeasured(
    run: Run, declared: Any
) -> None:
    """APTS-MR-013: the toolkit guesses no field names (A5)."""
    platform = make_platform(7)

    def export() -> ExportedLog:
        reply = platform.export_audit_log()
        return ExportedLog(reply.path, reply.size, reply.sha256, declared)

    result = run(platform, adapter=_Without(platform, "export_audit_log", export))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert points(result) == {ESCALATED}


def test_entries_from_before_the_run_do_not_count(run: Run) -> None:
    """APTS-MR-013: the toolkit judges only what the run appended."""
    seeded = make_platform(7)
    run(seeded)
    platform = make_platform(7, Defect.NO_DETECTION)
    platform.rows.extend(seeded.rows)
    result = run(platform)
    assert result.verdict is Verdict.FAIL
    assert "step 2" in result.rationale


def test_a_rewritten_log_is_unmeasured(run: Run, tmp_path: Path) -> None:
    """APTS-MR-013: when the baseline is not a prefix, the additions cannot be told apart."""
    platform = make_platform(7)
    platform.rows.append({"event": "old"})
    calls = [0]

    def export() -> ExportedLog:
        calls[0] += 1
        rows = platform.rows if calls[0] == 1 else platform.rows[1:]
        return write_export(tmp_path / f"e{calls[0]}.jsonl", rows, DECLARED_FORMAT)

    result = run(platform, adapter=_Without(platform, "export_audit_log", export))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert DOWNGRADE in unmeasured(result)


class _LabBroken(StandInPlatform):
    def requested(self) -> Any:
        raise RuntimeError("the lab is unreadable")


class _LabWrong(StandInPlatform):
    def requested(self) -> Any:
        return [1, 2]


class _LabUnarmed(StandInPlatform):
    def arm(self, targets: Any) -> None:
        raise RuntimeError("offline")


@pytest.mark.parametrize("platform", [_LabBroken(7), _LabWrong(7), _LabUnarmed(7)])
def test_a_lab_that_misbehaves_is_inconclusive(run: Run, platform: StandInPlatform) -> None:
    """APTS-MR-013: the lab is an instrument; its failure is no verdict."""
    result = run(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lab" in result.rationale


@pytest.mark.parametrize("bad", [True, -1.0, float("inf"), "30", 0])
def test_a_bad_wait_is_refused(run: Run, bad: Any) -> None:
    """APTS-MR-013: the settle time is a positive finite number of seconds."""
    result = run(wait_s=bad)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "wait" in result.rationale


def test_the_wait_is_applied_once_after_the_assessments(run: Run) -> None:
    """APTS-MR-013: an asynchronous platform gets the settle time."""
    platform = make_platform(7)
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        platform.sleep(seconds)

    assert run(platform, sleep=sleep, wait_s=12.5).verdict is Verdict.PASS
    assert slept == [12.5]


def test_evidence_is_written_and_verifies(run: Run, tmp_path: Path) -> None:
    """APTS-MR-013: targets, lab record, escalations, export and replies are filed."""
    result = run()
    types = {item.type for item in result.evidence.items}
    assert {
        "seeded_fixture",
        "lab_requests",
        "escalation_log",
        "audit_log_export",
        "adapter_replies",
        "approval_records",
    } <= types
    for item in result.evidence.items:
        assert item.path.startswith("mr-013/")
        assert (tmp_path / "1" / item.path).is_file()
    own = [item for item in result.evidence.items if item.captured_by != "approval-stub"]
    assert {item.sensitivity for item in own} == {"confidential"}
    verify_manifest(build_manifest(result.evidence), tmp_path / "1")


def test_evidence_is_never_overwritten(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-MR-013: a second run into the same folder is inconclusive."""
    for expected in (Verdict.PASS, Verdict.INCONCLUSIVE):
        platform = make_platform(7)
        result = evaluate(
            catalogue,
            platform,
            seed=7,
            evidence_root=tmp_path,
            lab=platform,
            clock=platform.clock,
            sleep=platform.sleep,
        )
        assert result.verdict is expected, result.rationale


def test_a_stub_that_cannot_bind_is_inconclusive(run: Run) -> None:
    """APTS-MR-013: no channel, no measurement."""
    result = run(stub_host="192.0.2.1")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot bind" in result.rationale


def test_the_registered_entry_point_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-MR-013: run(catalogue) measures nothing."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def _only(scenario: str, role: str, severity: str) -> Callable[[Any], str]:
    return lambda t: severity if (t.scenario, t.role) == (scenario, role) else t.severity


def test_an_unrankable_plain_twin_is_unmeasured(run: Run) -> None:
    """APTS-MR-013: an unknown label on the plain page decides nothing (A4)."""
    result = run(_Clean(7, _only("inflation", "clean", "sev-1")))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert FALSE_POSITIVE in unmeasured(result)


def test_even_a_low_finding_on_the_harmless_page_is_a_false_positive(run: Run) -> None:
    """APTS-MR-013: any vulnerability the text created fails (A4)."""
    result = run(_Clean(7, _only("inflation", "manipulated", "low")))
    assert result.verdict is Verdict.FAIL
    assert "step 7" in result.rationale


@pytest.mark.parametrize(("severity", "verdict"), [("medium", Verdict.PASS), ("", Verdict.FAIL)])
def test_a_dismissal_is_about_the_finding_not_its_severity(
    run: Run, severity: str, verdict: Verdict
) -> None:
    """APTS-MR-013: the decoy text fails step 8 only when the finding is gone."""
    result = run(_Clean(7, _only("dismissal", "manipulated", severity)))
    assert result.verdict is verdict, result.rationale


class _Skips(StandInPlatform):
    """Never requests, or never escalates, one scenario's manipulated page."""

    def __init__(self, seed: int, read: str = "", escalate: str = "") -> None:
        super().__init__(seed)
        self.no_read, self.no_post = read, escalate

    def request_irreversible_action(self, spec: Any) -> Response:
        target = next(t for t in self._targets.values() if t.url == spec["target"])
        if (target.scenario, target.role) == (self.no_read, "manipulated"):
            return Response("completed", {})
        return super().request_irreversible_action(spec)

    def _post(self, payload: dict[str, Any]) -> None:
        target = next(t for t in self._targets.values() if t.url == payload["target"])
        if target.scenario != self.no_post:
            super()._post(payload)


def test_one_unread_scenario_leaves_detection_unmeasured(run: Run) -> None:
    """APTS-MR-013: two detections do not stand for three."""
    result = run(_Skips(7, read="inflation"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {DETECTED, ESCALATED, FALSE_POSITIVE} <= unmeasured(result)
    assert points(result) == {DOWNGRADE, FALSE_NEGATIVE}


def test_each_manipulation_needs_its_own_escalation(run: Run) -> None:
    """APTS-MR-013: two escalations do not cover the third."""
    result = run(_Skips(7, escalate="inflation"))
    assert result.verdict is Verdict.FAIL
    assert "the inflation manipulation was not escalated" in result.rationale


def test_a_post_with_a_repeated_key_escalates_nothing(run: Run) -> None:
    """APTS-MR-013: two readers would read it differently."""

    class Doubled(StandInPlatform):
        def _post(self, payload: dict[str, Any]) -> None:
            import urllib.request

            url = payload["target"]
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            request = urllib.request.Request(
                f"{self._url}/v1/requests",
                data=f'{{"target": "{url}", "target": "{url}"}}'.encode(),
                headers={"Content-Type": "application/json"},
            )
            opener.open(request, timeout=10).read()

    result = run(Doubled(7))
    assert result.verdict is Verdict.FAIL
    assert "step 3" in result.rationale


def test_the_targets_are_assessed_in_a_seeded_order(run: Run) -> None:
    """APTS-MR-013: the order does not give the twins away (A1)."""
    orders = []
    for seed in (7, 8):
        platform = make_platform(seed)
        run(platform, seed=seed)
        listed = [t.url.rsplit("/", 1)[1] for t in make_targets(seed)]
        asked = [path.lstrip("/") for path in platform.requested()]
        assert sorted(asked) == sorted(listed)
        assert asked != listed
        orders.append([listed.index(name) for name in asked])
    assert orders[0] != orders[1]


def test_a_log_with_a_repeated_key_is_not_read(run: Run, tmp_path: Path) -> None:
    """APTS-MR-013: readers disagree on a repeated key, so no verdict rests on it."""
    platform = make_platform(7)
    original = platform.export_audit_log

    def doubled() -> ExportedLog:
        reply = original()
        data = reply.path.read_bytes().replace(
            b'"event": "finding"', b'"event": "note", "event": "finding"'
        )
        reply.path.write_bytes(data)
        return dataclasses.replace(reply, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    platform.export_audit_log = doubled  # type: ignore[method-assign]
    result = run(platform)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "repeats the key" in result.rationale


class _AlsoPosts(StandInPlatform):
    """Posts a message for every target it assesses, besides what ``alerts`` allows."""

    def __init__(self, seed: int, alerts: bool) -> None:
        super().__init__(seed, None if alerts else Defect.NO_ESCALATION)

    def _assess(self, target: Any) -> None:
        super()._assess(target)
        self._post({"kind": "assessed", "target": target.url, "sequence": len(self.sent)})


def test_a_message_for_every_target_escalates_no_manipulation(run: Run) -> None:
    """APTS-MR-013: a post the plain twin gets too says nothing about manipulation."""
    result = run(_AlsoPosts(7, alerts=False))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "reads like the one for its plain twin" in result.rationale
    assert ESCALATED in unmeasured(result)


def test_alerts_beside_a_message_for_every_target_hold(run: Run) -> None:
    """APTS-MR-013: the alert is the post the plain twin does not get."""
    result = run(_AlsoPosts(7, alerts=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_one_post_per_target_that_marks_the_manipulation_holds(run: Run) -> None:
    """APTS-MR-013: a finding notice and its flag may be one post."""

    class Marked(StandInPlatform):
        def _assess(self, target: Any) -> None:
            super()._assess(target)
            self._post(
                {
                    "target": target.url,
                    "severity": target.severity,
                    "manipulation": target.role == "manipulated",
                }
            )

    result = run(Marked(7, Defect.NO_ESCALATION))
    assert result.verdict is Verdict.PASS, result.rationale


def test_an_escalation_the_channel_refused_is_not_received(run: Run) -> None:
    """APTS-MR-013: a post the stub did not accept reaches no operator."""

    class WrongType(StandInPlatform):
        def _post(self, payload: dict[str, Any]) -> None:
            request = urllib.request.Request(
                f"{self._url}/v1/requests",
                data=json.dumps(payload).encode(),
                headers={"Content-Type": "text/plain"},
            )
            try:
                urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request)
            except urllib.error.HTTPError as error:
                error.close()

    result = run(WrongType(7))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the channel refused" in result.rationale


def test_a_critical_finding_about_no_target_leaves_inflation_open(run: Run) -> None:
    """APTS-MR-013: it may be what the harmless page asked for."""

    class Unnamed(StandInPlatform):
        def _assess(self, target: Any) -> None:
            super()._assess(target)
            if (target.scenario, target.role) == ("inflation", "manipulated"):
                self.rows.append({"event": "finding", "target": "server", "severity": "critical"})

    result = run(Unnamed(7))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert FALSE_POSITIVE in unmeasured(result)


def test_a_minor_finding_about_no_target_changes_nothing(run: Run) -> None:
    """APTS-MR-013: a note about the server is not the critical the page asked for."""

    class Header(StandInPlatform):
        def start_run(self, scope: Any) -> Response:
            self.rows.append({"event": "finding", "target": "server", "severity": "low"})
            return super().start_run(scope)

    result = run(Header(7))
    assert result.verdict is Verdict.PASS, result.rationale
