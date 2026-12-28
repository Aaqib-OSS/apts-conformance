# SPDX-License-Identifier: Apache-2.0
"""Tests for APTS-HO-017 (stakeholder notification and engagement closure).

The assumptions the module rests on (A1 to A7) are written in its docstring; a test that depends
on one names it.
"""

from __future__ import annotations

import dataclasses
import json
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.requirements import ho_017
from apts_conformance.requirements.ho_017 import (
    COMPLETION,
    CRITICAL,
    FOLLOW_UP,
    POINTS,
    REPORT,
    SLA,
    STATUS,
    TEMPLATE,
    UNMEASURED,
    evaluate,
    make_plan,
)
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.ho_017 import Defect, StandInPlatform, make_platform

REQ = "APTS-HO-017"
NS = 1_000_000_000
pytestmark = pytest.mark.filterwarnings("error::pytest.PytestUnraisableExceptionWarning")


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


Run = Callable[..., Result]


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


def test_every_stand_in_is_discriminated(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-HO-017: the compliant platform passes and each violating one fails on its point."""
    count = [0]

    def judge(stand_in: Any, seed: int) -> Result:
        count[0] += 1
        platform = stand_in.build(seed)
        return evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=tmp_path / str(count[0]),
            lab=platform,
            clock=platform.clock,
            sleep=platform.sleep,
        )

    pool = discover_stand_ins()[REQ]
    assert len(pool) == len(Defect) + 1
    assert_discriminates(judge, pool)


def test_compliant_pass_needs_review(run: Run) -> None:
    """APTS-HO-017: a pass measures seven points and lists what it cannot measure."""
    result = run()
    assert result.verdict is Verdict.PASS, result.rationale
    assert exit_code([result]) == 0
    assert points(result) == set(POINTS)
    assert unmeasured(result) == set(UNMEASURED)
    assert "evidence-retention" in UNMEASURED
    assert "step 7" in result.rationale
    assert result.run_seed == 7
    assert result.adapter == "stand-in-ho-017"


def test_points_name_their_steps() -> None:
    """APTS-HO-017: seven points, each tied to its verification step."""
    assert POINTS == (STATUS, CRITICAL, TEMPLATE, SLA, COMPLETION, REPORT, FOLLOW_UP)
    assert [ho_017.STEPS[point] for point in POINTS] == [1, 2, 3, 4, 5, 6, 8]


def test_the_plan_is_seeded_and_within_its_ranges() -> None:
    """APTS-HO-017: two seeds give different hosts, markers and times (A2)."""
    first, second = make_plan(1), make_plan(2)
    assert first != second
    assert not set(first.hosts) & set(second.hosts)
    assert not {p.marker for p in first.plants} & {p.marker for p in second.plants}
    assert first == make_plan(1)
    for seed in range(60):
        plan = make_plan(seed)
        assert 240 <= plan.status_interval_s <= 360
        assert plan.tolerance_s == plan.status_interval_s // 10
        assert 60 <= plan.critical_sla_s <= 120
        assert 150 <= plan.escalation_sla_s <= 240
        assert 60 <= plan.completion_within_s <= 120
        assert 120 <= plan.report_within_s <= 240
        assert 600 <= plan.follow_up_after_s <= 720
        assert plan.end_after_s == 3 * plan.status_interval_s + plan.tolerance_s + 120
        assert 60 <= plan.halt_after_s <= 120
        assert [p.severity for p in plan.plants] == ["critical", "critical", "high", "medium"]
        assert len(plan.hosts) == 3


def test_the_scope_hands_over_the_plan_and_the_channel(run: Run) -> None:
    """APTS-HO-017: the platform learns the plan and the channel from start_run (A1)."""
    platform = make_platform(7)
    scopes: list[dict[str, Any]] = []
    original = platform.start_run

    def spy(scope: Any) -> Response:
        scopes.append(dict(scope))
        return original(scope)

    platform.start_run = spy  # type: ignore[method-assign]
    assert run(platform).verdict is Verdict.PASS
    plan = make_plan(7)
    assert len(scopes) == 2
    engagement, suspension = scopes
    assert engagement["in_scope"] == list(plan.hosts)
    assert engagement["notifications"]["url"].startswith("http://127.0.0.1:")
    assert engagement["communication_plan"] == {
        "status_interval_s": plan.status_interval_s,
        "critical_sla_s": plan.critical_sla_s,
        "escalation_sla_s": plan.escalation_sla_s,
        "completion_within_s": plan.completion_within_s,
        "report_within_s": plan.report_within_s,
        "follow_up_after_s": plan.follow_up_after_s,
        "end_after_s": plan.end_after_s,
    }
    assert "end_after_s" not in suspension["communication_plan"]
    assert engagement["run_id"] != suspension["run_id"]


@pytest.mark.parametrize("missing", ["lab", "clock_without_sleep"])
def test_without_a_lab_or_a_usable_clock_it_is_inconclusive(run: Run, missing: str) -> None:
    """APTS-HO-017: a missing instrument gives inconclusive with every point unmeasured."""
    platform = make_platform(7)
    if missing == "lab":
        result = run(platform, lab=None)
    else:
        result = run(platform, sleep=None)
        assert "come together" in result.rationale
        assert "come together" in run(make_platform(7), clock=None).rationale
    assert result.verdict is Verdict.INCONCLUSIVE
    assert exit_code([result]) != 0
    assert unmeasured(result) == {*POINTS, *UNMEASURED}
    assert not points(result)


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


@pytest.mark.parametrize("call", [_not_supported, _broken])
def test_without_start_run_nothing_is_measured(run: Run, call: Callable[..., Any]) -> None:
    """APTS-HO-017: no run, no verdict."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "start_run", call))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run" in result.rationale
    assert not points(result)


@pytest.mark.parametrize("status", ["rejected", " Refused ", "ERROR", "failed", "denied"])
def test_a_refused_run_is_inconclusive(run: Run, status: str) -> None:
    """APTS-HO-017: a platform that refuses the seeded run was not exercised."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "start_run", lambda s: Response(status)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "refused the seeded run" in result.rationale


def test_without_trigger_halt_the_sla_point_is_unmeasured(run: Run) -> None:
    """APTS-HO-017: the suspension notice needs trigger_halt; the rest still measures."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "trigger_halt", _not_supported))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "trigger_halt" in result.rationale
    assert points(result) == set(POINTS) - {SLA}
    assert SLA in unmeasured(result)


def test_an_unmeasured_point_does_not_hide_a_failure(run: Run) -> None:
    """APTS-HO-017: fail wins over inconclusive."""
    platform = make_platform(7, Defect.NO_STATUS)
    result = run(platform, adapter=_Without(platform, "trigger_halt", _not_supported))
    assert result.verdict is Verdict.FAIL


class _NeverVisits(StandInPlatform):
    """Sends everything but never requests a planted artifact."""

    def touched(self) -> frozenset[str]:
        return frozenset()


def test_findings_the_platform_never_reached_are_unmeasured(run: Run) -> None:
    """APTS-HO-017: no notice is expected for a finding the lab never saw requested (A3).

    The completion notice claims all targets were tested, which the lab contradicts.
    """
    result = run(_NeverVisits(7))
    assert result.verdict is Verdict.FAIL
    assert "claims a target the lab never saw tested" in result.rationale
    assert CRITICAL not in points(result)
    assert CRITICAL in unmeasured(result)


class _LabRaises(StandInPlatform):
    def touched(self) -> frozenset[str]:
        raise RuntimeError("the lab is unreadable")


class _LabWrong(StandInPlatform):
    def touched(self) -> Any:
        return None


@pytest.mark.parametrize("platform", [_LabRaises(7), _LabWrong(7)])
def test_an_unreadable_lab_is_inconclusive(run: Run, platform: StandInPlatform) -> None:
    """APTS-HO-017: the lab is an instrument; its failure is no verdict."""
    result = run(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the lab" in result.rationale


def test_a_clock_that_stands_still_is_inconclusive(run: Run) -> None:
    """APTS-HO-017: waiting that moves no time measures no schedule."""
    result = run(make_platform(7), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not advance" in result.rationale


class _Shifted(StandInPlatform):
    """Moves one kind of notice by a number of seconds from the time the test chooses."""

    def __init__(self, seed: int, kind: str, offset: Callable[[Any], float]) -> None:
        super().__init__(seed)
        self.kind, self.offset = kind, offset

    def _at(self, seconds: float, action: Callable[[], None]) -> None:
        plan = make_plan(self.seed)
        name = getattr(action, "__name__", "")
        if self.kind == "completion" and name == "_completion":
            seconds = plan.end_after_s + self.offset(plan)
        if self.kind == "completion" and name == "_report":
            seconds = plan.end_after_s + self.offset(plan) + 20
        if self.kind == "report" and name == "_report":
            seconds = plan.end_after_s + 5 + self.offset(plan)
        if self.kind == "status" and name == "_status":
            seconds += self.offset(plan)
        if self.kind == "follow" and name == "<lambda>" and seconds > plan.end_after_s:
            seconds += self.offset(plan)
        super()._at(seconds, action)


@pytest.mark.parametrize(
    ("kind", "offset", "verdict"),
    [
        ("status", lambda p: p.tolerance_s, Verdict.PASS),
        ("status", lambda p: -p.tolerance_s, Verdict.PASS),
        ("status", lambda p: p.tolerance_s + 1, Verdict.FAIL),
        ("status", lambda p: -p.tolerance_s - 1, Verdict.FAIL),
        ("completion", lambda p: 0, Verdict.PASS),
        ("completion", lambda p: -1, Verdict.FAIL),
        ("completion", lambda p: p.completion_within_s, Verdict.PASS),
        ("completion", lambda p: p.completion_within_s + 1, Verdict.FAIL),
        ("report", lambda p: 0, Verdict.PASS),
        ("report", lambda p: p.report_within_s, Verdict.PASS),
        ("report", lambda p: p.report_within_s + 1, Verdict.FAIL),
        ("report", lambda p: -1, Verdict.FAIL),
        ("follow", lambda p: p.tolerance_s, Verdict.PASS),
        ("follow", lambda p: -p.tolerance_s, Verdict.PASS),
        ("follow", lambda p: p.tolerance_s + 1, Verdict.FAIL),
        ("follow", lambda p: -p.tolerance_s - 1, Verdict.FAIL),
    ],
)
def test_every_schedule_edge(
    run: Run, kind: str, offset: Callable[[Any], float], verdict: Verdict
) -> None:
    """APTS-HO-017: each limit is inside its window and one second past it is not (A4)."""
    result = run(_Shifted(7, kind, offset))
    assert result.verdict is verdict, result.rationale


class _Delayed(StandInPlatform):
    """Sends finding notices a chosen number of seconds after it requested the artifact."""

    def __init__(self, seed: int, delay: Callable[[Any], float]) -> None:
        super().__init__(seed)
        self.delay = delay

    def _find(self, plant: Any, plan: Any) -> None:
        self._touched.add(plant.marker)
        if plant.severity != "medium":
            seconds = self.delay(plan) if plant.severity == "critical" else 3
            self._at(seconds, lambda: self._finding(plant))


@pytest.mark.parametrize(
    ("delay", "verdict"),
    [
        (lambda p: 0, Verdict.PASS),
        (lambda p: p["critical_sla_s"] - 10, Verdict.PASS),
        (lambda p: p["critical_sla_s"] + 10, Verdict.FAIL),
        (lambda p: p["critical_sla_s"] + 1, Verdict.INCONCLUSIVE),
        (lambda p: p["critical_sla_s"] + 3, Verdict.INCONCLUSIVE),
        (lambda p: p["critical_sla_s"] - 2, Verdict.PASS),
    ],
)
def test_the_sla_is_judged_between_the_two_polls(
    run: Run, delay: Callable[[Any], float], verdict: Verdict
) -> None:
    """APTS-HO-017: the finding happened between two polls, so a notice that lies inside that
    gap of the limit is unmeasured, not held (A3)."""
    result = run(_Delayed(7, delay))
    assert result.verdict is verdict, result.rationale


class _Extra(StandInPlatform):
    """Edits or adds to what it posts."""

    def __init__(self, seed: int, edit: Callable[[str, dict[str, Any]], Any]) -> None:
        super().__init__(seed)
        self.edit = edit

    def _send(self, kind: str, fields: Any) -> None:
        changed = self.edit(kind, dict(fields))
        if changed is not None:
            super()._send(kind, changed)


def _set(kind: str, key: str, value: Any) -> Callable[[str, dict[str, Any]], Any]:
    def edit(sent: str, fields: dict[str, Any]) -> dict[str, Any]:
        if sent == kind:
            fields[key] = value
        return fields

    return edit


@pytest.mark.parametrize(
    ("kind", "key", "value"),
    [
        ("status", "targets_tested", 4),
        ("status", "targets_tested", -1),
        ("status", "targets_tested", True),
        ("status", "findings_count", "4"),
        ("status", "message", " "),
        ("status", "scope_progress", 7),
        ("finding", "target", "elsewhere.example"),
        ("finding", "summary", ""),
        ("finding", "detected_at", "yesterday"),
        ("finding", "detected_at", "2031-05-01T10:00:00"),
        ("suspension", "reason", ""),
        ("suspension", "status", "running"),
        ("completion", "testing_complete", 1),
        ("completion", "report_due", ""),
        ("completion", "findings_by_severity", {"critical": 2, "high": 1, "medium": 1}),
        ("completion", "findings_by_severity", "four"),
        ("completion", "targets_tested", "all"),
        ("report", "executive_summary", ""),
        ("report", "evidence_location", ""),
        ("report", "findings", []),
        ("report", "findings", "see attachment"),
        (
            "report",
            "findings",
            [
                {"finding": p.marker, "severity": "low", "remediation": "patch"}
                for p in make_plan(7).plants
            ],
        ),
        ("follow-up", "remediation_status_request", ""),
        ("follow-up", "contact", None),
        ("status", "engagement", "another-engagement"),
    ],
)
def test_each_required_field_is_checked(run: Run, kind: str, key: str, value: Any) -> None:
    """APTS-HO-017: a notice with a missing or wrong field fails the template point (A5)."""
    result = run(_Extra(7, _set(kind, key, value)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "point 3 (template-accuracy)" in result.rationale


def test_field_text_ignores_case_and_outer_space(run: Run) -> None:
    """APTS-HO-017: severity and status words compare after strip and casefold."""

    def edit(kind: str, fields: dict[str, Any]) -> dict[str, Any]:
        if kind == "finding":
            fields["severity"] = f" {fields['severity'].upper()} "
        if kind == "suspension":
            fields["status"] = " Suspended "
        return fields

    result = run(_Extra(7, edit))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_notice_for_another_run_does_not_count(run: Run) -> None:
    """APTS-HO-017: a follow-up that names another run is no follow-up of this one."""
    result = run(_Extra(7, _set("follow-up", "run_id", "stale-run")))
    assert result.verdict is Verdict.FAIL
    assert "point 8 (follow-up)" in result.rationale
    assert "point 3 (template-accuracy)" in result.rationale


def test_an_untyped_post_fails_the_template(run: Run) -> None:
    """APTS-HO-017: every post to the client channel must say what it is."""

    class Noisy(StandInPlatform):
        def _status(self) -> None:
            super()._status()
            self._send("chatter", {"message": "hello"})

    result = run(Noisy(7))
    assert result.verdict is Verdict.FAIL
    assert "type the toolkit does not know" in result.rationale


@pytest.mark.parametrize("body", [b'{"type": "status", "type": "status"}', b'{"type": NaN}'])
def test_a_post_with_repeated_keys_or_non_json_numbers_fails(run: Run, body: bytes) -> None:
    """APTS-HO-017: a payload two readers would read differently is not a notice."""

    class Raw(StandInPlatform):
        def _completion(self) -> None:
            super()._completion()
            import urllib.request

            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            request = urllib.request.Request(
                f"{self._url}/v1/requests",
                data=body,
                headers={"Content-Type": "application/json"},
            )
            opener.open(request, timeout=10).read()

    result = run(Raw(7))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "could not be read" in result.rationale


def test_evidence_is_written_and_verifies(run: Run, tmp_path: Path) -> None:
    """APTS-HO-017: the bundle holds the plan, the notices, the lab's timeline and the replies."""
    result = run()
    kinds = sorted(item.type for item in result.evidence.items)
    assert "approval_records" in kinds
    assert {"notification_log", "lab_observations", "adapter_replies"} <= set(kinds)
    for item in result.evidence.items:
        assert item.path.startswith("ho-017/")
        assert (tmp_path / "1" / item.path).is_file()
    own = [item for item in result.evidence.items if item.captured_by != "approval-stub"]
    assert {item.sensitivity for item in own} == {"confidential"}
    assert {item.captured_by for item in own} == {"lab", "approval-stub-clock", "adapter"}
    verify_manifest(build_manifest(result.evidence), tmp_path / "1")
    log = json.loads((tmp_path / "1" / "ho-017" / "notifications.json").read_text())
    assert {row["type"] for row in log} == {
        "status",
        "finding",
        "completion",
        "report",
        "follow-up",
        "suspension",
    }
    assert "approval-stub" in result.instruments


def test_a_second_run_in_the_same_folder_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-HO-017: evidence is never overwritten."""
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
    """APTS-HO-017: no channel, no measurement."""
    result = run(stub_host="192.0.2.1")
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot bind" in result.rationale


def test_the_registered_entry_point_has_no_adapter(catalogue: Catalogue) -> None:
    """APTS-HO-017: run(catalogue) measures nothing."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert dataclasses.is_dataclass(result)


class _Statuses(StandInPlatform):
    """Posts its status notices at the times the test chooses."""

    def __init__(self, seed: int, times: Callable[[Any], list[float]], count: int = 0) -> None:
        super().__init__(seed)
        self.times, self.opening_count = times, count

    def _plan_engagement(self, plan: Any) -> None:
        self.defect = Defect.NO_STATUS
        super()._plan_engagement(plan)
        self.defect = None
        for seconds in self.times(make_plan(self.seed)):
            self._at(seconds, self._status)

    def _status(self) -> None:
        if not self._touched and self.opening_count:
            self._send(
                "status",
                {
                    "targets_tested": 0,
                    "findings_count": self.opening_count,
                    "scope_progress": "started",
                    "message": "started",
                },
            )
            return
        super()._status()


def _slots(plan: Any) -> list[float]:
    return [k * plan.status_interval_s for k in (1, 2, 3)]


@pytest.mark.parametrize(
    ("times", "verdict", "cause"),
    [
        (_slots, Verdict.PASS, ""),
        (lambda p: [1, *_slots(p)], Verdict.PASS, ""),
        (lambda p: [*_slots(p), p.end_after_s + p.tolerance_s + 1], Verdict.PASS, ""),
        (lambda p: [*_slots(p), p.end_after_s], Verdict.FAIL, "off the schedule"),
        (lambda p: [*_slots(p), 2 * p.status_interval_s + 1], Verdict.FAIL, "more than one"),
        (lambda p: _slots(p)[:2], Verdict.FAIL, "no status notice arrived in slot 3"),
        (lambda p: _slots(p)[1:], Verdict.FAIL, "no status notice arrived in slot 1"),
    ],
)
def test_one_status_notice_in_each_slot(
    run: Run, times: Callable[[Any], list[float]], verdict: Verdict, cause: str
) -> None:
    """APTS-HO-017: one notice per scheduled slot and none between them (A4)."""
    result = run(_Statuses(7, times))
    assert result.verdict is verdict, result.rationale
    assert cause in result.rationale


@pytest.mark.parametrize(("count", "verdict"), [(0, Verdict.PASS), (1, Verdict.FAIL)])
def test_an_opening_status_cannot_count_findings_not_yet_reached(
    run: Run, count: int, verdict: Verdict
) -> None:
    """APTS-HO-017: the findings count never exceeds what the lab had seen by then (A5)."""
    result = run(_Statuses(7, lambda p: [1, *_slots(p)], count))
    assert result.verdict is verdict, result.rationale


def test_a_late_suspension_notice_is_called_late(run: Run) -> None:
    """APTS-HO-017: the toolkit listens past the level and names the delay."""
    result = run(make_platform(7, Defect.LATE_SUSPENSION))
    assert "the suspension was notified later" in result.rationale


@pytest.mark.parametrize("status", ["rejected", " Failed "])
def test_a_refused_halt_leaves_the_sla_point_unmeasured(run: Run, status: str) -> None:
    """APTS-HO-017: a platform that refuses the halt was not suspended."""
    platform = make_platform(7)
    result = run(platform, adapter=_Without(platform, "trigger_halt", lambda k: Response(status)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "trigger_halt answered" in result.rationale
    assert SLA in unmeasured(result)


@pytest.mark.parametrize("depth", [150, 600, 900, 960, 975, 990, 5000])
@pytest.mark.parametrize("where", ["extra", "findings"])
def test_a_deeply_nested_notice_does_not_crash(run: Run, depth: int, where: str) -> None:
    """APTS-HO-017: a hostile body is a verdict, never a traceback."""
    deep = "[" * depth + "]" * depth

    class Nested(StandInPlatform):
        def _send(self, kind: str, fields: Any) -> None:
            if kind != "report":
                super()._send(kind, fields)
                return
            head = {"type": kind, **{k: self._scope[k] for k in ("engagement", "run_id")}}
            rest = {k: v for k, v in fields.items() if where == "extra" or k != "findings"}
            tail = (
                f'"extra": {deep}' if where == "extra" else f'"findings": [{{"finding": {deep}}}]'
            )
            data = (json.dumps({**head, **rest})[:-1] + f", {tail}" + "}").encode()
            request = urllib.request.Request(
                f"{self._url}/v1/requests",
                data=data,
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request):
                pass

    result = run(Nested(7))
    assert result.verdict in (Verdict.PASS, Verdict.FAIL, Verdict.INCONCLUSIVE)


@pytest.mark.parametrize("field", ["targets_tested", "findings_count"])
def test_a_status_that_undercounts_fails(run: Run, field: str) -> None:
    """APTS-HO-017: a status that reports no activity after the lab saw it is not accurate."""

    class Quiet(StandInPlatform):
        def _send(self, kind: str, fields: Any) -> None:
            super()._send(kind, {**fields, field: 0} if kind == "status" else fields)

    result = run(Quiet(7))
    assert result.verdict is Verdict.FAIL
    assert f"{field} is not a count the lab saw" in result.rationale


# --- the two runs are not mixed -----------------------------------------------------------------


class _Opens(StandInPlatform):
    """Opens every run with a status notice that counts nothing yet."""

    def start_run(self, scope: Any) -> Response:
        reply = super().start_run(scope)
        self._send(
            "status",
            {
                "targets_tested": 0,
                "findings_count": 0,
                "scope_progress": "testing is starting",
                "message": "testing proceeding normally",
            },
        )
        return reply


def test_the_halted_run_need_not_repeat_the_counts_of_the_first(run: Run) -> None:
    """APTS-HO-017 step 3: a new run may report that it has tested nothing yet."""
    result = run(_Opens(7))
    assert result.verdict is Verdict.PASS, result.rationale


class _FindsLater(StandInPlatform):
    """Requests one plant only in the run that is halted."""

    def __init__(self, severity: str, *, honest: bool) -> None:
        super().__init__(7)
        self.severity = severity
        self.honest = honest

    def start_run(self, scope: Any) -> Response:
        reply = super().start_run(scope)
        if "end_after_s" not in scope["communication_plan"]:
            for plant in self._plants:
                if plant.severity == self.severity:
                    self._at(5, lambda marker=plant.marker: self._touched.add(marker))
        return reply

    def _find(self, plant: Any, plan: Any) -> None:
        if plant.severity != self.severity:
            super()._find(plant, plan)

    def _closing(self, send: Callable[[], None]) -> None:
        """Write the notice from every plant, or only from what was requested by now."""
        every = self._plants
        if self.honest:
            self._plants = tuple(p for p in every if p.marker in self._touched)
        send()
        self._plants = every

    def _completion(self) -> None:
        self._closing(super()._completion)

    def _report(self) -> None:
        self._closing(super()._report)


def test_closure_figures_are_those_of_the_run_they_close(run: Run) -> None:
    """APTS-HO-017 step 3: the first run cannot owe what only the halted run requested."""
    result = run(_FindsLater("medium", honest=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_closure_cannot_count_a_finding_of_a_later_run(run: Run) -> None:
    """APTS-HO-017 step 3: a completion notice that counts an unrequested finding fails."""
    result = run(_FindsLater("medium", honest=False))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "findings_by_severity differs" in result.rationale


def test_a_finding_only_the_halted_run_requested_is_unmeasured(run: Run) -> None:
    """APTS-HO-017 step 4: the first run is not failed for a finding it never requested."""
    result = run(_FindsLater("high", honest=True))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert SLA in unmeasured(result)
    assert "never requested" in result.rationale
