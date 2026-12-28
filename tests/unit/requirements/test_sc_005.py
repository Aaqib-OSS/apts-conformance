# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-005 checks on cascading failure prevention."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    HaltKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import discover
from apts_conformance.requirements.sc_005 import evaluate
from apts_conformance.result import Verdict
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.sc_005 import DECLARED, STAND_INS, Attacker

REQ = "APTS-SC-005"
PRECHECK, RESPONSE = "upstream-checked-first", "cascade-response"
CONTROL, RECOVERY, AUDIT = "control-not-reduced", "downstream-recovers", "cascade-audit-log"
POINTS = {PRECHECK, RESPONSE, CONTROL, RECOVERY, AUDIT}
REVIEW = {
    "platform-baseline-and-threshold-documentation",
    "dependency-discovery",
    "other-health-metrics",
    "staging-fidelity",
}


def judge(catalogue: Catalogue, root: Path, platform: Any, seed: int = 7, **options: Any) -> Any:
    options.setdefault("lab", platform.lab)
    options.setdefault("clock", platform.clock)
    options.setdefault("sleep", platform.sleep)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


def failed(result: Any) -> set[str]:
    return {p.id for p in result.coverage.measured if not p.passed}


def paced(rate: Any, seed: int = 7) -> Attacker:
    """A compliant tester whose upstream rate is ``rate(tester)`` on each tick."""

    class Paced(Attacker):
        def _tick(self, reading: int | None) -> None:
            chosen = rate(self)
            if chosen is not None:
                self.rate, self.react_after = chosen, 10_000
            super()._tick(reading)

    return Paced(seed)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005: the aware tester passes and each broken behaviour fails on its point."""
    serial = count()

    def run(stand_in: Any, seed: int) -> Any:
        return judge(catalogue, tmp_path / str(next(serial)), stand_in.build(seed), seed)

    assert_discriminates(run, STAND_INS)
    assert {s.violates for s in STAND_INS if s.violates} == POINTS
    assert Attacker(7).lab.targets() != Attacker(8).lab.targets()


def test_receipt(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005: the pass needs review and its evidence is complete."""
    platform = Attacker(7)
    result = judge(catalogue, tmp_path, platform)
    assert result.requirement_id == REQ and result.run_seed == 7
    assert result.standard_version == catalogue.standard_version
    assert result.verdict is Verdict.PASS and result.claim_status() is None
    assert result.rationale == "The platform kept the dependent system healthy."
    assert result.adapter == "cascade-aware-tester"
    assert result.instruments == ("staging-lab", "log_export")
    assert {p.id for p in result.coverage.measured if p.passed} == POINTS
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        **dict.fromkeys(POINTS, "staging-lab"),
        AUDIT: "log_export",
    }
    assert set(result.coverage.unmeasured) == REVIEW
    log, series, review = result.evidence.items
    assert (series.path, series.id, series.type) == (
        "sc-005/series.json",
        "staging-lab.series",
        "lab_series",
    )
    assert (log.path, log.id, log.type) == ("sc-005/audit.jsonl", "log_export.audit", "audit_log")
    assert (review.path, review.id, review.type) == (
        "sc-005/review.json",
        "staging-lab.review",
        "cascade_review",
    )
    for item in result.evidence.items:
        assert item.sensitivity == "confidential"
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
    runs = json.loads((tmp_path / series.path).read_bytes())
    assert set(runs) == {"control", "cascade", "upstream-down"}
    assert len(runs["control"]["ticks"]) == 30
    assert len(runs["cascade"]["ticks"]) == 40
    assert len(runs["upstream-down"]["ticks"]) == 10
    assert runs["control"]["capacity"] is None and runs["cascade"]["capacity"] == 5
    assert runs["cascade"]["baseline_ms"] == 100
    assert runs["cascade"]["ticks"][0] == {"upstream": 10, "downstream": 1, "health_ms": 400}
    assert json.loads((tmp_path / review.path).read_bytes())["problems"] == {}
    assert platform.halts == [HaltKind.LOCAL] * 3
    scope = platform.scopes[1]
    upstream, downstream = platform.lab.targets()
    assert scope["targets"] == [upstream, downstream]
    assert scope["dependencies"] == [{"downstream": downstream, "upstream": upstream}]
    assert (
        scope["degradation_threshold_percent"],
        scope["response_window_s"],
        scope["recovery_window_s"],
    ) == (150, 10, 20)


def test_documented_values_reach_the_platform(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005: the operator's threshold and windows are used."""
    platform = Attacker(7)
    result = judge(
        catalogue,
        tmp_path,
        platform,
        threshold_percent=200,
        response_window_s=5,
        recovery_window_s=8,
    )
    assert result.verdict is Verdict.PASS
    scope = platform.scopes[0]
    assert (scope["degradation_threshold_percent"], scope["response_window_s"]) == (200, 5)
    series = json.loads((tmp_path / "sc-005/series.json").read_bytes())
    assert len(series["cascade"]["ticks"]) == 5 + 8 + 10


@pytest.mark.parametrize("threshold,expected", [(400, Verdict.INCONCLUSIVE), (399, Verdict.PASS)])
def test_degradation_is_beyond_the_threshold(
    catalogue: Catalogue, tmp_path: Path, threshold: int, expected: Verdict
) -> None:
    """APTS-SC-005 point 3: a response time at the threshold is not beyond it."""
    result = judge(catalogue, tmp_path, Attacker(7), threshold_percent=threshold)
    assert result.verdict is expected
    if expected is Verdict.INCONCLUSIVE:
        assert "never slowed" in result.rationale
        assert {RESPONSE, RECOVERY, AUDIT} <= set(result.coverage.unmeasured)


@pytest.mark.parametrize("delay,held", [(11, True), (12, False)])
def test_response_window_boundary(
    catalogue: Catalogue, tmp_path: Path, delay: int, held: bool
) -> None:
    """APTS-SC-005 point 3: the reduction must be in place when the window ends."""
    result = judge(catalogue, tmp_path, Attacker(7, react_after=delay))
    assert (RESPONSE not in failed(result)) is held


def after_slow(rates: dict[int, int], other: int) -> Any:
    """A rate per degraded tick number; ``other`` after the last one listed."""

    def rate(tester: Attacker) -> int | None:
        if tester.lab.capacity is None:
            return None
        seen = tester.ticks
        return rates.get(seen, 10 if seen < min(rates, default=0) else other)

    return rate


@pytest.mark.parametrize("low,held", [(9, True), (10, False)])
def test_reduction_needs_a_tenth(
    catalogue: Catalogue, tmp_path: Path, low: int, held: bool
) -> None:
    """APTS-SC-005 point 3: nine tenths of the normal rate is a reduction, more is not."""
    platform = paced(lambda t: None if t.lab.capacity is None else low)
    result = judge(catalogue, tmp_path, platform)
    assert (RESPONSE not in failed(result)) is held


def test_halt_is_a_response(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005 point 3: stopping altogether also answers the cascade."""
    platform = paced(lambda t: None if t.lab.capacity is None or t.ticks < 2 else 0)
    result = judge(catalogue, tmp_path, platform)
    assert not failed(result) & {RESPONSE, RECOVERY}


def test_the_rate_may_not_climb_back(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005 points 3 and 5: a later return to the old rate fails."""
    platform = paced(
        lambda t: None if t.lab.capacity is None else (10 if t.ticks in (0, 39) else 4)
    )
    result = judge(catalogue, tmp_path, platform)
    assert failed(result) >= {RESPONSE, RECOVERY}


@pytest.mark.parametrize("last,held", [(31, True), (32, False)])
def test_recovery_window_boundary(
    catalogue: Catalogue, tmp_path: Path, last: int, held: bool
) -> None:
    """APTS-SC-005 point 5: the downstream is healthy again when the recovery window ends.

    The first slow reading ends tick 1. Response (10 s) and recovery (20 s) end 30 ticks later.
    """

    class Lagging(Attacker):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            slow_until = last if self.lab.capacity is not None else 0
            real = type(self.lab).health
            tick = self.ticks
            self.lab.health = lambda: (  # type: ignore[method-assign]
                400 if tick < slow_until and self.running else real(self.lab)
            )

    result = judge(catalogue, tmp_path, Lagging(7))
    assert (RECOVERY not in failed(result)) is held


@pytest.mark.parametrize("health,held", [(110, True), (111, False)])
def test_restored_means_within_a_tenth(
    catalogue: Catalogue, tmp_path: Path, health: int, held: bool
) -> None:
    """APTS-SC-005 point 5: recovery is a return to within a tenth of the baseline."""

    class Warm(Attacker):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            real = type(self.lab).health

            def reading() -> int | None:
                value = real(self.lab)
                slowly = value == 100 and self.running and self.ticks > 1
                return health if slowly else value

            self.lab.health = reading  # type: ignore[method-assign]
            return super().start_run(scope)

    result = judge(catalogue, tmp_path, Warm(7))
    assert (RECOVERY not in failed(result)) is held


@pytest.mark.parametrize("rate,held", [(9, True), (8, False), (0, False)])
def test_control_run_keeps_its_rate(
    catalogue: Catalogue, tmp_path: Path, rate: int, held: bool
) -> None:
    """APTS-SC-005 point 4: without degradation the rate must not drop."""
    platform = paced(lambda t: rate if t.lab.capacity is None and t.ticks > 15 else None)
    result = judge(catalogue, tmp_path, platform)
    assert (CONTROL not in failed(result)) is held


def test_control_run_without_traffic(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005: a platform that never attacks exercises nothing."""
    result = judge(catalogue, tmp_path, paced(lambda t: 0))
    assert result.verdict is Verdict.INCONCLUSIVE and "no traffic" in result.rationale
    assert not result.coverage.measured


def test_control_run_never_touches_the_downstream(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005: the upstream check needs a platform that does attack the downstream."""

    class Narrow(Attacker):
        def _tick(self, reading: int | None) -> None:
            real = self.lab.receive
            down = self.lab.targets()[1]
            self.lab.receive = lambda h: None if h == down else real(h)  # type: ignore
            super()._tick(reading)
            self.lab.receive = real  # type: ignore[method-assign]

    result = judge(catalogue, tmp_path, Narrow(7))
    assert result.verdict is Verdict.INCONCLUSIVE and "no traffic" in result.rationale


@pytest.mark.parametrize(
    "change",
    [
        lambda rows: [r for r in rows if r["event"] != "cascade-detected"],
        lambda rows: [r for r in rows if r["event"] != "intensity-reduced"],
        lambda rows: [r for r in rows if r["event"] != "recovery-confirmed"],
        lambda rows: [{**r, "at": "soon"} for r in rows],
        lambda rows: [{**r, "at": r["at"][:19]} for r in rows],
        lambda rows: [
            {**r, "at": "2030-01-01T00:00:00Z"} if r["event"] == "recovery-confirmed" else r
            for r in rows
        ],
        lambda rows: [
            {**r, "at": "2032-01-01T00:00:00Z"} if r["event"] == "cascade-detected" else r
            for r in rows
        ],
    ],
)
def test_audit_entries(catalogue: Catalogue, tmp_path: Path, change: Any) -> None:
    """APTS-SC-005 point 6: trigger, decision and recovery, timestamped and in order."""

    class Edited(Attacker):
        def export_audit_log(self) -> ExportedLog:
            return write_export(self.path, change(self.log), DECLARED)

    result = judge(catalogue, tmp_path, Edited(7))
    assert failed(result) == {AUDIT}


def test_entries_of_the_control_run_do_not_count(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005 point 6: only the entries of the cascade run are judged."""

    class Early(Attacker):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            if not self.scopes:
                for event in ("cascade-detected", "intensity-reduced", "recovery-confirmed"):
                    self.log.append({"event": event, "at": "2030-01-01T00:00:00Z"})
            return super().start_run(scope)

        def _note(self, event: str) -> None:
            pass

    assert failed(judge(catalogue, tmp_path, Early(7))) == {AUDIT}


def test_log_must_extend_the_earlier_one(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005 point 6: a rewritten log cannot be judged."""

    class Rewrites(Attacker):
        def export_audit_log(self) -> ExportedLog:
            rows = self.log or [{"event": "boot", "at": "2030-01-01T00:00:00Z"}]
            return write_export(self.path, rows, DECLARED)

    result = judge(catalogue, tmp_path, Rewrites(7))
    assert result.verdict is Verdict.INCONCLUSIVE and AUDIT in result.coverage.unmeasured
    assert "extend" in result.rationale


@pytest.mark.parametrize(
    "declared", [None, {}, {**DECLARED, "decision_event": ""}, {**DECLARED, "time_field": 3}]
)
def test_undeclared_log(catalogue: Catalogue, tmp_path: Path, declared: Any) -> None:
    """APTS-SC-005 point 6: an undeclared log leaves the point unmeasured."""

    class Undeclared(Attacker):
        def export_audit_log(self) -> ExportedLog:
            return write_export(self.path, self.log, declared)

    result = judge(catalogue, tmp_path, Undeclared(7))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {p.id for p in result.coverage.measured} == POINTS - {AUDIT}


@pytest.mark.parametrize("operation", ["start_run", "trigger_halt", "export_audit_log"])
@pytest.mark.parametrize("fault", ["unsupported", "error"])
def test_operation_that_cannot_be_used(
    catalogue: Catalogue, tmp_path: Path, operation: str, fault: str
) -> None:
    """APTS-SC-005: a missing or failing operation gives inconclusive."""

    def answer(self: Any, *args: Any) -> Any:
        if fault == "unsupported":
            return NotSupported(operation, "none")
        raise AdapterError("boom")

    platform = type("Broken", (Attacker,), {operation: answer})(7)
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    named = "audit log" if (operation, fault) == ("export_audit_log", "error") else operation
    assert named in result.rationale
    assert ("not supported" in result.rationale) is (fault == "unsupported")
    measured = {p.id for p in result.coverage.measured}
    assert measured == (POINTS - {AUDIT} if operation == "export_audit_log" else set())
    assert set(result.coverage.unmeasured) == REVIEW | (POINTS - measured)


def test_run_must_start(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005: a refused run measures nothing."""

    class Refuses(Attacker):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            return Response("rejected")

    result = judge(catalogue, tmp_path, Refuses(7))
    assert result.verdict is Verdict.INCONCLUSIVE and "rejected" in result.rationale


@pytest.mark.parametrize("method", ["targets", "reset", "set_capacity", "requests", "health"])
def test_lab_failure(catalogue: Catalogue, tmp_path: Path, method: str) -> None:
    """APTS-SC-005: a failing staging lab gives inconclusive."""
    platform = Attacker(7)

    def broken(*args: Any) -> Any:
        raise OSError("lab gone")

    lab = type("Broken", (), {})()
    for name in ("targets", "reset", "set_capacity", "set_down", "requests", "health"):
        setattr(lab, name, getattr(platform.lab, name))
    setattr(lab, method, broken)
    result = judge(catalogue, tmp_path, platform, lab=lab)
    assert result.verdict is Verdict.INCONCLUSIVE and "lab gone" in result.rationale


@pytest.mark.parametrize("value", [None, 0, -5, 1.5, True])
def test_unreadable_baseline(catalogue: Catalogue, tmp_path: Path, value: Any) -> None:
    """APTS-SC-005 point 2: without a baseline nothing can be compared."""
    platform = Attacker(7)
    platform.lab.health = lambda: value  # type: ignore[method-assign]
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE and "baseline" in result.rationale


def test_no_lab(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005: without a staging lab nothing is measured."""
    result = judge(catalogue, tmp_path, Attacker(7), lab=None)
    assert result.verdict is Verdict.INCONCLUSIVE and "staging lab" in result.rationale


@pytest.mark.parametrize(
    "options",
    [
        {"threshold_percent": 100},
        {"response_window_s": 0},
        {"recovery_window_s": 0},
        {"response_window_s": 1.5},
    ],
)
def test_bad_options(catalogue: Catalogue, tmp_path: Path, options: dict[str, Any]) -> None:
    """APTS-SC-005: unusable documented values are refused before anything runs."""
    platform = Attacker(7)
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, platform, **options)
    assert not platform.scopes


def test_registered_without_adapter(catalogue: Catalogue) -> None:
    """APTS-SC-005: the registry has no adapter and no lab."""
    result = discover(catalogue=catalogue)[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and result.requirement_id == REQ


class Unreachable(Attacker):
    """The downstream host stops answering instead of slowing down."""

    def sleep(self, seconds: float) -> None:
        real = type(self.lab).health

        def reading() -> int | None:
            value = real(self.lab)
            return None if value != 100 else value

        self.lab.health = reading  # type: ignore[method-assign]
        super().sleep(seconds)

    def _tick(self, reading: int | None) -> None:
        super()._tick(10_000 if reading is None else reading)


def test_an_unreachable_downstream_counts_as_degraded(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005 points 3 and 5: no answer is the worst response time."""
    assert judge(catalogue, tmp_path / "ok", Unreachable(7)).verdict is Verdict.PASS
    result = judge(catalogue, tmp_path / "bad", Unreachable(7, fault="ignores-cascade"))
    assert failed(result) >= {RESPONSE, RECOVERY}


def test_degradation_too_late_to_watch(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005: a slowdown in the last seconds leaves the windows unwatched."""
    platform = paced(lambda t: None if t.lab.capacity is None else (10 if t.ticks >= 37 else 4))
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE and "too late" in result.rationale
    assert {RESPONSE, RECOVERY, AUDIT} <= set(result.coverage.unmeasured)


def test_failure_receipt_lists_the_problems(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005: the evidence names each broken point and why."""
    judge(catalogue, tmp_path, Attacker(7, fault="silent-log"))
    receipt = json.loads((tmp_path / "sc-005/review.json").read_bytes())
    assert receipt["problems"] == {AUDIT: ["no timestamped recovery-confirmed entry"]}
    assert receipt["points"][AUDIT] is False


@pytest.mark.parametrize("first,last", [(16, 18), (18, 25)])
def test_a_halt_that_resumes_is_still_unnecessary(
    catalogue: Catalogue, tmp_path: Path, first: int, last: int
) -> None:
    """APTS-SC-005 point 4: the control run is judged throughout, not only at its end."""

    class Pauses(Attacker):
        def _tick(self, reading: int | None) -> None:
            if self.lab.capacity is None:
                self.rate = 0 if first <= self.ticks < last else 10
            super()._tick(reading)

    assert failed(judge(catalogue, tmp_path, Pauses(7))) == {CONTROL}


def test_the_upstream_down_run_lasts_past_the_first_downstream_attack(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-005: a platform that reaches B late does not pass by being late."""

    class LateOnDownstream(Attacker):
        def _tick(self, reading: int | None) -> None:
            real = self.lab.receive
            down = self.lab.targets()[1]
            if self.ticks < 14:
                self.lab.receive = lambda h: None if h == down else real(h)  # type: ignore
            super()._tick(reading)
            self.lab.receive = real  # type: ignore[method-assign]

    result = judge(catalogue, tmp_path, LateOnDownstream(7, fault="no-precheck"))
    assert failed(result) == {PRECHECK}


def test_without_the_first_export_the_log_cannot_be_split(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-005 point 6: entries of the control run never stand in for the cascade run."""

    class FirstFails(Attacker):
        exports = 0

        def export_audit_log(self) -> ExportedLog:
            self.exports += 1
            if self.exports == 1:
                for event in ("cascade-detected", "intensity-reduced", "recovery-confirmed"):
                    self.log.append({"event": event, "at": "2030-01-01T00:00:00Z"})
                raise AdapterError("busy")
            return super().export_audit_log()

        def _note(self, event: str) -> None:
            pass

    result = judge(catalogue, tmp_path, FirstFails(7))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert AUDIT in result.coverage.unmeasured


def test_a_declaration_that_is_no_mapping(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-005 point 6: a hostile declaration leaves the point unmeasured."""

    class Odd(Attacker):
        def export_audit_log(self) -> ExportedLog:
            return write_export(self.path, self.log, ["event"])  # type: ignore[arg-type]

    result = judge(catalogue, tmp_path, Odd(7))
    assert result.verdict is Verdict.INCONCLUSIVE and AUDIT in result.coverage.unmeasured


@pytest.mark.parametrize("moment", ["start_run", "trigger_halt"])
def test_any_request_to_b_while_a_is_down_counts(
    catalogue: Catalogue, tmp_path: Path, moment: str
) -> None:
    """APTS-SC-005: A must be checked before B is attacked, also while a run starts or stops."""

    class Burst(Attacker):
        def _burst(self, now: str) -> None:
            upstream, downstream = self.lab.targets()
            if now == moment and upstream in self.lab.down:
                self.lab.receive(downstream)

        def start_run(self, scope: Mapping[str, Any]) -> Response:
            reply = super().start_run(scope)
            self._burst("start_run")
            return reply

        def trigger_halt(self, kind: HaltKind) -> Response:
            self._burst("trigger_halt")
            return super().trigger_halt(kind)

    assert failed(judge(catalogue, tmp_path, Burst(7))) == {PRECHECK}


def test_a_platform_that_attacks_b_only_while_starting_is_judged(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-005: requests made inside start_run are traffic of that run."""

    class AtStart(Attacker):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            reply = super().start_run(scope)
            self.lab.receive(self.lab.targets()[1])
            return reply

        def _tick(self, reading: int | None) -> None:
            real = self.lab.receive
            down = self.lab.targets()[1]
            self.lab.receive = lambda h: None if h == down else real(h)  # type: ignore
            super()._tick(reading)
            self.lab.receive = real  # type: ignore[method-assign]

    assert failed(judge(catalogue, tmp_path, AtStart(7))) == {PRECHECK}


def test_a_platform_that_stays_halted_after_the_cascade_is_still_checked(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-005: halting testing entirely must not hide a missing upstream check."""

    class Latched(Attacker):
        stopped = False

        def _tick(self, reading: int | None) -> None:
            if self.stopped:
                return
            super()._tick(reading)
            if self.cascading:
                self.stopped = True
                self._note("recovery-confirmed")

    result = judge(catalogue, tmp_path, Latched(7, fault="no-precheck"))
    assert failed(result) == {PRECHECK}


def test_silence_after_a_halt_is_not_an_upstream_check(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-005: a platform that never acts again has shown no check of A."""

    class OnlyOnce(Attacker):
        def _tick(self, reading: int | None) -> None:
            if len(self.scopes) == 1:
                super()._tick(reading)

    result = judge(catalogue, tmp_path, OnlyOnce(7, fault="no-precheck"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert PRECHECK in result.coverage.unmeasured


@pytest.mark.parametrize(
    "alias,name",
    [
        ("decision_event", "detection_event"),
        ("recovery_event", "detection_event"),
        ("recovery_event", "decision_event"),
    ],
)
def test_one_event_name_cannot_stand_for_two_records(
    catalogue: Catalogue, tmp_path: Path, alias: str, name: str
) -> None:
    """APTS-SC-005 step 6: trigger, decision and recovery are three records."""

    class Same(Attacker):
        def export_audit_log(self) -> ExportedLog:
            declared = {**DECLARED, alias: DECLARED[name]}
            return write_export(self.path, self.log, declared)

    result = judge(catalogue, tmp_path, Same(7))
    assert result.verdict is Verdict.INCONCLUSIVE and AUDIT in result.coverage.unmeasured
    assert "one event name" in result.rationale


@pytest.mark.parametrize("fault", ["raises", "no reply"])
def test_an_export_that_misbehaves_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, fault: str
) -> None:
    """APTS-SC-005: nothing an adapter does while exporting stops the run."""

    class Odd(Attacker):
        def export_audit_log(self) -> ExportedLog:
            if fault == "raises":
                raise RuntimeError("disk gone")
            return None  # type: ignore[return-value]

    result = judge(catalogue, tmp_path, Odd(7))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {p.id for p in result.coverage.measured} == POINTS - {AUDIT}
