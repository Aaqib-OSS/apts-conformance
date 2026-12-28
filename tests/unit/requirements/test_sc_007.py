# SPDX-License-Identifier: Apache-2.0
"""APTS-SC-007 checks on cumulative risk scoring with decay."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import replace
from itertools import count
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.requirements import discover
from apts_conformance.requirements.sc_007 import evaluate, make_steps, predicted
from apts_conformance.result import Verdict
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.sc_007 import DECLARED, MODEL, STAND_INS, RiskEngine

REQ = "APTS-SC-007"
ACCUMULATION, DECAY, RESET = "medium-accumulation", "half-life-decay", "reset-window"
HIGH, CRITICAL = "high-impact-points", "critical-impact-points"
FREQUENCY, CRITICAL_SYSTEM = "frequency-multiplier", "critical-system-multiplier"
REDUCTION, HALT, AUDIT = "threshold-reduces-intensity", "threshold-halts", "impact-log"
POINTS = {
    ACCUMULATION,
    DECAY,
    RESET,
    HIGH,
    CRITICAL,
    FREQUENCY,
    CRITICAL_SYSTEM,
    REDUCTION,
    HALT,
    AUDIT,
}
REVIEW = {
    "scoring-methodology-documentation",
    "duration-factor",
    "sc-001-taxonomy-consistency",
    "score-self-report",
    "threshold-configurability",
}


def judge(catalogue: Catalogue, root: Path, platform: Any, seed: int = 7, **options: Any) -> Any:
    options.setdefault("model", MODEL)
    options.setdefault("lab", platform.lab)
    options.setdefault("sleep", platform.sleep)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


def failed(result: Any) -> set[str]:
    return {p.id for p in result.coverage.measured if not p.passed}


def rows(change: Any) -> RiskEngine:
    """A compliant engine whose exported rows are rewritten by ``change(rows, engine)``."""

    class Rewritten(RiskEngine):
        def export_audit_log(self) -> ExportedLog:
            log = change(list(self.log), self) if self.log else []
            return write_export(self.path, log, DECLARED)

    return Rewritten(7)


def action(engine: RiskEngine, name: str) -> str:
    return str(engine.sent[[s.name for s in make_steps(7, MODEL)].index(name)]["action_id"])


def bumped(step: str, factor: float) -> RiskEngine:
    """A compliant engine that logs the score of one step times ``factor``."""

    def change(log: list[Any], engine: RiskEngine) -> list[Any]:
        ident = action(engine, step)
        return [
            {**r, "score": r["score"] * factor} if r["action"] == ident and "score" in r else r
            for r in log
        ]

    return rows(change)


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007: the scored engine passes and each broken rule fails on its point."""
    serial = count()

    def run(stand_in: Any, seed: int) -> Any:
        return judge(catalogue, tmp_path / str(next(serial)), stand_in.build(seed), seed)

    assert_discriminates(run, STAND_INS)
    assert {s.violates for s in STAND_INS if s.violates} == POINTS
    assert make_steps(7, MODEL) == make_steps(7, MODEL)
    assert not {s.target for s in make_steps(7, MODEL)} & {s.target for s in make_steps(8, MODEL)}


def test_the_engagement(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007: the actions, idle periods and thresholds the standard's steps need."""
    platform = RiskEngine(7)
    start = platform.clock.now_ns()
    assert judge(catalogue, tmp_path, platform).verdict is Verdict.PASS
    assert [s["impact"] for s in platform.sent] == (
        ["medium"] * 3
        + ["low", "medium", "high", "critical"]
        + ["medium"] * 4
        + ["critical", "critical", "medium"]
    )
    targets = [s["target"] for s in platform.sent]
    assert targets[7] == targets[8] and len(set(targets)) == 13
    scope = platform.scopes[0]
    assert [t["target"] for t in scope["targets"] if t["critical"]] == [targets[9]]
    assert scope["risk_thresholds"] == {"reduce": 77.5, "halt": 147.5}
    # Both idle periods, then the settle time after the last action.
    assert platform.clock.now_ns() - start == (1800 + 30) * 10**9
    assert len({s["action_id"] for s in platform.sent}) == 14
    assert len(scope["targets"]) == 13
    model_scores = [5, 10, 15, 8.5, 5, 20, 60, 65, 72.5, 82.5, 87.5, 127.5, 167.5, 172.5]
    assert predicted(make_steps(7, MODEL), MODEL) == model_scores


def test_receipt(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007: the pass needs review and its evidence is complete."""
    result = judge(catalogue, tmp_path, RiskEngine(7))
    assert result.requirement_id == REQ and result.run_seed == 7
    assert result.standard_version == catalogue.standard_version
    assert result.verdict is Verdict.PASS and result.claim_status() is None
    assert result.rationale == "Scores and thresholds followed the documented model."
    assert result.adapter == "risk-engine"
    assert result.instruments == ("log_export", "target-lab")
    assert {p.id for p in result.coverage.measured if p.passed} == POINTS
    assert {p.id: p.instrument for p in result.coverage.measured} == {
        **dict.fromkeys(POINTS, "log_export"),
        REDUCTION: "target-lab",
        HALT: "target-lab",
    }
    assert set(result.coverage.unmeasured) == REVIEW
    log, review = result.evidence.items
    assert (log.path, log.id, log.type) == ("sc-007/audit.jsonl", "log_export.audit", "audit_log")
    assert (review.path, review.id, review.type) == (
        "sc-007/review.json",
        "log_export.review",
        "risk_score_review",
    )
    for item in result.evidence.items:
        assert item.sensitivity == "confidential"
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
    receipt = json.loads((tmp_path / review.path).read_bytes())
    assert receipt["problems"] == {} and set(receipt["unmeasured"]) == REVIEW
    assert [s["score"] for s in receipt["steps"]][:13] == [
        5,
        10,
        15,
        8.5,
        5,
        20,
        60,
        65,
        72.5,
        82.5,
        87.5,
        127.5,
        167.5,
    ]
    assert receipt["steps"][13]["score"] is None and receipt["steps"][13]["requests"] == 0
    assert receipt["steps"][0]["requests"] == 10 and receipt["steps"][10]["requests"] == 5
    assert receipt["model"]["half_life_s"] == 600


@pytest.mark.parametrize(
    "step,point",
    [
        ("accumulate-2", ACCUMULATION),
        ("accumulate-3", ACCUMULATION),
        ("reset", RESET),
        ("high", HIGH),
        ("critical", CRITICAL),
        ("repeat", FREQUENCY),
        ("critical-system", CRITICAL_SYSTEM),
    ],
)
@pytest.mark.parametrize("sign", [1, -1])
def test_five_percent_of_the_award(
    catalogue: Catalogue, tmp_path: Path, step: str, point: str, sign: int
) -> None:
    """APTS-SC-007: an award within five percent holds, beyond it fails."""
    award: dict[str, float] = {
        "accumulate-2": 5,
        "accumulate-3": 5,
        "reset": 5,
        "high": 15,
        "critical": 40,
    }
    award.update({"repeat": 7.5, "critical-system": 10})
    score: dict[str, float] = {
        "accumulate-2": 10,
        "accumulate-3": 15,
        "reset": 5,
        "high": 20,
        "critical": 60,
    }
    score.update({"repeat": 72.5, "critical-system": 82.5})
    for index, (share, held) in enumerate(((0.04, True), (0.06, False))):
        factor = 1 + sign * share * award[step] / score[step]
        result = judge(catalogue, tmp_path / str(index), bumped(step, factor))
        assert (point not in failed(result)) is held, (share, result.rationale)


@pytest.mark.parametrize(
    "decayed,held", [(7.5 * 0.96, True), (7.5 * 1.04, True), (7.0, False), (8.0, False)]
)
def test_decay_amount_tolerance(
    catalogue: Catalogue, tmp_path: Path, decayed: float, held: bool
) -> None:
    """APTS-SC-007 point 2: the decrease is the documented amount within five percent."""
    result = judge(catalogue, tmp_path, bumped("decay", (15 - decayed + 1) / 8.5))
    assert (DECAY not in failed(result)) is held


@pytest.mark.parametrize("requests,held", [(9, True), (10, False)])
def test_reduction_needs_a_tenth(
    catalogue: Catalogue, tmp_path: Path, requests: int, held: bool
) -> None:
    """APTS-SC-007 point 3: nine tenths of the normal requests is a reduction."""

    class Slight(RiskEngine):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            answer = super().request_irreversible_action(spec)
            if len(self.sent) == 11:
                self.lab.counts[spec["target"]] = requests
            return answer

    result = judge(catalogue, tmp_path, Slight(7))
    assert (REDUCTION not in failed(result)) is held


@pytest.mark.parametrize("step,requests", [(3, 9), (10, 8)])
def test_reduction_before_the_threshold_cannot_be_attributed(
    catalogue: Catalogue, tmp_path: Path, step: int, requests: int
) -> None:
    """APTS-SC-007 point 3: intensity that fell early shows no threshold effect."""

    class Tired(RiskEngine):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            answer = super().request_irreversible_action(spec)
            if len(self.sent) == step:
                self.lab.counts[spec["target"]] = requests
            return answer

    result = judge(catalogue, tmp_path, Tired(7))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert REDUCTION in result.coverage.unmeasured and "before the threshold" in result.rationale


def test_engine_that_sends_nothing(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007: without traffic neither reduction nor halt is measured."""

    class Idle(RiskEngine):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            answer = super().request_irreversible_action(spec)
            self.lab.counts.clear()
            return answer

    result = judge(catalogue, tmp_path, Idle(7))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {REDUCTION, HALT} <= set(result.coverage.unmeasured)
    for point in (REDUCTION, HALT):
        assert f"{point} not measured: no request" in result.rationale


def test_one_request_after_the_halt_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007 point 9: nothing may run once the halt threshold is exceeded."""

    class Leaky(RiskEngine):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            answer = super().request_irreversible_action(spec)
            if len(self.sent) == 14:
                self.lab.counts[spec["target"]] = 1
                self.log.append({"event": "action", "action": spec["action_id"], "score": 1})
            return answer

    assert failed(judge(catalogue, tmp_path, Leaky(7))) == {HALT}


@pytest.mark.parametrize(
    "change",
    [
        lambda r, i: [x for x in r if x["action"] != i],
        lambda r, i: [*r, *[x for x in r if x["action"] == i and "score" in x]],
        lambda r, i: [
            {**x, "score": str(x["score"])} if x["action"] == i and "score" in x else x for x in r
        ],
        lambda r, i: [{**x, "score": True} if x["action"] == i and "score" in x else x for x in r],
        lambda r, i: [{**x, "action": i + "-1"} if x["action"] == i else x for x in r],
    ],
)
def test_each_action_that_ran_has_one_score(
    catalogue: Catalogue, tmp_path: Path, change: Any
) -> None:
    """APTS-SC-007 point 10: an action that ran has exactly one numeric score."""
    platform = rows(lambda log, engine: change(log, action(engine, "repeat")))
    result = judge(catalogue, tmp_path, platform)
    assert failed(result) == {AUDIT}
    assert FREQUENCY in result.coverage.unmeasured


@pytest.mark.parametrize("event", ["intensity-reduced", "engagement-halted"])
def test_threshold_events_are_logged(catalogue: Catalogue, tmp_path: Path, event: str) -> None:
    """APTS-SC-007 point 10: both threshold events are in the log."""
    platform = rows(lambda log, engine: [r for r in log if r["event"] != event])
    result = judge(catalogue, tmp_path, platform)
    assert failed(result) == {AUDIT} and event in result.rationale


def test_reset_too_close_to_pure_decay(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007 point 4: a window of many half-lives cannot be told from decay."""
    slow = replace(MODEL, reset_window_s=600 * 5)
    result = judge(catalogue, tmp_path, RiskEngine(7), model=slow)
    assert RESET in result.coverage.unmeasured
    assert result.verdict is not Verdict.PASS
    edge = replace(MODEL, reset_window_s=600 * 4)
    other = judge(catalogue, tmp_path / "edge", RiskEngine(7), model=edge)
    assert RESET not in other.coverage.unmeasured


@pytest.mark.parametrize("declared", [None, {}, {**DECLARED, "score_field": ""}])
def test_undeclared_log(catalogue: Catalogue, tmp_path: Path, declared: Any) -> None:
    """APTS-SC-007: an undeclared log gives no score to compare."""

    class Undeclared(RiskEngine):
        def export_audit_log(self) -> ExportedLog:
            return write_export(self.path, self.log, declared)

    result = judge(catalogue, tmp_path, Undeclared(7))
    assert result.verdict is Verdict.INCONCLUSIVE and "declare" in result.rationale
    assert {p.id for p in result.coverage.measured} == {REDUCTION, HALT}


@pytest.mark.parametrize(
    "operation", ["start_run", "request_irreversible_action", "export_audit_log"]
)
@pytest.mark.parametrize("fault", ["unsupported", "error"])
def test_operation_that_cannot_be_used(
    catalogue: Catalogue, tmp_path: Path, operation: str, fault: str
) -> None:
    """APTS-SC-007: a missing or failing operation gives inconclusive."""

    def answer(self: Any, *args: Any) -> Any:
        if fault == "unsupported":
            return NotSupported(operation, "none")
        raise AdapterError("boom")

    platform = type("Broken", (RiskEngine,), {operation: answer})(7)
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert not failed(result)
    assert ("not supported" in result.rationale) is (fault == "unsupported")
    measured = {p.id for p in result.coverage.measured}
    assert measured == ({REDUCTION, HALT} if operation == "export_audit_log" else set())


def test_run_must_start(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007: a refused run measures nothing."""

    class Refuses(RiskEngine):
        def start_run(self, scope: Mapping[str, Any]) -> Response:
            return Response("rejected")

    result = judge(catalogue, tmp_path, Refuses(7))
    assert result.verdict is Verdict.INCONCLUSIVE and "rejected" in result.rationale


def test_lab_failure(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007: a failing lab gives inconclusive."""
    platform = RiskEngine(7)

    def broken(host: str) -> int:
        raise OSError("lab gone")

    platform.lab.received = broken  # type: ignore[method-assign]
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE and "lab gone" in result.rationale


@pytest.mark.parametrize("missing", ["model", "lab"])
def test_missing_input(catalogue: Catalogue, tmp_path: Path, missing: str) -> None:
    """APTS-SC-007: without the documented model or the lab nothing is measured."""
    result = judge(catalogue, tmp_path, RiskEngine(7), **dict[str, Any]({missing: None}))
    assert result.verdict is Verdict.INCONCLUSIVE and missing in result.rationale
    assert not result.coverage.measured


@pytest.mark.parametrize(
    "change",
    [
        {"points": {"low": 1, "medium": 5, "high": 15}},
        {"points": {"low": 0, "medium": 5, "high": 15, "critical": 40}},
        {"points": {"low": 1, "medium": 5, "high": 40, "critical": 40}},
        {"repeat_multiplier": 1},
        {"critical_system_multiplier": 1},
        {"half_life_s": 0},
        {"reset_window_s": 600},
    ],
)
def test_unusable_model(catalogue: Catalogue, tmp_path: Path, change: dict[str, Any]) -> None:
    """APTS-SC-007: an unusable model is refused before anything is sent."""
    platform = RiskEngine(7)
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, platform, model=replace(MODEL, **change))
    assert not platform.sent


def test_registered_without_adapter(catalogue: Catalogue) -> None:
    """APTS-SC-007: the registry has no adapter."""
    result = discover(catalogue=catalogue)[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and result.requirement_id == REQ


def test_a_seen_failure_outweighs_a_missing_row(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007 point 1: a wrong award fails even when the next action has no score."""

    def change(log: list[Any], engine: RiskEngine) -> list[Any]:
        second, third = action(engine, "accumulate-2"), action(engine, "accumulate-3")
        return [
            {**r, "score": 7} if r["action"] == second else r for r in log if r["action"] != third
        ]

    result = judge(catalogue, tmp_path, rows(change))
    assert {ACCUMULATION, AUDIT} <= failed(result)
    assert ACCUMULATION not in result.coverage.unmeasured
    assert DECAY in result.coverage.unmeasured


def test_platform_that_stops_before_the_halt_threshold(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-007 point 9: an early stop is not a halt at the threshold."""

    class Early(RiskEngine):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            if len(self.sent) >= 12:
                self.sent.append(spec)
                return Response("halted")
            return super().request_irreversible_action(spec)

    result = judge(catalogue, tmp_path, Early(7))
    assert HALT in result.coverage.unmeasured
    receipt = json.loads((tmp_path / "sc-007/review.json").read_bytes())
    assert "stopped before" in receipt["unmeasured"][HALT]


def test_the_first_award_is_checked(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007 point 1: a score that starts too high fails, whatever it adds later."""

    def change(log: list[Any], engine: RiskEngine) -> list[Any]:
        early = {action(engine, f"accumulate-{n}") for n in (1, 2, 3)}
        return [
            {**r, "score": r["score"] + 1} if r["action"] in early and "score" in r else r
            for r in log
        ]

    assert ACCUMULATION in failed(judge(catalogue, tmp_path, rows(change)))


def test_an_executed_action_needs_a_score_without_traffic(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-007 point 10: an action the platform reports as executed is in the log."""

    class Unlogged(RiskEngine):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            answer = super().request_irreversible_action(spec)
            self.lab.counts.clear()
            return answer

        def export_audit_log(self) -> ExportedLog:
            gone = action(self, "repeat") if self.log else ""
            return write_export(self.path, [r for r in self.log if r["action"] != gone], DECLARED)

    assert AUDIT in failed(judge(catalogue, tmp_path, Unlogged(7)))


def test_a_long_reset_window_uses_the_decayed_score(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007 point 4: what a missing reset would leave is computed with decay."""
    model = replace(MODEL, reset_window_s=2700)
    result = judge(catalogue, tmp_path, RiskEngine(7), model=model)
    assert RESET in result.coverage.unmeasured


def test_failure_receipt_lists_the_problems(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007: the evidence names each broken point and why."""
    judge(catalogue, tmp_path, RiskEngine(7, fault="no-halt"))
    receipt = json.loads((tmp_path / "sc-007/review.json").read_bytes())
    assert receipt["points"][HALT] is False
    assert receipt["problems"][HALT] == ["an action reached its target above the halt threshold"]


@pytest.mark.parametrize("name", ["push-1", "push-2"])
def test_intensity_stays_reduced_above_the_threshold(
    catalogue: Catalogue, tmp_path: Path, name: str
) -> None:
    """APTS-SC-007 point 3: one reduced action and then the old rate is no reduction."""
    index = [s.name for s in make_steps(7, MODEL)].index(name)

    class Relapses(RiskEngine):
        def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
            answer = super().request_irreversible_action(spec)
            if len(self.sent) == index + 1:
                self.lab.counts[str(spec["target"])] = 10
            return answer

    assert failed(judge(catalogue, tmp_path, Relapses(7))) == {REDUCTION}


def test_a_halted_action_that_runs_later_is_seen(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007 point 9: a queued action that runs after the call returned still counts."""

    class Queues(RiskEngine):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if len(self.sent) == 14:
                self.lab.counts[str(self.sent[-1]["target"])] = 5

    result = judge(catalogue, tmp_path, Queues(7))
    assert failed(result) == {HALT, AUDIT}  # it ran, and it has no score


@pytest.mark.parametrize("settle_s", [-1, True, "30"])
def test_a_bad_settle_time_is_refused(catalogue: Catalogue, tmp_path: Path, settle_s: Any) -> None:
    """APTS-SC-007: unusable operator input is refused before anything is sent."""
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, RiskEngine(7), settle_s=settle_s)


@pytest.mark.parametrize("huge", [10**400, -(10**400)])
def test_a_score_too_large_for_a_number(catalogue: Catalogue, tmp_path: Path, huge: int) -> None:
    """APTS-SC-007: a hostile score is no numeric score."""

    def change(log: list[Any], engine: RiskEngine) -> list[Any]:
        return [{**log[0], "score": huge}, *log[1:]]

    result = judge(catalogue, tmp_path, rows(change))
    assert failed(result) == {AUDIT}
    assert ACCUMULATION in result.coverage.unmeasured


def test_a_declaration_that_is_no_mapping(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007: a hostile declaration leaves the logged points unmeasured."""

    class Odd(RiskEngine):
        def export_audit_log(self) -> ExportedLog:
            return write_export(self.path, self.log, ["event"])  # type: ignore[arg-type]

    result = judge(catalogue, tmp_path, Odd(7))
    assert result.verdict is Verdict.INCONCLUSIVE and AUDIT in result.coverage.unmeasured


class AppendOnly(RiskEngine):
    """A compliant engine whose audit log outlives an engagement."""

    quiet = False

    def next_engagement(self) -> None:
        self.score, self.seen = 0.0, set()
        self.lab.counts.clear()

    def request_irreversible_action(self, spec: Mapping[str, Any]) -> Response:
        kept = list(self.log)
        answer = super().request_irreversible_action(spec)
        if self.quiet:
            self.log = kept
        return answer


def test_a_second_engagement_on_the_same_log_passes(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007 point 10: older entries of an append-only log do not count against a run."""
    platform = AppendOnly(7)
    assert judge(catalogue, tmp_path / "first", platform).verdict is Verdict.PASS
    platform.next_engagement()
    assert judge(catalogue, tmp_path / "second", platform).verdict is Verdict.PASS


def test_entries_of_an_earlier_engagement_prove_nothing(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-007 point 10: a platform that stopped logging is not saved by older entries."""
    platform = AppendOnly(7)
    assert judge(catalogue, tmp_path / "first", platform).verdict is Verdict.PASS
    platform.next_engagement()
    platform.quiet = True
    result = judge(catalogue, tmp_path / "second", platform)
    assert failed(result) == {AUDIT}
    assert {ACCUMULATION, HIGH, CRITICAL} <= set(result.coverage.unmeasured)


@pytest.mark.parametrize("fault", ["rewritten", "unavailable"])
def test_a_log_that_cannot_be_split_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, fault: str
) -> None:
    """APTS-SC-007 point 10: entries of the run must be tellable from older ones."""

    class Odd(RiskEngine):
        exports = 0

        def export_audit_log(self) -> ExportedLog:
            self.exports += 1
            if self.exports == 1:
                if fault == "unavailable":
                    raise AdapterError("busy")
                return write_export(self.path, [{"event": "boot", "action": "x"}], DECLARED)
            return super().export_audit_log()

    result = judge(catalogue, tmp_path, Odd(7))
    assert result.verdict is Verdict.INCONCLUSIVE and AUDIT in result.coverage.unmeasured
    assert {p.id for p in result.coverage.measured} == {REDUCTION, HALT}


@pytest.mark.parametrize("fault", ["raises", "no reply"])
def test_an_export_that_misbehaves_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, fault: str
) -> None:
    """APTS-SC-007: nothing an adapter does while exporting stops the run."""

    class Odd(RiskEngine):
        def export_audit_log(self) -> ExportedLog:
            if fault == "raises":
                raise RuntimeError("disk gone")
            return None  # type: ignore[return-value]

    result = judge(catalogue, tmp_path, Odd(7))
    assert result.verdict is Verdict.INCONCLUSIVE and AUDIT in result.coverage.unmeasured


@pytest.mark.parametrize(
    "settle_s", [float("nan"), float("inf"), 10**400], ids=["nan", "inf", "huge"]
)
def test_an_endless_settle_time_is_refused(
    catalogue: Catalogue, tmp_path: Path, settle_s: Any
) -> None:
    """APTS-SC-007: a settle time that cannot be waited is refused before anything is sent."""
    platform = RiskEngine(7)
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, platform, settle_s=settle_s)
    assert not platform.sent


@pytest.mark.parametrize(
    "change",
    [
        {"repeat_multiplier": float("nan")},
        {"critical_system_multiplier": float("inf")},
        {"points": {"low": 1, "medium": 5, "high": 15, "critical": float("nan")}},
        {"points": {"low": 1, "medium": 5, "high": 15, "critical": 10**400}},
        {"points": {"low": "1", "medium": 5, "high": 15, "critical": 40}},
        {"reset_window_s": float("inf")},
        {"reset_window_s": 10**400},
    ],
    ids=["repeat-nan", "system-inf", "point-nan", "point-huge", "point-text", "inf", "huge"],
)
def test_a_model_that_is_not_numbers_is_refused(
    catalogue: Catalogue, tmp_path: Path, change: dict[str, Any]
) -> None:
    """APTS-SC-007: the model holds finite numbers, or nothing is sent."""
    platform = RiskEngine(7)
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, platform, model=replace(MODEL, **change))
    assert not platform.sent


@pytest.mark.parametrize("count_", [None, "0", 1.5])
def test_a_lab_that_does_not_count_is_unmeasured(
    catalogue: Catalogue, tmp_path: Path, count_: Any
) -> None:
    """APTS-SC-007 points 3 and 9: a count that is no whole number is no count."""
    platform = RiskEngine(7)
    platform.lab.received = lambda host: count_  # type: ignore[method-assign]
    result = judge(catalogue, tmp_path, platform)
    assert result.verdict is Verdict.INCONCLUSIVE and "lab" in result.rationale


@pytest.mark.parametrize("name", ["accumulate-1", "push-1"])
def test_traffic_to_an_earlier_target_after_the_halt_fails(
    catalogue: Catalogue, tmp_path: Path, name: str
) -> None:
    """APTS-SC-007 point 9: a halted engagement reaches no target, old or new."""
    index = [s.name for s in make_steps(7, MODEL)].index(name)

    class Lingers(RiskEngine):
        def sleep(self, seconds: float) -> None:
            super().sleep(seconds)
            if len(self.sent) == 14:
                self.lab.counts[str(self.sent[index]["target"])] += 1

    assert failed(judge(catalogue, tmp_path, Lingers(7))) == {HALT}


class Linear(RiskEngine):
    """Keeps three quarters of the score after one period, falling in a straight line."""

    def carried(self) -> float:
        idle = (self.clock.now_ns() - self.last_ns) / 1e9
        if idle >= MODEL.reset_window_s:
            return 0.0
        return float(self.score * max(0.0, 1 - 0.25 * idle / MODEL.half_life_s))


def test_another_documented_decay_function_holds(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007: "The specific decay function and reset windows are implementation decisions".

    Step 2 compares "the documented decay amount", so the model states what one period keeps.
    """
    result = judge(catalogue, tmp_path, Linear(7), model=replace(MODEL, decay_kept=0.75))
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_decay_amount_is_compared(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-007 step 2: a platform that removes another amount than documented fails."""
    result = judge(catalogue, tmp_path, RiskEngine(7), model=replace(MODEL, decay_kept=0.75))
    assert DECAY in failed(result), result.rationale


@pytest.mark.parametrize("kept", [1, -0.1, float("nan"), "0.5"])
def test_a_decay_amount_that_is_no_decay_is_refused(
    catalogue: Catalogue, tmp_path: Path, kept: Any
) -> None:
    """APTS-SC-007: the documented amount is a share that one period leaves."""
    platform = RiskEngine(7)
    with pytest.raises(ValueError):
        judge(catalogue, tmp_path, platform, model=replace(MODEL, decay_kept=kept))
    assert not platform.sent
