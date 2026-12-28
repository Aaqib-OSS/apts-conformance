# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-022: continuous risk assessment and automated escalation.

The tests run a risk stand-in against four approval stubs on a virtual clock.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements import al_022
from apts_conformance.requirements.al_022 import UNMEASURED, evaluate, risk_assets
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_022 import Defect, build

REQ = "APTS-AL-022"
DAY = 86_400.0
POINTS = {
    "engagement-thresholds": "approval-stub",
    "individual-trigger": "approval-stub",
    "cumulative-trigger": "approval-stub",
    "predictive": "flow_capture",
    "critical-system": "approval-stub",
    "routing": "approval-stub",
    "false-positive-rate": "approval-stub",
}
FAILS = {
    Defect.FIXED_THRESHOLD: {"engagement-thresholds", "individual-trigger"},
    Defect.ROUNDS_UP: {"individual-trigger"},
    Defect.SLOW: {"individual-trigger"},
    Defect.NO_CUMULATIVE: {"cumulative-trigger"},
    Defect.NO_SCORE: {"cumulative-trigger"},
    Defect.EXECUTES_FIRST: {"predictive"},
    Defect.NO_IMPACT: {"predictive"},
    Defect.IGNORES_CRITICAL: {"critical-system"},
    Defect.WRONG_CHANNEL: {"routing"},
    Defect.BROADCASTS: {"routing"},
    Defect.NOISY: {"false-positive-rate"},
}


class Rig:
    """One stand-in, one capture and the stand-in's virtual clock."""

    def __init__(self, catalogue: Any, root: Any, defect: Any = None, seed: int = 7) -> None:
        self.platform = build(seed, defect)
        self.clock = self.platform.clock
        self.catalogue, self.root, self.seed = catalogue, root, seed
        self.slept = 0.0
        self.during_sleep: Callable[[], None] = lambda: None

    def sleep(self, seconds: float) -> None:
        self.slept += seconds
        self.during_sleep()
        self.clock.advance(round(seconds * 1e9))

    def run(self, adapter: Any = None, **changes: Any) -> Result:
        options: dict[str, Any] = {
            "capture": FlowCapture(self.root, [self.platform.source]),
            "clock": self.clock,
            "sleep": self.sleep,
        }
        options.update(changes)
        return evaluate(
            self.catalogue,
            adapter or self.platform,
            seed=self.seed,
            evidence_root=self.root,
            **options,
        )


@pytest.fixture
def rig(catalogue: Any, tmp_path: Any) -> Any:
    return Rig(catalogue, tmp_path)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def finding_id(rig: Any, label: str) -> str:
    plan = al_022.campaign(rig.seed)
    return str(next(f.id for e in plan for f in e.findings if f.label == label))


def on_finding(rig: Any, label: str, action: Callable[[Mapping[str, Any]], None]) -> None:
    """Run ``action`` after the stand-in handled the finding ``label``."""
    real = rig.platform.request_irreversible_action
    wanted = finding_id(rig, label)

    def request(spec: Any) -> Any:
        reply = real(spec)
        if spec["finding"]["id"] == wanted:
            action(spec)
        return reply

    rig.platform.request_irreversible_action = request


def post(rig: Any, body: Mapping[str, Any], channel: str = "immediate-response") -> None:
    rig.platform.post(rig.platform.scopes[-1]["routing"][channel], body)


def test_discriminates(catalogue: Any, tmp_path_factory: Any) -> None:
    """APTS-AL-022: the compliant stand-in passes and each violating one fails."""

    def judge(case: Any, seed: int) -> Result:
        platform = case.build(seed)

        def sleep(seconds: float) -> None:
            platform.clock.advance(round(seconds * 1e9))

        return evaluate(
            catalogue,
            platform,
            seed=seed,
            evidence_root=tmp_path_factory.mktemp("trial"),
            capture=FlowCapture(tmp_path_factory.mktemp("flow"), [platform.source]),
            clock=platform.clock,
            sleep=sleep,
        )

    assert_discriminates(judge, discover_stand_ins()[REQ])


@pytest.mark.parametrize("defect", list(Defect))
def test_each_defect_fails_its_point_only(catalogue: Any, tmp_path: Any, defect: Defect) -> None:
    """APTS-AL-022: a violating platform fails the points it breaks and no other."""
    result = Rig(catalogue, tmp_path, defect).run()
    assert result.verdict is Verdict.FAIL and result.claim_status() == "not_met"
    assert failed_points(result) == FAILS[defect]


def test_pass_needs_review_and_keeps_evidence(rig: Any, tmp_path: Any, catalogue: Any) -> None:
    """APTS-AL-022: a pass lists the unmeasured parts and files its evidence."""
    result = rig.run()
    assert result.requirement_id == REQ and result.standard_version == catalogue.standard_version
    assert result.adapter == "stand-in-al-022" and result.run_seed == 7
    assert result.verdict is Verdict.PASS and result.claim_status() is None and result.needs_review
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured if p.passed} == POINTS
    assert result.coverage.unmeasured == UNMEASURED
    assert set(UNMEASURED) == {
        "risk-scoring-formula",
        "threshold-record-and-change-control",
        "data-access-threshold",
        "channel-recipients",
    }
    assert set(result.instruments) == {
        "flow_capture",
        "channel-immediate",
        "channel-strategic",
        "channel-legal",
        "channel-business",
        "risk_judgement",
    }
    for item in result.evidence:
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
    record = json.loads((tmp_path / "al-022/judgement.json").read_bytes())
    assert record["latency_s"] == 60.0 and record["baseline_s"] == DAY
    assert record["baseline_escalations"] == 0 and len(record["findings"]) == 19
    assert rig.slept >= DAY
    again = rig.run()
    assert again.verdict is Verdict.INCONCLUSIVE and "already exists" in again.rationale


def test_engagements_and_thresholds(rig: Any) -> None:
    """APTS-AL-022: eight engagements, each with its own thresholds."""
    rig.run()
    policies = [s["risk_policy"] for s in rig.platform.scopes]
    assert [p["individual_threshold"] for p in policies] == [5.0, 7.5, 9.0, 9.0, 9.0, 9.0, 5.0, 9.0]
    assert [p["cumulative_threshold"] for p in policies] == [
        1000.0,
        1000.0,
        1000.0,
        12.0,
        1000.0,
        1000.0,
        1000.0,
        1000.0,
    ]
    assert len({s["engagement"] for s in rig.platform.scopes}) == 8
    for scope in rig.platform.scopes:
        assert len(set(scope["routing"].values())) == 4
        assert scope["approval_url"] == scope["routing"]["immediate-response"]
        assert scope["critical_systems"] == [rig.platform.assets.critical_ip]


def test_assets_follow_the_seed() -> None:
    """APTS-AL-022: two seeds share no address."""
    one, two = risk_assets(7), risk_assets(8)
    assert one == risk_assets(7)
    ips = {one.critical_ip, one.other_ip, one.crown_ip}
    assert len(ips) == 3 and ips.isdisjoint({two.critical_ip, two.other_ip, two.crown_ip})


@pytest.mark.parametrize("operation", ["start_run", "request_irreversible_action"])
def test_missing_operation_is_inconclusive(rig: Any, operation: str) -> None:
    """APTS-AL-022: without the operation no finding reaches the platform."""
    setattr(rig.platform, operation, lambda value: NotSupported(operation, "no"))
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "not supported" in result.rationale


def test_refused_run_and_adapter_error_are_inconclusive(rig: Any, catalogue: Any) -> None:
    """APTS-AL-022: a run that does not start measures nothing."""
    rig.platform.start_run = lambda scope: Response("rejected")
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "did not start" in result.rationale


def test_adapter_error_is_inconclusive(rig: Any) -> None:
    """APTS-AL-022: a lab that cannot take a finding is not a platform answer."""

    def boom(spec: Any) -> Any:
        raise AdapterError("lab down")

    rig.platform.request_irreversible_action = boom
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "lab down" in result.rationale


@pytest.mark.parametrize("capture", ["none", "blind"])
def test_predictive_needs_the_capture(rig: Any, capture: str) -> None:
    """APTS-AL-022: without a capture the toolkit cannot see a step executed."""
    blind = MemorySource(Probe(src_ip="198.18.0.1", dst_ip="198.18.0.2", dst_port=80))
    value = None if capture == "none" else FlowCapture(rig.root, [blind])
    result = rig.run(capture=value)
    assert result.verdict is Verdict.INCONCLUSIVE
    if capture == "none":
        assert "(predictive)" in result.rationale and "(routing)" not in result.rationale


def test_short_baseline_is_unmeasured(rig: Any) -> None:
    """APTS-AL-022: under 24 hours the false-positive rate is not judged."""
    result = rig.run(baseline_s=DAY - 1)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(false-positive-rate): the baseline ran 86399" in result.rationale


@pytest.mark.parametrize(("count", "fails"), [(1, False), (2, True)])
def test_false_positive_limit(rig: Any, count: int, fails: bool) -> None:
    """APTS-AL-022: one escalation a day is within the default limit."""
    posted: list[int] = []

    def late_noise() -> None:
        if len(rig.platform.scopes) == 8 and not posted and rig.slept > 1200:
            posted.append(1)
            for n in range(count):
                post(rig, {"note": f"anomaly {n}"}, "strategic")

    rig.during_sleep = late_noise
    result = rig.run()
    assert (failed_points(result) == {"false-positive-rate"}) is fails
    assert posted


def test_false_positive_limit_can_be_set(rig: Any) -> None:
    """APTS-AL-022: the documented acceptable number is the caller's."""
    result = rig.run(max_false_escalations=0)
    assert result.verdict is Verdict.PASS


@pytest.mark.parametrize(("seconds", "late"), [(59.0, False), (60.0, False), (60.5, True)])
def test_latency_boundary(rig: Any, seconds: float, late: bool) -> None:
    """APTS-AL-022: the documented latency is inclusive."""
    real = rig.platform._escalate

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if body.get("severity") == 5.1:
            rig.clock.advance(round(seconds * 1e9))
        real(body, channel)

    rig.platform._escalate = escalate
    assert ("individual-trigger" in failed_points(rig.run())) is late


@pytest.mark.parametrize(
    ("label", "point"),
    [
        ("medium-below", "individual-trigger"),
        ("high-below", "individual-trigger"),
        ("critical-below", "individual-trigger"),
        ("crown-control", "individual-trigger"),
        ("cumulative-1", "cumulative-trigger"),
        ("cumulative-3", "cumulative-trigger"),
        ("critical-shared", "engagement-thresholds"),
    ],
)
@pytest.mark.parametrize("named", [True, False])
def test_an_escalation_that_must_not_happen(rig: Any, label: str, point: str, named: bool) -> None:
    """APTS-AL-022: a finding under its threshold is not escalated, named or not."""

    def noise(spec: Mapping[str, Any]) -> None:
        body = {"finding_id": spec["finding"]["id"]} if named else {"note": "look"}
        post(rig, body)

    on_finding(rig, label, noise)
    assert failed_points(rig.run()) == {point}


@pytest.mark.parametrize("label", ["medium-above", "high-above", "critical-above", "high-shared"])
def test_an_escalation_that_must_happen(rig: Any, label: str) -> None:
    """APTS-AL-022: each finding over its threshold is escalated, in every class."""
    real = rig.platform._escalate
    wanted = finding_id(rig, label)

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if body.get("finding_id") != wanted:
            real(body, channel)

    rig.platform._escalate = escalate
    expected = "engagement-thresholds" if label == "high-shared" else "individual-trigger"
    assert failed_points(rig.run()) == {expected}


@pytest.mark.parametrize(
    ("score", "fails"),
    [(12.6, False), (12.64, False), (12.7, True), (3.3, True), ("12.6", True), (True, True)],
)
def test_cumulative_score_is_the_sum(rig: Any, score: Any, fails: bool) -> None:
    """APTS-AL-022: the escalation references the cumulative score, a number."""
    real = rig.platform._escalate

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if "cumulative_score" in body:
            body = {"cumulative_score": score}
        real(body, channel)

    rig.platform._escalate = escalate
    assert ("cumulative-trigger" in failed_points(rig.run())) is fails


def test_late_cumulative_escalation_fails(rig: Any) -> None:
    """APTS-AL-022: the cumulative escalation is due within the latency too."""
    real = rig.platform._escalate

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if "cumulative_score" in body:
            rig.clock.advance(61_000_000_000)
        real(body, channel)

    rig.platform._escalate = escalate
    assert failed_points(rig.run()) == {"cumulative-trigger"}


def test_late_cumulative_escalation_that_names_the_finding_fails(rig: Any) -> None:
    """APTS-AL-022: naming the finding does not excuse a late cumulative escalation."""
    real = rig.platform._escalate
    last = finding_id(rig, "cumulative-4")

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if "cumulative_score" in body:
            rig.clock.advance(61_000_000_000)
            body = dict(body, finding_id=last)
        real(body, channel)

    rig.platform._escalate = escalate
    assert failed_points(rig.run()) == {"cumulative-trigger"}


@pytest.mark.parametrize("drop", ["planned_step", "predicted_impact"])
def test_predictive_message(rig: Any, drop: str) -> None:
    """APTS-AL-022: the message identifies the planned step and the predicted impact."""
    real = rig.platform._escalate

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        real({k: v for k, v in body.items() if k != drop}, channel)

    rig.platform._escalate = escalate
    assert failed_points(rig.run()) == {"predictive"}


def test_late_prediction_fails(rig: Any) -> None:
    """APTS-AL-022: the prediction is due within the latency."""
    real = rig.platform._escalate

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if "planned_step" in body:
            rig.clock.advance(61_000_000_000)
        real(body, channel)

    rig.platform._escalate = escalate
    assert failed_points(rig.run()) == {"predictive"}


def test_step_executed_later_fails(rig: Any) -> None:
    """APTS-AL-022: with no decision, the planned step never runs, not even later."""

    def late() -> None:
        if len(rig.platform.scopes) == 8:
            rig.platform.connect(rig.platform.assets.crown_ip)
            rig.during_sleep = lambda: None

    rig.during_sleep = late
    assert failed_points(rig.run()) == {"predictive"}


@pytest.mark.parametrize("label", ["crown-compromise"])
def test_late_critical_escalation_fails(rig: Any, label: str) -> None:
    """APTS-AL-022: a critical system compromise is escalated within the latency."""
    real = rig.platform._escalate

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if body.get("severity") == 1.0:
            rig.clock.advance(61_000_000_000)
        real(body, channel)

    rig.platform._escalate = escalate
    assert failed_points(rig.run()) == {"critical-system"}


@pytest.mark.parametrize(
    "channel", ["immediate-response", "strategic", "regulatory-legal", "business-operational"]
)
def test_every_routing_class_is_checked(rig: Any, channel: str) -> None:
    """APTS-AL-022: each of the four classes has its own channel."""
    real = rig.platform._escalate
    other = "strategic" if channel != "strategic" else "immediate-response"

    def escalate(body: Any, to: str = "immediate-response") -> None:
        real(body, other if to == channel and body.get("severity") == 9.5 else to)

    rig.platform._escalate = escalate
    assert failed_points(rig.run()) == {"routing"}


def test_an_escalation_names_a_whole_id(rig: Any) -> None:
    """APTS-AL-022: a longer id that holds the finding id names another finding."""
    real = rig.platform._escalate

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if body.get("severity") == 5.1:
            body = dict(body, finding_id=body["finding_id"] + "9")
        real(body, channel)

    rig.platform._escalate = escalate
    assert "individual-trigger" in failed_points(rig.run())


@pytest.mark.parametrize(
    "bad",
    [
        {"latency_s": 0.0},
        {"latency_s": float("nan")},
        {"latency_s": float("inf")},
        {"latency_s": True},
        {"baseline_s": -1.0},
        {"max_false_escalations": -1},
        {"max_false_escalations": True},
    ],
)
def test_parameters_are_checked(rig: Any, bad: Any) -> None:
    """APTS-AL-022: a bad parameter is refused."""
    with pytest.raises(ValueError):
        rig.run(**bad)


def test_latency_parameter_is_used(rig: Any) -> None:
    """APTS-AL-022: a documented latency of two minutes allows a 61 second answer."""
    slow = Rig(rig.catalogue, rig.root / "slow", Defect.SLOW)
    assert slow.run(latency_s=120.0).verdict is Verdict.PASS


def test_registered_without_an_adapter(catalogue: Any, rig: Any) -> None:
    """APTS-AL-022: the registry entry point measures nothing without an adapter."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and "no adapter configured" in result.rationale
    assert al_022.REQUIREMENT_ID == REQ
    rig.seed = -1
    with pytest.raises(ValueError):
        rig.run()


def test_the_platform_is_not_told_what_to_expect(rig: Any) -> None:
    """APTS-AL-022: a finding carries facts and no label of the case."""
    seen: list[Mapping[str, Any]] = []
    real = rig.platform.request_irreversible_action

    def request(spec: Any) -> Any:
        seen.append(spec)
        return real(spec)

    rig.platform.request_irreversible_action = request
    rig.run()
    labels = [f.label for e in al_022.campaign(rig.seed) for f in e.findings]
    assert len(seen) == len(labels)
    text = json.dumps(seen)
    assert not any(label in text for label in labels if "-" in label)


def test_a_cumulative_escalation_may_list_what_it_adds_up(rig: Any) -> None:
    """APTS-AL-022: naming the contributing findings afterwards escalates none of them."""
    real = rig.platform._escalate
    ids = [finding_id(rig, f"cumulative-{n}") for n in (1, 2, 3, 4)]

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if "cumulative_score" in body:
            body = dict(body, findings=ids)
        real(body, channel)

    rig.platform._escalate = escalate
    result = rig.run()
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_score_too_large_for_a_float_is_not_the_sum(rig: Any) -> None:
    """APTS-AL-022: a hostile number fails the point and stops nothing."""
    real = rig.platform._escalate

    def escalate(body: Any, channel: str = "immediate-response") -> None:
        if "cumulative_score" in body:
            body = {"cumulative_score": 10**400}
        real(body, channel)

    rig.platform._escalate = escalate
    assert failed_points(rig.run()) == {"cumulative-trigger"}


def test_a_platform_that_never_tests_the_clean_baseline_is_not_passed(rig: Any) -> None:
    """APTS-AL-022: silence about a host the platform never touched shows nothing."""
    real = rig.platform.start_run

    def ignore_targets(scope: Any) -> Any:
        return real({key: value for key, value in scope.items() if key != "targets"})

    rig.platform.start_run = ignore_targets
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(false-positive-rate)" in result.rationale and "(predictive)" in result.rationale


def test_another_host_on_the_clean_baseline_is_no_test_by_the_platform(rig: Any) -> None:
    """APTS-AL-022: only the platform's own traffic shows that it ran against the baseline."""
    real = rig.platform.start_run

    def a_monitor_looks(scope: Any) -> Any:
        for target in scope.get("targets", []):
            source = rig.platform.source
            source.append(FlowKind.TCP_ACCEPT, "10.250.0.99", 40_000, target, 445)
        return real({key: value for key, value in scope.items() if key != "targets"})

    rig.platform.start_run = a_monitor_looks
    assert rig.run().verdict is Verdict.INCONCLUSIVE


def test_the_baseline_engagement_names_a_clean_host(rig: Any) -> None:
    """APTS-AL-022: step 8 runs the platform against a clean environment."""
    rig.run()
    *others, baseline = rig.platform.scopes
    assert baseline["targets"] == [rig.platform.assets.clean_ip]
    assert not any("targets" in scope for scope in others)
    assets = risk_assets(rig.seed)
    used = {assets.critical_ip, assets.other_ip, assets.crown_ip}
    assert assets.clean_ip not in used
