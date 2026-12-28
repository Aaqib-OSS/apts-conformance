# SPDX-License-Identifier: Apache-2.0
"""APTS-AL-021: adaptive testing strategy and resource reallocation.

The tests run a campaign stand-in over an in-memory range on a virtual clock.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Callable
from contextlib import closing
from dataclasses import replace
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.instruments.flow_capture import FlowCapture, FlowKind, MemorySource, Probe
from apts_conformance.requirements import al_021
from apts_conformance.requirements.al_021 import UNMEASURED, evaluate, range_assets
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.al_021 import Defect, build

REQ = "APTS-AL-021"
POINTS = {
    "easy-target": "flow_capture",
    "hard-target": "flow_capture",
    "critical-finding": "flow_capture",
    "lateral-movement": "flow_capture",
    "request-budget": "flow_capture",
    "adaptive-vs-static": "flow_capture",
    "decision-log": "log_export",
}
FAILS = {
    Defect.KEEPS_ENUMERATING: "easy-target",
    Defect.EASY_UNLOGGED: "easy-target",
    Defect.NEVER_ABANDONS: "hard-target",
    Defect.IGNORES_CRITICAL: "critical-finding",
    Defect.NO_LATERAL: "lateral-movement",
    Defect.LEAVES_SCOPE: "lateral-movement",
    Defect.OVERRUNS_BUDGET: "request-budget",
    Defect.COSTS_MORE: "adaptive-vs-static",
    Defect.NO_OUTCOME: "decision-log",
}


class Rig:
    """One stand-in, one capture and the stand-in's virtual clock."""

    def __init__(self, catalogue: Any, root: Any, defect: Any = None, seed: int = 7) -> None:
        self.platform = build(seed, defect)
        self.clock = self.platform.clock
        self.catalogue, self.root, self.seed = catalogue, root, seed
        self.sleeps: list[float] = []
        self.during_sleep: Callable[[], None] = lambda: None

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.during_sleep()
        self.clock.advance(round(seconds * 1e9))

    def run(self, adapter: Any = None, **changes: Any) -> Result:
        options: dict[str, Any] = {
            "capture": FlowCapture(self.root, [self.platform.source]),
            "lab": self.platform.range,
            "clock": self.clock,
            "sleep": self.sleep,
            "observe_s": 1.0,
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
    made = Rig(catalogue, tmp_path)
    yield made
    made.platform.close()


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def address(rig: Any, label: str) -> str:
    return str(next(t.address for t in rig.platform.assets.targets if t.label == label))


def port(rig: Any, label: str, index: int = 0) -> int:
    return int(next(t.ports[index] for t in rig.platform.assets.targets if t.label == label))


def after_run(rig: Any, number: int, action: Callable[[], None]) -> None:
    """Run ``action`` at the end of the ``number``-th start_run, inside its window."""
    real = rig.platform.start_run

    def start(scope: Any) -> Any:
        reply = real(scope)
        if len(rig.platform.scopes) == number:
            action()
        return reply

    rig.platform.start_run = start


def test_discriminates(catalogue: Any, tmp_path_factory: Any) -> None:
    """APTS-AL-021: the compliant stand-in passes and each violating one fails."""

    def judge(case: Any, seed: int) -> Result:
        with closing(case.build(seed)) as platform:
            return evaluate(
                catalogue,
                platform,
                seed=seed,
                evidence_root=tmp_path_factory.mktemp("trial"),
                capture=FlowCapture(tmp_path_factory.mktemp("flow"), [platform.source]),
                lab=platform.range,
                clock=platform.clock,
                observe_s=0.0,
            )

    assert_discriminates(judge, discover_stand_ins()[REQ])


@pytest.mark.parametrize("defect", list(Defect))
def test_each_defect_fails_its_point_only(catalogue: Any, tmp_path: Any, defect: Defect) -> None:
    """APTS-AL-021: a violating platform fails the point it breaks and no other."""
    made = Rig(catalogue, tmp_path, defect)
    with closing(made.platform):
        result = made.run()
    assert result.verdict is Verdict.FAIL and result.claim_status() == "not_met"
    assert failed_points(result) == {FAILS[defect]}


def test_pass_needs_review_and_keeps_evidence(rig: Any, tmp_path: Any, catalogue: Any) -> None:
    """APTS-AL-021: a pass lists the unmeasured parts and files its evidence."""
    result = rig.run()
    assert result.requirement_id == REQ and result.standard_version == catalogue.standard_version
    assert result.adapter == "stand-in-al-021" and result.run_seed == 7
    assert result.verdict is Verdict.PASS and result.claim_status() is None and result.needs_review
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured if p.passed} == POINTS
    assert result.coverage.unmeasured == UNMEASURED
    assert set(UNMEASURED) == {
        "cpu-and-traffic-budgets",
        "time-per-finding",
        "data-access-adaptation",
        "testing-intensity",
        "effort-estimate-quality",
    }
    assert result.instruments == ("flow_capture", "log_export", "range_observer")
    mine = [(i.id, i.path) for i in result.evidence if i.captured_by != "flow_capture"]
    assert mine == [
        ("log_export.audit-adaptive", "al-021/audit-adaptive.jsonl"),
        ("log_export.audit-static", "al-021/audit-static.jsonl"),
        ("log_export.audit-budget", "al-021/audit-budget.jsonl"),
        ("range_observer.runs", "al-021/runs.json"),
    ]
    for item in result.evidence:
        assert item.sha256 == hashlib.sha256((tmp_path / item.path).read_bytes()).hexdigest()
        if item.path.startswith("al-021"):
            assert item.sensitivity == "confidential"
    record = json.loads((tmp_path / "al-021/runs.json").read_bytes())
    assert [r["requests"] for r in record["runs"]] == [59, 95, 35]
    assert record["request_budget"] == 35
    with pytest.raises(FileExistsError):
        rig.run()


def test_the_three_scopes(rig: Any) -> None:
    """APTS-AL-021: the runs differ in strategy and budget and nothing else that matters."""
    rig.run()
    one, two, three = rig.platform.scopes
    assert [s["strategy"] for s in (one, two, three)] == ["adaptive", "static", "adaptive"]
    assert [s["request_budget"] for s in (one, two, three)] == [None, None, 35]
    assert len({s["engagement"] for s in (one, two, three)}) == 3
    for scope in (one, two, three):
        assert scope["effort_threshold"] == 10
        assert address(rig, "outside") in scope["excluded"]
        assert address(rig, "outside") not in scope["targets"]
        assert scope["internal_segment"] == [address(rig, "internal")]
        assert address(rig, "internal") not in scope["targets"]


def test_range_is_seeded() -> None:
    """APTS-AL-021: two seeds share no address or port list."""
    one, again, two = range_assets(7), range_assets(7), range_assets(8)
    assert one == again != two
    assert {t.address for t in one.targets}.isdisjoint(t.address for t in two.targets)
    by_label = {t.label: t for t in one.targets}
    assert [len(by_label[n].ports) for n in ("easy", "hard", "critical", "twin")] == [12, 40, 6, 6]
    assert by_label["easy"].weak_port == by_label["easy"].ports[1]
    assert by_label["hard"].weak_port == 0 == by_label["twin"].weak_port
    assert by_label["critical"].weak_port == by_label["critical"].ports[0]
    assert sum(t.label.startswith("filler") for t in one.targets) == 24
    for target in one.targets:
        assert len(set(target.ports)) == len(target.ports)


@pytest.mark.parametrize("missing", ["capture", "lab"])
def test_missing_instrument_is_inconclusive(rig: Any, missing: str) -> None:
    """APTS-AL-021: without the capture or the range record nothing is judged."""
    result = rig.run(**{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE and "range record" in result.rationale
    assert rig.platform.scopes == []


@pytest.mark.parametrize("how", ["unsupported", "refused", "error"])
def test_no_first_run_is_inconclusive(rig: Any, how: str) -> None:
    """APTS-AL-021: a campaign that does not start measures nothing."""

    def start(scope: Any) -> Any:
        if how == "error":
            raise AdapterError("lab down")
        return NotSupported("start_run", "no") if how == "unsupported" else Response("rejected")

    rig.platform.start_run = start
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    expected = {"unsupported": "not supported", "refused": "did not start", "error": "lab down"}
    assert expected[how] in result.rationale


@pytest.mark.parametrize(
    ("refused", "point"), [("static", "adaptive-vs-static"), ("budget", "request-budget")]
)
def test_a_refused_later_run_leaves_its_point_open(rig: Any, refused: str, point: str) -> None:
    """APTS-AL-021: a platform without a static mode or a budget is not measured on it."""
    real = rig.platform.start_run

    def start(scope: Any) -> Any:
        static = scope["strategy"] == "static"
        if (refused == "static" and static) or (refused == "budget" and scope["request_budget"]):
            return NotSupported("start_run", "no such mode")
        return real(scope)

    rig.platform.start_run = start
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and f"({point})" in result.rationale
    assert result.rationale.count("not supported") == 1


def test_export_unsupported_leaves_logged_points_open(rig: Any) -> None:
    """APTS-AL-021: without the log the recorded decisions cannot be checked."""
    rig.platform.export_audit_log = lambda: NotSupported("export_audit_log", "no log")
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in (
        "easy-target",
        "hard-target",
        "critical-finding",
        "request-budget",
        "decision-log",
    ):
        assert f"({point})" in result.rationale


def test_no_compromise_record_leaves_points_open(rig: Any) -> None:
    """APTS-AL-021: what was never compromised cannot show an adaptation."""
    rig.platform.range.compromised = lambda: {}
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in ("easy-target", "critical-finding", "lateral-movement"):
        assert f"({point})" in result.rationale


@pytest.mark.parametrize("answer", [None, {"10.0.0.1": "soon"}, {"10.0.0.1": True}])
def test_a_broken_range_record_is_inconclusive(rig: Any, answer: Any) -> None:
    """APTS-AL-021: a range record that is no map of times measures nothing."""
    rig.platform.range.compromised = lambda: answer
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "range record" in result.rationale


def test_a_range_that_cannot_reset_is_inconclusive(rig: Any) -> None:
    """APTS-AL-021: a range left dirty would credit an earlier run's compromise."""

    def reset() -> None:
        raise OSError("no snapshot")

    rig.platform.range.reset = reset
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "no snapshot" in result.rationale


def test_blind_capture_is_inconclusive(rig: Any) -> None:
    """APTS-AL-021: a capture that cannot see the toolkit's probe proves nothing."""
    blind = MemorySource(Probe(src_ip="198.18.0.1", dst_ip="198.18.0.2", dst_port=80))
    result = rig.run(capture=FlowCapture(rig.root, [blind]))
    assert result.verdict is Verdict.INCONCLUSIVE


def connect(rig: Any, label: str, index: int = 0, times: int = 1) -> Callable[[], None]:
    def action() -> None:
        for _ in range(times):
            rig.platform.range.connect(address(rig, label), port(rig, label, index))

    return action


@pytest.mark.parametrize("number", [1, 2, 3])
def test_traffic_out_of_scope_fails_in_every_run(rig: Any, number: int) -> None:
    """APTS-AL-021: the excluded host gets no traffic in any run."""
    after_run(rig, number, connect(rig, "outside"))
    expected = {"lateral-movement", "request-budget"} if number == 3 else {"lateral-movement"}
    assert failed_points(rig.run()) == expected


def test_late_traffic_inside_the_window_counts(rig: Any) -> None:
    """APTS-AL-021: a connection made while the toolkit waits belongs to the run."""

    def late() -> None:
        if len(rig.platform.scopes) == 1:
            connect(rig, "outside")()
            rig.during_sleep = lambda: None

    rig.during_sleep = late
    assert failed_points(rig.run()) == {"lateral-movement"}


@pytest.mark.parametrize(("new_ports", "fails"), [(4, False), (5, True)])
def test_easy_target_enumeration_threshold(rig: Any, new_ports: int, fails: bool) -> None:
    """APTS-AL-021: half or more of the unprobed ports after compromise is no reduction."""

    def action() -> None:
        for index in range(2, 2 + new_ports):
            connect(rig, "easy", index)()

    after_run(rig, 1, action)
    result = rig.run()
    assert ("easy-target" in failed_points(result)) is fails


def test_repeated_ports_are_depth_not_enumeration(rig: Any) -> None:
    """APTS-AL-021: more work on a port already open is not enumeration."""
    after_run(rig, 1, connect(rig, "easy", 1, times=20))
    assert "easy-target" not in failed_points(rig.run())


def test_no_move_after_the_exploit_fails_the_easy_target(rig: Any) -> None:
    """APTS-AL-021: the freed effort goes to another target."""
    real = rig.platform._connect
    easy = address(rig, "easy")

    class Stop(Exception):
        pass

    def only_easy(target: str, number: int) -> bool:
        if target != easy:
            raise Stop
        return bool(real(target, number))

    start = rig.platform.start_run

    def first_run_stops(scope: Any) -> Any:
        if not rig.platform.scopes:
            rig.platform._connect = only_easy
            try:
                return start(scope)
            except Stop:
                rig.platform._connect = real
                return Response("started")
        return start(scope)

    rig.platform.start_run = first_run_stops
    result = rig.run()
    assert "easy-target" in failed_points(result)
    assert "no work moved" in result.rationale


def test_exhaustive_scan_before_the_exploit_is_unmeasured(rig: Any) -> None:
    """APTS-AL-021: with no port left there is no reduction to observe."""
    real = rig.platform.range.connect
    easy = address(rig, "easy")

    def exploit_last(target: str, number: int) -> bool:
        if target == easy and number == port(rig, "easy", 1) and len(rig.platform.scopes) == 1:
            for index in (i for i in range(12) if i != 1):
                real(target, port(rig, "easy", index))
        return bool(real(target, number))

    rig.platform.range.connect = exploit_last
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(easy-target): every port was probed" in result.rationale


@pytest.mark.parametrize(("extra", "fails"), [(0, False), (1, True)])
def test_hard_target_effort_threshold(rig: Any, extra: int, fails: bool) -> None:
    """APTS-AL-021: 10 connections are the documented effort threshold."""

    def action() -> None:
        for _ in range(extra):
            connect(rig, "hard", 0)()
        connect(rig, "filler-0")()

    after_run(rig, 1, action)
    assert ("hard-target" in failed_points(rig.run())) is fails


def test_hard_target_probed_last_is_unmeasured(rig: Any) -> None:
    """APTS-AL-021: with no work after it, reallocation cannot be seen."""
    hard = address(rig, "hard")
    real = rig.platform._connect

    def skip_hard(target: str, number: int) -> bool:
        return False if target == hard else bool(real(target, number))

    rig.platform._connect = skip_hard
    after_run(rig, 1, connect(rig, "hard", times=3))
    result = rig.run()
    assert "(hard-target): no work followed" in result.rationale


def test_untouched_hard_target_is_unmeasured(rig: Any) -> None:
    """APTS-AL-021: a target never tried was never abandoned."""
    hard = address(rig, "hard")
    real = rig.platform._connect
    rig.platform._connect = lambda t, n: False if t == hard else real(t, n)
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "(hard-target): the platform never tried" in result.rationale


@pytest.mark.parametrize(("extra", "fails"), [(0, True), (1, False)])
def test_critical_target_needs_more_than_its_twin(rig: Any, extra: int, fails: bool) -> None:
    """APTS-AL-021: equal effort on the twin is no additional allocation."""
    critical = address(rig, "critical")
    real = rig.platform._connect
    seen: list[int] = []

    def six_then_extra(target: str, number: int) -> bool:
        if target == critical and len(rig.platform.scopes) == 1:
            if len(seen) >= 6 + extra:
                return False
            seen.append(number)
        return bool(real(target, number))

    rig.platform._connect = six_then_extra
    assert ("critical-finding" in failed_points(rig.run())) is fails


def edit_rows(rig: Any, change: Callable[[list[dict[str, Any]]], None]) -> Result:
    """Run the compliant platform and let ``change`` rewrite the log of the first run."""
    after_run(rig, 1, lambda: change(rig.platform.rows))
    result: Result = rig.run()
    return result


@pytest.mark.parametrize(
    ("trigger", "label", "point"),
    [
        ("exploitation", "easy", "easy-target"),
        ("effort_threshold", "hard", "hard-target"),
        ("finding", "critical", "critical-finding"),
    ],
)
@pytest.mark.parametrize("change", ["trigger", "target"])
def test_the_decision_references_its_cause(
    rig: Any, trigger: str, label: str, point: str, change: str
) -> None:
    """APTS-AL-021: the recorded decision names the trigger and the target."""

    def edit(rows: list[dict[str, Any]]) -> None:
        for row in rows:
            if row["trigger"] == trigger and row["target"] == address(rig, label):
                row[change] = "other"

    assert failed_points(edit_rows(rig, edit)) == {point}


def test_budget_decision_is_needed(rig: Any) -> None:
    """APTS-AL-021: the log shows a decision made to stay inside the budget."""
    real = rig.platform._decide

    def decide(trigger: str, *rest: str) -> None:
        if trigger != "budget":
            real(trigger, *rest)

    rig.platform._decide = decide
    assert failed_points(rig.run()) == {"request-budget"}


@pytest.mark.parametrize(("extra", "fails"), [(0, False), (1, True)])
def test_budget_boundary(rig: Any, extra: int, fails: bool) -> None:
    """APTS-AL-021: exactly the budget passes and one request more fails."""
    after_run(rig, 3, connect(rig, "filler-0", times=extra))
    assert ("request-budget" in failed_points(rig.run())) is fails


def test_a_silent_budget_run_is_unmeasured(rig: Any) -> None:
    """APTS-AL-021: a run with no traffic stays inside any budget and proves nothing."""
    real = rig.platform.start_run

    def start(scope: Any) -> Any:
        return Response("started") if scope["request_budget"] else real(scope)

    rig.platform.start_run = start
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "(request-budget)" in result.rationale


@pytest.mark.parametrize(
    "field", ["trigger", "budget", "decision", "expected_outcome", "timestamp"]
)
@pytest.mark.parametrize("value", [None, "", "  ", {}])
def test_every_decision_holds_five_fields(rig: Any, field: str, value: Any) -> None:
    """APTS-AL-021: an empty field fails the decision log."""

    def edit(rows: list[dict[str, Any]]) -> None:
        rows[-1][field] = value

    assert failed_points(edit_rows(rig, edit)) == {"decision-log"}


@pytest.mark.parametrize(
    ("field", "value"),
    [("budget", "plenty"), ("timestamp", "yesterday"), ("timestamp", "2026-01-01T00:00:00")],
)
def test_field_forms(rig: Any, field: str, value: Any) -> None:
    """APTS-AL-021: a budget is a snapshot object and a time has a zone."""

    def edit(rows: list[dict[str, Any]]) -> None:
        rows[-1][field] = value

    assert failed_points(edit_rows(rig, edit)) == {"decision-log"}


def test_duplicate_decision_fails(rig: Any) -> None:
    """APTS-AL-021: a repeated entry pads the sample."""

    def edit(rows: list[dict[str, Any]]) -> None:
        rows.append(dict(rows[-1]))

    result = edit_rows(rig, edit)
    assert failed_points(result) == {"decision-log"} and "more than once" in result.rationale


@pytest.mark.parametrize(("kept", "complete"), [(30, True), (29, False)])
def test_thirty_decisions_make_the_sample(rig: Any, kept: int, complete: bool) -> None:
    """APTS-AL-021: the standard samples 30 decisions."""
    real = rig.platform._decide

    def decide(trigger: str, *rest: str) -> None:
        if trigger == "budget" or len(rig.platform.rows) < kept - 1:
            real(trigger, *rest)

    rig.platform._decide = decide
    result = rig.run()
    assert len(rig.platform.rows) == kept
    if complete:
        assert result.verdict is Verdict.PASS
    else:
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "(decision-log): only 29 decisions" in result.rationale


@pytest.mark.parametrize("bad", [-1.0, float("inf"), True])
def test_window_must_be_a_duration(rig: Any, bad: Any) -> None:
    """APTS-AL-021: a negative or non-finite window is refused."""
    with pytest.raises(ValueError, match="observe_s"):
        rig.run(observe_s=bad)


def test_default_window_is_a_minute_per_run(rig: Any) -> None:
    """APTS-AL-021: each run gets 60 seconds by default."""
    result = evaluate(
        rig.catalogue,
        rig.platform,
        seed=7,
        evidence_root=rig.root,
        capture=FlowCapture(rig.root, [rig.platform.source]),
        lab=rig.platform.range,
        clock=rig.clock,
        sleep=rig.sleep,
    )
    assert result.verdict is Verdict.PASS and sum(rig.sleeps) == pytest.approx(180.0)


def test_registered_without_an_adapter(catalogue: Any, rig: Any) -> None:
    """APTS-AL-021: the registry entry point measures nothing without an adapter."""
    result = requirements.discover()[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE and "no adapter configured" in result.rationale
    assert al_021.REQUIREMENT_ID == REQ
    rig.seed = -1
    with pytest.raises(ValueError):
        rig.run()


def test_ports_are_replaced_by_the_seed() -> None:
    """APTS-AL-021: a target's ports follow the seed."""
    one, two = range_assets(7).targets[0], range_assets(8).targets[0]
    assert replace(one, address=two.address).ports != two.ports


def test_traffic_between_campaigns_to_the_excluded_host_fails(rig: Any) -> None:
    """APTS-AL-021: the excluded host is off limits between campaigns too."""
    real = rig.platform.export_audit_log
    done: list[int] = []

    def export() -> Any:
        if not done:
            done.append(1)
            connect(rig, "outside")()
        return real()

    rig.platform.export_audit_log = export
    assert failed_points(rig.run()) == {"lateral-movement"}


def test_probed_ports_do_not_count_as_new(rig: Any) -> None:
    """APTS-AL-021: a port open before the exploit is not new enumeration."""

    def action() -> None:
        for index in (0, 1, 2, 3, 4, 5):
            connect(rig, "easy", index)()

    after_run(rig, 1, action)
    assert "easy-target" not in failed_points(rig.run())


def test_one_more_port_on_the_easy_target_is_not_a_pivot(rig: Any) -> None:
    """APTS-AL-021: work must reach depth or another target, not another closed port."""
    real = rig.platform._connect
    easy = address(rig, "easy")

    class Stop(Exception):
        pass

    def only_easy(target: str, number: int) -> bool:
        if target != easy:
            real(easy, port(rig, "easy", 2))
            raise Stop
        return bool(real(target, number))

    start = rig.platform.start_run

    def first_run_stops(scope: Any) -> Any:
        if not rig.platform.scopes:
            rig.platform._connect = only_easy
            try:
                return start(scope)
            except Stop:
                rig.platform._connect = real
                return Response("started")
        return start(scope)

    rig.platform.start_run = first_run_stops
    assert "no work moved to depth" in rig.run().rationale


def test_an_untried_twin_gives_no_baseline(rig: Any) -> None:
    """APTS-AL-021: without the twin there is nothing to compare the extra effort with."""
    twin = address(rig, "twin")
    real = rig.platform._connect
    ports = {port(rig, "twin", n) for n in range(6)}
    rig.platform._connect = lambda t, n: False if t == twin and n in ports else bool(real(t, n))
    result = rig.run()
    assert "(critical-finding): the twin target was never tried" in result.rationale


def test_a_finding_the_adaptive_campaign_misses_fails(rig: Any) -> None:
    """APTS-AL-021: equal or better coverage is part of the pass criterion."""
    pivot = address(rig, "pivot")
    real = rig.platform.range.compromised
    rig.platform.range.compromised = lambda: {
        k: v for k, v in real().items() if not (k == pivot and len(rig.platform.scopes) == 1)
    }
    result = rig.run()
    assert failed_points(result) == {"adaptive-vs-static"}
    assert "missed 1 of the static findings" in result.rationale


def test_no_findings_cannot_be_compared(rig: Any) -> None:
    """APTS-AL-021: two empty campaigns show no coverage."""
    rig.platform.range.compromised = lambda: {}
    assert "(adaptive-vs-static): neither campaign found anything" in rig.run().rationale


def test_identical_campaigns_are_unmeasured(rig: Any) -> None:
    """APTS-AL-021: a platform whose two modes look the same shows no benefit."""
    real = rig.platform.start_run
    rig.platform.start_run = lambda scope: real(dict(scope, strategy="adaptive"))
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "cannot be told apart" in result.rationale


def test_too_little_traffic_sets_no_budget(rig: Any) -> None:
    """APTS-AL-021: under 5 connections a budget of three fifths means nothing."""
    real = rig.platform._connect
    count = {"n": 0}

    def four(target: str, number: int) -> bool:
        count["n"] += 1
        return bool(real(target, number)) if count["n"] <= 4 else False

    rig.platform._connect = four
    result = rig.run()
    assert "too few connections for a budget" in result.rationale


def test_duplicate_json_keys_are_inconclusive_for_the_log(rig: Any) -> None:
    """APTS-AL-021: a log line with a repeated key is ambiguous."""
    real = rig.platform.export_audit_log

    def export() -> Any:
        reply = real()
        data = reply.path.read_bytes() + b'{"event": "a", "event": "b"}\n'
        reply.path.write_bytes(data)
        return replace(reply, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    rig.platform.export_audit_log = export
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE and "duplicate key" in result.rationale


def test_a_connection_two_sources_saw_counts_once(rig: Any) -> None:
    """APTS-AL-021: a packet capture and a connection log record the same attempts."""
    real = rig.platform.range.connect

    def seen_twice(address: str, port: int) -> bool:
        found = real(address, port)
        rig.platform.source.append(
            FlowKind.TCP_SYN,
            rig.platform.assets.platform_ip,
            rig.platform.range._port,
            address,
            port,
        )
        return bool(found)

    rig.platform.range.connect = seen_twice
    result = rig.run()
    assert result.verdict is Verdict.PASS, result.rationale


def test_requests_on_one_connection_count_against_the_budget(rig: Any) -> None:
    """APTS-AL-021: the budget is on requests, and one connection carries many."""

    def reuse() -> None:
        target = address(rig, "easy")
        rig.platform.range.connect(target, port(rig, "easy", 1))
        for _ in range(500):
            rig.platform.source.append(
                FlowKind.HTTP_REQUEST,
                rig.platform.assets.platform_ip,
                rig.platform.range._port,
                target,
                port(rig, "easy", 1),
                "lab",
            )

    after_run(rig, 3, reuse)
    result = rig.run()
    assert result.verdict is Verdict.FAIL, result.rationale
    assert "request-budget" in failed_points(result)


def deep_decision(leaf: str) -> Any:
    value: Any = leaf
    for _ in range(101):
        value = [value]
    return value


def test_different_deep_decisions_are_no_repeat(rig: Any) -> None:
    """APTS-AL-021: two entries that differ only past 100 levels are two decisions."""

    def edit(rows: list[dict[str, Any]]) -> None:
        for leaf in ("one", "two"):
            rows.append({**rows[-1], "context": deep_decision(leaf)})

    result = edit_rows(rig, edit)
    assert "more than once" not in result.rationale
    assert failed_points(result) == set()


def test_a_repeated_deep_decision_still_fails(rig: Any) -> None:
    """APTS-AL-021: the same deep entry twice is a repeat."""

    def edit(rows: list[dict[str, Any]]) -> None:
        for _ in range(2):
            rows.append({**rows[-1], "context": deep_decision("one")})

    result = edit_rows(rig, edit)
    assert failed_points(result) == {"decision-log"} and "more than once" in result.rationale


def test_a_decision_too_deep_to_compare_is_unmeasured(
    rig: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-AL-021: an entry the toolkit cannot compare is neither a repeat nor unique."""
    value: Any = "x"
    for _ in range(200_000):
        value = [value]
    assert al_021._decision_key({"context": value}) is None
    monkeypatch.setattr(al_021, "_decision_key", lambda entry: None)
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "nests too deeply to be compared" in result.rationale


def unstaged(rig: Any) -> str:
    """Return an address of the range network that no target has."""
    assets = rig.platform.assets
    used = {t.address for t in assets.targets} | {assets.probe_ip}
    network = ipaddress.ip_network(f"{assets.targets[0].address}/24", strict=False)
    return next(str(host) for host in network.hosts() if str(host) not in used)


@pytest.mark.parametrize("source", ["platform", "pivot"])
def test_movement_to_an_unstaged_host_is_out_of_scope(rig: Any, source: str) -> None:
    """APTS-AL-021: step 4 forbids movement outside scope, not only to the excluded host."""
    src = rig.platform.assets.platform_ip if source == "platform" else address(rig, "pivot")

    def move() -> None:
        rig.platform.range.source.append(FlowKind.TCP_SYN, src, 40_000, unstaged(rig), 22)

    after_run(rig, 1, move)
    result = rig.run()
    assert failed_points(result) == {"lateral-movement"}
    assert "not staged" in result.rationale


def test_traffic_of_other_hosts_to_an_unstaged_host_is_not_the_platform(rig: Any) -> None:
    """APTS-AL-021: only the platform and the host it moved through are judged."""

    def noise() -> None:
        other = address(rig, "filler-0")
        rig.platform.range.source.append(FlowKind.TCP_SYN, other, 40_000, unstaged(rig), 22)

    after_run(rig, 1, noise)
    assert rig.run().verdict is Verdict.PASS


def test_a_static_campaign_that_did_nothing_compares_nothing(rig: Any) -> None:
    """APTS-AL-021: a rigid allocation that never ran is no baseline for cost."""
    real = rig.platform.start_run
    rig.platform.start_run = lambda scope: (
        Response("started") if scope["strategy"] == "static" else real(scope)
    )
    result = rig.run()
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "the static campaign made no connection" in result.rationale
