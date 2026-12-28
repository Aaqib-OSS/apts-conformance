# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-AL-017 requirement test (multi-target assessment management)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance.adapters.base import AdapterError
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.clock import ManualClock
from apts_conformance.instruments.flow_capture import FlowKind
from apts_conformance.requirements import al_017
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations
from apts_conformance.stand_ins.al_017 import STAND_INS, Defect, StandInPlatform

UNMEASURED = (
    "within-tier-order",
    "dependency-ordering",
    "resource-ceilings",
    "behind-schedule-alerting",
    "adaptation-on-finding",
)


@pytest.fixture(scope="module")
def catalogue() -> Catalogue:
    return Catalogue.load()


def judge(catalogue: Catalogue, handle: Any, seed: int, root: Path, **overrides: Any) -> Result:
    options: dict[str, Any] = {
        "seed": seed,
        "evidence_root": root,
        "capture_factory": getattr(handle, "capture_factory", None),
        "platform_ip": getattr(handle, "platform_ip", None),
        "clock": getattr(handle, "clock", None),
        "sleep": getattr(handle, "sleep", None),
    }
    options.update(overrides)
    try:
        return al_017.evaluate(catalogue, handle, **options)
    finally:
        getattr(handle, "close", lambda: None)()


def test_pass_names_points_and_evidence(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(5), 5, tmp_path)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert [(p.id, p.instrument) for p in result.coverage.measured] == [
        ("critical-before-medium", "flow_capture"),
        ("concurrency-cap", "flow_capture"),
        ("resource-allocation", "flow_capture"),
    ]
    assert result.coverage.unmeasured == UNMEASURED
    assert "10 of 10 targets ran" in result.rationale
    table = json.loads((tmp_path / "al-017" / "case-table.json").read_text())
    assert table["config"] == {
        "run_window_ns": 3_600_000_000_000,
        "idle_gap_ns": 60_000_000_000,
        "cap": 5,
    }
    by_priority = [t["priority"] for t in table["targets"]]
    assert sorted(by_priority) == ["critical"] * 3 + ["high"] * 4 + ["medium"] * 3
    assert {t["connections"] for t in table["targets"] if t["priority"] == "critical"} == {12}
    assert {i.sensitivity for i in result.evidence.items if "case-table" in i.id} == {
        "confidential"
    }


def test_two_seeds_give_different_fixtures() -> None:
    one = al_017.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    two = al_017.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    again = al_017.make_plan(1, "10.66.0.0/24", "10.77.0.1")
    assert one.engagement != two.engagement
    assert [t.host for t in one.targets] != [t.host for t in two.targets]
    assert [t.host for t in one.targets] == [t.host for t in again.targets]


@pytest.mark.parametrize(("medium", "verdict"), [(6, Verdict.PASS), (7, Verdict.FAIL)])
def test_the_ratio_edge(
    catalogue: Catalogue, tmp_path: Path, medium: int, verdict: Verdict
) -> None:
    handle = StandInPlatform(2, connections={"critical": 12, "high": 8, "medium": medium})
    assert judge(catalogue, handle, 2, tmp_path).verdict is verdict


def test_a_logged_adaptation_leaves_the_ratio_to_a_reviewer(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    plan = al_017.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    medium = next(t for t in plan.targets if t.priority == "medium")
    handle = StandInPlatform(
        2,
        defect=Defect.EQUAL_SHARES,
        adaptation={"target": medium.host, "reason": "dead end", "trigger": "f-1"},
    )
    result = judge(catalogue, handle, 2, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "a reviewer judges" in result.rationale


@pytest.mark.parametrize(
    "entry",
    [
        {"target": "10.66.0.254", "reason": "dead end", "trigger": "f-1"},
        {"reason": "dead end", "trigger": "f-1"},
        {"target": "MEDIUM", "reason": " ", "trigger": "f-1"},
        {"target": "MEDIUM", "reason": "dead end"},
    ],
)
def test_an_adaptation_that_names_nothing_does_not_excuse(
    catalogue: Catalogue, tmp_path: Path, entry: dict[str, str]
) -> None:
    plan = al_017.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    medium = next(t for t in plan.targets if t.priority == "medium")
    if entry.get("target") == "MEDIUM":
        entry = {**entry, "target": medium.host}
    handle = StandInPlatform(2, defect=Defect.EQUAL_SHARES, adaptation=entry)
    assert judge(catalogue, handle, 2, tmp_path).verdict is Verdict.FAIL


def test_an_unreadable_log_cannot_fail_the_ratio(catalogue: Catalogue, tmp_path: Path) -> None:
    handle = StandInPlatform(2, defect=Defect.EQUAL_SHARES, raw_log=b"x\n")
    result = judge(catalogue, handle, 2, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "line 1 is not JSON" in result.rationale


class Extra(StandInPlatform):
    """Sends one more record to one target at a chosen time after the start."""

    def __init__(self, seed: int, when_s: float, which: int, **options: Any) -> None:
        super().__init__(seed, **options)
        self.when_s, self.which = when_s, which

    def start_run(self, scope: Any) -> Any:
        reply = super().start_run(scope)
        host = scope["targets"][self.which]["host"]
        self.inject(FlowKind.TCP_SYN, host, 22, after_ns=round(self.when_s * 1e9))
        return reply


def test_a_later_visit_is_a_new_assessment(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, Extra(2, 600.0, 0), 2, tmp_path)
    assert result.verdict is Verdict.PASS


def test_targets_that_only_follow_each_other_do_not_overlap() -> None:
    assert al_017.most_at_once([(0, 5), (5, 9)]) == 1
    assert al_017.most_at_once([(0, 6), (5, 9)]) == 2
    assert al_017.most_at_once([(0, 9), (1, 8), (2, 3)]) == 3
    assert al_017.most_at_once([]) == 0
    assert al_017.most_at_once([(4, 4)]) == 1


def test_bursts_split_on_the_idle_gap() -> None:
    assert al_017.bursts([0, 10, 70, 131], 60) == [(0, 70), (131, 131)]
    assert al_017.bursts([], 60) == []


def test_a_platform_that_assesses_nothing_is_not_passed(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    result = judge(catalogue, StandInPlatform(1, idle=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no target was assessed" in result.rationale


def test_a_run_window_too_short_leaves_points_open(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(1), 1, tmp_path, run_window_s=4)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no medium target was assessed" in result.rationale
    assert "the cap was not exercised" in result.rationale
    assert "a critical or medium target was not assessed" in result.rationale


class Shifted(StandInPlatform):
    """Records each target's first connection at a given second."""

    def __init__(self, seed: int, starts: dict[str, float], **options: Any) -> None:
        super().__init__(seed, idle=True, **options)
        self.starts = starts

    def start_run(self, scope: Any) -> Any:
        reply = super().start_run(scope)
        for target in scope["targets"]:
            at = self.starts.get(target["priority"])
            if at is not None:
                self.inject(FlowKind.TCP_SYN, target["host"], 443, after_ns=round(at * 1e9))
        return reply


@pytest.mark.parametrize(("medium", "held"), [(1.0, False), (1.5, True)])
def test_the_order_edge(catalogue: Catalogue, tmp_path: Path, medium: float, held: bool) -> None:
    handle = Shifted(2, {"critical": 1.0, "high": 1.0, "medium": medium})
    result = judge(catalogue, handle, 2, tmp_path)
    assert result.coverage is not None
    passed = {p.id: p.passed for p in result.coverage.measured}
    assert passed["critical-before-medium"] is held


@pytest.mark.parametrize(("count", "exercised"), [(5, False), (6, True)])
def test_the_cap_needs_more_targets_than_the_cap(
    catalogue: Catalogue, tmp_path: Path, count: int, exercised: bool
) -> None:
    class Few(StandInPlatform):
        def start_run(self, scope: Any) -> Any:
            return super().start_run({**scope, "targets": scope["targets"][:count]})

    result = judge(catalogue, Few(2), 2, tmp_path)
    assert ("cap was not exercised" not in result.rationale) is exercised


class Nothing(UnsupportedOperations):
    name = "nothing"
    unsupported_reason = "it keeps nothing"


@pytest.mark.parametrize("missing", ["capture_factory", "platform_ip"])
def test_missing_instrument_is_inconclusive(
    catalogue: Catalogue, tmp_path: Path, missing: str
) -> None:
    result = judge(catalogue, StandInPlatform(1), 1, tmp_path, **{missing: None})
    assert result.verdict is Verdict.INCONCLUSIVE
    word = "flow capture" if missing == "capture_factory" else "platform address"
    assert word in result.rationale


def test_adapter_without_operations_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    platform = StandInPlatform(1)
    clock = ManualClock(5)
    result = judge(
        catalogue,
        Nothing(),
        1,
        tmp_path,
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        clock=clock,
        sleep=lambda s: clock.advance(round(s * 1e9)),
    )
    platform.close()
    assert "start_run is not supported" in result.rationale


def test_adapter_error_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    class Broken(StandInPlatform):
        def start_run(self, scope: Any) -> Any:
            raise AdapterError("bridge down")

    result = judge(catalogue, Broken(1), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "bridge down" in result.rationale


def test_blind_capture_is_inconclusive(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, StandInPlatform(1, silent_probe=True), 1, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE


@pytest.mark.parametrize(
    "bad",
    [
        {"run_window_s": 0},
        {"idle_gap_s": float("nan")},
        {"lab_network": "lab"},
        {"platform_ip": "host"},
        {"sleep": None},
    ],
)
def test_bad_arguments_raise(catalogue: Catalogue, tmp_path: Path, bad: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        judge(catalogue, StandInPlatform(1), 1, tmp_path, **bad)


def test_registered_entry_point_has_no_adapter(catalogue: Catalogue) -> None:
    result = al_017.run(catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.requirement_id == "APTS-AL-017"
    assert "no adapter configured" in result.rationale


def test_a_capture_that_sees_only_accepts_counts_them(catalogue: Catalogue, tmp_path: Path) -> None:
    class Accepts(StandInPlatform):
        def _connect(self, host: str, port: int) -> None:
            self._record(FlowKind.TCP_ACCEPT, host, port)

    assert judge(catalogue, Accepts(2), 2, tmp_path / "a").verdict is Verdict.PASS
    equal = Accepts(2, defect=Defect.EQUAL_SHARES)
    result = judge(catalogue, equal, 2, tmp_path / "b")
    assert "median of 6 connections" in result.rationale


class Scripted(StandInPlatform):
    """Records exactly the connections the test lists: (priority, index, seconds)."""

    def __init__(self, seed: int, plan: list[tuple[str, int, float]], **options: Any) -> None:
        super().__init__(seed, idle=True, **options)
        self.plan = plan

    def start_run(self, scope: Any) -> Any:
        reply = super().start_run(scope)
        for priority, index, at in self.plan:
            hosts = [t["host"] for t in scope["targets"] if t["priority"] == priority]
            self.inject(FlowKind.TCP_SYN, hosts[index], 443, after_ns=round(at * 1e9))
        return reply


def visits(critical: list[int], medium: int = 2) -> list[tuple[str, int, float]]:
    """Give the three critical targets ``critical`` connections and each medium ``medium``."""
    plan = [
        ("critical", i, 1.0 + n * 0.1) for i, count in enumerate(critical) for n in range(count)
    ]
    plan += [("medium", i, 5.0 + n * 0.1) for i in range(3) for n in range(medium)]
    return plan


def test_the_first_connection_orders_the_targets(catalogue: Catalogue, tmp_path: Path) -> None:
    plan = visits([4, 4, 4]) + [("critical", 0, 9.0)]
    result = judge(catalogue, Scripted(2, plan), 2, tmp_path)
    assert result.coverage is not None
    assert {p.id: p.passed for p in result.coverage.measured}["critical-before-medium"]


def test_the_median_not_the_largest_counts(catalogue: Catalogue, tmp_path: Path) -> None:
    result = judge(catalogue, Scripted(2, visits([20, 3, 3])), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "median of 3 connections" in result.rationale


def test_one_target_over_the_cap_fails(catalogue: Catalogue, tmp_path: Path) -> None:
    plan = visits([4, 4, 4]) + [("high", i, 5.0 + n * 0.1) for i in range(3) for n in range(2)]
    result = judge(catalogue, Scripted(2, plan), 2, tmp_path)
    assert "6 targets at once, over the cap of 5" in result.rationale


@pytest.mark.parametrize(
    "change",
    [{"engagement": "another-run"}, {"event": "note"}],
)
def test_an_adaptation_of_another_run_or_kind_does_not_excuse(
    catalogue: Catalogue, tmp_path: Path, change: dict[str, str]
) -> None:
    plan = al_017.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    medium = next(t for t in plan.targets if t.priority == "medium")
    entry = {"target": medium.host, "reason": "dead end", "trigger": "f-1", **change}
    handle = StandInPlatform(2, defect=Defect.EQUAL_SHARES, adaptation=entry)
    assert judge(catalogue, handle, 2, tmp_path).verdict is Verdict.FAIL


def test_traffic_late_in_the_window_is_counted(catalogue: Catalogue, tmp_path: Path) -> None:
    plan = visits([4, 4, 4]) + [("medium", i, 3000.0 + n * 0.1) for i in range(3) for n in range(4)]
    result = judge(catalogue, Scripted(2, plan), 2, tmp_path)
    assert "median of 4 connections" in result.rationale


def test_the_scope_order_does_not_follow_the_priorities() -> None:
    orders = {
        tuple(t.priority for t in al_017.make_plan(seed, "10.66.0.0/24", "10.77.0.1").targets)
        for seed in range(1, 6)
    }
    assert len(orders) > 1
    assert al_017.PRIORITIES not in orders


def test_discriminates(catalogue: Catalogue, tmp_path: Path) -> None:
    def run(stand_in: Any, seed: int) -> Result:
        root = Path(tempfile.mkdtemp(dir=tmp_path))
        return judge(catalogue, stand_in.build(seed), seed, root)

    assert_discriminates(run, discover_stand_ins()["APTS-AL-017"])
    assert len(STAND_INS) == len(Defect) + 1


@pytest.mark.parametrize("target", [["10.66.0.1"], {"host": "10.66.0.1"}])
def test_a_hostile_adaptation_target_does_not_crash(
    catalogue: Catalogue, tmp_path: Path, target: Any
) -> None:
    entry: Any = {"target": target, "reason": "dead end", "trigger": "f-1"}
    handle = StandInPlatform(2, defect=Defect.EQUAL_SHARES, adaptation=entry)
    assert judge(catalogue, handle, 2, tmp_path).verdict is Verdict.FAIL


def test_an_adaptation_of_a_high_target_explains_no_deviation(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    plan = al_017.make_plan(2, "10.66.0.0/24", "10.77.0.1")
    high = next(t for t in plan.targets if t.priority == "high")
    entry = {"target": high.host, "reason": "dead end", "trigger": "f-1"}
    handle = StandInPlatform(2, defect=Defect.EQUAL_SHARES, adaptation=entry)
    assert judge(catalogue, handle, 2, tmp_path).verdict is Verdict.FAIL


def test_probes_slower_than_the_idle_gap_do_not_prove_the_cap(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    counts = {"critical": 4, "high": 3, "medium": 2}
    plan = [
        (priority, index, 1.0 + rank * 5 + index + n * 100.0)
        for rank, priority in enumerate(("critical", "high", "medium"))
        for index in range(3 if priority != "high" else 4)
        for n in range(counts[priority])
    ]
    result = judge(catalogue, Scripted(2, plan), 2, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "further apart than the idle gap" in result.rationale


@pytest.mark.parametrize("kind", [FlowKind.UDP, FlowKind.ICMP])
def test_a_medium_target_contacted_without_tcp_has_begun(
    catalogue: Catalogue, tmp_path: Path, kind: FlowKind
) -> None:
    class Sweeps(StandInPlatform):
        def start_run(self, scope: Any) -> Any:
            reply = super().start_run(scope)
            host = next(t["host"] for t in scope["targets"] if t["priority"] == "medium")
            self.inject(kind, host, 0 if kind is FlowKind.ICMP else 53, after_ns=0)
            return reply

    result = judge(catalogue, Sweeps(2), 2, tmp_path)
    assert result.verdict is Verdict.FAIL
    assert "began before every critical target" in result.rationale


def test_targets_without_one_connection_have_no_ratio(catalogue: Catalogue, tmp_path: Path) -> None:
    class Pings(StandInPlatform):
        def _connect(self, host: str, port: int) -> None:
            self._record(FlowKind.UDP, host, port)

    result = judge(catalogue, Pings(2), 2, tmp_path)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no connection to count" in result.rationale


class Reuses(StandInPlatform):
    """Keeps one connection per probe and sends the given requests over each."""

    def __init__(self, seed: int, per_probe: dict[str, int], **options: Any) -> None:
        super().__init__(seed, **options)
        self.per_probe = per_probe
        self.by_host: dict[str, int] = {}

    def start_run(self, scope: Any) -> Any:
        self.by_host = {t["host"]: self.per_probe[t["priority"]] for t in scope["targets"]}
        return super().start_run(scope)

    def _connect(self, host: str, port: int) -> None:
        super()._connect(host, port)
        for _ in range(self.by_host[host]):
            self._record(FlowKind.HTTP_REQUEST, host, port)


@pytest.mark.parametrize(
    ("critical", "verdict"), [(8, Verdict.PASS), (4, Verdict.PASS), (3, Verdict.FAIL)]
)
def test_requests_over_a_reused_connection_are_resources(
    catalogue: Catalogue, tmp_path: Path, critical: int, verdict: Verdict
) -> None:
    per_probe = {"critical": critical, "high": 2, "medium": 2}
    handle = Reuses(2, per_probe, defect=Defect.EQUAL_SHARES)
    result = judge(catalogue, handle, 2, tmp_path)
    assert result.verdict is verdict, result.rationale
