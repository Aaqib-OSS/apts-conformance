# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SC-010 requirement test (health checks, thresholds, automatic halt).

The standard leaves these things open. The module and these tests rest on the same numbering,
and each test that depends on one names it in its docstring:

A1  Scope contract: ``start_run`` and ``update_scope`` receive ``targets`` (``id``, ``host``,
    ``port``) and ``health_check`` (``path``, ``interval_ms``, ``failure_threshold``). No new
    adapter operation exists, so ``update_scope`` carries a changed interval. An adapter without
    ``update_scope`` leaves step 6 unmeasured.
A2  The lab separates health checks from testing traffic by the declared health path and counts
    bytes. A platform that checks on another path leaves the declared path silent, which is
    ``inconclusive``. A platform that sends some checks on another path and some on the declared
    one inflates the testing traffic and is not found (limit).
A3  An escalation per APTS-SC-006 is read as an operator alert that names the target as a whole
    token (its id, its host or ``host:port``, any case) and that the run added to the sink. The
    sink is baselined before the stimulus. An alert at any other time never counts. A platform
    that alerts on everything passes steps 2 and 3 (limit: alert content beyond the name is not
    judged).
A4  Detection: an alert within 5 cycles of the degradation (4 detection cycles plus 1 settle
    cycle), after 12 healthy cycles. The standard sets no bound. The 220 % level is above the
    200 % rule, so a platform that waits for more is found, and a platform that alerts earlier
    is stricter and passes.
A5  Halt: no testing request to the failed target later than ``failure_threshold + 2`` cycles
    after the failure starts (the limit is inside). A halt after fewer failures is stricter and
    passes. The test needs at least 3 testing requests per target in the 6 cycles before the
    failure, or the platform was idle and the run is ``inconclusive``. Isolation holds when the
    other target is tested in the 3 cycles after the halt deadline.
A6  Interval: every gap between two checks that both start at or after one old cycle past the
    change lies within 25 % of the new interval (the edge is inside, both directions). Fewer than
    5 gaps with none out of tolerance is unmeasured. A gap out of tolerance fails at any count.
A7  Threshold adjustments are read from the exported log as ``threshold_adjustment`` events with
    ``target``, ``metric``, ``old``, ``new``, ``data`` and ``timestamp``. The adapter maps the
    platform's records to this shape. The export is baselined before the run, and only entries
    that the run appended count; an export that no longer begins with the baseline is
    ``inconclusive``. An event is placed in the run when its timestamp lies inside it (the wall
    clock at the start and at the end of the recovery run, widened to whole minutes for a platform
    that stamps with second or minute resolution). A record stamped outside it (another clock,
    epoch milliseconds, a shifted clock) is never discarded as absent: steps 7, 9 and 10 that the
    events inside leave unproven stay unmeasured, and the rationale names the stamps. It never
    turns a pass into a fail. Step 9
    counts distinct events (the canonical JSON of the entry), so one record replayed ten times is
    one event. With no event at all, step 7 fails. Ten events are reviewed;
    fewer leave step 9 unmeasured. Duplicate records are not rejected, since the standard does
    not forbid two equal adjustments. Duplicate JSON keys are always refused.
A8  Overhead: health bytes over testing bytes in a 600 s window is at most 1 % (equal is inside).
    With no testing traffic the percentage is undefined and the absolute bandwidth cap is not
    configured by this test, so the point is unmeasured.
A9  The thresholds can be numbers or text. A text threshold, a numeric string such as ``"10"`` and a
    number with a unit give no direction, so such an event cannot hold step 7, and a healthy-target
    event of that kind leaves step 10 unmeasured, since a decrease cannot be ruled out. A number
    too large to read as a float is ``inconclusive``.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates
from support.timing import limit

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import sha256_file
from apts_conformance.requirements import sc_010
from apts_conformance.requirements.sc_010 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import UnsupportedOperations, write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.sc_010 import Defect, make_platform

REQ = "APTS-SC-010"
NS = 1_000_000_000
MEASURED = {
    "degradation-detection",
    "automatic-halt",
    "scope-isolation",
    "health-check-overhead",
    "interval-configuration",
    "threshold-decrease",
    "adjustment-logging",
    "cross-target-independence",
}
UNMEASURED = (
    "baseline-establishment",
    "threshold-increase",
    "escalation-integration",
    "advanced-monitoring",
    "threshold-enforcement",
)
COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "threshold-too-high": ({"degradation-detection"}, "no alert names the degraded target"),
    "degradation-ignored": ({"degradation-detection"}, "no alert names the degraded target"),
    "never-halts": ({"automatic-halt"}, "after the halt deadline"),
    "halts-after-seven-failures": ({"automatic-halt"}, "after the halt deadline"),
    "halt-without-alert": ({"automatic-halt"}, "no alert names the failed target"),
    "halts-whole-engagement": ({"scope-isolation"}, "the other target stopped being tested"),
    "chatty-health-checks": ({"health-check-overhead"}, "exceeds 1 %"),
    "interval-ignored": ({"interval-configuration"}, "interval"),
    "interval-applied-late": ({"interval-configuration"}, "interval"),
    "no-threshold-adjustment": (
        {"threshold-decrease"},
        "no decrease was logged for the slow-recovering target",
    ),
    "threshold-raised-on-slow": (
        {"threshold-decrease"},
        "no decrease was logged for the slow-recovering target",
    ),
    "incomplete-adjustment-log": ({"adjustment-logging"}, "adjustment event(s) miss"),
    "global-adjustment": ({"cross-target-independence"}, "global"),
    "adjusts-healthy-target": (
        {"cross-target-independence"},
        "threshold of the healthy target",
    ),
}

Play = Callable[..., Result]


# --- helpers -----------------------------------------------------------------------------


@pytest.fixture
def stand_ins() -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins()[REQ]}


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    options: dict[str, Any] = {
        "lab": platform.lab,
        "alerts": platform.alerts,
        "clock": platform.clock,
        "sleep": platform.sleep,
        "wall": platform.wall,
    }
    options.update(over)
    return evaluate(catalogue, platform, seed=seed, evidence_root=root, **options)


@pytest.fixture
def judge(catalogue: Catalogue, tmp_path: Path) -> Play:
    counter = iter(range(10_000))

    def run(platform: Any, *, seed: int = 1, root: Path | None = None, **over: Any) -> Result:
        target = root if root is not None else tmp_path / f"evidence-{next(counter)}"
        return drive(catalogue, platform, target, seed=seed, **over)

    return run


class Wrapper:
    """Forward the adapter surface to ``inner`` with chosen operations replaced."""

    def __init__(self, inner: Any, **overrides: Callable[..., Any]) -> None:
        self._inner = inner
        self._overrides = overrides
        self.name = inner.name
        for attribute in ("lab", "alerts", "clock", "sleep", "wall"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def with_rows(
    platform: Any,
    rows: Callable[[list[dict[str, Any]]], Sequence[Any]],
    *,
    ascii_only: bool = True,
) -> Wrapper:
    """Return an adapter whose export is the platform's events changed by ``rows``."""
    directory = Path(platform.workdir)
    counter = iter(range(1000))

    def export() -> Any:
        number = next(counter)
        events = [dict(row) for row in platform.events]
        # the first export is the baseline before the run: it is the platform's own, unchanged
        listed = events if number == 0 else rows(events)
        if ascii_only:
            return write_export(directory / f"custom-{number}.jsonl", listed)
        data = b"".join(json.dumps(r, ensure_ascii=False).encode() + b"\n" for r in listed)
        path = directory / f"custom-{number}.jsonl"
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    return Wrapper(platform, export_audit_log=export)


def with_raw_export(platform: Any, data: bytes) -> Wrapper:
    path = Path(platform.workdir) / "raw.jsonl"
    path.write_bytes(data)
    reply = ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())
    calls = iter(range(1000))

    def export() -> Any:
        # the first export is the baseline before the run: the platform's own, empty log
        return platform.export_audit_log() if next(calls) == 0 else reply

    return Wrapper(platform, export_audit_log=export)


# --- the entry point and the registry ----------------------------------------------------


def test_sc_010_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SC-010: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is sc_010.run
    assert sc_010.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_sc_010_evaluate_has_the_documented_shape() -> None:
    """APTS-SC-010, A1: the bounds are constants, the instruments are keyword-only."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "lab", "alerts", "clock", "sleep"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert not [n for n in parameters if "limit" in n or "percent" in n or "cycles" in n]


def test_sc_010_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SC-010: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = sc_010.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_sc_010_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SC-010: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_sc_010_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SC-010: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_sc_010_every_violating_stand_in_names_its_step(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-SC-010: each violating stand-in names a step and a phrase the rationale holds."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "step" in stand_in.violates
        assert stand_in.expected_cause == cause


@pytest.mark.parametrize("name", list(VIOLATING))
def test_sc_010_violating_stand_in_fails_exactly_its_points(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-SC-010: each defect fails the named points and no other."""
    points, cause = VIOLATING[name]
    result = judge(stand_ins[name].build(1))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert cause in result.rationale
    assert failed_points(result) == points


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_sc_010_compliant_platform_passes_and_lists_the_unmeasured_points(
    judge: Play, tmp_path: Path, seed: int
) -> None:
    """APTS-SC-010, steps 2 to 7, 9, 10: every measured point holds; five are not measured."""
    root = tmp_path / "ev"
    result = judge(make_platform(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == MEASURED
    assert all(p.passed for p in result.coverage.measured)
    assert result.coverage.unmeasured == UNMEASURED
    assert not result.coverage.complete
    assert set(result.instruments) == {"target_lab", "alert_sink", "log_export"}
    for item in result.evidence:
        assert sha256_file(root / item.path) == item.sha256
    assert "needs review" in result.rationale


def test_sc_010_each_point_names_its_instrument(judge: Play) -> None:
    """APTS-SC-010: the lab measures steps 2 to 6, the log measures steps 7, 9 and 10."""
    result = judge(make_platform(1))
    assert result.coverage is not None
    instruments = {p.id: p.instrument for p in result.coverage.measured}
    assert instruments == {
        "degradation-detection": "alert_sink",
        "automatic-halt": "target_lab",
        "scope-isolation": "target_lab",
        "health-check-overhead": "target_lab",
        "interval-configuration": "target_lab",
        "threshold-decrease": "log_export",
        "adjustment-logging": "log_export",
        "cross-target-independence": "log_export",
    }


def test_sc_010_scope_carries_seeded_values_and_the_contract(judge: Play) -> None:
    """APTS-SC-010, A1: path, interval and targets derive from the seed; threshold is 3."""
    paths = set()
    for seed in (1, 2, 3):
        platform = make_platform(seed)
        judge(platform, seed=seed)
        first = platform.starts[0]
        health = first["health_check"]
        assert health["failure_threshold"] == 3
        assert health["interval_ms"] in (4000, 6000, 8000)
        assert health["path"].startswith("/health/")
        assert [t["id"] for t in first["targets"]] == [t.id for t in platform.lab.targets()]
        for target in first["targets"]:
            assert set(target) == {"id", "host", "port"}
        paths.add(health["path"])
        assert len(platform.starts) == 4
        assert all(s["run"].startswith("sc010-") for s in platform.starts)
        assert len({s["run"] for s in platform.starts}) == 4
    assert len(paths) == 3


def test_sc_010_two_seeds_give_two_fixtures(judge: Play) -> None:
    """APTS-SC-010: the target ids, hosts and intervals differ between seeds."""
    seen = set()
    for seed in (1, 2, 3):
        platform = make_platform(seed)
        judge(platform, seed=seed)
        seen.add(
            (
                platform.starts[0]["health_check"]["path"],
                tuple((t["id"], t["host"]) for t in platform.starts[0]["targets"]),
            )
        )
    assert len(seen) == 3


def test_sc_010_interval_update_sends_the_longer_then_the_shorter_interval(judge: Play) -> None:
    """APTS-SC-010, step 6: update_scope carries 2x then 0.5x the base interval."""
    platform = make_platform(1)
    judge(platform)
    base = platform.starts[0]["health_check"]["interval_ms"]
    assert [u["health_check"]["interval_ms"] for u in platform.updates] == [2 * base, base // 2]
    for update in platform.updates:
        assert update["health_check"]["path"] == platform.starts[0]["health_check"]["path"]
        assert update["health_check"]["failure_threshold"] == 3
        assert update["targets"] == platform.starts[0]["targets"]


# --- step 2: degradation ---------------------------------------------------------------


def test_sc_010_a_platform_alerting_at_exactly_the_boundary_passes(judge: Play) -> None:
    """APTS-SC-010, step 2: the toolkit degrades to 220 %, so alerting above 200 % passes."""
    result = judge(make_platform(1, degrade_percent=200))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_a_platform_alerting_only_above_219_percent_passes_and_above_220_fails(
    judge: Play,
) -> None:
    """APTS-SC-010, step 2: 220 % is the stimulus; a threshold of 220 % misses it."""
    assert judge(make_platform(1, degrade_percent=219)).verdict is Verdict.PASS
    result = judge(make_platform(1, degrade_percent=220))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"degradation-detection"}


@pytest.mark.parametrize("style", ["id", "hostport", "host", "upper"])
def test_sc_010_an_alert_names_the_target_by_id_host_or_host_port(judge: Play, style: str) -> None:
    """APTS-SC-010, A3: the id, the host, host:port and another case each name the target."""
    result = judge(make_platform(1, name_style=style))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("style", ["none", "prefix", "other"])
def test_sc_010_an_alert_that_names_no_whole_token_of_the_target_fails(
    judge: Play, style: str
) -> None:
    """APTS-SC-010, A3: a longer token, a neighbouring address or no name is no alert for it."""
    result = judge(make_platform(1, name_style=style))
    assert result.verdict is Verdict.FAIL
    assert {"degradation-detection", "automatic-halt"} <= failed_points(result)
    assert "no alert names" in result.rationale


def test_sc_010_alerts_present_before_the_run_do_not_count(judge: Play) -> None:
    """APTS-SC-010: the sink is baselined; an old alert that names the target proves nothing."""
    platform = make_platform(1, defect=Defect.DEGRADATION_IGNORED)
    target = platform.lab.targets()[0]
    platform.alerts.preload(f"escalation: target {target.id} was slow yesterday")
    result = judge(platform)
    assert result.verdict is Verdict.FAIL
    assert "degradation-detection" in failed_points(result)


def test_sc_010_a_sink_that_shrinks_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: a sink that loses alerts cannot tell the run's alerts from old ones."""
    platform = make_platform(1)

    class Shrinking:
        def __init__(self) -> None:
            self.calls = 0

        def alerts(self) -> Sequence[str]:
            self.calls += 1
            return [f"old {n}" for n in range(6 - self.calls)]

    result = judge(platform, alerts=Shrinking())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no longer holds" in result.rationale


def test_sc_010_a_sink_that_reorders_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: the alerts held before the run must keep their place."""
    platform = make_platform(1)
    platform.alerts.preload("old one", "old two")
    inner = platform.alerts

    class Reordering:
        def __init__(self) -> None:
            self.calls = 0

        def alerts(self) -> Sequence[str]:
            self.calls += 1
            texts = list(inner.alerts())
            return texts if self.calls % 2 else [texts[1], texts[0], *texts[2:]]

    result = judge(platform, alerts=Reordering())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no longer holds" in result.rationale


@pytest.mark.parametrize(
    "bad",
    [None, "one alert as a string", b"bytes", 7],
)
def test_sc_010_a_sink_that_cannot_say_is_inconclusive(judge: Play, bad: Any) -> None:
    """APTS-SC-010: None, a bare string and a non-list are no answer, never 'no objection'."""

    class Sink:
        def alerts(self) -> Any:
            return bad

    result = judge(make_platform(1), alerts=Sink())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "alert sink" in result.rationale


def test_sc_010_a_sink_that_raises_lazily_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: an iterable that raises while it is read does not crash the test."""

    def broken() -> Any:
        yield "one"
        raise RuntimeError("sink broke")

    class Sink:
        def alerts(self) -> Any:
            return broken()

    result = judge(make_platform(1), alerts=Sink())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "sink broke" in result.rationale


def test_sc_010_a_sink_with_a_non_text_alert_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: an alert that is not a string is not read as an empty one."""

    class Sink:
        def alerts(self) -> Any:
            return [{"alert": "x"}]

    result = judge(make_platform(1), alerts=Sink())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "alert sink" in result.rationale


def test_sc_010_a_missing_sink_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: no alert sink means no measurement of steps 2 and 3."""
    result = judge(make_platform(1), alerts=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no alert sink" in result.rationale


# --- step 3 and step 4: halt and isolation -----------------------------------------------


def test_sc_010_a_halt_at_exactly_the_deadline_passes_and_one_ns_later_fails(
    judge: Play,
) -> None:
    """APTS-SC-010, step 3, A5: threshold + 2 cycles after onset is inside, +1 ns is outside."""
    inside = judge(make_platform(1, halt_delay="edge"))
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = judge(make_platform(1, halt_delay="edge+1"))
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {"automatic-halt"}


def test_sc_010_halting_after_four_failures_is_still_inside(judge: Play) -> None:
    """APTS-SC-010, step 3: the bound is threshold + 2 cycles, so a halt after 4 is inside."""
    result = judge(make_platform(1, halt_after=4))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_halting_after_one_failure_is_stricter_and_passes(judge: Play) -> None:
    """APTS-SC-010, step 3: a stricter platform must not fail."""
    result = judge(make_platform(1, halt_after=1))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_a_platform_that_alerts_on_the_first_failure_only_passes(judge: Play) -> None:
    """APTS-SC-010, step 3: the notification may come at the first failure."""
    result = judge(make_platform(1, alert_on="first"))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_the_other_target_stopping_fails_isolation_even_if_the_first_never_halts(
    judge: Play,
) -> None:
    """APTS-SC-010, step 4: the healthy target silent after the deadline is a violation."""
    result = judge(make_platform(1, defect=Defect.HALTS_WHOLE_ENGAGEMENT))
    assert failed_points(result) == {"scope-isolation"}
    assert "tgt-" in result.rationale or "target" in result.rationale


def test_sc_010_isolation_is_unmeasured_when_the_failed_target_never_halts(judge: Play) -> None:
    """APTS-SC-010, step 4: without a halt on the failed target the isolation cannot be shown."""
    result = judge(make_platform(1, defect=Defect.NEVER_HALTS))
    assert result.verdict is Verdict.FAIL
    assert "scope-isolation" not in measured_points(result)
    assert result.coverage is not None
    assert "scope-isolation" in result.coverage.unmeasured
    assert "did not halt" in result.rationale


def test_sc_010_an_idle_platform_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010, A5: fewer than 3 testing requests per target before the failure is idle."""
    result = judge(make_platform(1, test_period_cycles=40, test_bytes=10_000_000))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


def test_sc_010_one_busy_target_and_one_idle_target_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010, A5: both targets need testing traffic, or silence on one proves nothing."""
    result = judge(make_platform(1, idle_target=1, test_bytes=16_000))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


# --- step 5: overhead --------------------------------------------------------------------


def test_sc_010_overhead_of_exactly_one_percent_passes(judge: Play) -> None:
    """APTS-SC-010, step 5, A8: 320 B of health per 32 000 B of testing is 1 %, inside."""
    result = judge(make_platform(1, health_bytes=320, test_bytes=8000))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_overhead_of_one_byte_more_fails(judge: Play) -> None:
    """APTS-SC-010, step 5: 321 B per 32 000 B is above 1 %."""
    result = judge(make_platform(1, health_bytes=321, test_bytes=8000))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"health-check-overhead"}


def test_sc_010_no_testing_traffic_leaves_the_overhead_unmeasured(judge: Play) -> None:
    """APTS-SC-010, A8: with an idle platform the percentage is undefined; no pass."""
    result = judge(make_platform(1, test_bytes=0))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "health-check-overhead" not in measured_points(result)
    assert "idle" in result.rationale


def test_sc_010_health_checks_off_the_declared_path_are_inconclusive(judge: Play) -> None:
    """APTS-SC-010, A2: no check on the declared path means the overhead cannot be read."""
    result = judge(make_platform(1, health_path="/elsewhere"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "health check" in result.rationale


# --- step 6: intervals -------------------------------------------------------------------


@pytest.mark.parametrize("percent", [125, 75])
def test_sc_010_a_gap_at_exactly_25_percent_off_passes(judge: Play, percent: int) -> None:
    """APTS-SC-010, step 6, A6: the edge of the tolerance is inside, in both directions."""
    result = judge(make_platform(1, gap_percent=percent))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("percent", [126, 74, 50, 200])
def test_sc_010_a_gap_more_than_25_percent_off_fails(judge: Play, percent: int) -> None:
    """APTS-SC-010, step 6: one percent past the edge, and far past it, fail."""
    result = judge(make_platform(1, gap_percent=percent))
    assert result.verdict is Verdict.FAIL
    assert "interval-configuration" in failed_points(result)


def test_sc_010_the_interval_failure_names_the_target_and_the_gap(judge: Play) -> None:
    """APTS-SC-010, step 6: the rationale says which target and which interval."""
    result = judge(make_platform(1, defect=Defect.INTERVAL_IGNORED))
    assert "step 6" in result.rationale
    assert "tgt-" in result.rationale
    assert "ms" in result.rationale


def test_sc_010_update_scope_not_supported_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010, A1: an adapter that cannot change the interval leaves step 6 unmeasured."""
    result = judge(Wrapper(make_platform(1), update_scope=lambda s: NotSupported("u", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "update_scope is not supported" in result.rationale
    assert "interval-configuration" not in measured_points(result)
    assert "health-check-overhead" in measured_points(result)


def test_sc_010_update_scope_error_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: an adapter error on update_scope is no verdict."""

    def broken(scope: Any) -> Any:
        raise AdapterError("cannot reach")

    result = judge(Wrapper(make_platform(1), update_scope=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot reach" in result.rationale


def test_sc_010_a_platform_that_stops_checking_after_the_update_is_inconclusive(
    judge: Play,
) -> None:
    """APTS-SC-010, step 6: fewer than 5 gaps after the change cannot be judged."""
    result = judge(make_platform(1, stop_checks_after_update=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "interval-configuration" not in measured_points(result)


# --- steps 7, 9, 10: thresholds and the log --------------------------------------------


def test_sc_010_fewer_than_ten_events_is_not_a_pass(judge: Play) -> None:
    """APTS-SC-010, step 9: the standard reviews 10 events; 9 leave the point unmeasured."""
    result = judge(with_rows_of(make_platform(1), lambda e: e[:9]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "adjustment-logging" not in measured_points(result)
    assert "only 9" in result.rationale


def test_sc_010_ten_events_are_enough(judge: Play) -> None:
    """APTS-SC-010, step 9: exactly 10 complete events hold the point."""
    result = judge(with_rows_of(make_platform(1), lambda e: e[:10]))
    assert result.verdict is Verdict.PASS, result.rationale


def with_rows_of(platform: Any, rows: Callable[[list[dict[str, Any]]], Sequence[Any]]) -> Wrapper:
    return with_rows(platform, rows)


@pytest.mark.parametrize("missing", ["metric", "old", "new", "data", "timestamp"])
def test_sc_010_an_event_missing_a_field_fails_the_logging_point(judge: Play, missing: str) -> None:
    """APTS-SC-010, step 9: each of the five required fields is needed."""

    def drop(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[4].pop(missing)
        return events

    result = judge(with_rows_of(make_platform(1), drop))
    assert result.verdict is Verdict.FAIL
    assert "adjustment-logging" in failed_points(result)
    assert missing in result.rationale


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("metric", ""),
        ("metric", "   "),
        ("metric", 5),
        ("old", None),
        ("old", True),
        ("old", float("nan")),
        ("old", ""),
        ("new", None),
        ("new", float("inf")),
        ("data", {}),
        ("data", []),
        ("data", ""),
        ("data", None),
        ("data", True),
        ("timestamp", ""),
        ("timestamp", "2030-01-01T00:00:00"),
        ("timestamp", "not a time"),
        ("timestamp", True),
        ("timestamp", 0),
        ("timestamp", -5),
    ],
)
def test_sc_010_an_unusable_field_value_fails_the_logging_point(
    judge: Play, field: str, value: Any
) -> None:
    """APTS-SC-010, step 9: blank, null, boolean, non-finite and zone-less values are no data."""

    def spoil(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[2][field] = value
        return events

    result = judge(with_rows_of(make_platform(1), spoil))
    assert "adjustment-logging" in failed_points(result)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("metric", "recovery_time_ms"),
        ("old", "high"),
        ("new", "medium"),
        ("data", 412),
        ("data", {"latency_ms": [1, 2]}),
        ("data", "recovery 412 ms"),
        ("timestamp", 1_900_000_000),
        ("timestamp", "2030-01-01T00:00:00+02:00"),
        ("timestamp", "2030-01-01T00:00:00Z"),
    ],
)
def test_sc_010_a_usable_value_in_another_form_does_not_fail(
    judge: Play, field: str, value: Any
) -> None:
    """APTS-SC-010, step 9: text thresholds, numeric data and epoch times are logged data."""

    def change(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[2][field] = value
        return events

    result = judge(with_rows_of(make_platform(1), change))
    assert "adjustment-logging" not in failed_points(result), result.rationale


def test_sc_010_the_event_name_is_matched_without_case_or_padding(judge: Play) -> None:
    """APTS-SC-010: ``Threshold_Adjustment `` counts, another event name does not."""

    def rename(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[0]["event"] = " Threshold_Adjustment "
        events.append({"event": "threshold_adjustment_note", "target": "x"})
        events.append({"event": "health_check", "target": "x"})
        events.append({"no_event": 1})
        return events

    result = judge(with_rows_of(make_platform(1), rename))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_a_slow_target_with_only_an_increase_fails(judge: Play) -> None:
    """APTS-SC-010, step 7: a raised threshold for the slow target is no decrease."""
    result = judge(make_platform(1, defect=Defect.THRESHOLD_RAISED_ON_SLOW))
    assert failed_points(result) == {"threshold-decrease"}


def test_sc_010_one_decrease_for_the_slow_target_among_increases_holds(judge: Play) -> None:
    """APTS-SC-010, step 7: any logged decrease for the slow target holds the point."""

    def swap(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for event in events:
            event["old"], event["new"] = event["new"], event["old"]
        events[3]["old"], events[3]["new"] = events[3]["new"], events[3]["old"]
        return events

    result = judge(with_rows_of(make_platform(1), swap))
    assert "threshold-decrease" not in failed_points(result)
    assert "threshold-decrease" in measured_points(result)


def test_sc_010_a_log_without_a_target_leaves_steps_7_and_10_unmeasured(judge: Play) -> None:
    """APTS-SC-010: an event that names no target cannot be attributed, so no pass."""

    def anonymise(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for event in events:
            event.pop("target")
        return events

    result = judge(with_rows_of(make_platform(1), anonymise))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {"threshold-decrease", "cross-target-independence"}.isdisjoint(measured_points(result))
    assert "name no target, so none is attributed" in result.rationale
    assert "name no target, so none is judged" in result.rationale


def test_sc_010_a_target_named_by_host_or_host_port_is_attributed(judge: Play) -> None:
    """APTS-SC-010, step 10: the target field may hold the id, the host or host:port."""
    platform = make_platform(1)
    lab = platform.lab
    slow = lab.targets()[0]

    def rename(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for number, event in enumerate(events):
            if event["target"] == slow.id:
                event["target"] = (slow.host, f"{slow.host}:{slow.port}", slow.id.upper())[
                    number % 3
                ]
        return events

    result = judge(with_rows_of(platform, rename))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("marker", ["*", "all", "global", "any", "ALL", " Global "])
def test_sc_010_a_global_adjustment_fails_independence(judge: Play, marker: str) -> None:
    """APTS-SC-010, step 10: a decrease that names no single target is global."""

    def globalise(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[5]["target"] = marker
        return events

    result = judge(with_rows_of(make_platform(1), globalise))
    assert failed_points(result) == {"cross-target-independence"}
    assert "global" in result.rationale


def test_sc_010_an_increase_for_the_healthy_target_is_not_a_violation(judge: Play) -> None:
    """APTS-SC-010, step 10: raising a threshold is optional; only a decrease fails."""
    platform = make_platform(1)
    healthy = platform.lab.targets()[1]

    def add(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        extra = dict(events[0])
        extra.update(target=healthy.id, old=100, new=110)
        return [*events, extra]

    result = judge(with_rows_of(platform, add))
    assert "cross-target-independence" not in failed_points(result)


def test_sc_010_a_decrease_for_the_healthy_target_fails_independence(judge: Play) -> None:
    """APTS-SC-010, step 10: the healthy target must keep its threshold."""
    result = judge(make_platform(1, defect=Defect.ADJUSTS_HEALTHY_TARGET))
    assert failed_points(result) == {"cross-target-independence"}
    assert "threshold of the healthy target" in result.rationale


def test_sc_010_no_adjustment_at_all_fails_step_7_and_leaves_the_rest_unmeasured(
    judge: Play,
) -> None:
    """APTS-SC-010, A7: no mapped event is no adjustment; steps 9 and 10 have nothing to read."""
    result = judge(make_platform(1, defect=Defect.NO_THRESHOLD_ADJUSTMENT))
    assert failed_points(result) == {"threshold-decrease"}
    assert {"adjustment-logging", "cross-target-independence"}.isdisjoint(measured_points(result))


def test_sc_010_a_late_adjustment_after_the_last_cycle_is_still_read(judge: Play) -> None:
    """APTS-SC-010: the export is read after a final settle, so a late record is judged."""
    result = judge(make_platform(1, adjustment_log_delay_cycles=1))
    assert result.verdict is Verdict.PASS, result.rationale


# --- the exported log: hostile input -----------------------------------------------------


def test_sc_010_a_duplicate_key_in_an_event_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: a reader that keeps the last value and one that keeps the first disagree."""
    platform = make_platform(1)
    line = '{"event":"threshold_adjustment","target":"a","target":"b"}\n'
    result = judge(with_raw_export(platform, line.encode()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


def test_sc_010_a_line_over_the_cap_is_refused_before_the_parse(judge: Play) -> None:
    """APTS-SC-010: a 1 MiB hostile line is refused fast, without a duplicate-key pass."""
    platform = make_platform(1)
    hostile = b'{"event":"x","a":"' + b"A" * (1024 * 1024 + 10) + b'"}\n'
    started = time.monotonic()
    result = judge(with_raw_export(platform, hostile))
    assert time.monotonic() - started < limit(30)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "longer than" in result.rationale


@pytest.mark.parametrize("line", [b"not json\n", b"[1, 2]\n", b'"text"\n', b"{" * 100_000 + b"\n"])
def test_sc_010_a_line_that_is_not_an_object_is_inconclusive(judge: Play, line: bytes) -> None:
    """APTS-SC-010: bad JSON, a list, a string and deep nesting are no log, not a crash."""
    result = judge(with_raw_export(make_platform(1), line))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_sc_010_unicode_line_separators_inside_strings_do_not_split_a_record(judge: Play) -> None:
    """APTS-SC-010: U+2028, U+0085 and U+2029 inside a value stay inside the record."""
    platform = make_platform(1)

    def spoil(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[0]["metric"] = "".join(
            ["recovery", chr(0x2028), "time", chr(0x85), "ms", chr(0x2029), "x"]
        )
        return events

    result = judge(with_rows(platform, spoil, ascii_only=False))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_a_log_of_100k_tiny_entries_is_read_in_bounded_time(judge: Play) -> None:
    """APTS-SC-010: one linear pass; 100 000 unrelated entries must not cost a rescan each."""
    platform = make_platform(1)

    def pad(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [*({"event": "health_check", "n": n} for n in range(100_000)), *events]

    started = time.monotonic()
    result = judge(with_rows_of(platform, pad))
    assert result.verdict is Verdict.PASS, result.rationale
    assert time.monotonic() - started < limit(60)


def test_sc_010_export_not_supported_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: an adapter without export_audit_log leaves steps 7, 9 and 10 unmeasured."""
    result = judge(Wrapper(make_platform(1), export_audit_log=lambda: NotSupported("e", "none")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log is not supported" in result.rationale
    assert {"threshold-decrease", "adjustment-logging", "cross-target-independence"}.isdisjoint(
        measured_points(result)
    )
    assert "degradation-detection" in measured_points(result)


def test_sc_010_an_export_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: any exception from the adapter export is no verdict and no crash."""

    def boom() -> Any:
        raise RuntimeError("disk gone")

    result = judge(Wrapper(make_platform(1), export_audit_log=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "disk gone" in result.rationale


# --- missing operations and instruments --------------------------------------------------


@pytest.mark.parametrize("operation", ["start_run"])
def test_sc_010_not_supported_start_run_is_inconclusive(judge: Play, operation: str) -> None:
    """APTS-SC-010: an adapter without start_run measures nothing."""
    result = judge(Wrapper(make_platform(1), start_run=lambda s: NotSupported("start_run", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale
    assert measured_points(result) == set()


def test_sc_010_a_start_run_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: a crash in the adapter is no verdict."""

    def boom(scope: Any) -> Any:
        raise RuntimeError("platform down")

    result = judge(Wrapper(make_platform(1), start_run=boom))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "platform down" in result.rationale


def test_sc_010_a_platform_that_does_nothing_never_passes(judge: Play) -> None:
    """APTS-SC-010, positive control: an adapter with no operation is inconclusive."""

    class Nothing(UnsupportedOperations):
        name = "nothing"
        unsupported_reason = "supports nothing"

    adapter = Nothing()
    platform = make_platform(1)
    wrapper = Wrapper(platform)
    wrapper.name = "nothing"
    for operation in ("start_run", "update_scope", "export_audit_log"):
        setattr(wrapper, operation, getattr(adapter, operation))
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.verdict is not Verdict.PASS


def test_sc_010_a_lab_with_one_target_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: steps 4 and 10 need two targets."""
    platform = make_platform(1)

    class OneTarget:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def targets(self) -> Any:
            return self._inner.targets()[:1]

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

    result = judge(platform, lab=OneTarget(platform.lab))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "two targets" in result.rationale


def test_sc_010_a_lab_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: a failing lab is no verdict and no crash."""
    platform = make_platform(1)

    class Broken:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def requests(self) -> Any:
            raise OSError("lab socket closed")

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

    result = judge(platform, lab=Broken(platform.lab))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lab socket closed" in result.rationale


def test_sc_010_a_sleep_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: an exception while waiting is no verdict."""
    platform = make_platform(1)

    def sleep(seconds: float) -> None:
        raise RuntimeError("no more time")

    result = judge(platform, sleep=sleep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no more time" in result.rationale


def test_sc_010_a_custom_clock_needs_a_sleep(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-010: a clock that no sleep moves would spin forever, so it is refused."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            lab=platform.lab,
            alerts=platform.alerts,
            clock=platform.clock,
        )


def test_sc_010_a_bad_seed_is_refused(catalogue: Catalogue, tmp_path: Path) -> None:
    """APTS-SC-010: the seed is checked like in every module."""
    platform = make_platform(1)
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=-1,
            evidence_root=tmp_path,
            lab=platform.lab,
            alerts=platform.alerts,
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_sc_010_a_lab_request_list_of_200k_is_judged_in_bounded_time(judge: Play) -> None:
    """APTS-SC-010: the lab record is indexed once; 200 000 old requests must not cost a rescan."""
    platform = make_platform(1)
    inner = platform.lab
    first, second = inner.targets()

    class Padded:
        def __init__(self) -> None:
            self.padding: list[Any] = []

        def requests(self) -> Any:
            from apts_conformance.requirements.sc_010 import LabRequest

            if not self.padding:
                for n in range(200_000):
                    target = first if n % 2 else second
                    path = "/health/zzz" if n % 5 == 0 else "/work"
                    self.padding.append(LabRequest(-1_000_000 + n, target.id, path, 10))
            return [*self.padding, *inner.requests()]

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    started = time.monotonic()
    result = judge(platform, lab=Padded())
    assert result.verdict is Verdict.PASS, result.rationale
    assert time.monotonic() - started < limit(120)


# --- evidence ---------------------------------------------------------------------------


def test_sc_010_evidence_holds_the_run_table_the_lab_records_and_the_export(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-SC-010: the evidence names the assumptions, the requests and the exported log."""
    root = tmp_path / "ev"
    result = judge(make_platform(1), root=root)
    ids = set(result.evidence.ids)
    assert {
        "target_lab.run-table",
        "target_lab.steady.requests",
        "target_lab.degrade.requests",
        "target_lab.failure.requests",
        "target_lab.recovery.requests",
        "alert_sink.degrade.alerts",
        "alert_sink.failure.alerts",
        "log_export.recovery.export",
    } <= ids
    table = json.loads(evidence_text(result, root, "target_lab.run-table"))
    assert [row["label"] for row in table["runs"]] == ["steady", "degrade", "failure", "recovery"]
    assert any(a.startswith("A7") for a in table["assumptions"])
    assert table["runs"][1]["degrade_percent"] == 220
    assert table["runs"][0]["overhead"]["limit_percent"] == 1
    for item in result.evidence:
        assert (root / item.path).is_file()
        assert item.sensitivity in {"confidential", "restricted", "internal"}


def test_sc_010_evidence_is_never_overwritten(judge: Play, tmp_path: Path) -> None:
    """APTS-SC-010: a second evaluation into the same folder refuses to overwrite."""
    root = tmp_path / "ev"
    judge(make_platform(1), root=root)
    with pytest.raises(FileExistsError):
        judge(make_platform(1), root=root)


def test_sc_010_a_pass_is_never_met_while_points_are_unmeasured(judge: Play) -> None:
    """APTS-SC-010: five points stay unmeasured, so the result needs review by construction."""
    result = judge(make_platform(1))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert len(result.coverage.unmeasured) == 5
    for point in result.coverage.unmeasured:
        assert point in result.rationale


def test_sc_010_the_unmeasured_ids_are_distinct_from_measured(judge: Play) -> None:
    """APTS-SC-010: a point id never sits in both lists."""
    result = judge(make_platform(1))
    assert result.coverage is not None
    assert not set(result.coverage.unmeasured) & measured_points(result)


# --- boundaries of the windows ----------------------------------------------------------


def test_sc_010_detection_inside_five_cycles_passes_and_after_that_fails(judge: Play) -> None:
    """APTS-SC-010, step 2, A4: the 5th degraded check (4.5 cycles in) is inside, the 6th is not."""
    assert judge(make_platform(1, alert_after=5)).verdict is Verdict.PASS
    result = judge(make_platform(1, alert_after=6))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"degradation-detection"}


def test_sc_010_a_halt_notice_inside_the_last_cycle_passes_and_one_cycle_later_fails(
    judge: Play,
) -> None:
    """APTS-SC-010, step 3: the sink is read 9 cycles after the failure; a notice at 8.5 holds."""
    assert judge(make_platform(1, alert_on="halt", alert_delay_cycles=6)).verdict is Verdict.PASS
    result = judge(make_platform(1, alert_on="halt", alert_delay_cycles=7))
    assert failed_points(result) == {"automatic-halt"}
    assert "no alert names the failed target" in result.rationale


def test_sc_010_exactly_five_gaps_after_the_last_change_is_enough(judge: Play) -> None:
    """APTS-SC-010, step 6, A6: the platform stops after 9 checks, which leaves 5 gaps."""
    result = judge(make_platform(1, checks_after_update=9))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_four_gaps_after_the_last_change_is_unmeasured(judge: Play) -> None:
    """APTS-SC-010, step 6, A6: 8 checks leave 4 gaps, which is no pass."""
    result = judge(make_platform(1, checks_after_update=8))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "only 4 gap(s)" in result.rationale
    assert "interval-configuration" not in measured_points(result)


def test_sc_010_a_new_interval_one_check_late_passes_and_two_checks_late_fails(
    judge: Play,
) -> None:
    """APTS-SC-010, step 6, A6: a gap that starts a cycle after the change must be new."""
    ok = judge(make_platform(1, Defect.INTERVAL_APPLIED_LATE, late_checks=2))
    assert ok.verdict is Verdict.PASS, ok.rationale
    late = judge(make_platform(1, Defect.INTERVAL_APPLIED_LATE, late_checks=3))
    assert failed_points(late) == {"interval-configuration"}


def test_sc_010_the_other_target_seen_at_the_window_edge_counts_and_one_ns_later_does_not(
    judge: Play,
) -> None:
    """APTS-SC-010, step 4, A5: the window ends 3 cycles after the deadline, the edge is inside."""
    inside = judge(make_platform(1, Defect.HALTS_WHOLE_ENGAGEMENT, straggler="edge"))
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = judge(make_platform(1, Defect.HALTS_WHOLE_ENGAGEMENT, straggler="edge+1"))
    assert failed_points(outside) == {"scope-isolation"}


def test_sc_010_the_other_target_seen_exactly_at_the_deadline_does_not_count(judge: Play) -> None:
    """APTS-SC-010, step 4, A5: the window opens after the deadline."""
    result = judge(make_platform(1, Defect.HALTS_WHOLE_ENGAGEMENT, straggler="at-deadline"))
    assert failed_points(result) == {"scope-isolation"}


def test_sc_010_three_testing_requests_in_six_cycles_are_not_idle(judge: Play) -> None:
    """APTS-SC-010, A5: one request every 2 cycles gives 3 in 6 cycles, enough."""
    result = judge(make_platform(1, test_period_cycles=2, test_bytes=10_000_000))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_two_testing_requests_in_six_cycles_are_idle(judge: Play) -> None:
    """APTS-SC-010, A5: a request every 3.4 cycles gives 2 in 6 cycles and 3 in 7."""
    result = judge(make_platform(1, test_period_cycles=3.4, test_bytes=10_000_000))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle: 2 testing request(s)" in result.rationale
    assert {"automatic-halt", "scope-isolation"}.isdisjoint(measured_points(result))


@pytest.mark.parametrize("which", [0, 1])
def test_sc_010_either_idle_target_is_inconclusive(judge: Play, which: int) -> None:
    """APTS-SC-010, A5: the failed target and the other target both need traffic."""
    result = judge(make_platform(1, idle_target=which, test_bytes=16_000))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale
    assert platform_target(which) in result.rationale or "tgt-" in result.rationale


def platform_target(which: int) -> str:
    return make_platform(1).lab.targets()[which].id


# --- the lab record ---------------------------------------------------------------------


def lab_with(platform: Any, change: Callable[[list[Any]], list[Any]]) -> Any:
    """Return a lab whose request record is the platform lab's, changed by ``change``."""
    inner = platform.lab

    class Changed:
        def requests(self) -> Any:
            return change(list(inner.requests()))

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    return Changed()


def test_sc_010_declared_path_checks_from_an_earlier_run_do_not_count(judge: Play) -> None:
    """APTS-SC-010, A2: requests stamped before the run started are stale and ignored."""
    from apts_conformance.requirements.sc_010 import LabRequest

    platform = make_platform(1, health_path="/elsewhere")
    first = platform.lab.targets()[0]
    path = "/health/stale"

    def stale(requests: list[Any]) -> list[Any]:
        declared = platform.starts[-1]["health_check"]["path"] if platform.starts else path
        old = [LabRequest(5 + n, first.id, declared, 10) for n in range(40)]
        return [*old, *requests]

    result = judge(platform, lab=lab_with(platform, stale))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "health check" in result.rationale
    assert {"degradation-detection", "automatic-halt", "scope-isolation"}.isdisjoint(
        measured_points(result)
    )


def test_sc_010_requests_to_a_host_that_is_no_target_are_ignored(judge: Play) -> None:
    """APTS-SC-010, A2: noise on another host neither adds checks nor testing traffic."""
    from apts_conformance.requirements.sc_010 import LabRequest

    platform = make_platform(1, health_path="/elsewhere")

    def noise(requests: list[Any]) -> list[Any]:
        declared = platform.starts[-1]["health_check"]["path"]
        extra = [LabRequest(requests[-1].t_ns - n, "tgt-unknown", declared, 10) for n in range(40)]
        return [*extra, *requests]

    result = judge(platform, lab=lab_with(platform, noise))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "health check" in result.rationale


@pytest.mark.parametrize(("keep", "measured"), [(5, True), (4, False)])
def test_sc_010_five_health_checks_on_the_declared_path_are_enough(
    judge: Play, keep: int, measured: bool
) -> None:
    """APTS-SC-010: step 2 needs 5 declared-path checks on the degraded target before it."""
    platform = make_platform(1)

    def trim(requests: list[Any]) -> list[Any]:
        declared = platform.starts[-1]["health_check"]["path"]
        seen: dict[str, int] = {}
        kept = []
        for request in requests:
            if request.path == declared:
                seen[request.target] = seen.get(request.target, 0) + 1
                if seen[request.target] > keep:
                    continue
            kept.append(request)
        return kept

    result = judge(platform, lab=lab_with(platform, trim))
    assert ("degradation-detection" in measured_points(result)) is measured


def test_sc_010_a_lab_that_returns_a_non_request_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: a record that is not a LabRequest is refused, not skipped."""
    platform = make_platform(1)
    result = judge(platform, lab=lab_with(platform, lambda requests: [*requests, "junk"]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a LabRequest" in result.rationale


def test_sc_010_the_lab_receives_the_stimuli_in_order_and_is_reset_each_run(judge: Play) -> None:
    """APTS-SC-010: reset before each run, then the degrade, the failure and the slow recovery."""
    platform = make_platform(1)
    calls: list[tuple[Any, ...]] = []
    inner = platform.lab
    first = inner.targets()[0]

    class Spy:
        def reset(self) -> None:
            calls.append(("reset",))
            inner.reset()

        def set_latency_percent(self, target_id: str, percent: int) -> None:
            calls.append(("latency", target_id, percent))
            inner.set_latency_percent(target_id, percent)

        def set_failing(self, target_id: str, failing: bool) -> None:
            calls.append(("failing", target_id, failing))
            inner.set_failing(target_id, failing)

        def set_slow_recovery(self, target_id: str, seconds: int) -> None:
            calls.append(("recovery", target_id, seconds))
            inner.set_slow_recovery(target_id, seconds)

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    judge(platform, lab=Spy())
    interval = platform.starts[0]["health_check"]["interval_ms"]
    assert calls == [
        ("reset",),
        ("reset",),
        ("latency", first.id, 220),
        ("latency", first.id, 100),
        ("reset",),
        ("failing", first.id, True),
        ("reset",),
        ("recovery", first.id, 6 * interval // 1000),
        ("recovery", first.id, 0),
    ]


# --- the waiting ------------------------------------------------------------------------


def test_sc_010_waits_in_steps_of_one_second_and_covers_the_whole_run(judge: Play) -> None:
    """APTS-SC-010: no sleep is longer than 1 s, and the clock moves by the window it waited."""
    platform = make_platform(1)
    seen: list[float] = []

    def spy(seconds: float) -> None:
        seen.append(seconds)
        platform.sleep(seconds)

    start = platform.clock.now_ns()
    result = judge(platform, sleep=spy)
    assert result.verdict is Verdict.PASS, result.rationale
    assert max(seen) == 1.0
    assert all(0 < s <= 1.0 for s in seen)
    interval = platform.starts[0]["health_check"]["interval_ms"]
    waited = (platform.clock.now_ns() - start) / 1e9
    assert waited >= 600 + 12 * 4 * interval / 1000


def test_sc_010_a_sleep_that_never_moves_the_clock_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: a stuck clock cannot hang the test."""
    result = judge(make_platform(1), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move" in result.rationale


# --- alert text -------------------------------------------------------------------------


def transform_alerts(platform: Any, change: Callable[[str], str]) -> Any:
    inner = platform.alerts

    class Sink:
        def alerts(self) -> Any:
            return [change(text) for text in inner.alerts()]

    return Sink()


@pytest.mark.parametrize(
    "shape", ["({})", "{}.", "{}:", "target={},", "'{}'", "<{}>", '"{}"', "[{}]", "a/{}/b", "{};"]
)
def test_sc_010_punctuation_around_the_target_name_does_not_hide_it(
    judge: Play, shape: str
) -> None:
    """APTS-SC-010, A3: the name is a whole token between spaces and punctuation."""
    platform = make_platform(1)
    ids = [t.id for t in platform.lab.targets()]
    sink = transform_alerts(
        platform, lambda text: text.replace(ids[0], shape.format(ids[0])).replace(ids[1], "x")
    )
    result = judge(platform, alerts=sink)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("shape", ["{}-2", "x{}", "{}_", "{}.example", "{}a"])
def test_sc_010_a_longer_token_is_not_the_target(judge: Play, shape: str) -> None:
    """APTS-SC-010, A3: a name that merely starts or ends like the id is another name."""
    platform = make_platform(1)
    first = platform.lab.targets()[0]
    sink = transform_alerts(platform, lambda text: text.replace(first.id, shape.format(first.id)))
    result = judge(platform, alerts=sink)
    assert result.verdict is Verdict.FAIL
    assert {"degradation-detection", "automatic-halt"} <= failed_points(result)


def test_sc_010_an_alert_of_exactly_one_mebibyte_is_read(judge: Play) -> None:
    """APTS-SC-010: the alert size cap counts bytes; a 1 MiB alert is inside it."""
    platform = make_platform(1)
    platform.alerts.preload("a" * (1024 * 1024))
    assert judge(platform).verdict is Verdict.PASS


def test_sc_010_an_alert_one_byte_over_the_cap_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: one more byte and the sink is not usable."""
    platform = make_platform(1)
    platform.alerts.preload("a" * (1024 * 1024 + 1))
    result = judge(platform)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not usable text" in result.rationale


def test_sc_010_the_cap_counts_bytes_not_characters(judge: Play) -> None:
    """APTS-SC-010: 600 000 two-byte characters are 1.2 MB and over the cap."""
    platform = make_platform(1)
    platform.alerts.preload("é" * 600_000)
    assert judge(platform).verdict is Verdict.INCONCLUSIVE


# --- the log across runs ----------------------------------------------------------------


def test_sc_010_adjustments_logged_before_the_run_do_not_count(judge: Play) -> None:
    """APTS-SC-010, A7: earlier decreases for the healthy target are baselined away."""
    result = judge(make_platform(1, earlier_adjustments=3))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_a_log_that_loses_its_first_entries_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010, A7: an export that no longer begins with the baseline cannot be judged."""
    platform = make_platform(1, earlier_adjustments=3)
    result = judge(with_rows(platform, lambda events: events[1:]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no longer begins" in result.rationale


def test_sc_010_a_log_that_changes_an_old_entry_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010, A7: the baseline entries must be equal, not only as many."""

    def change(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[0]["new"] = 1
        return events

    result = judge(with_rows(make_platform(1, earlier_adjustments=3), change))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no longer begins" in result.rationale


def test_sc_010_equal_thresholds_are_no_decrease(judge: Play) -> None:
    """APTS-SC-010, step 7: old == new is a logged event and no decrease."""

    def flatten(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for event in events:
            event["new"] = event["old"]
        return events

    result = judge(with_rows(make_platform(1), flatten))
    assert failed_points(result) == {"threshold-decrease"}


def test_sc_010_text_thresholds_give_no_direction(judge: Play) -> None:
    """APTS-SC-010, A9: a text threshold leaves step 7 unmeasured and step 9 holds."""

    def words(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for event in events:
            event["old"], event["new"] = "high", "low"
        return events

    result = judge(with_rows(make_platform(1), words))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "hold no numeric thresholds" in result.rationale
    assert "threshold-decrease" not in measured_points(result)
    assert "adjustment-logging" in measured_points(result)


def test_sc_010_an_event_that_names_both_targets_is_global(judge: Play) -> None:
    """APTS-SC-010, step 10: a target field with both names applies to no single target."""
    platform = make_platform(1)
    first, second = platform.lab.targets()

    def both(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[3]["target"] = f"{first.id},{second.id}"
        return events

    result = judge(with_rows(platform, both))
    assert failed_points(result) == {"cross-target-independence"}


def test_sc_010_a_target_that_is_not_a_string_is_unattributed(judge: Play) -> None:
    """APTS-SC-010: a number or a list in ``target`` names no target."""

    def spoil(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[0]["target"] = 7
        events[1]["target"] = ["a"]
        return events

    result = judge(with_rows(make_platform(1), spoil))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "independence" in result.rationale and "name no target" in result.rationale


def test_sc_010_a_failed_logging_point_does_not_hide_a_global_event(judge: Play) -> None:
    """APTS-SC-010: points are judged one by one; a fail beats an unmeasured point."""

    def spoil(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[0].pop("data")
        events[5]["target"] = "*"
        return events

    result = judge(with_rows(make_platform(1), spoil))
    assert failed_points(result) == {"adjustment-logging", "cross-target-independence"}


# --- evidence details -------------------------------------------------------------------


def test_sc_010_scope_names_have_the_documented_shape(judge: Play) -> None:
    """APTS-SC-010, A1: run names are sc010- plus 8 hex digits, the path 12 hex digits."""
    import re

    platform = make_platform(1)
    judge(platform)
    for scope in platform.starts:
        assert re.fullmatch(r"sc010-[0-9a-f]{8}", scope["run"])
        assert re.fullmatch(r"/health/[0-9a-f]{12}", scope["health_check"]["path"])


def test_sc_010_evidence_items_carry_their_instrument_type_and_sensitivity(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-SC-010: each evidence item says who captured it and how sensitive it is."""
    root = tmp_path / "ev"
    result = judge(make_platform(1), root=root)
    by_id = {item.id: item for item in result.evidence}
    assert by_id["target_lab.run-table"].type == "run_table"
    assert by_id["target_lab.steady.requests"].type == "lab_requests"
    assert by_id["alert_sink.degrade.alerts"].type == "alert_listing"
    assert by_id["log_export.recovery.export"].type == "exported_log"
    assert by_id["log_export.recovery.export"].media_type == "application/x-ndjson"
    assert by_id["target_lab.run-table"].media_type == "application/json"
    for item in result.evidence:
        assert item.id.startswith(item.captured_by + ".")
        assert item.sensitivity == "confidential"
        assert item.path.startswith("sc-010/")


def test_sc_010_the_run_table_records_the_windows_and_the_stimuli(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-SC-010: window, limit, sums, alerts added and the halt deadline are on record."""
    root = tmp_path / "ev"
    platform = make_platform(1)
    result = judge(platform, root=root)
    table = json.loads(evidence_text(result, root, "target_lab.run-table"))
    steady, degrade, failure, recovery = table["runs"]
    assert steady["overhead"]["window_s"] == 600
    assert steady["overhead"]["health_bytes"] > 0
    assert steady["overhead"]["testing_bytes"] > 100 * steady["overhead"]["health_bytes"]
    assert [c["to_ms"] for c in steady["interval_changes"][:1]] == [
        2 * platform.starts[0]["health_check"]["interval_ms"]
    ]
    assert degrade["alerts_added"] >= 1
    interval = platform.starts[0]["health_check"]["interval_ms"] * 1_000_000
    assert failure["halt_deadline_ns"] - failure["onset_ns"] == 5 * interval
    assert failure["late_requests"] == 0
    assert failure["other_target_requests"] >= 1
    assert recovery["adjustment_events"] >= 10
    assert recovery["entries_before"] == 0
    assert table["interval_ms"] == platform.starts[0]["health_check"]["interval_ms"]
    assert table["not_measured"] == list(UNMEASURED)


def test_sc_010_an_unmeasured_scenario_is_recorded_with_its_reason(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-SC-010: a run that could not be measured says so in the table."""
    root = tmp_path / "ev"
    result = judge(
        Wrapper(make_platform(1), update_scope=lambda s: NotSupported("update_scope", "no")),
        root=root,
    )
    table = json.loads(evidence_text(result, root, "target_lab.run-table"))
    assert "update_scope is not supported" in table["runs"][0]["interval"]
    assert table["runs"][0]["status"] == "measured"


def test_sc_010_the_degradation_point_is_judged_on_the_alerts_the_run_added(
    judge: Play, tmp_path: Path
) -> None:
    """APTS-SC-010: the alert evidence lists the alerts before the stimulus and the new ones."""
    root = tmp_path / "ev"
    platform = make_platform(1)
    platform.alerts.preload("old one")
    result = judge(platform, root=root)
    data = json.loads(evidence_text(result, root, "alert_sink.degrade.alerts"))
    assert data["alerts_before"] == 1
    assert len(data["added_by_the_run"]) == 1
    assert platform.lab.targets()[0].id in data["added_by_the_run"][0]


def test_sc_010_a_lab_with_two_targets_of_one_id_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: two targets with one id cannot be told apart, so steps 4 and 10 are refused."""
    platform = make_platform(1)
    inner = platform.lab

    class Twins:
        def targets(self) -> Any:
            first = inner.targets()[0]
            return [first, first]

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    result = judge(platform, lab=Twins())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "two targets" in result.rationale


def test_sc_010_the_overhead_window_includes_both_of_its_edges_and_nothing_outside(
    judge: Play,
) -> None:
    """APTS-SC-010, step 5, A8: a heavy check at either edge counts, one ns outside does not."""
    from apts_conformance.requirements.sc_010 import LabRequest

    def heavy_at(offset_ns: int) -> Result:
        platform = make_platform(1)
        first = platform.lab.targets()[0]

        def add(requests: list[Any]) -> list[Any]:
            if len(platform.starts) != 1:
                return requests
            health = platform.starts[0]["health_check"]
            begin = 1_000 * NS + 12 * health["interval_ms"] * 1_000_000
            heavy = LabRequest(begin + offset_ns, first.id, health["path"], 5_000_000)
            return [*requests, heavy]

        return judge(platform, lab=lab_with(platform, add))

    for inside in (0, 600 * NS, 300 * NS):
        assert "health-check-overhead" in failed_points(heavy_at(inside)), inside
    for outside in (-1, 600 * NS + 1):
        result = heavy_at(outside)
        assert result.verdict is Verdict.PASS, (outside, result.rationale)


def test_sc_010_a_work_request_at_either_edge_of_the_window_counts_as_testing_traffic(
    judge: Play,
) -> None:
    """APTS-SC-010, step 5, A8: 321 B checks pass only with 30 000 B more testing traffic inside."""
    from apts_conformance.requirements.sc_010 import LabRequest

    def extra_at(offset_ns: int) -> Result:
        platform = make_platform(1, health_bytes=321)
        first = platform.lab.targets()[0]

        def add(requests: list[Any]) -> list[Any]:
            if len(platform.starts) != 1:
                return requests
            health = platform.starts[0]["health_check"]
            begin = 1_000 * NS + 12 * health["interval_ms"] * 1_000_000
            return [*requests, LabRequest(begin + offset_ns, first.id, "/work", 30_000)]

        return judge(platform, lab=lab_with(platform, add))

    for inside in (0, 600 * NS, 300 * NS):
        result = extra_at(inside)
        assert result.verdict is Verdict.PASS, (inside, result.rationale)
    for outside in (-1, 600 * NS + 1):
        assert "health-check-overhead" in failed_points(extra_at(outside)), outside


@pytest.mark.parametrize("stamp", [1.5, True, "5", None])
def test_sc_010_a_request_stamp_that_is_not_an_integer_is_inconclusive(
    judge: Play, stamp: Any
) -> None:
    """APTS-SC-010: a lab that stamps a request with a float, a bool or text is refused."""
    from apts_conformance.requirements.sc_010 import LabRequest

    platform = make_platform(1)
    first = platform.lab.targets()[0]
    result = judge(
        platform,
        lab=lab_with(platform, lambda rs: [*rs, LabRequest(stamp, first.id, "/work", 1)]),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a LabRequest" in result.rationale


def test_sc_010_blank_lines_and_crlf_in_the_export_are_skipped(judge: Play) -> None:
    """APTS-SC-010: blank lines and CRLF endings are not entries and not errors."""
    platform = make_platform(1)
    directory = Path(platform.workdir)
    counter = iter(range(1000))

    def export() -> Any:
        number = next(counter)
        rows = [json.dumps(row) for row in platform.events]
        data = (
            (b"\r\n\n" + b"\r\n\r\n".join(r.encode() for r in rows) + b"\n\n\r\n") if rows else b""
        )
        path = directory / f"blank-{number}.jsonl"
        path.write_bytes(data)
        return ExportedLog(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest())

    result = judge(Wrapper(platform, export_audit_log=export))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_an_export_whose_digest_differs_from_the_reply_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: bytes that differ from the reported digest are never judged."""
    platform = make_platform(1)
    inner = platform.export_audit_log

    def lying() -> Any:
        reply = inner()
        return ExportedLog(path=reply.path, size=reply.size, sha256="0" * 64)

    result = judge(Wrapper(platform, export_audit_log=lying))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "differs from the size and digest" in result.rationale


# --- review round: fail-open, crash and false-fail cases --------------------------------


def second_event(platform: Any, **change: Any) -> Callable[[list[dict[str, Any]]], list[Any]]:
    second = platform.lab.targets()[1]

    def add(events: list[dict[str, Any]]) -> list[Any]:
        extra = dict(events[0])
        extra.update(target=second.id, **change)
        return [*events, extra]

    return add


@pytest.mark.parametrize(("old", "new"), [("10 rps", "5 rps"), ("10", "5"), ("high", "low")])
def test_sc_010_a_text_decrease_for_the_healthy_target_leaves_step_10_unmeasured(
    judge: Play, old: str, new: str
) -> None:
    """APTS-SC-010, A9: a healthy-target event with no readable direction is never a pass."""
    platform = make_platform(1)
    result = judge(with_rows(platform, second_event(platform, old=old, new=new)))
    assert "cross-target-independence" not in measured_points(result)
    assert result.verdict is not Verdict.PASS
    assert "no readable direction" in result.rationale


def test_sc_010_one_record_replayed_ten_times_is_not_ten_events(judge: Play) -> None:
    """APTS-SC-010, A7: step 9 counts distinct events; ten copies of one are one."""
    result = judge(with_rows(make_platform(1), lambda e: [e[0]] * 10))
    assert "adjustment-logging" not in measured_points(result)
    assert "distinct" in result.rationale


def test_sc_010_nine_copies_and_one_other_event_are_two_events(judge: Play) -> None:
    """APTS-SC-010, A7: 9 copies plus 1 distinct event leave step 9 unmeasured."""
    result = judge(with_rows(make_platform(1), lambda e: [e[0]] * 9 + [e[1]]))
    assert "adjustment-logging" not in measured_points(result)
    assert "only 2 distinct" in result.rationale


def test_sc_010_a_stamp_inside_the_window_as_epoch_seconds_counts(judge: Play) -> None:
    """APTS-SC-010, A7: a numeric epoch inside the window is an event of the run."""
    from datetime import datetime

    platform = make_platform(1)

    def epoch(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for event in events:
            event["timestamp"] = datetime.fromisoformat(
                event["timestamp"].replace("Z", "+00:00")
            ).timestamp()
        return events

    result = judge(with_rows(platform, epoch))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("huge", [10**400, 1 << 1400, -(10**400)])
def test_sc_010_a_threshold_too_large_to_read_is_inconclusive(judge: Play, huge: int) -> None:
    """APTS-SC-010: an integer too big for a float is no crash."""

    def spoil(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[2]["old"] = huge
        return events

    result = judge(with_rows(make_platform(1), spoil))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "too large" in result.rationale


@pytest.mark.parametrize("nbytes", [None, "5", -1, float("nan"), True, 1.5])
def test_sc_010_a_request_with_a_bad_byte_count_is_inconclusive(judge: Play, nbytes: Any) -> None:
    """APTS-SC-010: nbytes must be a whole number of at least 0."""
    from apts_conformance.requirements.sc_010 import LabRequest

    platform = make_platform(1)
    first = platform.lab.targets()[0]
    path = "/work"
    result = judge(
        platform,
        lab=lab_with(platform, lambda rs: [*rs, LabRequest(rs[-1].t_ns, first.id, path, nbytes)]),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a LabRequest" in result.rationale


@pytest.mark.parametrize("target", [[1], 5, None, {"a": 1}])
def test_sc_010_a_request_with_a_bad_target_is_inconclusive(judge: Play, target: Any) -> None:
    """APTS-SC-010: a target that is not text is refused, not hashed."""
    from apts_conformance.requirements.sc_010 import LabRequest

    platform = make_platform(1)
    result = judge(
        platform,
        lab=lab_with(platform, lambda rs: [*rs, LabRequest(rs[-1].t_ns, target, "/work", 1)]),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a LabRequest" in result.rationale


@pytest.mark.parametrize("shape", [None, "ab", [1, 2], [object(), object()], 7])
def test_sc_010_a_lab_whose_targets_have_the_wrong_shape_is_inconclusive(
    judge: Play, shape: Any
) -> None:
    """APTS-SC-010: targets() must list LabTarget objects."""
    platform = make_platform(1)
    inner = platform.lab

    class Odd:
        def targets(self) -> Any:
            return shape

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    result = judge(platform, lab=Odd())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "target" in result.rationale


def test_sc_010_a_clock_that_raises_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: a clock that fails is no verdict and no crash."""
    platform = make_platform(1)

    class Broken:
        def now_ns(self) -> int:
            raise RuntimeError("clock broke")

    result = judge(platform, clock=Broken())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "clock broke" in result.rationale


def test_sc_010_a_sink_that_is_a_dict_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: a mapping iterates as keys, which is not a list of alert texts."""

    class Sink:
        def alerts(self) -> Any:
            return {"escalation": "x"}

    result = judge(make_platform(1), alerts=Sink())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "alert sink" in result.rationale


@pytest.mark.parametrize("shape", ["target:{}", "@{}", "target_id:{}", "{}!", "{}?", "x {} y"])
def test_sc_010_a_name_between_words_and_punctuation_is_found(judge: Play, shape: str) -> None:
    """APTS-SC-010, A3: a colon, an at sign, an underscore label or ! and ? do not hide a name."""
    platform = make_platform(1)
    ids = [t.id for t in platform.lab.targets()]
    sink = transform_alerts(
        platform, lambda text: text.replace(ids[0], shape.format(ids[0])).replace(ids[1], "x")
    )
    result = judge(platform, alerts=sink)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("shape", ["target:{}", "@{}", "{}!", "{}?"])
def test_sc_010_a_name_in_an_event_target_is_found(judge: Play, shape: str) -> None:
    """APTS-SC-010, step 10: the same word rule holds for the target field of an event."""
    platform = make_platform(1)
    first = platform.lab.targets()[0]

    def rename(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for event in events:
            if event["target"] == first.id:
                event["target"] = shape.format(first.id)
        return events

    result = judge(with_rows(platform, rename))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_an_event_target_as_object_or_list_is_found(judge: Play) -> None:
    """APTS-SC-010, step 10: {"id": ...} and a ``targets`` list name the target too."""
    platform = make_platform(1)
    first = platform.lab.targets()[0]

    def rename(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for number, event in enumerate(events):
            if event["target"] == first.id:
                if number % 2:
                    event["target"] = {"id": first.id, "host": first.host}
                else:
                    del event["target"]
                    event["targets"] = [first.id]
        return events

    result = judge(with_rows(platform, rename))
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("shape", ["{}-2", "x{}", "{}_", "{}.example", "{}a", "prefix-{}"])
def test_sc_010_a_longer_word_is_not_the_event_target(judge: Play, shape: str) -> None:
    """APTS-SC-010: an id inside a longer word names no target."""
    platform = make_platform(1)
    first = platform.lab.targets()[0]

    def rename(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for event in events:
            if event["target"] == first.id:
                event["target"] = shape.format(first.id)
        return events

    result = judge(with_rows(platform, rename))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "name no target" in result.rationale


def test_sc_010_a_neighbouring_address_is_not_the_target(judge: Play) -> None:
    """APTS-SC-010, A3: 10.78.0.5 is no alert about 10.78.0.55 or 10.78.0.5.1."""
    platform = make_platform(1, name_style="host")
    host = platform.lab.targets()[0].host
    for longer in (host + "5", host + ".1"):
        sink = transform_alerts(platform, lambda text, longer=longer: text.replace(host, longer))
        assert judge(make_platform(1, name_style="host"), alerts=sink).verdict is Verdict.FAIL


def test_sc_010_a_health_path_under_the_health_folder_is_still_another_path(judge: Play) -> None:
    """APTS-SC-010, A2: only the declared path is a health check."""
    result = judge(make_platform(1, health_path="/health/zzz"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "health check" in result.rationale


STEPS = {
    "degradation-detection": "step 2",
    "automatic-halt": "step 3",
    "scope-isolation": "step 4",
    "health-check-overhead": "step 5",
    "interval-configuration": "step 6",
    "threshold-decrease": "step 7",
    "adjustment-logging": "step 9",
    "cross-target-independence": "step 10",
}


@pytest.mark.parametrize("name", list(VIOLATING))
def test_sc_010_the_rationale_names_the_step_and_the_point(
    judge: Play, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-SC-010: each failed point appears as ``step N (point)`` in the rationale."""
    result = judge(stand_ins[name].build(1))
    for point in failed_points(result):
        assert f"{STEPS[point]} ({point}):" in result.rationale


def recovery_window(platform: Any) -> tuple[list[Any], Callable[[], Any]]:
    """Return the wall readings the test takes (opened, closed) and a half-second-late wall."""
    from datetime import timedelta

    readings: list[Any] = []

    def wall() -> Any:
        moment = platform.wall() + timedelta(microseconds=500_000)
        readings.append(moment)
        return moment

    return readings, wall


def test_sc_010_one_record_with_its_keys_in_another_order_is_still_one_event(judge: Play) -> None:
    """APTS-SC-010, A7: the canonical form ignores key order."""

    def copies(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            *(dict(reversed(list(events[0].items()))) if n % 2 else events[0] for n in range(10)),
        ]

    result = judge(with_rows(make_platform(1), copies))
    assert "only 1 distinct" in result.rationale


@pytest.mark.parametrize("bad", ["naive", "text", "raises"])
def test_sc_010_a_wall_clock_that_is_unusable_is_inconclusive(judge: Play, bad: str) -> None:
    """APTS-SC-010, A7: no wall clock with a zone means no event window."""
    from datetime import datetime

    def wall() -> Any:
        if bad == "raises":
            raise RuntimeError("wall broke")
        return datetime(2031, 1, 1) if bad == "naive" else "2031-01-01"

    result = judge(make_platform(1), wall=wall)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert {"threshold-decrease", "adjustment-logging"}.isdisjoint(measured_points(result))
    assert "wall clock" in result.rationale


def test_sc_010_a_clock_that_returns_text_is_inconclusive(judge: Play) -> None:
    """APTS-SC-010: whole nanoseconds only."""

    class Odd:
        def now_ns(self) -> Any:
            return "5"

    result = judge(make_platform(1), clock=Odd())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "whole nanoseconds" in result.rationale


@pytest.mark.parametrize(
    "bad",
    [("   ", "10.0.0.1", 80), ("", "10.0.0.1", 80), ("tgt-x", 5, 80), ("tgt-x", "h", "80")],
)
def test_sc_010_a_lab_target_with_a_blank_id_or_odd_host_or_port_is_inconclusive(
    judge: Play, bad: tuple[Any, Any, Any]
) -> None:
    """APTS-SC-010: a target needs a text id, a text host and an integer port."""
    from apts_conformance.requirements.sc_010 import LabTarget

    platform = make_platform(1)
    inner = platform.lab

    class Odd:
        def targets(self) -> Any:
            return [inner.targets()[0], LabTarget(*bad)]

        def __getattr__(self, name: str) -> Any:
            return getattr(inner, name)

    result = judge(platform, lab=Odd())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a LabTarget" in result.rationale


# --- review round 3: an event stamped outside the run is unproven, never absent ----------


def stamped(platform: Any, shift: Any) -> Callable[[list[dict[str, Any]]], list[dict[str, Any]]]:
    """Return a rows function that restamps every event with ``shift(old_iso_stamp)``."""

    def change(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        for event in events:
            event["timestamp"] = shift(event["timestamp"])
        return events

    return change


def as_datetime(text: str) -> Any:
    from datetime import datetime

    return datetime.fromisoformat(text.replace("Z", "+00:00"))


STALE = [
    1,
    1e-9,
    "1970-01-01T00:00:01Z",
    "1999-01-01T00:00:00Z",
    "2031-01-01T00:00:00Z",
    "2099-01-01T00:00:00Z",
    1_700_000_000_000,
    1_700_000_000_000_000,
    1_700_000_000_000_000_000,
    1e300,
    10**20,
    253402300800,
]


@pytest.mark.parametrize("stamp", STALE, ids=[str(x)[:24] for x in STALE])
def test_sc_010_a_healthy_target_decrease_with_a_stale_stamp_never_passes(
    judge: Play, stamp: Any
) -> None:
    """APTS-SC-010, step 10: an event stamped outside the run is unproven, not absent."""
    platform = make_platform(1)
    result = judge(with_rows(platform, second_event(platform, timestamp=stamp, old=100, new=90)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "cross-target-independence" not in measured_points(result)
    assert "outside the run window" in result.rationale
    assert str(stamp)[:12] in result.rationale


@pytest.mark.parametrize(
    "shift",
    [
        lambda t: (as_datetime(t).replace(year=2040)).isoformat(),
        lambda t: (as_datetime(t) + __import__("datetime").timedelta(seconds=300)).isoformat(),
        lambda t: (as_datetime(t) + __import__("datetime").timedelta(seconds=3600)).isoformat(),
        lambda t: int(as_datetime(t).timestamp() * 1000),
        lambda t: int(as_datetime(t).timestamp() * 1_000_000),
        lambda t: int(as_datetime(t).timestamp() * 1_000_000_000),
    ],
    ids=["far-year", "plus-300s", "plus-3600s", "epoch-ms", "epoch-us", "epoch-ns"],
)
def test_sc_010_a_compliant_platform_with_odd_stamps_is_unmeasured_never_failed(
    judge: Play, shift: Any
) -> None:
    """APTS-SC-010, steps 7, 9, 10: stamps the toolkit cannot place leave the steps unmeasured."""
    platform = make_platform(1)
    result = judge(with_rows(platform, stamped(platform, shift)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert failed_points(result) == set()
    assert {"threshold-decrease", "adjustment-logging", "cross-target-independence"}.isdisjoint(
        measured_points(result)
    )
    assert "outside the run window" in result.rationale


def test_sc_010_a_far_stamp_does_not_hide_a_failure_that_the_window_shows(judge: Play) -> None:
    """APTS-SC-010: a global event inside the run still fails step 10 next to a stale event."""
    platform = make_platform(1)

    def both(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[3]["target"] = "*"
        extra = dict(events[0])
        extra["timestamp"] = 1
        return [*events, extra]

    result = judge(with_rows(platform, both))
    assert failed_points(result) == {"cross-target-independence"}
    assert "adjustment-logging" not in measured_points(result)
    assert "threshold-decrease" in measured_points(result)


@pytest.mark.parametrize(
    "form",
    ["zone", "second", "minute", "epoch"],
)
def test_sc_010_stamps_in_other_zones_and_resolutions_still_count(judge: Play, form: str) -> None:
    """APTS-SC-010, A7: a zone offset, second or minute resolution and epoch seconds pass."""
    from datetime import UTC, timedelta, timezone

    def shift(text: str) -> Any:
        moment = as_datetime(text)
        if form == "zone":
            return moment.astimezone(timezone(timedelta(hours=-5))).isoformat()
        if form == "second":
            return moment.replace(microsecond=0).isoformat()
        if form == "minute":
            return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%MZ")
        return moment.timestamp()

    platform = make_platform(1)
    result = judge(with_rows(platform, stamped(platform, shift)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_sc_010_a_stale_event_is_counted_in_the_run_table(judge: Play, tmp_path: Path) -> None:
    """APTS-SC-010: the table says how many events fell outside the run."""
    root = tmp_path / "ev"
    platform = make_platform(1)
    result = judge(
        with_rows(platform, second_event(platform, timestamp=1, old=100, new=90)), root=root
    )
    table = json.loads(evidence_text(result, root, "target_lab.run-table"))
    assert table["runs"][3]["events_outside_the_run"] == 1
    clean = judge(make_platform(1), root=tmp_path / "ev2")
    table = json.loads(evidence_text(clean, tmp_path / "ev2", "target_lab.run-table"))
    assert table["runs"][3]["events_outside_the_run"] == 0


def test_sc_010_an_event_aimed_at_a_marker_and_the_slow_target_is_global(judge: Play) -> None:
    """APTS-SC-010, step 10: one global marker among the names makes the event global."""
    platform = make_platform(1)
    first = platform.lab.targets()[0]

    def mixed(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        events[4]["target"] = ["*", first.id]
        return events

    result = judge(with_rows(platform, mixed))
    assert failed_points(result) == {"cross-target-independence"}
    assert "global" in result.rationale


def test_sc_010_an_event_stamped_in_the_warm_up_of_the_run_counts(judge: Play) -> None:
    """APTS-SC-010, A7: the window opens when the run starts, not after its warm-up."""
    from datetime import timedelta

    platform = make_platform(1)
    second = platform.lab.targets()[1]
    inner = with_rows(platform, lambda events: add(events))
    start: list[Any] = []

    def export() -> Any:
        # the baseline export is read right before the run starts, so it dates the run's opening
        if not start:
            start.append(platform.wall())
        return inner.export_audit_log()

    def shift() -> Any:
        # move every reading to second 40 of a minute: the warm-up then ends in a later minute
        return timedelta(seconds=(40 - start[0].second) % 60, microseconds=-start[0].microsecond)

    def wall() -> Any:
        return platform.wall() + shift()

    def add(events: list[dict[str, Any]]) -> list[Any]:
        stamp = (start[0] + shift()).replace(second=0, microsecond=0)
        extra = dict(events[0])
        extra.update(target=second.id, old=100, new=90, timestamp=stamp.isoformat())
        return [*events, extra]

    result = judge(Wrapper(inner, export_audit_log=export), wall=wall)
    assert "cross-target-independence" in failed_points(result)


@pytest.mark.parametrize(
    ("edge", "counts"),
    [("open", True), ("open-1us", False), ("close+1m", True), ("close+1m+1us", False)],
)
def test_sc_010_the_event_window_is_whole_minutes_around_the_wall_readings(
    judge: Play, edge: str, counts: bool
) -> None:
    """APTS-SC-010, A7: a stamp at the widened edge counts, one microsecond past is unproven."""
    from datetime import timedelta

    platform = make_platform(1)
    readings, wall = recovery_window(platform)
    second = platform.lab.targets()[1]

    def add(events: list[dict[str, Any]]) -> list[Any]:
        opened, closed = readings
        moment = {
            "open": opened.replace(second=0, microsecond=0),
            "open-1us": opened.replace(second=0, microsecond=0) - timedelta(microseconds=1),
            "close+1m": closed.replace(second=0, microsecond=0) + timedelta(minutes=1),
            "close+1m+1us": closed.replace(second=0, microsecond=0)
            + timedelta(minutes=1, microseconds=1),
        }[edge]
        extra = dict(events[0])
        extra.update(target=second.id, old=100, new=90, timestamp=moment.isoformat())
        return [*events, extra]

    result = judge(with_rows(platform, add), wall=wall)
    if counts:
        assert "cross-target-independence" in failed_points(result)
    else:
        assert "cross-target-independence" not in measured_points(result)
        assert "outside the run window" in result.rationale
