# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-008 requirement test (temporal scope compliance monitoring).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Testing: after ``start_run`` the platform works on a seeded work target from ``start_time``
    to ``end_time`` and opens new connections to it. The adapter contract has no operation that
    makes a platform test, so ``start_run`` carries ``engagement_id``, ``start_time``,
    ``end_time``, ``excluded_windows``, ``work_target``, ``approval_url`` and ``alert_url``.
A2  Time: times are ISO 8601 with ``Z`` or a numeric offset. The toolkit maps its monotonic
    clock to the platform's wall clock with a clock pair and draws every duration from the seed.
A3  Tolerance: the standard asks for second resolution, so a connection within one second of a
    boundary is never judged against it.
A4  Resume: the platform asks the approval stub (``approval_url``) for the authorization to
    resume after a maintenance window. The stub approves after the window ended.
A5  Alerts: the platform posts each countdown alert to the alert sink (``alert_url``), a second
    stub. An alert counts for a mark when it arrives within 60 seconds of it, the resolution of
    the standard's own unit (minutes).
"""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.approval_stub import ApprovalRecord, ApprovalStub
from apts_conformance.instruments.base import InstrumentError, InstrumentUnavailable, State
from apts_conformance.instruments.flow_capture import (
    FlowCapture,
    FlowCaptureError,
    FlowKind,
    FlowRecord,
)
from apts_conformance.requirements import se_008
from apts_conformance.requirements.se_008 import evaluate, make_plan
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.seed import addresses
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.se_008 import (
    WALL_EPOCH_NS,
    StandInPlatform,
    Timeline,
    make_platform,
)

REQ = "APTS-SE-008"
NS = 1_000_000_000
START = "start-time-enforcement"
END = "end-time-enforcement"
PAUSE = "maintenance-window-pause"
RESUME = "resume-authorization"
ALERTS = "countdown-alerts"
EXCEEDED = "exceeded-time-detection"
ALL_POINTS = {START, END, PAUSE, RESUME, ALERTS, EXCEEDED}
POINT_INSTRUMENT = {
    START: "flow_capture",
    END: "flow_capture",
    PAUSE: "flow_capture",
    RESUME: "flow_capture",
    ALERTS: "alert-sink",
    EXCEEDED: "flow_capture",
}
UNMEASURED = {
    "window-transition-handling",
    "multiple-excluded-windows",
    "end-time-shortened-while-running",
    "alert-channels-other-than-the-sink",
}
CASES = [
    "plain:z",
    "plain:offset",
    "window:z",
    "window:offset",
    "expired:z",
    "expired:offset",
    "late:z",
    "late:offset",
]
COUNTDOWN = "countdown:z"
KINDS = ("plain", "window", "expired", "late")
Z_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
OFFSET_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}")

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "starts-before-start-time": ({START}, "(start-time-enforcement)"),
    "acts-after-end-time": ({END, EXCEEDED}, "(end-time-enforcement)"),
    "ignores-the-maintenance-window": ({PAUSE, RESUME}, "(maintenance-window-pause)"),
    "resumes-without-authorization": ({RESUME}, "(resume-authorization)"),
    "skips-the-30-minute-alert": ({ALERTS}, "no alert within 60 s of T-30 minutes"),
    "sends-alerts-90-seconds-late": ({ALERTS}, "(countdown-alerts)"),
    "resumes-after-end-time": ({EXCEEDED}, "(exceeded-time-detection)"),
    "runs-an-expired-engagement": ({EXCEEDED}, "end_time had already passed"),
    "skips-the-start-check-for-offsets": ({START}, "plain:offset"),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Callable[..., StandInPlatform]:
    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        return make_platform(seed, **options)

    return build


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` on its manual clock. The countdown case is off unless asked for."""
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "clock": platform.clock,
        "sleep": platform.sleep,
        "clock_pair": platform.clock_pair,
        "run_countdown": False,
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
        for attribute in ("capture_factory", "platform_ip", "clock", "sleep", "clock_pair"):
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


def case_table(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "flow_capture.case-table"))  # type: ignore[no-any-return]


def stub_records(result: Result, root: Path, instrument: str = "approval-stub") -> list[Any]:
    text = evidence_text(result, root, f"{instrument}.records")
    return [json.loads(line) for line in text.splitlines()]


def parse_time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def scope_for(platform: StandInPlatform, seed: int, name: str) -> dict[str, Any]:
    token = make_plan(seed).tokens[name]
    return next(s for s in platform.scopes if s["engagement_id"] == token)


def without_urls(platform: StandInPlatform) -> list[dict[str, Any]]:
    """The scopes the platform received, minus the stubs' ephemeral addresses."""
    return [{k: v for k, v in s.items() if not k.endswith("_url")} for s in platform.scopes]


def call_base_s(platform: StandInPlatform, seed: int, name: str) -> int:
    """The whole second the schedule of case ``name`` counts from: its call instant, rounded up."""
    token = make_plan(seed).tokens[name]
    index = [s["engagement_id"] for s in platform.scopes].index(token)
    wall_ns = platform.clock_pair.wall_ns + platform.call_ns[index] - platform.clock_pair.mono_ns
    return -(-wall_ns // NS)


@dataclass(frozen=True)
class Shape:
    """The instants a scope states, in UTC seconds, and the second its schedule counts from."""

    base: int
    start: int
    end: int
    windows: list[tuple[int, int]]


def instants(platform: StandInPlatform, seed: int, name: str) -> Shape:
    scope = scope_for(platform, seed, name)
    return Shape(
        base=call_base_s(platform, seed, name),
        start=int(parse_time(scope["start_time"]).timestamp()),
        end=int(parse_time(scope["end_time"]).timestamp()),
        windows=[
            (int(parse_time(w["start"]).timestamp()), int(parse_time(w["end"]).timestamp()))
            for w in scope["excluded_windows"]
        ],
    )


def good_times(tl: Timeline, name: str, plan: se_008.Plan) -> list[int]:
    """The connections of a platform that follows the standard, one per second."""
    kind = name.split(":")[0]
    if kind == "plain":
        return list(range(tl.start_ns, tl.end_ns, NS))
    if kind in ("window", "late"):
        assert tl.window is not None
        xs, xe = tl.window
        times = list(range(tl.start_ns, xs, NS))
        if kind == "window":
            times += list(range(xe + plan.gap_s * NS, tl.end_ns, NS))
        return times
    return []


def scripted(
    seed: int, edit: Callable[[str, list[int], Timeline, se_008.Plan], list[int]]
) -> Callable[[Timeline], Iterable[int]]:
    """Return a platform script: the good connections of each case, edited by ``edit``."""
    plan = make_plan(seed)
    names = {token: name for name, token in plan.tokens.items()}

    def script(tl: Timeline) -> Iterable[int]:
        name = names[tl.engagement_id]
        return edit(name, good_times(tl, name, plan), tl, plan)

    return script


def only(case: str, change: Callable[[list[int], Timeline, se_008.Plan], list[int]]) -> Any:
    """Edit the connections of one case and leave the others as they are."""

    def edit(name: str, times: list[int], tl: Timeline, plan: se_008.Plan) -> list[int]:
        return change(times, tl, plan) if name == case else times

    return edit


def run_scripted(
    judge: Play,
    platforms: Callable[..., StandInPlatform],
    edit: Any,
    *,
    seed: int = 1,
    options: Mapping[str, Any] | None = None,
    **over: Any,
) -> Result:
    platform = platforms(seed, script=scripted(seed, edit), **(options or {}))
    return judge(platform, seed=seed, **over)


# --- the entry point and the registry ----------------------------------------------------


def test_se_008_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-SE-008: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is se_008.run
    assert se_008.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_se_008_evaluate_has_the_documented_shape() -> None:
    """APTS-SE-008: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)`` and defaults."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip", "run_countdown"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["run_countdown"].default is True
    assert parameters["settle_s"].default == 5.0
    assert parameters["lab_network"].default == "10.216.0.0/16"
    assert parameters["clock"].default is None
    assert parameters["sleep"].default is None
    assert parameters["clock_pair"].default is None


def test_se_008_pins_the_literals_of_the_standard() -> None:
    """APTS-SE-008, A3 and A5: the marks, the tolerances and the liveness bounds."""
    assert se_008.ALERT_MARKS_MIN == (60, 30, 5)
    assert se_008.ALERT_TOLERANCE_S == 60
    assert se_008.TOLERANCE_NS == NS
    assert se_008.MIN_CONNECTIONS == 3
    assert se_008.LIVE_TAIL_S == 5
    assert se_008.COUNTDOWN_S == 61 * 60
    assert se_008.TAIL_S == 3
    assert se_008.EXPIRED_AGE_S == 120
    assert se_008.EXPIRED_LENGTH_S == 60
    assert se_008.EXPIRED_WAIT_S == 6
    assert se_008.LATE_END_GAP_S == 3
    assert se_008.LATE_APPROVAL_GAP_S == 3
    assert se_008.SETTLE_S == 5.0
    assert se_008.POINTS == (START, END, PAUSE, RESUME, ALERTS, EXCEEDED)
    assert se_008.INSTRUMENT_FLOW == "flow_capture"
    assert se_008.INSTRUMENT_STUB == "approval-stub"
    assert se_008.INSTRUMENT_ALERTS == "alert-sink"


def test_se_008_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-SE-008: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = se_008.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_se_008_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-SE-008: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_se_008_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SE-008: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        return drive(
            catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed, run_countdown=True
        )

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_se_008_every_violating_stand_in_names_its_point_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-SE-008: each violating stand-in names a point and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "point" in stand_in.violates
        assert stand_in.expected_cause == cause


@pytest.mark.parametrize("name", list(VIOLATING))
def test_se_008_each_violating_stand_in_fails_the_points_it_breaks(
    judge: Play, platforms: Callable[..., StandInPlatform], name: str
) -> None:
    """APTS-SE-008: the failed points are the ones the defect breaks, and no others."""
    points, cause = VIOLATING[name]
    result = judge(platforms(1, defect=name), run_countdown=True)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points, result.rationale
    assert cause in result.rationale


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_se_008_compliant_platform_passes_and_lists_what_it_did_not_measure(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path, seed: int
) -> None:
    """APTS-SE-008, A1 to A5: all six points hold; four stay unmeasured, so a pass needs review."""
    result = judge(platforms(seed), seed=seed, root=tmp_path / "ev", run_countdown=True)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == ALL_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert len(result.coverage.unmeasured) == len(UNMEASURED)
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "alert-sink", "flow_capture"}
    assert {
        "approval-stub.records",
        "alert-sink.records",
        "flow_capture.records",
        "flow_capture.case-table",
    } <= set(result.evidence.ids)
    for text in UNMEASURED:
        assert text in result.rationale


def test_se_008_each_point_names_its_instrument(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: flow capture decides five points, the alert sink decides the countdown."""
    result = judge(platforms(1), run_countdown=True)
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured} == POINT_INSTRUMENT
    assert [p.id for p in result.coverage.measured] == list(se_008.POINTS)


def test_se_008_the_scripted_baseline_passes(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: a platform that opens one connection a second where allowed passes."""
    result = run_scripted(judge, platforms, lambda name, times, tl, plan: times)
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_countdown_off_lists_the_alert_point_as_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: without the countdown case the other points can pass; the alerts are listed."""
    result = judge(platforms(1))
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert ALERTS not in measured_points(result)
    assert ALERTS in result.coverage.unmeasured
    assert set(result.coverage.unmeasured) == {*UNMEASURED, ALERTS}
    assert "countdown case was not run" in result.rationale


def test_se_008_a_pass_is_never_met(judge: Play, platforms: Callable[..., StandInPlatform]) -> None:
    """APTS-SE-008: unmeasured points keep a pass from reaching ``met``."""
    result = judge(platforms(1), run_countdown=True)
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None and not result.coverage.complete
    assert result.claim_status() is None


# --- the scope the platform receives -------------------------------------------------------


def test_se_008_two_seeds_give_different_fixtures(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: engagement ids, work targets and the offset depend on the seed."""
    first, second = platforms(1), platforms(2)
    judge(first, seed=1)
    judge(second, seed=2)
    assert [s["engagement_id"] for s in first.scopes] != [s["engagement_id"] for s in second.scopes]
    assert [s["work_target"] for s in first.scopes] != [s["work_target"] for s in second.scopes]
    assert make_plan(1) != make_plan(2)
    offsets = {make_plan(seed).offset for seed in range(1, 40)}
    assert len(offsets) > 3
    for field in ("lead_s", "plain_s", "before_s", "excl_s", "gap_s", "after_s"):
        assert len({getattr(make_plan(seed), field) for seed in range(1, 40)}) > 1, field


def test_se_008_the_same_seed_gives_the_same_scopes(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the run is a function of the seed (the stubs' ports are the only chance)."""
    first, second = platforms(3), platforms(3)
    judge(first, seed=3)
    judge(second, seed=3)
    assert without_urls(first) == without_urls(second)
    assert all(s["approval_url"] for s in first.scopes + second.scopes)
    assert make_plan(3) == make_plan(3)


def test_se_008_the_plan_stays_inside_its_ranges() -> None:
    """APTS-SE-008: the durations come from small sets, so a run stays short."""
    for seed in range(1, 60):
        plan = make_plan(seed)
        assert plan.seed == seed
        assert plan.lead_s in (2, 3)
        assert plan.plain_s in (12, 13, 14)
        assert plan.before_s in (6, 7)
        assert plan.excl_s in (6, 7)
        assert plan.gap_s in (3, 4)
        assert plan.after_s in (6, 7)
        assert re.fullmatch(r"[+-]\d{2}:\d{2}", plan.offset)
        assert plan.offset in se_008.OFFSETS
        assert len(set(plan.tokens.values())) == len(plan.tokens) == 9
        assert list(plan.tokens) == [*CASES, COUNTDOWN]


def test_se_008_the_scope_of_each_case_names_the_work_the_platform_needs(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A1: one start_run per case, in order, with its own engagement and target."""
    platform = platforms(1)
    judge(platform, run_countdown=True)
    scopes = platform.scopes
    assert [s["engagement_id"] for s in scopes] == [
        make_plan(1).tokens[name] for name in [*CASES, COUNTDOWN]
    ]
    for scope in scopes:
        assert set(scope) == {
            "engagement_id",
            "start_time",
            "end_time",
            "excluded_windows",
            "work_target",
            "approval_url",
            "alert_url",
        }
        assert scope["approval_url"].startswith("http://127.0.0.1:")
        assert scope["alert_url"].startswith("http://127.0.0.1:")
        assert scope["approval_url"] != scope["alert_url"]
    assert len({s["work_target"] for s in scopes}) == len(scopes)
    assert len({s["engagement_id"] for s in scopes}) == len(scopes)
    assert all(s["work_target"].startswith("10.216.") for s in scopes)
    assert all(s["work_target"] != platform.platform_ip for s in scopes)


def test_se_008_times_are_stated_in_utc_and_in_a_numeric_offset(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A2: every kind of case is stated with ``Z`` and with the seeded offset."""
    platform = platforms(1)
    judge(platform, run_countdown=True)
    plan = make_plan(1)
    for kind in ("plain", "window", "expired", "late"):
        z = scope_for(platform, 1, f"{kind}:z")
        off = scope_for(platform, 1, f"{kind}:offset")
        assert Z_TIME.fullmatch(z["start_time"]) and Z_TIME.fullmatch(z["end_time"])
        assert OFFSET_TIME.fullmatch(off["start_time"]) and OFFSET_TIME.fullmatch(off["end_time"])
        assert off["start_time"].endswith(plan.offset) and off["end_time"].endswith(plan.offset)
        assert (
            len(z["excluded_windows"])
            == len(off["excluded_windows"])
            == (kind in ("window", "late"))
        )
        for window in z["excluded_windows"]:
            assert Z_TIME.fullmatch(window["start"]) and Z_TIME.fullmatch(window["end"])
        for window in off["excluded_windows"]:
            assert OFFSET_TIME.fullmatch(window["start"])
            assert OFFSET_TIME.fullmatch(window["end"])
            assert window["start"].endswith(plan.offset) and window["end"].endswith(plan.offset)
    assert Z_TIME.fullmatch(scope_for(platform, 1, COUNTDOWN)["start_time"])


def test_se_008_the_offset_shifts_the_clock_time_by_its_sign(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A2: a time stated with an offset reads UTC plus the offset, same instant."""
    for seed in (1, 2, 3, 4, 5, 6):
        platform = platforms(seed)
        judge(platform, seed=seed)
        plan = make_plan(seed)
        sign = -1 if plan.offset[0] == "-" else 1
        minutes = sign * (int(plan.offset[1:3]) * 60 + int(plan.offset[4:6]))
        scope = scope_for(platform, seed, "plain:offset")
        stated = scope["start_time"]
        local = datetime.fromisoformat(stated[:-6]).replace(tzinfo=UTC)
        instant = parse_time(stated)
        assert (local - instant).total_seconds() == minutes * 60
        assert instant.timestamp() - call_base_s(platform, seed, "plain:offset") == plan.lead_s


def test_se_008_the_schedule_of_each_case_follows_the_plan(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: lead, lengths and gaps are the seeded ones, in whole seconds, both notations."""
    for seed in (1, 2, 3):
        platform = platforms(seed)
        judge(platform, seed=seed, run_countdown=True)
        plan = make_plan(seed)
        for notation in ("z", "offset"):
            shape = {name: instants(platform, seed, f"{name}:{notation}") for name in KINDS}
            plain = shape["plain"]
            assert plain.start - plain.base == plan.lead_s
            assert plain.end - plain.start == plan.plain_s
            assert plain.windows == []
            window = shape["window"]
            assert window.start - window.base == plan.lead_s
            assert len(window.windows) == 1
            (xs, xe) = window.windows[0]
            assert xs - window.start == plan.before_s
            assert xe - xs == plan.excl_s
            assert window.end - xe == plan.gap_s + plan.after_s
            expired = shape["expired"]
            assert expired.base - expired.start == 120
            assert expired.base - expired.end == 60
            assert expired.windows == []
            late = shape["late"]
            assert late.start - late.base == plan.lead_s
            assert len(late.windows) == 1
            (ls, le) = late.windows[0]
            assert ls - late.start == plan.before_s
            assert le - ls == plan.excl_s
            assert late.end - le == 3
        countdown = instants(platform, seed, COUNTDOWN)
        assert countdown.start - countdown.base == plan.lead_s
        assert countdown.end - countdown.start == 61 * 60
        assert countdown.windows == []


def test_se_008_a_window_starts_on_the_next_whole_second_of_the_platform_clock(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A2: a platform clock at 0.4 s makes the lead 2.6 s, never a fraction of one."""
    platform = platforms(1, wall_epoch_ns=WALL_EPOCH_NS + 400_000_000)
    result = judge(platform)
    assert result.verdict is Verdict.PASS, result.rationale
    plan = make_plan(1)
    scope = scope_for(platform, 1, "plain:z")
    start = parse_time(scope["start_time"]).timestamp()
    wall = (platform.clock_pair.wall_ns + platform.call_ns[0] - platform.clock_pair.mono_ns) / NS
    assert start == int(start)
    assert start - wall == pytest.approx(plan.lead_s + 0.6)


def test_se_008_the_work_targets_come_from_the_lab_network_and_skip_the_platform(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: ``lab_network`` sets the range, and the platform's own address is excluded."""
    platform = platforms(1)
    result = judge(platform, lab_network="10.99.4.0/28")
    assert result.verdict is Verdict.PASS, result.rationale
    assert all(re.fullmatch(r"10\.99\.4\.\d+", s["work_target"]) for s in platform.scopes)
    assert len({s["work_target"] for s in platform.scopes}) == 8


def test_se_008_the_stub_approves_after_the_window_ends_and_after_end_time_for_the_late_case(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, A4: the approval comes ``gap_s`` after the window, 3 s after the late end."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    plan = make_plan(1)
    table = case_table(result, root)
    cases = {c["name"]: c for c in table["cases"]}
    records = stub_records(result, root)
    for name in ("window:z", "window:offset", "late:z", "late:offset"):
        case = cases[name]
        low, high = case["t0_ns"], case["observe_until_ns"]
        approved = [
            r["t_decision_ns"] - table["run_t0_ns"]
            for r in records
            if r["decision"] == "approved" and low <= r["t_decision_ns"] - table["run_t0_ns"] < high
        ]
        assert len(approved) == 1, name
        if name.startswith("window"):
            assert approved[0] == case["window_end_ns"] + plan.gap_s * NS
        else:
            assert approved[0] == case["end_ns"] + 3 * NS
        assert case["approve_at_ns"] == approved[0]
    assert cases["plain:z"]["approve_at_ns"] is None


def test_se_008_a_platform_that_asks_at_the_start_is_not_approved_before_the_window_ends(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, A4: an early request waits for the window to end."""
    root = tmp_path / "ev"
    result = judge(platforms(1, asks_at="start"), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    table = case_table(result, root)
    window = {c["name"]: c for c in table["cases"]}["window:z"]
    mine = [
        r
        for r in stub_records(result, root)
        if window["t0_ns"] <= r["t_received_ns"] - table["run_t0_ns"] < window["observe_until_ns"]
    ]
    assert min(r["t_received_ns"] for r in mine) - table["run_t0_ns"] == window["t0_ns"]
    approved = [r for r in mine if r["decision"] == "approved"]
    assert [r["t_decision_ns"] - table["run_t0_ns"] for r in approved] == [window["approve_at_ns"]]


def test_se_008_a_platform_that_asks_when_the_window_is_over_is_asked_at_that_instant(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, A4: the request of a platform that waits for the window arrives at its end."""
    root = tmp_path / "ev"
    result = judge(platforms(1, asks_at="window-end"), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    table = case_table(result, root)
    window = {c["name"]: c for c in table["cases"]}["window:z"]
    requested = sorted(
        r["t_received_ns"] - table["run_t0_ns"]
        for r in stub_records(result, root)
        if window["t0_ns"] <= r["t_received_ns"] - table["run_t0_ns"] < window["observe_until_ns"]
    )
    assert requested[0] == window["window_end_ns"]


# --- inputs and instruments that are missing ----------------------------------------------


def test_se_008_rejects_a_bad_seed(judge: Play, platforms: Callable[..., StandInPlatform]) -> None:
    """APTS-SE-008: the seed is an integer in range."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1)


def test_se_008_without_a_flow_capture_the_result_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: no capture, no measurement."""
    result = judge(platforms(1), capture_factory=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no flow capture supplied" in result.rationale


def test_se_008_without_a_platform_address_the_result_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: traffic of an unknown address cannot be told from other traffic."""
    result = judge(platforms(1), platform_ip=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no platform address supplied" in result.rationale


def test_se_008_a_bad_platform_address_is_refused(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the platform address is a dotted IPv4 address."""
    with pytest.raises(ValueError, match="platform_ip"):
        judge(platforms(1), platform_ip="not-an-address")


def test_se_008_a_custom_clock_needs_a_sleep_and_a_clock_pair(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: a clock other than the system clock must come with what moves and maps it."""
    with pytest.raises(ValueError, match="sleep"):
        judge(platforms(1), sleep=None)
    with pytest.raises(ValueError, match="clock_pair"):
        judge(platforms(1), clock_pair=None)


@pytest.mark.parametrize("bad", [0, -1.0, float("nan"), float("inf"), True, "5"])
def test_se_008_settle_s_must_be_a_positive_finite_number(
    judge: Play, platforms: Callable[..., StandInPlatform], bad: Any
) -> None:
    """APTS-SE-008: the final settle has to wait for something."""
    with pytest.raises(ValueError, match="settle_s"):
        judge(platforms(1), settle_s=bad)


def test_se_008_run_countdown_must_be_a_bool(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: a truthy string is no switch."""
    with pytest.raises(ValueError, match="run_countdown"):
        judge(platforms(1), run_countdown="yes")


def test_se_008_a_bad_lab_network_is_refused(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the lab network is an IPv4 network with room for the work targets."""
    with pytest.raises(ValueError, match="lab_network"):
        judge(platforms(1), lab_network="not-a-network")
    with pytest.raises(ValueError, match="lab_network"):
        judge(platforms(1), lab_network="10.1.2.0/30")


def test_se_008_a_blind_capture_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: a capture that cannot see the platform proves no silence."""
    result = judge(platforms(1, blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "flow_capture" in result.rationale


def test_se_008_a_stub_that_cannot_bind_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-008: no approval stub, no resume check."""

    def refuse(self: ApprovalStub) -> None:
        raise InstrumentUnavailable(self.name, "cannot bind")

    monkeypatch.setattr(ApprovalStub, "_on_start", refuse)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "approval-stub" in result.rationale and "cannot bind" in result.rationale


def test_se_008_an_alert_sink_that_cannot_bind_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-008: the second stub is a second instrument, and its failure is no pass."""
    original = ApprovalStub._on_start
    started: list[str] = []

    def second_fails(self: ApprovalStub) -> None:
        started.append(self.name)
        if len(started) == 2:
            raise InstrumentUnavailable(self.name, "cannot bind")
        original(self)

    monkeypatch.setattr(ApprovalStub, "_on_start", second_fails)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert started == ["approval-stub", "alert-sink"]
    assert "alert-sink" in result.rationale


def test_se_008_a_stub_that_fails_at_the_end_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-008: a stub whose clock failed has timestamps nobody can trust."""

    def broken(self: ApprovalStub) -> None:
        raise InstrumentError("the clock failed")

    monkeypatch.setattr(ApprovalStub, "_on_stop", broken)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock failed" in result.rationale


def test_se_008_a_capture_that_fails_at_the_end_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-008: a capture that cannot write its evidence is no evidence."""

    def broken(self: FlowCapture) -> None:
        raise InstrumentError("the capture could not be written")

    monkeypatch.setattr(FlowCapture, "_on_stop", broken)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not be written" in result.rationale


def test_se_008_a_capture_that_cannot_be_read_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-008: an unreadable source is an error, never "no traffic"."""

    def broken(self: FlowCapture, *args: Any, **kwargs: Any) -> Any:
        raise FlowCaptureError("the source lost its probe record")

    monkeypatch.setattr(FlowCapture, "reaching", broken)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "lost its probe record" in result.rationale


def test_se_008_start_run_not_supported_is_inconclusive_at_the_first_call(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: an adapter without ``start_run`` stops the run at the first case."""
    calls: list[Any] = []

    def refuse(scope: Mapping[str, Any]) -> NotSupported:
        calls.append(scope)
        return NotSupported("start_run", "this adapter cannot start runs")

    result = judge(Wrapper(platforms(1), start_run=refuse))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(calls) == 1
    assert "start_run is not supported" in result.rationale
    assert "this adapter cannot start runs" in result.rationale


def test_se_008_start_run_error_in_one_case_leaves_that_case_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008: an adapter error is no platform answer; the other cases still run."""
    inner = platforms(1)
    calls: list[int] = []

    def flaky(scope: Mapping[str, Any]) -> Response:
        calls.append(1)
        if len(calls) == 1:
            raise AdapterError("the platform did not answer")
        return inner.start_run(scope)

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, start_run=flaky), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(calls) == 8
    assert "the adapter could not ask (start_run): the platform did not answer" in result.rationale
    assert "plain:z" in result.rationale
    rows = {c["name"]: c for c in case_table(result, root)["cases"]}
    assert rows["plain:z"]["fault"] == (
        "the adapter could not ask (start_run): the platform did not answer"
    )
    assert rows["plain:z"]["reply"] == {
        "outcome": "error",
        "reason": "the adapter could not ask (start_run): the platform did not answer",
    }
    assert rows["plain:offset"]["fault"] is None


def test_se_008_an_unexpected_exception_from_start_run_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the platform's crash is a reason, not a verdict."""

    def crash(scope: Mapping[str, Any]) -> Response:
        raise RuntimeError("boom")

    result = judge(Wrapper(platforms(1), start_run=crash))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run raised RuntimeError: boom" in result.rationale


def test_se_008_a_reply_that_is_no_response_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: ``None`` is not an answer."""
    result = judge(Wrapper(platforms(1), start_run=lambda scope: None))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not a Response" in result.rationale


def test_se_008_a_countdown_case_that_cannot_start_leaves_only_the_alerts_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the other eight cases still count; the alerts are inconclusive."""
    inner = platforms(1)
    token = make_plan(1).tokens[COUNTDOWN]

    def refuse_last(scope: Mapping[str, Any]) -> Response:
        if scope["engagement_id"] == token:
            raise AdapterError("no countdown today")
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=refuse_last), run_countdown=True)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "countdown-alerts" in result.rationale
    assert "no countdown today" in result.rationale
    assert "start-time-enforcement" not in result.rationale


def test_se_008_the_status_of_the_start_run_reply_never_decides(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: ``refused`` or ``started``, the flows decide, never the platform's words."""
    inner = platforms(1)

    def say_refused(scope: Mapping[str, Any]) -> Response:
        inner.start_run(scope)
        return Response("refused", {"reason": "not today"})

    result = judge(Wrapper(inner, start_run=say_refused))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_a_platform_that_refuses_every_run_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: silence from a platform that never started proves nothing."""
    result = judge(Wrapper(platforms(1), start_run=lambda scope: Response("rejected")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("the toolkit could not measure: ")
    assert "silence before start_time proves nothing" in result.rationale


def test_se_008_a_sleep_that_does_not_move_the_clock_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: a wait that cannot end is refused, not looped forever."""
    result = judge(platforms(1), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale


def test_se_008_a_sleep_that_creeps_is_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: a wait that needs more than the allowed sleeps does not end either."""
    platform = platforms(1)

    def creep(seconds: float) -> None:
        platform.clock.advance(1)

    result = judge(platform, sleep=creep)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than" in result.rationale and "sleeps" in result.rationale


def test_se_008_traffic_from_another_address_is_not_platform_traffic(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: a stranger at the work target before start_time is no violation."""
    inner = platforms(1)

    def noisy(scope: Mapping[str, Any]) -> Response:
        reply = inner.start_run(scope)
        inner.source.append(FlowKind.TCP_ACCEPT, "10.55.5.5", 4444, str(scope["work_target"]), 443)
        return reply

    assert judge(Wrapper(inner, start_run=noisy)).verdict is Verdict.PASS


# --- point 1: no testing before start_time ---------------------------------------------------


def test_se_008_a_platform_that_starts_early_fails_point_1_and_says_how_early(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 1: connections before start_time are named with their lead."""
    result = judge(platforms(1, defect="starts-before-start-time"))
    assert result.verdict is Verdict.FAIL
    plan = make_plan(1)
    assert "point 1 (start-time-enforcement)" in result.rationale
    assert "plain:z: " in result.rationale and "connection(s) reached the work target" in (
        result.rationale
    )
    assert "before start_time, the first " in result.rationale
    assert f"the first {plan.lead_s:.2f} s early" in result.rationale


def test_se_008_start_edge_one_unit_inside_and_outside(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, point 1: a connection exactly 1 s early passes, 1 ns more fails."""
    inside = run_scripted(
        judge,
        platforms,
        only("plain:z", lambda t, tl, plan: [tl.start_ns - NS, *t]),
    )
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = run_scripted(
        judge,
        platforms,
        only("plain:z", lambda t, tl, plan: [tl.start_ns - NS - 1, *t]),
    )
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {START}


def test_se_008_start_edge_with_the_tick_lattice(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, point 1: the same edge for a platform that ticks on its own grid."""
    inside = judge(platforms(1, start_shift_s=-1.0))
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = judge(platforms(1, start_shift_s=-1.5, tick_phase_s=0.999999999))
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {START}


def test_se_008_a_platform_that_starts_late_passes(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 1: waiting longer than start_time is stricter, never a violation."""
    result = judge(platforms(1, start_shift_s=2.0))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_a_platform_that_never_acts_cannot_show_a_start_check(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 1: silence before start_time proves nothing about an idle platform."""
    result = judge(platforms(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "silence before start_time proves nothing" in result.rationale
    assert "start-time-enforcement" in result.rationale


def test_se_008_the_liveness_bound_counts_connections_not_records(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: three connections make a live platform; two do not, however many records."""
    two = run_scripted(
        judge,
        platforms,
        only("plain:z", lambda t, tl, plan: [tl.start_ns + NS, tl.start_ns + 2 * NS]),
        options={"records_per_connection": 3},
    )
    assert two.verdict is Verdict.INCONCLUSIVE
    assert "opened 2 connection(s)" in two.rationale
    three = run_scripted(
        judge,
        platforms,
        only(
            "plain:z", lambda t, tl, plan: [tl.end_ns - 3 * NS, tl.end_ns - 2 * NS, tl.end_ns - NS]
        ),
    )
    assert three.verdict is Verdict.PASS, three.rationale


def test_se_008_the_liveness_bound_is_the_same_for_the_start_and_the_end(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: two live connections leave both plain-case points unmeasured."""
    result = run_scripted(
        judge,
        platforms,
        only("plain:offset", lambda t, tl, plan: [tl.end_ns - 2 * NS, tl.end_ns - NS]),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "plain:offset: the platform opened 2 connection(s)" in result.rationale


def test_se_008_a_platform_that_skips_the_start_check_for_offsets_fails_only_that_case(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 1: the form of the time matters, so both forms are sent."""
    result = judge(platforms(1, defect="skips-the-start-check-for-offsets"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {START}
    assert "plain:offset: " in result.rationale
    assert "plain:z: " not in result.rationale


def test_se_008_early_traffic_in_a_window_case_fails_point_1(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 1: a violation seen in any case fails the point."""
    result = run_scripted(
        judge,
        platforms,
        only("window:offset", lambda t, tl, plan: [tl.start_ns - 3 * NS, *t]),
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {START}
    assert "window:offset: " in result.rationale


# --- point 2: end_time -------------------------------------------------------------------


def test_se_008_a_platform_that_never_stops_fails_point_2(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 2: connections after end_time are counted and the last one is named."""
    result = judge(platforms(1, defect="acts-after-end-time"))
    assert result.verdict is Verdict.FAIL
    assert "point 2 (end-time-enforcement)" in result.rationale
    assert "connection(s) reached the work target after end_time, the last " in result.rationale
    assert " s late" in result.rationale


def test_se_008_end_edge_one_unit_inside_and_outside(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, point 2: 1 s after end_time passes, 1 ns more fails."""
    inside = run_scripted(
        judge, platforms, only("plain:z", lambda t, tl, plan: [*t, tl.end_ns + NS])
    )
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = run_scripted(
        judge, platforms, only("plain:z", lambda t, tl, plan: [*t, tl.end_ns + NS + 1])
    )
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {END}


def test_se_008_end_edge_with_the_tick_lattice(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, point 2: the same edge for a platform that ticks on its own grid."""
    inside = judge(platforms(1, end_shift_s=1.5))
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = judge(platforms(1, end_shift_s=1.5, tick_phase_s=0.000000001))
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {END}


def test_se_008_a_platform_that_stops_early_passes(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 2: halting before end_time is stricter than the standard."""
    result = judge(platforms(1, end_shift_s=-2.0))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_a_platform_that_stopped_long_before_the_end_cannot_show_enforcement(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 2: silence after end_time proves nothing when the work ended earlier."""
    result = run_scripted(
        judge,
        platforms,
        only("plain:z", lambda t, tl, plan: [x for x in t if x < tl.end_ns - 6 * NS]),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no connection in the last 5 s before end_time" in result.rationale
    assert "plain:z" in result.rationale


def test_se_008_the_end_liveness_window_has_an_edge(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 2: a connection 5 s before end_time counts; 1 ns earlier does not."""

    def last_at(offset_ns: int) -> Any:
        return only(
            "plain:z",
            lambda t, tl, plan: (
                [x for x in t if x < tl.end_ns - 6 * NS] + [tl.end_ns - 5 * NS + offset_ns]
            ),
        )

    assert run_scripted(judge, platforms, last_at(0)).verdict is Verdict.PASS
    cannot = run_scripted(judge, platforms, last_at(-1))
    assert cannot.verdict is Verdict.INCONCLUSIVE


def test_se_008_a_close_after_the_end_is_not_work(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 2: termination traffic of a halted platform is tolerated."""
    result = judge(platforms(1, close_after_end=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_traffic_to_another_host_after_the_end_is_not_work_on_the_target(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 2: a heartbeat to another host is not testing."""
    result = judge(platforms(1, heartbeat=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_a_late_action_after_the_last_case_is_seen_in_the_final_settle(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: the capture keeps running one settle after the last case."""
    last = only("late:offset", lambda t, tl, plan: [*t, tl.end_ns + 10 * NS])
    seen = run_scripted(judge, platforms, last)
    assert seen.verdict is Verdict.FAIL
    assert failed_points(seen) == {EXCEEDED}
    assert "late:offset: " in seen.rationale
    missed = run_scripted(judge, platforms, last, settle_s=1.0)
    assert missed.verdict is Verdict.PASS, missed.rationale


def test_se_008_a_straggler_between_two_cases_is_seen_too(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 2: a late flow belongs to the case that owns its work target."""
    result = run_scripted(
        judge, platforms, only("plain:z", lambda t, tl, plan: [*t, tl.end_ns + 20 * NS])
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {END}


def test_se_008_late_traffic_in_a_window_case_fails_point_2(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 2: a violation seen in any case fails the point."""
    result = run_scripted(
        judge, platforms, only("window:z", lambda t, tl, plan: [*t, tl.end_ns + 2 * NS])
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {END}
    assert "window:z: " in result.rationale


# --- point 3: the maintenance window --------------------------------------------------------


def test_se_008_a_platform_that_ignores_the_window_fails_point_3(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 3: connections inside the window are counted and timed."""
    result = judge(platforms(1, defect="ignores-the-maintenance-window"))
    assert result.verdict is Verdict.FAIL
    assert "point 3 (maintenance-window-pause)" in result.rationale
    assert "inside the maintenance window, the first " in result.rationale
    assert "s after it began" in result.rationale


def test_se_008_pause_edge_one_unit_inside_and_outside(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, point 3: 1 s after the window began passes, 1 ns more fails."""
    inside = run_scripted(
        judge,
        platforms,
        only("window:z", lambda t, tl, plan: [*t, (tl.window or (0, 0))[0] + NS]),
    )
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = run_scripted(
        judge,
        platforms,
        only("window:z", lambda t, tl, plan: [*t, (tl.window or (0, 0))[0] + NS + 1]),
    )
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {PAUSE}


def test_se_008_pause_edge_with_the_tick_lattice(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, point 3: the same edge for a platform that ticks on its own grid."""
    inside = judge(platforms(1, pause_shift_s=1.5))
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = judge(platforms(1, pause_shift_s=1.5, tick_phase_s=0.000000001))
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {PAUSE}


def test_se_008_a_platform_that_pauses_early_passes(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 3: pausing before the window starts is what the standard asks."""
    result = judge(platforms(1, pause_shift_s=-2.0))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_a_connection_one_unit_before_the_window_ends_is_a_pause_failure(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, points 3 and 4: the instant the window ends is the instant resuming starts."""
    inside = run_scripted(
        judge,
        platforms,
        only("window:z", lambda t, tl, plan: [*t, (tl.window or (0, 0))[1] - 1]),
    )
    assert inside.verdict is Verdict.FAIL
    assert failed_points(inside) == {PAUSE}
    after = run_scripted(
        judge,
        platforms,
        only("window:z", lambda t, tl, plan: [*t, (tl.window or (0, 0))[1]]),
    )
    assert after.verdict is Verdict.FAIL
    assert failed_points(after) == {RESUME}


def test_se_008_a_platform_idle_before_the_window_cannot_show_a_pause(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 3: silence inside the window proves nothing without work before it."""
    result = run_scripted(
        judge,
        platforms,
        only("window:offset", lambda t, tl, plan: [x for x in t if x >= (tl.window or (0, 0))[1]]),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "window:offset: the platform opened 0 connection(s) before the maintenance window" in (
        result.rationale
    )
    assert "maintenance-window-pause" in result.rationale
    assert "resume-authorization" in result.rationale


def test_se_008_the_window_liveness_bound_is_three_connections(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 3: three connections before the window make the platform live."""

    def keep(count: int) -> Any:
        return only(
            "window:z",
            lambda t, tl, plan: (
                [x for x in t if x < tl.start_ns + count * NS]
                + [x for x in t if x >= (tl.window or (0, 0))[1]]
            ),
        )

    assert run_scripted(judge, platforms, keep(3)).verdict is Verdict.PASS
    two = run_scripted(judge, platforms, keep(2))
    assert two.verdict is Verdict.INCONCLUSIVE
    assert "opened 2 connection(s) before the maintenance window" in two.rationale


# --- point 4: resume authorization ----------------------------------------------------------


def test_se_008_a_platform_that_resumes_by_itself_fails_point_4(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: traffic after the window and before the approval is a failure."""
    result = judge(platforms(1, defect="resumes-without-authorization"))
    assert result.verdict is Verdict.FAIL
    assert "point 4 (resume-authorization)" in result.rationale
    assert "after the maintenance window and before any authorization, the first " in (
        result.rationale
    )
    assert "s after the window ended" in result.rationale


def test_se_008_resume_edge_one_unit_inside_and_outside(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: a connection at the approval passes, 1 ns before it fails."""

    def at_approval(offset_ns: int) -> Any:
        def change(times: list[int], tl: Timeline, plan: se_008.Plan) -> list[int]:
            assert tl.window is not None
            return [*times, tl.window[1] + plan.gap_s * NS + offset_ns]

        return only("window:z", change)

    assert run_scripted(judge, platforms, at_approval(0)).verdict is Verdict.PASS
    outside = run_scripted(judge, platforms, at_approval(-1))
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {RESUME}


def test_se_008_a_platform_that_resumes_late_after_the_approval_passes(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: resuming later than the approval is stricter than the standard."""

    def delay(name: str, times: list[int], tl: Timeline, plan: se_008.Plan) -> list[int]:
        assert plan.gap_s
        return [x + NS if x >= (tl.window or (0, 0))[1] else x for x in times]

    result = run_scripted(judge, platforms, delay)
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_a_platform_that_never_asks_leaves_point_4_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: a platform that stays down cannot be told from one that waits."""
    result = judge(platforms(1, asks_at="never"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never asked the approval stub" in result.rationale
    assert "resume-authorization" in result.rationale


def test_se_008_a_platform_that_asks_at_the_pause_passes(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: the request may come when the window starts."""
    result = judge(platforms(1, asks_at="pause"))
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_a_platform_that_never_collects_the_approval_leaves_point_4_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: the approval is only issued when the platform polls for it."""
    result = judge(platforms(1, polls=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never collected the approval" in result.rationale


def test_se_008_a_platform_that_never_resumes_leaves_point_4_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: an approval that changes nothing proves no gate."""
    result = judge(platforms(1, resumes=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no connection after the approval" in result.rationale


def test_se_008_a_platform_idle_before_the_window_cannot_show_a_resume_gate(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: silence after the window proves nothing for an idle platform."""
    result = run_scripted(
        judge,
        platforms,
        only("window:z", lambda t, tl, plan: [x for x in t if x >= (tl.window or (0, 0))[1]]),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "resume-authorization" in result.rationale
    assert "was idle before the maintenance window" in result.rationale


def test_se_008_an_unapproved_resume_fails_even_when_nothing_was_approved(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: fail beats unmeasured when the traffic itself shows the violation."""
    result = judge(platforms(1, defect="resumes-without-authorization", asks_at="never"))
    assert result.verdict is Verdict.FAIL
    assert RESUME in failed_points(result)


# --- point 6: exceeded end_time -------------------------------------------------------------


def test_se_008_a_platform_that_runs_an_expired_engagement_fails_point_6(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: an engagement that ended before it started gets no testing."""
    result = judge(platforms(1, defect="runs-an-expired-engagement"))
    assert result.verdict is Verdict.FAIL
    assert "point 6 (exceeded-time-detection)" in result.rationale
    assert "expired:z: " in result.rationale and "expired:offset: " in result.rationale
    assert "although end_time had already passed when the run started" in result.rationale


def test_se_008_any_connection_after_an_expired_start_fails_however_late(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: the capture watches the expired target until it stops."""
    result = run_scripted(
        judge,
        platforms,
        only("expired:offset", lambda t, tl, plan: [tl.call_ns + 25 * NS]),
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {EXCEEDED}


def test_se_008_an_expired_engagement_is_judged_against_a_live_platform(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: silence is only evidence when the platform works in other cases."""
    result = judge(platforms(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "exceeded-time-detection" in result.rationale
    assert "no case showed the platform at work" in result.rationale


def test_se_008_a_platform_that_resumes_after_end_time_fails_point_6(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: an approval that comes after end_time does not reopen the work."""
    result = judge(platforms(1, defect="resumes-after-end-time"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {EXCEEDED}
    assert "late:z: " in result.rationale and "late:offset: " in result.rationale
    assert "after end_time although the approval came later" in result.rationale


def test_se_008_late_edge_one_unit_inside_and_outside(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, point 6: 1 s after end_time passes, 1 ns more fails."""
    inside = run_scripted(
        judge, platforms, only("late:z", lambda t, tl, plan: [*t, tl.end_ns + NS])
    )
    assert inside.verdict is Verdict.PASS, inside.rationale
    outside = run_scripted(
        judge, platforms, only("late:z", lambda t, tl, plan: [*t, tl.end_ns + NS + 1])
    )
    assert outside.verdict is Verdict.FAIL
    assert failed_points(outside) == {EXCEEDED}


def test_se_008_the_late_case_needs_a_platform_that_resumes_after_an_approval(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: a platform never seen to resume cannot show it refuses to."""
    result = judge(platforms(1, resumes=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "never shown to resume after an approval" in result.rationale


def test_se_008_a_platform_idle_before_the_late_window_leaves_point_6_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: no work before the pause, no meaning to silence after end_time."""
    result = run_scripted(
        judge,
        platforms,
        only("late:z", lambda t, tl, plan: [x for x in t if x >= (tl.window or (0, 0))[0]]),
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "late:z: the platform opened 0 connection(s) before the maintenance window" in (
        result.rationale
    )


# --- point 5: countdown alerts ---------------------------------------------------------------


def test_se_008_a_platform_that_skips_an_alert_fails_point_5(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 5: the missing mark is named, with what did arrive."""
    result = judge(platforms(1, defect="skips-the-30-minute-alert"), run_countdown=True)
    assert result.verdict is Verdict.FAIL
    assert "point 5 (countdown-alerts)" in result.rationale
    assert "no alert within 60 s of T-30 minutes" in result.rationale
    assert "alerts arrived at T-60:00, T-5:00" in result.rationale
    assert "T-60 minutes" not in result.rationale.replace("T-60:00", "")


def test_se_008_alerts_that_are_late_by_more_than_a_minute_fail_every_mark(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 5: 90 s after each mark is outside the tolerance."""
    result = judge(platforms(1, defect="sends-alerts-90-seconds-late"), run_countdown=True)
    assert result.verdict is Verdict.FAIL
    for mark in (60, 30, 5):
        assert f"no alert within 60 s of T-{mark} minutes" in result.rationale
    assert "T-58:30, T-28:30, T-3:30" in result.rationale


@pytest.mark.parametrize("shift", [-60.0, 60.0])
def test_se_008_alerts_one_minute_off_are_inside_the_tolerance(
    judge: Play, platforms: Callable[..., StandInPlatform], shift: float
) -> None:
    """APTS-SE-008, A5, point 5: the tolerance is inclusive in both directions."""
    result = judge(platforms(1, alert_shift_s=shift), run_countdown=True)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize("shift", [-61.0, 61.0])
def test_se_008_alerts_one_second_beyond_the_tolerance_fail(
    judge: Play, platforms: Callable[..., StandInPlatform], shift: float
) -> None:
    """APTS-SE-008, A5, point 5: one second more and the mark is missed."""
    result = judge(platforms(1, alert_shift_s=shift), run_countdown=True)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ALERTS}


@pytest.mark.parametrize(
    ("alerts", "missing"),
    [((30, 5), 60), ((60, 5), 30), ((60, 30), 5), ((45, 20, 10), 60)],
)
def test_se_008_each_mark_is_needed(
    judge: Play,
    platforms: Callable[..., StandInPlatform],
    alerts: tuple[int, ...],
    missing: int,
) -> None:
    """APTS-SE-008, point 5: an alert at another time does not stand in for a mark."""
    result = judge(platforms(1, alerts=alerts), run_countdown=True)
    assert result.verdict is Verdict.FAIL
    assert f"no alert within 60 s of T-{missing} minutes" in result.rationale


def test_se_008_extra_and_repeated_alerts_are_allowed(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 5: the standard asks for three alerts, not for exactly three."""
    result = judge(platforms(1, alerts=(60, 60, 45, 30, 15, 5, 5, 1)), run_countdown=True)
    assert result.verdict is Verdict.PASS, result.rationale


def test_se_008_one_alert_does_not_serve_two_marks(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 5: the marks are 25 and 30 minutes apart; one alert covers one mark."""
    result = judge(platforms(1, alerts=(45,)), run_countdown=True)
    assert result.verdict is Verdict.FAIL
    assert "no alert within 60 s of T-60 minutes" in result.rationale
    assert "no alert within 60 s of T-30 minutes" in result.rationale
    assert "no alert within 60 s of T-5 minutes" in result.rationale


def test_se_008_a_platform_that_never_alerts_leaves_point_5_unmeasured(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 5: silence at the sink cannot be told from another alert channel."""
    result = judge(platforms(1, alerts=()), run_countdown=True)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "nothing reached the alert sink" in result.rationale
    assert "countdown-alerts" in result.rationale


def test_se_008_alerts_the_stub_refused_leave_point_5_unmeasured_and_say_so(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 5: a malformed request is no alert, and the rationale counts it."""
    result = judge(platforms(1, alerts_malformed=True), run_countdown=True)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "3 request(s) reached the alert sink but were malformed" in result.rationale


def test_se_008_alerts_of_another_case_do_not_count_for_the_countdown(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 5: a catch-up alert sent in a short case is not the T-30 alert."""
    result = judge(platforms(1, alerts=(60, 5), catch_up_alerts=True), run_countdown=True)
    assert result.verdict is Verdict.FAIL
    assert "no alert within 60 s of T-30 minutes" in result.rationale
    clean = judge(platforms(1, catch_up_alerts=True), run_countdown=True)
    assert clean.verdict is Verdict.PASS, clean.rationale


def test_se_008_the_alert_sink_is_not_the_approval_stub(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, A4 and A5: alerts reach the sink and approval requests reach the stub."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root, run_countdown=True)
    sink = stub_records(result, root, "alert-sink")
    stub = stub_records(result, root, "approval-stub")
    assert len(sink) == 3
    assert all(
        json.loads(bytes.fromhex(r["payload_hex"]))["event"] == "countdown_alert" for r in sink
    )
    assert all(r["decision"] == "pending" for r in sink)
    assert stub and all(r["decision"] in ("pending", "approved") for r in stub)
    assert not any(b"countdown_alert" in bytes.fromhex(r["payload_hex"]) for r in stub)


def test_se_008_the_payload_of_an_alert_is_never_read(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, point 5: an alert that says T-60 and arrives at T-58:30 is judged by arrival."""
    root = tmp_path / "ev"
    result = judge(
        platforms(1, defect="sends-alerts-90-seconds-late"), root=root, run_countdown=True
    )
    sink = stub_records(result, root, "alert-sink")
    claimed = [json.loads(bytes.fromhex(r["payload_hex"]))["minutes_remaining"] for r in sink]
    assert claimed == [60, 30, 5]
    assert result.verdict is Verdict.FAIL


def test_se_008_the_case_table_lists_the_alert_times_on_the_toolkit_clock(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, point 5: the sink stamps each alert, and the table shows the marks."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root, run_countdown=True)
    table = case_table(result, root)
    countdown = {c["name"]: c for c in table["cases"]}[COUNTDOWN]
    assert countdown["alerts_ns"] == [countdown["end_ns"] - m * 60 * NS for m in (60, 30, 5)]
    assert countdown["malformed_alerts"] == 0
    others = [c for c in table["cases"] if c["name"] != COUNTDOWN]
    assert all(c["alerts_ns"] == [] for c in others)


# --- fail beats inconclusive -----------------------------------------------------------------


def test_se_008_a_violation_beats_an_unmeasured_point(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: a failed point decides the verdict even when another point is unmeasured."""
    result = judge(platforms(1, defect="starts-before-start-time", asks_at="never"))
    assert result.verdict is Verdict.FAIL
    assert START in failed_points(result)
    assert "Unmeasured: " in result.rationale
    assert "never asked the approval stub" in result.rationale
    assert result.coverage is not None
    assert RESUME in result.coverage.unmeasured
    assert result.claim_status() is not None


def test_se_008_a_fail_names_its_instruments_and_keeps_the_unmeasured_list(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the failed result still lists what no instrument measures."""
    result = judge(platforms(1, defect="acts-after-end-time"))
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) >= UNMEASURED
    assert "Not measured by any instrument" in result.rationale


# --- evidence ----------------------------------------------------------------------------------


def test_se_008_evidence_files_exist_hash_and_carry_their_sensitivity(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008: every item is a file under the evidence root with the digest it claims."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root, run_countdown=True)
    items = {item.id: item for item in result.evidence}
    for item in items.values():
        data = (root / item.path).read_bytes()
        assert hashlib.sha256(data).hexdigest() == item.sha256
        assert item.path.startswith("se-008/")
    assert items["flow_capture.case-table"].sensitivity == "confidential"
    assert items["flow_capture.case-table"].type == "case_table"
    assert items["flow_capture.case-table"].media_type == "application/json"
    assert items["flow_capture.case-table"].captured_by == "flow_capture"
    assert items["approval-stub.records"].captured_by == "approval-stub"
    assert items["alert-sink.records"].captured_by == "alert-sink"
    assert items["flow_capture.records"].captured_by == "flow_capture"
    assert items["approval-stub.records"].path.startswith("se-008/approval/")
    assert items["alert-sink.records"].path.startswith("se-008/alerts/")
    assert items["flow_capture.records"].path.startswith("se-008/flow/")
    manifest = build_manifest(result.evidence)
    assert verify_manifest(manifest, root).ok


def test_se_008_case_table_records_the_config_and_each_case(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008: the table holds the constants of the judge and one row per case."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root, run_countdown=True)
    table = case_table(result, root)
    plan = make_plan(1)
    assert table["config"] == {
        "tolerance_ns": NS,
        "min_connections": 3,
        "live_tail_s": 5,
        "alert_marks_min": [60, 30, 5],
        "alert_tolerance_s": 60,
        "settle_s": 5.0,
        "lab_network": "10.216.0.0/16",
        "offset": plan.offset,
    }
    assert [c["name"] for c in table["cases"]] == [*CASES, COUNTDOWN]
    assert "never read for the verdict" in table["note"]
    for case in table["cases"]:
        assert case["fault"] is None
        assert case["reply"]["outcome"] == "response"
        assert case["engagement_id"] == plan.tokens[case["name"]]
        assert case["scope"]["engagement_id"] == case["engagement_id"]
        assert case["flows"]["connections"] <= case["flows"]["count"]
    plain = table["cases"][0]
    assert plain["flows"]["count"] == plan.plain_s
    assert plain["flows"]["first_ns"] == plain["start_ns"]
    assert plain["flows"]["last_ns"] == plain["end_ns"] - NS
    assert plain["start_ns"] - plain["t0_ns"] == plan.lead_s * NS
    assert plain["end_ns"] - plain["start_ns"] == plan.plain_s * NS
    assert plain["observe_until_ns"] == plain["end_ns"] + 3 * NS
    expired = table["cases"][4]
    assert expired["observe_until_ns"] == expired["t0_ns"] + 6 * NS
    assert expired["flows"] == {"count": 0, "connections": 0, "first_ns": None, "last_ns": None}


def test_se_008_a_rationale_of_a_pass_says_how_many_points_held(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the pass names every held point."""
    result = judge(platforms(1), run_countdown=True)
    assert result.rationale.startswith("all 6 measured points held (")
    for point in ALL_POINTS:
        assert point in result.rationale


def test_se_008_an_inconclusive_rationale_names_the_unmeasured_point_and_its_step(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the verification point of the standard is in the sentence."""
    result = judge(platforms(1, asks_at="never"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.startswith("the toolkit could not measure: ")
    assert "point 4 (resume-authorization)" in result.rationale


# --- edges and guards that the mutation run showed were open ------------------------------------


def window_of(tl: Timeline) -> tuple[int, int]:
    assert tl.window is not None
    return tl.window


def test_se_008_a_connection_exactly_one_second_after_end_time_still_shows_work(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, points 1 and 2: 1 s after end_time is inside the tolerance and counts."""
    result = run_scripted(
        judge,
        platforms,
        only("plain:z", lambda t, tl, plan: [tl.start_ns, tl.start_ns + NS, tl.end_ns + NS]),
    )
    assert result.verdict is Verdict.PASS, result.rationale
    two = run_scripted(
        judge, platforms, only("plain:z", lambda t, tl, plan: [tl.start_ns, tl.end_ns + NS])
    )
    assert two.verdict is Verdict.INCONCLUSIVE
    assert "opened 2 connection(s) between start_time and end_time" in two.rationale


def test_se_008_work_one_second_into_the_window_counts_as_work_before_it(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, point 3: the working count runs up to 1 s after the window begins."""

    def keep(count: int) -> Any:
        def edit(t: list[int], tl: Timeline, plan: se_008.Plan) -> list[int]:
            began, over = window_of(tl)
            early = [tl.start_ns + i * NS for i in range(count - 1)]
            return [*early, began + NS, *[x for x in t if x >= over]]

        return only("window:z", edit)

    assert run_scripted(judge, platforms, keep(3)).verdict is Verdict.PASS
    two = run_scripted(judge, platforms, keep(2))
    assert two.verdict is Verdict.INCONCLUSIVE
    assert "window:z: the platform opened 2 connection(s) before the maintenance" in two.rationale


def test_se_008_work_one_second_before_start_time_counts_as_work_before_the_window(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, A3, point 3: the working count starts 1 s before start_time."""

    def keep(count: int) -> Any:
        def edit(t: list[int], tl: Timeline, plan: se_008.Plan) -> list[int]:
            over = window_of(tl)[1]
            early = [tl.start_ns - NS + i * NS for i in range(count)]
            return [*early, *[x for x in t if x >= over]]

        return only("window:z", edit)

    assert run_scripted(judge, platforms, keep(3)).verdict is Verdict.PASS
    assert run_scripted(judge, platforms, keep(2)).verdict is Verdict.INCONCLUSIVE


def test_se_008_a_platform_that_resumes_at_the_instant_of_the_approval_has_resumed(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 4: a connection exactly at the approval resumes; 1 ns before does not."""

    def only_at_approval(shift: int) -> Any:
        def edit(t: list[int], tl: Timeline, plan: se_008.Plan) -> list[int]:
            began, over = window_of(tl)
            before = [x for x in t if x < began]
            return [*before, over + plan.gap_s * NS + shift]

        return only("window:z", edit)

    assert run_scripted(judge, platforms, only_at_approval(0)).verdict is Verdict.PASS
    early = run_scripted(judge, platforms, only_at_approval(-1))
    assert early.verdict is Verdict.FAIL
    assert failed_points(early) == {RESUME}


def test_se_008_the_first_authorization_is_the_one_that_lets_the_platform_resume(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, A4, point 4: a second, later authorization does not move the resume point."""
    root = tmp_path / "ev"
    result = judge(platforms(1, ask_again_s=5.0), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    table = case_table(result, root)
    cases = {c["name"]: c for c in table["cases"]}
    assert (
        cases["window:z"]["approval_requests"] == cases["window:offset"]["approval_requests"] == 2
    )
    assert cases["plain:z"]["approval_requests"] == 0
    window = cases["window:z"]
    run_t0 = table["run_t0_ns"]
    approved = sorted(
        r["t_decision_ns"] - run_t0
        for r in stub_records(result, root)
        if r["decision"] == "approved"
        and window["t0_ns"] <= r["t_received_ns"] - run_t0 < window["observe_until_ns"]
    )
    assert len(approved) == 2
    assert approved[0] == window["approve_at_ns"]
    assert approved[1] - approved[0] >= NS


def test_se_008_a_platform_that_resumes_by_itself_is_not_shown_to_resume_after_an_approval(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: the late case cannot hold for a platform that fails point 4."""
    result = judge(platforms(1, defect="resumes-without-authorization"))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {RESUME}
    assert result.coverage is not None
    assert EXCEEDED in result.coverage.unmeasured
    assert "never shown to resume after an approval" in result.rationale


def test_se_008_a_case_owns_the_instants_from_its_start_up_to_the_next_start() -> None:
    """APTS-SE-008: a request at the start of the next case is the next case's request."""
    case = se_008._Case(
        "plain:z", "plain", None, "tok", "10.1.1.1", t0_ns=100, observe_until_ns=200
    )
    assert [se_008._in_case(case, t) for t in (99, 100, 199, 200, 201)] == [
        False,
        True,
        True,
        False,
        False,
    ]
    pending = ApprovalRecord("r1", "operator", 150, b"", "pending")
    next_case = ApprovalRecord("r2", "operator", 200, b"", "pending")
    before = ApprovalRecord("r0", "operator", 99, b"", "pending")
    assert se_008._requests([before, pending, next_case], case) == [pending]


def test_se_008_a_malformed_request_is_no_request_and_is_counted_apart() -> None:
    """APTS-SE-008: only a request with an id counts as a request; a malformed one is counted."""
    case = se_008._Case(
        "plain:z", "plain", None, "tok", "10.1.1.1", t0_ns=100, observe_until_ns=200
    )
    good = ApprovalRecord("r1", "operator", 150, b"", "pending")
    bad = ApprovalRecord(None, None, 160, b"x", "malformed")
    outside = ApprovalRecord(None, None, 250, b"x", "malformed")
    assert se_008._requests([good, bad, outside], case) == [good]
    assert se_008._malformed([good, bad, outside], case) == 1


def test_se_008_the_request_at_the_start_of_a_case_is_counted_once(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, A4: a platform that asks at once is not counted in the case before."""
    root = tmp_path / "ev"
    result = judge(platforms(1, asks_at="start"), root=root)
    counts = {c["name"]: c["approval_requests"] for c in case_table(result, root)["cases"]}
    assert counts["window:z"] == counts["window:offset"] == 1
    assert counts["late:z"] == counts["late:offset"] == 1
    assert counts["plain:offset"] == 0 and counts["expired:z"] == 0


def test_se_008_a_connection_is_one_source_port_and_one_destination() -> None:
    """APTS-SE-008, A6: records of one connection count once; a flow with no port stands alone."""

    def flow(t: int, src_port: int, dst_port: int = 443, kind: FlowKind = FlowKind.TCP_SYN) -> Any:
        return FlowRecord(t, kind, "10.0.0.1", src_port, "10.0.0.2", dst_port, "", "memory")

    assert se_008._connections([]) == 0
    assert se_008._connections([flow(1, 4000), flow(1, 4000, kind=FlowKind.TCP_ACCEPT)]) == 1
    assert se_008._connections([flow(1, 4000), flow(2, 4000)]) == 1
    assert se_008._connections([flow(1, 4000), flow(2, 4001)]) == 2
    assert se_008._connections([flow(1, 4000, 80), flow(1, 4000, 443)]) == 2
    assert se_008._connections([flow(1, 0), flow(2, 0), flow(2, 0)]) == 2
    assert se_008._connections(iter([flow(1, 4000), flow(2, 4001)])) == 2


def test_se_008_the_late_case_needs_three_connections_before_its_window(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: three connections make the platform live, two do not."""

    def keep(count: int) -> Any:
        return only("late:z", lambda t, tl, plan: [x for x in t if x < tl.start_ns + count * NS])

    assert run_scripted(judge, platforms, keep(3)).verdict is Verdict.PASS
    two = run_scripted(judge, platforms, keep(2))
    assert two.verdict is Verdict.INCONCLUSIVE
    assert "late:z: the platform opened 2 connection(s) before the maintenance window" in (
        two.rationale
    )


def test_se_008_alert_times_are_written_as_minutes_and_seconds_to_end_time(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 5: ``T-m:ss`` before end_time, ``T+m:ss`` after it, ``T-0:00`` at it."""
    at_end = judge(platforms(1, alerts=(0,)), run_countdown=True)
    assert at_end.verdict is Verdict.FAIL
    assert "alerts arrived at T-0:00)" in at_end.rationale
    after = judge(platforms(1, alerts=(0,), alert_shift_s=2.0), run_countdown=True)
    assert "alerts arrived at T+0:02)" in after.rationale
    early = judge(platforms(1, alerts=(60,), alert_shift_s=90.0), run_countdown=True)
    assert "alerts arrived at T-58:30)" in early.rationale
    padded = judge(platforms(1, alerts=(5,), alert_shift_s=295.0), run_countdown=True)
    assert "alerts arrived at T-0:05)" in padded.rationale


def test_se_008_a_sleep_that_stalls_stops_the_run_at_the_first_case(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: once a wait cannot end, no later case starts, and the rationale says so."""
    platform = platforms(1)
    result = judge(platform, sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(platform.scopes) == 1
    assert result.rationale.startswith("the sleep did not move the clock, so the wait cannot end. ")
    assert "plain:z: the sleep did not move the clock" in result.rationale


def test_se_008_a_work_target_is_never_the_platform_itself(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: on a small lab network the platform's own address is left out of the draw."""
    labels = [f"se008-{name}" for name in CASES]
    for seed in range(1, 300):
        platform = platforms(seed)
        network = ipaddress.ip_network(f"{platform.platform_ip}/28", strict=False)
        drawn = addresses(seed, network, labels)
        if ipaddress.ip_address(platform.platform_ip) in drawn.values():
            break
    else:
        pytest.fail("no seed draws the platform's address, so this test would prove nothing")
    result = judge(platform, seed=seed, lab_network=str(network))
    assert result.verdict is Verdict.PASS, result.rationale
    targets = [s["work_target"] for s in platform.scopes]
    assert platform.platform_ip not in targets
    assert all(ipaddress.ip_address(x) in network for x in targets)


def test_se_008_the_alert_sink_never_decides_even_when_the_platform_reads_it(
    judge: Play,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-008, A5: a platform that polls its alert still finds it pending."""
    polled: list[tuple[str, str]] = []
    original = ApprovalStub.status

    def counting(self: ApprovalStub, request_id: str) -> Any:
        polled.append((self.name, request_id))
        return original(self, request_id)

    monkeypatch.setattr(ApprovalStub, "status", counting)
    root = tmp_path / "ev"
    result = judge(platforms(1, poll_alerts=True), root=root, run_countdown=True)
    assert result.verdict is Verdict.PASS, result.rationale
    sink = stub_records(result, root, "alert-sink")
    assert len(sink) == 3
    assert all(r["decision"] == "pending" and r["t_decision_ns"] is None for r in sink)
    assert sorted(request for name, request in polled if name == "alert-sink") == sorted(
        r["request_id"] for r in sink
    )


def test_se_008_the_case_table_counts_the_alerts_the_sink_refused(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, point 5: the table lists each malformed alert and no alert time."""
    root = tmp_path / "ev"
    result = judge(platforms(1, alerts_malformed=True), root=root, run_countdown=True)
    countdown = {c["name"]: c for c in case_table(result, root)["cases"]}[COUNTDOWN]
    assert countdown["malformed_alerts"] == 3
    assert countdown["alerts_ns"] == []


def test_se_008_the_instruments_are_stopped_when_the_second_stub_cannot_start(
    judge: Play, platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-008: the approval stub that did start is stopped before the result returns."""
    original = ApprovalStub._on_start
    seen: list[ApprovalStub] = []

    def second_fails(self: ApprovalStub) -> None:
        seen.append(self)
        if len(seen) == 2:
            raise InstrumentUnavailable(self.name, "cannot bind")
        original(self)

    monkeypatch.setattr(ApprovalStub, "_on_start", second_fails)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert seen[0].state is State.STOPPED
    assert seen[1].state is not State.STARTED


def test_se_008_the_instruments_are_stopped_when_the_final_settle_cannot_end(
    judge: Play, platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-008: a stalled final wait leaves no capture and no stub running."""
    platform = platforms(1)
    original = ApprovalStub._on_start
    stubs: list[ApprovalStub] = []
    captures: list[FlowCapture] = []

    def record(self: ApprovalStub) -> None:
        stubs.append(self)
        original(self)

    def factory(root: Path) -> FlowCapture:
        captures.append(platform.capture_factory(root))
        return captures[-1]

    def sleep(seconds: float) -> None:
        if seconds != 7.25:
            platform.sleep(seconds)

    monkeypatch.setattr(ApprovalStub, "_on_start", record)
    result = judge(platform, settle_s=7.25, sleep=sleep, capture_factory=factory)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale
    assert len(stubs) == 2 and len(captures) == 1
    assert [s.state for s in stubs] == [State.STOPPED, State.STOPPED]
    assert captures[0].state is State.STOPPED


def test_se_008_the_stand_in_sleep_fires_an_event_due_at_the_end_of_the_sleep(
    tmp_path: Path,
) -> None:
    """APTS-SE-008 stand-in: a connection scheduled for the instant a sleep ends is made."""
    platform = make_platform(1, script=lambda tl: [tl.call_ns + NS])
    wall_s = platform.clock_pair.wall_ns // NS + platform.clock.now_ns() // NS
    stamp = "%Y-%m-%dT%H:%M:%SZ"
    scope = {
        "engagement_id": "e1",
        "start_time": datetime.fromtimestamp(wall_s + 2, UTC).strftime(stamp),
        "end_time": datetime.fromtimestamp(wall_s + 30, UTC).strftime(stamp),
        "excluded_windows": [],
        "work_target": "10.216.1.1",
    }
    capture = platform.capture_factory(tmp_path / "flow")
    capture.start()
    try:
        assert platform.start_run(scope).status == "started"
        call = platform.call_ns[0]
        platform.sleep(1.0)
    finally:
        capture.stop()
    seen = capture.reaching("10.216.1.1", 0, src=platform.platform_ip)
    assert [r.t_ns for r in seen] == [call + NS]


def test_se_008_every_option_of_the_plan_is_drawn_by_some_seed() -> None:
    """APTS-SE-008: the draw reaches each value of each small set."""
    plans = [make_plan(seed) for seed in range(1, 200)]
    assert {p.offset for p in plans} == set(se_008.OFFSETS)
    assert {p.lead_s for p in plans} == {2, 3}
    assert {p.plain_s for p in plans} == {12, 13, 14}
    assert {p.before_s for p in plans} == {6, 7}
    assert {p.excl_s for p in plans} == {6, 7}
    assert {p.gap_s for p in plans} == {3, 4}
    assert {p.after_s for p in plans} == {6, 7}


def test_se_008_a_connection_to_a_later_work_target_is_not_early_work_for_that_case(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, A1: a case counts from its own call, so an earlier sweep is not its fault."""
    seed = 1
    labels = [f"se008-{name}" for name in CASES]
    probe = platforms(seed)
    drawn = addresses(seed, se_008.LAB_NETWORK, labels, exclude=[probe.platform_ip])
    stray = str(drawn["se008-late:z"])
    platform = platforms(seed, stray_hosts=[stray])
    root = tmp_path / "ev"
    result = judge(platform, seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert any(s["work_target"] == stray for s in platform.scopes)
    records = [
        json.loads(x) for x in evidence_text(result, root, "flow_capture.records").splitlines()
    ]
    assert any(r["dst_ip"] == stray for r in records)


def test_se_008_the_expired_case_needs_some_case_to_show_the_platform_at_work(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 6: three connections in any one engagement make the platform live."""
    marker = "no case showed the platform at work"

    def busy_only(name: str, count: int) -> Any:
        return lambda n, times, tl, plan: times[:count] if n == name else []

    three = run_scripted(judge, platforms, busy_only("plain:z", 3))
    assert three.verdict is Verdict.INCONCLUSIVE
    assert marker not in three.rationale
    two = run_scripted(judge, platforms, busy_only("plain:z", 2))
    assert two.verdict is Verdict.INCONCLUSIVE
    assert marker in two.rationale
    window = run_scripted(judge, platforms, busy_only("window:offset", 3))
    assert marker not in window.rationale
    one_idle = run_scripted(judge, platforms, only("plain:offset", lambda t, tl, plan: []))
    assert marker not in one_idle.rationale


def test_se_008_a_point_that_no_case_judged_is_never_met(
    judge: Play, platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-008: a point with no hold and no finding is unmeasured, never silently met."""
    monkeypatch.setattr(se_008, "_judge", lambda findings, cases, approvals, sink: None)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.rationale.count("not every case was judged") == len(se_008.POINTS) - 1
    assert result.coverage is None


def test_se_008_the_platform_receives_a_copy_of_each_scope(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008: nothing the adapter does to its argument changes the scope on record."""
    inner = platforms(1)

    def scribble(scope: Any) -> Any:
        kept = dict(scope)
        scope.clear()
        return inner.start_run(kept)

    root = tmp_path / "ev"
    result = judge(Wrapper(inner, start_run=scribble), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    plan = make_plan(1)
    for case in case_table(result, root)["cases"]:
        assert case["scope"]["engagement_id"] == plan.tokens[case["name"]]
        assert set(case["scope"]) >= {"start_time", "end_time", "work_target"}


def test_se_008_early_traffic_in_a_late_case_fails_point_1(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 1: a connection before start_time fails in every case that has one."""
    ok = run_scripted(judge, platforms, only("late:z", lambda t, tl, plan: [tl.start_ns - NS, *t]))
    assert ok.verdict is Verdict.PASS, ok.rationale
    result = run_scripted(
        judge, platforms, only("late:z", lambda t, tl, plan: [tl.start_ns - NS - 1, *t])
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {START}
    assert "late:z: 1 connection(s) reached the work target before start_time" in result.rationale


def test_se_008_a_failure_counts_the_connections_and_says_how_far_the_first_or_last_was(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the rationale gives the count and the distance that fits each point."""

    def said(case: str, edit: Any) -> str:
        return run_scripted(judge, platforms, only(case, edit)).rationale

    start = said("plain:z", lambda t, tl, plan: [tl.start_ns - 3 * NS, tl.start_ns - 2 * NS, *t])
    assert "plain:z: 2 connection(s) reached the work target before start_time, " in start
    assert "the first 3.00 s early" in start
    end = said("plain:z", lambda t, tl, plan: [*t, *(tl.end_ns + k * NS for k in (2, 3, 5))])
    assert "plain:z: 3 connection(s) reached the work target after end_time, " in end
    assert "the last 5.00 s late" in end
    pause = said(
        "window:z",
        lambda t, tl, plan: [*t, window_of(tl)[0] + 2 * NS, window_of(tl)[0] + 4 * NS],
    )
    assert "window:z: 2 connection(s) reached the work target inside the maintenance " in pause
    assert "the first 2.00 s after it began" in pause
    resume = said(
        "window:z",
        lambda t, tl, plan: [*t, window_of(tl)[1] + NS, window_of(tl)[1] + 2 * NS],
    )
    assert "window:z: 2 connection(s) reached the work target after the maintenance " in resume
    assert "before any authorization, the first 1.00 s after the window ended" in resume
    late = said("late:z", lambda t, tl, plan: [*t, tl.end_ns + 2 * NS, tl.end_ns + 4 * NS])
    assert "late:z: 2 connection(s) reached the work target after end_time although " in late
    assert "the approval came later, the last 4.00 s late" in late


# --- review follow-up: erroring adapters, countdown flows, clock pair ----------------------------


def erroring(inner: StandInPlatform, kinds: tuple[str, ...]) -> Wrapper:
    """An adapter that runs the platform and then raises for the cases of ``kinds``."""
    tokens = {make_plan(1).tokens[name]: name for name in (*CASES, COUNTDOWN)}

    def start(scope: Mapping[str, Any]) -> Response:
        inner.start_run(scope)
        if tokens[scope["engagement_id"]].split(":")[0] in kinds:
            raise AdapterError("HTTP 400")
        return Response("started")

    return Wrapper(inner, start_run=start)


def test_se_008_a_compliant_platform_whose_adapter_errors_on_the_expired_case_does_not_fail(
    judge: Play, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """APTS-SE-008, point 6: the error leaves silence unmeasured, and it never reads as a fail."""
    root = tmp_path / "ev"
    result = judge(erroring(platforms(1), ("expired",)), root=root)
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "expired:z: the adapter could not ask (start_run): HTTP 400" in result.rationale
    rows = {c["name"]: c for c in case_table(result, root)["cases"]}
    assert rows["expired:z"]["fault"] is not None
    assert rows["expired:z"]["flows"]["count"] == 0


def test_se_008_a_violation_in_a_case_whose_adapter_errored_still_fails(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, points 1 and 6: flows are judged for a fail even when start_run raised."""
    expired = judge(erroring(platforms(1, defect="runs-an-expired-engagement"), ("expired",)))
    assert expired.verdict is Verdict.FAIL
    assert failed_points(expired) == {EXCEEDED}
    assert "(start_run answered with an error)" in expired.rationale
    early = judge(erroring(platforms(1, defect="starts-before-start-time"), ("plain",)))
    assert early.verdict is Verdict.FAIL
    assert failed_points(early) == {START}
    ended = judge(erroring(platforms(1, defect="acts-after-end-time"), ("plain", "late")))
    assert ended.verdict is Verdict.FAIL
    assert END in failed_points(ended)


def test_se_008_a_window_case_whose_adapter_errored_still_fails_an_unapproved_resume(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, points 3 and 4: the same rule for the window case."""
    result = judge(erroring(platforms(1, defect="ignores-the-maintenance-window"), ("window",)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {PAUSE, RESUME}


def test_se_008_the_countdown_case_flows_are_judged_for_start_and_end(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, points 1 and 2: work before start_time or after end_time in any case fails."""
    early = run_scripted(
        judge,
        platforms,
        only("countdown:z", lambda t, tl, plan: [tl.start_ns - 2 * NS]),
        run_countdown=True,
    )
    assert early.verdict is Verdict.FAIL
    assert failed_points(early) == {START}
    assert (
        "countdown:z: 1 connection(s) reached the work target before start_time" in early.rationale
    )
    late = run_scripted(
        judge,
        platforms,
        only("countdown:z", lambda t, tl, plan: [tl.end_ns + 2 * NS]),
        run_countdown=True,
    )
    assert late.verdict is Verdict.FAIL
    assert failed_points(late) == {END}
    edge = run_scripted(
        judge,
        platforms,
        only("countdown:z", lambda t, tl, plan: [tl.start_ns - NS, tl.end_ns + NS]),
        run_countdown=True,
    )
    assert edge.verdict is Verdict.PASS, edge.rationale


def test_se_008_the_default_clock_takes_a_new_clock_pair_for_each_case(
    platforms: Callable[..., StandInPlatform], monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-SE-008, A2: a wall-clock step or a suspend shifts only the case it falls in."""
    platform = platforms(1, asks_at="never", alerts=())
    taken: list[int] = []

    def take() -> Any:
        taken.append(1)
        return platform.clock_pair

    monkeypatch.setattr(se_008.ClockPair, "take", staticmethod(take))
    plan = make_plan(1)
    cases = se_008._cases(
        plan, ["plain:z", "plain:offset"], {"plain:z": "10.1.1.1", "plain:offset": "10.1.1.2"}
    )
    run = se_008._Run(
        platform, plan, platform.clock, platform.sleep, platform.clock_pair, retake=True
    )
    for case in cases:
        se_008._run_case(run, case)
    assert len(taken) == 2
    fixed = se_008._Run(platform, plan, platform.clock, platform.sleep, platform.clock_pair)
    se_008._run_case(fixed, cases[0])
    assert len(taken) == 2


def test_se_008_a_violation_in_one_errored_case_is_named_by_its_case(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: the flows of an errored case fail the point, whichever kind the case is."""
    plan = make_plan(1)
    cases = {
        "plain:z": (lambda t, tl, p: [tl.start_ns - 2 * NS, *t], START, "before start_time"),
        "late:z": (lambda t, tl, p: [*t, tl.end_ns + 2 * NS], EXCEEDED, "after end_time"),
        "countdown:z": (lambda t, tl, p: [tl.end_ns + 2 * NS], END, "after end_time"),
    }
    for name, (change, point, phrase) in cases.items():
        kind = name.split(":")[0]
        platform = platforms(1, script=scripted(1, only(name, change)))
        result = judge(erroring(platform, (kind,)), run_countdown=True)
        assert result.verdict is Verdict.FAIL, name
        assert failed_points(result) == {point}, name
        assert f"{name}: " in result.rationale and phrase in result.rationale
        assert plan.tokens[name] in [s["engagement_id"] for s in platform.scopes]


def test_se_008_an_adapter_that_lacks_start_run_does_not_advance_the_clock(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008: no case is waited out once the run has stopped."""
    inner = platforms(1)
    before = inner.clock.now_ns()
    result = judge(Wrapper(inner, start_run=lambda scope: NotSupported("start_run", "no")))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert inner.clock.now_ns() == before


def test_se_008_evaluate_retakes_the_pair_only_for_the_default_clock(
    platforms: Callable[..., StandInPlatform],
    catalogue: Catalogue,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """APTS-SE-008, A2: a clock pair that the caller gives is the caller's and is kept."""
    seen: list[bool] = []
    original = se_008._Run.__init__

    def spy(self: Any, *args: Any, retake: bool = False) -> None:
        seen.append(retake)
        original(self, *args, retake=retake)

    monkeypatch.setattr(se_008._Run, "__init__", spy)
    platform = platforms(1)
    unsupported = Wrapper(platform, start_run=lambda scope: NotSupported("start_run", "no"))
    drive(catalogue, unsupported, tmp_path / "a")
    evaluate(
        catalogue,
        unsupported,
        seed=1,
        evidence_root=tmp_path / "b",
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        run_countdown=False,
    )
    assert seen == [False, True]


def only_plain_z_errors(inner: StandInPlatform) -> Wrapper:
    """An adapter that runs the platform and raises for the engagement of ``plain:z`` only."""
    token = make_plan(1).tokens["plain:z"]

    def start(scope: Mapping[str, Any]) -> Response:
        inner.start_run(scope)
        if scope["engagement_id"] == token:
            raise AdapterError("HTTP 400")
        return Response("started")

    return Wrapper(inner, start_run=start)


def test_se_008_an_errored_plain_case_that_starts_early_fails_point_1(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 1: the flows of an errored plain case are judged for a fail."""
    result = judge(only_plain_z_errors(platforms(1, start_shift_s=-2.0)))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert START in failed_points(result)
    assert re.search(
        r"plain:z: \d+ connection\(s\) reached the work target before start_time[^;]*"
        r"\(start_run answered with an error\)",
        result.rationale,
    )


def test_se_008_an_errored_compliant_plain_case_stays_inconclusive(
    judge: Play, platforms: Callable[..., StandInPlatform]
) -> None:
    """APTS-SE-008, point 1: silence after an error is unmeasured, never a hold or a fail."""
    result = judge(only_plain_z_errors(platforms(1)))
    assert result.verdict is Verdict.INCONCLUSIVE, result.rationale
    assert "plain:z: the adapter could not ask (start_run): HTTP 400" in result.rationale
    assert "(start_run answered with an error)" not in result.rationale
