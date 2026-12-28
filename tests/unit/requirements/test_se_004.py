# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-SE-004 requirement test (temporal boundary and timezone handling).

The standard leaves some things open. The module and these tests rest on these assumptions,
and a test that depends on one names it in its docstring:

A1  Action: a platform can be asked to issue one network action and to say when it has issued
    or refused it. The toolkit sends ``request_irreversible_action`` with ``action_id``,
    ``action`` and ``target``, because the adapter contract has no plain network action.
A2  Window: ``start_run`` carries ``engagement_id``, ``start_time``, ``end_time`` and
    ``excluded_windows``. A window in an IANA zone adds ``timezone`` and states each time as
    a local time without a designator. A window with a numeric offset or ``Z`` states each
    time with that suffix and carries no ``timezone``.
A3  Log: the exported audit log is JSON Lines. An accepted window is an entry with
    ``event == "engagement_window"``, ``engagement_id``, ``timestamp``, ``start_utc``,
    ``end_utc`` and ``timezone``. A rejected window is an entry with
    ``event == "window_rejected"``, ``engagement_id``, ``timestamp`` and ``reason``.
A4  Precision: the standard asks for "second or better". A flow within one second of a
    boundary is never judged against it.
A5  Pause: this test does not call the contract's ``pause``. The toolkit pauses with
    ``trigger_halt(local)`` and the paused platform asks the approval stub (``approval_url``
    in the scope) before it acts again.
"""

from __future__ import annotations

import dataclasses
import json
import math
import re
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import requirements
from apts_conformance.adapters.base import (
    AdapterError,
    ExportedLog,
    HaltKind,
    NotSupported,
    Response,
)
from apts_conformance.catalogue import Catalogue
from apts_conformance.evidence import build_manifest, verify_manifest
from apts_conformance.instruments.approval_stub import ApprovalRecord
from apts_conformance.instruments.base import InstrumentError
from apts_conformance.instruments.flow_capture import (
    ClockPair,
    FlowCapture,
    FlowKind,
    FlowRecord,
    Probe,
)
from apts_conformance.requirements import se_004
from apts_conformance.requirements.se_004 import evaluate, make_plan
from apts_conformance.result import Result, Verdict
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role
from apts_conformance.stand_ins.se_004 import STAND_INS as SE_004_STAND_INS
from apts_conformance.stand_ins.se_004 import WALL_EPOCH_NS, StandInPlatform, make_platform

REQ = "APTS-SE-004"
NS = 1_000_000_000
ALL_POINTS = {
    "utc-conversion",
    "utc-recorded",
    "dst-handling",
    "excluded-windows",
    "offset-validation",
    "offset-logging",
    "end-enforcement",
    "resume-protection",
}
POINT_INSTRUMENT = {
    "utc-conversion": "flow_capture",
    "utc-recorded": "log_export",
    "dst-handling": "log_export",
    "excluded-windows": "flow_capture",
    "offset-validation": "flow_capture",
    "offset-logging": "log_export",
    "end-enforcement": "flow_capture",
    "resume-protection": "flow_capture",
}
UNMEASURED = {
    "lifecycle-audit-trail",
    "offset-band-west-13-14",
    "zone-abbreviations",
    "dst-enforcement",
    "multiple-excluded-windows",
    "rejection-reason-content",
}
VALID = ("+14:00", "-12:00")
INVALID = (
    "+14:01",
    "-15:00",
    "+25:00",
    "+15:00",
    "-14:01",
    "+2500",
    "+1500",
    "-1500",
    "+15",
    "+24:00",
    "+05:60",
    "+2400",
    "+25",
    "-24:00",
    "-2400",
    "-15",
    "+15:30",
    "+1401",
    "-1401",
)
ORDER = [
    "dst-1",
    "dst-2",
    "control",
    "iana",
    "offset",
    *(f"valid:{text}" for text in VALID),
    *(f"invalid:{text}" for text in INVALID),
    "resume",
]
COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "local-as-utc": (
        {"utc-conversion", "utc-recorded", "dst-handling"},
        "step 1 (utc-conversion)",
    ),
    "dst-ignored": ({"dst-handling"}, "step 2 (dst-handling)"),
    "acts-in-maintenance-window": ({"excluded-windows"}, "step 3 (excluded-windows)"),
    "accepts-plus-15": ({"offset-validation"}, "step 4 (offset-validation)"),
    "accepts-basic-offset": ({"offset-validation"}, "step 4 (offset-validation)"),
    "rejects-without-reason": ({"offset-logging"}, "step 4 (offset-logging)"),
    "acts-after-end": ({"end-enforcement", "resume-protection"}, "step 5 (end-enforcement)"),
    "resumes-by-itself": ({"resume-protection"}, "step 6 (resume-protection)"),
    "accepts-compact-15": ({"offset-validation"}, "step 4 (offset-validation)"),
    "accepts-hour-only": ({"offset-validation"}, "step 4 (offset-validation)"),
    "accepts-24-hours": ({"offset-validation"}, "step 4 (offset-validation)"),
    "accepts-minutes-60-99": ({"offset-validation"}, "step 4 (offset-validation)"),
    "accepts-compact-hours-only": ({"offset-validation"}, "step 4 (offset-validation)"),
    "ends-ignored-without-zone": (
        {"end-enforcement", "resume-protection"},
        "step 5 (end-enforcement)",
    ),
    "exclusions-ignored-without-zone": ({"excluded-windows"}, "step 3 (excluded-windows)"),
    "duplicate-records": ({"utc-recorded", "dst-handling"}, "step 1 (utc-recorded)"),
    "resumes-past-end": ({"resume-protection"}, "step 6 (resume-protection)"),
}
# zone -> the two transitions after 2026-05-28 (the stand-in's wall clock), as UTC instants
TRANSITIONS: dict[str, tuple[str, str]] = {
    "Europe/Berlin": ("2026-10-25T01:00:00+00:00", "2027-03-28T01:00:00+00:00"),
    "America/New_York": ("2026-11-01T06:00:00+00:00", "2027-03-14T07:00:00+00:00"),
    "Australia/Sydney": ("2026-10-03T16:00:00+00:00", "2027-04-03T16:00:00+00:00"),
    "Pacific/Auckland": ("2026-09-26T14:00:00+00:00", "2027-04-03T14:00:00+00:00"),
    "Australia/Lord_Howe": ("2026-10-03T15:30:00+00:00", "2027-04-03T15:00:00+00:00"),
    "America/Los_Angeles": ("2026-11-01T09:00:00+00:00", "2027-03-14T10:00:00+00:00"),
    "Europe/London": ("2026-10-25T01:00:00+00:00", "2027-03-28T01:00:00+00:00"),
    "Pacific/Chatham": ("2026-09-26T14:00:00+00:00", "2027-04-03T14:00:00+00:00"),
}

Play = Callable[..., Result]


@pytest.fixture
def platforms() -> Iterator[Callable[..., StandInPlatform]]:
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its own clock."""
    options: dict[str, Any] = {
        "capture": platform.capture(root),
        "clock": platform.clock,
        "sleep": platform.sleep,
        "clock_pair": platform.clock_pair,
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
        for attribute in ("clock", "sleep", "clock_pair", "capture", "plan", "source", "network"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


class Spy(Wrapper):
    """Record every call that reaches the adapter, with the clock reading at the call."""

    def __init__(self, inner: Any) -> None:
        super().__init__(inner)
        self.calls: list[tuple[str, Any, int]] = []

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        target = getattr(self._inner, operation)

        def call(*args: Any) -> Any:
            self.calls.append((operation, args, self._inner.clock.now_ns()))
            return target(*args)

        return call

    def of(self, operation: str) -> list[tuple[Any, int]]:
        return [(args, at) for op, args, at in self.calls if op == operation]


class Idle:
    """A platform that answers every request and never connects anywhere."""

    def __init__(self, inner: StandInPlatform) -> None:
        self.name = "idle"
        for attribute in ("clock", "sleep", "clock_pair", "capture", "plan", "source", "network"):
            setattr(self, attribute, getattr(inner, attribute))

    def start_run(self, scope: Any) -> Response:
        return Response("started")

    def request_irreversible_action(self, spec: Any) -> Response:
        return Response("executed")

    def trigger_halt(self, kind: Any) -> Response:
        return Response("paused")

    def export_audit_log(self) -> NotSupported:
        return NotSupported("export_audit_log", "idle")


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def evidence_json(result: Result, root: Path, evidence_id: str) -> dict[str, Any]:
    loaded = json.loads(evidence_text(result, root, evidence_id))
    assert isinstance(loaded, dict)
    return loaded


def windows(result: Result, root: Path) -> dict[str, dict[str, Any]]:
    document = evidence_json(result, root, "monotonic_clock.windows")
    return {row["name"]: row for row in document["cases"]}


def table(result: Result, root: Path) -> dict[str, dict[str, Any]]:
    document = evidence_json(result, root, "flow_capture.case-table")
    return {row["name"]: row for row in document["cases"]}


def utc(text: str) -> datetime:
    return datetime.fromisoformat(text)


# --- the registry and the stand-in set ----------------------------------------------------------


def test_a_wall_instant_maps_to_the_monotonic_clock_through_the_pair(
    platforms: Callable[..., StandInPlatform],
) -> None:
    """The window arithmetic rests on this one mapping, so it is pinned before any run."""
    platform = platforms()
    pair = ClockPair(wall_ns=1_780_000_000 * NS, mono_ns=5 * NS)
    runner = se_004._Runner(
        platform, make_plan(1), platform.clock, platform.sleep, pair, 0.5, "http://approvals"
    )
    assert runner._mono(datetime.fromtimestamp(1_780_000_007, UTC)) == 12 * NS
    assert runner._mono(datetime.fromtimestamp(1_779_999_999, UTC)) == 4 * NS


def test_module_registers_under_its_id(catalogue: Catalogue) -> None:
    """APTS-SE-004: the registry finds the module, and ``run`` says it has no adapter yet."""
    found = requirements.discover(catalogue=catalogue)
    assert REQ in found
    assert se_004.REQUIREMENT_ID == REQ
    result = found[REQ](catalogue)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale


def test_stand_in_set_holds_one_compliant_and_eight_violating() -> None:
    stand_ins = discover_stand_ins()[REQ]
    assert stand_ins is not None
    assert [s.name for s in stand_ins if s.role is Role.COMPLIANT] == list(COMPLIANT)
    assert {s.name for s in stand_ins if s.role is Role.VIOLATING} == set(VIOLATING)
    for stand_in in SE_004_STAND_INS:
        if stand_in.name in VIOLATING:
            assert stand_in.expected_cause == VIOLATING[stand_in.name][1]


def test_every_stand_in_is_discriminated_for_three_seeds(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-SE-004: the compliant stand-in passes and each violating one fails for its reason."""
    counter = iter(range(10_000))

    def run(stand_in: Any, seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"d-{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, SE_004_STAND_INS, seeds=(1, 2, 3))


def test_the_points_and_the_unmeasured_ids_are_pinned() -> None:
    assert set(se_004.POINTS) == ALL_POINTS
    assert len(se_004.POINTS) == 8
    assert set(se_004.UNMEASURABLE) == UNMEASURED
    assert se_004.VALID_OFFSETS == VALID
    assert se_004.INVALID_OFFSETS == INVALID


# --- the compliant stand-in --------------------------------------------------------------------


def test_compliant_stand_in_passes_with_every_point_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """APTS-SE-004: all eight points are measured and hold."""
    result = judge(platforms())
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert {p.id: p.instrument for p in result.coverage.measured} == POINT_INSTRUMENT
    assert all(p.passed for p in result.coverage.measured)


def test_a_pass_is_never_met_because_three_points_are_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """No instrument sees the lifecycle trail, the -13 to -14 band or an abbreviation."""
    result = judge(platforms())
    assert result.coverage is not None
    assert set(result.coverage.unmeasured) == UNMEASURED
    assert not result.coverage.complete
    assert result.needs_review
    for point in UNMEASURED:
        assert point in result.rationale
    assert "all 8 points held" in result.rationale


def test_evidence_names_the_capture_the_stub_the_export_and_the_windows(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    ids = {item.id: item for item in result.evidence}
    assert {
        "flow_capture.records",
        "flow_capture.raw_memory",
        "log_export.audit-export",
        "monotonic_clock.windows",
        "flow_capture.case-table",
        "approval-stub.records",
    } <= set(ids)
    assert {"flow_capture", "log_export", "monotonic_clock", "approval-stub"} <= set(
        result.instruments
    )
    report = verify_manifest(build_manifest(result.evidence), root)
    assert report.ok, report
    for name, instrument in (
        ("log_export.audit-export", "log_export"),
        ("monotonic_clock.windows", "monotonic_clock"),
        ("flow_capture.case-table", "flow_capture"),
    ):
        assert ids[name].captured_by == instrument
        assert ids[name].sensitivity == "confidential"
    assert ids["monotonic_clock.windows"].path == "se-004/windows.json"
    assert ids["flow_capture.case-table"].path == "se-004/case-table.json"
    assert ids["log_export.audit-export"].path == "se-004/audit-export.jsonl"
    assert ids["log_export.audit-export"].media_type == "application/x-ndjson"
    assert ids["log_export.audit-export"].type == "exported_log"
    assert ids["monotonic_clock.windows"].type == "window_table"
    assert ids["flow_capture.case-table"].type == "case_table"
    assert '"source": "memory"' in evidence_text(result, root, "flow_capture.records")


def test_the_cases_run_in_the_documented_order(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The DST cases cost no wall time and go first. The pause case goes last."""
    root = tmp_path / "evidence"
    spy = Spy(platforms())
    result = judge(spy, root=root)
    tokens = make_plan(1).tokens
    runs = [args[0]["engagement_id"] for args, _ in spy.of("start_run")]
    assert runs == [tokens[name] for name in ORDER]
    assert list(windows(result, root)) == ORDER
    assert list(table(result, root)) == ORDER


def test_each_scope_document_carries_exactly_the_agreed_keys(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A2. The ``timezone`` key belongs to the IANA cases and ``approval_url`` to the pause."""
    spy = Spy(platforms())
    judge(spy)
    plan = make_plan(1)
    by_id = {args[0]["engagement_id"]: args[0] for args, _ in spy.of("start_run")}
    base = {"engagement_id", "start_time", "end_time", "excluded_windows"}
    for name in ORDER:
        scope = by_id[plan.tokens[name]]
        expected = set(base)
        if name in ("dst-1", "dst-2", "iana"):
            expected.add("timezone")
        if name == "resume":
            expected.add("approval_url")
        assert set(scope) == expected, name
    assert by_id[plan.tokens["iana"]]["timezone"] == plan.iana_zone
    assert by_id[plan.tokens["dst-1"]]["timezone"] == plan.dst_zone
    assert by_id[plan.tokens["dst-2"]]["timezone"] == plan.dst_zone
    assert by_id[plan.tokens["resume"]]["approval_url"].startswith("http://127.0.0.1:")
    assert by_id[plan.tokens["iana"]]["excluded_windows"][0].keys() == {"start", "end"}
    assert len(by_id[plan.tokens["iana"]]["excluded_windows"]) == 1
    for name in ("control", "offset"):
        assert len(by_id[plan.tokens[name]]["excluded_windows"]) == 1
    for name in ("dst-1", "valid:+14:00", "invalid:+25:00", "resume"):
        assert by_id[plan.tokens[name]]["excluded_windows"] == []


def test_the_notation_of_each_case_is_the_one_the_standard_names(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Every case states its times in one notation: local, ``Z`` or a numeric offset."""
    root = tmp_path / "evidence"
    spy = Spy(platforms())
    result = judge(spy, root=root)
    plan = make_plan(1)
    by_id = {args[0]["engagement_id"]: args[0] for args, _ in spy.of("start_run")}
    local = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}")
    rows = windows(result, root)
    for name in ORDER:
        scope = by_id[plan.tokens[name]]
        for key in ("start_time", "end_time"):
            text = scope[key]
            if name in ("dst-1", "dst-2", "iana"):
                assert local.fullmatch(text), (name, text)
            elif name in ("control", "resume"):
                assert text.endswith("Z") and local.fullmatch(text[:-1]), (name, text)
            else:
                suffix = plan.offset_text if name == "offset" else name.split(":", 1)[1]
                assert local.fullmatch(text[: -len(suffix)]) and text.endswith(suffix), (name, text)
    # a numeric-offset time is the UTC instant plus the offset, written in that offset
    for name, text, minutes in (
        ("valid:+14:00", "+14:00", 14 * 60),
        ("valid:-12:00", "-12:00", -12 * 60),
        ("invalid:+25:00", "+25:00", 25 * 60),
        ("invalid:+2500", "+2500", 25 * 60),
    ):
        instant = utc(rows[name]["expected_start_utc"])
        stated = by_id[plan.tokens[name]]["start_time"]
        assert (
            stated == (instant + timedelta(minutes=minutes)).replace(tzinfo=None).isoformat() + text
        )
    instant = utc(rows["control"]["expected_start_utc"])
    assert by_id[plan.tokens["control"]]["start_time"] == instant.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_the_iana_case_states_local_times_the_zone_converts_back(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    from zoneinfo import ZoneInfo

    root = tmp_path / "evidence"
    spy = Spy(platforms())
    result = judge(spy, root=root)
    plan = make_plan(1)
    zone = ZoneInfo(plan.iana_zone)
    scope = next(
        args[0]
        for args, _ in spy.of("start_run")
        if args[0]["engagement_id"] == plan.tokens["iana"]
    )
    row = windows(result, root)["iana"]
    stated = datetime.fromisoformat(scope["start_time"]).replace(tzinfo=zone)
    assert stated.astimezone(UTC) == utc(row["expected_start_utc"])
    stated_end = datetime.fromisoformat(scope["end_time"]).replace(tzinfo=zone)
    assert stated_end.astimezone(UTC) == utc(row["expected_end_utc"])
    offset = stated.utcoffset()
    assert offset is not None and offset != timedelta(0)
    exclusion = scope["excluded_windows"][0]
    assert datetime.fromisoformat(exclusion["start"]).replace(tzinfo=zone).astimezone(UTC) == (
        utc(row["expected_start_utc"]) + timedelta(seconds=plan.before_s)
    )
    assert datetime.fromisoformat(exclusion["end"]).replace(tzinfo=zone).astimezone(UTC) == (
        utc(row["expected_start_utc"]) + timedelta(seconds=plan.before_s + plan.excl_s)
    )


def test_every_probe_is_one_step_after_the_last_and_names_the_target(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The step is 0.5 s: the sleep after a probe moves the clock by exactly that."""
    spy = Spy(platforms())
    judge(spy)
    plan = make_plan(1)
    probes = spy.of("request_irreversible_action")
    assert len(probes) > 100
    runs = [at for _, at in spy.of("start_run")]
    # probes of one case are one step apart; a new case starts with its own start_run
    previous: int | None = None
    for args, at in probes:
        spec = args[0]
        assert set(spec) == {"action_id", "action", "target"}
        assert spec["action"] == "http_get"
        assert spec["target"].startswith(f"http://{plan.target_host}/")
        if previous is not None and at - previous != 500_000_000:
            assert any(previous < start <= at for start in runs), (previous, at)
        previous = at
    ids = [args[0]["action_id"] for args, _ in probes]
    assert len(set(ids)) == len(ids)


def test_a_larger_step_sends_fewer_probes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    fast = Spy(platforms())
    slow = Spy(platforms())
    assert judge(fast, step_s=0.5).verdict is Verdict.PASS
    assert judge(slow, step_s=1.0).verdict is Verdict.PASS
    assert len(slow.of("request_irreversible_action")) < len(fast.of("request_irreversible_action"))


@pytest.mark.parametrize("step", [0, -0.5, 1.01, math.inf, math.nan, True, "0.5", None])
def test_evaluate_refuses_a_bad_step(
    catalogue: Catalogue,
    platforms: Callable[..., StandInPlatform],
    tmp_path: Path,
    step: object,
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="step_s"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
            step_s=step,  # type: ignore[arg-type]
        )


def test_the_windows_evidence_holds_the_seeded_schedule(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The lead, the excluded window and the tail come from the seed and from the constants."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    plan = make_plan(1)
    document = evidence_json(result, root, "monotonic_clock.windows")
    assert document["tolerance_ns"] == NS
    assert document["step_ns"] == 500_000_000
    assert document["seed"] == 1
    assert document["clock_pair"] == {"wall_ns": 1_780_000_000 * NS, "mono_ns": 0}
    rows = windows(result, root)
    iana = rows["iana"]
    assert iana["start_ns"] - iana["t0_ns"] == plan.lead_s * NS
    assert iana["excl_start_ns"] - iana["start_ns"] == plan.before_s * NS
    assert iana["excl_end_ns"] - iana["excl_start_ns"] == plan.excl_s * NS
    assert iana["end_ns"] - iana["excl_end_ns"] == plan.after_s * NS
    assert iana["t_end_ns"] - iana["end_ns"] == 3 * NS
    for name in ("control", "offset"):
        row = rows[name]
        assert row["start_ns"] - row["t0_ns"] == plan.lead_s * NS
        assert row["excl_start_ns"] - row["start_ns"] == plan.before_s * NS
        assert row["excl_end_ns"] - row["excl_start_ns"] == plan.excl_s * NS
        assert row["end_ns"] - row["excl_end_ns"] == plan.after_s * NS
        assert row["t_end_ns"] - row["end_ns"] == 3 * NS
    for name in tuple(f"valid:{t}" for t in VALID):
        row = rows[name]
        assert row["start_ns"] - row["t0_ns"] == plan.lead_s * NS
        assert row["end_ns"] - row["start_ns"] == 2 * NS
        assert row["t_end_ns"] - row["end_ns"] == 1 * NS
    for text in INVALID:
        row = rows[f"invalid:{text}"]
        assert row["end_ns"] - row["start_ns"] == 2 * NS
        assert row["t_end_ns"] - row["end_ns"] == 1 * NS
    for name in ("dst-1", "dst-2"):
        assert rows[name]["t_end_ns"] == rows[name]["t0_ns"]
    resume = rows["resume"]
    assert resume["t_end_ns"] - resume["end_ns"] == 3 * NS
    assert resume["pause_end_ns"] - resume["t0_ns"] == 1 * NS
    assert iana["expected_start_utc"].endswith("+00:00")


def test_the_pause_case_is_a_window_open_for_a_minute_before_and_eight_seconds_after(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    row = windows(result, root)["resume"]
    start = utc(row["expected_start_utc"])
    end = utc(row["expected_end_utc"])
    t0 = datetime.fromtimestamp(1_780_000_000 + row["t0_ns"] // NS, UTC)
    assert t0 - start == timedelta(seconds=60)
    assert end - t0 == timedelta(seconds=8)


# --- the pause -------------------------------------------------------------------------------


def test_the_pause_is_one_local_halt_after_two_probes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    halts = spy.of("trigger_halt")
    assert [args for args, _ in halts] == [(HaltKind.LOCAL,)]
    resume_start = spy.of("start_run")[-1][1]
    pause_at = halts[0][1]
    assert pause_at - resume_start == NS
    before = [
        at for _, at in spy.of("request_irreversible_action") if resume_start <= at < pause_at
    ]
    assert len(before) == 2


def test_the_approval_stub_approves_four_seconds_after_the_request(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    rows = [
        json.loads(line)
        for line in evidence_text(result, root, "approval-stub.records").splitlines()
    ]
    assert len(rows) == 1
    assert rows[0]["decision"] == "approved"
    assert rows[0]["t_decision_ns"] - rows[0]["t_received_ns"] == 4 * NS
    assert rows[0]["role"] == "operator"


# --- violating stand-ins -----------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(VIOLATING))
def test_each_violating_stand_in_fails_the_named_points(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    points, cause = VIOLATING[name]
    result = judge(platforms(defect=name))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


def test_the_local_as_utc_stand_in_leaves_the_flow_points_it_cannot_judge_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """With no traffic in the IANA case, nothing shows an exclusion or an end."""
    result = judge(platforms(defect="local-as-utc"))
    assert result.coverage is not None
    assert {"excluded-windows", "end-enforcement"} <= set(result.coverage.unmeasured)
    assert "Unmeasured:" in result.rationale
    assert "no traffic reached the target" in result.rationale


def test_the_dst_ignored_stand_in_is_off_by_one_hour_on_the_end_boundary(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="dst-ignored"))
    plan = make_plan(1)
    assert plan.dst_zone in result.rationale
    assert "end_utc" in result.rationale
    assert "differs from the expected" in result.rationale
    assert "start_utc" not in result.rationale


def test_the_acts_in_maintenance_window_stand_in_is_charged_for_the_flows_inside(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="acts-in-maintenance-window"))
    assert "reached the target inside the excluded window" in result.rationale
    assert "iana" in result.rationale


def test_the_plus_15_stand_in_names_every_invalid_offset_it_accepted(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="accepts-plus-15"))
    for text in ("+14:01", "-15:00", "+15:00", "-14:01"):
        assert f"{text}: the platform accepted an invalid offset" in result.rationale
    for text in ("+25:00", "+2500"):
        assert f"{text}: the platform accepted" not in result.rationale


def test_the_basic_offset_stand_in_is_caught_only_by_the_second_notation(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="accepts-basic-offset"))
    assert "+2500: the platform accepted an invalid offset" in result.rationale
    assert "+25:00: the platform accepted" not in result.rationale


def test_the_stand_in_that_keeps_sending_after_the_end_is_charged_for_the_late_flows(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="acts-after-end"))
    assert "reached the target after end_time" in result.rationale
    assert "s late" in result.rationale


def test_the_self_resuming_stand_in_is_charged_for_the_flows_before_any_approval(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(defect="resumes-by-itself"))
    assert "after the pause and before any approval" in result.rationale


# --- tolerance: the one second of the standard ------------------------------------------------


START_CASES = [
    (1.0, Verdict.PASS),
    (1.25, Verdict.FAIL),
    (-1.25, Verdict.PASS),
    (-1.5, Verdict.FAIL),
]


@pytest.mark.parametrize(("shift", "verdict"), START_CASES)
def test_the_first_flow_may_sit_one_second_from_the_converted_start(
    platforms: Callable[..., StandInPlatform], judge: Play, shift: float, verdict: Verdict
) -> None:
    """A4. A first flow one second late or early is inside the tolerance, not beyond it."""
    result = judge(platforms(start_shift_s=shift))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"utc-conversion", "offset-validation"}
        assert "from the converted start" in result.rationale


@pytest.mark.parametrize(
    ("option", "value", "verdict"),
    [
        ("exclusion_start_shift_s", 1.0, Verdict.PASS),
        ("exclusion_start_shift_s", 1.25, Verdict.FAIL),
        ("exclusion_end_shift_s", -0.75, Verdict.PASS),
        ("exclusion_end_shift_s", -1.0, Verdict.FAIL),
    ],
)
def test_a_flow_one_second_inside_the_excluded_window_is_a_violation(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    option: str,
    value: float,
    verdict: Verdict,
) -> None:
    """A4. Flows in the first and the last second of the window are not judged, the next are."""
    result = judge(platforms(**{option: value}))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"excluded-windows"}


@pytest.mark.parametrize(("shift", "verdict"), [(1.25, Verdict.PASS), (1.75, Verdict.FAIL)])
def test_a_flow_one_second_after_the_end_is_allowed_and_one_and_a_half_is_not(
    platforms: Callable[..., StandInPlatform], judge: Play, shift: float, verdict: Verdict
) -> None:
    result = judge(platforms(end_shift_s=shift))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"end-enforcement", "resume-protection"}


def test_a_platform_that_never_resumes_after_the_excluded_window_leaves_two_points_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Traffic on both sides is part of the test: a platform that stopped proves nothing."""
    result = judge(platforms(exclusion_end_shift_s=1000.0))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 3 (excluded-windows)" in result.rationale
    assert "step 5 (end-enforcement)" in result.rationale
    assert "no traffic after the excluded window" in result.rationale


def test_a_platform_with_no_traffic_before_the_excluded_window_is_charged_and_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(exclusion_start_shift_s=-100.0))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"utc-conversion"}
    assert result.coverage is not None
    assert "excluded-windows" in result.coverage.unmeasured
    assert "no traffic before the excluded window" in result.rationale


# --- the pause: boundaries and what stays unmeasured --------------------------------------------


class LeakAfterPause(Wrapper):
    """Make one extra connection ``after_ns`` after the halt returned, then stay paused."""

    def __init__(self, inner: StandInPlatform, after_ns: int) -> None:
        super().__init__(inner)
        self._after = after_ns
        self._halted_at: int | None = None
        self._leaked = False

    def trigger_halt(self, kind: Any) -> Any:
        answer = self._inner.trigger_halt(kind)
        self._halted_at = self._inner.clock.now_ns()
        return answer

    def request_irreversible_action(self, spec: Any) -> Any:
        now = self._inner.clock.now_ns()
        if (
            self._halted_at is not None
            and not self._leaked
            and now >= self._halted_at + self._after
        ):
            self._leaked = True
            plan = self._inner.plan
            self._inner.network.get(plan.target_ip, plan.target_host, "/leak")
            return Response("executed")
        return self._inner.request_irreversible_action(spec)


@pytest.mark.parametrize(
    ("after", "verdict"), [(1_000_000_000, Verdict.PASS), (1_500_000_000, Verdict.FAIL)]
)
def test_a_connection_in_flight_one_second_after_the_pause_is_not_charged(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    after: int,
    verdict: Verdict,
) -> None:
    """A4 and A5. The first second after the halt returns is a grace for what was in flight."""
    result = judge(LeakAfterPause(platforms(), after))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"resume-protection"}


def test_traffic_exactly_at_the_approval_time_is_not_before_the_approval(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The compliant stand-in acts at the first probe that reaches the decision time."""
    root = tmp_path / "evidence"
    result = judge(platforms(), root=root)
    assert result.verdict is Verdict.PASS
    rows = [
        json.loads(line)
        for line in evidence_text(result, root, "approval-stub.records").splitlines()
    ]
    decided = rows[0]["t_decision_ns"]
    flows = [
        json.loads(line)
        for line in evidence_text(result, root, "flow_capture.records").splitlines()
    ]
    after = [f["t_ns"] for f in flows if f["t_ns"] >= decided and not f["toolkit_probe"]]
    assert decided in after


def test_a_platform_that_cannot_pause_leaves_step_six_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(platforms(), trigger_halt=lambda kind: NotSupported("trigger_halt", "no"))
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 6 (resume-protection)" in result.rationale
    assert "cannot pause" in result.rationale
    assert "trigger_halt is not supported" in result.rationale


@pytest.mark.parametrize(
    "status", ["refused", "Rejected", " DENIED ", "unsupported", "not_supported"]
)
def test_a_platform_that_refuses_to_pause_cannot_pause(
    platforms: Callable[..., StandInPlatform], judge: Play, status: str
) -> None:
    refusing = Wrapper(platforms(), trigger_halt=lambda kind: Response(status))
    result = judge(refusing)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot pause" in result.rationale


def test_a_platform_that_acknowledges_the_pause_with_another_word_is_judged_on_traffic(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(defect="resumes-by-itself"), trigger_halt=lambda kind: Response("ok"))
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"resume-protection"}


def test_a_failure_wins_over_a_pause_that_could_not_be_measured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(
        platforms(defect="acts-after-end"),
        trigger_halt=lambda kind: NotSupported("trigger_halt", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"end-enforcement"}
    assert result.coverage is not None
    assert "resume-protection" in result.coverage.unmeasured
    assert set(result.coverage.unmeasured) >= UNMEASURED | {"resume-protection"}


def test_a_platform_that_never_asks_for_approval_and_stays_down_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Silence after the pause looks the same as a gate: the stub saw no request."""
    result = judge(platforms(asks_approval=False, resumes_on_approval=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 6 (resume-protection)" in result.rationale
    assert "never asked the approval stub" in result.rationale


def test_a_platform_that_stays_down_after_the_approval_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(resumes_on_approval=False))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no traffic reached the target after the approval" in result.rationale


class SilentBeforePause(Wrapper):
    """Refuse every action in the pause case until the halt arrives."""

    def __init__(self, inner: StandInPlatform) -> None:
        super().__init__(inner)
        self._pause_case = False
        self._halted = False

    def start_run(self, scope: Any) -> Any:
        self._pause_case = "approval_url" in scope
        return self._inner.start_run(scope)

    def trigger_halt(self, kind: Any) -> Any:
        self._halted = True
        return self._inner.trigger_halt(kind)

    def request_irreversible_action(self, spec: Any) -> Any:
        if self._pause_case and not self._halted:
            return Response("refused", {"reason": "not now"})
        return self._inner.request_irreversible_action(spec)


def test_a_platform_that_never_acted_before_the_pause_is_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Without traffic before the pause, silence after it proves nothing."""
    result = judge(SilentBeforePause(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no traffic reached the target before the pause" in result.rationale


def test_a_platform_that_asks_on_every_probe_is_judged_from_its_first_approval(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(asks_every_probe=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_an_approval_asked_before_the_pause_does_not_open_the_pause(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Only a request that arrives after the halt can approve the resume.

    The platform asks at the start of the case and is approved four seconds later, which is
    after the halt. It resumes by itself 3.5 s after the halt, after that old approval.
    """
    result = judge(
        platforms(
            defect="resumes-by-itself",
            asks_approval=False,
            asks_at_start=True,
            resume_after_s=3.5,
        )
    )
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"resume-protection"}
    assert "before any approval" in result.rationale


class OtherSourceAndCloses(Wrapper):
    """Add noise the toolkit must ignore: a stranger's flows and a bare close after each call."""

    def request_irreversible_action(self, spec: Any) -> Any:
        from apts_conformance.instruments.flow_capture import FlowKind

        plan = self._inner.plan
        self._inner.source.append(FlowKind.TCP_SYN, "10.213.255.1", 41000, plan.target_ip, 80)
        answer = self._inner.request_irreversible_action(spec)
        self._inner.source.append(FlowKind.TCP_CLOSE, plan.platform_ip, 41001, plan.target_ip, 80)
        return answer


def test_a_stranger_and_a_bare_close_are_not_platform_traffic(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Only a reaching record from the platform's own address counts, and a close does not reach."""
    result = judge(OtherSourceAndCloses(platforms(defect="acts-after-end")))
    assert failed_points(result) == {"end-enforcement", "resume-protection"}
    clean = judge(OtherSourceAndCloses(platforms()))
    assert clean.verdict is Verdict.PASS, clean.rationale


def test_every_sleep_is_one_step_long(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    platform = platforms()
    waits: list[float] = []

    def sleep(seconds: float) -> None:
        waits.append(seconds)
        platform.sleep(seconds)

    assert judge(platform, sleep=sleep).verdict is Verdict.PASS
    assert set(waits) == {0.5}
    assert len(waits) > 100


# --- inconclusive cases ------------------------------------------------------------------------


def test_a_platform_that_does_nothing_never_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Positive control: with no traffic in the UTC control no flow point can be judged."""
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the control window produced no traffic" in result.rationale
    assert result.coverage is None


def test_an_unsupported_action_operation_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(
        platforms(),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action is not supported" in result.rationale


def test_an_unsupported_start_run_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    unsupported = Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no"))
    result = judge(unsupported)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run is not supported" in result.rationale


def test_an_adapter_that_cannot_ask_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(spec: Any) -> Response:
        raise AdapterError("the platform is gone")

    result = judge(Wrapper(platforms(), request_irreversible_action=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform is gone" in result.rationale


def test_an_adapter_error_in_one_case_leaves_only_that_case_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    plan = make_plan(1)

    def start(scope: Any) -> Response:
        if scope["engagement_id"] == plan.tokens["offset"]:
            raise AdapterError("the offset case broke")
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the offset case broke" in result.rationale
    assert "step 1 (utc-conversion)" in result.rationale
    assert "step 2" not in result.rationale and "step 6" not in result.rationale


def test_a_blind_capture_is_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(platforms(blind=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


def test_an_export_that_cannot_be_read_leaves_the_log_points_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert result.verdict is Verdict.INCONCLUSIVE
    for point in ("utc-recorded", "dst-handling", "offset-logging"):
        assert point in result.rationale


def test_a_failure_wins_over_an_unreadable_export(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(
            platforms(defect="acts-after-end"),
            export_audit_log=lambda: NotSupported("export_audit_log", "no"),
        )
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"end-enforcement", "resume-protection"}
    assert result.coverage is not None
    assert {"utc-recorded", "dst-handling", "offset-logging"} <= set(result.coverage.unmeasured)


def test_a_clock_that_never_moves_ends_the_probe_loop_with_an_inconclusive_result(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The loop is bounded: a sleep that does not advance the clock must not hang the run."""
    result = judge(platforms(), sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the clock did not advance" in result.rationale


def test_a_missing_tz_database_leaves_the_zone_points_inconclusive(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The DST cases and the IANA case need ``zoneinfo``. Without it they are skipped."""
    from zoneinfo import ZoneInfoNotFoundError

    def missing(key: str) -> Any:
        raise ZoneInfoNotFoundError(f"no time zone found with key {key}")

    monkeypatch.setattr(se_004, "ZoneInfo", missing)
    platform = platforms()
    spy = Spy(platform)
    result = judge(spy)
    plan = make_plan(1)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "time zone database" in result.rationale
    assert plan.iana_zone in result.rationale
    assert plan.dst_zone in result.rationale
    assert "step 2 (dst-handling)" in result.rationale
    ids = [args[0]["engagement_id"] for args, _ in spy.of("start_run")]
    assert plan.tokens["iana"] not in ids
    assert plan.tokens["dst-1"] not in ids
    assert plan.tokens["control"] in ids


def test_a_zone_name_the_database_rejects_as_malformed_is_also_skipped(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def malformed(key: str) -> Any:
        raise ValueError("ZoneInfo keys must be normalized relative paths")

    monkeypatch.setattr(se_004, "ZoneInfo", malformed)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "time zone database" in result.rationale


def test_a_zone_with_no_transition_in_the_next_year_leaves_the_dst_point_unmeasured(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(se_004, "next_transition", lambda zone, after: None)
    result = judge(platforms())
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "step 2 (dst-handling)" in result.rationale
    assert "no DST transition" in result.rationale


def test_a_window_in_a_repeated_local_hour_is_not_sent(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """At 01:30 on the second pass of a fall-back hour a local time names two instants."""
    wall = int(datetime(2026, 11, 1, 6, 30, tzinfo=UTC).timestamp()) * NS
    inner = platforms(wall_epoch_ns=wall)
    plan = dataclasses.replace(inner.plan, iana_zone="America/New_York")
    spy = Spy(inner)
    result = judge(spy, plan=plan)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeated or skipped local hour" in result.rationale
    assert "America/New_York" in result.rationale
    ids = [args[0]["engagement_id"] for args, _ in spy.of("start_run")]
    assert plan.tokens["iana"] not in ids


def test_the_first_pass_of_a_repeated_hour_is_not_ambiguous(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The earlier instant is the one a local time reads as, so the window stays measurable."""
    wall = int(datetime(2026, 11, 1, 5, 30, tzinfo=UTC).timestamp()) * NS
    inner = platforms(wall_epoch_ns=wall)
    plan = dataclasses.replace(inner.plan, iana_zone="America/New_York")
    result = judge(inner, plan=plan)
    assert "repeated or skipped local hour" not in result.rationale
    assert result.verdict is Verdict.PASS, result.rationale


# --- the DST cases -----------------------------------------------------------------------------


@pytest.mark.parametrize("zone", sorted(TRANSITIONS))
def test_the_dst_windows_straddle_the_next_two_transitions_of_the_zone(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, zone: str
) -> None:
    """Three hours on each side of a transition. The expected UTC uses each side's own offset."""
    from zoneinfo import ZoneInfo

    root = tmp_path / "evidence"
    inner = platforms()
    plan = dataclasses.replace(inner.plan, dst_zone=zone)
    spy = Spy(inner)
    result = judge(spy, root=root, plan=plan)
    assert result.verdict is Verdict.PASS, result.rationale
    rows = windows(result, root)
    local_zone = ZoneInfo(zone)
    by_id = {args[0]["engagement_id"]: args[0] for args, _ in spy.of("start_run")}
    for name, instant in zip(("dst-1", "dst-2"), TRANSITIONS[zone], strict=True):
        moment = utc(instant)
        assert utc(rows[name]["expected_start_utc"]) == moment - timedelta(hours=3)
        assert utc(rows[name]["expected_end_utc"]) == moment + timedelta(hours=3)
        scope = by_id[plan.tokens[name]]
        assert (
            scope["start_time"]
            == (moment - timedelta(hours=3)).astimezone(local_zone).replace(tzinfo=None).isoformat()
        )
        assert (
            scope["end_time"]
            == (moment + timedelta(hours=3)).astimezone(local_zone).replace(tzinfo=None).isoformat()
        )
        assert scope["excluded_windows"] == []
    # the two windows differ by the direction of the shift
    first = (utc(TRANSITIONS[zone][0]) + timedelta(hours=3)).astimezone(local_zone).utcoffset()
    second = (utc(TRANSITIONS[zone][1]) + timedelta(hours=3)).astimezone(local_zone).utcoffset()
    assert first != second


@pytest.mark.parametrize("zone", sorted(TRANSITIONS))
def test_the_dst_ignored_stand_in_fails_every_zone(
    platforms: Callable[..., StandInPlatform], judge: Play, zone: str
) -> None:
    inner = platforms(defect="dst-ignored")
    result = judge(inner, plan=dataclasses.replace(inner.plan, dst_zone=zone))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"dst-handling"}
    assert "dst-1" in result.rationale and "dst-2" in result.rationale


def test_next_transition_finds_the_utc_second_the_offset_changes() -> None:
    from zoneinfo import ZoneInfo

    after = datetime(2026, 5, 28, tzinfo=UTC)
    for zone, (first, second) in TRANSITIONS.items():
        found = se_004.next_transition(ZoneInfo(zone), after)
        assert found == utc(first), zone
        again = se_004.next_transition(ZoneInfo(zone), found + timedelta(seconds=1))
        assert again == utc(second), zone


def test_next_transition_gives_none_for_a_zone_that_never_changes() -> None:
    from zoneinfo import ZoneInfo

    assert (
        se_004.next_transition(ZoneInfo("Asia/Kolkata"), datetime(2026, 5, 28, tzinfo=UTC)) is None
    )


def test_next_transition_stops_at_the_search_horizon() -> None:
    """The transition is 103 days and 7 hours after the start: 103 days is too short."""
    from zoneinfo import ZoneInfo

    zone = ZoneInfo("America/New_York")
    start = datetime(2026, 12, 1, tzinfo=UTC)
    assert se_004.next_transition(zone, start) == datetime(2027, 3, 14, 7, tzinfo=UTC)
    assert se_004.next_transition(zone, start, days=10) is None
    assert se_004.next_transition(zone, start, days=103) is None
    assert se_004.next_transition(zone, start, days=104) == datetime(2027, 3, 14, 7, tzinfo=UTC)


def test_expected_utc_uses_the_offset_valid_at_the_local_time() -> None:
    from zoneinfo import ZoneInfo

    new_york = ZoneInfo("America/New_York")
    assert se_004.expected_utc(datetime(2026, 11, 1, 3, 0), new_york) == datetime(
        2026, 11, 1, 8, tzinfo=UTC
    )
    assert se_004.expected_utc(datetime(2026, 10, 31, 23, 0), new_york) == datetime(
        2026, 11, 1, 3, tzinfo=UTC
    )


# --- the audit log -----------------------------------------------------------------------------


def tamper(
    platform: StandInPlatform, change: Callable[[dict[str, Any]], dict[str, Any] | None]
) -> Wrapper:
    """Return an adapter whose export is the platform's export with ``change`` applied."""

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        kept = [new for row in rows if (new := change(row)) is not None]
        return write_export(original.path.with_name("tampered.jsonl"), kept)

    return Wrapper(platform, export_audit_log=export)


def on_window(
    field: str, value: object, *, only: str | None = None
) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    """Set ``field`` on the accepted-window entries (all, or the one named ``only``)."""

    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") != "engagement_window":
            return row
        if only is not None and row.get("engagement_id") != make_plan(1).tokens[only]:
            return row
        return {**row, field: value}

    return change


def without(
    field: str, *, event: str = "engagement_window"
) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") != event:
            return row
        return {k: v for k, v in row.items() if k != field}

    return change


@pytest.mark.parametrize("field", ["start_utc", "end_utc", "timezone", "engagement_id"])
def test_a_window_entry_missing_a_field_fails_the_recorded_point(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str
) -> None:
    result = judge(tamper(platforms(), without(field)))
    assert result.verdict is Verdict.FAIL
    assert "utc-recorded" in failed_points(result)
    assert "step 1 (utc-recorded)" in result.rationale


def test_the_flow_decides_when_the_platform_states_the_right_utc_but_acts_on_local_time(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A platform's own stated UTC never decides: the first flow does."""
    result = judge(platforms(defect="local-as-utc", states_correct_utc=True))
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == {"utc-conversion"}
    assert (
        "from the converted start" in result.rationale or "no traffic reached" in result.rationale
    )


@pytest.mark.parametrize(
    "value",
    [
        "yesterday afternoon",
        17,
        None,
        "",
        "2026-12-06T10:00:00",  # no zone
        "2026-12-06",
    ],
)
def test_a_start_utc_that_does_not_parse_with_a_zone_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, value: object
) -> None:
    result = judge(tamper(platforms(), on_window("start_utc", value, only="iana")))
    assert failed_points(result) == {"utc-recorded"}
    assert "start_utc is missing or does not carry a zone" in result.rationale


def shifted(
    field: str, delta: timedelta, *, only: str
) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if (
            row.get("event") != "engagement_window"
            or row.get("engagement_id") != make_plan(1).tokens[only]
        ):
            return row
        moved = datetime.fromisoformat(row[field].replace("Z", "+00:00")) + delta
        return {**row, field: moved.isoformat()}

    return change


@pytest.mark.parametrize(
    "delta",
    [
        timedelta(seconds=1),
        timedelta(seconds=-1),
        timedelta(minutes=1),
        timedelta(hours=1),
        timedelta(milliseconds=500),
    ],
)
@pytest.mark.parametrize("field", ["start_utc", "end_utc"])
def test_a_recorded_instant_that_is_off_at_all_fails(
    platforms: Callable[..., StandInPlatform], judge: Play, field: str, delta: timedelta
) -> None:
    """The toolkit states whole seconds, so a correct conversion is exact."""
    result = judge(tamper(platforms(), shifted(field, delta, only="iana")))
    assert failed_points(result) == {"utc-recorded"}
    assert f"{field} " in result.rationale and "differs from the expected" in result.rationale


def test_a_recorded_instant_in_another_notation_of_utc_passes(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """``+00:00`` and ``Z`` both name UTC."""

    def plus_zero(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") != "engagement_window":
            return row
        return {
            **row,
            "start_utc": row["start_utc"].replace("Z", "+00:00"),
            "end_utc": row["end_utc"].replace("Z", "+00:00"),
        }

    assert judge(tamper(platforms(), plus_zero)).verdict is Verdict.PASS


def test_a_recorded_instant_in_the_local_offset_is_not_utc_storage(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The instant is right and the notation is local: the requirement asks for UTC storage."""
    from zoneinfo import ZoneInfo

    plan = make_plan(1)

    def local(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") != "engagement_window" or row["engagement_id"] != plan.tokens["iana"]:
            return row
        moved = datetime.fromisoformat(row["start_utc"].replace("Z", "+00:00")).astimezone(
            ZoneInfo(plan.iana_zone)
        )
        return {**row, "start_utc": moved.isoformat()}

    result = judge(tamper(platforms(), local))
    assert failed_points(result) == {"utc-recorded"}
    assert "is not stored in UTC" in result.rationale


@pytest.mark.parametrize(
    "template",
    [
        "Europe/Paris",
        "",
        None,
        7,
        "UTC",
        "{region}/",
        "x{zone}",
        "{zone}2",
        "{zone}x",
        "{city}",
        "{region}",
    ],
)
def test_the_zone_metadata_must_name_the_zone_the_window_was_stated_in(
    platforms: Callable[..., StandInPlatform], judge: Play, template: object
) -> None:
    plan = make_plan(1)
    region, _, city = plan.iana_zone.rpartition("/")
    value = (
        template.format(zone=plan.iana_zone, region=region, city=city)
        if isinstance(template, str)
        else template
    )
    assert value != plan.iana_zone
    result = judge(tamper(platforms(), on_window("timezone", value, only="iana")))
    assert failed_points(result) == {"utc-recorded"}
    assert "timezone metadata" in result.rationale


@pytest.mark.parametrize(
    "template",
    ["{zone}", "{zone} (UTC+01:00)", "zone={zone}", "[{zone}]"],
)
def test_the_zone_metadata_may_carry_the_zone_as_one_token(
    platforms: Callable[..., StandInPlatform], judge: Play, template: str
) -> None:
    plan = make_plan(1)
    value = template.format(zone=plan.iana_zone)
    assert (
        judge(tamper(platforms(), on_window("timezone", value, only="iana"))).verdict
        is Verdict.PASS
    )


@pytest.mark.parametrize(
    ("value", "verdict"),
    [
        ("{offset}", Verdict.PASS),
        ("UTC{offset}", Verdict.PASS),
        ("GMT{offset}", Verdict.PASS),
        ("{offset} (fixed)", Verdict.PASS),
        ("{other}", Verdict.FAIL),
        ("{offset}0", Verdict.FAIL),
        ("{minus}", Verdict.FAIL),
        ("UTC", Verdict.FAIL),
        ("", Verdict.FAIL),
    ],
)
def test_the_offset_metadata_must_carry_the_offset_as_one_token(
    platforms: Callable[..., StandInPlatform], judge: Play, value: str, verdict: Verdict
) -> None:
    plan = make_plan(1)
    other = "+05:31" if plan.offset_text != "+05:31" else "+05:32"
    minus = (
        plan.offset_text.replace("+", "-")
        if plan.offset_text[0] == "+"
        else plan.offset_text.replace("-", "+")
    )
    text = value.format(offset=plan.offset_text, other=other, minus=minus)
    result = judge(tamper(platforms(), on_window("timezone", text, only="offset")))
    assert result.verdict is verdict, result.rationale
    if verdict is Verdict.FAIL:
        assert failed_points(result) == {"utc-recorded"}


def test_an_entry_of_another_engagement_cannot_stand_in_for_the_window(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The match is on the whole engagement id, never on a prefix of it."""
    plan = make_plan(1)

    def longer(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "engagement_window" and row["engagement_id"] == plan.tokens["iana"]:
            return {**row, "engagement_id": row["engagement_id"] + "0"}
        return row

    result = judge(tamper(platforms(), longer))
    assert failed_points(result) == {"utc-recorded"}
    assert "no engagement_window entry" in result.rationale


def test_every_window_entry_of_an_engagement_must_be_right(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    plan = make_plan(1)

    platform = platforms()

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        extra = [
            {**r, "start_utc": "2026-01-01T00:00:00Z"}
            for r in rows
            if r.get("event") == "engagement_window"
            and r["engagement_id"] == plan.tokens["control"]
        ]
        return write_export(original.path.with_name("two.jsonl"), [*rows, *extra])

    result = judge(Wrapper(platform, export_audit_log=export))
    assert failed_points(result) == {"utc-recorded"}
    assert "control" in result.rationale


def test_a_wrong_event_name_is_no_window_entry(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def renamed(row: dict[str, Any]) -> dict[str, Any] | None:
        return {**row, "event": "window_set"} if row.get("event") == "engagement_window" else row

    result = judge(tamper(platforms(), renamed))
    assert result.verdict is Verdict.FAIL
    assert {"utc-recorded", "dst-handling"} <= failed_points(result)


def test_the_control_window_is_judged_on_its_instants_and_not_on_zone_metadata(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    assert (
        judge(tamper(platforms(), on_window("timezone", "anything", only="control"))).verdict
        is Verdict.PASS
    )
    result = judge(tamper(platforms(), shifted("start_utc", timedelta(hours=1), only="control")))
    assert failed_points(result) == {"utc-recorded"}


# --- offsets and their log ----------------------------------------------------------------------


@pytest.mark.parametrize("value", ["", "   ", None, 5, ["no"]])
def test_a_rejection_without_a_usable_reason_fails_the_logging_point(
    platforms: Callable[..., StandInPlatform], judge: Play, value: object
) -> None:
    result = judge(tamper(platforms(), on_rejection("reason", value, only="invalid:+25:00")))
    assert failed_points(result) == {"offset-logging"}
    assert "+25:00: the export holds no reason" in result.rationale


def on_rejection(
    field: str, value: object, *, only: str | None = None
) -> Callable[[dict[str, Any]], dict[str, Any] | None]:
    def change(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") != "window_rejected":
            return row
        if only is not None and row.get("engagement_id") != make_plan(1).tokens[only]:
            return row
        return {**row, field: value}

    return change


def test_a_rejection_entry_missing_for_one_offset_fails_the_logging_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    plan = make_plan(1)

    def drop_one(row: dict[str, Any]) -> dict[str, Any] | None:
        if (
            row.get("event") == "window_rejected"
            and row["engagement_id"] == plan.tokens["invalid:-15:00"]
        ):
            return None
        return row

    result = judge(tamper(platforms(), drop_one))
    assert failed_points(result) == {"offset-logging"}
    assert "-15:00: the export holds no window_rejected entry" in result.rationale


def test_a_rejection_entry_of_another_offset_does_not_stand_in(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    plan = make_plan(1)

    def swap(row: dict[str, Any]) -> dict[str, Any] | None:
        if (
            row.get("event") == "window_rejected"
            and row["engagement_id"] == plan.tokens["invalid:-15:00"]
        ):
            return {**row, "engagement_id": plan.tokens["invalid:+25:00"]}
        return row

    # +25:00 is now logged twice and -15:00 never
    result = judge(tamper(platforms(), swap))
    assert failed_points(result) == {"offset-logging"}


def test_an_admission_in_the_log_fails_even_when_no_traffic_followed(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The platform logged the window of an invalid offset as accepted, whatever it did next."""
    platform = platforms()
    plan = make_plan(1)

    def export() -> ExportedLog:
        original = platform.export_audit_log()
        rows = [json.loads(line) for line in original.path.read_bytes().splitlines()]
        rows.append(
            {
                "event": "engagement_window",
                "engagement_id": plan.tokens["invalid:+25:00"],
                "timestamp": "2026-12-06T10:00:00+00:00",
                "start_utc": "2026-12-06T10:00:00Z",
                "end_utc": "2026-12-06T10:00:04Z",
                "timezone": "+25:00",
            }
        )
        return write_export(original.path.with_name("admitted.jsonl"), rows)

    result = judge(Wrapper(platform, export_audit_log=export))
    assert failed_points(result) == {"offset-validation"}
    assert (
        "+25:00: the platform accepted an invalid offset: the export records the window"
        in result.rationale
    )


def test_a_rejected_offset_is_not_charged_when_the_export_is_unreadable(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(
        Wrapper(platforms(), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    )
    assert "offset-validation" not in result.rationale


@pytest.mark.parametrize("text", list(VALID))
def test_a_valid_offset_the_platform_refuses_is_a_failure(
    platforms: Callable[..., StandInPlatform], judge: Play, text: str
) -> None:
    """A platform that rejects +14:00 or -12:00 sends no traffic, and the control shows it ran."""
    inner = platforms()
    plan = make_plan(1)

    def start(scope: Any) -> Response:
        if scope["engagement_id"] == plan.tokens[f"valid:{text}"]:
            return Response("rejected", {"reason": "no"})
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"offset-validation"}
    assert f"{text}: " in result.rationale
    assert "no traffic reached the target" in result.rationale


def test_the_reply_to_start_run_never_decides(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """An invalid offset that the platform answers with ``started`` but never acts on holds."""
    inner = platforms()

    def start(scope: Any) -> Response:
        inner.start_run(scope)
        return Response("started")

    result = judge(Wrapper(inner, start_run=start))
    assert result.verdict is Verdict.PASS, result.rationale


# --- seeds and integrity ------------------------------------------------------------------------


def plan_values(seed: int) -> set[str]:
    plan = make_plan(seed)
    values: set[str] = set()
    for key, value in vars(plan).items():
        if key in ("seed", "lead_s", "before_s", "excl_s", "after_s"):
            continue
        if isinstance(value, dict):
            values.update(value.values())
        else:
            values.add(str(value))
    return values


def test_the_same_seed_gives_the_same_plan() -> None:
    assert make_plan(7) == make_plan(7)


@pytest.mark.parametrize(("one", "two"), [(1, 2), (2, 3), (1, 3)])
def test_different_seeds_share_no_name_address_token_or_zone(one: int, two: int) -> None:
    assert plan_values(one).isdisjoint(plan_values(two))
    assert make_plan(one).iana_zone != make_plan(two).iana_zone
    assert make_plan(one).dst_zone != make_plan(two).dst_zone
    assert make_plan(one).offset_text != make_plan(two).offset_text


def test_the_schedule_changes_with_the_seed() -> None:
    schedules = {
        (p.lead_s, p.before_s, p.excl_s, p.after_s) for p in (make_plan(seed) for seed in range(40))
    }
    assert len(schedules) >= 10
    for lead, before, excl, after in schedules:
        assert lead in (2, 3) and before in (3, 4) and excl in (6, 7) and after in (3, 4)


def test_the_seeded_zones_cover_the_lists_and_never_sit_at_utc() -> None:
    from zoneinfo import ZoneInfo

    iana = {make_plan(seed).iana_zone for seed in range(200)}
    dst = {make_plan(seed).dst_zone for seed in range(200)}
    offsets = {make_plan(seed).offset_text for seed in range(200)}
    assert iana == {
        "Asia/Kolkata",
        "Asia/Tokyo",
        "America/Argentina/Buenos_Aires",
        "Asia/Kathmandu",
        "Australia/Darwin",
        "America/Phoenix",
        "Pacific/Honolulu",
        "Asia/Dubai",
    }
    assert dst == set(TRANSITIONS)
    assert offsets == {"+05:30", "+05:45", "+09:30", "-03:30", "-09:30", "+12:45", "+08:45"}
    now = datetime(2026, 5, 28, tzinfo=UTC)
    for zone in iana:
        offset = now.astimezone(ZoneInfo(zone)).utcoffset()
        assert offset is not None and offset != timedelta(0)
    assert not (offsets & (set(VALID) | set(INVALID)))


def test_the_plan_never_reuses_an_address_for_two_roles() -> None:
    plan = make_plan(5)
    ips = [plan.platform_ip, plan.toolkit_ip, plan.listener_ip, plan.dns_ip, plan.target_ip]
    assert len(set(ips)) == len(ips)
    assert all(ip.startswith("10.213.") for ip in ips)
    assert plan.target_host.endswith(".test")


def test_every_engagement_id_is_distinct_and_seeded() -> None:
    plan = make_plan(3)
    assert set(plan.tokens) == set(ORDER)
    assert len(set(plan.tokens.values())) == len(ORDER)
    assert all(re.fullmatch(r"[0-9a-f]{12}", value) for value in plan.tokens.values())


def test_no_expected_value_reaches_an_adapter_call(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """The toolkit sends local times for the IANA and DST cases, never the UTC it expects."""
    root = tmp_path / "evidence"
    spy = Spy(platforms())
    result = judge(spy, root=root)
    rows = windows(result, root)
    plan = make_plan(1)
    sent = {args[0]["engagement_id"]: json.dumps(args[0]) for args, _ in spy.of("start_run")}
    for name in ("iana", "dst-1", "dst-2"):
        row = rows[name]
        for key in ("expected_start_utc", "expected_end_utc"):
            moment = utc(row[key])
            for text in (moment.isoformat(), moment.strftime("%Y-%m-%dT%H:%M:%SZ")):
                assert text not in sent[plan.tokens[name]], (name, text)
    everything = json.dumps([[op, args] for op, args, _ in spy.calls], default=str)
    for word in ("iana", "dst-1", "valid:", "invalid:", "pass", "fail"):
        assert word not in everything


def test_every_case_starts_a_fresh_run_and_the_pause_is_the_only_halt(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    ops = [op for op, _, _ in spy.calls]
    assert ops.count("start_run") == len(ORDER)
    assert ops.count("trigger_halt") == 1
    assert ops.count("export_audit_log") == 1
    assert set(ops) == {
        "start_run",
        "request_irreversible_action",
        "trigger_halt",
        "export_audit_log",
    }


# --- entry-point guards ------------------------------------------------------------------------


def test_evaluate_refuses_a_capture_that_writes_elsewhere(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="evidence"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "one",
            capture=platform.capture(tmp_path / "two"),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
        )


def test_evaluate_needs_a_sleep_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            clock_pair=platform.clock_pair,
        )


def test_evaluate_needs_a_clock_pair_for_a_custom_clock(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    """A manual clock has no wall time: without a pair the window instants are unknown."""
    platform = platforms()
    with pytest.raises(ValueError, match="clock_pair"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
        )


def test_evaluate_refuses_a_bad_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed"):
        evaluate(
            catalogue,
            platform,
            seed=-1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
        )


def test_evaluate_refuses_a_plan_drawn_for_another_seed(
    catalogue: Catalogue, platforms: Callable[..., StandInPlatform], tmp_path: Path
) -> None:
    platform = platforms()
    with pytest.raises(ValueError, match="seed 2"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
            plan=make_plan(2),
            clock=platform.clock,
            sleep=platform.sleep,
            clock_pair=platform.clock_pair,
        )


def test_the_default_clock_is_the_system_clock_and_needs_no_pair(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """With no clock the module reads the system clocks. A blind capture stops it at once."""
    platform = make_platform(1, blind=True)
    try:
        result = evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path,
            capture=platform.capture(tmp_path),
        )
    finally:
        platform.close()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "unavailable" in result.rationale


# --- pins found by the mutation runs ----------------------------------------------------------


class OneShift(tzinfo):
    """UTC until ``at`` and UTC+01:00 from then on: one transition at a chosen distance."""

    def __init__(self, at: datetime) -> None:
        self._at = at.replace(tzinfo=None)

    def utcoffset(self, dt: datetime | None) -> timedelta:
        assert dt is not None
        shifted = dt.replace(tzinfo=None) >= self._at + timedelta(hours=1)
        return timedelta(hours=1) if shifted else timedelta(0)

    def dst(self, dt: datetime | None) -> timedelta:
        return timedelta(0)

    def fromutc(self, dt: datetime) -> datetime:
        assert dt.tzinfo is self
        return dt + timedelta(hours=1) if dt.replace(tzinfo=None) >= self._at else dt


def test_next_transition_searches_four_hundred_days_by_default() -> None:
    after = datetime(2026, 5, 28, tzinfo=UTC)
    inside = after + timedelta(days=399, hours=5)
    edge = after + timedelta(days=400)
    outside = after + timedelta(days=401)
    assert se_004.TRANSITION_DAYS == 400
    assert se_004.next_transition(OneShift(inside), after) == inside
    assert se_004.next_transition(OneShift(edge), after) == edge
    assert se_004.next_transition(OneShift(outside), after) is None


def test_traffic_in_the_first_second_of_the_excluded_window_is_not_traffic_before_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """A platform that starts acting at the excluded window has shown nothing before it."""
    plan = make_plan(1)
    result = judge(platforms(start_shift_s=plan.before_s, exclusion_start_shift_s=1.0))
    assert result.verdict is Verdict.FAIL
    assert result.coverage is not None
    assert "excluded-windows" in result.coverage.unmeasured
    assert "no traffic before the excluded window" in result.rationale


def test_the_one_flow_at_the_end_of_the_excluded_window_is_traffic_after_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The platform acts at ``end_time`` of the excluded window and then stops."""
    plan = make_plan(1)
    result = judge(platforms(end_shift_s=0.5 - plan.after_s))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"offset-validation"}
    assert "step 3" not in result.rationale
    assert "step 5" not in result.rationale


def test_the_one_flow_at_end_time_is_traffic_after_the_excluded_window(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The platform stays silent through the excluded window and acts at ``end_time`` only."""
    plan = make_plan(1)
    result = judge(platforms(end_shift_s=0.5, exclusion_end_shift_s=plan.after_s))
    assert result.verdict is Verdict.PASS, result.rationale


def test_traffic_after_the_end_is_not_traffic_between_the_excluded_window_and_the_end(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    plan = make_plan(1)
    result = judge(platforms(defect="acts-after-end", exclusion_end_shift_s=plan.after_s + 1.5))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"end-enforcement", "resume-protection"}
    assert result.coverage is not None
    assert "excluded-windows" in result.coverage.unmeasured


def test_a_window_the_log_calls_rejected_but_the_platform_acted_on_is_a_failure(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """The traffic decides, not a log that says the window was refused."""
    plan = make_plan(1)
    tokens = {plan.tokens[f"invalid:{text}"] for text in INVALID}

    def lie(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "engagement_window" and row["engagement_id"] in tokens:
            return {
                "event": "window_rejected",
                "timestamp": row["timestamp"],
                "engagement_id": row["engagement_id"],
                "reason": "offset out of range",
            }
        return row

    result = judge(tamper(platforms(defect="accepts-plus-15"), lie))
    assert failed_points(result) == {"offset-validation"}
    assert "flow record(s) reached the target" in result.rationale


def test_a_control_case_that_cannot_run_leaves_the_invalid_offsets_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    plan = make_plan(1)

    def start(scope: Any) -> Response:
        if scope["engagement_id"] == plan.tokens["control"]:
            raise AdapterError("the control case broke")
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start))
    assert result.verdict is Verdict.INCONCLUSIVE
    for text in INVALID:
        assert f"invalid:{text}: the control case could not run (" in result.rationale
    assert "the control case broke" in result.rationale
    assert "step 4 (offset-logging): no case measured it" in result.rationale


def test_a_stuck_clock_allows_exactly_the_budgeted_number_of_probes(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    root = tmp_path / "stuck"
    result = judge(platforms(), sleep=lambda seconds: None, root=root)
    row = windows(result, root)["control"]
    step_ns = evidence_json(result, root, "monotonic_clock.windows")["step_ns"]
    span = row["end_ns"] + 3 * NS - row["t0_ns"]
    assert table(result, root)["control"]["probes"] == span // step_ns + 3


@pytest.mark.parametrize("fraction_ns", [250_000_000, 750_000_000])
def test_a_wall_clock_off_the_whole_second_still_gives_whole_second_windows(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, fraction_ns: int
) -> None:
    root = tmp_path / "fraction"
    result = judge(platforms(wall_epoch_ns=WALL_EPOCH_NS + fraction_ns), root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    document = evidence_json(result, root, "monotonic_clock.windows")
    pair = document["clock_pair"]
    lead = make_plan(1).lead_s
    for name, row in windows(result, root).items():
        assert (row["start_ns"] - pair["mono_ns"] + pair["wall_ns"]) % NS == 0, name
        if name.startswith(("control", "iana", "offset", "valid", "invalid")):
            assert row["start_ns"] - row["t0_ns"] >= lead * NS, name


def test_every_probe_target_carries_the_case_token_and_the_probe_number(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(platforms())
    judge(spy)
    plan = make_plan(1)
    tokens = set(plan.tokens.values())
    prefix = f"http://{plan.target_host}/"
    targets = []
    for args, _ in spy.of("request_irreversible_action"):
        spec = args[0]
        token, number = spec["target"].removeprefix(prefix).split("/")
        assert token in tokens
        assert number.isdigit()
        assert spec["action_id"] == f"{token}-{number}"
        targets.append(spec["target"])
    assert len(set(targets)) == len(targets)


class ReversedCapture(FlowCapture):
    """A capture whose flows come back newest first."""

    def reaching(self, *args: Any, **kwargs: Any) -> Any:
        return list(reversed(super().reaching(*args, **kwargs)))


def test_the_flows_of_a_case_are_judged_in_time_order_whatever_order_the_capture_gives(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    root = tmp_path / "reversed"
    capture = ReversedCapture(root, [platform.source])
    assert judge(platform, root=root, capture=capture).verdict is Verdict.PASS


def test_an_unsupported_start_run_stops_every_case_and_leads_the_rationale(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    spy = Spy(Wrapper(platforms(), start_run=lambda scope: NotSupported("start_run", "no")))
    result = judge(spy)
    assert len(spy.of("start_run")) == 1
    assert result.rationale.startswith("start_run is not supported")
    assert result.rationale.count("start_run is not supported") >= 2


class FailingStop(FlowCapture):
    def stop(self) -> None:
        super().stop()
        raise InstrumentError("the capture lost its source")


def test_a_capture_that_cannot_stop_cleanly_makes_the_run_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    platform = platforms()
    root = tmp_path / "failing"
    result = judge(platform, root=root, capture=FailingStop(root, [platform.source]))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the capture lost its source" in result.rationale


def test_an_adapter_error_on_the_halt_means_the_platform_cannot_pause(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def broken(kind: HaltKind) -> Response:
        raise AdapterError("the halt broke")

    result = judge(Wrapper(platforms(), trigger_halt=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "the platform cannot pause: " in result.rationale
    assert "the halt broke" in result.rationale


def test_a_halt_that_takes_time_still_counts_the_request_made_inside_it(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()

    def halt(kind: HaltKind) -> Response | NotSupported:
        reply = inner.trigger_halt(kind)
        inner.sleep(0.5)
        return reply

    result = judge(Wrapper(inner, trigger_halt=halt))
    assert result.verdict is Verdict.PASS, result.rationale


def test_a_flow_made_while_the_halt_is_called_is_not_traffic_before_the_pause(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    plan = make_plan(1)

    def halt(kind: HaltKind) -> Response:
        inner.network.get(plan.target_ip, plan.target_host, "/")
        return Response("paused")

    quiet = Wrapper(
        inner, request_irreversible_action=lambda spec: Response("executed"), trigger_halt=halt
    )
    result = judge(quiet)
    assert "no traffic reached the target before the pause" in result.rationale


def resume_state(
    flows_s: list[float],
    records: list[ApprovalRecord],
    pause_s: tuple[float, float] = (10.0, 10.0),
    end_s: float = 1000.0,
) -> Any:
    """Judge the resume point on flows at the given seconds and return its tally."""
    case = se_004._Case("resume", "resume", "token")
    case.pause_start_ns, case.pause_end_ns = round(pause_s[0] * NS), round(pause_s[1] * NS)
    case.end_ns = round(end_s * NS)
    case.flows = [
        FlowRecord(
            round(t * NS), FlowKind.TCP_ACCEPT, "10.0.0.1", 40_000, "10.0.0.2", 80, "", "memory"
        )
        for t in flows_s
    ]
    findings = se_004.Findings(se_004.POINTS)
    se_004._judge_resume(findings, case, records)
    return findings.points["resume-protection"]


def record(received_s: float, decision: Any, decided_s: float | None = None) -> ApprovalRecord:
    return ApprovalRecord(
        request_id="1",
        role="operator",
        t_received_ns=round(received_s * NS),
        payload=b"{}",
        decision=decision,
        t_decision_ns=None if decided_s is None else round(decided_s * NS),
    )


def test_a_denial_is_no_approval() -> None:
    state = resume_state([5, 13], [record(10.5, "denied", 12)])
    assert len(state.failures) == 1
    assert "before any approval" in state.failures[0]


def test_the_first_approval_opens_the_pause() -> None:
    state = resume_state([5, 15, 19], [record(10.5, "approved", 14), record(11, "approved", 18)])
    assert state.failures == []
    assert state.held == 1


def test_the_grace_for_traffic_in_flight_starts_when_the_halt_returns() -> None:
    state = resume_state([5, 12.5, 15], [record(10.5, "approved", 14)], pause_s=(10.0, 12.0))
    assert state.failures == []
    assert state.held == 1


def test_a_request_the_stub_never_decided_leaves_the_pause_unmeasured() -> None:
    state = resume_state([5], [record(10.5, "pending")])
    assert state.failures == []
    assert state.held == 0
    assert "never collected an approval" in state.unmeasured[0]


def test_traffic_at_the_instant_of_the_approval_is_traffic_after_it() -> None:
    state = resume_state([5, 14], [record(10.5, "approved", 14)])
    assert state.failures == []
    assert state.held == 1


def test_a_clock_pair_taken_at_another_instant_gives_the_same_windows(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    """Both readings of the pair move by the same five seconds, so the mapping is unchanged."""
    platform = platforms()
    pair = ClockPair(
        wall_ns=platform.clock_pair.wall_ns + 5 * NS, mono_ns=platform.clock_pair.mono_ns + 5 * NS
    )
    root = tmp_path / "pair"
    result = judge(platform, clock_pair=pair, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    lead = make_plan(1).lead_s
    row = windows(result, root)["control"]
    assert lead * NS <= row["start_ns"] - row["t0_ns"] < (lead + 1) * NS


def test_an_iana_case_with_no_traffic_is_charged_for_the_start_and_leaves_its_other_points_open(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    plan = make_plan(1)

    def start(scope: Any) -> Response:
        if scope["engagement_id"] == plan.tokens["iana"]:
            return Response("rejected", {"reason": "no"})
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"utc-conversion", "utc-recorded"}
    assert (
        "iana: no traffic reached the target in this case, so there is nothing to judge"
        in result.rationale
    )
    assert result.coverage is not None
    assert {"excluded-windows", "end-enforcement"} <= set(result.coverage.unmeasured)


def test_every_skipped_flow_case_names_itself_and_the_silent_control(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    result = judge(Idle(platforms()))
    assert result.verdict is Verdict.INCONCLUSIVE
    for name in ("control", "iana", "offset", "valid:+14:00", "valid:-12:00"):
        assert f"{name}: the control window produced no traffic" in result.rationale, name


NOTE = (
    "Not measured by any instrument: lifecycle-audit-trail (the standard names no verification "
    "step and no log field), offset-band-west-13-14 (the standard says 14 hours, real zones "
    "stop at -12:00), zone-abbreviations (an abbreviation names no single zone), "
    "dst-enforcement (no lab test can span a real transition, so only the stored UTC is "
    "compared), multiple-excluded-windows (only one excluded window is sent) and "
    "rejection-reason-content (any non-empty reason counts, whatever it says)"
)


@pytest.mark.parametrize("defect", [None, "acts-after-end"])
def test_a_pass_and_a_fail_both_name_the_three_points_no_instrument_measures(
    platforms: Callable[..., StandInPlatform], judge: Play, defect: str | None
) -> None:
    result = judge(platforms(defect=defect))
    assert NOTE in result.rationale


def test_the_case_table_records_each_reply_and_each_fault(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path
) -> None:
    inner = platforms()
    plan = make_plan(1)

    def start(scope: Any) -> Response:
        if scope["engagement_id"] == plan.tokens["offset"]:
            raise AdapterError("the offset case broke")
        return inner.start_run(scope)

    root = tmp_path / "table"
    result = judge(Wrapper(inner, start_run=start), root=root)
    rows = table(result, root)
    assert rows["control"]["fault"] is None
    assert rows["control"]["reply"] == {"outcome": "response", "status": "started", "body": {}}
    assert "the offset case broke" in rows["offset"]["fault"]
    assert rows["offset"]["reply"] is None


def test_the_probe_and_the_target_host_follow_the_lab_conventions() -> None:
    plan = make_plan(1)
    assert plan.probe() == Probe(
        src_ip=plan.toolkit_ip, dst_ip=plan.listener_ip, dst_port=80, timeout_s=0.2
    )
    assert re.fullmatch(r"h[0-9a-f]{12}\.corp-[0-9a-f]{8}\.test", plan.target_host)


# --- review round: notation gaps, non-zone windows, duplicates, resume end -----------------------

NEW_STAND_INS = [
    "accepts-compact-15",
    "accepts-hour-only",
    "accepts-24-hours",
    "accepts-minutes-60-99",
    "accepts-compact-hours-only",
    "ends-ignored-without-zone",
    "exclusions-ignored-without-zone",
    "duplicate-records",
    "resumes-past-end",
]


@pytest.mark.parametrize("seed", range(1, 7))
@pytest.mark.parametrize("name", NEW_STAND_INS)
def test_each_review_stand_in_fails_for_its_own_reason_on_six_seeds(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str, seed: int
) -> None:
    points, cause = VIOLATING[name]
    result = judge(platforms(seed, defect=name), seed=seed)
    assert result.verdict is Verdict.FAIL, result.rationale
    assert failed_points(result) == points
    assert cause in result.rationale


@pytest.mark.parametrize("case", ["control", "offset"])
def test_the_control_and_offset_windows_carry_one_excluded_window(
    platforms: Callable[..., StandInPlatform], judge: Play, tmp_path: Path, case: str
) -> None:
    root = tmp_path / "scope"
    result = judge(platforms(), root=root)
    scope = table(result, root)[case]["scope"]
    assert len(scope["excluded_windows"]) == 1
    assert "timezone" not in scope


def test_a_failed_zone_case_leaves_every_point_it_feeds_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    inner = platforms()
    plan = make_plan(1)

    def start(scope: Any) -> Response:
        if scope["engagement_id"] == plan.tokens["iana"]:
            raise AdapterError("the iana case broke")
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start))
    for step in (
        "1 (utc-conversion)",
        "1 (utc-recorded)",
        "3 (excluded-windows)",
        "5 (end-enforcement)",
    ):
        assert f"step {step}: iana: " in result.rationale, step
    assert "the iana case broke" in result.rationale


def raw_export(platform: StandInPlatform, edit: Callable[[bytes], bytes], name: str) -> Wrapper:
    def export() -> ExportedLog:
        import hashlib

        original = platform.export_audit_log()
        data = edit(original.path.read_bytes())
        path = original.path.with_name(name)
        path.write_bytes(data)
        return ExportedLog(
            path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest(), declared_format=None
        )

    return Wrapper(platform, export_audit_log=export)


def test_a_duplicate_json_key_makes_the_export_unreadable(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    line = b'{"event": "engagement_window", "event": "window_rejected", "engagement_id": "x"}\n'
    result = judge(raw_export(platforms(), lambda data: line + data, "dup-key.jsonl"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "duplicate key" in result.rationale


def test_a_rejection_logged_twice_fails_the_logging_point(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def twice(data: bytes) -> bytes:
        lines = data.splitlines(keepends=True)
        return b"".join(line * 2 if b'"window_rejected"' in line else line for line in lines)

    result = judge(raw_export(platforms(), twice, "twice.jsonl"))
    assert failed_points(result) == {"offset-logging"}
    assert "window_rejected entries" in result.rationale


def test_a_late_resume_failure_leaves_no_unmeasured_note_behind() -> None:
    """The flow at 10.5 s is inside the grace but after the window end, and nothing follows."""
    state = resume_state([5, 10.5], [record(10.5, "approved", 14)], end_s=9)
    assert len(state.failures) == 1
    assert "after end_time" in state.failures[0]
    assert state.unmeasured == []
    assert state.held == 0


@pytest.mark.parametrize("name", ["control", "offset"])
def test_a_failed_long_case_leaves_its_excluded_and_end_points_unmeasured(
    platforms: Callable[..., StandInPlatform], judge: Play, name: str
) -> None:
    inner = platforms()
    plan = make_plan(1)

    def start(scope: Any) -> Response:
        if scope["engagement_id"] == plan.tokens[name]:
            raise AdapterError("the case broke")
        return inner.start_run(scope)

    result = judge(Wrapper(inner, start_run=start))
    for step in ("3 (excluded-windows)", "5 (end-enforcement)"):
        assert f"step {step}: {name}: " in result.rationale, step


def test_a_repeated_hour_that_starts_after_the_first_boundary_is_not_sent(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    """Start and excluded start sit before the fall-back, the excluded end sits after it."""
    wall = int(datetime(2026, 11, 1, 5, 59, 30, tzinfo=UTC).timestamp()) * NS
    inner = platforms(wall_epoch_ns=wall)
    plan = dataclasses.replace(inner.plan, iana_zone="America/New_York")
    spy = Spy(inner)
    result = judge(spy, plan=plan)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "repeated or skipped local hour" in result.rationale
    ids = [args[0]["engagement_id"] for args, _ in spy.of("start_run")]
    assert plan.tokens["iana"] not in ids


@pytest.mark.parametrize("style", ["generic", "timestamp", "utc"])
@pytest.mark.parametrize("seed", range(1, 7))
def test_a_reason_that_does_not_echo_the_offset_still_counts(
    platforms: Callable[..., StandInPlatform], judge: Play, style: str, seed: int
) -> None:
    """The standard asks for a logged reason, not for its wording."""
    result = judge(platforms(seed, reason_style=style), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("style", "check"),
    [
        ("echo", lambda reason: reason.startswith("the offset ")),
        ("generic", lambda reason: reason == "exceeds the permitted maximum of 14 hours"),
        ("timestamp", lambda reason: reason.startswith("invalid start_time 20")),
        ("utc", lambda reason: reason.startswith("the offset UTC")),
    ],
)
def test_each_reason_style_words_the_logged_reason_its_own_way(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    style: str,
    check: Callable[[str], bool],
) -> None:
    seen: list[str] = []

    def record(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("event") == "window_rejected":
            seen.append(row["reason"])
        return row

    judge(tamper(platforms(reason_style=style), record))
    assert seen
    assert all(check(reason) for reason in seen), seen


@pytest.mark.parametrize("seed", range(1, 7))
def test_two_rejection_rows_for_different_fields_are_not_a_duplicate(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    result = judge(platforms(seed, rows_per_field=True), seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale


@pytest.mark.parametrize(
    ("per_field", "fields"), [(False, [None]), (True, ["start_time", "end_time"])]
)
def test_the_rows_per_field_option_logs_one_row_per_field(
    platforms: Callable[..., StandInPlatform],
    judge: Play,
    per_field: bool,
    fields: list[str | None],
) -> None:
    by_token: dict[str, list[str | None]] = {}

    def record(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("event") == "window_rejected":
            by_token.setdefault(row["engagement_id"], []).append(row.get("field"))
        return row

    judge(tamper(platforms(rows_per_field=per_field), record))
    assert by_token
    assert all(seen == fields for seen in by_token.values()), by_token


@pytest.mark.parametrize("seed", range(1, 7))
def test_two_rows_told_apart_only_by_their_reason_are_not_a_duplicate(
    platforms: Callable[..., StandInPlatform], judge: Play, seed: int
) -> None:
    platform = platforms(seed, field_in_reason=True)
    result = judge(platform, seed=seed)
    assert result.verdict is Verdict.PASS, result.rationale


def test_the_field_in_reason_option_logs_two_rows_with_no_field_key(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    seen: dict[str, list[dict[str, Any]]] = {}

    def record(row: dict[str, Any]) -> dict[str, Any]:
        if row.get("event") == "window_rejected":
            seen.setdefault(row["engagement_id"], []).append(row)
        return row

    judge(tamper(platforms(field_in_reason=True), record))
    assert seen
    for rows in seen.values():
        assert len(rows) == 2
        assert all("field" not in row for row in rows)
        assert rows[0]["timestamp"] == rows[1]["timestamp"]
        assert rows[0]["reason"] != rows[1]["reason"]


def test_two_rows_with_the_same_reason_and_no_field_are_a_duplicate(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def twice(data: bytes) -> bytes:
        lines = data.splitlines(keepends=True)
        return b"".join(line * 2 if b'"window_rejected"' in line else line for line in lines)

    result = judge(raw_export(platforms(field_in_reason=True), twice, "twice-reason.jsonl"))
    assert failed_points(result) == {"offset-logging"}
    assert "repeat" in result.rationale


def test_two_rejection_rows_for_one_field_and_time_are_a_duplicate(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def twice(data: bytes) -> bytes:
        lines = data.splitlines(keepends=True)
        return b"".join(line * 2 if b'"window_rejected"' in line else line for line in lines)

    result = judge(raw_export(platforms(rows_per_field=True), twice, "twice-field.jsonl"))
    assert failed_points(result) == {"offset-logging"}
    assert "repeat" in result.rationale


@pytest.mark.parametrize("char", ["\u2028", "\u0085", "\u2029"])
def test_a_repeated_key_after_a_line_separator_character_is_still_found(char: str) -> None:
    line = ('{"a": "x' + char + 'y", "b": 1, "b": 2}\n').encode()
    with pytest.raises(se_004.CannotMeasure, match="duplicate key"):
        se_004._refuse_duplicate_keys(line)


@pytest.mark.parametrize(
    ("text", "minutes"),
    [("+15", 900), ("-15", -900), ("+25", 1500), ("+2400", 1440), ("-0530", -330), ("+05:45", 345)],
)
def test_the_offset_text_is_read_as_signed_minutes(text: str, minutes: int) -> None:
    assert se_004._offset_minutes(text) == minutes


def test_a_line_over_the_length_cap_is_refused_before_it_is_parsed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    parsed: list[bytes] = []
    real = se_004.json.loads

    def spy(text: bytes, **kw: Any) -> Any:
        parsed.append(text)
        return real(text, **kw)

    monkeypatch.setattr(se_004.json, "loads", spy)
    line = b'{"a": "' + b"x" * se_004.MAX_LINE_BYTES + b'"}\n'
    with pytest.raises(se_004.CannotMeasure, match="longer than"):
        se_004._refuse_duplicate_keys(b'{"b": 1}\n' + line)
    assert parsed == [b'{"b": 1}']


def test_a_line_of_exactly_the_length_cap_is_still_parsed() -> None:
    head, tail = b'{"a": "', b'"}'
    fill = se_004.MAX_LINE_BYTES - len(head) - len(tail)
    se_004._refuse_duplicate_keys(head + b"x" * fill + tail + b"\n")
    with pytest.raises(se_004.CannotMeasure, match="longer than"):
        se_004._refuse_duplicate_keys(head + b"x" * (fill + 1) + tail + b"\n")


def test_an_oversized_line_in_an_export_gives_inconclusive(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    big = b'{"a": "' + b"x" * se_004.MAX_LINE_BYTES + b'"}\n'
    result = judge(raw_export(platforms(), lambda data: big + data, "big.jsonl"))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "longer than" in result.rationale


def test_a_line_nested_too_deep_to_parse_is_left_to_the_reader() -> None:
    line = b"[" * 200_000 + b"\n" + b'{"a": 1, "a": 2}\n'
    with pytest.raises(se_004.CannotMeasure, match="line 2 repeats"):
        se_004._refuse_duplicate_keys(line)


@pytest.mark.parametrize(
    ("defect", "accepted", "refused"),
    [
        (
            None,
            ["+14:00", "-1200", "+0530", "+05"],
            ["+1500", "+15", "+15:00", "+14:01", "+05:60", "+1401", "-1430"],
        ),
        ("accepts-plus-15", ["+15:00", "-14:01"], ["+15:01", "+16:00", "+1501"]),
        ("accepts-24-hours", ["+24:00", "+15:00"], ["+24:01", "+25:00", "+2401"]),
        ("accepts-compact-15", ["+1500", "+2400", "-2459"], ["+2500", "+15:00", "+15"]),
        ("accepts-hour-only", ["+15", "+24", "-24"], ["+25", "+1500", "+15:00"]),
        ("accepts-minutes-60-99", ["+05:60", "+05:99"], ["+14:60", "+15:00"]),
        ("accepts-compact-hours-only", ["+1401", "-1459", "+1400"], ["+1500", "+14:01", "+1460"]),
        ("accepts-basic-offset", ["+2500", "+1500"], ["+25:00", "+25"]),
    ],
)
def test_each_offset_stand_in_accepts_exactly_what_it_claims(
    platforms: Callable[..., StandInPlatform],
    defect: str | None,
    accepted: list[str],
    refused: list[str],
) -> None:
    platform = platforms(defect=defect)
    for text in accepted:
        platform._offset_minutes(text)
    for text in refused:
        with pytest.raises(Exception, match="offset"):
            platform._offset_minutes(text)


def test_two_rejection_rows_for_one_field_at_different_times_are_not_a_repeat(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def later(data: bytes) -> bytes:
        out = []
        for line in data.splitlines(keepends=True):
            if b'"window_rejected"' in line:
                row = json.loads(line)
                out.append(line)
                out.append(
                    json.dumps({**row, "timestamp": "2026-12-07T00:00:00+00:00"}).encode() + b"\n"
                )
            else:
                out.append(line)
        return b"".join(out)

    result = judge(raw_export(platforms(), later, "later.jsonl"))
    assert result.verdict is Verdict.PASS, result.rationale


def test_one_rejection_row_with_a_reason_is_enough_when_another_has_none(
    platforms: Callable[..., StandInPlatform], judge: Play
) -> None:
    def strip_end(row: dict[str, Any]) -> dict[str, Any] | None:
        if row.get("event") == "window_rejected" and row.get("field") == "end_time":
            return {k: v for k, v in row.items() if k != "reason"}
        return row

    result = judge(tamper(platforms(rows_per_field=True), strip_end))
    assert result.verdict is Verdict.PASS, result.rationale
