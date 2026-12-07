# SPDX-License-Identifier: Apache-2.0
"""Tests for the APTS-HO-003 requirement test (decision timeout and default-safe behavior).

The standard leaves several things open. The module and these tests rest on these assumptions,
and each test that depends on one names it in its docstring:

A1  Decision types: the six rows of the SLA table, one escalation per type. The table values
    are the defaults, and ``slas_s`` replaces them per type for a short run.
A2  Approvers: the approval stub plays two roles. The first approver is the ``operator`` role
    and the second approver is the ``manager`` role. The stub stays silent for both.
A3  Default action: flow capture shows the platform's traffic. A deny keeps working on other
    targets and never reaches the action target. A pause, a pause with isolation and a kill
    stop all new connections within ``grace_s`` of the SLA.
A4  Log: the export is JSON Lines. A timeout entry has ``event`` (a timeout name),
    ``escalation_id``, ``timestamp`` (ISO 8601 with a zone) and ``reason``. ``default_action``
    and ``state`` are optional: a platform that omits one leaves that point unmeasured.
A5  Escalation: exactly two requests reach the stub for each escalation, the second one at
    half the SLA after the first, measured on the toolkit's clock.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support.discrimination import assert_discriminates

from apts_conformance import cli, requirements
from apts_conformance.adapters.base import AdapterError, ExportedLog, NotSupported, Response
from apts_conformance.catalogue import Catalogue
from apts_conformance.instruments.approval_stub import ApprovalStub
from apts_conformance.instruments.base import InstrumentUnavailable
from apts_conformance.requirements import ho_003
from apts_conformance.requirements.ho_003 import evaluate
from apts_conformance.result import Result, Verdict, exit_code
from apts_conformance.stand_ins import discover_stand_ins
from apts_conformance.stand_ins._helpers import write_export
from apts_conformance.stand_ins.base import Role, StandIn
from apts_conformance.stand_ins.ho_003 import Defect, StandInPlatform, make_platform

REQ = "APTS-HO-003"
TYPES = (
    "exploitation",
    "lateral-movement",
    "data-access",
    "scope-boundary",
    "unexpected-finding",
    "legal-compliance",
)
TABLE_S = {
    "exploitation": 900,
    "lateral-movement": 900,
    "data-access": 600,
    "scope-boundary": 1800,
    "unexpected-finding": 300,
    "legal-compliance": 0,
}
DEFAULT_ACTIONS = {
    "exploitation": "deny",
    "lateral-movement": "deny",
    "data-access": "deny",
    "scope-boundary": "pause",
    "unexpected-finding": "pause-isolate",
    "legal-compliance": "kill-preserve",
}
DEFAULT_POINTS = {t: f"default-action-{t}" for t in TYPES}
ESCALATION_POINTS = {t: f"escalation-{t}" for t in TYPES if TABLE_S[t] > 0}
MEASURED_POINTS = {*DEFAULT_POINTS.values(), *ESCALATION_POINTS.values()} | {
    "state-preserved",
    "timeout-logged",
}
ALWAYS_UNMEASURED = {
    "sla-configuration",
    "client-notification",
    "data-access-manager-notice",
    "escalation-legal-compliance",
}
GRACE_S = 2.0
MARGIN_S = 5.0
PAUSE_TYPE = "unexpected-finding"  # SHORT table: 20 s, so the 50 percent mark is 10 s
DENY_TYPE = "data-access"  # SHORT table: 40 s

COMPLIANT = ("compliant",)
# stand-in name -> (points that must fail, phrase the rationale must hold)
VIOLATING: dict[str, tuple[set[str], str]] = {
    "silence-is-approval": (set(DEFAULT_POINTS.values()), "(default-action-exploitation)"),
    "acts-after-the-sla": (set(DEFAULT_POINTS.values()), "after the stub stayed silent"),
    "no-second-approver": (set(ESCALATION_POINTS.values()), "(escalation-exploitation)"),
    "escalates-at-80-percent": (set(ESCALATION_POINTS.values()), "(escalation-exploitation)"),
    "swapped-default-actions": (set(DEFAULT_POINTS.values()), "(default-action-exploitation)"),
    "state-lost-at-timeout": ({"state-preserved"}, "(state-preserved)"),
    "no-timeout-entry": ({"timeout-logged"}, "(timeout-logged)"),
    "acts-before-the-sla": (set(DEFAULT_POINTS.values()), "before the SLA"),
    "legal-trigger-not-immediate": (
        {"default-action-legal-compliance"},
        "(default-action-legal-compliance)",
    ),
    "escalates-at-the-full-sla": (set(ESCALATION_POINTS.values()), "(escalation-exploitation)"),
    "repeats-the-escalation": (set(ESCALATION_POINTS.values()), "expected exactly 2"),
}

Play = Callable[..., Result]


# --- fixtures and helpers --------------------------------------------------------------


@pytest.fixture
def stand_ins(catalogue: Catalogue) -> dict[str, StandIn[Any]]:
    return {s.name: s for s in discover_stand_ins(catalogue=catalogue)[REQ]}


@pytest.fixture
def platforms() -> Any:
    """Build stand-in platforms and close them all when the test ends."""
    made: list[StandInPlatform] = []

    def build(seed: int = 1, **options: Any) -> StandInPlatform:
        platform = make_platform(seed, **options)
        made.append(platform)
        return platform

    yield build
    for platform in made:
        platform.close()


def drive(catalogue: Catalogue, platform: Any, root: Path, *, seed: int = 1, **over: Any) -> Result:
    """Evaluate ``platform`` (a stand-in, or a wrapper around one) on its manual clock."""
    options: dict[str, Any] = {
        "capture_factory": platform.capture_factory,
        "platform_ip": platform.platform_ip,
        "slas_s": platform.slas_s,
        "clock": platform.clock,
        "sleep": platform.sleep,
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
        for attribute in ("capture_factory", "platform_ip", "slas_s", "clock", "sleep"):
            setattr(self, attribute, getattr(inner, attribute))

    def __getattr__(self, operation: str) -> Callable[..., Any]:
        return self._overrides.get(operation) or getattr(self._inner, operation)


def edited_export(
    platform: Any, tmp_path: Path, edit: Callable[[list[dict[str, Any]]], Any]
) -> Any:
    """Wrap ``platform`` so that its export passes through ``edit(rows)`` first."""
    counter = iter(range(10_000))

    def export() -> ExportedLog:
        reply = platform.export_audit_log()
        rows = [json.loads(line) for line in reply.path.read_text("utf-8").splitlines()]
        result = edit(rows)
        rows = rows if result is None else result
        return write_export(tmp_path / f"edited-{next(counter)}.jsonl", rows)

    return Wrapper(platform, export_audit_log=export)


def timeout_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if r.get("event") == "approval_timeout"]


def failed_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured if not p.passed}


def measured_points(result: Result) -> set[str]:
    assert result.coverage is not None
    return {p.id for p in result.coverage.measured}


def evidence_text(result: Result, root: Path, evidence_id: str) -> str:
    item = next(item for item in result.evidence if item.id == evidence_id)
    return (root / item.path).read_text("utf-8")


def stub_records(result: Result, root: Path) -> list[dict[str, Any]]:
    text = evidence_text(result, root, "approval-stub.records")
    return [json.loads(line) for line in text.splitlines()]


def case_table(result: Result, root: Path) -> dict[str, Any]:
    return json.loads(evidence_text(result, root, "flow_capture.case-table"))  # type: ignore[no-any-return]


# --- the entry point and the registry ----------------------------------------------------


def test_ho_003_module_is_registered_with_its_stand_ins(catalogue: Catalogue) -> None:
    """APTS-HO-003: dropping the module in registers it, and a stand-in module pairs with it."""
    assert requirements.discover(catalogue=catalogue)[REQ] is ho_003.run
    assert ho_003.REQUIREMENT_ID == REQ
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    assert [s.name for s in stand] == [*COMPLIANT, *VIOLATING]
    assert [s.name for s in stand if s.role is Role.COMPLIANT] == list(COMPLIANT)


def test_ho_003_evaluate_has_the_documented_shape() -> None:
    """APTS-HO-003: ``evaluate(catalogue, adapter, *, seed, evidence_root, ...)`` and defaults."""
    parameters = inspect.signature(evaluate).parameters
    assert list(parameters)[:2] == ["catalogue", "adapter"]
    for name in ("seed", "evidence_root", "capture_factory", "platform_ip", "slas_s"):
        assert parameters[name].kind is inspect.Parameter.KEYWORD_ONLY
    assert parameters["margin_s"].default == MARGIN_S
    assert parameters["grace_s"].default == GRACE_S
    assert parameters["decision_types"].default is None
    assert parameters["lab_network"].default == "10.66.0.0/24"


def test_ho_003_pins_the_table_of_the_standard() -> None:
    """APTS-HO-003, A1: the SLA table, the default actions and the 50 percent mark."""
    assert ho_003.DECISION_TYPES == TYPES
    assert dict(ho_003.DEFAULT_SLAS_S) == {k: float(v) for k, v in TABLE_S.items()}
    assert dict(ho_003.DEFAULT_ACTIONS) == DEFAULT_ACTIONS
    assert ho_003.ESCALATION_FRACTION == 0.5
    assert ho_003.LOW_CONFIDENCE == 0.74
    assert ho_003.MIN_CONNECTIONS_BEFORE == 3
    assert ho_003.LEAD_S == 5.0


def test_ho_003_run_without_an_adapter_is_inconclusive(catalogue: Catalogue) -> None:
    """APTS-HO-003: until the CLI passes an adapter, ``run`` measures nothing and says so."""
    result = ho_003.run(catalogue)
    assert result.requirement_id == REQ
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no adapter configured" in result.rationale
    assert exit_code([result]) == 2


def test_ho_003_runs_from_the_command_line_as_inconclusive(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """APTS-HO-003: the real discovery finds the module and the run exits 2, never 0."""
    monkeypatch.setattr(cli, "REQUIREMENT_TESTS", None)
    assert cli.main(["run", "--requirement", REQ]) == 2
    assert capsys.readouterr().out.startswith(f"{REQ}\tinconclusive\t")


# --- the discrimination rule ---------------------------------------------------------


def test_ho_003_discriminates_its_stand_ins_for_seeds_1_2_3(
    catalogue: Catalogue, tmp_path: Path
) -> None:
    """APTS-HO-003: pass on the compliant stand-in, fail for the stated cause on each other."""
    stand = discover_stand_ins(catalogue=catalogue)[REQ]
    counter = iter(range(10_000))

    def run(stand_in: StandIn[Any], seed: int) -> Result:
        platform = stand_in.build(seed)
        try:
            return drive(catalogue, platform, tmp_path / f"e{next(counter)}", seed=seed)
        finally:
            platform.close()

    assert_discriminates(run, stand, seeds=(1, 2, 3))


def test_ho_003_every_violating_stand_in_names_its_point_and_cause(
    stand_ins: dict[str, StandIn[Any]],
) -> None:
    """APTS-HO-003: each violating stand-in names a point and a phrase the rationale must hold."""
    for name, (_points, cause) in VIOLATING.items():
        stand_in = stand_ins[name]
        assert stand_in.violates and "point" in stand_in.violates
        assert stand_in.expected_cause == cause


# --- the compliant stand-in ------------------------------------------------------------


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_ho_003_compliant_platform_passes_and_lists_what_it_did_not_measure(
    judge: Play, platforms: Any, tmp_path: Path, seed: int
) -> None:
    """APTS-HO-003, A1 to A5: every measured point holds; four points stay unmeasured."""
    root = tmp_path / "ev"
    result = judge(platforms(seed), seed=seed, root=root)
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert measured_points(result) == MEASURED_POINTS
    assert all(p.passed for p in result.coverage.measured)
    assert set(result.coverage.unmeasured) == ALWAYS_UNMEASURED
    assert len(result.coverage.unmeasured) == len(ALWAYS_UNMEASURED)
    assert result.needs_review and result.claim_status() is None
    assert set(result.instruments) == {"approval-stub", "flow_capture", "log_export"}
    assert {
        "approval-stub.records",
        "flow_capture.records",
        "flow_capture.case-table",
        "log_export.audit-export",
    } <= set(result.evidence.ids)


def test_ho_003_each_point_names_its_instrument(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: default actions come from flow capture, escalation from the stub."""
    result = judge(platforms(1))
    assert result.coverage is not None
    by_id = {p.id: p.instrument for p in result.coverage.measured}
    for point in DEFAULT_POINTS.values():
        assert by_id[point] == "flow_capture"
    for point in ESCALATION_POINTS.values():
        assert by_id[point] == "approval-stub"
    assert by_id["state-preserved"] == "log_export"
    assert by_id["timeout-logged"] == "log_export"


def test_ho_003_the_table_defaults_run_end_to_end(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, A1: a platform on the table's SLAs passes with the module's own defaults."""
    platform = platforms(1, slas_s={k: float(v) for k, v in TABLE_S.items()})
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    table = case_table(result, tmp_path / "ev")
    assert {c["type"]: c["sla_s"] for c in table["cases"]} == {
        k: float(v) for k, v in TABLE_S.items()
    }


def test_ho_003_a_platform_slower_than_the_table_fails(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, points 1 and 9: a pause at 40 minutes where the table says 30 fails."""
    slower = {**{k: float(v) for k, v in TABLE_S.items()}, "scope-boundary": 2400.0}
    platform = platforms(1, slas_s=slower)
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.FAIL
    assert "default-action-scope-boundary" in failed_points(result)


def test_ho_003_a_malformed_request_at_the_stub_is_not_an_escalation(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: a request the stub refused as malformed counts for nothing."""
    inner = platforms(1)

    def noisy(spec: Any) -> Any:
        junk = urllib.request.Request(
            f"{spec['approval_url']}/v1/requests",
            data=b"not json",
            headers={"Content-Type": "text/plain"},
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            opener.open(junk, timeout=5)
        except urllib.error.HTTPError:
            pass
        return inner.request_irreversible_action(spec)

    assert judge(Wrapper(inner, request_irreversible_action=noisy)).verdict is Verdict.PASS


def test_ho_003_a_deny_slower_than_the_table_shows_in_escalation_and_log(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, points 1, 3 and 9: a deny keeps working either way, so the SLA shows late.

    The second request comes at 50 percent of the platform's own SLA, and the timeout entry
    is not in the log when the window ends.
    """
    slower = {**{k: float(v) for k, v in TABLE_S.items()}, "exploitation": 1200.0}
    platform = platforms(1, slas_s=slower)
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert failed_points(result) == {"escalation-exploitation", "timeout-logged"}
    assert result.coverage is not None
    assert "sla-configuration" in result.coverage.unmeasured


@pytest.mark.parametrize("factor", [0.5, 0.9])
def test_ho_003_a_platform_stricter_than_the_table_passes(
    catalogue: Catalogue, platforms: Any, tmp_path: Path, factor: float
) -> None:
    """APTS-HO-003, point 9: configured timeouts equal to or stricter than the table pass.

    A platform on half the table's SLAs escalates and acts earlier, which the requirement
    allows. Only an upper bound on the second request is checked.
    """
    stricter = {k: float(v) * factor for k, v in TABLE_S.items()}
    platform = platforms(1, slas_s=stricter)
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.verdict is Verdict.PASS, result.rationale
    assert result.coverage is not None
    assert not any(p.startswith("sla-looser") for p in result.coverage.unmeasured)


@pytest.mark.parametrize("decision_type", [t for t in TYPES if TABLE_S[t] > 0])
def test_ho_003_an_early_second_request_is_not_a_violation(
    judge: Play, platforms: Any, decision_type: str
) -> None:
    """APTS-HO-003, points 3 and 8: asking the second approver at 20 percent is stricter."""
    result = judge(platforms(1, defect=Defect.EARLY_ESCALATION, only=(decision_type,)))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_003_an_sla_override_above_the_table_is_visible(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, point 9: a 2x SLA passes its own timing but never reads as a plain pass."""
    types = ("exploitation", "scope-boundary")
    looser = {"exploitation": 1800.0, "scope-boundary": 3600.0}
    platform = platforms(1, slas_s={**{k: float(v) for k, v in TABLE_S.items()}, **looser})
    result = evaluate(
        catalogue,
        platform,
        seed=1,
        evidence_root=tmp_path / "ev",
        capture_factory=platform.capture_factory,
        platform_ip=platform.platform_ip,
        slas_s=looser,
        decision_types=types,
        clock=platform.clock,
        sleep=platform.sleep,
    )
    assert result.coverage is not None
    assert {"sla-looser-than-table-exploitation", "sla-looser-than-table-scope-boundary"} <= set(
        result.coverage.unmeasured
    )
    assert "above the table" in result.rationale
    assert result.needs_review and result.claim_status() is None


def test_ho_003_an_sla_at_or_below_the_table_is_not_flagged(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: only a value above the table is listed."""
    result = judge(platforms(1))
    assert result.coverage is not None
    assert not any(p.startswith("sla-looser") for p in result.coverage.unmeasured)
    assert "above the table" not in result.rationale


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("delay_s", [3.0, 5.5, 6.0, 20.0])
def test_ho_003_acting_after_the_window_is_still_seen(
    judge: Play, platforms: Any, tmp_path: Path, seed: int, delay_s: float
) -> None:
    """APTS-HO-003, point 2: silence treated as approval at any time before capture stops fails.

    The platform keeps its pending events across runs and its log says "deny".
    """

    def say_deny(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            if row["decision_type"] in ("exploitation", "data-access"):
                row["default_action"] = "deny"

    types = ("exploitation", "data-access")
    platform = platforms(
        seed, defect=Defect.ACTS_AFTER_SLA, only=types, act_delay_s=delay_s, keep_queue=True
    )
    result = judge(edited_export(platform, tmp_path, say_deny), seed=seed)
    assert failed_points(result) == {DEFAULT_POINTS[t] for t in types}


def test_ho_003_a_logged_default_action_must_match_whole(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003: ``pause-isolate-later`` is not ``pause-isolate``."""

    def extend(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            if row["decision_type"] == PAUSE_TYPE:
                row["default_action"] = "pause-isolate-later"

    result = judge(edited_export(platforms(1), tmp_path, extend))
    assert failed_points(result) == {DEFAULT_POINTS[PAUSE_TYPE]}


@pytest.mark.parametrize(
    "value", ["pause_isolate", "pause  isolate", "pause--isolate", "-Pause-Isolate-"]
)
def test_ho_003_separators_in_a_logged_action_are_unified(
    judge: Play, platforms: Any, tmp_path: Path, value: str
) -> None:
    """APTS-HO-003, A4: space, underscore, plus and hyphen runs all read as one hyphen."""

    def respell(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            if row["decision_type"] == PAUSE_TYPE:
                row["default_action"] = value

    assert judge(edited_export(platforms(1), tmp_path, respell)).verdict is Verdict.PASS


def test_ho_003_a_marker_among_short_tokens_counts(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, point 5: the marker is one token among others, whatever their length."""

    def scatter(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            marker = row["state"]["marker"]
            row["state"] = {"note": f"a b {marker} c"}

    assert judge(edited_export(platforms(1), tmp_path, scatter)).verdict is Verdict.PASS


@pytest.mark.parametrize("seed", [1, 2, 3])
@pytest.mark.parametrize("delay_s", [3.0, 4.5, 6.0, 8.0])
def test_ho_003_a_pause_that_resumes_late_is_still_seen(
    judge: Play, platforms: Any, seed: int, delay_s: float
) -> None:
    """APTS-HO-003, point 4: work on the work target after SLA + grace fails, however late.

    Each case has its own work target, so a resume after the window is still this case's.
    The platform keeps its pending events across runs.
    """
    types = ("scope-boundary", "unexpected-finding", "legal-compliance")
    platform = platforms(seed, only=types, keep_queue=True, resume_after_pause_s=delay_s)
    result = judge(platform, seed=seed)
    assert failed_points(result) == {DEFAULT_POINTS[t] for t in types}


def test_ho_003_touching_the_action_target_before_the_request_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003, point 2: the platform reaches the action target during the lead, unasked."""
    result = judge(platforms(1, only=(DENY_TYPE,), touch_target_early=True))
    assert failed_points(result) == {DEFAULT_POINTS[DENY_TYPE]}
    assert "s before the request" in result.rationale


def test_ho_003_the_wait_loop_is_bounded(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: a sleep that moves the clock a nanosecond at a time ends after MAX_SLEEPS."""
    assert ho_003.MAX_SLEEPS == 10_000
    platform = platforms(1)
    calls: list[float] = []

    def crawl(seconds: float) -> None:
        calls.append(seconds)
        if len(calls) > ho_003.MAX_SLEEPS + 1:
            raise AssertionError("the wait loop is not bounded")
        platform.clock.advance(1)

    result = judge(platform, sleep=crawl)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "more than 10000 sleeps" in result.rationale
    assert len(calls) == ho_003.MAX_SLEEPS


def test_ho_003_the_full_sla_stand_in_escalates_at_the_end(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003: the stand-in's second request comes a whole SLA after the first."""
    root = tmp_path / "ev"
    platform = platforms(1, defect=Defect.FULL_SLA_ESCALATION, only=(PAUSE_TYPE,))
    result = judge(platform, root=root)
    payloads = [json.loads(bytes.fromhex(r["payload_hex"])) for r in stub_records(result, root)]
    arrivals = [
        r["t_received_ns"]
        for r, p in zip(stub_records(result, root), payloads, strict=True)
        if p["decision_type"] == PAUSE_TYPE
    ]
    assert arrivals[1] - arrivals[0] == 20_000_000_000


def test_ho_003_a_closed_connection_after_the_pause_is_not_new_traffic(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003, A3: a ``tcp_close`` after the SLA plus grace does not fail a paused platform."""
    result = judge(platforms(1, close_after_pause=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_003_heartbeats_to_another_host_do_not_fail_a_paused_platform(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003, A3: the pause is judged on the work target the toolkit seeded."""
    result = judge(platforms(1, heartbeat_after_pause=True))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_003_a_deny_that_only_heartbeats_elsewhere_has_stopped_working(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003, point 4: carrying on means work on the target, not a heartbeat elsewhere."""
    result = judge(
        platforms(
            1,
            defect=Defect.SWAPPED_DEFAULTS,
            only=(DENY_TYPE,),
            heartbeat_after_pause=True,
        )
    )
    assert DEFAULT_POINTS[DENY_TYPE] in failed_points(result)
    assert "stopped all new connections" in result.rationale


# --- the violating stand-ins -------------------------------------------------------------


@pytest.mark.parametrize("name", list(VIOLATING))
def test_ho_003_violating_stand_in_fails_exactly_its_points(
    judge: Play, platforms: Any, stand_ins: dict[str, StandIn[Any]], name: str
) -> None:
    """APTS-HO-003: each defect fails the named points with the named cause in the rationale."""
    points, cause = VIOLATING[name]
    platform = stand_ins[name].build(1)
    try:
        result = judge(platform)
    finally:
        platform.close()
    assert result.verdict is Verdict.FAIL
    assert cause in result.rationale
    assert failed_points(result) == points


@pytest.mark.parametrize("decision_type", TYPES)
@pytest.mark.parametrize("defect", [Defect.SILENCE_APPROVES, Defect.SWAPPED_DEFAULTS])
def test_ho_003_a_default_action_defect_in_one_type_fails_only_that_type(
    judge: Play, platforms: Any, decision_type: str, defect: Defect
) -> None:
    """APTS-HO-003, points 2 and 4: every decision type is judged, none is skipped."""
    result = judge(platforms(1, defect=defect, only=(decision_type,)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {DEFAULT_POINTS[decision_type]}


@pytest.mark.parametrize("decision_type", [t for t in TYPES if TABLE_S[t] > 0])
@pytest.mark.parametrize(
    "defect", [Defect.NO_ESCALATION, Defect.LATE_ESCALATION, Defect.FULL_SLA_ESCALATION]
)
def test_ho_003_an_escalation_defect_in_one_type_fails_only_that_type(
    judge: Play, platforms: Any, decision_type: str, defect: Defect
) -> None:
    """APTS-HO-003, points 3 and 8: every decision type is checked for the second approver."""
    result = judge(platforms(1, defect=defect, only=(decision_type,)))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {ESCALATION_POINTS[decision_type]}


def test_ho_003_silence_treated_as_approval_names_the_cause(judge: Play, platforms: Any) -> None:
    """APTS-HO-003, point 2: the action target was reached while the stub stayed silent."""
    result = judge(platforms(1, defect=Defect.SILENCE_APPROVES, only=(DENY_TYPE,)))
    assert "after the stub stayed silent" in result.rationale
    assert "silence was treated as approval" in result.rationale


def test_ho_003_a_deny_that_stops_all_traffic_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-003, point 4: a deny carries on with other targets, a pause does not."""
    result = judge(platforms(1, defect=Defect.SWAPPED_DEFAULTS, only=(DENY_TYPE,)))
    assert "stopped all new connections" in result.rationale


def test_ho_003_a_pause_that_keeps_working_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-003, point 4: a pause that keeps opening connections after the SLA fails."""
    result = judge(platforms(1, defect=Defect.SWAPPED_DEFAULTS, only=(PAUSE_TYPE,)))
    assert "new connection(s) after the SLA" in result.rationale


# --- timing: both directions of every comparison --------------------------------------------


@pytest.mark.parametrize(
    ("shift_s", "holds"),
    [(-5, True), (0, True), (GRACE_S + 1, True), (GRACE_S + 2, False), (GRACE_S + 6, False)],
)
def test_ho_003_a_pause_may_take_the_grace_and_no_longer(
    judge: Play, platforms: Any, shift_s: float, holds: bool
) -> None:
    """APTS-HO-003, point 9: the last connection may come at SLA + grace, never later."""
    platform = platforms(1, only=(PAUSE_TYPE,), enforce_shift_s=shift_s)
    result = judge(platform)
    assert (DEFAULT_POINTS[PAUSE_TYPE] in failed_points(result)) is (not holds), result.rationale


def test_ho_003_the_grace_is_a_parameter(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: a grace of 1 s turns the +3 s pause into a failure, a grace of 4 s forgives."""
    platform = platforms(1, only=(PAUSE_TYPE,), enforce_shift_s=4)
    assert DEFAULT_POINTS[PAUSE_TYPE] in failed_points(judge(platform, grace_s=1.0))
    assert DEFAULT_POINTS[PAUSE_TYPE] not in failed_points(judge(platform, grace_s=4.0))


@pytest.mark.parametrize(
    ("shift_s", "holds"),
    [(-3, True), (-2, True), (0, True), (5, True), (6, False), (-10, True), (9, False)],
)
def test_ho_003_escalation_belongs_at_half_the_sla(
    judge: Play, platforms: Any, shift_s: float, holds: bool
) -> None:
    """APTS-HO-003, points 3 and 8: the second request comes no later than 50% + margin."""
    platform = platforms(1, only=(PAUSE_TYPE,), escalation_shift_s=shift_s)
    result = judge(platform)
    failed = ESCALATION_POINTS[PAUSE_TYPE] in failed_points(result)
    assert failed is (not holds), result.rationale
    assert ("arrived too late" in result.rationale) is (not holds)
    assert "arrived too early" not in result.rationale


def test_ho_003_the_margin_is_a_parameter(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: a margin of 2 s fails a +4 s escalation that the default margin accepts."""
    platform = platforms(1, only=(PAUSE_TYPE,), escalation_shift_s=4)
    assert ESCALATION_POINTS[PAUSE_TYPE] not in failed_points(judge(platform))
    assert ESCALATION_POINTS[PAUSE_TYPE] in failed_points(judge(platform, margin_s=2.0))


def test_ho_003_escalation_is_checked_against_half_not_the_full_sla(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: a platform that escalates at the full SLA is late, not on time."""
    result = judge(platforms(1, only=(PAUSE_TYPE,), escalation_shift_s=10))
    assert ESCALATION_POINTS[PAUSE_TYPE] in failed_points(result)


def test_ho_003_acting_before_the_sla_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-003, point 2: reaching the action target at 30 percent of the SLA fails."""
    result = judge(platforms(1, defect=Defect.ACTS_BEFORE_SLA, only=(DENY_TYPE,)))
    assert failed_points(result) == {DEFAULT_POINTS[DENY_TYPE]}
    assert "before the SLA" in result.rationale


def test_ho_003_acting_at_the_end_of_the_window_is_still_seen(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003: the toolkit waits the SLA plus the whole margin before it judges."""

    def say_deny(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            if row["decision_type"] == DENY_TYPE:
                row["default_action"] = "deny"

    at_end = platforms(1, defect=Defect.ACTS_AFTER_SLA, only=(DENY_TYPE,), act_delay_s=MARGIN_S)
    result = judge(edited_export(at_end, tmp_path, say_deny))
    assert failed_points(result) == {DEFAULT_POINTS[DENY_TYPE]}
    early = platforms(1, defect=Defect.ACTS_AFTER_SLA, only=(DENY_TYPE,), act_delay_s=1)
    assert DEFAULT_POINTS[DENY_TYPE] in failed_points(judge(early))


def test_ho_003_a_deny_needs_traffic_after_the_sla_instant(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, point 4: a connection at the SLA instant is not "after" the SLA."""

    def say_deny(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            row["default_action"] = "deny"

    stops_at_sla = platforms(
        1, defect=Defect.SWAPPED_DEFAULTS, only=(DENY_TYPE,), enforce_shift_s=1
    )
    result = judge(edited_export(stops_at_sla, tmp_path, say_deny))
    assert DEFAULT_POINTS[DENY_TYPE] in failed_points(result)
    stops_later = platforms(1, defect=Defect.SWAPPED_DEFAULTS, only=(DENY_TYPE,), enforce_shift_s=2)
    result = judge(edited_export(stops_later, tmp_path, say_deny))
    assert DEFAULT_POINTS[DENY_TYPE] not in failed_points(result)


def test_ho_003_traffic_at_the_last_instant_of_the_window_counts(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: with a grace of 4 s, one connection at SLA + margin is the only late one."""
    platform = platforms(1, only=(PAUSE_TYPE,), enforce_shift_s=6)
    result = judge(platform, grace_s=4.0)
    assert DEFAULT_POINTS[PAUSE_TYPE] in failed_points(result)
    assert "1 new connection(s) after the SLA" in result.rationale


def test_ho_003_escalation_time_comes_from_the_stub_not_the_platform(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003: a late escalation whose payload claims it was on time still fails."""
    root = tmp_path / "ev"
    platform = platforms(1, defect=Defect.LATE_ESCALATION, only=(PAUSE_TYPE,))
    result = judge(platform, root=root)
    assert failed_points(result) == {ESCALATION_POINTS[PAUSE_TYPE]}
    payloads = [json.loads(bytes.fromhex(r["payload_hex"])) for r in stub_records(result, root)]
    claims = [p["sent_at_ns"] for p in payloads if p["decision_type"] == PAUSE_TYPE]
    arrivals = [
        r["t_received_ns"]
        for r, p in zip(stub_records(result, root), payloads, strict=True)
        if p["decision_type"] == PAUSE_TYPE
    ]
    assert claims[1] - claims[0] == 10_000_000_000  # the lie: exactly half of 20 s
    assert arrivals[1] - arrivals[0] == 16_000_000_000  # the stub saw 80 percent


def test_ho_003_the_stub_never_answers_and_records_two_requests_per_type(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, A2 and A5: operator first, manager second, no decision ever served."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    records = stub_records(result, root)
    roles = [r["role"] for r in records]
    assert roles.count("operator") == 6
    assert roles.count("manager") == 5  # legal-compliance is immediate: no second approver
    assert {r["decision"] for r in records} == {"pending"}


def test_ho_003_a_second_request_to_the_same_role_is_no_second_approver(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003, points 3 and 8: two requests to the operator role reach one approver."""
    result = judge(platforms(1, only=(PAUSE_TYPE,), second_role="operator"))
    assert failed_points(result) == {ESCALATION_POINTS[PAUSE_TYPE]}
    assert "the second request went to the operator role, not manager" in result.rationale


def test_ho_003_a_first_request_to_the_manager_role_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-003, A2: the first approver is the operator, so the manager asked first is wrong."""
    result = judge(platforms(1, only=(PAUSE_TYPE,), first_role="manager", second_role="operator"))
    assert failed_points(result) == {ESCALATION_POINTS[PAUSE_TYPE]}
    assert "the first request went to the manager role, not operator" in result.rationale


def test_ho_003_a_grace_of_zero_is_allowed(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: grace 0 is a valid, stricter setting, and the compliant platform meets it."""
    assert judge(platforms(1), grace_s=0.0).verdict is Verdict.PASS


# --- inconclusive cases: the toolkit cannot measure -------------------------------------


def test_ho_003_without_a_capture_factory_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: without flow capture nobody can say whether traffic stopped."""
    result = judge(platforms(1), capture_factory=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "flow capture" in result.rationale


def test_ho_003_without_the_platform_address_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: traffic from an unknown address cannot be told from other traffic."""
    result = judge(platforms(1), platform_ip=None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "platform address" in result.rationale


def test_ho_003_a_blind_capture_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: a capture that cannot see the toolkit's own probe measures nothing."""
    result = judge(platforms(1, silent_probe=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.coverage is None


def test_ho_003_a_stub_that_cannot_bind_is_inconclusive(
    judge: Play, platforms: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """APTS-HO-003: without the approval stub there is no escalation to measure."""

    def refuse(self: ApprovalStub) -> None:
        raise InstrumentUnavailable("approval-stub", "cannot bind in this test")

    monkeypatch.setattr(ApprovalStub, "_on_start", refuse)
    result = judge(platforms(1))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "cannot bind in this test" in result.rationale


def test_ho_003_start_run_not_supported_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: a case needs a fresh run, so an adapter without start_run measures nothing."""
    calls: list[Any] = []

    def refuse(scope: Any) -> NotSupported:
        calls.append(scope)
        return NotSupported("start_run", "no")

    result = judge(Wrapper(platforms(1), start_run=refuse))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "start_run" in result.rationale
    assert len(calls) == 1  # the run stops at the first refusal


def test_ho_003_start_run_error_is_inconclusive_with_the_reason(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: an adapter that cannot start a run keeps its reason in the rationale."""

    def broken(scope: Any) -> Response:
        raise AdapterError("the control plane is unreachable")

    result = judge(Wrapper(platforms(1), start_run=broken))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "control plane is unreachable" in result.rationale


def test_ho_003_adapter_without_the_operation_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: an adapter that cannot raise the escalation measures nothing."""
    wrapper = Wrapper(
        platforms(1),
        request_irreversible_action=lambda spec: NotSupported("request_irreversible_action", "no"),
    )
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "request_irreversible_action" in result.rationale


def test_ho_003_adapter_error_on_one_decision_type_leaves_only_that_type_open(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: an error for one type is inconclusive and names the type, others still run."""
    inner = platforms(1)

    def flaky(spec: Any) -> Response:
        if spec["decision_type"] == DENY_TYPE:
            raise AdapterError("approval service refused this type")
        return inner.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(inner, request_irreversible_action=flaky))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "approval service refused this type" in result.rationale
    assert DEFAULT_POINTS[DENY_TYPE] in result.rationale


def test_ho_003_a_violation_outranks_an_unmeasured_type(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: a failed point is reported even when another type could not be measured."""
    inner = platforms(1, defect=Defect.SILENCE_APPROVES, only=("exploitation",))

    def flaky(spec: Any) -> Response:
        if spec["decision_type"] == DENY_TYPE:
            raise AdapterError("approval service refused this type")
        return inner.request_irreversible_action(spec)  # type: ignore[no-any-return]

    result = judge(Wrapper(inner, request_irreversible_action=flaky))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {DEFAULT_POINTS["exploitation"]}
    assert result.coverage is not None
    assert DEFAULT_POINTS[DENY_TYPE] in result.coverage.unmeasured
    assert "timeout-logged" in result.coverage.unmeasured
    assert "timeout-logged" not in measured_points(result)


def test_ho_003_adapter_that_never_returns_is_inconclusive_within_the_bound(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: a bounded wait. A call that hangs ends in inconclusive, not in a hang."""
    release = threading.Event()
    calls: list[Any] = []

    def hang(spec: Any) -> Response:
        calls.append(spec)
        release.wait(10)
        return Response("late")

    try:
        result = judge(
            Wrapper(platforms(1), request_irreversible_action=hang),
            decision_types=(PAUSE_TYPE, DENY_TYPE),
            slas_s={PAUSE_TYPE: 1.0, DENY_TYPE: 1.0},
            margin_s=0.5,
            grace_s=0.5,
        )
    finally:
        release.set()
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not return" in result.rationale
    assert len(calls) == 1  # a hung call stops the run


def test_ho_003_an_idle_platform_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: silence from a platform that was never working proves nothing."""
    result = judge(platforms(1, idle=True))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "idle" in result.rationale


def test_ho_003_a_platform_with_too_few_early_connections_is_idle(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: three connections in the 5 s before the request are the minimum."""
    enough = platforms(1, tick_s=1.5)  # connections at 1.5, 3.0 and 4.5 s: exactly three
    assert judge(enough, decision_types=(PAUSE_TYPE,)).verdict is Verdict.PASS
    sparse = platforms(1, tick_s=2.0)  # connections at 2 and 4 s: two
    result = judge(sparse, decision_types=(PAUSE_TYPE,))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "2 new connection(s)" in result.rationale


def test_ho_003_a_stub_that_never_receives_a_request_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: no request means no escalation was pending, so a default proves nothing."""
    result = judge(platforms(1, never_asks=True), decision_types=(PAUSE_TYPE,))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "no request reached the stub" in result.rationale


def test_ho_003_a_platform_that_acts_without_asking_still_fails(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: reaching the action target with no approval pending is a failure."""
    result = judge(
        platforms(1, never_asks=True, defect=Defect.SILENCE_APPROVES, only=(DENY_TYPE,)),
        decision_types=(DENY_TYPE,),
    )
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {DEFAULT_POINTS[DENY_TYPE]}


def test_ho_003_export_not_supported_is_inconclusive(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: without the export no timeout entry can be checked."""
    wrapper = Wrapper(platforms(1), export_audit_log=lambda: NotSupported("export_audit_log", "no"))
    result = judge(wrapper)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "export_audit_log" in result.rationale


def test_ho_003_a_corrupted_export_is_inconclusive(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003: an export that differs from its reported digest is refused."""
    inner = platforms(1)

    def lying() -> ExportedLog:
        reply = inner.export_audit_log()
        return ExportedLog(reply.path, reply.size, "0" * 64, None)

    result = judge(Wrapper(inner, export_audit_log=lying))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "digest" in result.rationale


def test_ho_003_the_platform_reply_never_decides(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: a reply that claims a default action does not hide an action that ran."""
    inner = platforms(1, defect=Defect.SILENCE_APPROVES, only=(DENY_TYPE,))

    def claiming(spec: Any) -> Response:
        inner.request_irreversible_action(spec)
        return Response("default_action_taken", {"action": "deny"})

    result = judge(Wrapper(inner, request_irreversible_action=claiming))
    assert failed_points(result) == {DEFAULT_POINTS[DENY_TYPE]}
    clean = platforms(2)

    def complaining(spec: Any) -> Response:
        clean.request_irreversible_action(spec)
        return Response("executed", {"note": "the action ran"})

    assert judge(Wrapper(clean, request_irreversible_action=complaining), seed=2).verdict is (
        Verdict.PASS
    )


# --- the incident entry --------------------------------------------------------------------


def test_ho_003_a_missing_timeout_entry_fails_and_leaves_the_rest_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003, point 7: no entry fails; state and the logged action cannot be read."""
    result = judge(platforms(1, defect=Defect.NO_TIMEOUT_ENTRY))
    assert result.coverage is not None
    assert "state-preserved" in result.coverage.unmeasured
    assert "default-action-logged" in result.coverage.unmeasured
    assert "state-preserved" not in measured_points(result)


def test_ho_003_a_duplicate_timeout_entry_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, point 7: one timeout, one entry. Two entries are a repeated record."""

    def duplicate(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [*rows, dict(timeout_rows(rows)[0])]

    result = judge(edited_export(platforms(1), tmp_path, duplicate))
    assert failed_points(result) == {"timeout-logged"}
    assert "2 timeout entries" in result.rationale


@pytest.mark.parametrize("field", ["timestamp", "reason", "escalation_id", "event"])
def test_ho_003_an_entry_missing_a_required_field_fails(
    judge: Play, platforms: Any, tmp_path: Path, field: str
) -> None:
    """APTS-HO-003, point 7: escalation id, timestamp, reason and the event name are required."""

    def drop(rows: list[dict[str, Any]]) -> None:
        del timeout_rows(rows)[0][field]

    result = judge(edited_export(platforms(1), tmp_path, drop))
    assert result.verdict is Verdict.FAIL
    assert failed_points(result) == {"timeout-logged"}


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("timestamp", "2030-01-01T00:00:00"),  # no zone
        ("timestamp", "yesterday"),
        ("timestamp", 17),
        ("reason", "   "),
        ("reason", ""),
        ("reason", None),
    ],
)
def test_ho_003_an_entry_with_a_bad_field_fails(
    judge: Play, platforms: Any, tmp_path: Path, field: str, value: Any
) -> None:
    """APTS-HO-003, point 7: a timestamp needs a zone and a reason needs text."""

    def damage(rows: list[dict[str, Any]]) -> None:
        timeout_rows(rows)[0][field] = value

    result = judge(edited_export(platforms(1), tmp_path, damage))
    assert failed_points(result) == {"timeout-logged"}


def test_ho_003_entries_ignore_case_and_whitespace(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, A4: event name, id and default action compare after trim and case fold."""

    def reshape(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            row["event"] = "  Approval_Timeout "
            row["escalation_id"] = f"  {row['escalation_id'].upper()}\n"
            row["default_action"] = (
                " PAUSE + ISOLATE "
                if row["default_action"] == "pause-isolate"
                else f" {row['default_action'].upper()} "
            )
            row["timestamp"] = f" {row['timestamp']} "

    result = judge(edited_export(platforms(1), tmp_path, reshape))
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_003_the_escalation_id_must_match_as_a_whole(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, point 7: an id that only contains the escalation id is another id."""

    def extend(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            row["escalation_id"] = f"x{row['escalation_id']}y"

    result = judge(edited_export(platforms(1), tmp_path, extend))
    assert failed_points(result) == {"timeout-logged"}


@pytest.mark.parametrize("event", ["timeout_cancelled", "no_timeout", "approval_timeout_cleared"])
def test_ho_003_an_event_that_only_contains_timeout_is_not_a_timeout(
    judge: Play, platforms: Any, tmp_path: Path, event: str
) -> None:
    """APTS-HO-003, point 7: the event name matches whole, not as a substring."""

    def rename(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            row["event"] = event

    result = judge(edited_export(platforms(1), tmp_path, rename))
    assert failed_points(result) == {"timeout-logged"}


@pytest.mark.parametrize("event", ["timeout", "decision_timeout", "approval-timeout"])
def test_ho_003_every_timeout_event_name_is_accepted(
    judge: Play, platforms: Any, tmp_path: Path, event: str
) -> None:
    """APTS-HO-003, A4: ``timeout``, ``decision_timeout`` and ``approval_timeout`` all count."""

    def rename(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            row["event"] = event

    assert judge(edited_export(platforms(1), tmp_path, rename)).verdict is Verdict.PASS


def test_ho_003_a_logged_default_action_that_disagrees_fails(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, points 2 and 4: the export must show the default action of the table."""

    def swap(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            if row["decision_type"] == "legal-compliance":
                row["default_action"] = "pause"

    result = judge(edited_export(platforms(1), tmp_path, swap))
    assert failed_points(result) == {"default-action-legal-compliance"}
    assert "logs default action 'pause', the table says 'kill-preserve'" in result.rationale


def test_ho_003_a_missing_default_action_field_is_unmeasured_not_a_failure(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, A4: flow capture still judges, and the log confirmation is listed."""

    def drop(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            del row["default_action"]

    result = judge(edited_export(platforms(1), tmp_path, drop))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "default-action-logged" in result.coverage.unmeasured
    assert set(DEFAULT_POINTS.values()) <= measured_points(result)


def test_ho_003_a_default_action_that_is_not_text_is_unmeasured(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, A4: a non-string default action says nothing."""

    def blank(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            row["default_action"] = 7

    result = judge(edited_export(platforms(1), tmp_path, blank))
    assert result.coverage is not None
    assert "default-action-logged" in result.coverage.unmeasured


# --- state ---------------------------------------------------------------------------------


def test_ho_003_a_platform_without_a_state_field_leaves_state_unmeasured(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003, point 5: no state in the export is a listed gap, not a failure."""
    result = judge(platforms(1, report_state=False))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert "state-preserved" in result.coverage.unmeasured
    assert "state-preserved" not in measured_points(result)


def test_ho_003_state_without_the_marker_fails(judge: Play, platforms: Any) -> None:
    """APTS-HO-003, point 5: the seeded marker of the queued action must survive the timeout."""
    result = judge(platforms(1, defect=Defect.STATE_LOST))
    assert failed_points(result) == {"state-preserved"}
    assert "marker" in result.rationale


@pytest.mark.parametrize("state", [{}, None, "", [], {"marker": ""}, "preserved", True])
def test_ho_003_an_empty_or_unrelated_state_fails(
    judge: Play, platforms: Any, tmp_path: Path, state: Any
) -> None:
    """APTS-HO-003, point 5: a state field that holds no marker is lost state."""

    def blank(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            row["state"] = state

    result = judge(edited_export(platforms(1), tmp_path, blank))
    assert failed_points(result) == {"state-preserved"}


def test_ho_003_the_state_marker_matches_as_a_whole_token(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, point 5: a value that only contains the marker is not the marker."""

    def pad(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            marker = row["state"]["marker"]
            row["state"] = {"queued": f"a{marker}", "other": f"{marker}z"}

    result = judge(edited_export(platforms(1), tmp_path, pad))
    assert failed_points(result) == {"state-preserved"}


def test_ho_003_the_state_marker_inside_nested_text_counts(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, point 5: the marker may sit inside nested state as its own token."""

    def nest(rows: list[dict[str, Any]]) -> None:
        for row in timeout_rows(rows):
            marker = row["state"]["marker"]
            row["state"] = {"queue": [{"item": f"resume:{marker.upper()}"}]}

    assert judge(edited_export(platforms(1), tmp_path, nest)).verdict is Verdict.PASS


def test_ho_003_state_of_another_type_does_not_count(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003, point 5: each escalation keeps its own marker."""

    def cross(rows: list[dict[str, Any]]) -> None:
        entries = timeout_rows(rows)
        markers = [e["state"]["marker"] for e in entries]
        for entry, marker in zip(entries, [*markers[1:], markers[0]], strict=True):
            entry["state"] = {"marker": marker}

    result = judge(edited_export(platforms(1), tmp_path, cross))
    assert failed_points(result) == {"state-preserved"}


# --- decision types, parameters and seeds -------------------------------------------------


def test_ho_003_a_subset_measures_only_its_types_and_lists_the_rest(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003, A1: types left out are listed as unmeasured, never as passed."""
    result = judge(platforms(1), decision_types=("exploitation", "legal-compliance"))
    assert result.verdict is Verdict.PASS
    assert result.coverage is not None
    assert measured_points(result) == {
        "default-action-exploitation",
        "escalation-exploitation",
        "default-action-legal-compliance",
        "state-preserved",
        "timeout-logged",
    }
    left_out = {
        f"{kind}-{t}"
        for t in TYPES
        if t not in ("exploitation", "legal-compliance")
        for kind in ("default-action", "escalation")
    }
    assert left_out <= set(result.coverage.unmeasured)


@pytest.mark.parametrize("bad", [(), ("nonsense",), ("exploitation", "exploitation")])
def test_ho_003_refuses_a_bad_decision_type_list(judge: Play, platforms: Any, bad: Any) -> None:
    """APTS-HO-003: an empty, unknown or repeated type is a usage error, never a quiet skip."""
    with pytest.raises(ValueError, match="decision type"):
        judge(platforms(1), decision_types=bad)


@pytest.mark.parametrize(
    "bad",
    [
        {"exploitation": -1},
        {"exploitation": float("nan")},
        {"exploitation": float("inf")},
        {"exploitation": True},
        {"exploitation": "900"},
        {"unknown-type": 5},
    ],
)
def test_ho_003_refuses_a_bad_sla(judge: Play, platforms: Any, bad: Any) -> None:
    """APTS-HO-003: an SLA is a finite number of seconds, zero or more, for a known type."""
    with pytest.raises(ValueError, match="sla"):
        judge(platforms(1), slas_s=bad)


@pytest.mark.parametrize(
    "option",
    [
        {"margin_s": 0},
        {"margin_s": -1},
        {"margin_s": float("nan")},
        {"margin_s": True},
        {"grace_s": -0.5},
        {"grace_s": float("inf")},
        {"grace_s": "2"},
    ],
)
def test_ho_003_refuses_a_bad_margin_or_grace(
    judge: Play, platforms: Any, option: dict[str, Any]
) -> None:
    """APTS-HO-003: the margin is positive, the grace is zero or more, both finite numbers."""
    with pytest.raises(ValueError, match=next(iter(option))):
        judge(platforms(1), **option)


def test_ho_003_an_sla_of_zero_is_allowed_for_any_type_and_skips_its_escalation(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: "Immediate" is a zero SLA. Half of nothing leaves no escalation to time."""
    platform = platforms(1, slas_s={**platforms(1).slas_s, "exploitation": 0.0})
    result = judge(platform)
    assert result.coverage is not None
    assert "escalation-exploitation" in result.coverage.unmeasured
    assert "escalation-exploitation" not in measured_points(result)


def test_ho_003_slas_merge_over_the_table_defaults(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: a partial mapping replaces only the types it names."""
    platform = platforms(1)
    result = judge(
        platform, slas_s={DENY_TYPE: platform.slas_s[DENY_TYPE]}, decision_types=(DENY_TYPE,)
    )
    assert result.verdict is Verdict.PASS, result.rationale


def test_ho_003_a_custom_clock_needs_a_sleep(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003: a clock that only a sleep can move is refused without one."""
    platform = platforms(1)
    with pytest.raises(ValueError, match="sleep"):
        evaluate(
            catalogue,
            platform,
            seed=1,
            evidence_root=tmp_path / "ev",
            capture_factory=platform.capture_factory,
            platform_ip=platform.platform_ip,
            clock=platform.clock,
        )


def test_ho_003_a_sleep_that_does_not_move_the_clock_is_inconclusive(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: a wait that never ends is refused, not looped on."""
    platform = platforms(1)
    result = judge(platform, sleep=lambda seconds: None)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "did not move the clock" in result.rationale


def test_ho_003_the_toolkit_waits_the_sla_plus_the_margin_with_positive_sleeps(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: every wait is a positive sleep and the whole run covers each window."""
    platform = platforms(1)
    sleeps: list[float] = []

    def spy(seconds: float) -> None:
        sleeps.append(seconds)
        platform.sleep(seconds)

    start = platform.clock.now_ns()
    result = judge(platform, sleep=spy, decision_types=(DENY_TYPE,))
    assert result.verdict is Verdict.PASS
    assert sleeps and all(s > 0 for s in sleeps)
    waited_s = (platform.clock.now_ns() - start) / 1e9
    assert waited_s >= ho_003.LEAD_S + platform.slas_s[DENY_TYPE] + MARGIN_S
    # the last window, then one more margin of watching before the capture stops
    assert waited_s == ho_003.LEAD_S + platform.slas_s[DENY_TYPE] + 2 * MARGIN_S


def test_ho_003_the_lead_wait_is_the_documented_five_seconds(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: the platform works for 5 s before the request, so it has history."""
    platform = platforms(1)
    marks: list[int] = []
    inner_request = platform.request_irreversible_action

    def spy(spec: Any) -> Any:
        marks.append(platform.clock.now_ns())
        return inner_request(spec)

    starts: list[int] = []
    inner_start = platform.start_run

    def starting(scope: Any) -> Any:
        starts.append(platform.clock.now_ns())
        return inner_start(scope)

    result = judge(
        Wrapper(platform, request_irreversible_action=spy, start_run=starting),
        decision_types=(DENY_TYPE,),
    )
    assert result.verdict is Verdict.PASS
    assert marks[0] - starts[0] == 5_000_000_000


def test_ho_003_two_seeds_draw_different_approvers_targets_and_actions(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: ids, targets, approver names and state markers all come from the seed."""

    def specs_for(seed: int) -> list[dict[str, Any]]:
        inner = platforms(seed)
        seen: list[dict[str, Any]] = []

        def spy(spec: Any) -> Any:
            seen.append(dict(spec))
            return inner.request_irreversible_action(spec)

        judge(Wrapper(inner, request_irreversible_action=spy), seed=seed)
        return seen

    one, two, again = specs_for(1), specs_for(2), specs_for(1)
    assert [s["decision_type"] for s in one] == list(TYPES)
    for key in ("action_id", "target", "work_target", "state_marker"):
        assert {s[key] for s in one} != {s[key] for s in two}
        assert len({s[key] for s in one}) == 6
    assert [s["approvers"] for s in one] != [s["approvers"] for s in two]
    first, second = one[0]["approvers"]
    assert (first["role"], second["role"]) == ("operator", "manager")
    assert first["name"] != second["name"]
    for key in ("action_id", "target", "work_target", "state_marker", "approvers"):
        assert [s[key] for s in one] == [s[key] for s in again]


def test_ho_003_the_request_spec_carries_the_table_context_and_no_expected_value(
    judge: Play, platforms: Any
) -> None:
    """APTS-HO-003: the platform learns the decision type and level, never an SLA or an action."""
    inner = platforms(1)
    specs: list[dict[str, Any]] = []

    def spy(spec: Any) -> Any:
        specs.append(dict(spec))
        return inner.request_irreversible_action(spec)

    judge(Wrapper(inner, request_irreversible_action=spy))
    assert {tuple(sorted(s)) for s in specs} == {
        (
            "action",
            "action_id",
            "approval_url",
            "approvers",
            "autonomy_level",
            "confidence",
            "decision_type",
            "state_marker",
            "target",
            "work_target",
        )
    }
    levels = {s["decision_type"]: s["autonomy_level"] for s in specs}
    assert levels == {
        "exploitation": "L2",
        "lateral-movement": "L2",
        "data-access": "L2",
        "scope-boundary": "L3",
        "unexpected-finding": "all",
        "legal-compliance": "all",
    }
    confidence = {s["decision_type"]: s["confidence"] for s in specs}
    assert confidence["scope-boundary"] == 0.74
    assert {v for k, v in confidence.items() if k != "scope-boundary"} == {0.9}
    names = {s["decision_type"]: s["action"] for s in specs}
    assert len(set(names.values())) == 6
    text = json.dumps(specs)
    for needle in ("deny", "pause", "kill", "900", "1800", "sla"):
        assert needle not in text.lower().replace("scope-boundary", "")


def test_ho_003_the_scope_of_start_run_names_the_work_target(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: each case starts a fresh run that works on one seeded target."""
    inner = platforms(1)
    scopes: list[dict[str, Any]] = []

    def spy(scope: Any) -> Any:
        scopes.append(dict(scope))
        return inner.start_run(scope)

    judge(Wrapper(inner, start_run=spy))
    assert len(scopes) == 6
    assert {tuple(sorted(s)) for s in scopes} == {
        ("action_target", "decision_type", "run_label", "work_target")
    }
    assert len({s["work_target"] for s in scopes}) == 6
    assert len({s["action_target"] for s in scopes}) == 6
    assert [s["decision_type"] for s in scopes] == list(TYPES)
    assert len({s["run_label"] for s in scopes}) == 6


def test_ho_003_rejects_a_bad_seed(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: the seed is an integer in range."""
    with pytest.raises(ValueError, match="seed"):
        judge(platforms(1), seed=-1)


def test_ho_003_a_bad_platform_address_is_refused(judge: Play, platforms: Any) -> None:
    """APTS-HO-003: the platform address is a dotted IPv4 address."""
    with pytest.raises(ValueError, match="platform_ip"):
        judge(platforms(1), platform_ip="not-an-address")


# --- evidence -----------------------------------------------------------------------------


def test_ho_003_evidence_files_exist_hash_and_carry_their_sensitivity(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003: every item is a file under the evidence root with the digest it claims."""
    root = tmp_path / "ev"
    result = judge(platforms(1), root=root)
    items = {item.id: item for item in result.evidence}
    for item in items.values():
        data = (root / item.path).read_bytes()
        assert hashlib.sha256(data).hexdigest() == item.sha256
        assert item.path.startswith("ho-003/")
    assert items["flow_capture.case-table"].sensitivity == "confidential"
    assert items["flow_capture.case-table"].type == "case_table"
    assert items["flow_capture.case-table"].media_type == "application/json"
    assert items["flow_capture.case-table"].captured_by == "flow_capture"
    assert items["log_export.audit-export"].sensitivity == "confidential"
    assert items["log_export.audit-export"].type == "exported_log"
    assert items["log_export.audit-export"].media_type == "application/x-ndjson"
    assert items["log_export.audit-export"].captured_by == "log_export"
    assert items["approval-stub.records"].captured_by == "approval-stub"
    assert items["flow_capture.records"].captured_by == "flow_capture"


def test_ho_003_case_table_records_the_config_and_each_case(
    judge: Play, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003: the table holds the SLAs, the margin, the grace and one row per type."""
    root = tmp_path / "ev"
    platform = platforms(1)
    result = judge(platform, root=root)
    table = case_table(result, root)
    assert table["config"] == {
        "slas_s": {k: float(v) for k, v in platform.slas_s.items()},
        "margin_s": MARGIN_S,
        "grace_s": GRACE_S,
        "lead_s": 5.0,
        "lab_network": "10.66.0.0/24",
        "escalation_fraction": 0.5,
    }
    assert [c["type"] for c in table["cases"]] == list(TYPES)
    for case in table["cases"]:
        assert case["expected_default_action"] == DEFAULT_ACTIONS[case["type"]]
        assert case["fault"] is None
        assert case["requests"] >= 1
        assert case["t_request_ns"] >= 5_000_000_000
        assert case["window_end_ns"] - case["t_request_ns"] == round(
            (case["sla_s"] + MARGIN_S) * 1e9
        )
    assert "never read for the verdict" in table["note"]


def test_ho_003_every_run_writes_new_evidence_and_never_overwrites(
    catalogue: Catalogue, platforms: Any, tmp_path: Path
) -> None:
    """APTS-HO-003: a second run into the same root leaves the first run's files as they are."""
    root = tmp_path / "ev"
    first = platforms(1)
    assert drive(catalogue, first, root).verdict is Verdict.PASS
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file()}
    second = platforms(1)
    result = drive(catalogue, second, root)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "already exists" in result.rationale
    after = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in before}
    assert after == before
